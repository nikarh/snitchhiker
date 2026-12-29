//! What the daemon knows about the process behind a connection, read from `/proc` and cached.
//!
//! Entries are keyed by pid, start time and count of programs executed (from the attribution programs, so a hit reads
//! nothing from `/proc`). On a miss the process in `/proc` must have exactly that start time, so a pid reused by a new
//! process is never given the old one's facts, and must not have executed another program since its flow opened: a
//! process that connects and then becomes an allowed program would pass for it.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;

use snitchhiker_core::rule::{ContextKind, ProcessRef};
use snitchhiker_ebpf::FlowOwner;

/// The unit of the start time in `/proc/<pid>/stat`: clock ticks of `USER_HZ`, 100 on Linux (fixed for
/// userspace whatever the kernel's tick rate).
pub const NANOS_PER_TICK: u64 = 1_000_000_000 / 100;
/// How many ancestors are recorded.
const MAX_ANCESTORS: usize = 16;
/// Entries kept before the oldest are dropped.
const CAPACITY: usize = 4096;

/// A process, as rules see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe: Arc<str>,
    pub cmdline: String,
    /// Executables of the ancestors, nearest first.
    pub ancestors: Vec<String>,
    /// The process and its ancestors, nearest first.
    pub lineage: Vec<ProcessRef>,
    pub context: ContextKind,
    /// Stable identities of the program (`pkg:curl`, `unit:sshd.service`): see `apps`. None in a container.
    pub apps: Vec<String>,
    /// Whether a user other than root can change the executable (or, on the host, the directories it is in).
    pub writable: bool,
}

/// The host's namespaces, to tell containers and other namespaces from the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostNamespaces {
    pub pid: u64,
    pub user: u64,
    pub net: u64,
}

impl HostNamespaces {
    /// The namespaces of process 1, the host's init.
    pub fn read() -> std::io::Result<Self> {
        Ok(Self {
            pid: fs::metadata("/proc/1/ns/pid")?.ino(),
            user: fs::metadata("/proc/1/ns/user")?.ino(),
            net: fs::metadata("/proc/1/ns/net")?.ino(),
        })
    }
}

/// Process facts by (pid, start time), with home directories by uid.
///
/// The user isn't among the facts: it comes from the attribution programs, as it was when the connection was opened.
/// The owner of `/proc/<pid>` is no substitute: the kernel makes it root for any process that isn't dumpable, and a
/// process can make itself so.
#[derive(Debug)]
pub struct ProcessCache {
    host: HostNamespaces,
    packages: Option<Arc<crate::apps::Packages>>,
    entries: HashMap<(u32, u64, u64), (u64, Arc<ProcessInfo>)>,
    homes: HashMap<u32, Option<Arc<str>>>,
    clock: u64,
}

impl ProcessCache {
    #[must_use]
    pub fn new(host: HostNamespaces) -> Self {
        Self::with_packages(host, None)
    }

    /// A cache that also names programs by their package (`pkg:`) from `packages`.
    #[must_use]
    pub fn with_packages(
        host: HostNamespaces,
        packages: Option<Arc<crate::apps::Packages>>,
    ) -> Self {
        Self {
            host,
            packages,
            entries: HashMap::with_capacity(CAPACITY),
            homes: HashMap::new(),
            clock: 0,
        }
    }

    /// The process that opened a flow, as it was then: `None` when it is gone, or when it runs another program now
    /// (`same_program`, asked after reading, says no: [`snitchhiker_ebpf::Attribution::same_program`]).
    pub fn get(
        &mut self,
        owner: &FlowOwner,
        same_program: impl FnOnce() -> bool,
    ) -> Option<Arc<ProcessInfo>> {
        let pid = owner.pid;
        let start = owner.start_boottime / NANOS_PER_TICK;
        // A flow the programs didn't record doesn't say which program opened it: read each time, as it is now.
        let key = owner.exec_id.map(|exec_id| (pid, start, exec_id));
        self.clock += 1;
        if let Some((used, info)) = key.and_then(|key| self.entries.get_mut(&key)) {
            *used = self.clock;
            return Some(Arc::clone(info));
        }
        // A different process may have the pid now.
        if start_time(pid)? != start {
            return None;
        }
        let info = Arc::new(self.read(pid, start)?);
        if !same_program() {
            return None;
        }
        let Some(key) = key else {
            return Some(info);
        };
        if self.entries.len() >= CAPACITY {
            self.evict();
        }
        self.entries.insert(key, (self.clock, Arc::clone(&info)));
        Some(info)
    }

    /// The home directory of `uid`, from the password database (remembered: users don't move often).
    pub fn home(&mut self, uid: u32) -> Option<Arc<str>> {
        self.homes
            .entry(uid)
            .or_insert_with(|| home_of(uid).map(Arc::from))
            .clone()
    }

    fn read(&self, pid: u32, start: u64) -> Option<ProcessInfo> {
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let exe = Arc::from(exe.to_string_lossy());
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).map_or_else(
            |_| String::new(),
            |bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|part| !part.is_empty())
                    .map(String::from_utf8_lossy)
                    .collect::<Vec<_>>()
                    .join(" ")
            },
        );
        let (ancestors, mut lineage) = ancestors(pid);
        lineage.insert(0, ProcessRef { pid, start });
        let context = context_of(pid, self.host);
        let apps = match (&self.packages, context) {
            (Some(packages), ContextKind::Host) => crate::apps::identities(
                packages,
                &exe,
                &fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default(),
            ),
            _ => Vec::new(),
        };
        let writable = if context == ContextKind::Host {
            crate::lint::writable_by_user(Path::new(&*exe))
        } else {
            writable_by_others_path(&format!("/proc/{pid}/exe"))
        };
        Some(ProcessInfo {
            pid,
            exe,
            cmdline,
            ancestors,
            lineage,
            context,
            apps,
            writable,
        })
    }

    /// Drops the least recently used half.
    fn evict(&mut self) {
        let mut uses: Vec<u64> = self.entries.values().map(|(used, _)| *used).collect();
        uses.sort_unstable();
        let cutoff = uses.get(uses.len() / 2).copied().unwrap_or(0);
        self.entries.retain(|_, (used, _)| *used > cutoff);
    }
}

/// The process's start time (field 22 of `/proc/<pid>/stat`, in clock ticks since boot).
#[must_use]
pub fn start_time(pid: u32) -> Option<u64> {
    stat_field(pid, 22)
}

#[must_use]
pub fn parent(pid: u32) -> Option<u32> {
    stat_field(pid, 4).and_then(|ppid| u32::try_from(ppid).ok())
}

/// A numeric field of `/proc/<pid>/stat` (1-based, as in proc(5)). The command name (field 2) may contain spaces
/// and parentheses, so fields are counted from its closing parenthesis.
fn stat_field(pid: u32, field: usize) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_name = stat.get(stat.rfind(')')? + 1..)?;
    after_name
        .split_whitespace()
        .nth(field.checked_sub(3)?)?
        .parse()
        .ok()
}

/// The executables of `pid`'s ancestors, and the ancestors themselves, nearest first.
#[must_use]
pub fn lineage(pid: u32) -> (Vec<String>, Vec<ProcessRef>) {
    ancestors(pid)
}

fn ancestors(pid: u32) -> (Vec<String>, Vec<ProcessRef>) {
    let mut chain = Vec::new();
    let mut lineage = Vec::new();
    let mut current = pid;
    while lineage.len() < MAX_ANCESTORS {
        let Some(ppid) = parent(current) else { break };
        if ppid == 0 || ppid == current {
            break;
        }
        let Some(start) = start_time(ppid) else { break };
        lineage.push(ProcessRef { pid: ppid, start });
        if let Ok(exe) = fs::read_link(format!("/proc/{ppid}/exe")) {
            chain.push(exe.to_string_lossy().into_owned());
        }
        current = ppid;
    }
    (chain, lineage)
}

fn context_of(pid: u32, host: HostNamespaces) -> ContextKind {
    let ns = |kind: &str| {
        fs::metadata(format!("/proc/{pid}/ns/{kind}"))
            .ok()
            .map(|m| m.ino())
    };
    // A container has a process namespace of its own, or a user namespace (a rootless one, or anything a user made
    // with unshare: in one, a user can mount another binary over an allowed path). A mount namespace alone is no
    // container: making one takes privileges outside a user namespace, and systemd gives its sandboxed services one
    // (ProtectSystem, PrivateTmp); they are the host's.
    match (ns("pid"), ns("user"), ns("net")) {
        (Some(pid), _, _) if pid != host.pid => ContextKind::Container,
        (_, Some(user), _) if user != host.user => ContextKind::Container,
        (_, _, Some(net)) if net != host.net => ContextKind::Netns,
        _ => ContextKind::Host,
    }
}

/// The name of `uid`, from the password database.
#[must_use]
pub fn user_of(uid: u32) -> Option<String> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let entry_uid: u32 = fields.nth(1)?.parse().ok()?;
        (entry_uid == uid).then(|| name.to_owned())
    })
}

/// Whether a process's executable can be replaced by someone other than root: it belongs to another user, or its
/// group or others may write it.
#[must_use]
pub fn writable_by_others(pid: u32) -> bool {
    writable_by_others_path(&format!("/proc/{pid}/exe"))
}

/// SHA-256s by file version: each file is read once.
static HASHES: std::sync::Mutex<Option<HashMap<FileVersion, Arc<str>>>> =
    std::sync::Mutex::new(None);
/// Versions remembered at most.
const HASHED: usize = 1024;
/// How long ago a file must have changed for its hash to be remembered: two writes closer than the clock file systems
/// stamp them with (some milliseconds) leave the same change time.
const SETTLED: std::time::Duration = std::time::Duration::from_secs(1);

/// What a file's content is remembered by: its device, inode, size and change time. Not its modification time, which
/// the file's owner may set to anything after writing to it; the change time is the kernel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileVersion {
    dev: u64,
    ino: u64,
    size: u64,
    changed: (i64, i64),
}

impl FileVersion {
    fn of(file: &fs::File) -> Option<Self> {
        let meta = file.metadata().ok()?;
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }

    /// Whether the last change is old enough that another one would have a later time.
    fn settled(&self) -> bool {
        let (Ok(seconds), Ok(nanos)) =
            (u64::try_from(self.changed.0), u32::try_from(self.changed.1))
        else {
            return false;
        };
        std::time::SystemTime::UNIX_EPOCH
            .checked_add(std::time::Duration::new(seconds, nanos))
            .and_then(|changed| changed.elapsed().ok())
            .is_some_and(|age| age >= SETTLED)
    }
}

/// The SHA-256 (lowercase hex) of the executable process `pid` runs, read through `/proc/<pid>/exe` (the very file,
/// wherever it is).
#[must_use]
pub fn sha256_of(pid: u32) -> Option<Arc<str>> {
    sha256_of_file(&mut fs::File::open(format!("/proc/{pid}/exe")).ok()?)
}

/// The SHA-256 (lowercase hex) of `file`, just opened. `None` when it changes while it is read.
fn sha256_of_file(file: &mut fs::File) -> Option<Arc<str>> {
    let version = FileVersion::of(file)?;
    let hashes = HASHES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(hash) = hashes.as_ref().and_then(|h| h.get(&version)) {
        return Some(Arc::clone(hash));
    }
    drop(hashes);
    let hash: Arc<str> = Arc::from(hex(&crate::peer::sha256(file).ok()?));
    if FileVersion::of(file)? != version {
        return None;
    }
    if version.settled() {
        let mut hashes = HASHES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hashes = hashes.get_or_insert_with(HashMap::new);
        if hashes.len() >= HASHED {
            hashes.clear();
        }
        hashes.insert(version, Arc::clone(&hash));
    }
    Some(hash)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// Whether a user other than root can replace the file at `path` (it is theirs, or group or world writable).
#[must_use]
pub fn writable_by_others_path(path: &str) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.uid() != 0 || meta.mode() & 0o022 != 0)
}

/// The home directory of `uid`, from the password database.
#[must_use]
pub fn home_of(uid: u32) -> Option<String> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    home_in(&passwd, uid)
}

/// The uid of the user named `name`, from `/etc/passwd`.
#[must_use]
pub fn uid_of(name: &str) -> Option<u32> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    uid_in(&passwd, name)
}

fn uid_in(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then_some(())?;
        fields.nth(1)?.parse().ok()
    })
}

fn home_in(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let entry_uid: u32 = fields.nth(2)?.parse().ok()?;
        let home = fields.nth(2)?;
        (entry_uid == uid && Path::new(home).is_absolute()).then(|| home.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_homes_from_passwd() {
        let passwd = "root:x:0:0::/root:/bin/bash\nada:x:1000:1000:Ada:/home/ada:/bin/zsh\nweird:x:5:5::relative:/bin/sh\n";
        assert_eq!(home_in(passwd, 1000).as_deref(), Some("/home/ada"));
        assert_eq!(home_in(passwd, 0).as_deref(), Some("/root"));
        assert_eq!(home_in(passwd, 5), None);
        assert_eq!(home_in(passwd, 42), None);
        assert_eq!(uid_in(passwd, "ada"), Some(1000));
        assert_eq!(uid_in(passwd, "nobody"), None);
    }

    #[test]
    fn reads_this_process_once_and_checks_its_start_time() {
        let host = HostNamespaces::read().unwrap_or(HostNamespaces {
            pid: 0,
            user: 0,
            net: 0,
        });
        let mut cache = ProcessCache::new(host);
        let pid = std::process::id();
        let owner = FlowOwner {
            cgroup: 0,
            cookie: 0,
            ktime: 0,
            start_boottime: start_time(pid).unwrap() * NANOS_PER_TICK,
            pid,
            tid: pid,
            uid: 0,
            gid: 0,
            comm: [0; 16],
            exec_id: Some(1),
        };
        // It became another program while it was read: nothing is known of the one that connected.
        assert_eq!(cache.get(&owner, || false), None);
        let me = cache.get(&owner, || true).unwrap();
        assert_eq!(me.pid, pid);
        assert!(me.exe.contains("snitchhiker_daemon") || me.exe.contains("snitchhiker-daemon"));
        // Remembered: what it became since doesn't matter.
        let again = cache.get(&owner, || false).unwrap();
        assert!(Arc::ptr_eq(&me, &again));
        // The next program it executes is read anew, and so is a flow that names none.
        for exec_id in [Some(2), None, None] {
            let next = FlowOwner { exec_id, ..owner };
            assert!(!Arc::ptr_eq(&me, &cache.get(&next, || true).unwrap()));
        }
        // Another start time is another process: not this one.
        let other = FlowOwner {
            start_boottime: owner.start_boottime + NANOS_PER_TICK,
            ..owner
        };
        assert_eq!(cache.get(&other, || true), None);
    }

    #[test]
    fn stat_fields_survive_odd_names() {
        // Field 4 (ppid) of this process is readable whatever its name.
        assert!(parent(std::process::id()).is_some());
    }

    #[test]
    fn a_file_rewritten_in_place_has_a_new_hash() {
        let path = std::env::temp_dir().join(format!("snitchhiker-hash-{}", std::process::id()));
        let hash = || sha256_of_file(&mut fs::File::open(&path).unwrap()).unwrap();
        fs::write(&path, "print(1)").unwrap();
        // Old enough to be remembered.
        std::thread::sleep(SETTLED + std::time::Duration::from_millis(100));
        let version = FileVersion::of(&fs::File::open(&path).unwrap()).unwrap();
        assert!(version.settled());
        let before = hash();
        assert_eq!(hash(), before);
        // The same size, and the modification time put back.
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path, "print(2)").unwrap();
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(modified).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        // Just changed: not remembered yet, and still right after another write.
        let after = hash();
        assert_ne!(after, before);
        fs::write(&path, "print(3)").unwrap();
        assert_ne!(hash(), after);
        fs::remove_file(&path).unwrap();
    }
}
