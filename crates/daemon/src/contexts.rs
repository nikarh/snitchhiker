//! Who a container's connection comes from (plan §5.10): the runtime and container its process's cgroup names, with
//! the container's name, image, labels and Compose service from the runtime itself. Exact or nothing: a field that
//! can't be read stays empty, and rules on it don't match.
//!
//! - Docker: its API on `/run/docker.sock` (`GET /containers/<id>/json`).
//! - Podman: its own state, the SQLite database it keeps (rootful in `/var/lib/containers/storage`, rootless in the
//!   user's home), read-only: no socket needs to run.
//!
//! Looked up once per container (by cgroup id), on its first connection, and kept while it runs; again after a while if
//! something couldn't be read.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use snitchhiker_core::context::Container;
use tracing::debug;

const DOCKER_SOCKET: &str = "/run/docker.sock";
/// A lookup holds the first packet of a container's first connection: it must be quick, or give up.
const TIMEOUT: Duration = Duration::from_millis(500);
/// How long to do without what a lookup couldn't find out (the runtime's database was busy, say): each may take as long
/// as [`TIMEOUT`].
const AGAIN: Duration = Duration::from_secs(5);
/// Containers remembered; past this many, the cache starts again (containers come and go).
const CAPACITY: usize = 4096;

/// What a cgroup path names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub runtime: &'static str,
    /// The container's id (Docker, Podman, containerd, CRI-O), or its name (nspawn, LXC).
    pub id: String,
    /// The user a rootless container runs as.
    pub owner: Option<u32>,
}

/// The container a cgroup path (as `/proc/<pid>/cgroup` has it) belongs to, if it is one.
#[must_use]
pub fn named(path: &str) -> Option<Named> {
    let owner = path.split('/').find_map(|part| {
        part.strip_prefix("user@")?
            .strip_suffix(".service")?
            .parse::<u32>()
            .ok()
    });
    for part in path.split('/').rev() {
        let scoped = |prefix: &str| {
            part.strip_prefix(prefix)
                .and_then(|rest| rest.strip_suffix(".scope"))
                .filter(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_owned)
        };
        if let Some(id) = scoped("docker-") {
            return Some(Named {
                runtime: "docker",
                id,
                owner: None,
            });
        }
        if let Some(id) = scoped("libpod-") {
            return Some(Named {
                runtime: "podman",
                id,
                owner,
            });
        }
        if let Some(id) = scoped("cri-containerd-") {
            return Some(Named {
                runtime: "containerd",
                id,
                owner: None,
            });
        }
        if let Some(id) = scoped("crio-") {
            return Some(Named {
                runtime: "cri-o",
                id,
                owner: None,
            });
        }
        if let Some(name) = part
            .strip_prefix("systemd-nspawn@")
            .and_then(|rest| rest.strip_suffix(".service"))
        {
            return Some(Named {
                runtime: "nspawn",
                id: name.to_owned(),
                owner: None,
            });
        }
        if let Some(name) = part.strip_prefix("lxc.payload.") {
            return Some(Named {
                runtime: "lxc",
                id: name.to_owned(),
                owner: None,
            });
        }
    }
    None
}

/// A container looked up, with its identity's key (as the history keeps it), made once.
#[derive(Debug)]
pub struct Identified {
    pub container: Container,
    pub key: Arc<str>,
    /// Found through a network helper: a process of the container, and its network namespace.
    pub served: Option<(u32, u64)>,
}

/// A VM found for a tap, with its identity's key (as the history keeps it: a container's, with the hypervisor as its
/// runtime and the UUID as its id), and the process holding the tap.
#[derive(Debug)]
pub struct VmFound {
    pub vm: snitchhiker_core::context::Vm,
    pub key: Arc<str>,
    pub pid: u32,
}

/// What was found for each key.
type Found<K> = Mutex<HashMap<K, Known>>;

/// What was found: a container, or that there is none.
#[derive(Debug, Clone)]
struct Known {
    found: Option<Arc<Identified>>,
    /// Something couldn't be read: when to look again.
    again: Option<Instant>,
}

impl Known {
    fn new(found: Option<Arc<Identified>>, complete: bool) -> Self {
        Self {
            found,
            again: (!complete).then(|| Instant::now() + AGAIN),
        }
    }

    fn holds(&self) -> bool {
        self.again.is_none_or(|at| Instant::now() < at)
    }
}

/// Whether its runtime said what it is called (of the others, there is only the id).
fn is_described(found: &Identified) -> bool {
    !found.container.name.is_empty()
        || !matches!(found.container.runtime.as_str(), "docker" | "podman")
}

/// The containers looked up, by cgroup id; and the containers user-mode network helpers serve, by helper process
/// (pid and start time).
#[derive(Default)]
pub struct Contexts {
    containers: Found<u64>,
    helpers: Found<(u32, u64)>,
    /// VMs by tap name.
    taps: Mutex<HashMap<Arc<str>, Arc<VmFound>>>,
}

impl Contexts {
    /// Forgets container `id` (it was renamed or removed): its next connection is described as it is then.
    pub fn forget(&self, id: &str) {
        let gone = |known: &Known| {
            known.found.as_ref().is_some_and(|f| {
                !f.container.id.is_empty() && id.starts_with(f.container.id.as_str())
            })
        };
        self.containers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, known| !gone(known));
        self.helpers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, known| !gone(known));
    }

    /// The container process `pid` (in cgroup `cgroup`) runs in, if it runs in one that can be named.
    pub fn container(&self, pid: u32, cgroup: u64) -> Option<Arc<Identified>> {
        self.container_of(pid, cgroup, || {
            std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
        })
    }

    /// [`Contexts::container`], the process's `/proc/<pid>/cgroup` read by `read`.
    fn container_of(
        &self,
        pid: u32,
        cgroup: u64,
        read: impl FnOnce() -> Option<String>,
    ) -> Option<Arc<Identified>> {
        let known = self
            .containers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cgroup)
            .cloned();
        if let Some(known) = &known
            && known.holds()
        {
            return known.found.clone();
        }
        // Not remembered when it can't be read (the process ended meanwhile): that says nothing of the others in there.
        let Some(text) = read() else {
            return known.and_then(|k| k.found);
        };
        // cgroup v2: one line, `0::<path>`.
        let found = text
            .lines()
            .find_map(|line| line.strip_prefix("0::").and_then(named))
            .map(|named| {
                let mut container = describe(named);
                container.net_admin = has_net_admin(pid);
                Arc::new(Identified {
                    key: Arc::from(container.key()),
                    container,
                    served: None,
                })
            });
        let mut containers = self
            .containers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if containers.len() >= CAPACITY {
            containers.clear();
        }
        let complete = found.as_deref().is_none_or(is_described);
        containers.insert(cgroup, Known::new(found.clone(), complete));
        found
    }
}

impl Contexts {
    /// For a rootless container's user-mode network helper (pasta, slirp4netns): the container it connects for. The
    /// helper runs in the host's namespace and makes the container's connections itself; it serves exactly one
    /// namespace, named on its command line, and the container is the one whose processes are in it. `start`
    /// tells this helper from a later process with its pid.
    pub fn served_by(&self, helper: u32, start: u64, exe: &str) -> Option<Arc<Identified>> {
        if !is_network_helper(exe) {
            return None;
        }
        let mut helpers = self.helpers.lock().unwrap_or_else(PoisonError::into_inner);
        let known = helpers.get(&(helper, start));
        if let Some(known) = known
            && known.holds()
        {
            return known.found.clone();
        }
        let before = known.and_then(|k| k.found.clone());
        let found = served_namespace(helper).and_then(|inode| {
            let (pid, named) = container_in_namespace(inode)?;
            let mut container = describe(named);
            container.net_admin = has_net_admin(pid);
            debug!(helper, pid, name = %container.name, "a network helper's container");
            Some(Arc::new(Identified {
                key: Arc::from(container.key()),
                container,
                served: Some((pid, inode)),
            }))
        });
        let complete = found.as_deref().is_some_and(is_described);
        let found = found.or(before);
        if helpers.len() >= CAPACITY {
            helpers.clear();
        }
        helpers.insert((helper, start), Known::new(found.clone(), complete));
        found
    }
}

impl Contexts {
    /// The VM whose tap `tap` is: the process holding it open (its fdinfo names the interface), and that process's
    /// name and UUID for the VM, from its command line (QEMU's `-name guest=…` and `-uuid`). Kept while that process
    /// runs.
    pub fn vm_on_tap(&self, tap: &Arc<str>) -> Option<Arc<VmFound>> {
        let mut taps = self.taps.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = taps.get(tap)
            && Path::new(&format!("/proc/{}", found.pid)).exists()
        {
            return Some(Arc::clone(found));
        }
        let pid = tap_holder(tap)?;
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let args: Vec<String> = cmdline
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map_or_else(|_| String::new(), |p| p.to_string_lossy().into_owned());
        let mut vm = vm_from_command_line(&args, &exe);
        // What the command line doesn't say, systemd-machined may: VMs registered with it (systemd-vmspawn's, and
        // libvirt's) by their leader process.
        if (vm.name.is_empty() || vm.uuid.is_empty())
            && let Some((name, uuid)) = machine_of(pid)
        {
            if vm.name.is_empty() {
                vm.name = name;
            }
            if vm.uuid.is_empty() {
                vm.uuid = uuid;
            }
        }
        let key = Container {
            runtime: vm.hypervisor.clone(),
            id: vm.uuid.clone(),
            name: vm.name.clone(),
            ..Container::default()
        }
        .key();
        let found = Arc::new(VmFound {
            vm,
            key: Arc::from(key),
            pid,
        });
        if taps.len() >= CAPACITY {
            taps.clear();
        }
        taps.insert(Arc::clone(tap), Arc::clone(&found));
        Some(found)
    }
}

/// The process holding the tap interface `tap` open: the line `iff:\t<tap>` of one of its descriptors' fdinfo.
fn tap_holder(tap: &str) -> Option<u32> {
    let wanted = format!("iff:\t{tap}");
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(descriptors) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            // Only tun descriptors have an `iff` line: skip the rest without reading them.
            if std::fs::read_link(descriptor.path())
                .is_ok_and(|target| target != Path::new("/dev/net/tun"))
            {
                continue;
            }
            let info = std::fs::read_to_string(format!(
                "/proc/{pid}/fdinfo/{}",
                descriptor.file_name().to_string_lossy()
            ));
            if info.is_ok_and(|info| info.lines().any(|line| line == wanted)) {
                return Some(pid);
            }
        }
    }
    None
}

#[zbus::proxy(
    interface = "org.freedesktop.machine1.Manager",
    default_service = "org.freedesktop.machine1",
    default_path = "/org/freedesktop/machine1"
)]
trait MachineManager {
    #[zbus(name = "GetMachineByPID")]
    fn get_machine_by_pid(&self, pid: u32) -> zbus::Result<zbus::OwnedObjectPath>;
}

#[zbus::proxy(
    interface = "org.freedesktop.machine1.Machine",
    default_service = "org.freedesktop.machine1"
)]
trait Machine {
    #[zbus(property)]
    fn name(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn class(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn id(&self) -> zbus::Result<Vec<u8>>;
}

/// The name and UUID systemd-machined has for the VM whose leader is `pid` (or whose scope `pid` is in); `None` when
/// machined isn't running or doesn't know it as a VM.
fn machine_of(pid: u32) -> Option<(String, String)> {
    zbus::block_on(async {
        let connection = zbus::Connection::system().await?;
        let path = MachineManagerProxy::new(&connection)
            .await?
            .get_machine_by_pid(pid)
            .await?;
        let machine = MachineProxy::builder(&connection)
            .path(path)
            .build()
            .await?;
        if machine.class().await? != "vm" {
            return Ok::<_, zbus::Error>(None);
        }
        let id = machine.id().await.unwrap_or_default();
        Ok(Some((machine.name().await?, uuid_text(&id))))
    })
    .ok()
    .flatten()
}

/// A UUID's 16 bytes as text (`8-4-4-4-12` hex digits); empty for anything else.
fn uuid_text(bytes: &[u8]) -> String {
    if bytes.len() != 16 || bytes.iter().all(|b| *b == 0) {
        return String::new();
    }
    let hex: String = bytes.iter().fold(String::with_capacity(32), |mut hex, b| {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
        hex
    });
    [0..8, 8..12, 12..16, 16..20, 20..32]
        .into_iter()
        .filter_map(|range| hex.get(range))
        .collect::<Vec<_>>()
        .join("-")
}

/// A VM as its hypervisor's command line describes it.
fn vm_from_command_line(args: &[String], exe: &str) -> snitchhiker_core::context::Vm {
    let base = |path: &str| path.rsplit('/').next().unwrap_or(path).to_owned();
    let hypervisor = [args.first().map_or_default(String::as_str), exe]
        .iter()
        .map(|p| base(p))
        .find_map(|name| {
            if name.starts_with("qemu-system") || name.starts_with("qemu-kvm") {
                Some("qemu".to_owned())
            } else if name == "firecracker" || name == "cloud-hypervisor" || name == "crosvm" {
                Some(name)
            } else {
                None
            }
        })
        .unwrap_or_else(|| base(exe));
    let value = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    // QEMU: `-name guest=web,debug-threads=on`, or `-name web`.
    let name = value("-name").map_or_else(String::new, |n| {
        n.split(',')
            .find_map(|part| part.strip_prefix("guest="))
            .map_or_else(
                || n.split(',').next().unwrap_or_default().to_owned(),
                str::to_owned,
            )
    });
    snitchhiker_core::context::Vm {
        hypervisor,
        name,
        uuid: value("-uuid").unwrap_or_default(),
    }
}

/// Whether `exe` is a user-mode network helper of rootless containers.
#[must_use]
pub fn is_network_helper(exe: &str) -> bool {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    name == "pasta"
        || name == "slirp4netns"
        || name == "passt"
        || name.starts_with("passt.")
        || name.starts_with("pasta.")
}

/// The network namespace (its inode) a helper serves, from its command line: pasta's `--netns <path>` (or a pid as
/// its last argument), slirp4netns's target pid (or `--netns-type=path` and a path).
fn served_namespace(helper: u32) -> Option<u64> {
    let cmdline = std::fs::read(format!("/proc/{helper}/cmdline")).ok()?;
    let args: Vec<String> = cmdline
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    namespace_argument(&args).and_then(|target| match target {
        Target::Path(path) => namespace_at(helper, &path),
        Target::Pid(pid) => std::fs::metadata(format!("/proc/{pid}/ns/net"))
            .ok()
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m)),
    })
}

/// The namespace mounted at `path` as the helper's runtime sees it. Rootless, the runtime mounts it in a mount
/// namespace of its own (from the host's, the path is an empty file), and the helper has since sandboxed itself into
/// an empty root: the path is resolved through the runtime's other processes, those in the helper's user namespace.
fn namespace_at(helper: u32, path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    let user = std::fs::metadata(format!("/proc/{helper}/ns/user"))
        .ok()?
        .ino();
    // Namespace files are on nsfs, whose inodes are the namespaces'.
    let nsfs = std::fs::metadata("/proc/self/ns/net").ok()?.dev();
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == helper
            || std::fs::metadata(format!("/proc/{pid}/ns/user"))
                .map(|m| m.ino())
                .ok()
                != Some(user)
        {
            continue;
        }
        if let Ok(found) = std::fs::metadata(format!("/proc/{pid}/root{path}"))
            && found.dev() == nsfs
        {
            return Some(found.ino());
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum Target {
    Path(String),
    Pid(u32),
}

/// Where a helper's arguments say its namespace is.
fn namespace_argument(args: &[String]) -> Option<Target> {
    let mut iter = args.iter().skip(1).peekable();
    let mut path_type = false;
    let mut last = None;
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--netns=") {
            return Some(Target::Path(value.to_owned()));
        }
        if arg == "--netns" {
            return iter.next().map(|path| Target::Path(path.clone()));
        }
        if arg == "--netns-type=path" {
            path_type = true;
        }
        if !arg.starts_with('-') {
            last = Some(arg.clone());
        }
    }
    // slirp4netns: `[options] <pid or path> <tap>`; the target is the argument before the tap's name.
    let positional: Vec<&String> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let target = if positional.len() >= 2 {
        positional.get(positional.len() - 2).map(|s| (*s).clone())
    } else {
        last
    }?;
    if path_type {
        Some(Target::Path(target))
    } else {
        target.parse().ok().map(Target::Pid)
    }
}

/// A container with a process in the network namespace `inode`, and that process.
fn container_in_namespace(inode: u64) -> Option<(u32, Named)> {
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(meta) = std::fs::metadata(format!("/proc/{pid}/ns/net")) else {
            continue;
        };
        if std::os::unix::fs::MetadataExt::ino(&meta) != inode {
            continue;
        }
        let named = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("0::").and_then(named))
            });
        if let Some(named) = named {
            return Some((pid, named));
        }
    }
    None
}

/// A named container, with what its runtime says of it.
fn describe(named: Named) -> Container {
    let mut container = Container {
        runtime: named.runtime.to_owned(),
        owner: named.owner,
        ..Container::default()
    };
    let details = match named.runtime {
        "docker" => docker(&named.id),
        "podman" => podman(&named.id, named.owner),
        "nspawn" | "lxc" => {
            container.name.clone_from(&named.id);
            None
        }
        _ => None,
    };
    container.id = named.id;
    if let Some(details) = details {
        container.name = details.name;
        container.image = details.image;
        container.compose = compose(&details.labels);
        container.labels = details.labels;
    }
    container
}

/// Whether process `pid` holds `CAP_NET_ADMIN` (capability 12) in its effective set.
fn has_net_admin(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            let hex = status
                .lines()
                .find_map(|l| l.strip_prefix("CapEff:"))?
                .trim()
                .to_owned();
            u64::from_str_radix(&hex, 16).ok()
        })
        .is_some_and(|caps| caps & (1 << 12) != 0)
}

/// What a runtime says of a container.
#[derive(Debug, Default, PartialEq, Eq)]
struct Details {
    name: String,
    image: String,
    labels: Vec<(String, String)>,
}

/// `project/service`, from the labels Compose (Docker's, or podman-compose) sets.
fn compose(labels: &[(String, String)]) -> Option<String> {
    let label = |key: &str| {
        labels
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let project = label("com.docker.compose.project")?;
    let service = label("com.docker.compose.service")?;
    Some(format!("{project}/{service}"))
}

/// The string at `pointer` in `json`, or nothing.
fn text(json: &serde_json::Value, pointer: &str) -> String {
    json.pointer(pointer)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn labels_of(value: Option<&serde_json::Value>) -> Vec<(String, String)> {
    let mut labels: Vec<(String, String)> = value
        .and_then(serde_json::Value::as_object)
        .map_or_default(|map| {
            map.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        });
    labels.sort();
    labels
}

/// Docker's API: `GET /containers/<id>/json`, over its socket.
fn docker(id: &str) -> Option<Details> {
    let answer = (|| -> std::io::Result<Vec<u8>> {
        let mut stream = UnixStream::connect(DOCKER_SOCKET)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        write!(
            stream,
            "GET /containers/{id}/json HTTP/1.0\r\nHost: docker\r\n\r\n"
        )?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer)?;
        Ok(answer)
    })()
    .inspect_err(|error| debug!(%error, "asking Docker about a container"))
    .ok()?;
    let split = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (head, body) = answer.split_at(split + 4);
    if !head.starts_with(b"HTTP/1.0 200") && !head.starts_with(b"HTTP/1.1 200") {
        return None;
    }
    docker_details(body)
}

fn docker_details(body: &[u8]) -> Option<Details> {
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    Some(Details {
        name: text(&json, "/Name").trim_start_matches('/').to_owned(),
        image: text(&json, "/Config/Image"),
        labels: labels_of(json.get("Config").and_then(|c| c.get("Labels"))),
    })
}

/// Podman's state: the container's configuration in its database, rootful or in the owner's home.
fn podman(id: &str, owner: Option<u32>) -> Option<Details> {
    let storage = match owner {
        None => PathBuf::from("/var/lib/containers/storage"),
        Some(uid) => crate::process::home_of(uid)
            .map(|home| Path::new(&home).join(".local/share/containers/storage"))?,
    };
    let database = storage.join("db.sql");
    let connection = rusqlite::Connection::open_with_flags(
        &database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .inspect_err(|error| debug!(%error, path = %database.display(), "opening Podman's database"))
    .ok()?;
    connection.busy_timeout(TIMEOUT).ok()?;
    // The JSON is kept as a BLOB.
    let config: Vec<u8> = connection
        .query_row(
            "SELECT JSON FROM ContainerConfig WHERE ID = ?1",
            [id],
            |row| row.get(0),
        )
        .inspect_err(|error| debug!(%error, "reading a container from Podman's database"))
        .ok()?;
    podman_details(std::str::from_utf8(&config).ok()?)
}

fn podman_details(config: &str) -> Option<Details> {
    let json: serde_json::Value = serde_json::from_str(config).ok()?;
    Some(Details {
        name: text(&json, "/name"),
        image: text(&json, "/rootfsImageName"),
        labels: labels_of(json.get("labels")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0133794d05ab40d47d94868c4fb19a4d610f6c97e3ee0c5ee5fcf8aa21c03ea9";

    #[test]
    fn a_process_that_ended_doesnt_leave_its_container_unnamed() {
        let contexts = Contexts::default();
        assert!(contexts.container_of(0, 7, || None).is_none());
        let id = "a".repeat(64);
        let found = contexts.container_of(0, 7, || Some(format!("0::/crio-{id}.scope\n")));
        assert_eq!(found.map(|f| f.container.id.clone()), Some(id));
        // Remembered from then on.
        assert!(contexts.container_of(0, 7, || None).is_some());
    }

    #[test]
    fn a_container_its_runtime_said_nothing_of_is_looked_up_again() {
        let contexts = Contexts::default();
        let count = std::cell::Cell::new(0);
        // No runtime knows this one.
        let read = || {
            count.set(count.get() + 1);
            Some(format!("0::/docker-{}.scope\n", "a".repeat(64)))
        };
        let nameless = |found: Option<Arc<Identified>>| found.is_some_and(|f| !is_described(&f));
        assert!(nameless(contexts.container_of(0, 7, read)));
        assert!(nameless(contexts.container_of(0, 7, read)));
        assert_eq!(count.get(), 1, "not with each connection");
        if let Some(known) = contexts.containers.lock().unwrap().get_mut(&7) {
            known.again = Some(Instant::now());
        }
        assert!(nameless(contexts.container_of(0, 7, || None)));
        assert!(nameless(contexts.container_of(0, 7, read)));
        assert_eq!(count.get(), 2);
    }

    #[test]
    fn cgroups_name_their_containers() {
        assert_eq!(
            named(&format!("/system.slice/docker-{ID}.scope")),
            Some(Named {
                runtime: "docker",
                id: ID.to_owned(),
                owner: None
            })
        );
        assert_eq!(
            named(&format!(
                "/user.slice/user-1001.slice/user@1001.service/user.slice/libpod-{ID}.scope/container"
            )),
            Some(Named {
                runtime: "podman",
                id: ID.to_owned(),
                owner: Some(1001)
            })
        );
        assert_eq!(
            named("/machine.slice/systemd-nspawn@build.service/payload").map(|n| n.id),
            Some("build".to_owned())
        );
        assert_eq!(named("/user.slice/user-1000.slice/session-2.scope"), None);
        assert_eq!(named("/system.slice/docker-notanid.scope"), None);
    }

    #[test]
    fn machined_ids_read_as_uuids() {
        let bytes: Vec<u8> = (1..=16).collect();
        assert_eq!(uuid_text(&bytes), "01020304-0506-0708-090a-0b0c0d0e0f10");
        assert_eq!(uuid_text(&[0; 16]), "");
        assert_eq!(uuid_text(&[1, 2]), "");
    }

    #[test]
    fn vms_are_named_by_their_command_line() {
        let args = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        let vm = vm_from_command_line(
            &args(
                "/usr/bin/qemu-system-x86_64 -name guest=web,debug-threads=on -uuid 4f6e-11 -m 2048",
            ),
            "/usr/bin/qemu-system-x86_64",
        );
        assert_eq!(
            (vm.hypervisor.as_str(), vm.name.as_str(), vm.uuid.as_str()),
            ("qemu", "web", "4f6e-11")
        );
        assert_eq!(
            vm_from_command_line(&args("/usr/bin/qemu-system-aarch64 -name db"), "").name,
            "db"
        );
    }

    #[test]
    fn helpers_name_the_namespace_they_serve() {
        let args = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(
            namespace_argument(&args(
                "/usr/bin/pasta --config-net --dns-forward 169.254.1.1 -t none --quiet --netns /run/user/1001/netns/netns-6770"
            )),
            Some(Target::Path("/run/user/1001/netns/netns-6770".to_owned()))
        );
        assert_eq!(
            namespace_argument(&args(
                "/usr/bin/slirp4netns --disable-host-loopback --mtu=65520 -c -e 3 -r 4 4242 tap0"
            )),
            Some(Target::Pid(4242))
        );
        assert_eq!(
            namespace_argument(&args(
                "/usr/bin/slirp4netns --netns-type=path /run/user/1001/netns/n tap0"
            )),
            Some(Target::Path("/run/user/1001/netns/n".to_owned()))
        );
        assert!(is_network_helper("/usr/bin/passt.avx2"));
        assert!(is_network_helper("/usr/bin/slirp4netns"));
        assert!(!is_network_helper("/usr/bin/curl"));
    }

    #[test]
    fn docker_says_the_name_image_and_compose_service() {
        let body = br#"{"Name":"/shop-web-1","Config":{"Image":"node:22","Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","tier":"front"}}}"#;
        let details = docker_details(body).unwrap();
        assert_eq!(details.name, "shop-web-1");
        assert_eq!(details.image, "node:22");
        assert_eq!(compose(&details.labels).as_deref(), Some("shop/web"));
        assert!(
            details
                .labels
                .contains(&("tier".to_owned(), "front".to_owned()))
        );
    }

    #[test]
    fn podman_says_the_name_and_image() {
        let details = podman_details(
            r#"{"name":"db","rootfsImageName":"docker.io/library/postgres:17","labels":{"a":"b"}}"#,
        )
        .unwrap();
        assert_eq!(details.name, "db");
        assert_eq!(details.image, "docker.io/library/postgres:17");
        assert_eq!(details.labels, vec![("a".to_owned(), "b".to_owned())]);
    }
}
