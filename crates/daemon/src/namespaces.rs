//! Network namespaces the daemon decides inside (plan §5.10).
//!
//! - **Rootless containers'**: their connections reach the host through a user-mode helper (pasta, slirp4netns),
//!   which makes them itself, so from the host only the container is known, not its program. A namespace is managed
//!   from the first connection of its helper the host sees (that one is decided as the container's), for as long as
//!   the container's process runs: a pidfd says when it ends.
//! - **Named ones** (`ip netns`, a WireGuard namespace): nothing in them passes the host's tables at all. Every
//!   namespace mounted under `/run/netns` is managed, from its mount to its unmount; the mount table's change
//!   notifications say when either happens, so nothing is polled.
//!
//! Inside, the daemon installs its table and binds a queue, on a thread that entered the namespace, and decides
//! packets by the exact (namespace, flow) of the attribution programs, as on the host. A helper's connections for a
//! managed namespace are let through by the host's layer, which would otherwise decide them a second time with less
//! to go on. The namespace is let go when it ends (the daemon's sockets would otherwise keep it alive). Its table is
//! watched: something in there with `CAP_NET_ADMIN` deleting it gets it put back, and an alert. A queue that fails is set
//! up again, with an alert; meanwhile the host decides a container's connections, and a named namespace's pass.

use std::collections::HashMap;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use snitchhiker_netfilter::netlink::Writer;
use snitchhiker_netfilter::nftables::{Monitor, Table, encode_install};
use snitchhiker_netfilter::queue::{Queue, Verdict, VerdictWriter};
use tracing::{debug, error, info, warn};

use crate::contexts::Identified;
use crate::runtime::{Daemon, Shared};

/// Where named namespaces are mounted, as init sees it. The service has mounts of its own, and `ip netns` cuts the
/// directory's from those it was copied from: a namespace added later may never show there.
const NAMED: &str = "/proc/1/root/run/netns";

/// Init's mounts, which signal their changes.
const MOUNTS: &str = "/proc/1/mountinfo";

/// How long to wait between two tries, to set a namespace's queue up again or to see which namespaces there are.
const RETRY: Duration = Duration::from_secs(1);

/// The longest wait between two tries to set a namespace's queue up: it grows from [`RETRY`] with each that fails.
const RETRY_MOST: Duration = Duration::from_secs(10);

/// How long a queue has to last for losing it once more to be news.
const RECOVERED: Duration = Duration::from_secs(60);

/// How long a queue has to last to be told as working again.
const HELD: Duration = Duration::from_secs(10);

/// How a managed namespace is entered, and what says it ended.
enum Source {
    /// A container's process: entered through it, ended with it.
    Process(u32, Arc<Identified>),
    /// A named namespace: entered through its mount; ended when the manager drops the other end of this pipe.
    Named { path: PathBuf, ended: OwnedFd },
}

/// A managed namespace.
struct Entry {
    /// The daemon decides inside it now: its table and queue are in place.
    ready: bool,
    /// For a named namespace: its name, the key its connections' history rows carry (as a container's identity,
    /// with the runtime `netns`), and the end of the pipe that ends its thread when dropped.
    named: Option<(Arc<str>, Arc<str>, OwnedFd)>,
}

/// The namespaces managed, by inode; and where requests to manage one go.
#[derive(Default)]
pub struct Namespaces {
    managed: Mutex<HashMap<u64, Entry>>,
    requests: Mutex<Option<Sender<(Source, u64)>>>,
    /// Has the watch of named ones look again (an eventfd: asking takes no file descriptor, which may be what is short).
    look: OnceLock<OwnedFd>,
}

impl Namespaces {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Entry>> {
        self.managed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the daemon decides inside the namespace `inode` now.
    pub fn is_managed(&self, inode: u64) -> bool {
        self.lock().get(&inode).is_some_and(|e| e.ready)
    }

    /// The name of the named namespace `inode`, and its history key.
    pub fn named(&self, inode: u64) -> Option<(Arc<str>, Arc<str>)> {
        self.lock().get(&inode).and_then(|e| {
            e.named
                .as_ref()
                .map(|(name, key, _)| (Arc::clone(name), Arc::clone(key)))
        })
    }

    fn set_ready(&self, inode: u64, ready: bool) {
        if let Some(entry) = self.lock().get_mut(&inode) {
            entry.ready = ready;
        }
    }

    fn send(&self, source: Source, inode: u64) {
        if let Some(requests) = self
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let _ = requests.send((source, inode));
        }
    }

    /// Asks for the network namespace `inode` of process `pid` (of `container`) to be decided inside, until the
    /// process ends; from the packet path, so the work is the manager thread's. Nothing happens if it is managed.
    pub fn request(&self, pid: u32, inode: u64, container: &Arc<Identified>) {
        {
            let mut managed = self.lock();
            if managed.contains_key(&inode) {
                return;
            }
            managed.insert(
                inode,
                Entry {
                    ready: false,
                    named: None,
                },
            );
        }
        self.send(Source::Process(pid, Arc::clone(container)), inode);
    }

    /// Starts the manager thread, which starts a thread for each namespace to manage, and the watch of named ones.
    pub fn spawn(daemon: &Arc<Daemon>) -> std::io::Result<()> {
        let (sender, receiver) = channel::<(Source, u64)>();
        *daemon
            .shared
            .namespaces
            .requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sender);
        let look = rustix::event::eventfd(
            0,
            rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK,
        )?;
        let _ = daemon.shared.namespaces.look.set(look);
        {
            let daemon = Arc::clone(daemon);
            thread::Builder::new()
                .name("netns-manager".to_owned())
                .spawn(move || {
                    for (source, inode) in receiver {
                        let for_thread = Arc::clone(&daemon);
                        let spawned = thread::Builder::new().name(format!("netns-{inode}")).spawn(
                            move || {
                                let ended = run(&for_thread, source, inode);
                                let namespaces = &for_thread.shared.namespaces;
                                namespaces.forget(inode);
                                match ended {
                                    // It may have got a name since, passed over as it was still managed. Not looked
                                    // for here: this thread keeps the namespace alive.
                                    Ok(()) => namespaces.look_again(),
                                    Err(error) => {
                                        warn!(%error, inode, "deciding inside a namespace");
                                    }
                                }
                            },
                        );
                        if let Err(error) = spawned {
                            warn!(%error, "starting a namespace's thread; trying again");
                            daemon.shared.namespaces.forget(inode);
                            // A container's is asked for again with its next connection, which the host decides.
                            thread::sleep(RETRY);
                            daemon.shared.namespaces.look_again();
                        }
                    }
                })?;
        }
        let daemon = Arc::clone(daemon);
        thread::Builder::new()
            .name("netns-named".to_owned())
            .spawn(move || {
                if let Err(error) = watch_named(&daemon.shared.namespaces) {
                    warn!(%error, "watching named network namespaces");
                }
            })?;
        Ok(())
    }

    fn forget(&self, inode: u64) {
        self.lock().remove(&inode);
    }

    /// Has the watch look which named namespaces there are.
    fn look_again(&self) {
        if let Some(look) = self.look.get() {
            // Fails only when it is asked for already, more often than anyone counts.
            let _ = rustix::io::write(look, &1_u64.to_ne_bytes());
        }
    }

    /// Manages the named namespaces mounted now, and lets go of those unmounted. Fails without letting go of any if it
    /// can't tell which are mounted.
    fn sync_named(&self) -> std::io::Result<()> {
        let mounted = named_namespaces()?;
        let mut managed = self.lock();
        // Unmounted: dropping the pipe's end ends the namespace's thread, which forgets it. By inode: a name may have
        // gone to another namespace since, and a namespace have another name left.
        for (inode, entry) in managed.iter_mut() {
            let Some((name, key, _)) = &mut entry.named else {
                continue;
            };
            let mut names = mounted.iter().filter(|(_, _, i)| i == inode).peekable();
            let Some((other, _, _)) = names.peek() else {
                entry.named = None;
                continue;
            };
            if !names.any(|(n, _, _)| **n == **name) {
                (*name, *key) = (Arc::from(other.as_str()), key_of(other));
            }
        }
        let mut new = Vec::new();
        let mut result = Ok(());
        for (name, path, inode) in mounted {
            if managed.contains_key(&inode) {
                continue;
            }
            let (ended, end) = match rustix::pipe::pipe() {
                Ok(pipe) => pipe,
                Err(error) => {
                    result = Err(error.into());
                    break;
                }
            };
            managed.insert(
                inode,
                Entry {
                    ready: false,
                    named: Some((Arc::from(name.as_str()), key_of(&name), end)),
                },
            );
            new.push((Source::Named { path, ended }, inode));
        }
        drop(managed);
        for (source, inode) in new {
            self.send(source, inode);
        }
        result
    }
}

/// The key the history rows of the namespace `name`'s connections carry.
fn key_of(name: &str) -> Arc<str> {
    let container = snitchhiker_core::context::Container {
        runtime: "netns".to_owned(),
        name: name.to_owned(),
        ..Default::default()
    };
    Arc::from(container.key())
}

/// The named namespaces mounted under [`NAMED`]: their names, paths and inodes. A name for the daemon's own namespace
/// is left out: it is decided already.
fn named_namespaces() -> std::io::Result<Vec<(String, PathBuf, u64)>> {
    let own = std::fs::metadata("/proc/self/ns/net")?;
    let entries = match std::fs::read_dir(NAMED) {
        // Made with the first of them.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let meta = match std::fs::metadata(entry.path()) {
            Ok(meta) => meta,
            Err(error) if is_shortage(&error) => return Err(error),
            // Deleted since, or something else that doesn't lead anywhere: no reason to miss the others.
            Err(_) => continue,
        };
        // Before its mount (or after), the file is an ordinary empty one.
        if meta.dev() == own.dev() && meta.ino() != own.ino() {
            found.push((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
                meta.ino(),
            ));
        }
    }
    Ok(found)
}

/// Follows mounts and unmounts under [`NAMED`], and looks again when asked to. The only one to look: when it can't tell
/// which namespaces are mounted, it tries again until it can, as nothing else would before the next mount.
fn watch_named(namespaces: &Namespaces) -> std::io::Result<()> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    let mountinfo = std::fs::File::open(MOUNTS)?;
    let look = namespaces
        .look
        .get()
        .ok_or_else(|| std::io::Error::other("nothing to be asked through"))?;
    let mut failed = false;
    loop {
        if let Err(error) = namespaces.sync_named() {
            if !failed {
                warn!(%error, "looking for named network namespaces; trying again");
            }
            failed = true;
        } else {
            failed = false;
        }
        let wait = if failed {
            PollTimeout::try_from(RETRY).unwrap_or(PollTimeout::MAX)
        } else {
            PollTimeout::NONE
        };
        let mut fds = [
            PollFd::new(mountinfo.as_fd(), PollFlags::POLLPRI),
            PollFd::new(look.as_fd(), PollFlags::POLLIN),
        ];
        poll(&mut fds, wait).map_err(std::io::Error::from)?;
        // Both are acknowledged before looking: what changes from here on is told again.
        let _ = rustix::io::read(look, &mut [0_u8; 8]);
        // The mounts' change is by reading the file again from its start.
        let mut file = &mountinfo;
        let _ = std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(0));
        let _ = std::io::Read::read_to_end(&mut file, &mut Vec::new());
    }
}

/// The table inside a managed namespace: the host's, with one queue and no forwarding.
fn table(shared: &Shared) -> Table {
    Table {
        queue: shared.config.queue,
        queues: 1,
        // With nothing bound to the queue (the daemon killed outright), packets pass, whatever `fail` says: the
        // service's cleanup after a crash can't reach into the namespaces to remove these tables.
        bypass: true,
        ..Table::default()
    }
}

fn install(table: &Table) -> std::io::Result<()> {
    let mut socket = snitchhiker_netfilter::netlink::Socket::open()?;
    let mut writer = Writer::new();
    let batch = encode_install(&mut writer, table, 1);
    socket.transact(&writer, batch.first, batch.last)
}

/// What deciding inside a namespace takes: the announcements of its tables, its queue, and what answers for prompts.
type Inside = (Monitor, Queue, VerdictWriter);

/// Puts the queue and the table in place in this thread's network namespace.
fn set_up(table: &Table) -> std::io::Result<Inside> {
    let monitor = Monitor::open()?;
    // The queue before the table: one another program holds leaves nothing in place.
    let queue = Queue::bind(table.queue)?;
    let writer = queue.verdict_writer()?;
    install(table)?;
    Ok((monitor, queue, writer))
}

/// The wait after one of `pause`, when that try failed too.
fn longer(pause: Duration) -> Duration {
    (pause * 2).min(RETRY_MOST)
}

/// The wait before a queue that worked for `lasted` is set up again, where a failed try would be followed by one of
/// `pause`, and what a failed try is followed by from then on.
fn pauses_after(lasted: Duration, pause: Duration) -> (Duration, Duration) {
    if lasted >= HELD {
        (Duration::ZERO, RETRY)
    } else if lasted >= RETRY {
        (Duration::ZERO, pause)
    } else {
        // As good as a try that failed.
        (pause, longer(pause))
    }
}

/// Waits for `pause`; whether the namespace ended meanwhile.
fn ended_meanwhile(ended: &OwnedFd, pause: Duration) -> bool {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    let wait = PollTimeout::try_from(pause).unwrap_or(PollTimeout::MAX);
    poll(&mut [PollFd::new(ended.as_fd(), PollFlags::POLLIN)], wait).map_or_else(
        |_| {
            // Never a reason to give the namespace up, nor to try again without a pause.
            thread::sleep(pause);
            false
        },
        |ready| ready > 0,
    )
}

/// Moves this thread (only: the daemon's others stay where they are) into the network namespace `inode`, found at
/// `path`.
fn enter(path: &Path, inode: u64, host: u32) -> std::io::Result<()> {
    let namespace = std::fs::File::open(path)?;
    // The process or the mount may be another's by now. In the daemon's own namespace, the table installed next would
    // replace the daemon's.
    let opened = namespace.metadata()?.ino();
    if opened != inode || opened == u64::from(host) {
        return Err(std::io::Error::other(
            "another network namespace took its place",
        ));
    }
    rustix::thread::move_into_link_name_space(
        namespace.as_fd(),
        Some(rustix::thread::LinkNameSpaceType::Network),
    )?;
    Ok(())
}

/// Whether `error` is the daemon or the system running out of something, which says nothing about what was asked for.
fn is_shortage(error: &std::io::Error) -> bool {
    use nix::libc::{EMFILE, ENFILE, ENOBUFS, ENOMEM};
    matches!(
        error.raw_os_error(),
        Some(EMFILE | ENFILE | ENOBUFS | ENOMEM)
    )
}

/// The namespace's thread, until the namespace ends. A queue that can't be set up, or is lost on the way, is tried
/// again for as long as it takes: with nothing bound to it, the table lets the namespace's traffic pass.
fn run(daemon: &Arc<Daemon>, source: Source, inode: u64) -> std::io::Result<()> {
    let shared = &daemon.shared;
    let (path, ended, container) = match source {
        Source::Process(pid, container) => {
            let pidfd = rustix::process::pidfd_open(
                rustix::process::Pid::from_raw(i32::try_from(pid).unwrap_or(-1))
                    .ok_or_else(|| std::io::Error::other("no such process"))?,
                rustix::process::PidfdFlags::empty(),
            )?;
            let path = PathBuf::from(format!("/proc/{pid}/ns/net"));
            (path, pidfd, Some(container))
        }
        Source::Named { path, ended } => (path, ended, None),
    };
    let netns = u32::try_from(inode).unwrap_or(0);
    let table = table(shared);
    let mut entered = false;
    let mut news = News {
        daemon,
        inode,
        container,
        told: Told::default(),
    };
    // What the queue failed with, and how long it had worked.
    let mut lost: Option<(std::io::Error, Duration)> = None;
    let mut pause = RETRY;
    loop {
        let mut first = true;
        let (mut monitor, mut queue, writer) = loop {
            let tried = if entered {
                set_up(&table)
            } else {
                enter(&path, inode, shared.netns).and_then(|()| {
                    entered = true;
                    set_up(&table)
                })
            };
            if let Err(error) = &tried
                && !entered
                && !is_shortage(error)
            {
                // It is gone, or no longer what was asked for.
                return tried.map(drop);
            }
            if first {
                news.failed(lost.as_ref(), tried.as_ref().err());
            }
            first = false;
            match tried {
                Ok(inside) => break inside,
                Err(error) => {
                    debug!(%error, inode, "setting up the queue in a network namespace");
                    if ended_meanwhile(&ended, pause) {
                        return Ok(());
                    }
                    pause = longer(pause);
                }
            }
        };
        let writer = shared.broker.add_writer(writer);
        shared.namespaces.set_ready(inode, true);
        info!(inode, name = ?shared.namespaces.named(inode).map(|n| n.0), "deciding inside a network namespace");
        let since = Instant::now();
        let served = serve(
            daemon,
            &mut queue,
            &mut monitor,
            &table,
            &ended,
            (writer, netns),
            &mut news,
        );
        // Until it is ready again, a helper's connections for the namespace are decided on the host.
        shared.namespaces.set_ready(inode, false);
        shared.broker.remove_writer(writer);
        let Err(error) = served else {
            debug!(inode, "a network namespace is let go");
            return Ok(());
        };
        error!(%error, inode, "the queue in a network namespace failed: setting it up again");
        // Unbound first: the new one takes its number.
        drop((monitor, queue));
        let lasted = since.elapsed();
        let wait;
        (wait, pause) = pauses_after(lasted, pause);
        if ended_meanwhile(&ended, wait) {
            return Ok(());
        }
        lost = Some((error, lasted));
    }
}

/// What was told last about the queue in a namespace.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// Nothing, or nothing that matters any longer.
    #[default]
    Nothing,
    /// That it works, after a failure.
    Works,
    /// That it doesn't.
    Down,
}

impl Told {
    /// The queue failed after working for `lasted`, and is set up again already (`repaired`) or isn't; whether to tell.
    /// One that keeps failing is told once, not each time, but never left told as working while it doesn't.
    fn failed(&mut self, lasted: Duration, repaired: bool) -> bool {
        if lasted >= RECOVERED {
            *self = Self::Nothing;
        }
        let now = if repaired { Self::Works } else { Self::Down };
        let tell = *self == Self::Nothing || (*self == Self::Works && now == Self::Down);
        if tell {
            *self = now;
        }
        tell
    }

    /// The queue has worked for [`HELD`]; whether to tell.
    fn held(&mut self) -> bool {
        let tell = *self == Self::Down;
        if tell {
            *self = Self::Works;
        }
        tell
    }
}

/// Tells about the queue in one namespace, through alerts.
struct News<'a> {
    daemon: &'a Daemon,
    inode: u64,
    /// For a container's namespace: the container.
    container: Option<Arc<Identified>>,
    told: Told,
}

impl News<'_> {
    /// The namespace, as people know it.
    fn whose(&self) -> String {
        if let Some(found) = &self.container {
            let container = &found.container;
            let name = if container.name.is_empty() {
                container.id.chars().take(12).collect()
            } else {
                container.label()
            };
            return format!("{} container {name}", container.runtime);
        }
        self.daemon
            .shared
            .namespaces
            .named(self.inode)
            .map_or_else(|| self.inode.to_string(), |(name, _)| name.to_string())
    }

    /// The queue was tried to be set up, `lost` (with what, after how long) or for the first time, and that failed
    /// with `again` or worked.
    fn failed(
        &mut self,
        lost: Option<&(std::io::Error, Duration)>,
        again: Option<&std::io::Error>,
    ) {
        let what = match (lost, again) {
            (None, None) => return,
            (None, Some(error)) => format!("Its queue can't be set up: {error}."),
            (Some((error, _)), None) => format!("Its queue failed ({error}) and was set up again."),
            (Some((error, _)), Some(again)) => {
                format!("Its queue failed ({error}), and setting it up again fails too: {again}.")
            }
        };
        let lasted = lost.map_or(Duration::ZERO, |(_, lasted)| *lasted);
        if !self.told.failed(lasted, again.is_none()) {
            return;
        }
        // What the host sees of a container's connections, it decides; of a named namespace's, it sees nothing.
        let on_host = self.container.is_some();
        let meanwhile = match (again.is_some(), on_host) {
            (false, false) => "Connections made in between weren't decided.",
            (false, true) => {
                "Connections made in between were decided on the host, where their program isn't known."
            }
            (true, false) => {
                "Connections in there aren't decided until it succeeds; it is tried at least every ten seconds."
            }
            (true, true) => {
                "Until it succeeds, its connections are decided on the host, where their program isn't known: only rules \
                 on the container hold. It is tried at least every ten seconds."
            }
        };
        self.raise(
            "queue_lost",
            if again.is_some() {
                "fails"
            } else {
                "was interrupted"
            },
            format!("{what} {meanwhile}"),
        );
    }

    /// The queue has worked for [`HELD`].
    fn held(&mut self) {
        if self.told.held() {
            self.raise(
                "queue_back",
                "works",
                "Its queue is set up, and its connections are decided in there.".to_owned(),
            );
        }
    }

    fn raise(&self, kind: &'static str, how: &str, body: String) {
        self.daemon.raise(&crate::alerts::NewAlert {
            kind,
            title: format!(
                "Deciding inside the network namespace of {} {how}",
                self.whose()
            ),
            body,
            rule: None,
        });
    }
}

/// The time left until `at`, for a poll: none is no limit.
fn until(at: Option<Instant>) -> nix::poll::PollTimeout {
    at.map_or(nix::poll::PollTimeout::NONE, |at| {
        let left = at.saturating_duration_since(Instant::now()).as_millis();
        // A millisecond more: never woken just before it.
        nix::poll::PollTimeout::from(u16::try_from(left + 1).unwrap_or(u16::MAX))
    })
}

fn serve(
    daemon: &Daemon,
    queue: &mut Queue,
    monitor: &mut Monitor,
    table: &Table,
    ended: &OwnedFd,
    (writer, netns): (usize, u32),
    news: &mut News<'_>,
) -> std::io::Result<()> {
    use nix::poll::{PollFd, PollFlags, poll};
    let shared = &daemon.shared;
    let mut processes = crate::process::ProcessCache::new(shared.host);
    let mut senders = crate::forward::Senders::default();
    let mut verdicts: Vec<(u32, Verdict)> = Vec::with_capacity(64);
    // The deletions still to be announced that are the daemon's own: each install starts with one.
    let mut own: usize = 1;
    // When to try again to put the table back, after a failure.
    let mut again: Option<Instant> = None;
    // When to tell that the queue works, after telling that it doesn't.
    let mut held = (news.told == Told::Down).then(|| Instant::now() + HELD);
    loop {
        let (packets, tampered, ended) = {
            let wait = until(again.into_iter().chain(held).min());
            let mut fds = [
                PollFd::new(queue.as_fd(), PollFlags::POLLIN),
                PollFd::new(monitor.as_fd(), PollFlags::POLLIN),
                PollFd::new(ended.as_fd(), PollFlags::POLLIN),
            ];
            poll(&mut fds, wait).map_err(std::io::Error::from)?;
            let ready = |fd: &PollFd<'_>| fd.revents().is_some_and(|r| !r.is_empty());
            (ready(&fds[0]), ready(&fds[1]), ready(&fds[2]))
        };
        if ended {
            return Ok(());
        }
        if held.is_some_and(|at| Instant::now() >= at) {
            held = None;
            news.held();
        }
        // Counted rather than the table looked for: one of the same name could have replaced it.
        let removed = if !tampered {
            again
                .is_some_and(|at| Instant::now() >= at)
                .then_some(false)
        } else if let Some(deletions) = monitor.deletions(&[&table.name])? {
            let others = deletions > own;
            own = own.saturating_sub(deletions);
            others.then_some(true)
        } else {
            // One of the announcements lost may have been a deletion: the table is installed again whatever is there.
            own = 0;
            Some(
                crate::runtime::table_missing(&table.name).unwrap_or_else(|error| {
                    warn!(%error, netns, "looking for the table in a network namespace");
                    false
                }),
            )
        };
        if let Some(missing) = removed {
            let put_back = install(table);
            if put_back.is_ok() {
                own = own.saturating_add(1);
            }
            let first = again.is_none();
            again = put_back
                .is_err()
                .then(|| Instant::now() + Duration::from_secs(1));
            if missing {
                daemon.raise(&crate::alerts::NewAlert {
                    kind: "table_removed",
                    title: "Something in a container removed the daemon's nftables table there"
                        .to_owned(),
                    body: match &put_back {
                        Ok(()) => {
                            "It was put back. A process in the container holds CAP_NET_ADMIN."
                                .to_owned()
                        }
                        Err(error) => format!("Putting it back failed: {error}"),
                    },
                    rule: None,
                });
            } else if let Err(error) = &put_back
                && first
            {
                warn!(%error, netns, "installing the table again in a network namespace");
            }
        }
        if !packets {
            continue;
        }
        verdicts.clear();
        for packet in queue.receive()? {
            let decided = crate::runtime::decide(
                shared,
                &mut processes,
                &mut senders,
                &packet,
                (writer, netns),
                None,
            );
            if let Some(verdict) = decided.verdict {
                verdicts.push((packet.id, verdict));
            }
        }
        for &(id, verdict) in &verdicts {
            queue.verdict(id, verdict)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_secs(1);

    #[test]
    fn the_wait_between_two_tries_grows_up_to_a_limit() {
        let waits = std::iter::successors(Some(RETRY), |pause| Some(longer(*pause)));
        let seconds: Vec<u64> = waits.take(6).map(|pause| pause.as_secs()).collect();
        assert_eq!(seconds, [1, 2, 4, 8, 10, 10]);
    }

    #[test]
    fn a_queue_that_fails_as_soon_as_it_is_set_up_is_tried_less_and_less_often() {
        let mut pause = RETRY;
        let mut waits = Vec::new();
        for lasted in [0, 0, 0, 5, 0, 0, 10, 0].map(Duration::from_secs) {
            let wait;
            (wait, pause) = pauses_after(lasted, pause);
            waits.push(wait.as_secs());
        }
        assert_eq!(waits, [1, 2, 4, 0, 8, 10, 0, 1]);
    }

    #[test]
    fn a_queue_that_keeps_failing_is_told_once() {
        for repaired in [true, false] {
            let mut told = Told::default();
            assert!(told.failed(Duration::ZERO, repaired));
            for _ in 0..100 {
                assert!(!told.failed(SOON, repaired));
            }
            // After it worked for long, failing is news again.
            assert!(told.failed(RECOVERED, repaired));
        }
    }

    #[test]
    fn a_queue_told_as_working_is_told_when_it_doesnt() {
        let mut told = Told::default();
        assert!(told.failed(RECOVERED, true));
        assert!(told.failed(SOON, false));
        assert!(!told.failed(SOON, false));
        // Set up again at once, but not known to last.
        assert!(!told.failed(SOON, true));
        assert_eq!(told, Told::Down);
    }

    #[test]
    fn a_queue_told_as_failing_is_told_once_when_it_works() {
        let mut told = Told::default();
        assert!(!told.held(), "nothing was told");
        assert!(told.failed(Duration::ZERO, true));
        assert!(!told.held(), "told as working already");
        assert!(told.failed(SOON, false));
        assert!(told.held());
        assert!(!told.held());
        assert!(!told.failed(HELD, true), "it works, as was told");
        assert!(told.failed(HELD, false));
    }
}
