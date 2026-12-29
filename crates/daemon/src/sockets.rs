//! Following another service (systemd-resolved, Docker) through its socket, whether it runs yet or not. A socket that
//! isn't there, or that its stopped service left behind, is waited for by inotify, never polled.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::inotify;

/// A connection that lasted this long was served: when it ends, the service is tried again at once.
const SERVED: Duration = Duration::from_secs(10);
/// The longest pause between tries of a service that accepts connections and ends them at once.
const LONGEST: Duration = Duration::from_secs(10);
/// How often a socket that refuses is tried before it is taken for one its service left behind. A new one refuses for a
/// moment: its file is there before the service listens.
const REFUSED: u32 = 5;

/// Connects to `socket` and gives each connection to `serve`, which returns when it ends; then connects again, once the
/// service is back. Returns only when the socket can't be waited for.
pub fn follow(socket: &Path, mut serve: impl FnMut(UnixStream)) -> io::Error {
    // Tries in a row that weren't served.
    let mut tries = 0;
    loop {
        // Before connecting, so that a socket made right after that isn't missed.
        let watch = match Watch::new(socket) {
            Ok(watch) => watch,
            Err(error) => return error,
        };
        let pause = match UnixStream::connect(socket) {
            Ok(stream) => {
                let began = Instant::now();
                serve(stream);
                if began.elapsed() >= SERVED {
                    tries = 0;
                }
                Some(after_end(tries))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => after_refusal(tries),
        };
        tries = match watch.wait(pause) {
            Ok(true) => 0,
            Ok(false) => tries.saturating_add(1),
            Err(error) => return error,
        };
    }
}

/// How long to wait before connecting again to a service that ended the connection. Not for its socket to be made anew:
/// systemd keeps the sockets of services it starts on demand.
fn after_end(tries: u32) -> Duration {
    match tries {
        0 => Duration::ZERO,
        _ => Duration::from_secs(1 << (tries - 1).min(8)).min(LONGEST),
    }
}

/// How long to wait before trying a socket again that refused; `None`: until it is made anew.
fn after_refusal(tries: u32) -> Option<Duration> {
    (tries < REFUSED).then(|| Duration::from_millis(100 << tries))
}

/// The nearest existing directory above a socket, watched for the next step on the way to it: the socket, or a directory.
struct Watch {
    fd: OwnedFd,
    name: OsString,
}

impl Watch {
    fn new(socket: &Path) -> io::Result<Self> {
        let mut name = socket.file_name().unwrap_or_default();
        for directory in socket.ancestors().skip(1) {
            if directory.is_dir() {
                let fd = inotify::init(inotify::CreateFlags::CLOEXEC)?;
                inotify::add_watch(
                    &fd,
                    directory,
                    inotify::WatchFlags::CREATE | inotify::WatchFlags::MOVED_TO,
                )?;
                let name = name.to_owned();
                return Ok(Self { fd, name });
            }
            name = directory.file_name().unwrap_or_default();
        }
        Err(io::Error::other("no directory to watch"))
    }

    /// Waits until the next step is made (`true`), or for `pause` when there is one.
    fn wait(&self, pause: Option<Duration>) -> io::Result<bool> {
        let deadline = pause.map(|pause| Instant::now() + pause);
        let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
        let mut events = inotify::Reader::new(&self.fd, &mut buffer);
        loop {
            if events.is_buffer_empty() && !self.readable(deadline)? {
                return Ok(false);
            }
            let event = events.next()?;
            // The directory itself is gone, or events were lost: look again.
            let look = inotify::ReadFlags::IGNORED | inotify::ReadFlags::QUEUE_OVERFLOW;
            if event.events().intersects(look)
                || event
                    .file_name()
                    .is_some_and(|name| OsStr::from_bytes(name.to_bytes()) == self.name)
            {
                return Ok(true);
            }
        }
    }

    /// Waits for events until `deadline`, or for as long as it takes; whether there are any.
    fn readable(&self, deadline: Option<Instant>) -> io::Result<bool> {
        loop {
            let left = deadline.map(|deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                Timespec::try_from(left).unwrap_or_default()
            });
            match poll(&mut [PollFd::new(&self.fd, PollFlags::IN)], left.as_ref()) {
                Ok(ready) => return Ok(ready > 0),
                Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    use super::*;

    const SOON: Duration = Duration::from_secs(20);

    /// A directory of its own for a test, and the connections to a socket in it as they are followed.
    fn followed(name: &str, socket: &str) -> (std::path::PathBuf, mpsc::Receiver<()>) {
        let directory = std::env::temp_dir().join(format!("sockets-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let socket = directory.join(socket);
        let (connected, connections) = mpsc::channel();
        if name == "left" {
            // Its file stays when the listener is closed.
            drop(UnixListener::bind(&socket).unwrap());
        }
        let path = socket.clone();
        std::thread::spawn(move || {
            follow(&path, |_| {
                let _ = connected.send(());
            })
        });
        (socket, connections)
    }

    #[test]
    fn a_socket_left_behind_is_followed_once_it_is_made_anew() {
        let (socket, connections) = followed("left", "service");
        // Longer than it is tried for.
        let tried: Duration = (0..REFUSED).filter_map(after_refusal).sum();
        assert!(connections.recv_timeout(tried + SOON / 20).is_err());
        std::fs::remove_file(&socket).unwrap();
        let _listener = UnixListener::bind(&socket).unwrap();
        connections.recv_timeout(SOON).unwrap();
        std::fs::remove_dir_all(socket.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_socket_in_a_directory_made_later_is_followed() {
        let (socket, connections) = followed("later", "runtime/service");
        std::thread::sleep(Duration::from_millis(100));
        std::fs::create_dir(socket.parent().unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let _listener = UnixListener::bind(&socket).unwrap();
        connections.recv_timeout(SOON).unwrap();
        std::fs::remove_dir_all(socket.ancestors().nth(2).unwrap()).unwrap();
    }

    #[test]
    fn tries_get_rarer() {
        let ended: Vec<u64> = (0..7).map(|tries| after_end(tries).as_secs()).collect();
        assert_eq!(ended, [0, 1, 2, 4, 8, 10, 10]);
        assert_eq!(after_end(u32::MAX), LONGEST);
        assert_eq!(after_refusal(0), Some(Duration::from_millis(100)));
        assert_eq!(after_refusal(REFUSED), None);
    }
}
