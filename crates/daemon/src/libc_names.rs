//! Names programs resolve through libc's `getaddrinfo()`, from its uprobes (`snitchhiker_ebpf::Resolutions`): known
//! in the process before it can connect, whatever resolver is behind libc, so its connections are decided with their
//! names (systemd-resolved's monitor, the other source for programs that send no DNS packet, tells of an answer
//! alongside the program connecting). What a process resolved counts for its own connections only.
//!
//! Optional: without the uprobes (no BTF, another C library) the other sources remain.

use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tracing::{info, warn};

use crate::dns::{Answer, normalize};
use crate::runtime::{Shared, now_ms};

/// Starts following the resolutions, on a thread of its own; logs and returns when the uprobes can't be attached.
pub fn spawn(shared: Arc<Shared>) -> std::io::Result<()> {
    let mut resolutions = match snitchhiker_ebpf::Resolutions::load() {
        Ok(resolutions) => resolutions,
        Err(error) => {
            warn!(%error, "following getaddrinfo(): names programs resolve through libc come from DNS answers alone");
            return Ok(());
        }
    };
    info!("following the names programs resolve through getaddrinfo()");
    std::thread::Builder::new()
        .name("libc-names".to_owned())
        .spawn(move || {
            use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
            loop {
                let mut fds = [PollFd::new(resolutions.fd(), PollFlags::POLLIN)];
                if let Err(error) = poll(&mut fds, PollTimeout::NONE) {
                    if error == nix::errno::Errno::EINTR {
                        continue;
                    }
                    warn!(%error, "waiting for getaddrinfo() resolutions");
                    return;
                }
                let mut names = shared.names.write().unwrap_or_else(PoisonError::into_inner);
                let now = now_ms();
                resolutions.drain(|resolved| {
                    if let Some(answer) = answer(&resolved) {
                        names.learn_own(resolved.pid, &answer, now);
                    }
                });
            }
        })?;
    Ok(())
}

/// A resolution as an answer: none for an address written out (nothing was resolved).
fn answer(resolved: &snitchhiker_ebpf::Resolved) -> Option<Answer> {
    if resolved.name.parse::<IpAddr>().is_ok() || resolved.addresses.is_empty() {
        return None;
    }
    let name = normalize(&resolved.name);
    if name.is_empty() {
        return None;
    }
    Some(Answer {
        name: Arc::from(name),
        // getaddrinfo() says nothing of TTLs: the shortest time names are kept applies.
        addresses: resolved
            .addresses
            .iter()
            .map(|a| (*a, Duration::ZERO))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(name: &str) -> snitchhiker_ebpf::Resolved {
        snitchhiker_ebpf::Resolved {
            pid: 7,
            start_boottime: 0,
            name: name.to_owned(),
            addresses: vec!["203.0.113.9".parse().unwrap()],
        }
    }

    #[test]
    fn names_are_answers_and_addresses_written_out_are_not() {
        let found = answer(&resolved("API.Example.com.")).unwrap();
        assert_eq!(&*found.name, "api.example.com");
        assert!(answer(&resolved("203.0.113.9")).is_none());
        assert!(answer(&resolved("::1")).is_none());
    }
}
