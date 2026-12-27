//! Keeps one app per session bus. When the app is started again (from the desktop's menu, while it runs without its
//! window), the new process asks the running app to show its window, then ends.

use std::time::Duration;

use zbus::names::OwnedUniqueName;

use crate::activation::Token;

const NAME: &str = "io.github.nikarh.Snitchhiker";
const PATH: &str = "/io/github/nikarh/Snitchhiker";

/// How long the running app has to open its window. After that the new process starts anyway, so an app that hangs
/// doesn't keep another from starting.
const PATIENCE: Duration = Duration::from_secs(3);

/// The app was started again: its window is to be shown.
pub struct Show {
    /// What the launcher gave the new process, for the window to be raised.
    pub token: Option<Token>,
    /// To be told whether the window opened.
    pub opened: async_channel::Sender<bool>,
}

struct Running {
    shows: async_channel::Sender<Show>,
}

#[zbus::interface(name = "io.github.nikarh.Snitchhiker")]
impl Running {
    /// Shows the window, raised with the activation token of the new process (empty: it has none). Returns whether the
    /// window is open.
    async fn show(&self, token: String) -> bool {
        let (opened, answer) = async_channel::bounded(1);
        let show = Show {
            token: Token::new(token),
            opened,
        };
        self.shows.send(show).await.is_ok() && answer.recv().await.unwrap_or(false)
    }
}

#[zbus::proxy(
    interface = "io.github.nikarh.Snitchhiker",
    default_path = "/io/github/nikarh/Snitchhiker"
)]
trait Other {
    fn show(&self, token: &str) -> zbus::Result<bool>;
}

pub struct Instance {
    /// Yields a request each time the app is started again.
    pub shows: async_channel::Receiver<Show>,
    /// Holds the name for as long as the app runs. None without a session bus.
    _connection: Option<zbus::Connection>,
}

/// Becomes the session's app. Returns None when another one already runs and has shown its window, for which it is
/// handed this process's activation token.
pub fn claim(token: Option<&Token>) -> Option<Instance> {
    let (sender, shows) = async_channel::unbounded();
    zbus::block_on(async {
        let connection = zbus::connection::Builder::session()
            .serve_at(PATH, Running { shows: sender })
            .method_timeout(PATIENCE)
            .build()
            .await
            .ok();
        if let Some(connection) = &connection {
            let claimed = connection
                .request_name_with_flags(NAME, zbus::fdo::RequestNameFlags::DO_NOT_QUEUE)
                .await;
            if matches!(claimed, Err(zbus::Error::NameTaken)) {
                if let Some(other) = other(connection).await
                    && shown_by(connection, other, token).await
                {
                    return None;
                }
                // The running app hangs, is ending or couldn't open its window, or another program has the name: this
                // app starts anyway, and takes the name once it is free.
                let _ = connection
                    .request_name_with_flags(NAME, zbus::fdo::RequestNameFlags::empty())
                    .await;
            }
        }
        Some(Instance {
            shows,
            _connection: connection,
        })
    })
}

/// The connection that holds the name, if it is the app's. Any program of the session could take the name and claim to
/// have shown the window: the app would then end, and prompts would go unanswered. So only a process with the same
/// effective group as this one (the client group) is taken for the app.
async fn other(connection: &zbus::Connection) -> Option<OwnedUniqueName> {
    let bus = zbus::fdo::DBusProxy::new(connection).await.ok()?;
    let owner = bus.get_name_owner(NAME.try_into().ok()?).await.ok()?;
    let pid = bus
        .get_connection_unix_process_id(owner.as_ref().into())
        .await
        .ok()?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    (effective_group(&status)? == nix::unistd::getegid().as_raw()).then_some(owner)
}

/// Asks the app on the connection `other` to show its window. Returns whether it did.
async fn shown_by(
    connection: &zbus::Connection,
    other: OwnedUniqueName,
    token: Option<&Token>,
) -> bool {
    match OtherProxy::builder(connection)
        .destination(other)
        .build()
        .await
    {
        Ok(other) => other
            .show(token.map_or("", Token::as_str))
            .await
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// The effective group in a process's `/proc/<pid>/status`.
fn effective_group(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Gid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_effective_group_is_the_second_one() {
        let status =
            "Name:\tsnitchhiker-ui\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t988\t988\t988\n";
        assert_eq!(effective_group(status), Some(988));
        assert_eq!(effective_group("Name:\tx\n"), None);
    }
}
