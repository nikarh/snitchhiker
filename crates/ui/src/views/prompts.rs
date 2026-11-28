//! What the prompt window and the other views share about prompts: when answer buttons arm ([`Focus`]), so a key or
//! click meant for another window can't answer a prompt that just appeared, and how a prompt reads in one line.

use std::time::{Duration, Instant};

use gpui::Window;
use snitchhiker_proto::v1;

use crate::views::events::protocol;

/// How long a new prompt's buttons stay disarmed, and the window must have been active before they arm.
pub const ARM_AFTER: Duration = Duration::from_millis(800);

/// Since when the window is active, for arming answer buttons: they arm [`ARM_AFTER`] after both the prompt appeared
/// and the window became active, and only while it is. A click or key meant for another window, or a window raised
/// over a waiting prompt, can't answer it.
#[derive(Debug, Default)]
pub struct Focus {
    since: Option<Instant>,
}

impl Focus {
    /// Notes whether the window is active now (at each render).
    pub fn update(&mut self, window: &Window) {
        if window.is_window_active() {
            self.since.get_or_insert_with(Instant::now);
        } else {
            self.since = None;
        }
    }

    /// Whether the buttons of something shown at `shown` are armed; when they will arm, draws again until then.
    pub fn armed(&self, shown: Instant, window: &mut Window) -> bool {
        let Some(since) = self.since else {
            // Inactive: drawn again when the window is activated.
            return false;
        };
        let armed = since.elapsed() >= ARM_AFTER && shown.elapsed() >= ARM_AFTER;
        if !armed {
            window.request_animation_frame();
        }
        armed
    }
}

/// One line of who wants to connect where, and one of the details (the program's path, the user, how many wait):
/// for the prompt's card and the sign above the other pages.
#[must_use]
pub fn summary(prompt: &v1::Prompt) -> (String, String) {
    let destination = prompt.hosts.first().cloned().unwrap_or_else(|| {
        snitchhiker_proto::convert::address_from(&prompt.address)
            .map_or_else(String::new, |a| a.to_string())
    });
    let user = if prompt.user.is_empty() {
        format!("uid {}", prompt.uid)
    } else {
        prompt.user.clone()
    };
    let name = if prompt.exe.is_empty() {
        "An unknown program"
    } else if !prompt.name.is_empty() {
        &prompt.name
    } else {
        prompt.exe.rsplit('/').next().unwrap_or(&prompt.exe)
    };
    let what = format!(
        "{name} wants {destination} port {} ({})",
        prompt.port,
        protocol(u8::try_from(prompt.protocol).unwrap_or(0))
    );
    let detail = format!(
        "{} · {user} · {} waiting",
        program_name(prompt),
        prompt.waiting
    );
    (what, detail)
}

/// The prompt's program, or what to say when it isn't known: a socket older than the daemon, or a process gone
/// before it was seen.
fn program_name(prompt: &v1::Prompt) -> String {
    if prompt.exe.is_empty() {
        "An unknown program".to_owned()
    } else {
        prompt.exe.clone()
    }
}
