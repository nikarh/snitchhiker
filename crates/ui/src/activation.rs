//! Raising a window after a click outside the app: on the tray, on a notification, or on the app's launcher.
//!
//! On Wayland a program can't raise its own windows. The program that was clicked asks the compositor for an activation
//! token (`xdg-activation-v1`) and hands it over, and the compositor raises the window it is submitted for, as far as
//! the user's settings allow. The tray hands it over with `ProvideXdgActivationToken`, a notification server with the
//! `ActivationToken` signal, a launcher in `XDG_ACTIVATION_TOKEN`.
//!
//! TODO: remove [`submit`], with its unsafe code and the dependencies on wayland-client, wayland-protocols and
//! raw-window-handle, once GPUI has a release that takes a token: `Window::activate_window_with_token`, in
//! <https://github.com/zed-industries/gpui/pull/899>. `Window::activate_window` can't be given one, and the token it
//! asks for itself is refused when the click was in another program.

use gpui::Window;
use raw_window_handle::{
    HasDisplayHandle as _, HasWindowHandle, RawDisplayHandle, RawWindowHandle,
};
use wayland_client::backend::{Backend, ObjectId};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, Proxy as _, QueueHandle, delegate_noop};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

/// The variable a launcher hands the token over in.
const VARIABLE: &str = "XDG_ACTIVATION_TOKEN";

/// Proof of a click, for the compositor. Good for one window, once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// None for what can't be a token: nothing, or a text that can't be sent to the compositor.
    pub fn new(token: String) -> Option<Self> {
        (!token.is_empty() && token.len() <= 1024 && !token.contains('\0')).then_some(Self(token))
    }

    /// The one this process was started with.
    pub fn of_launcher() -> Option<Self> {
        Self::new(std::env::var(VARIABLE).ok()?)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Asks for `window` to be raised and focused. Without a token, or where there are none (X11), the window manager
/// decides on the app's word alone: on Wayland it usually only marks the window, if anything.
pub fn activate(window: &Window, token: Option<Token>) {
    if !token.is_some_and(|token| submit(window, token)) {
        window.activate_window();
    }
}

/// The same for a window that is just being opened, which needs no request when there is no token: the window manager
/// decides on it as on any new window.
pub fn activate_new(window: &Window, token: Option<Token>) {
    if let Some(token) = token {
        submit(window, token);
    }
}

/// Submits the token for the window. Returns whether it was sent, not whether the window was raised: the compositor
/// doesn't say.
fn submit(window: &Window, token: Token) -> bool {
    let (Ok(surface), Ok(display)) = (
        HasWindowHandle::window_handle(window),
        window.display_handle(),
    ) else {
        return false;
    };
    let (RawWindowHandle::Wayland(surface), RawDisplayHandle::Wayland(display)) =
        (surface.as_raw(), display.as_raw())
    else {
        return false;
    };
    #[expect(
        unsafe_code,
        reason = "GPUI takes no activation token: it is sent over its connection"
    )]
    // SAFETY: the display is that of GPUI's connection, which outlives the window, and the window is borrowed for the
    // whole function. The backend and everything made from it are dropped at its end.
    let backend = unsafe { Backend::from_foreign_display(display.display.as_ptr().cast()) };
    #[expect(
        unsafe_code,
        reason = "GPUI takes no activation token: it is sent for its surface"
    )]
    // SAFETY: the pointer is the window's `wl_surface`, alive as long as the window, which is borrowed. That it is a
    // `wl_surface` is checked by the call.
    let surface =
        unsafe { ObjectId::from_ptr(WlSurface::interface(), surface.surface.as_ptr().cast()) };
    let connection = Connection::from_backend(backend);
    let Some(surface) = surface
        .ok()
        .and_then(|id| WlSurface::from_id(&connection, id).ok())
    else {
        return false;
    };
    // A queue of its own: GPUI's events stay in GPUI's.
    let Ok((globals, queue)) = registry_queue_init::<Submission>(&connection) else {
        return false;
    };
    let Ok(activation) = globals.bind::<XdgActivationV1, _, _>(&queue.handle(), 1..=1, ()) else {
        return false;
    };
    activation.activate(token.0, &surface);
    activation.destroy();
    connection.flush().is_ok()
}

/// Receives the events of [`submit`]'s own objects: there are none to act on.
struct Submission;

impl Dispatch<WlRegistry, GlobalListContents> for Submission {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(Submission: ignore XdgActivationV1);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_text_the_compositor_can_be_sent_is_a_token() {
        assert_eq!(
            Token::new("a1b2".to_owned()).as_ref().map(Token::as_str),
            Some("a1b2")
        );
        for not in [String::new(), "a\0b".to_owned(), "a".repeat(1025)] {
            assert_eq!(Token::new(not), None);
        }
    }
}
