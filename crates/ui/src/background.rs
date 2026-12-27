//! What stays when the window closes: the nodes (this machine's, and the remote ones paired with this device), the tray
//! icon, which counts the prompts of all the nodes, and the prompt window. Closing the last window ends the app, unless
//! there is a tray icon from which the window can be opened again.

use std::collections::HashSet;
use std::time::Duration;

use gpui::{
    AnyWindowHandle, AppContext as _, Bounds, Context, Entity, SharedString, TitlebarOptions,
    WeakEntity, WindowBounds, WindowHandle, WindowOptions, px, size,
};
use gpui_component::{Root, WindowExt as _};

use crate::app::Page;
use crate::backend::Target;
use crate::model::Changed;
use crate::node::Node;
use crate::nodes::{Nodes, RemoteNode};
use crate::shell::Shell;
use crate::tray::{Click, Tray};
use crate::views::prompt_window::{Key, Source};

/// How long the compositor has to raise a window that asks for it, before a new window takes its place.
const RAISE: Duration = Duration::from_millis(300);

/// A node, as the window lists it.
pub struct Entry {
    pub name: SharedString,
    pub node: Entity<Node>,
    /// None: this machine's.
    pub remote: Option<RemoteNode>,
    /// Its count on the tray icon.
    tray: Tray,
}

pub struct Background {
    nodes: Vec<Entry>,
    /// How many nodes were ever added. Each node counts its prompts on the tray under its own number, which isn't used
    /// again after nodes are removed.
    added: usize,
    tray: Tray,
    /// The window, while it is open.
    window: Option<(WindowHandle<Root>, WeakEntity<Shell>)>,
    /// The prompt window, while it is open.
    prompt_window: Option<WindowHandle<Root>>,
    /// The prompts the open prompt window has shown, and those it showed when it was closed by hand ("Later"): those
    /// don't open it again; only a new prompt does.
    windowed: HashSet<Key>,
    dismissed: HashSet<Key>,
}

impl Background {
    /// Connects to the nodes and shows the tray icon. `shows` yields a sender each time the app is started again: the
    /// sender is told whether the window opened.
    pub fn start(
        local: Target,
        shows: async_channel::Receiver<async_channel::Sender<bool>>,
        cx: &mut gpui::App,
    ) -> Entity<Self> {
        let (tray, clicks) = crate::tray::start();
        let background = cx.new(|cx| {
            let mut background = Self {
                nodes: Vec::new(),
                added: 0,
                tray: tray.clone(),
                window: None,
                prompt_window: None,
                windowed: HashSet::new(),
                dismissed: HashSet::new(),
            };
            background.add("This machine".into(), local, None, cx);
            for remote in Nodes::load().node {
                if let Ok(key) = crate::nodes::device_key() {
                    background.add_remote(remote, key, cx);
                }
            }
            background
        });
        cx.on_window_closed(move |cx, _| {
            if cx.windows().is_empty() && !tray.registered() {
                cx.quit();
            }
        })
        .detach();
        let this = background.clone();
        cx.spawn(async move |cx| {
            while let Ok(click) = clicks.recv().await {
                cx.update(|cx| Self::clicked(&this, click, cx));
            }
        })
        .detach();
        let this = background.clone();
        cx.spawn(async move |cx| {
            while let Ok(opened) = shows.recv().await {
                let _ = opened.try_send(cx.update(|cx| Self::open(&this, None, cx)));
            }
        })
        .detach();
        background
    }

    fn clicked(this: &Entity<Self>, click: Click, cx: &mut gpui::App) {
        match click {
            Click::Open => {
                Self::open(this, None, cx);
            }
            // Shows the prompt window, or the main window when no prompt waits.
            Click::Prompts => {
                if !this.update(cx, Self::open_prompts) {
                    Self::open(this, None, cx);
                }
            }
            Click::Quit => cx.quit(),
        }
    }

    /// Opens the window, or raises it if it is open already. With a `place`, shows that page of that node (by index).
    /// Returns whether the window is open.
    pub fn open(this: &Entity<Self>, place: Option<(usize, Page)>, cx: &mut gpui::App) -> bool {
        let open = this.read(cx).window.clone();
        let shell = match open {
            Some((window, shell))
                if raise(window, cx, {
                    let this = this.clone();
                    move |cx| Self::reopen(&this, cx)
                }) =>
            {
                shell
            }
            _ => match Self::open_window(this, cx) {
                Some(shell) => shell,
                None => return false,
            },
        };
        if let Some((index, page)) = place {
            let _ = shell.update(cx, |shell, cx| shell.show(index, page, cx));
        }
        true
    }

    /// Replaces the open window with a new one that shows the same page. Does nothing while the "Add node" form is
    /// open: what was typed in it would be lost.
    fn reopen(this: &Entity<Self>, cx: &mut gpui::App) {
        let Some((old, shell)) = this.read(cx).window.clone() else {
            return;
        };
        if shell
            .read_with(cx, |shell, _| shell.adding())
            .unwrap_or(false)
        {
            return;
        }
        let place = shell.read_with(cx, Shell::place).ok();
        let Some(shell) = Self::open_window(this, cx) else {
            return;
        };
        if let Some((index, page)) = place.flatten() {
            let _ = shell.update(cx, |shell, cx| shell.show(index, page, cx));
        }
        let _ = old.update(cx, |_, window, _| window.remove_window());
    }

    fn open_window(this: &Entity<Self>, cx: &mut gpui::App) -> Option<WeakEntity<Shell>> {
        let bounds = Bounds::centered(None, size(px(1200.), px(780.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some("Snitchhiker".into()),
                ..TitlebarOptions::default()
            }),
            // The desktop entry's name (snitchhiker.desktop): the window manager groups the window under its icon.
            app_id: Some("snitchhiker".to_owned()),
            ..WindowOptions::default()
        };
        let mut opened = None;
        let window = cx
            .open_window(options, |window, cx| {
                let shell = cx.new(|cx| Shell::new(this, window, cx));
                opened = Some(shell.downgrade());
                cx.new(|cx| Root::new(shell, window, cx))
            })
            .ok()?;
        let shell = opened?;
        this.update(cx, |this, _| this.window = Some((window, shell.clone())));
        Some(shell)
    }

    pub fn nodes(&self) -> &[Entry] {
        &self.nodes
    }

    fn add(
        &mut self,
        name: SharedString,
        target: Target,
        remote: Option<RemoteNode>,
        cx: &mut Context<Self>,
    ) {
        let tray = self.tray.for_node(self.added);
        self.added += 1;
        let node = cx.new(|cx| Node::new(target, tray.clone(), cx));
        cx.subscribe(&node, |this, node, changed, cx| {
            this.follow(&node, changed, cx);
        })
        .detach();
        let model = node.read(cx).model().clone();
        cx.observe(&model, |this, _, cx| this.follow_prompts(cx))
            .detach();
        self.nodes.push(Entry {
            name,
            node,
            remote,
            tray,
        });
    }

    /// Connects to a remote node, replacing the entry with the same id if there is one.
    pub fn add_remote(&mut self, remote: RemoteNode, key: [u8; 32], cx: &mut Context<Self>) {
        self.drop_remote(&remote.id);
        let target = Target::Remote {
            node: remote.clone(),
            key,
        };
        self.add(remote.name.clone().into(), target, Some(remote), cx);
        self.renew_prompts(cx);
        cx.notify();
    }

    /// Forgets the remote node with this id.
    pub fn remove(&mut self, id: &str, cx: &mut Context<Self>) {
        self.drop_remote(id);
        self.renew_prompts(cx);
        cx.notify();
    }

    fn drop_remote(&mut self, id: &str) {
        self.nodes.retain(|entry| {
            let keep = entry.remote.as_ref().is_none_or(|r| r.id != id);
            if !keep {
                entry.tray.set(0);
            }
            keep
        });
    }

    /// Updates the prompt window after a node was added or removed. An open prompt window knows only the nodes there
    /// were when it opened: it is replaced if prompts still wait, and closed otherwise.
    fn renew_prompts(&mut self, cx: &mut Context<Self>) {
        self.note_closed(cx);
        let Some(window) = self.prompt_window else {
            self.follow_prompts(cx);
            return;
        };
        if self.waiting(cx).is_empty() {
            self.prompt_window = None;
            self.windowed.clear();
            let _ = window.update(cx, |_, window, _| window.remove_window());
        } else {
            self.new_prompt_window(cx);
        }
    }

    /// Shows the prompts or the page that an update from a node asks for: one of its notifications was clicked, or a
    /// device waits for an approval.
    fn follow(&mut self, node: &Entity<Node>, changed: &Changed, cx: &mut Context<Self>) {
        let page = match changed {
            Changed::ShowPrompts => {
                self.open_prompts(cx);
                return;
            }
            Changed::ShowApprovals => Page::Devices,
            Changed::ShowAlerts => Page::Alerts,
            Changed::ShowProposals => Page::Proposals,
            _ => return,
        };
        if let Some(index) = self.nodes.iter().position(|entry| entry.node == *node) {
            // Opening the window reads this entity, which can't be read until this update is over.
            let this = cx.entity();
            cx.defer(move |cx| {
                Self::open(&this, Some((index, page)), cx);
            });
        }
    }

    fn sources(&self, cx: &gpui::App) -> Vec<Source> {
        self.nodes
            .iter()
            .map(|entry| entry.node.read(cx).source(entry.name.clone()))
            .collect()
    }

    /// The prompts waiting on every node, and whether this client is to be notified of each.
    fn waiting(&self, cx: &gpui::App) -> Vec<(Key, bool)> {
        self.nodes
            .iter()
            .flat_map(|entry| {
                let model = entry.node.read(cx).model();
                let node = model.entity_id();
                model
                    .read(cx)
                    .prompts
                    .iter()
                    .map(move |(id, prompt)| ((node, *id), prompt.notify))
            })
            .collect()
    }

    /// Shows the prompt window when asked to (Prompts in the rail, the tray, a notification): raises it if it is open,
    /// or opens it, even for prompts it was closed on. Returns whether the prompt window is open.
    pub fn open_prompts(&mut self, cx: &mut Context<Self>) -> bool {
        if self.waiting(cx).is_empty() {
            return false;
        }
        let this = cx.weak_entity();
        if let Some(window) = self.prompt_window
            && raise(window, cx, move |cx| {
                let _ = this.update(cx, Self::new_prompt_window);
            })
        {
            return true;
        }
        self.new_prompt_window(cx)
    }

    /// Opens a new prompt window, which replaces the open one if there is one. Returns whether the new one opened.
    fn new_prompt_window(&mut self, cx: &mut Context<Self>) -> bool {
        let sources = self.sources(cx);
        let Some(window) = crate::views::prompt_window::open(sources, self.prompt_window, cx)
        else {
            return false;
        };
        if let Some(old) = self.prompt_window.replace(window) {
            let _ = old.update(cx, |_, window, _| window.remove_window());
        }
        self.windowed = self.waiting(cx).into_iter().map(|(key, _)| key).collect();
        self.dismissed.clear();
        true
    }

    /// Notes whether the prompt window was closed (by hand, or by itself when nothing waited): the prompts it showed
    /// don't open it again.
    fn note_closed(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.prompt_window
            && handle.update(cx, |_, _, _| ()).is_err()
        {
            self.prompt_window = None;
            self.dismissed.extend(self.windowed.drain());
        }
    }

    /// Opens the prompt window when a prompt this client is to be notified of arrives, and notes what the window
    /// shows while it is open.
    fn follow_prompts(&mut self, cx: &mut Context<Self>) {
        self.note_closed(cx);
        let waiting = self.waiting(cx);
        self.dismissed
            .retain(|key| waiting.iter().any(|(k, _)| k == key));
        if self.prompt_window.is_some() {
            self.windowed = waiting.into_iter().map(|(key, _)| key).collect();
            return;
        }
        let new = waiting
            .iter()
            .any(|(key, notify)| *notify && !self.dismissed.contains(key));
        if new {
            self.new_prompt_window(cx);
        }
    }
}

/// Asks for a window to be raised. Returns whether the window is open.
///
/// On Wayland the compositor may refuse to raise a window after a click on the tray or a notification (GNOME only says
/// that the window is ready), but it usually puts a new window in front. If the window isn't active after [`RAISE`],
/// `replace` is called to open a new one in its place, unless a dialog is open in the window: it would be lost.
fn raise(
    window: WindowHandle<Root>,
    cx: &mut gpui::App,
    replace: impl FnOnce(&mut gpui::App) + 'static,
) -> bool {
    if window
        .update(cx, |_, window, _| window.activate_window())
        .is_err()
    {
        return false;
    }
    cx.spawn(async move |cx| {
        cx.background_executor().timer(RAISE).await;
        cx.update(|cx| {
            // Through the untyped handle: the typed one would borrow the root, which `has_active_dialog` reads.
            let behind = AnyWindowHandle::from(window).update(cx, |_, window, cx| {
                !window.is_window_active() && !window.has_active_dialog(cx)
            });
            if behind.unwrap_or(false) {
                replace(cx);
            }
        });
    })
    .detach();
    true
}
