//! What stays when the window closes: the nodes (this machine's, and the remote ones paired with this device), the tray
//! icon, which counts the prompts of all the nodes, and the prompt window. Closing the main window ends the app, unless
//! there is a tray icon from which the window can be opened again. The end of a prompt window doesn't: the app stays to
//! show the next prompts, even while there is no tray (GNOME removes it while the screen is locked).

use std::collections::HashSet;

use gpui::{
    AppContext as _, Bounds, Context, Entity, SharedString, TitlebarOptions, WeakEntity,
    WindowBounds, WindowHandle, WindowId, WindowOptions, px, size,
};
use gpui_component::Root;

use crate::activation::{self, Token};
use crate::app::Page;
use crate::backend::Target;
use crate::instance::Show;
use crate::model::Changed;
use crate::node::Node;
use crate::nodes::{Nodes, RemoteNode};
use crate::shell::Shell;
use crate::tray::{Click, Tray};
use crate::views::prompt_window::{Key, Source};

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
    /// The main window was closed without a tray icon to open it again: the app ends with its last window.
    left: bool,
}

impl Background {
    /// Connects to the nodes and shows the tray icon. `shows` yields a request each time the app is started again.
    pub fn start(
        local: Target,
        shows: async_channel::Receiver<Show>,
        cx: &mut gpui::App,
    ) -> Entity<Self> {
        let (tray, clicks) = crate::tray::start();
        let background = cx.new(|cx| {
            let mut background = Self {
                nodes: Vec::new(),
                added: 0,
                tray,
                window: None,
                prompt_window: None,
                windowed: HashSet::new(),
                dismissed: HashSet::new(),
                left: false,
            };
            background.add("This machine".into(), local, None, cx);
            for remote in Nodes::load().node {
                if let Ok(key) = crate::nodes::device_key() {
                    background.add_remote(remote, key, cx);
                }
            }
            background
        });
        let this = background.clone();
        cx.on_window_closed(move |cx, closed| {
            // A window can be closed while this entity is being updated, and it can't be read until that is over.
            let this = this.clone();
            cx.defer(move |cx| {
                let left = this.update(cx, |this, _| this.closed(closed));
                if left && cx.windows().is_empty() {
                    cx.quit();
                }
            });
        })
        .detach();
        let this = background.clone();
        cx.spawn(async move |cx| {
            while let Ok((click, token)) = clicks.recv().await {
                cx.update(|cx| Self::clicked(&this, click, token, cx));
            }
        })
        .detach();
        let this = background.clone();
        cx.spawn(async move |cx| {
            while let Ok(Show { token, opened }) = shows.recv().await {
                let _ = opened.try_send(cx.update(|cx| Self::open(&this, None, token, cx)));
            }
        })
        .detach();
        background
    }

    /// Notes that a window was closed. Returns whether the app is to end once no window is open.
    fn closed(&mut self, closed: WindowId) -> bool {
        let tray = self.tray.registered();
        if self
            .window
            .as_ref()
            .is_some_and(|(window, _)| window.window_id() == closed)
        {
            self.window = None;
            self.left = !tray;
        }
        self.left && !tray
    }

    fn clicked(this: &Entity<Self>, click: Click, token: Option<Token>, cx: &mut gpui::App) {
        match click {
            Click::Open => {
                Self::open(this, None, token, cx);
            }
            // Shows the prompt window, or the main window when no prompt waits.
            Click::Prompts => {
                if !this.update(cx, |this, cx| this.open_prompts(token.clone(), cx)) {
                    Self::open(this, None, token, cx);
                }
            }
            Click::Quit => cx.quit(),
        }
    }

    /// Opens the window, or raises it if it is open already. With a `place`, shows that page of that node (by index).
    /// `token` is that of the click that asked for it, if any. Returns whether the window is open.
    pub fn open(
        this: &Entity<Self>,
        place: Option<(usize, Page)>,
        token: Option<Token>,
        cx: &mut gpui::App,
    ) -> bool {
        let open = this.read(cx).window.clone();
        let shell = match open {
            Some((window, shell)) if raise(window, token.clone(), cx) => shell,
            _ => match Self::open_window(this, token, cx) {
                Some(shell) => shell,
                None => return false,
            },
        };
        if let Some((index, page)) = place {
            let _ = shell.update(cx, |shell, cx| shell.show(index, page, cx));
        }
        true
    }

    fn open_window(
        this: &Entity<Self>,
        token: Option<Token>,
        cx: &mut gpui::App,
    ) -> Option<WeakEntity<Shell>> {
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
                activation::activate_new(window, token);
                cx.new(|cx| Root::new(shell, window, cx))
            })
            .ok()?;
        let shell = opened?;
        this.update(cx, |this, _| {
            this.window = Some((window, shell.clone()));
            this.left = false;
        });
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
            self.new_prompt_window(None, cx);
        }
    }

    /// Shows the prompts or the page that an update from a node asks for: one of its notifications was clicked, or a
    /// device waits for an approval.
    fn follow(&mut self, node: &Entity<Node>, changed: &Changed, cx: &mut Context<Self>) {
        let (page, token) = match changed {
            Changed::ShowPrompts(token) => {
                self.open_prompts(token.clone(), cx);
                return;
            }
            Changed::ShowApprovals => (Page::Devices, None),
            Changed::ShowAlerts(token) => (Page::Alerts, token.clone()),
            Changed::ShowProposals(token) => (Page::Proposals, token.clone()),
            _ => return,
        };
        if let Some(index) = self.nodes.iter().position(|entry| entry.node == *node) {
            // Opening the window reads this entity, which can't be read until this update is over.
            let this = cx.entity();
            cx.defer(move |cx| {
                Self::open(&this, Some((index, page)), token, cx);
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
    /// or opens it, even for prompts it was closed on. `token` is that of the click, if it was outside the app. Returns
    /// whether the prompt window is open.
    pub fn open_prompts(&mut self, token: Option<Token>, cx: &mut Context<Self>) -> bool {
        if self.waiting(cx).is_empty() {
            return false;
        }
        if let Some(window) = self.prompt_window
            && raise(window, token.clone(), cx)
        {
            return true;
        }
        self.new_prompt_window(token, cx)
    }

    /// Opens a new prompt window, which replaces the open one if there is one. Returns whether the new one opened.
    fn new_prompt_window(&mut self, token: Option<Token>, cx: &mut Context<Self>) -> bool {
        let sources = self.sources(cx);
        let Some(window) =
            crate::views::prompt_window::open(sources, self.prompt_window, token, cx)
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
            self.new_prompt_window(None, cx);
        }
    }
}

/// Asks for a window to be raised. Returns whether the window is open.
fn raise(window: WindowHandle<Root>, token: Option<Token>, cx: &mut gpui::App) -> bool {
    window
        .update(cx, |_, window, _| activation::activate(window, token))
        .is_ok()
}
