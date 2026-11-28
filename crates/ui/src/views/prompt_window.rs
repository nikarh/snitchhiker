//! The prompt window: a small window of its own that opens when a connection waits for an answer, whether or not the
//! main window is open, with the prompts of every node in one queue ("1 of 3"). Each is a [`PromptCard`].
//!
//! On a Wayland compositor with layer shell (sway, Hyprland, KDE) it is an overlay in the bottom corner, above other
//! windows and clear of notifications; elsewhere it is a small window of its own (`app_id` `snitchhiker-prompt`, for
//! window rules). Either way it doesn't take the keyboard by itself: the answers arm only once it has been focused for a
//! moment, so typing into another window can't answer a prompt that just appeared.

use std::sync::mpsc;

use gpui::{
    AppContext as _, Bounds, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _, Window,
    WindowBounds, WindowKind, WindowOptions, div, point, prelude::FluentBuilder as _, px, size,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, Disableable as _, Root, Sizable as _, h_flex, v_flex};

use crate::backend::Request;
use crate::model::Model;
use crate::views::ask::PromptCard;

/// A node whose prompts the window shows.
#[derive(Clone)]
pub struct Source {
    pub name: SharedString,
    pub model: Entity<Model>,
    pub requests: mpsc::Sender<Request>,
}

/// A prompt in the queue: its node (by index) and id.
pub type Key = (usize, u64);

pub struct PromptWindow {
    sources: Vec<Source>,
    /// The prompts waiting, oldest first, each with its card.
    cards: Vec<(Key, Entity<PromptCard>)>,
    /// The prompt shown.
    current: Option<Key>,
}

/// The window's size: room for a card with its fields on two lines.
const WIDTH: f32 = 620.;
const HEIGHT: f32 = 310.;

/// Opens the prompt window for `sources`' prompts.
pub fn open(sources: Vec<Source>, cx: &mut gpui::App) -> Option<gpui::WindowHandle<Root>> {
    let build = |sources: Vec<Source>| {
        move |window: &mut Window, cx: &mut gpui::App| {
            let view = cx.new(|cx| PromptWindow::new(sources, window, cx));
            cx.new(|cx| Root::new(view, window, cx))
        }
    };
    let bounds = Bounds {
        origin: point(px(0.), px(0.)),
        size: size(px(WIDTH), px(HEIGHT)),
    };
    let options = |kind: WindowKind| WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(gpui::TitlebarOptions {
            title: Some("Snitchhiker: a connection waits".into()),
            ..gpui::TitlebarOptions::default()
        }),
        focus: false,
        kind,
        is_resizable: false,
        is_minimizable: false,
        app_id: Some("snitchhiker-prompt".to_owned()),
        ..WindowOptions::default()
    };
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        use gpui::layer_shell::{Anchor, KeyboardInteractivity, Layer, LayerShellOptions};
        let overlay = WindowKind::LayerShell(LayerShellOptions {
            namespace: "snitchhiker-prompt".to_owned(),
            layer: Layer::Top,
            anchor: Anchor::BOTTOM | Anchor::RIGHT,
            margin: Some((px(0.), px(12.), px(12.), px(0.))),
            keyboard_interactivity: KeyboardInteractivity::OnDemand,
            ..LayerShellOptions::default()
        });
        if let Ok(handle) = cx.open_window(options(overlay), build(sources.clone())) {
            return Some(handle);
        }
    }
    cx.open_window(options(WindowKind::Normal), build(sources))
        .ok()
}

impl PromptWindow {
    fn new(sources: Vec<Source>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        for source in &sources {
            cx.observe_in(&source.model, window, |this, _, window, cx| {
                this.sync(window, cx);
            })
            .detach();
        }
        let mut this = Self {
            sources,
            cards: Vec::new(),
            current: None,
        };
        this.sync(window, cx);
        this
    }

    /// Follows the nodes' prompts: cards for new ones, down with those answered; the window closes when none waits.
    fn sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut waiting: Vec<(Key, snitchhiker_proto::v1::Prompt)> = Vec::new();
        for (index, source) in self.sources.iter().enumerate() {
            for (id, prompt) in &source.model.read(cx).prompts {
                waiting.push(((index, *id), prompt.clone()));
            }
        }
        let before = self.cards.len();
        self.cards
            .retain(|(key, _)| waiting.iter().any(|(k, _)| k == key));
        let several = self.sources.len() > 1;
        for (key, prompt) in waiting {
            if let Some((_, card)) = self.cards.iter().find(|(k, _)| *k == key) {
                card.update(cx, |card, cx| card.set_prompt(prompt, cx));
                continue;
            }
            let Some(source) = self.sources.get(key.0) else {
                continue;
            };
            let node = several.then(|| source.name.clone());
            let requests = source.requests.clone();
            let card = cx.new(|cx| PromptCard::new(prompt, node, requests, cx));
            self.cards.push((key, card));
        }
        if self.cards.is_empty() {
            window.remove_window();
            return;
        }
        // The prompt shown stays while it waits; otherwise the oldest.
        if self
            .current
            .is_none_or(|current| !self.cards.iter().any(|(k, _)| *k == current))
        {
            self.show(self.cards.first().map(|(k, _)| *k), window, cx);
        }
        if self.cards.len() != before {
            cx.notify();
        }
    }

    fn show(&mut self, key: Option<Key>, window: &mut Window, cx: &mut Context<Self>) {
        self.current = key;
        if window.is_window_active()
            && let Some((_, card)) = self.cards.iter().find(|(k, _)| Some(*k) == key)
        {
            let handle = card.read(cx).focus_handle().clone();
            window.focus(&handle, cx);
        }
        cx.notify();
    }

    fn step(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(at) = self
            .cards
            .iter()
            .position(|(k, _)| Some(*k) == self.current)
        else {
            return;
        };
        let next = at.saturating_add_signed(by).min(self.cards.len() - 1);
        self.show(self.cards.get(next).map(|(k, _)| *k), window, cx);
    }
}

impl Render for PromptWindow {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let at = self
            .cards
            .iter()
            .position(|(k, _)| Some(*k) == self.current)
            .unwrap_or(0);
        let count = self.cards.len();
        let card = self.cards.get(at).map(|(_, card)| card.clone());
        v_flex()
            .size_full()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                div()
                    .id("prompt-window")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_2()
                    .children(card),
            )
            .child(
                h_flex()
                    .px_3()
                    .py_1()
                    .gap_1()
                    .border_t_1()
                    .border_color(theme.border)
                    .child(
                        Button::new("prompt-later")
                            .xsmall()
                            .ghost()
                            .label("Later")
                            .tooltip("Close this window: the prompts wait in the app until they time out")
                            .on_click(|_, window, _| window.remove_window()),
                    )
                    .child(div().flex_1())
                    .when(count > 1, |bar| {
                        bar.child(
                            Button::new("prompt-previous")
                                .xsmall()
                                .ghost()
                                .icon(gpui_kit_assets::IconName::ChevronLeft)
                                .disabled(at == 0)
                                .on_click(cx.listener(|this, _, window, cx| this.step(-1, window, cx))),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child(format!("{} of {count}", at + 1)),
                        )
                        .child(
                            Button::new("prompt-next")
                                .xsmall()
                                .ghost()
                                .icon(gpui_kit_assets::IconName::ChevronRight)
                                .disabled(at + 1 >= count)
                                .on_click(cx.listener(|this, _, window, cx| this.step(1, window, cx))),
                        )
                    }),
            )
    }
}
