//! Prompts: the connections waiting for an answer, each a [`PromptCard`] (as the prompt window shows them), and remote
//! devices' requests for approval. The answer buttons arm only after a moment ([`Focus`]), so a keystroke meant for
//! another window can't answer a prompt that just appeared.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui::{
    AnyElement, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _, Window,
    div, prelude::FluentBuilder as _,
};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::{ActiveTheme as _, h_flex, v_flex};
use snitchhiker_proto::v1;

use crate::backend::Request;
use crate::model::Model;
use crate::views::ask::PromptCard;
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

pub struct Prompts {
    model: Entity<Model>,
    requests: mpsc::Sender<Request>,
    /// A card for each prompt waiting, with its own choices.
    cards: BTreeMap<u64, Entity<PromptCard>>,
}

impl Prompts {
    pub fn new(
        model: Entity<Model>,
        requests: mpsc::Sender<Request>,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe(&model, |this, model, cx| {
            let prompts = &model.read(cx).prompts;
            // Unchanged prompts (most updates are other things) leave the cards as they are.
            let same = this.cards.len() == prompts.len()
                && this.cards.keys().zip(prompts.keys()).all(|(a, b)| a == b);
            let prompts = prompts.clone();
            this.cards.retain(|id, _| prompts.contains_key(id));
            for (id, prompt) in prompts {
                if let Some(card) = this.cards.get(&id) {
                    card.update(cx, |card, cx| card.set_prompt(prompt, cx));
                } else {
                    let requests = this.requests.clone();
                    let card = cx.new(|cx| PromptCard::new(prompt, None, requests, cx));
                    this.cards.insert(id, card);
                }
            }
            if !same {
                cx.notify();
            }
        })
        .detach();
        Self {
            model,
            requests,
            cards: BTreeMap::new(),
        }
    }
}

impl Prompts {
    /// A remote device's request for a dangerous action: approving asks for the password here.
    fn approval(&self, approval: &v1::Approval, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let id = approval.id;
        let decide = |label: &'static str, approve: bool, requests: mpsc::Sender<Request>| {
            Button::new(SharedString::from(format!("{label}-approval-{id}")))
                .label(label)
                .on_click(move |_, _, _| {
                    let _ = requests.send(Request::DecideApproval { id, approve });
                })
        };
        v_flex()
            .gap_2()
            .p_4()
            .border_1()
            .border_color(theme.warning)
            .rounded_md()
            .child(div().text_lg().child(format!("{} asks", approval.device)))
            .child(div().child(format!("to {}.", approval.action)))
            .child(div().text_sm().text_color(theme.muted_foreground).child(format!(
                "A paired device ({}), over the network. Approving asks for an administrator's password.",
                approval.fingerprint
            )))
            .child(
                h_flex()
                    .gap_2()
                    .child(decide("Approve", true, self.requests.clone()).primary())
                    .child(decide("Deny", false, self.requests.clone())),
            )
            .into_any_element()
    }
}

impl Render for Prompts {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let approvals: Vec<v1::Approval> =
            self.model.read(cx).approvals.values().cloned().collect();
        let muted = cx.theme().muted_foreground;
        let mut cards: Vec<AnyElement> = approvals.iter().map(|a| self.approval(a, cx)).collect();
        cards.extend(
            self.cards
                .values()
                .map(|card| card.clone().into_any_element()),
        );
        v_flex()
            .id("prompts")
            .size_full()
            .overflow_y_scroll()
            .gap_4()
            .p_5()
            .when(cards.is_empty(), |page| {
                page.child(
                    div()
                        .text_color(muted)
                        .child("No connection is waiting for an answer."),
                )
            })
            .children(cards)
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
