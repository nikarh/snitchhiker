//! Rules: the folder tree beside the rules of the folder chosen (and below it), searched with the query language.
//! Rules are selected as on a desktop (click, Ctrl+click, Shift+click, Ctrl+A, Escape) and changed together; folders are switched off and on
//! with their subtree. Locked rules and folders (the defaults, root's rule files) are only shown.

use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::mpsc;

use gpui::{
    App, AppContext as _, ClickEvent, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, StatefulInteractiveElement as _, Styled as _,
    UniformListScrollHandle, Window, div, prelude::FluentBuilder as _, px, uniform_list,
};
use gpui_component::button::{Button, ButtonVariants};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::menu::{DropdownMenu as _, PopupMenu, PopupMenuItem};
use gpui_component::switch::Switch;
use gpui_component::table::{Column, ColumnSort, DataTable, TableDelegate, TableState};
use gpui_component::tag::Tag;
use gpui_component::{ActiveTheme as _, IconName, Sizable as _, WindowExt as _, h_flex, v_flex};
use snitchhiker_core::query::{self, RuleFilter, RuleView};
use snitchhiker_proto::v1;

use crate::backend::Request;
use crate::model::Model;
use crate::views::text::clipped;

const COLUMNS: [(&str, &str, f32); 6] = [
    ("select", "", 36.),
    ("on", "On", 56.),
    ("action", "Action", 72.),
    ("name", "Folder / name", 230.),
    ("conditions", "Conditions", 300.),
    ("actions", "", 130.),
];

/// Temporary rules (they end at a time, or when the node restarts) or permanent ones, as OpenSnitch lists them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    Temporary,
    Permanent,
}

/// Whether a rule is temporary: it ends at a time, or when the node restarts.
#[must_use]
pub fn temporary(rule: &v1::Rule) -> bool {
    rule.until_restart || rule.expires_ms.is_some()
}

/// Now, in Unix milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A time a rule ends at, as people read it: `14:32` today, `2026-11-20 09:00` another day.
#[must_use]
pub fn end_time(ms: u64, now: u64) -> String {
    use chrono::{Local, TimeZone as _};
    let local = |ms: u64| {
        i64::try_from(ms)
            .ok()
            .and_then(|ms| Local.timestamp_millis_opt(ms).single())
    };
    match (local(ms), local(now)) {
        (Some(at), Some(today)) if at.date_naive() == today.date_naive() => {
            at.format("%H:%M").to_string()
        }
        (Some(at), _) => at.format("%Y-%m-%d %H:%M").to_string(),
        (None, _) => String::new(),
    }
}

/// When a rule stops applying, for the Expires column and its CSV: empty for a permanent one.
#[must_use]
pub fn expiry_text(rule: &v1::Rule, now: u64) -> String {
    match rule.expires_ms {
        Some(at) if at <= now => format!("expired {}", end_time(at, now)),
        Some(at) => format!("until {}", end_time(at, now)),
        None if rule.until_restart => "until restart".to_owned(),
        None => String::new(),
    }
}

/// Rules picked for a bulk change, by id, so that a new search or new rules keep the selection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Selection {
    selected: BTreeSet<u64>,
    /// Where a Shift range starts: the last rule clicked without Shift.
    anchor: Option<u64>,
    /// Counts the changes: what is drawn from the selection is drawn again when it changes.
    revision: u64,
}

impl Selection {
    /// A click on `id`'s check box, with the rules in the order shown: on its own it toggles the rule; with Shift, the
    /// rules from the last one clicked to this one take that rule's new state.
    pub fn click(&mut self, id: u64, order: &[u64], shift: bool) {
        self.revision += 1;
        let range = shift
            .then(|| {
                let from = order.iter().position(|r| Some(*r) == self.anchor)?;
                let to = order.iter().position(|r| *r == id)?;
                order.get(from.min(to)..=from.max(to))
            })
            .flatten();
        if let Some(range) = range {
            let select = self.anchor.is_some_and(|a| self.selected.contains(&a));
            for r in range {
                if select {
                    self.selected.insert(*r);
                } else {
                    self.selected.remove(r);
                }
            }
        } else {
            if !self.selected.remove(&id) {
                self.selected.insert(id);
            }
            self.anchor = Some(id);
        }
    }

    /// A click on a rule's row, as in a file manager: alone it selects that rule only; with Ctrl it adds the rule or
    /// takes it out; with Shift, the rules from the last one clicked to this one are selected instead (with Ctrl and
    /// Shift: added). `order` is the rules shown, in order; a rule not among them (a locked one) clears the selection.
    pub fn click_row(&mut self, id: u64, order: &[u64], ctrl: bool, shift: bool) {
        self.revision += 1;
        if !order.contains(&id) {
            self.clear();
            return;
        }
        let range = shift
            .then(|| {
                let from = order.iter().position(|r| Some(*r) == self.anchor)?;
                let to = order.iter().position(|r| *r == id)?;
                order.get(from.min(to)..=from.max(to))
            })
            .flatten();
        match (range, ctrl) {
            (Some(range), add) => {
                if !add {
                    self.selected.clear();
                }
                self.selected.extend(range);
            }
            (None, true) => {
                if !self.selected.remove(&id) {
                    self.selected.insert(id);
                }
                self.anchor = Some(id);
            }
            (None, false) => {
                self.selected = BTreeSet::from([id]);
                self.anchor = Some(id);
            }
        }
    }

    /// Selects exactly `ids` (Ctrl+A: the rules shown).
    pub fn select_all(&mut self, ids: &[u64]) {
        self.revision += 1;
        self.selected = ids.iter().copied().collect();
        self.anchor = ids.first().copied();
    }

    /// Selects all of `ids`, or, when all are selected, none.
    pub fn toggle_all(&mut self, ids: &[u64]) {
        self.revision += 1;
        if ids.iter().all(|id| self.selected.contains(id)) {
            for id in ids {
                self.selected.remove(id);
            }
        } else {
            self.selected.extend(ids);
        }
    }

    /// Forgets rules that are gone.
    pub fn retain(&mut self, exists: impl Fn(u64) -> bool) {
        self.revision += 1;
        self.selected.retain(|id| exists(*id));
        if self.anchor.is_some_and(|a| !exists(a)) {
            self.anchor = None;
        }
    }

    pub fn clear(&mut self) {
        self.revision += 1;
        self.selected.clear();
        self.anchor = None;
    }

    #[must_use]
    pub fn contains(&self, id: u64) -> bool {
        self.selected.contains(&id)
    }

    #[must_use]
    pub fn ids(&self) -> Vec<u64> {
        self.selected.iter().copied().collect()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// A rule shown: where it is in the model's list, and its folder path with name and its conditions, as drawn.
struct Row {
    index: usize,
    id: u64,
    name: SharedString,
    conditions: SharedString,
}

/// Rules being dragged onto a folder: their ids, and what the drag shows.
#[derive(Debug, Clone)]
pub struct DraggedRules {
    ids: Rc<[u64]>,
    label: String,
}

/// What follows the pointer while rules are dragged.
struct DragPreview(String);

impl Render for DragPreview {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .px_2()
            .py_1()
            .rounded_md()
            .bg(cx.theme().primary)
            .text_color(cx.theme().primary_foreground)
            .child(self.0.clone())
    }
}

pub struct RulesTable {
    model: Entity<Model>,
    requests: mpsc::Sender<Request>,
    filter: Option<RuleFilter>,
    /// The folder chosen in the tree: its rules and those below it (`None`: all).
    folder: Option<u64>,
    /// Only the temporary rules, or only the permanent ones (`None`: both).
    lifetime: Option<Lifetime>,
    /// The rules shown, in order, with the text drawn for them: worked out once when the rules, the search or the
    /// folder change, not for every frame drawn while scrolling.
    rows: Vec<Row>,
    pub selection: Selection,
    /// The selection's ids, as dragging a selected rule moves them, for the selection's revision.
    selected: (u64, Rc<[u64]>),
    /// The column sorted by, and whether descending.
    sort: Option<(usize, bool)>,
}

impl RulesTable {
    #[must_use]
    pub fn new(model: Entity<Model>, requests: mpsc::Sender<Request>) -> Self {
        Self {
            model,
            requests,
            filter: None,
            folder: None,
            lifetime: None,
            rows: Vec::new(),
            selection: Selection::default(),
            selected: (0, Rc::from([])),
            sort: None,
        }
    }

    /// Works out which rules are shown, after the rules, the search or the folder changed.
    pub fn recompute(&mut self, cx: &App) {
        let list = &self.model.read(cx).rules;
        let inside = self.folder.map(|folder| subtree(list, folder));
        let paths = folder_paths(list);
        let path_of = |rule: &v1::Rule| {
            rule.folder
                .and_then(|f| paths.get(&f))
                .map_or("", String::as_str)
        };
        let mut visible: Vec<usize> = list
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                inside
                    .as_ref()
                    .is_none_or(|inside| rule.folder.is_some_and(|f| inside.contains(&f)))
            })
            .filter(|(_, rule)| match self.lifetime {
                Some(Lifetime::Temporary) => temporary(rule),
                Some(Lifetime::Permanent) => !temporary(rule),
                None => true,
            })
            .filter(|(_, rule)| {
                self.filter.as_ref().is_none_or(|filter| {
                    filter.matches(&view(rule, path_of(rule).trim_end_matches('/')))
                })
            })
            .map(|(index, _)| index)
            .collect();
        if let Some((column, descending)) = self.sort {
            let key = |i: &usize| {
                let rule = list.rules.get(*i);
                match column {
                    1 => rule.map_or(String::new(), |r| u8::from(r.enabled).to_string()),
                    2 => rule.map_or(String::new(), |r| r.action.to_string()),
                    3 => rule.map_or(String::new(), |r| {
                        format!("{}{}", path_of(r), r.name).to_lowercase()
                    }),
                    _ => rule.map_or(String::new(), |r| conditions(r.conditions.as_ref())),
                }
            };
            visible.sort_by_cached_key(key);
            if descending {
                visible.reverse();
            }
        }
        self.rows = visible
            .into_iter()
            .filter_map(|index| {
                let rule = list.rules.get(index)?;
                Some(Row {
                    index,
                    id: rule.id,
                    name: format!("{}{}", path_of(rule), rule.name).into(),
                    conditions: conditions(rule.conditions.as_ref()).into(),
                })
            })
            .collect();
        let ids: BTreeSet<u64> = list.rules.iter().map(|r| r.id).collect();
        self.selection.retain(|id| ids.contains(&id));
    }

    /// The ids of the rules shown that can be selected (not locked), in order.
    #[must_use]
    pub fn shown(&self, cx: &App) -> Vec<u64> {
        let list = &self.model.read(cx).rules;
        self.rows
            .iter()
            .filter_map(|row| list.rules.get(row.index))
            .filter(|r| !r.locked)
            .map(|r| r.id)
            .collect()
    }

    /// The rule shown in a row.
    fn rule<'a>(&self, row_ix: usize, list: &'a v1::RuleList) -> Option<&'a v1::Rule> {
        self.rows
            .get(row_ix)
            .and_then(|row| list.rules.get(row.index))
    }

    /// A click on a row (not on its buttons): selects as a file manager does; a double click edits the rule.
    fn row_clicked(
        &mut self,
        row_ix: usize,
        event: &ClickEvent,
        window: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        let Some(id) = self.rows.get(row_ix).map(|row| row.id) else {
            return;
        };
        if event.click_count() == 2 {
            let rule = self
                .rule(row_ix, &self.model.read(cx).rules)
                .filter(|r| !r.locked)
                .cloned();
            if let Some(rule) = rule {
                crate::views::editor::open(
                    self.model.clone(),
                    self.requests.clone(),
                    Some(rule),
                    window,
                    cx,
                );
            }
            return;
        }
        let modifiers = event.modifiers();
        let order = self.shown(cx);
        self.selection
            .click_row(id, &order, modifiers.secondary(cx), modifiers.shift);
        cx.notify();
    }
}

/// A folder and every folder below it.
fn subtree(list: &v1::RuleList, folder: u64) -> BTreeSet<u64> {
    let mut inside = BTreeSet::from([folder]);
    loop {
        let before = inside.len();
        for f in &list.folders {
            if f.parent.is_some_and(|p| inside.contains(&p)) {
                inside.insert(f.id);
            }
        }
        if inside.len() == before {
            return inside;
        }
    }
}

/// A rule as the query language sees it.
fn view<'a>(rule: &'a v1::Rule, folder: &'a str) -> RuleView<'a> {
    static EMPTY: v1::Conditions = v1::Conditions {
        exe: Vec::new(),
        app: Vec::new(),
        cmdline: Vec::new(),
        parent: Vec::new(),
        uid: Vec::new(),
        host: Vec::new(),
        net: Vec::new(),
        port: Vec::new(),
        protocol: Vec::new(),
        context: 0,
        session: Vec::new(),
        container: None,
        vm: None,
        netns: Vec::new(),
        list: Vec::new(),
        sha256: Vec::new(),
        writable: None,
    };
    let c = rule.conditions.as_ref().unwrap_or(&EMPTY);
    RuleView {
        name: &rule.name,
        notes: &rule.notes,
        folder,
        action: u8::try_from(rule.action).unwrap_or(0),
        tier: tier_name(rule.tier()),
        enabled: rule.enabled,
        locked: rule.locked,
        exe: &c.exe,
        app: &c.app,
        cmdline: &c.cmdline,
        parent: &c.parent,
        host: &c.host,
        net: &c.net,
        port: &c.port,
        protocol: &c.protocol,
        uid: &c.uid,
    }
}

fn tier_name(tier: v1::Tier) -> &'static str {
    match tier {
        v1::Tier::Override => "override",
        v1::Tier::Fallback => "fallback",
        v1::Tier::Normal | v1::Tier::Unspecified => "normal",
    }
}

/// Every folder's path (`Apps/curl/`), at once.
fn folder_paths(list: &v1::RuleList) -> std::collections::HashMap<u64, String> {
    let by_id: std::collections::HashMap<u64, &v1::Folder> =
        list.folders.iter().map(|f| (f.id, f)).collect();
    let path = |id: u64| {
        let mut names = Vec::new();
        let mut next = Some(id);
        for _ in 0..by_id.len() {
            let Some(found) = next.and_then(|id| by_id.get(&id)) else {
                break;
            };
            names.push(found.name.as_str());
            next = found.parent;
        }
        names.iter().rev().fold(String::new(), |mut path, name| {
            path.push_str(name);
            path.push('/');
            path
        })
    };
    list.folders.iter().map(|f| (f.id, path(f.id))).collect()
}

/// `Apps/curl/`: the folders a rule is in.
#[must_use]
pub fn folder_path(list: &v1::RuleList, folder: Option<u64>) -> String {
    let mut names = Vec::new();
    let mut next = folder;
    for _ in 0..list.folders.len() {
        let Some(found) = next.and_then(|id| list.folders.iter().find(|f| f.id == id)) else {
            break;
        };
        names.push(found.name.as_str());
        next = found.parent;
    }
    names.iter().rev().fold(String::new(), |mut path, name| {
        path.push_str(name);
        path.push('/');
        path
    })
}

/// A rule's conditions on one line: `exe=/usr/bin/curl host=example.com port=443`.
#[must_use]
pub fn conditions(conditions: Option<&v1::Conditions>) -> String {
    let Some(c) = conditions else {
        return String::new();
    };
    let mut parts = Vec::new();
    for (key, values) in [
        ("exe", &c.exe),
        ("app", &c.app),
        ("cmdline", &c.cmdline),
        ("parent", &c.parent),
        ("host", &c.host),
        ("net", &c.net),
        ("port", &c.port),
        ("protocol", &c.protocol),
    ] {
        if !values.is_empty() {
            parts.push(format!("{key}={}", values.join(",")));
        }
    }
    if !c.uid.is_empty() {
        let uids: Vec<String> = c.uid.iter().map(u32::to_string).collect();
        parts.push(format!("uid={}", uids.join(",")));
    }
    if let Ok(context) = v1::Context::try_from(c.context)
        && context != v1::Context::Unspecified
    {
        parts.push(format!(
            "context={}",
            context
                .as_str_name()
                .trim_start_matches("CONTEXT_")
                .to_lowercase()
        ));
    }
    parts.join(" ")
}

impl RulesTable {
    /// A rule's folder and name, which drags it (with the selection, when it is selected) onto a folder.
    fn name_cell(&mut self, rule: &v1::Rule, name: SharedString) -> gpui::AnyElement {
        let id = rule.id;
        // The selection moves together when the rule dragged is part of it.
        let ids: Rc<[u64]> = if self.selection.contains(id) {
            if self.selected.0 != self.selection.revision() {
                self.selected = (self.selection.revision(), self.selection.ids().into());
            }
            Rc::clone(&self.selected.1)
        } else {
            Rc::from([id])
        };
        let label = if ids.len() == 1 {
            rule.name.clone()
        } else {
            format!("{} rules", ids.len())
        };
        h_flex()
            .id(SharedString::from(format!("drag-{id}")))
            .gap_1()
            .cursor_grab()
            .overflow_hidden()
            .on_drag(DraggedRules { ids, label }, |dragged, _, _, cx| {
                cx.new(|_| DragPreview(dragged.label.clone()))
            })
            .child(
                div()
                    .overflow_hidden()
                    .text_ellipsis()
                    .child(clipped(SharedString::from(format!("rule-name-{id}")), name)),
            )
            .children(expiry_tag(rule).map(|tag| div().flex_none().child(tag)))
            .into_any_element()
    }
}

impl RulesTable {
    /// A rule's Edit and Delete.
    fn actions_cell(&self, rule: &v1::Rule) -> gpui::AnyElement {
        let id = rule.id;
        let requests = self.requests.clone();
        // The rule is looked up when clicked: drawing a row copies nothing of it.
        let (model, editing) = (self.model.clone(), self.requests.clone());
        h_flex()
            .gap_1()
            .child(
                Button::new(SharedString::from(format!("edit-{id}")))
                    .small()
                    .ghost()
                    .label("Edit")
                    .on_click(move |_, window, cx| {
                        let rule = model
                            .read(cx)
                            .rules
                            .rules
                            .iter()
                            .find(|r| r.id == id)
                            .cloned();
                        if let Some(rule) = rule {
                            crate::views::editor::open(
                                model.clone(),
                                editing.clone(),
                                Some(rule),
                                window,
                                cx,
                            );
                        }
                    }),
            )
            .child(
                Button::new(SharedString::from(format!("delete-{id}")))
                    .small()
                    .ghost()
                    .label("Delete")
                    .on_click(move |_, _, _| {
                        let _ = requests.send(Request::DeleteRule { id });
                    }),
            )
            .into_any_element()
    }
}

impl TableDelegate for RulesTable {
    fn columns_count(&self, _: &App) -> usize {
        COLUMNS.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }

    fn column(&self, col_ix: usize, cx: &App) -> Column {
        let (key, name, width) = COLUMNS.get(col_ix).copied().unwrap_or(("", "", 100.));
        let column = Column::new(key, name).width(crate::columns::width(cx, "rules", key, width));
        if (1..=4).contains(&col_ix) {
            column.sortable()
        } else {
            column
        }
    }

    fn perform_sort(
        &mut self,
        col_ix: usize,
        sort: ColumnSort,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) {
        self.sort = match sort {
            ColumnSort::Default => None,
            ColumnSort::Ascending => Some((col_ix, false)),
            ColumnSort::Descending => Some((col_ix, true)),
        };
        self.recompute(cx);
    }

    fn context_menu(
        &mut self,
        row_ix: usize,
        menu: PopupMenu,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> PopupMenu {
        let Some(rule) = self.rule(row_ix, &self.model.read(cx).rules).cloned() else {
            return menu;
        };
        if rule.locked {
            return menu
                .item(PopupMenuItem::new("Locked: a default or managed rule").disabled(true));
        }
        let (model, requests) = (self.model.clone(), self.requests.clone());
        let (toggle, delete) = (self.requests.clone(), self.requests.clone());
        let (id, enabled) = (rule.id, rule.enabled);
        menu.item(PopupMenuItem::new("Edit").on_click(move |_, window, cx| {
            crate::views::editor::open(
                model.clone(),
                requests.clone(),
                Some(rule.clone()),
                window,
                cx,
            );
        }))
        .item(
            PopupMenuItem::new(if enabled { "Disable" } else { "Enable" }).on_click(
                move |_, _, _| {
                    let _ = toggle.send(Request::SetRuleEnabled {
                        id,
                        enabled: !enabled,
                    });
                },
            ),
        )
        .separator()
        .item(PopupMenuItem::new("Delete").on_click(move |_, _, _| {
            let _ = delete.send(Request::DeleteRule { id });
        }))
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        // Drawn for every visible cell of every frame: nothing here walks or copies the rule list.
        let model = self.model.clone();
        let list = &model.read(cx).rules;
        let (Some(rule), Some(row)) = (self.rule(row_ix, list), self.rows.get(row_ix)) else {
            return div().into_any_element();
        };
        let id = rule.id;
        match col_ix {
            0 if rule.locked => div().into_any_element(),
            0 => {
                let table = cx.entity();
                Button::new(SharedString::from(format!("select-{id}")))
                    .xsmall()
                    .ghost()
                    .icon(if self.selection.contains(id) {
                        gpui_kit_assets::IconName::SquareCheck
                    } else {
                        gpui_kit_assets::IconName::Square
                    })
                    .on_click(move |event: &ClickEvent, _, cx| {
                        table.update(cx, |table, cx| {
                            let order = table.delegate().shown(cx);
                            table.delegate_mut().selection.click(
                                id,
                                &order,
                                event.modifiers().shift,
                            );
                            cx.notify();
                        });
                    })
                    .into_any_element()
            }
            1 if rule.locked => Tag::secondary().small().child("locked").into_any_element(),
            1 => {
                let enabled = rule.enabled;
                let requests = self.requests.clone();
                Switch::new(SharedString::from(format!("enable-{id}")))
                    .checked(enabled)
                    .color(cx.theme().success)
                    .tooltip(if enabled {
                        "On: switch it off"
                    } else {
                        "Off: switch it on"
                    })
                    .on_click(move |_, _, _| {
                        let _ = requests.send(Request::SetRuleEnabled {
                            id,
                            enabled: !enabled,
                        });
                    })
                    .into_any_element()
            }
            2 => crate::views::events::action_tag(u8::try_from(rule.action).unwrap_or(0), cx)
                .into_any_element(),
            // The tier, when it isn't the usual one.
            3 if !rule.locked => self.name_cell(rule, row.name.clone()),
            3 => h_flex()
                .gap_1()
                .overflow_hidden()
                .when(
                    rule.tier() != v1::Tier::Normal && rule.tier() != v1::Tier::Unspecified,
                    |row| row.child(Tag::secondary().small().child(tier_name(rule.tier()))),
                )
                .child(div().overflow_hidden().text_ellipsis().child(clipped(
                    SharedString::from(format!("rule-name-{id}")),
                    row.name.clone(),
                )))
                .into_any_element(),
            4 => div()
                .overflow_hidden()
                .text_ellipsis()
                .font_family(cx.theme().mono_font_family.clone())
                .text_color(cx.theme().muted_foreground)
                .child(clipped(
                    SharedString::from(format!("rule-conditions-{id}")),
                    row.conditions.clone(),
                ))
                .into_any_element(),
            5 if !rule.locked => self.actions_cell(rule),
            _ => div().into_any_element(),
        }
    }

    fn render_tr(
        &mut self,
        row_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> gpui::Stateful<gpui::Div> {
        let selected = self
            .rows
            .get(row_ix)
            .is_some_and(|row| self.selection.contains(row.id));
        let table = cx.entity();
        div()
            .id(("row", row_ix))
            .when(selected, |row| row.bg(cx.theme().table_active))
            .on_click(move |event, window, cx| {
                table.update(cx, |table, cx| {
                    // The table's keys (Ctrl+A, Delete, Escape) apply from here on.
                    window.focus(&gpui::Focusable::focus_handle(table, cx), cx);
                    table.delegate_mut().row_clicked(row_ix, event, window, cx);
                });
            })
    }

    fn render_empty(
        &mut self,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        h_flex()
            .size_full()
            .justify_center()
            .text_color(cx.theme().muted_foreground)
            .child("No rules here")
    }
}

/// A temporary rule's tag, beside its name: when it ends, or that it has expired (it no longer applies, and stays
/// listed until it is deleted or given another expiry). `None` for a permanent rule.
fn expiry_tag(rule: &v1::Rule) -> Option<gpui::AnyElement> {
    let now = now_ms();
    let text = expiry_text(rule, now);
    match rule.expires_ms {
        Some(at) if at <= now => Some(Tag::danger().small().child(text).into_any_element()),
        _ if temporary(rule) => Some(Tag::secondary().small().child(text).into_any_element()),
        _ => None,
    }
}

/// The page: the folder tree, the search, the bulk actions and the table.
pub struct RulesPage {
    model: Entity<Model>,
    requests: mpsc::Sender<Request>,
    table: Entity<TableState<RulesTable>>,
    search: Entity<InputState>,
    error: Option<String>,
    error_span: Option<std::ops::Range<usize>>,
    /// When the table is next drawn again by itself: the soonest a shown rule expires.
    wake: Option<u64>,
    /// What the folder tree shows, worked out when the rules change: never for a frame drawn.
    tree: Tree,
    tree_scroll: UniformListScrollHandle,
    /// What of the table the page shows (the selection, the folder chosen, the lifetime), as last drawn: the table
    /// drawn again for anything else (scrolling) doesn't draw the page again.
    seen: (u64, Option<u64>, Option<Lifetime>),
}

/// The folder tree as drawn, and the counts beside it.
#[derive(Default)]
struct Tree {
    /// The model's rules revision it was worked out for.
    revision: u64,
    folders: Rc<[(v1::Folder, usize)]>,
    temporaries: usize,
    total: usize,
}

impl Tree {
    fn of(list: &v1::RuleList, revision: u64) -> Self {
        let temporaries = list.rules.iter().filter(|r| temporary(r)).count();
        Self {
            revision,
            folders: ordered(&list.folders).into(),
            temporaries,
            total: list.rules.len(),
        }
    }
}

impl RulesPage {
    pub fn new(
        model: Entity<Model>,
        requests: mpsc::Sender<Request>,
        table: Entity<TableState<RulesTable>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = cx.new(|cx| {
            InputState::new(window, cx).placeholder(
                "Search: curl  host:example.com  action:deny  enabled:no  folder:Apps/*",
            )
        });
        cx.subscribe_in(&search, window, |page, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                page.search(cx);
            }
        })
        .detach();
        cx.observe(&table, |page, table, cx| {
            let table = table.read(cx).delegate();
            let seen = (table.selection.revision(), table.folder, table.lifetime);
            if seen != page.seen {
                page.seen = seen;
                cx.notify();
            }
        })
        .detach();
        // Most of the model's updates (live events) change nothing here.
        cx.observe(&model, |page, model, cx| {
            let revision = model.read(cx).rules_revision;
            if revision != page.tree.revision {
                page.tree = Tree::of(&model.read(cx).rules, revision);
                page.wake_at_next_expiry(cx);
                cx.notify();
            }
        })
        .detach();
        let tree = Tree::of(&model.read(cx).rules, model.read(cx).rules_revision);
        Self {
            model,
            requests,
            table,
            search,
            error: None,
            error_span: None,
            wake: None,
            tree,
            tree_scroll: UniformListScrollHandle::new(),
            seen: (0, None, None),
        }
    }

    /// Draws the table again when the soonest rule to expire does, so it shows as expired then.
    fn wake_at_next_expiry(&mut self, cx: &mut Context<Self>) {
        let now = now_ms();
        let next = self
            .model
            .read(cx)
            .rules
            .rules
            .iter()
            .filter_map(|r| r.expires_ms)
            .filter(|at| *at > now)
            .min();
        if next.is_none() || next == self.wake {
            return;
        }
        self.wake = next;
        let delay = std::time::Duration::from_millis(next.unwrap_or(now).saturating_sub(now) + 50);
        cx.spawn(async move |page, cx| {
            cx.background_executor().timer(delay).await;
            let _ = page.update(cx, |page, cx| {
                page.wake = None;
                page.table.update(cx, |_, cx| cx.notify());
                // And at the one after.
                page.wake_at_next_expiry(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn choose_lifetime(&mut self, lifetime: Option<Lifetime>, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            table.delegate_mut().folder = None;
            table.delegate_mut().lifetime = lifetime;
            table.delegate_mut().recompute(cx);
            cx.notify();
        });
        cx.notify();
    }

    /// An entry of the tree that lists the temporary rules, or the permanent ones, of every folder.
    fn lifetime_row(
        lifetime: Lifetime,
        count: usize,
        chosen: bool,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let theme = cx.theme().clone();
        let (key, label, tooltip) = match lifetime {
            Lifetime::Temporary => (
                "temporary",
                "Temporary",
                "Rules that end at a time or when the node restarts",
            ),
            Lifetime::Permanent => ("permanent", "Permanent", "Rules that never expire"),
        };
        h_flex()
            .id(SharedString::from(format!("lifetime-{key}")))
            .gap_1()
            .pl(px(8.))
            .pr_1()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .when(chosen, |row| row.bg(theme.accent))
            .hover(|row| row.bg(theme.muted))
            .tooltip(move |window, cx| {
                gpui_component::tooltip::Tooltip::new(tooltip).build(window, cx)
            })
            .on_click(cx.listener(move |page, _, _, cx| {
                page.choose_lifetime(Some(lifetime), cx);
            }))
            .child(div().flex_1().child(label))
            .child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(count.to_string()),
            )
            .into_any_element()
    }

    /// Searches as the query is typed: rules are all here, so each keystroke filters them at once.
    fn search(&mut self, cx: &mut Context<Self>) {
        let text = self.search.read(cx).value().trim().to_owned();
        let filter = if text.is_empty() {
            Ok(None)
        } else {
            let query_cx = query::Context {
                now_ms: 0,
                uid_of: &|_| None,
            };
            RuleFilter::parse(&text, &query_cx).map(Some)
        };
        match filter {
            Ok(filter) => {
                self.error = None;
                self.error_span = None;
                self.table.update(cx, |table, cx| {
                    table.delegate_mut().filter = filter;
                    table.delegate_mut().recompute(cx);
                    cx.notify();
                });
            }
            // A query half typed: the rules shown stay until it reads.
            Err(e) => {
                self.error_span = Some(e.span);
                self.error = Some(e.message);
            }
        }
        cx.notify();
    }

    fn choose_folder(&mut self, folder: Option<u64>, cx: &mut Context<Self>) {
        self.table.update(cx, |table, cx| {
            table.delegate_mut().folder = folder;
            table.delegate_mut().lifetime = None;
            table.delegate_mut().recompute(cx);
            cx.notify();
        });
        cx.notify();
    }

    fn tree(&mut self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let theme = cx.theme().clone();
        let (temporaries, total) = (self.tree.temporaries, self.tree.total);
        let chosen = self.table.read(cx).delegate().folder;
        let lifetime = self.table.read(cx).delegate().lifetime;
        let column = v_flex()
            .gap_px()
            .child(self.folder_row(
                None,
                "All rules".into(),
                0,
                chosen.is_none() && lifetime.is_none(),
                None,
                cx,
            ))
            .child(Self::lifetime_row(
                Lifetime::Temporary,
                temporaries,
                lifetime == Some(Lifetime::Temporary),
                cx,
            ))
            .child(Self::lifetime_row(
                Lifetime::Permanent,
                total - temporaries,
                lifetime == Some(Lifetime::Permanent),
                cx,
            ))
            .child(div().h_2());
        // Only the folders in view are drawn.
        let folders = Rc::clone(&self.tree.folders);
        let list = uniform_list(
            "folder-tree",
            folders.len(),
            cx.processor(move |page, range: std::ops::Range<usize>, _, cx| {
                range
                    .filter_map(|index| folders.get(index))
                    .map(|(folder, depth)| {
                        page.folder_row(
                            Some(folder.id),
                            folder.name.clone().into(),
                            *depth,
                            chosen == Some(folder.id),
                            Some(folder),
                            cx,
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .track_scroll(&self.tree_scroll)
        .flex_1();
        v_flex()
            .w(px(240.))
            .flex_none()
            .h_full()
            .p_2()
            .gap_2()
            .border_r_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .justify_between()
                    .child(div().text_color(theme.muted_foreground).child("Folders"))
                    .child({
                        let requests = self.requests.clone();
                        let parent = chosen;
                        Button::new("new-folder")
                            .small()
                            .ghost()
                            .icon(IconName::Plus)
                            .tooltip("New folder here")
                            .on_click(move |_, window, cx| {
                                new_folder(requests.clone(), parent, window, cx);
                            })
                    }),
            )
            .child(column)
            .child(list)
            .into_any_element()
    }

    fn folder_row(
        &self,
        id: Option<u64>,
        name: SharedString,
        depth: usize,
        chosen: bool,
        folder: Option<&v1::Folder>,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let theme = cx.theme().clone();
        let key = id.map_or_else(|| "all".to_owned(), |id| id.to_string());
        let enabled = folder.as_ref().is_none_or(|f| f.enabled);
        let locked = folder.as_ref().is_some_and(|f| f.locked);
        let requests = self.requests.clone();
        h_flex()
            .id(SharedString::from(format!("folder-{key}")))
            .gap_1()
            .pl(px(8. + 14. * f32::from(u16::try_from(depth).unwrap_or(0))))
            .pr_1()
            .py_0p5()
            .rounded_sm()
            .cursor_pointer()
            .when(chosen, |row| row.bg(theme.accent))
            .hover(|row| row.bg(theme.muted))
            .on_click(cx.listener(move |page, _, _, cx| page.choose_folder(id, cx)))
            // Rules dropped on a folder (or on All rules: the top level) move there; not into locked ones.
            .when(!locked, |row| {
                let requests = requests.clone();
                row.drag_over::<DraggedRules>(|style, _, _, cx| style.bg(cx.theme().accent))
                    .on_drop(move |dragged: &DraggedRules, _, _| {
                        let _ = requests.send(Request::EditRules(v1::EditRules {
                            ids: dragged.ids.to_vec(),
                            edit: Some(v1::edit_rules::Edit::Move(v1::MoveRules { folder: id })),
                        }));
                    })
            })
            .child(
                div()
                    .flex_1()
                    .overflow_hidden()
                    .text_ellipsis()
                    .when(!enabled, |d| {
                        d.text_color(theme.muted_foreground).line_through()
                    })
                    .child(clipped(SharedString::from(format!("folder-{key}")), name)),
            )
            .when_some(folder.filter(|_| !locked).cloned(), |row, folder| {
                let toggled = v1::Folder {
                    enabled: !folder.enabled,
                    ..folder.clone()
                };
                let deleting = folder.id;
                let requests_delete = requests.clone();
                row.child(
                    Switch::new(SharedString::from(format!("folder-on-{key}")))
                        .xsmall()
                        .checked(folder.enabled)
                        .color(theme.success)
                        .tooltip("Switch the folder, and everything in it, off or on")
                        .on_click(move |_, _, _| {
                            let _ = requests.send(Request::UpdateFolder(toggled.clone()));
                        }),
                )
                .child(
                    Button::new(SharedString::from(format!("folder-delete-{key}")))
                        .xsmall()
                        .ghost()
                        .icon(IconName::Close)
                        .tooltip("Delete the folder with its folders and rules")
                        .on_click(move |_, _, _| {
                            let _ = requests_delete.send(Request::DeleteFolder { id: deleting });
                        }),
                )
            })
            .into_any_element()
    }

    fn bulk_bar(&self, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        let selection = &self.table.read(cx).delegate().selection;
        if selection.is_empty() {
            return None;
        }
        let ids = selection.ids();
        let count = ids.len();
        let ids_to_delete = ids.clone();
        let send: Send = {
            let requests = self.requests.clone();
            std::rc::Rc::new(move |edit: v1::edit_rules::Edit| {
                let _ = requests.send(Request::EditRules(v1::EditRules {
                    ids: ids.clone(),
                    edit: Some(edit),
                }));
            })
        };
        let button = |id: &'static str, label: &'static str, edit: v1::edit_rules::Edit| {
            let send = send.clone();
            Button::new(id)
                .small()
                .ghost()
                .label(label)
                .on_click(move |_, _, _| send(edit))
        };
        let move_to = {
            let send = send.clone();
            let model = self.model.clone();
            Button::new("bulk-move")
                .small()
                .ghost()
                .label("Move to…")
                // The folders are listed when the menu opens, not for every frame drawn.
                .dropdown_menu(move |menu, _, cx| {
                    let list = v1::RuleList {
                        folders: model.read(cx).rules.folders.clone(),
                        rules: Vec::new(),
                    };
                    let mut menu = menu.item(PopupMenuItem::new("(top level)").on_click({
                        let send = send.clone();
                        move |_, _, _| {
                            send(v1::edit_rules::Edit::Move(v1::MoveRules { folder: None }));
                        }
                    }));
                    for (folder, _) in ordered(&list.folders)
                        .into_iter()
                        .filter(|(f, _)| !f.locked)
                    {
                        let send = send.clone();
                        let path = folder_path(&list, Some(folder.id));
                        menu = menu.item(PopupMenuItem::new(path).on_click(move |_, _, _| {
                            send(v1::edit_rules::Edit::Move(v1::MoveRules {
                                folder: Some(folder.id),
                            }));
                        }));
                    }
                    menu
                })
        };
        let action = action_menu(send.clone());
        let expires = expires_menu(send.clone());
        let table = self.table.clone();
        Some(
            h_flex()
                .px_2()
                .py_1()
                .gap_1()
                .bg(cx.theme().muted)
                .child(div().pr_2().child(format!("{count} selected")))
                .child(button(
                    "bulk-on",
                    "Enable",
                    v1::edit_rules::Edit::Enabled(true),
                ))
                .child(button(
                    "bulk-off",
                    "Disable",
                    v1::edit_rules::Edit::Enabled(false),
                ))
                .child(move_to)
                .child(action)
                .child(expires)
                .child(self.delete_button(ids_to_delete))
                .child(div().flex_1())
                .child(
                    Button::new("bulk-clear")
                        .small()
                        .ghost()
                        .label("Clear")
                        .on_click(move |_, _, cx| {
                            table.update(cx, |table, cx| {
                                table.delegate_mut().selection.clear();
                                cx.notify();
                            });
                        }),
                )
                .into_any_element(),
        )
    }
}

/// "1 rule", "3 rules".
fn rules_count(count: usize) -> String {
    if count == 1 {
        "1 rule".to_owned()
    } else {
        format!("{count} rules")
    }
}

gpui::actions!(
    rules,
    [
        /// Ctrl+A in the rules table: every rule shown.
        SelectAllRules,
        /// The Delete key in the rules table: the rules selected, after asking.
        DeleteSelectedRules,
        /// Escape in the rules table (the table itself has no selection of its own to clear first).
        ClearRuleSelection
    ]
);

/// Where the rules table's keys apply: while it (or a row in it) has focus.
const KEYS: &str = "RulesTable";

/// The rules table's keys, as on any desktop: Ctrl+A selects every rule shown, Delete deletes the selection (after
/// asking), Escape clears it.
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        gpui::KeyBinding::new("ctrl-a", SelectAllRules, Some(KEYS)),
        gpui::KeyBinding::new("delete", DeleteSelectedRules, Some(KEYS)),
        gpui::KeyBinding::new("escape", ClearRuleSelection, Some(KEYS)),
    ]);
}

/// Asks before deleting the rules selected, then deletes them in one change (one entry of the history, undone
/// together).
fn delete_dialog(
    ids: Vec<u64>,
    requests: mpsc::Sender<Request>,
    table: Entity<TableState<RulesTable>>,
    window: &mut Window,
    cx: &mut App,
) {
    if ids.is_empty() {
        return;
    }
    let title = format!("Delete {}?", rules_count(ids.len()));
    window.open_dialog(cx, move |dialog, _, cx| {
        let (ids, requests, table) = (ids.clone(), requests.clone(), table.clone());
        dialog
            .title(title.clone())
            .w(px(420.))
            .child(
                div()
                    .text_color(cx.theme().muted_foreground)
                    .child(if ids.len() == 1 {
                        "Undo in History brings it back."
                    } else {
                        "One change: Undo in History brings them all back."
                    }),
            )
            .footer(
                h_flex()
                    .w_full()
                    .gap_2()
                    .justify_end()
                    .child(
                        Button::new("delete-rules-cancel")
                            .label("Cancel")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("delete-rules-confirm")
                            .danger()
                            .label("Delete")
                            .on_click(move |_, window, cx| {
                                let _ = requests.send(Request::EditRules(v1::EditRules {
                                    ids: ids.clone(),
                                    edit: Some(v1::edit_rules::Edit::Delete(true)),
                                }));
                                table.update(cx, |table, cx| {
                                    table.delegate_mut().selection.clear();
                                    cx.notify();
                                });
                                window.close_dialog(cx);
                            }),
                    ),
            )
    });
}

/// Sends a bulk change of the rules selected.
type Send = std::rc::Rc<dyn Fn(v1::edit_rules::Edit)>;

fn action_menu(send: Send) -> impl IntoElement {
    Button::new("bulk-action")
        .small()
        .ghost()
        .label("Action…")
        .dropdown_menu(move |menu, _, _| {
            let mut menu = menu;
            for (label, action) in [
                ("Allow", v1::Action::Allow),
                ("Deny", v1::Action::Deny),
                ("Reject", v1::Action::Reject),
            ] {
                let send = send.clone();
                menu = menu.item(PopupMenuItem::new(label).on_click(move |_, _, _| {
                    send(v1::edit_rules::Edit::Action(action.into()));
                }));
            }
            menu
        })
}

fn expires_menu(send: Send) -> impl IntoElement {
    Button::new("bulk-expires")
        .small()
        .ghost()
        .label("Expires…")
        .dropdown_menu(move |menu, _, _| {
            let mut menu = menu;
            for (label, duration) in [
                ("In an hour", v1::Duration::Hour),
                ("In 12 hours", v1::Duration::HalfDay),
                ("When the node restarts", v1::Duration::UntilRestart),
                ("Never", v1::Duration::Forever),
            ] {
                let send = send.clone();
                menu = menu.item(PopupMenuItem::new(label).on_click(move |_, _, _| {
                    send(v1::edit_rules::Edit::Expires(duration.into()));
                }));
            }
            menu
        })
}

/// The rules, as CSV.
fn rules_csv(list: &v1::RuleList) -> String {
    let rows = list.rules.iter().map(|rule| {
        vec![
            folder_path(list, rule.folder)
                .trim_end_matches('/')
                .to_owned(),
            rule.name.clone(),
            if rule.enabled { "on" } else { "off" }.to_owned(),
            v1::Action::try_from(rule.action).map_or_else(
                |_| String::new(),
                |a| a.as_str_name().trim_start_matches("ACTION_").to_lowercase(),
            ),
            tier_name(rule.tier()).to_owned(),
            conditions(rule.conditions.as_ref()),
            expiry_text(rule, now_ms()),
        ]
    });
    crate::csv::table(
        &[
            "folder",
            "name",
            "enabled",
            "action",
            "tier",
            "conditions",
            "expires",
        ],
        rows,
    )
}

/// The folders depth first, by name, with their depth.
fn ordered(folders: &[v1::Folder]) -> Vec<(v1::Folder, usize)> {
    let mut children: std::collections::HashMap<Option<u64>, Vec<&v1::Folder>> =
        std::collections::HashMap::new();
    for folder in folders {
        children.entry(folder.parent).or_default().push(folder);
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| a.name.cmp(&b.name));
    }
    // Depth first, without recursion; a cycle (never sent, but) can't loop: each folder is visited once.
    let mut out = Vec::with_capacity(folders.len());
    let mut visited = BTreeSet::new();
    let mut stack: Vec<(&v1::Folder, usize)> = children
        .get(&None)
        .map_or_else(Vec::new, |top| top.iter().rev().map(|f| (*f, 0)).collect());
    while let Some((folder, depth)) = stack.pop() {
        if !visited.insert(folder.id) {
            continue;
        }
        out.push((folder.clone(), depth));
        if let Some(below) = children.get(&Some(folder.id)) {
            stack.extend(below.iter().rev().map(|f| (*f, depth + 1)));
        }
    }
    out
}

/// Asks for a new folder's name, in `parent`.
fn new_folder(
    requests: mpsc::Sender<Request>,
    parent: Option<u64>,
    window: &mut Window,
    cx: &mut App,
) {
    let name = cx.new(|cx| InputState::new(window, cx).placeholder("Name"));
    window.open_dialog(cx, move |dialog, _, _| {
        let (name, requests) = (name.clone(), requests.clone());
        dialog
            .title("New folder")
            .w(px(420.))
            .child(Input::new(&name))
            .footer(
                h_flex()
                    .w_full()
                    .gap_2()
                    .justify_end()
                    .child(
                        Button::new("folder-cancel")
                            .label("Cancel")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(Button::new("folder-add").primary().label("Add").on_click(
                        move |_, window, cx| {
                            let text = name.read(cx).value().trim().to_owned();
                            if !text.is_empty() {
                                let _ = requests.send(Request::AddFolder(v1::Folder {
                                    parent,
                                    name: text,
                                    enabled: true,
                                    ..v1::Folder::default()
                                }));
                            }
                            window.close_dialog(cx);
                        },
                    )),
            )
    });
}

impl RulesPage {
    /// The bulk bar's Delete: asks first.
    fn delete_button(&self, ids: Vec<u64>) -> Button {
        let (requests, table) = (self.requests.clone(), self.table.clone());
        Button::new("bulk-delete")
            .small()
            .ghost()
            .label(format!("Delete {}", rules_count(ids.len())))
            .tooltip("Delete (the Delete key)")
            .on_click(move |_, window, cx| {
                delete_dialog(ids.clone(), requests.clone(), table.clone(), window, cx);
            })
    }

    /// The table, with its keys: Ctrl+A, Delete and Escape.
    fn table_area(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .key_context(KEYS)
            .flex_1()
            .min_h_0()
            .w_full()
            .on_action(cx.listener(|page, _: &SelectAllRules, _, cx| {
                page.table.update(cx, |table, cx| {
                    let shown = table.delegate().shown(cx);
                    table.delegate_mut().selection.select_all(&shown);
                    cx.notify();
                });
            }))
            .on_action(cx.listener(|page, _: &DeleteSelectedRules, window, cx| {
                let ids = page.table.read(cx).delegate().selection.ids();
                delete_dialog(ids, page.requests.clone(), page.table.clone(), window, cx);
            }))
            .on_action(cx.listener(|page, _: &ClearRuleSelection, _, cx| {
                page.table.update(cx, |table, cx| {
                    table.delegate_mut().selection.clear();
                    cx.notify();
                });
            }))
            .child(DataTable::new(&self.table))
    }

    /// Import from OpenSnitch, with a preview.
    fn import_button(&self) -> Button {
        let (requests, model) = (self.requests.clone(), self.model.clone());
        Button::new("import")
            .small()
            .label("Import…")
            .tooltip("OpenSnitch's rules and system firewall, with a preview")
            .on_click(move |_, window, cx| {
                crate::views::import::open(&model, requests.clone(), window, cx);
            })
    }
}

impl Render for RulesPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let hints = crate::views::query::hints(
            &self.search,
            &crate::views::query::RULE_KEYS,
            self.error_span.as_ref(),
            window,
            cx,
        );
        let tree = self.tree(cx);
        let bulk = self.bulk_bar(cx);
        let (model, requests) = (self.model.clone(), self.requests.clone());
        let (lint_model, lint_requests) = (self.model.clone(), self.requests.clone());
        let table = self.table.clone();
        h_flex()
            .size_full()
            .child(tree)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .w_full()
                            .flex_wrap()
                            .px_4()
                            .py_2()
                            .gap_2()
                            .child(
                                Button::new("select-all")
                                    .small()
                                    .ghost()
                                    .label("Select all")
                                    .on_click(move |_, _, cx| {
                                        table.update(cx, |table, cx| {
                                            let shown = table.delegate().shown(cx);
                                            table.delegate_mut().selection.toggle_all(&shown);
                                            cx.notify();
                                        });
                                    }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(280.))
                                    .child(Input::new(&self.search).cleanable(true)),
                            )
                            .child(self.import_button())
                            .child({
                                let model = self.model.clone();
                                Button::new("rules-csv")
                                    .small()
                                    .ghost()
                                    .label("Copy CSV")
                                    .on_click(move |_, _, cx| {
                                        let csv = rules_csv(&model.read(cx).rules);
                                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(csv));
                                    })
                            })
                            .child(
                                Button::new("lint")
                                    .small()
                                    .label("Check rules")
                                    .tooltip("Duplicates, redundant and shadowed rules, missing binaries, unused rules")
                                    .on_click(move |_, window, cx| {
                                        crate::views::lint::open(
                                            lint_model.clone(),
                                            lint_requests.clone(),
                                            window,
                                            cx,
                                        );
                                    }),
                            )
                            .child(
                                Button::new("new-rule")
                                    .small()
                                    .primary()
                                    .label("New rule")
                                    .on_click(move |_, window, cx| {
                                        crate::views::editor::open(
                                            model.clone(),
                                            requests.clone(),
                                            None,
                                            window,
                                            cx,
                                        );
                                    }),
                            ),
                    )
                    .child(div().px_4().child(hints))
                    .children(self.error.clone().map(|error| {
                        div()
                            .px_4()
                            .text_sm()
                            .text_color(cx.theme().danger)
                            .child(error)
                    }))
                    .children(bulk)
                    .child(self.table_area(cx)),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_select_as_on_a_desktop() {
        let order = [10, 20, 30, 40, 50];
        let mut s = Selection::default();
        // A click selects that rule alone.
        s.click_row(20, &order, false, false);
        s.click_row(30, &order, false, false);
        assert_eq!(s.ids(), vec![30]);
        // Shift: from the last clicked to this one, instead of what was selected.
        s.click_row(50, &order, false, true);
        assert_eq!(s.ids(), vec![30, 40, 50]);
        s.click_row(10, &order, false, true);
        assert_eq!(s.ids(), vec![10, 20, 30]);
        // Ctrl: one rule in or out, and the next range starts there.
        s.click_row(20, &order, true, false);
        assert_eq!(s.ids(), vec![10, 30]);
        s.click_row(50, &order, true, false);
        assert_eq!(s.ids(), vec![10, 30, 50]);
        // Ctrl and Shift: a range added.
        s.click_row(40, &order, false, false);
        s.click_row(10, &order, true, false);
        s.click_row(20, &order, true, true);
        assert_eq!(s.ids(), vec![10, 20, 40]);
        // A locked rule (not selectable) clears it; Ctrl+A takes every rule shown.
        s.click_row(99, &order, false, false);
        assert!(s.is_empty());
        s.select_all(&order);
        assert_eq!(s.ids(), order.to_vec());
    }

    #[test]
    fn temporary_rules_say_when_they_end() {
        let now = now_ms();
        let rule = |expires_ms, until_restart| v1::Rule {
            expires_ms,
            until_restart,
            ..v1::Rule::default()
        };
        assert!(!temporary(&rule(None, false)));
        assert_eq!(expiry_text(&rule(None, false), now), "");
        assert!(temporary(&rule(None, true)));
        assert_eq!(expiry_text(&rule(None, true), now), "until restart");
        let later = rule(Some(now + 60_000), false);
        assert!(temporary(&later));
        assert!(expiry_text(&later, now).starts_with("until "));
        assert!(expiry_text(&rule(Some(now - 1), false), now).starts_with("expired "));
        // Another day: with its date.
        assert_eq!(
            end_time(now + 3 * 86_400_000, now).len(),
            "2026-11-20 09:00".len()
        );
    }

    #[test]
    fn rules_read_with_their_folders_and_conditions() {
        let list = v1::RuleList {
            folders: vec![
                v1::Folder {
                    id: 1,
                    name: "Apps".to_owned(),
                    ..v1::Folder::default()
                },
                v1::Folder {
                    id: 2,
                    parent: Some(1),
                    name: "curl".to_owned(),
                    ..v1::Folder::default()
                },
            ],
            rules: Vec::new(),
        };
        assert_eq!(folder_path(&list, Some(2)), "Apps/curl/");
        assert_eq!(folder_path(&list, None), "");
        assert_eq!(subtree(&list, 1), BTreeSet::from([1, 2]));
        assert_eq!(
            ordered(&list.folders)
                .iter()
                .map(|(f, depth)| (f.id, *depth))
                .collect::<Vec<_>>(),
            vec![(1, 0), (2, 1)]
        );
        let c = v1::Conditions {
            host: vec!["example.com".to_owned()],
            port: vec!["443".to_owned()],
            uid: vec![1000],
            context: v1::Context::Any.into(),
            ..v1::Conditions::default()
        };
        assert_eq!(
            conditions(Some(&c)),
            "host=example.com port=443 uid=1000 context=any"
        );
    }

    #[test]
    fn check_boxes_toggle_and_shift_selects_ranges() {
        let order = [10, 20, 30, 40, 50];
        let mut s = Selection::default();
        s.click(20, &order, false);
        assert_eq!(s.ids(), vec![20]);
        // Shift: from the anchor to here, to the anchor's state.
        s.click(40, &order, true);
        assert_eq!(s.ids(), vec![20, 30, 40]);
        // A plain click toggles one and moves the anchor.
        s.click(30, &order, false);
        assert_eq!(s.ids(), vec![20, 40]);
        // Shift from an unselected anchor clears the range, backwards too.
        s.click(10, &order, true);
        assert_eq!(s.ids(), vec![40]);
        // Shift without an anchor on the list (a search hid it) toggles like a plain click.
        let mut hidden = s.clone();
        hidden.click(50, &[50], true);
        assert_eq!(hidden.ids(), vec![40, 50]);
        // Select all, then all again: none.
        s.toggle_all(&order);
        assert_eq!(s.ids(), order.to_vec());
        s.toggle_all(&order);
        assert!(s.is_empty());
        // Rules that are gone are forgotten, the anchor with them.
        s.click(20, &order, false);
        s.retain(|id| id != 20);
        assert!(s.is_empty());
        s.click(40, &order, true);
        assert_eq!(s.ids(), vec![40]);
    }
}
