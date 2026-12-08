//! Connections the history's queue had no room for, counted rather than lost.
//!
//! A burst of connections faster than the history can write (a load test against a local service makes tens of
//! thousands a second) fills the writer's queue. What doesn't fit is folded here into one entry per kind of
//! connection, alike in everything the rollups keep, with a count: the writer records each kind as one event
//! standing for all of them, so the counts stay right and only the individual rows are missing. A burst is almost
//! always of few kinds; only connections unlike all [`KINDS`] already counted are lost.

use crate::store::{Event, HOUR_MS};
use std::sync::{Mutex, PoisonError};

/// Kinds of connections counted between two turns of the writer, at most.
pub const KINDS: usize = 256;

/// The connections counted since the writer last took them: one event per kind, and how many more like it.
pub struct Spill {
    kinds: Mutex<Vec<(Event, u64)>>,
}

impl Default for Spill {
    fn default() -> Self {
        Self {
            kinds: Mutex::new(Vec::with_capacity(KINDS)),
        }
    }
}

impl Spill {
    /// Counts `event`. Without allocating: false when it is unlike all [`KINDS`] kinds already counted.
    pub fn add(&self, event: Event) -> bool {
        let mut kinds = self.kinds.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, more)) = kinds.iter_mut().find(|(kept, _)| alike(kept, &event)) {
            *more += 1;
            return true;
        }
        if kinds.len() < KINDS {
            kinds.push((event, 0));
            return true;
        }
        false
    }

    /// Moves what was counted into `into`, which must be empty; its capacity is what the next counting gets, so
    /// it should have [`KINDS`].
    pub fn take(&self, into: &mut Vec<(Event, u64)>) {
        debug_assert!(into.is_empty());
        let mut kinds = self.kinds.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::swap(&mut *kinds, into);
    }
}

/// Whether two connections are the same in the rollups (and in the alerts' and the rules' hits).
fn alike(a: &Event, b: &Event) -> bool {
    a.time_ms / HOUR_MS == b.time_ms / HOUR_MS
        && a.port == b.port
        && a.protocol == b.protocol
        && a.uid == b.uid
        && a.action == b.action
        && a.source == b.source
        && a.rule == b.rule
        && a.exe == b.exe
        && a.host == b.host
        && a.container == b.container
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Source;
    use snitchhiker_core::rule::Action;
    use std::sync::Arc;

    fn event(port: u16) -> Event {
        Event {
            time_ms: 1_000,
            exe: Arc::from("/usr/bin/load"),
            host: None,
            uid: 1000,
            pid: 7,
            protocol: 6,
            address: "127.0.0.1".parse().unwrap(),
            port,
            context: 0,
            action: Action::Allow,
            source: Source::Rule,
            rule: Some(3),
            cookie: None,
            container: None,
            interface: None,
        }
    }

    #[test]
    fn a_burst_of_alike_connections_is_one_kind_with_a_count() {
        let spill = Spill::default();
        for _ in 0..10_000 {
            assert!(spill.add(event(8080)));
        }
        assert!(spill.add(event(8081)));
        let mut taken = Vec::with_capacity(KINDS);
        spill.take(&mut taken);
        let counts: Vec<(u16, u64)> = taken.iter().map(|(e, more)| (e.port, *more)).collect();
        assert_eq!(counts, [(8080, 9_999), (8081, 0)]);
        // Taken: counting starts over.
        taken.clear();
        spill.take(&mut taken);
        assert!(taken.is_empty());
    }

    #[test]
    fn connections_unlike_all_kinds_counted_are_lost() {
        let spill = Spill::default();
        for port in 0..KINDS {
            assert!(spill.add(event(u16::try_from(port).unwrap())));
        }
        assert!(!spill.add(event(u16::MAX)));
        // Those of a kind already counted still are.
        assert!(spill.add(event(0)));
    }

    #[test]
    fn connections_of_another_hour_are_another_kind() {
        let spill = Spill::default();
        let mut later = event(8080);
        later.time_ms += HOUR_MS;
        assert!(spill.add(event(8080)));
        assert!(spill.add(later));
        let mut taken = Vec::with_capacity(KINDS);
        spill.take(&mut taken);
        assert_eq!(taken.len(), 2);
    }
}
