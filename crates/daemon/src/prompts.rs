//! Prompts: connections no rule decides, held until a client answers or the prompt times out.
//!
//! Connections of the same program and user to the same destination, port and protocol join one prompt: one question
//! for a burst of connections, and for the retransmissions of a held SYN. "The same program" is the program as a rule
//! from the prompt names it (its path generalised), so the versions of a program running side by side are one
//! question. Different prompts are independent: there is no "already asking" lock that makes every other connection
//! get a default.
//!
//! A prompt is settled without an answer when the rules change so that they decide it (a rule made from another
//! prompt, or by hand): what it holds is decided as the rules say.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use snitchhiker_core::engine::OwnedFacts;
use snitchhiker_core::rule::{Action, RuleId};
use snitchhiker_core::suggest::Suggestion;
use snitchhiker_netfilter::queue::{Verdict, VerdictWriter};
use snitchhiker_proto::v1;
use tracing::warn;

use crate::store::Event;

/// Prompts open at once at most: past this, connections are decided as if their prompt timed out. A flood of new
/// destinations costs a bounded amount of memory and queue space.
pub const MAX_PROMPTS: usize = 1024;
/// Packets one prompt holds at most (retransmissions, a burst of datagrams); the rest are decided the same way.
pub const MAX_HELD: usize = 64;
/// How long after it opened a prompt can be given to be answered at most ([`Broker::extend`]): held connections
/// take queue space, and their programs wait.
pub const MAX_WAIT: Duration = Duration::from_secs(600);
/// Executables one prompt holds connections of at most (the versions of a program running at once).
pub const MAX_EXES: usize = 16;

/// A packet waiting for a prompt's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Which of the broker's writers answers it: the daemon's queues first (0 for the first), then those of the
    /// namespaces it manages, each under a number of its own.
    pub queue: usize,
    pub id: u32,
}

/// What makes connections the same question.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PromptKey {
    /// The program as rules name it: its path generalised.
    pub program: Arc<str>,
    pub uid: u32,
    /// The host name, or the address when there is none.
    pub destination: String,
    pub port: u16,
    pub protocol: u8,
    /// The container it comes from (its identity's key): the same program in two containers is asked about twice.
    pub container: Option<Arc<str>>,
}

/// A prompt waiting for an answer.
#[derive(Debug)]
pub struct Pending {
    pub prompt: v1::Prompt,
    pub suggestions: Vec<Suggestion>,
    /// The connection as the history records it once decided.
    pub event: Event,
    key: PromptKey,
    packets: Vec<Held>,
    /// What is known of the connections held, one for each executable: what the rules are asked again when they
    /// change.
    facts: Vec<OwnedFacts>,
    expires: Instant,
}

/// What [`Broker::hold`] needs to open a prompt: built only when a new prompt is opened.
pub struct NewPrompt {
    pub prompt: v1::Prompt,
    pub suggestions: Vec<Suggestion>,
    pub event: Event,
    pub facts: OwnedFacts,
}

#[derive(Default)]
struct State {
    by_key: HashMap<PromptKey, u64>,
    pending: HashMap<u64, Pending>,
}

pub struct Broker {
    state: Mutex<State>,
    wake: Condvar,
    writers: std::sync::RwLock<HashMap<usize, Arc<Mutex<VerdictWriter>>>>,
    /// The number of the next writer added. Never one used before: a prompt may still hold packets of a queue that is
    /// gone, and every queue numbers its packets from 1.
    next_writer: AtomicUsize,
    /// How long a prompt waits, in ms (the policy changes it while the daemon runs).
    timeout_ms: AtomicU64,
    next: AtomicU64,
}

/// What became of a held packet.
#[derive(Debug, PartialEq)]
pub enum Hold {
    /// It opened a prompt (to publish).
    Opened(v1::Prompt),
    /// It joined the open prompt with this id.
    Joined(u64),
    /// It joined an open prompt as another executable of its program: the prompt as it is now (to publish again).
    Grew(v1::Prompt),
    /// Too many prompts are open, or this one holds too many packets: not held.
    Full,
}

impl Broker {
    /// A broker deciding packets through `writers` (one per queue, in queue order).
    #[must_use]
    pub fn new(writers: Vec<VerdictWriter>, timeout: Duration) -> Self {
        Self {
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            next_writer: AtomicUsize::new(writers.len()),
            writers: std::sync::RwLock::new(
                writers
                    .into_iter()
                    .map(|w| Arc::new(Mutex::new(w)))
                    .enumerate()
                    .collect(),
            ),
            timeout_ms: AtomicU64::new(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
            next: AtomicU64::new(0),
        }
    }

    /// Adds the writer of another queue (a managed namespace's); the index its packets are held under.
    pub fn add_writer(&self, writer: VerdictWriter) -> usize {
        let index = self.next_writer.fetch_add(1, Ordering::Relaxed);
        self.writers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(index, Arc::new(Mutex::new(writer)));
        index
    }

    /// Removes a writer [`Broker::add_writer`] added (its queue is gone: its packets with it).
    pub fn remove_writer(&self, index: usize) {
        self.writers
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&index);
    }

    /// How long prompts opened from now on wait.
    pub fn set_timeout(&self, timeout: Duration) {
        self.timeout_ms.store(
            u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Holds a packet for the prompt of `key`, opening one (with `open`, called only then) if none is open.
    /// `exe` is the executable connecting, and `facts` what is known of the connection (called only for the first
    /// connection of each executable).
    pub fn hold(
        &self,
        key: PromptKey,
        packet: Held,
        now_ms: u64,
        exe: &str,
        open: impl FnOnce() -> NewPrompt,
        facts: impl FnOnce() -> OwnedFacts,
    ) -> Hold {
        let mut state = self.lock();
        if let Some(pending) = state
            .by_key
            .get(&key)
            .copied()
            .and_then(|id| state.pending.get_mut(&id))
        {
            if pending.packets.len() >= MAX_HELD {
                return Hold::Full;
            }
            let known = pending.facts.iter().any(|f| f.exe == exe);
            if !known && pending.facts.len() >= MAX_EXES {
                return Hold::Full;
            }
            pending.packets.push(packet);
            pending.prompt.waiting = u32::try_from(pending.packets.len()).unwrap_or(u32::MAX);
            if known {
                return Hold::Joined(pending.prompt.id);
            }
            pending.facts.push(facts());
            pending.prompt.exes.push(exe.to_owned());
            return Hold::Grew(pending.prompt.clone());
        }
        if state.pending.len() >= MAX_PROMPTS {
            return Hold::Full;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let NewPrompt {
            mut prompt,
            suggestions,
            event,
            facts,
        } = open();
        let timeout_ms = self.timeout_ms.load(Ordering::Relaxed);
        prompt.id = id;
        prompt.created_ms = now_ms;
        prompt.expires_ms = now_ms.saturating_add(timeout_ms);
        prompt.waiting = 1;
        prompt.exes = vec![facts.exe.clone()];
        state.by_key.insert(key.clone(), id);
        state.pending.insert(
            id,
            Pending {
                prompt: prompt.clone(),
                suggestions,
                event,
                key,
                packets: vec![packet],
                facts: vec![facts],
                expires: Instant::now() + Duration::from_millis(timeout_ms),
            },
        );
        drop(state);
        self.wake.notify_all();
        Hold::Opened(prompt)
    }

    /// Looks at an open prompt without taking it; `None` when there is none with that id.
    pub fn peek<R>(&self, id: u64, look: impl FnOnce(&Pending) -> R) -> Option<R> {
        self.lock().pending.get(&id).map(look)
    }

    /// Sets an agent's note on an open prompt; the prompt as it is now, or `None` when it isn't open.
    pub fn annotate(&self, id: u64, note: &str) -> Option<v1::Prompt> {
        let mut state = self.lock();
        let pending = state.pending.get_mut(&id)?;
        note.clone_into(&mut pending.prompt.agent_note);
        Some(pending.prompt.clone())
    }

    /// Whether a prompt is open.
    #[must_use]
    pub fn is_open(&self, id: u64) -> bool {
        self.lock().pending.contains_key(&id)
    }

    /// Takes a prompt to answer it; `None` when it was answered already (or timed out).
    pub fn take(&self, id: u64) -> Option<Pending> {
        let mut state = self.lock();
        let pending = state.pending.remove(&id)?;
        state.by_key.remove(&pending.key);
        Some(pending)
    }

    /// Takes the prompts the rules decide now (`decide` says what they do with a connection): those whose every
    /// executable they decide, and the same way. With what was decided, and by which rule (the first executable's).
    pub fn settle(
        &self,
        decide: impl Fn(&OwnedFacts) -> Option<(Action, RuleId)>,
    ) -> Vec<(Pending, Action, RuleId)> {
        let mut state = self.lock();
        let decided: Vec<(u64, Action, RuleId)> = state
            .pending
            .iter()
            .filter_map(|(id, pending)| {
                let mut decisions = pending.facts.iter().map(&decide);
                let (action, rule) = decisions.next()??;
                decisions
                    .all(|d| d.is_some_and(|(other, _)| other == action))
                    .then_some((*id, action, rule))
            })
            .collect();
        decided
            .into_iter()
            .filter_map(|(id, action, rule)| {
                let pending = state.pending.remove(&id)?;
                state.by_key.remove(&pending.key);
                Some((pending, action, rule))
            })
            .collect()
    }

    /// Gives a prompt until `until_ms` (Unix ms) to be answered, never more than [`MAX_WAIT`] after it opened nor
    /// less than it has: the prompt as it is now, or `None` when it isn't open.
    pub fn extend(&self, id: u64, until_ms: u64, now_ms: u64) -> Option<v1::Prompt> {
        let mut state = self.lock();
        let pending = state.pending.get_mut(&id)?;
        let limit = pending
            .prompt
            .created_ms
            .saturating_add(u64::try_from(MAX_WAIT.as_millis()).unwrap_or(u64::MAX));
        let until_ms = until_ms.min(limit).max(pending.prompt.expires_ms);
        if until_ms != pending.prompt.expires_ms {
            pending.prompt.expires_ms = until_ms;
            pending.expires =
                Instant::now() + Duration::from_millis(until_ms.saturating_sub(now_ms));
        }
        let prompt = pending.prompt.clone();
        drop(state);
        self.wake.notify_all();
        Some(prompt)
    }

    /// Waits until prompts time out, and takes them.
    pub fn wait_expired(&self) -> Vec<Pending> {
        let mut state = self.lock();
        loop {
            let now = Instant::now();
            let expired: Vec<u64> = state
                .pending
                .iter()
                .filter(|(_, p)| p.expires <= now)
                .map(|(id, _)| *id)
                .collect();
            if !expired.is_empty() {
                return expired
                    .into_iter()
                    .filter_map(|id| {
                        let pending = state.pending.remove(&id)?;
                        state.by_key.remove(&pending.key);
                        Some(pending)
                    })
                    .collect();
            }
            let next = state
                .pending
                .values()
                .map(|p| p.expires)
                .min()
                .map_or(Duration::from_secs(3600), |at| {
                    at.saturating_duration_since(now)
                });
            state = self
                .wake
                .wait_timeout(state, next)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Gives every packet of a prompt its verdict.
    pub fn release(&self, pending: &Pending, verdict: Verdict) {
        for held in &pending.packets {
            let Some(writer) = self
                .writers
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&held.queue)
                .cloned()
            else {
                continue;
            };
            let mut writer = writer.lock().unwrap_or_else(PoisonError::into_inner);
            // Let through: a connection that waited for its name (`late`) stops being queued.
            let mark = (verdict == Verdict::Accept)
                .then_some((0, snitchhiker_netfilter::queue::AWAITING_NAME));
            if let Err(error) = writer.verdict_marking(held.id, verdict, mark) {
                warn!(%error, queue = writer.number(), "deciding a held packet");
            }
        }
    }

    /// The open prompts.
    #[must_use]
    pub fn list(&self) -> Vec<v1::Prompt> {
        self.lock()
            .pending
            .values()
            .map(|p| p.prompt.clone())
            .collect()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.lock().pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Source;
    use snitchhiker_core::rule::ContextKind;

    fn key(port: u16) -> PromptKey {
        PromptKey {
            program: Arc::from("/usr/bin/curl"),
            uid: 1000,
            destination: "example.com".to_owned(),
            port,
            protocol: 6,
            container: None,
        }
    }

    fn facts(exe: &str) -> OwnedFacts {
        OwnedFacts {
            exe: exe.to_owned(),
            apps: vec![],
            cmdline: String::new(),
            ancestors: vec![],
            lineage: vec![],
            uid: 1000,
            home: None,
            hosts: vec![Arc::from("example.com")],
            address: "198.51.100.7".parse().unwrap(),
            port: 443,
            protocol: 6,
            context: ContextKind::Host,
            container: None,
            vm: None,
            netns: None,
            sha256: None,
            writable: false,
        }
    }

    fn new_prompt() -> NewPrompt {
        NewPrompt {
            prompt: v1::Prompt::default(),
            suggestions: vec![],
            event: Event {
                time_ms: 0,
                exe: Arc::from("/usr/bin/curl"),
                host: None,
                uid: 1000,
                pid: 1,
                protocol: 6,
                address: "198.51.100.7".parse().unwrap(),
                port: 443,
                context: 0,
                action: snitchhiker_core::rule::Action::Deny,
                source: Source::Policy,
                rule: None,
                cookie: None,
                container: None,
                interface: None,
            },
            facts: facts("/usr/bin/curl"),
        }
    }

    fn hold(broker: &Broker, key: PromptKey, id: u32, now_ms: u64) -> Hold {
        broker.hold(
            key,
            Held { queue: 0, id },
            now_ms,
            "/usr/bin/curl",
            new_prompt,
            || facts("/usr/bin/curl"),
        )
    }

    #[test]
    fn the_same_question_is_asked_once() {
        let broker = Broker::new(vec![], Duration::from_secs(30));
        let Hold::Opened(prompt) = hold(&broker, key(443), 1, 1000) else {
            panic!("no prompt opened");
        };
        assert_eq!((prompt.created_ms, prompt.expires_ms), (1000, 31_000));
        assert_eq!(hold(&broker, key(443), 2, 1001), Hold::Joined(prompt.id));
        assert!(matches!(hold(&broker, key(80), 3, 1002), Hold::Opened(_)));
        assert_eq!(broker.count(), 2);
        let taken = broker.take(prompt.id).unwrap();
        assert_eq!(taken.packets.len(), 2);
        assert_eq!(taken.prompt.waiting, 2);
        assert!(broker.take(prompt.id).is_none());
        // Answered: the next connection opens a new prompt.
        assert!(matches!(hold(&broker, key(443), 4, 2000), Hold::Opened(_)));
    }

    #[test]
    fn versions_of_a_program_are_one_question() {
        let broker = Broker::new(vec![], Duration::from_secs(30));
        let Hold::Opened(prompt) = hold(&broker, key(443), 1, 0) else {
            panic!("no prompt opened");
        };
        let other = "/home/ada/.local/share/claude/versions/2.1.330";
        let grew = broker.hold(
            key(443),
            Held { queue: 0, id: 2 },
            1,
            other,
            new_prompt,
            || facts(other),
        );
        let Hold::Grew(grown) = grew else {
            panic!("not grown: {grew:?}");
        };
        assert_eq!(grown.id, prompt.id);
        assert_eq!(
            grown.exes,
            vec!["/usr/bin/curl".to_owned(), other.to_owned()]
        );
        // Known now: joining again changes nothing to show.
        assert_eq!(
            broker.hold(
                key(443),
                Held { queue: 0, id: 3 },
                2,
                other,
                new_prompt,
                || facts(other)
            ),
            Hold::Joined(prompt.id)
        );
    }

    #[test]
    fn prompts_the_rules_decide_are_settled() {
        let broker = Broker::new(vec![], Duration::from_secs(30));
        let Hold::Opened(curl) = hold(&broker, key(443), 1, 0) else {
            panic!("no prompt opened");
        };
        let other = "/opt/other";
        broker.hold(
            key(443),
            Held { queue: 0, id: 2 },
            0,
            other,
            new_prompt,
            || facts(other),
        );
        let Hold::Opened(alone) = hold(&broker, key(80), 3, 0) else {
            panic!("no prompt opened");
        };
        // A rule for curl alone: the prompt holding another program too waits; the one of curl alone is settled.
        let settled = broker.settle(|f| (f.exe == "/usr/bin/curl").then_some((Action::Allow, 7)));
        assert_eq!(settled.len(), 1);
        let (pending, action, rule) = &settled[0];
        assert_eq!(
            (pending.prompt.id, *action, *rule),
            (alone.id, Action::Allow, 7)
        );
        assert!(broker.is_open(curl.id));
        // Both decided, but differently: still asked.
        let split = broker.settle(|f| {
            Some(if f.exe == other {
                (Action::Deny, 8)
            } else {
                (Action::Allow, 7)
            })
        });
        assert!(split.is_empty());
        let both = broker.settle(|_| Some((Action::Deny, 9)));
        assert_eq!(both.len(), 1);
        assert_eq!(broker.count(), 0);
    }

    #[test]
    fn prompts_are_given_more_time_within_a_limit() {
        let broker = Broker::new(vec![], Duration::from_secs(30));
        let Hold::Opened(prompt) = hold(&broker, key(443), 1, 1000) else {
            panic!("no prompt opened");
        };
        assert_eq!(
            broker.extend(prompt.id, 100_000, 2000).unwrap().expires_ms,
            100_000
        );
        // Never less than it has, never past the limit.
        assert_eq!(
            broker.extend(prompt.id, 5000, 2000).unwrap().expires_ms,
            100_000
        );
        let limit = 1000 + u64::try_from(MAX_WAIT.as_millis()).unwrap();
        assert_eq!(
            broker.extend(prompt.id, u64::MAX, 2000).unwrap().expires_ms,
            limit
        );
        assert!(broker.extend(999, 5000, 2000).is_none());
    }

    #[test]
    fn prompts_and_their_packets_are_bounded() {
        let broker = Broker::new(vec![], Duration::from_secs(30));
        for id in 0..MAX_HELD {
            let id = u32::try_from(id).unwrap();
            assert_ne!(hold(&broker, key(443), id, 0), Hold::Full);
        }
        assert_eq!(hold(&broker, key(443), 999, 0), Hold::Full);
        for port in 2000..2000 + u16::try_from(MAX_PROMPTS).unwrap() - 1 {
            assert!(matches!(hold(&broker, key(port), 1, 0), Hold::Opened(_)));
        }
        assert_eq!(broker.count(), MAX_PROMPTS);
        assert_eq!(hold(&broker, key(9999), 1, 0), Hold::Full);
    }

    #[test]
    fn prompts_time_out() {
        let broker = Broker::new(vec![], Duration::from_millis(50));
        hold(&broker, key(443), 1, 0);
        let expired = broker.wait_expired();
        assert_eq!(expired.len(), 1);
        assert_eq!(broker.count(), 0);
    }
}
