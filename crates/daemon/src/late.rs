//! Connections decided once their first data names them: HTTPS (TLS's server name) and HTTP (the `Host`) over TCP to
//! ports 443 and 80, and QUIC (the server name in its Initial packets) to UDP port 443, for connections no DNS answer
//! named and no rule decides by their address. Programs that resolve over HTTPS themselves (browsers' DNS over
//! HTTPS), or with resolvers of their own, are named this way.
//!
//! - **TCP.** The SYN is let through with the connection mark [`AWAITING_NAME`]; the table queues the connection's
//!   packets while it is set. Its first data (the ClientHello or the request, perhaps in two segments) is held until
//!   it names the connection, which is then decided with the name, as a SYN would have been; the verdict clears the
//!   mark. The server sees the handshake, never data. A connection that sends nothing within [`FIRST_DATA`] is
//!   decided without a name, and closed unless that allows it.
//! - **QUIC.** Its first datagrams are queued anyway (a new UDP flow): the Initial packets are decrypted, and held
//!   until their CRYPTO frames give the server name, at most [`MORE_DATA`].
//!
//! Each deciding thread has its own (a flow's packets all go to one queue): no locks. Buffers are kept for reuse, so
//! after warm-up nothing is allocated but the name found.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arrayvec::ArrayVec;
use snitchhiker_core::engine::OwnedFacts;
use snitchhiker_ebpf::FlowKey;
use snitchhiker_netfilter::queue::AWAITING_NAME;
use snitchhiker_netfilter::sockdiag::SocketId;

use crate::sni::{self, Found, LIMIT};
use crate::store::Event;

/// How long a TCP connection may take to send its first data.
pub const FIRST_DATA: Duration = Duration::from_secs(10);
/// How long the rest of a ClientHello begun may take to come.
pub const MORE_DATA: Duration = Duration::from_millis(500);
/// Connections waiting at most, per deciding thread: past this, new ones are decided by their address alone.
pub const MAX_WAITING: usize = 1024;
/// Packets one connection holds at most while waiting.
pub const MAX_HELD: usize = 8;

/// The ports whose connections wait to be named: HTTPS and HTTP over TCP, QUIC over UDP.
#[must_use]
pub fn waits(protocol: u8, port: u16) -> bool {
    matches!(
        (protocol, port),
        (snitchhiker_netfilter::packet::IPPROTO_TCP, 443 | 80)
            | (snitchhiker_netfilter::packet::IPPROTO_UDP, 443)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// The stream starts at this sequence number (the SYN's, plus one).
    Tcp {
        start: u32,
    },
    Quic,
}

/// A connection waiting for its name.
pub struct Waiting {
    /// What was known of it as it began, to decide it with its name.
    pub facts: OwnedFacts,
    pub event: Event,
    /// Its socket, to close it if it isn't allowed.
    pub socket: SocketId,
    /// The packets held (by id, in the order they came), on `queue`.
    pub held: ArrayVec<u32, MAX_HELD>,
    pub queue: usize,
    kind: Kind,
    stream: Box<[u8; LIMIT]>,
    /// The parts of the stream received: (start, end), unordered.
    ranges: ArrayVec<(usize, usize), 16>,
    deadline: Instant,
}

impl Waiting {
    /// Writes data at `offset` in the stream (what lies past [`LIMIT`] is dropped).
    fn put(&mut self, offset: usize, data: &[u8]) {
        let Some(room) = LIMIT.checked_sub(offset) else {
            return;
        };
        let data = data.get(..data.len().min(room)).unwrap_or_default();
        if data.is_empty() {
            return;
        }
        if let Some(target) = self.stream.get_mut(offset..offset + data.len()) {
            target.copy_from_slice(data);
        }
        if self.ranges.try_push((offset, offset + data.len())).is_err() {
            // Too fragmented to follow: the stream is what is contiguous now.
            let prefix = self.prefix();
            self.ranges.clear();
            self.ranges.push((0, prefix));
        }
    }

    /// How much of the stream is there from its start.
    fn prefix(&self) -> usize {
        let mut end = 0;
        loop {
            let next = self
                .ranges
                .iter()
                .filter(|(start, stop)| *start <= end && *stop > end)
                .map(|(_, stop)| *stop)
                .max();
            match next {
                Some(stop) => end = stop,
                None => return end,
            }
        }
    }

    /// What the stream says so far.
    fn found(&self) -> Found<'_> {
        let data = self.stream.get(..self.prefix()).unwrap_or_default();
        let found = match self.kind {
            Kind::Tcp { .. } => sni::stream(data),
            Kind::Quic => sni::handshake(data),
        };
        // A stream as long as is read and still short: it won't say.
        match found {
            Found::More if data.len() >= LIMIT => Found::Nothing,
            found => found,
        }
    }

    /// Whether this is a TCP connection (its accepted packets clear the mark).
    #[must_use]
    pub fn is_tcp(&self) -> bool {
        matches!(self.kind, Kind::Tcp { .. })
    }
}

/// A held packet's verdict to give: (id, verdict, connection mark as (value, mask)).
pub type Release = (
    u32,
    snitchhiker_netfilter::queue::Verdict,
    Option<(u32, u32)>,
);

/// What became of a packet of a connection that may be waiting.
pub enum Step {
    /// It isn't one: decide it as usual.
    No,
    /// Let it through and keep waiting (a TCP packet without data: the handshake's last ACK).
    Pass,
    /// It is held while the connection waits.
    Held,
    /// The connection's name is known, or won't be: decide it (with the packet that completed it, held last).
    Done(Box<Waiting>, Option<Arc<str>>),
}

/// The connections a deciding thread keeps waiting.
#[derive(Default)]
pub struct Late {
    waiting: HashMap<FlowKey, Box<Waiting>>,
    /// Stream buffers for reuse.
    spare: Vec<Box<[u8; LIMIT]>>,
    /// The verdicts of packets held before the one that completed a connection, for the deciding loop to give:
    /// (id, verdict, connection mark).
    pub released: Vec<Release>,
}

impl Late {
    #[must_use]
    pub fn new() -> Self {
        Self {
            waiting: HashMap::with_capacity(MAX_WAITING),
            spare: Vec::new(),
            released: Vec::with_capacity(MAX_HELD),
        }
    }

    fn entry(
        &mut self,
        facts: OwnedFacts,
        event: Event,
        socket: SocketId,
        queue: usize,
        kind: Kind,
        deadline: Instant,
    ) -> Box<Waiting> {
        let stream = self.spare.pop().unwrap_or_else(|| Box::new([0; LIMIT]));
        Box::new(Waiting {
            facts,
            event,
            socket,
            held: ArrayVec::new(),
            queue,
            kind,
            stream,
            ranges: ArrayVec::new(),
            deadline,
        })
    }

    /// Whether another connection can wait.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.waiting.len() < MAX_WAITING
    }

    /// A TCP connection's SYN (sequence number `seq`) is let through; its first data will name it.
    pub fn start_tcp(
        &mut self,
        key: FlowKey,
        (facts, event, socket): (OwnedFacts, Event, SocketId),
        queue: usize,
        seq: u32,
        now: Instant,
    ) {
        let kind = Kind::Tcp {
            start: seq.wrapping_add(1),
        };
        let waiting = self.entry(facts, event, socket, queue, kind, now + FIRST_DATA);
        if let Some(old) = self.waiting.insert(key, waiting) {
            self.recycle(old);
        }
    }

    /// A QUIC connection's first datagram: `Done` with the name when it holds the whole ClientHello, `Held` when the
    /// rest is to come, `No` when it isn't a client's Initial.
    pub fn start_quic(
        &mut self,
        key: FlowKey,
        (facts, event, socket): (OwnedFacts, Event, SocketId),
        (queue, id): (usize, u32),
        datagram: &[u8],
        now: Instant,
    ) -> Step {
        let mut waiting = self.entry(facts, event, socket, queue, Kind::Quic, now + MORE_DATA);
        if !quic_into(&mut waiting, datagram) {
            self.recycle(waiting);
            return Step::No;
        }
        waiting.held.push(id);
        self.settle(key, waiting)
    }

    /// A packet of a connection that may be waiting: a TCP packet the table queued for its mark (`seq`, its data), or
    /// a QUIC datagram.
    pub fn step(&mut self, key: &FlowKey, id: u32, seq: u32, data: &[u8], tcp: bool) -> Step {
        let Some(mut waiting) = self.waiting.remove(key) else {
            return Step::No;
        };
        match waiting.kind {
            Kind::Tcp { start } if tcp => {
                if data.is_empty() {
                    self.waiting.insert(*key, waiting);
                    return Step::Pass;
                }
                let offset = usize::try_from(seq.wrapping_sub(start)).unwrap_or(usize::MAX);
                waiting.put(offset, data);
            }
            Kind::Quic if !tcp => {
                // Another kind of packet (a 0-RTT one) adds nothing, and is held all the same.
                let _ = quic_into(&mut waiting, data);
            }
            _ => {
                self.waiting.insert(*key, waiting);
                return Step::No;
            }
        }
        if waiting.held.try_push(id).is_err() {
            return Step::Done(waiting, None);
        }
        waiting.deadline = waiting.deadline.min(Instant::now() + MORE_DATA);
        self.settle(*key, waiting)
    }

    /// Done when the stream says, else back to waiting.
    fn settle(&mut self, key: FlowKey, waiting: Box<Waiting>) -> Step {
        match waiting.found() {
            Found::Name(name) => {
                let name: Arc<str> = Arc::from(name.to_ascii_lowercase());
                Step::Done(waiting, Some(name))
            }
            Found::Nothing => Step::Done(waiting, None),
            Found::More => {
                self.waiting.insert(key, waiting);
                Step::Held
            }
        }
    }

    /// When the soonest waiting connection is due.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.waiting.values().map(|w| w.deadline).min()
    }

    /// The connections due by `now`, taken out to be decided without a name.
    pub fn expired(&mut self, now: Instant) -> Vec<Box<Waiting>> {
        if self.next_deadline().is_none_or(|due| due > now) {
            return Vec::new();
        }
        let due: Vec<FlowKey> = self
            .waiting
            .iter()
            .filter(|(_, w)| w.deadline <= now)
            .map(|(key, _)| *key)
            .collect();
        due.iter()
            .filter_map(|key| self.waiting.remove(key))
            .collect()
    }

    /// A connection decided: its buffer is kept for the next.
    pub fn recycle(&mut self, waiting: Box<Waiting>) {
        if self.spare.len() < 64 {
            self.spare.push(waiting.stream);
        }
    }

    /// The connection mark a verdict for a packet of `waiting` sets: TCP's let through clear it.
    #[must_use]
    pub fn clearing(
        tcp: bool,
        verdict: snitchhiker_netfilter::queue::Verdict,
    ) -> Option<(u32, u32)> {
        (tcp && verdict == snitchhiker_netfilter::queue::Verdict::Accept)
            .then_some((0, AWAITING_NAME))
    }
}

/// Reads a datagram's Initial into the connection's stream; false when it isn't a client's Initial.
fn quic_into(waiting: &mut Waiting, datagram: &[u8]) -> bool {
    let mut buffer = [0_u8; 2048];
    let Some(initial) = crate::quic::initial(datagram, &mut buffer) else {
        return false;
    };
    let mut parts: ArrayVec<(u64, (usize, usize)), 16> = ArrayVec::new();
    let base = initial.plaintext.as_ptr() as usize;
    crate::quic::crypto(initial.plaintext, |offset, data| {
        let start = data.as_ptr() as usize - base;
        let _ = parts.try_push((offset, (start, start + data.len())));
    });
    for (offset, (start, end)) in parts {
        if let (Ok(offset), Some(data)) =
            (usize::try_from(offset), initial.plaintext.get(start..end))
        {
            waiting.put(offset, data);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Source;
    use snitchhiker_core::rule::{Action, ContextKind};

    fn key(port: u16, protocol: u8) -> FlowKey {
        FlowKey {
            netns: 1,
            protocol,
            source_port: port,
            destination: "203.0.113.9".parse().unwrap(),
            destination_port: 443,
        }
    }

    fn begun() -> (OwnedFacts, Event, SocketId) {
        let address = "203.0.113.9".parse().unwrap();
        let facts = OwnedFacts {
            exe: "/usr/bin/chromium".to_owned(),
            apps: vec![],
            cmdline: String::new(),
            ancestors: vec![],
            lineage: vec![],
            uid: 1000,
            home: None,
            hosts: vec![],
            address,
            port: 443,
            protocol: 6,
            context: ContextKind::Host,
            container: None,
            vm: None,
            netns: None,
            sha256: None,
            writable: false,
        };
        let event = Event {
            time_ms: 0,
            exe: Arc::from("/usr/bin/chromium"),
            host: None,
            uid: 1000,
            pid: 7,
            protocol: 6,
            address,
            port: 443,
            context: 0,
            action: Action::Deny,
            source: Source::Policy,
            rule: None,
            cookie: None,
            container: None,
            interface: None,
        };
        let socket = SocketId {
            protocol: 6,
            local: "192.0.2.1".parse().unwrap(),
            local_port: 40000,
            remote: address,
            remote_port: 443,
        };
        (facts, event, socket)
    }

    fn record(message: &[u8]) -> Vec<u8> {
        let mut record = vec![22, 3, 1];
        record.extend(u16::try_from(message.len()).unwrap().to_be_bytes());
        record.extend(message);
        record
    }

    #[test]
    fn a_tcp_connection_is_named_by_its_client_hello_in_two_segments() {
        let mut late = Late::new();
        let now = Instant::now();
        late.start_tcp(key(1, 6), begun(), 0, 999, now);
        assert!(matches!(
            late.step(&key(1, 6), 1, 1000, &[], true),
            Step::Pass
        ));
        let hello = record(&sni::tests::client_hello(&[
            (51, vec![9; 1250]),
            sni::tests::server_name("Chat.Example.com"),
        ]));
        let (first, second) = hello.split_at(1000);
        assert!(matches!(
            late.step(&key(1, 6), 2, 1000, first, true),
            Step::Held
        ));
        let Step::Done(waiting, name) = late.step(&key(1, 6), 3, 1000 + 1000, second, true) else {
            panic!("not done");
        };
        assert_eq!(name.as_deref(), Some("chat.example.com"));
        assert_eq!(waiting.held.as_slice(), [2, 3]);
        assert!(late.next_deadline().is_none());
    }

    #[test]
    fn segments_out_of_order_still_name_it() {
        let mut late = Late::new();
        late.start_tcp(key(2, 6), begun(), 0, 0, Instant::now());
        let hello = record(&sni::tests::client_hello(&[sni::tests::server_name(
            "x.example.com",
        )]));
        let (first, second) = hello.split_at(30);
        assert!(matches!(
            late.step(&key(2, 6), 1, 31, second, true),
            Step::Held
        ));
        assert!(matches!(
            late.step(&key(2, 6), 2, 1, first, true),
            Step::Done(_, Some(_))
        ));
    }

    #[test]
    fn a_connection_sending_nothing_is_due_after_a_while() {
        let mut late = Late::new();
        let now = Instant::now();
        late.start_tcp(key(3, 6), begun(), 0, 0, now);
        assert!(late.expired(now).is_empty());
        let due = late.expired(now + FIRST_DATA);
        assert_eq!(due.len(), 1);
        assert!(late.next_deadline().is_none());
    }

    #[test]
    fn a_quic_connection_is_named_by_its_initial_packets() {
        use crate::quic::tests::{crypto_frame, encrypt};
        let hello = sni::tests::client_hello(&[
            (51, vec![9; 1250]),
            sni::tests::server_name("q.example.com"),
        ]);
        let (first, second) = hello.split_at(900);
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut late = Late::new();
        let one = encrypt(1, &dcid, &crypto_frame(0, first));
        assert!(matches!(
            late.start_quic(key(4, 17), begun(), (0, 1), &one, Instant::now()),
            Step::Held
        ));
        let two = encrypt(1, &dcid, &crypto_frame(900, second));
        let Step::Done(waiting, name) = late.step(&key(4, 17), 2, 0, &two, false) else {
            panic!("not done");
        };
        assert_eq!(name.as_deref(), Some("q.example.com"));
        assert_eq!(waiting.held.as_slice(), [1, 2]);
        // Not QUIC: nothing waits.
        assert!(matches!(
            late.start_quic(
                key(5, 17),
                begun(),
                (0, 3),
                b"\x00\x01not quic",
                Instant::now()
            ),
            Step::No
        ));
    }
}
