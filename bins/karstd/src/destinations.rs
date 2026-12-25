// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Which destinations one node reached through this Aven, where an
//! administrator asked for that — ADR-0082.
//!
//! The datapath calls [`Destinations::count`] for every packet of audited
//! traffic, so it must stay cheap, and it can refuse nothing: what does not fit
//! is declared missing instead.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use karst_usage_report::{Contact, Destination};

use crate::filter::Direction;
use crate::sni::{Progress, Reader};
use crate::traffic_audit::ForwardedTo;

const IPPROTO_TCP: u8 = 6;

/// Destinations kept for one node, so that one scanning a subnet does not use
/// up the room of the others. Connections are limited to as many.
const MAX_PER_NODE: usize = 4096;
/// Destinations kept for all nodes together, and connections likewise.
const MAX_IN_ALL: usize = 65_536;
/// How long a silent destination or connection is remembered: as long as
/// `flow.rs` lets a reply pass.
const IDLE_MS: u64 = 120_000;
/// How long the host name of a silent connection is remembered. Its packets
/// carry the name only once, and an idle connection can be used again.
const NAMED_IDLE_MS: u64 = 3_600_000;
/// Unfinished `ClientHello`s held for one node.
const MAX_HELLO_BYTES: usize = 256 * 1024;

/// What the nodes share.
#[derive(Debug, Default)]
pub struct Limit {
    contacts: AtomicUsize,
    connections: AtomicUsize,
    omitted: AtomicBool,
}

/// Take room for one more, if there is any.
fn admit(kept: &AtomicUsize, kept_for_node: usize) -> bool {
    if kept_for_node >= MAX_PER_NODE {
        return false;
    }
    let admitted = kept.fetch_add(1, Ordering::Relaxed) < MAX_IN_ALL;
    if !admitted {
        kept.fetch_sub(1, Ordering::Relaxed);
    }
    admitted
}

impl Limit {
    fn omit(&self) {
        self.omitted.store(true, Ordering::Relaxed);
    }

    /// Whether a destination was left out since the last call.
    pub fn take_omitted(&self) -> bool {
        self.omitted.swap(false, Ordering::Relaxed)
    }
}

/// One packet of audited traffic.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub dir: Direction,
    /// The end that is not the node.
    pub to: Destination,
    /// The node's own port.
    pub node_port: u16,
    /// Through an exit route, and not a subnet route.
    pub exit: bool,
    /// The name asked about, where this is plain DNS to a resolver an
    /// administrator marked as their own. Never set with `exit`.
    pub query: Option<&'a str>,
    /// It may be the first of a connection.
    pub opening: bool,
    /// For TCP: the sequence number of the payload, and the payload.
    pub segment: Option<(u32, &'a [u8])>,
    pub len: u64,
    pub now_ms: u64,
}

/// Bytes exchanged since the last drain.
#[derive(Debug, Default)]
struct Exchanged {
    from_node: u64,
    to_node: u64,
    first_ms: u64,
    last_ms: u64,
}

impl Exchanged {
    fn is_empty(&self) -> bool {
        self.from_node == 0 && self.to_node == 0
    }

    fn of(packet: &Packet<'_>) -> Self {
        let (from_node, to_node) = match packet.dir {
            Direction::In => (packet.len, 0),
            Direction::Out => (0, packet.len),
        };
        Self {
            from_node,
            to_node,
            first_ms: packet.now_ms,
            last_ms: packet.now_ms,
        }
    }

    fn add(&mut self, other: &Self) {
        self.first_ms = if self.is_empty() {
            other.first_ms
        } else {
            self.first_ms.min(other.first_ms)
        };
        self.last_ms = self.last_ms.max(other.last_ms);
        self.from_node = self.from_node.saturating_add(other.from_node);
        self.to_node = self.to_node.saturating_add(other.to_node);
    }
}

/// A TCP connection through an exit, for the host name at its start.
#[derive(Debug)]
struct Connection {
    name: Name,
    /// Counted while the name is not known yet.
    held: Exchanged,
    last_ms: u64,
}

#[derive(Debug)]
enum Name {
    Reading(Reader),
    Known(Option<Arc<str>>),
}

type ConnectionKey = (Destination, u16);

/// The destinations of one node.
#[derive(Debug, Default)]
pub struct Destinations {
    contacts: HashMap<Contact, Exchanged>,
    /// Connections opened from the far side, and when last used. The node's
    /// replies to them must not look like the node contacting that far end.
    opened_there: HashMap<ConnectionKey, u64>,
    connections: HashMap<ConnectionKey, Connection>,
    /// In all of `connections`.
    hello_bytes: usize,
    /// When `connections` was last searched for room.
    swept_ms: Option<u64>,
}

impl Destinations {
    pub fn count(&mut self, packet: &Packet<'_>, limit: &Limit) {
        let now_ms = packet.now_ms;
        let key = (packet.to, packet.node_port);
        if let Some(last) = self.opened_there.get_mut(&key) {
            if now_ms.saturating_sub(*last) <= IDLE_MS {
                *last = now_ms;
                return;
            }
            self.opened_there.remove(&key);
        }
        // While that table is full, a packet from the node may be a reply to a
        // connection missing from it.
        let certain = self.opened_there.len() < MAX_PER_NODE;
        let contact = |host| Contact {
            destination: packet.to,
            exit: packet.exit,
            host,
        };

        if packet.exit && packet.to.protocol == IPPROTO_TCP {
            let from_node = packet.dir == Direction::In;
            if from_node && packet.opening {
                self.restart(&key, packet.segment, limit);
            }
            if from_node && certain && !self.connections.contains_key(&key) {
                if let Some((sequence, _)) = packet.segment {
                    self.track(key, sequence, now_ms, limit);
                }
            }
            if let Some(connection) = self.connections.get_mut(&key) {
                connection.last_ms = now_ms;
                connection.held.add(&Exchanged::of(packet));
                if let (true, Name::Reading(reader), Some((sequence, payload))) =
                    (from_node, &mut connection.name, packet.segment)
                {
                    let before = reader.held();
                    let mut progress = reader.push(sequence, payload);
                    self.hello_bytes = self.hello_bytes - before + reader.held();
                    if self.hello_bytes > MAX_HELLO_BYTES {
                        progress = Progress::Done(None);
                    }
                    if let Progress::Done(name) = progress {
                        self.hello_bytes -= reader.held();
                        connection.name = Name::Known(name.map(Arc::from));
                    }
                }
                if let Name::Known(name) = &connection.name {
                    let held = std::mem::take(&mut connection.held);
                    add(&mut self.contacts, contact(name.clone()), &held, limit);
                }
                return;
            }
        }

        let contact = contact(packet.query.map(Arc::from));
        if !self.contacts.contains_key(&contact) {
            if packet.dir == Direction::Out {
                // The node opens a conversation, so one that starts with a
                // packet to it is not this node reaching anything.
                if packet.opening && certain {
                    self.opened_there.insert(key, now_ms);
                }
                return;
            }
            if !certain {
                limit.omit();
                return;
            }
        }
        add(&mut self.contacts, contact, &Exchanged::of(packet), limit);
    }

    /// Follow a new connection, if there is room. Without that, it is still
    /// counted, but without a name.
    fn track(&mut self, key: ConnectionKey, sequence: u32, now_ms: u64, limit: &Limit) {
        if self.connections.len() >= MAX_PER_NODE
            && self
                .swept_ms
                .is_none_or(|swept| now_ms.saturating_sub(swept) >= 1000)
        {
            self.swept_ms = Some(now_ms);
            self.sweep(now_ms, IDLE_MS, limit);
        }
        if admit(&limit.connections, self.connections.len()) {
            let connection = Connection {
                name: Name::Reading(Reader::new(sequence)),
                held: Exchanged::default(),
                last_ms: now_ms,
            };
            self.connections.insert(key, connection);
        }
    }

    /// Drop silent connections, whose bytes must have been counted.
    fn sweep(&mut self, now_ms: u64, named_idle_ms: u64, limit: &Limit) {
        self.count_unnamed(limit);
        let before = self.connections.len();
        self.connections.retain(|_, connection| {
            let idle = match connection.name {
                Name::Known(Some(_)) => named_idle_ms,
                Name::Known(None) | Name::Reading(_) => IDLE_MS,
            };
            now_ms.saturating_sub(connection.last_ms) <= idle
        });
        let dropped = before.saturating_sub(self.connections.len());
        limit.connections.fetch_sub(dropped, Ordering::Relaxed);
        self.hello_bytes = self.connections.values().map(hello_bytes).sum();
    }

    /// Count what connections without a name so far have exchanged.
    fn count_unnamed(&mut self, limit: &Limit) {
        for ((to, _), connection) in &mut self.connections {
            count_held(&mut self.contacts, *to, connection, limit);
        }
    }

    /// The node sent a SYN. Either it had no answer to the last one, or it uses
    /// the port again, for another connection.
    fn restart(&mut self, key: &ConnectionKey, segment: Option<(u32, &[u8])>, limit: &Limit) {
        let unanswered = self.connections.get(key).is_some_and(|c| {
            c.held.to_node == 0 && matches!(&c.name, Name::Reading(r) if r.held() == 0)
        });
        if !unanswered {
            self.forget(key, limit);
        } else if let (Some(connection), Some((sequence, _))) =
            (self.connections.get_mut(key), segment)
        {
            connection.name = Name::Reading(Reader::new(sequence));
        }
    }

    fn forget(&mut self, key: &ConnectionKey, limit: &Limit) {
        if let Some(mut connection) = self.connections.remove(key) {
            limit.connections.fetch_sub(1, Ordering::Relaxed);
            self.hello_bytes -= hello_bytes(&connection);
            count_held(&mut self.contacts, key.0, &mut connection, limit);
        }
    }

    /// Destinations used since the last drain. They are kept until they have
    /// been silent for a while, so that a download in which the node sends
    /// nothing for a window still counts.
    pub fn drain(&mut self, now_ms: u64, limit: &Limit) -> Vec<ForwardedTo> {
        self.sweep(now_ms, NAMED_IDLE_MS, limit);
        let recent = |last: u64| now_ms.saturating_sub(last) <= IDLE_MS;
        self.opened_there.retain(|_, last| recent(*last));
        let mut out = Vec::new();
        let before = self.contacts.len();
        self.contacts.retain(|contact, entry| {
            if !entry.is_empty() {
                out.push(ForwardedTo {
                    contact: contact.clone(),
                    from_node: std::mem::take(&mut entry.from_node),
                    to_node: std::mem::take(&mut entry.to_node),
                    first_ago: Duration::from_millis(now_ms.saturating_sub(entry.first_ms)),
                    last_ago: Duration::from_millis(now_ms.saturating_sub(entry.last_ms)),
                });
            }
            recent(entry.last_ms)
        });
        let dropped = before.saturating_sub(self.contacts.len());
        limit.contacts.fetch_sub(dropped, Ordering::Relaxed);
        out
    }

    /// Give up the room taken, before this is dropped.
    pub fn release(&mut self, limit: &Limit) {
        limit
            .contacts
            .fetch_sub(self.contacts.len(), Ordering::Relaxed);
        limit
            .connections
            .fetch_sub(self.connections.len(), Ordering::Relaxed);
        *self = Self::default();
    }
}

fn hello_bytes(connection: &Connection) -> usize {
    match &connection.name {
        Name::Reading(reader) => reader.held(),
        Name::Known(_) => 0,
    }
}

fn count_held(
    contacts: &mut HashMap<Contact, Exchanged>,
    to: Destination,
    connection: &mut Connection,
    limit: &Limit,
) {
    let held = std::mem::take(&mut connection.held);
    if !held.is_empty() {
        let contact = Contact {
            destination: to,
            exit: true,
            host: None,
        };
        add(contacts, contact, &held, limit);
    }
}

fn add(
    contacts: &mut HashMap<Contact, Exchanged>,
    contact: Contact,
    exchanged: &Exchanged,
    limit: &Limit,
) {
    if let Some(entry) = contacts.get_mut(&contact) {
        entry.add(exchanged);
    } else if admit(&limit.contacts, contacts.len()) {
        contacts.entry(contact).or_default().add(exchanged);
    } else {
        limit.omit();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::sni::tests::hello;

    struct Table {
        inner: Destinations,
        limit: Limit,
        now_ms: u64,
    }

    /// (host, from the node, to it).
    type Row = (Option<String>, u64, u64);

    impl Table {
        fn new() -> Self {
            Self {
                inner: Destinations::default(),
                limit: Limit::default(),
                now_ms: 0,
            }
        }

        fn pass(&mut self, dir: Direction, node_port: u16, syn: bool, sequence: u32, data: &[u8]) {
            let packet = Packet {
                dir,
                to: Destination {
                    ip: "203.0.113.7".parse().unwrap(),
                    port: 443,
                    protocol: IPPROTO_TCP,
                },
                node_port,
                exit: true,
                query: None,
                opening: syn,
                segment: Some((sequence, data)),
                len: 40 + data.len() as u64,
                now_ms: self.now_ms,
            };
            self.inner.count(&packet, &self.limit);
        }

        fn up(&mut self, node_port: u16, sequence: u32, data: &[u8]) {
            self.pass(Direction::In, node_port, false, sequence, data);
        }

        fn down(&mut self, node_port: u16, data: &[u8]) {
            self.pass(Direction::Out, node_port, false, 0, data);
        }

        /// SYN, SYN-ACK, ACK.
        fn open(&mut self, node_port: u16) {
            self.pass(Direction::In, node_port, true, 1, &[]);
            self.down(node_port, &[]);
            self.up(node_port, 1, &[]);
        }

        fn drain(&mut self) -> Vec<Row> {
            let mut rows: Vec<_> = self
                .inner
                .drain(self.now_ms, &self.limit)
                .into_iter()
                .map(|to| {
                    assert!(to.contact.exit);
                    let host = to.contact.host.as_deref().map(str::to_owned);
                    (host, to.from_node, to.to_node)
                })
                .collect();
            rows.sort();
            rows
        }
    }

    #[allow(clippy::unnecessary_wraps)]
    fn named(host: &str) -> Option<String> {
        Some(host.to_owned())
    }

    #[test]
    fn a_connections_handshake_counts_towards_its_host() {
        let mut t = Table::new();
        let data = hello(b"a.example", 2000);
        let (first, rest) = data.split_at(1200);
        t.open(1000);
        t.up(1000, 1, first);
        t.up(1000, 1201, rest);
        t.down(1000, &[0; 500]);
        let from_node = 4 * 40 + data.len() as u64;
        assert_eq!(t.drain(), [(named("a.example"), from_node, 40 + 540)]);
        assert_eq!(t.inner.hello_bytes, 0);
    }

    #[test]
    fn hosts_at_one_address_are_told_apart() {
        let mut t = Table::new();
        for (port, host) in [
            (1000, "a.example"),
            (1001, "b.example"),
            (1002, "a.example"),
        ] {
            t.open(port);
            t.up(port, 1, &hello(host.as_bytes(), 0));
        }
        t.drain();
        // The name is known in later windows too.
        t.now_ms += 600_000;
        for port in [1000, 1001, 1002] {
            t.down(port, &[0; 60]);
        }
        assert_eq!(
            t.drain(),
            [(named("a.example"), 0, 200), (named("b.example"), 0, 100)]
        );
    }

    #[test]
    fn a_connection_without_a_name_is_still_recorded() {
        let mut t = Table::new();
        t.open(1000);
        t.up(1000, 1, b"GET / HTTP/1.1\r\n");
        // Never answered.
        t.pass(Direction::In, 1001, true, 1, &[]);
        assert_eq!(t.drain(), [(None, 80 + 56 + 40, 40)]);
    }

    #[test]
    fn a_repeated_syn_belongs_to_the_same_connection() {
        let mut t = Table::new();
        t.pass(Direction::In, 1000, true, 1, &[]);
        t.open(1000);
        let data = hello(b"a.example", 0);
        t.up(1000, 1, &data);
        assert_eq!(
            t.drain(),
            [(named("a.example"), 160 + data.len() as u64, 40)]
        );
    }

    #[test]
    fn a_reused_port_does_not_keep_the_old_name() {
        let mut t = Table::new();
        t.open(1000);
        t.up(1000, 1, &hello(b"a.example", 0));
        t.drain();
        t.open(1000);
        t.up(1000, 1, b"plain");
        assert_eq!(t.drain(), [(None, 125, 40)]);
    }

    #[test]
    fn unfinished_handshakes_cannot_use_up_memory() {
        let mut t = Table::new();
        let data = hello(b"a.example", 7000);
        for port in 0..4096 {
            t.open(port);
            t.up(port, 1, &data[..6000]);
            assert!(t.inner.hello_bytes <= MAX_HELLO_BYTES);
        }
        // Without room to follow it, a connection is counted without a name.
        t.open(5000);
        t.up(5000, 1, &hello(b"b.example", 0));
        assert_eq!(t.inner.connections.len(), MAX_PER_NODE);
        assert_eq!(t.drain().len(), 1);
        assert!(!t.limit.take_omitted(), "nothing is missing but names");

        t.now_ms += IDLE_MS + 1;
        t.open(5000);
        t.up(5000, 1, &hello(b"b.example", 0));
        assert_eq!(t.drain()[0].0, named("b.example"));
        assert_eq!(t.inner.connections.len(), 1);

        t.inner.release(&t.limit);
        assert_eq!(t.limit.connections.load(Ordering::Relaxed), 0);
        assert_eq!(t.limit.contacts.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_answer_to_the_far_side_is_not_a_contact() {
        let mut t = Table::new();
        t.pass(Direction::Out, 1000, true, 1, &[]);
        t.up(1000, 1, &hello(b"a.example", 0));
        assert_eq!(t.drain(), []);
        assert!(t.inner.connections.is_empty());
    }
}
