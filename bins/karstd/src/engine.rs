// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The datapath engine.
//!
//! Owns one [`Session`] per peer and the node-level state that sits above them:
//! reassembly, endpoint learning, and the cryptokey routing decisions.
//!
//! # Why reassembly lives here
//!
//! An inbound `HandshakeInit` cannot be attributed to a peer until it has been
//! reassembled *and* decrypted — `peer_id_hint` is inside the AEAD. So
//! reassembly must happen once, above the sessions, keyed by source address
//! rather than by peer. That is also where §9.1's budget belongs: it bounds the
//! whole node, not a peer that has not been identified yet.
//!
//! Like the crates beneath it, the engine is **sans-io**: it takes datagrams,
//! packets and a clock reading and returns [`Output`]. [`crate::run`] is what
//! owns the sockets.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use karst_crypto::hash;
use karst_crypto::kem::KemPublicKey;
use karst_node::{Action, Session};
use karst_noise::handshake::{peer_id_hint, PeerPublic, ResponderRandomness};
use karst_noise::transport::TransportError;
use karst_proto::dos::{build_cookie_reply, mac1_key, mac2_key, CookieSecret, FragMacKey};
use karst_proto::reassembly::{Accept, Reassembler, Reject};
use karst_proto::{fragment, split_datagram, FragmentHeader, MessageType};
use karst_transport::source_key;
use karst_tun::ip;
use karst_usage_report::Destination;

use crate::config::Config;
use crate::destinations::{self, Destinations};
use crate::filetransfer;
use crate::filter::{Direction, Verdict};
use crate::routing::PeerIndex;

/// How a datagram reaches its peer.
///
/// **The engine names a destination rather than an address**, because a peer
/// with no working direct path is not unreachable — `resurgence-v1.md` §8.3 makes the
/// relay a path like any other, and the last resort rather than a failure
/// state. The two arms are the two transports a node has, and which one a peer
/// gets is decided in exactly one place ([`Engine::via`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// Straight to the peer on the shared UDP socket.
    Direct(SocketAddr),
    /// Through a relay, addressed by the peer's Ponor node id.
    ///
    /// The relay reads the id and forwards the payload without looking inside
    /// it: what it carries is a sealed PHREATIC datagram, and `ponor-v1.md`
    /// §1.2 is explicit that no inner layer is added because there is nothing
    /// left to protect from the relay that the payload does not already cover.
    Relay {
        /// Which relay carries it. `None` is this node's own home relay —
        /// §9.1's first rule, and the connection that is always up.
        ///
        /// `Some` names the peer's **published** home relay, §9.1's second
        /// rule: a relay this node did not choose and holds a connection to
        /// only for as long as there is traffic for it.
        relay: Option<[u8; karst_estavelle_proto::consts::ID_LEN]>,
        /// The peer, as the relay knows it.
        destination: [u8; karst_estavelle_proto::consts::ID_LEN],
    },
}

/// How long this node believes its own relay when it says a peer is not there.
///
/// Five minutes. Short enough that a peer which has since arrived on this
/// node's relay — or on its mesh — stops paying for a second connection within
/// a few minutes; long enough that a peer genuinely homed elsewhere costs one
/// probing datagram every five minutes rather than one per packet.
const HOME_RELAY_RETRY_MS: u64 = 5 * 60 * 1000;

/// `COOKIE_ROTATION` — spec §9.3, §10. `CookieSecret` keeps one predecessor
/// alongside the current secret, so a cookie issued just before a rotation
/// stays valid for one further period — up to 240 s total, comfortably inside
/// `HANDSHAKE_GIVE_UP_MS`'s 90 s attempt window.
const COOKIE_ROTATION_MS: u64 = 120_000;

/// A full-size PHREATIC datagram must fit one Ponor frame, or the relay path
/// would need a fragmentation layer that the direct path does not have — and
/// two reassemblers for one protocol is how they drift apart.
///
/// Asserted rather than assumed: `PAYLOAD_MAX` was sized from
/// `TRANSPORT_DATAGRAM_MAX` and the two live in different crates, so nothing
/// but this would notice if either moved.
const _: () = assert!(
    karst_proto::consts::TRANSPORT_DATAGRAM_MAX <= karst_estavelle_proto::consts::PAYLOAD_MAX
);

/// How a peer's traffic currently leaves this node, for `karst status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Straight to the peer.
    Direct,
    /// Through the relay: working, slower, and visible to a third party.
    Estavelle,
    /// Nowhere. No address is known and no relay is configured, so the peer is
    /// known about and cannot be sent to.
    Unreachable,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Direct => "direct",
            Self::Estavelle => "relay",
            Self::Unreachable => "none",
        })
    }
}

/// What the engine wants done, having processed an input.
#[derive(Debug, Default)]
pub struct Output {
    /// Datagrams to send, each with the transport that carries it.
    pub datagrams: Vec<(Vec<u8>, Via)>,
    /// Plaintext IP packets to write to the TUN device.
    pub packets: Vec<Vec<u8>>,
    /// Files received, verified and ready to land on disk — GitHub issue
    /// #212. This engine's counterpart to `packets`: the engine decrypts and
    /// validates a completed transfer, but writing it out is I/O the same
    /// way a TUN write is, so it is left to the caller (`run::dispatch`)
    /// rather than performed here.
    pub files_received: Vec<filetransfer::ReceivedFile>,
}

impl Output {
    /// Whether there is nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.datagrams.is_empty() && self.packets.is_empty() && self.files_received.is_empty()
    }
}

/// Counters, for `karst status` and for tests that need to assert a packet was
/// dropped rather than merely absent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Packets from the host with no peer owning the destination.
    pub unroutable: u64,
    /// Packets from a peer whose source address that peer may not use — §13.7
    /// is about MACs, this is cryptokey routing (see [`crate::routing`]).
    pub source_violations: u64,
    /// Datagrams discarded by the fragment MAC before any state was touched.
    pub mac_failures: u64,
    /// `CookieReply` datagrams sent — §9.1's load-shedding path actually
    /// firing, not merely wired up. Any value above zero while the deployment
    /// is not under attack is worth investigating on its own: it means
    /// something is holding the reassembler above `LOAD_THRESHOLD` in
    /// ordinary operation.
    pub cookie_replies_issued: u64,
    /// Packets encrypted and sent.
    pub tx_packets: u64,
    /// Packets decrypted and delivered to the host.
    pub rx_packets: u64,
    /// Packets dropped because no session was established yet.
    pub tx_dropped_no_session: u64,
    /// Inbound messages dropped because nothing identified their sender: not
    /// the source address (no peer's endpoint), nor, for transport data, the
    /// `receiver_index` it carries.
    ///
    /// Was a silent `return` (GitHub issue #667). A peer whose packets arrive
    /// from an address other than the one recorded for it — a second
    /// interface, a docker bridge, a NAT with endpoint-dependent mapping — lost
    /// every one of them while both ends reported `established` and every
    /// counter read zero.
    pub rx_dropped_unknown_source: u64,
    /// Authenticated-decryption failures on inbound transport data.
    ///
    /// **The blind spot that cost a diagnosis.** An AEAD failure is a silent
    /// drop by design (§11), and for a long time it was silent from the
    /// operator's side too: a rekey race left the two ends holding sessions
    /// from different handshakes, 13% of traffic vanished over 7.8 hours, and
    /// every counter read zero while both peers reported `established`. A drop
    /// that is invisible in the statistics is indistinguishable from a packet
    /// that never arrived.
    pub decrypt_failures: u64,
    /// Of `decrypt_failures`: rejected as a forged or out-of-date AEAD tag.
    ///
    /// GitHub issue #516's breakdown — `decrypt_failures` alone cannot tell
    /// a genuine key disagreement apart from a sliding-window replay or a
    /// session that simply expired mid-resync, and all three look identical
    /// from outside the daemon until this split existed.
    pub decrypt_failures_auth: u64,
    /// Of `decrypt_failures`: the counter was already seen, or fell outside
    /// the replay window (§8). Ordinary under reordering; a sustained rate
    /// is not the same finding as `decrypt_failures_auth`.
    pub decrypt_failures_replay: u64,
    /// Of `decrypt_failures`: the session was past `REJECT_AFTER_MS`, or its
    /// counter space was exhausted, at the moment the packet arrived.
    pub decrypt_failures_expired: u64,
    /// Of `decrypt_failures`: too short to be a transport message at all.
    pub decrypt_failures_malformed: u64,
    /// Inbound datagrams that could not even be parsed as a fragment.
    ///
    /// Previously a silent `return` with no counter, which hid a real bug
    /// during the batched-I/O work: datagrams were visible on the wire, absent
    /// from every statistic, and there was no way to tell whether they had been
    /// received and rejected or never received at all.
    pub malformed: u64,
    /// Peer head claims that agreed with this node's verified chain
    /// (`bedrock-v1.md` §5 layer 3).
    pub bedrock_head_agreed: u64,
    /// **Proof of equivocation**: a peer reported a different log at a sequence
    /// this node also holds, which means the coordination server served two
    /// histories.
    ///
    /// Counted rather than fatal on purpose. Both nodes verified their peer
    /// against a valid chain, so tearing the session down would be a
    /// self-inflicted outage on the network an operator needs in order to
    /// investigate. **Any value above zero is an incident**, and it is the one
    /// counter here that means something has gone wrong with the server rather
    /// than with the network.
    pub bedrock_equivocation: u64,
    /// Authenticated packets from a peer that the ACL refused (§4.3).
    ///
    /// Counted apart from `source_violations` because they mean opposite
    /// things: a source violation is a peer claiming an address it does not
    /// own, which is an attack or a serious misconfiguration; this is the
    /// policy working as written. An operator who cannot tell them apart will
    /// read a correctly-enforced ACL as an intrusion.
    pub acl_denied_in: u64,
    /// Packets from the host the ACL refused to send.
    pub acl_denied_out: u64,
    /// Packets denied because their ports could not be established at all — a
    /// non-first fragment or an encrypted payload.
    ///
    /// Separate from the two above because it is not a policy decision: no rule
    /// was evaluated, because none could be. A sustained rate means something
    /// is fragmenting or tunneling, not that a policy is wrong.
    pub acl_unclassifiable: u64,
    /// New TCP/22 flows the independent SSH gate refused, having already
    /// passed the general ingress ACL (`plans/phase-6/07-acl-gated-ssh.md`
    /// §3.1). Counted apart from `acl_denied_in`: this is a second, distinct
    /// gate saying no, not the general ACL denying reachability.
    pub ssh_denied: u64,
    /// File-transfer offers refused by [`crate::filter::PacketFilter`]'s
    /// service-port check — GitHub issue #212 — counted on whichever side
    /// made the local decision: an offer this node declined to send, or one
    /// it received from a peer its own ingress rules do not cover.
    pub file_transfer_denied: u64,
    /// Transfers that resolved with every byte verified, either direction.
    pub file_transfer_completed: u64,
    /// Transfers that resolved unsuccessfully after starting — a checksum
    /// mismatch, an incomplete delivery, or a decline — on either side.
    /// Refused-by-policy is counted separately, in `file_transfer_denied`.
    pub file_transfer_failed: u64,
}

/// Live counters. Separate from [`Stats`], which is the snapshot type.
///
/// Atomics rather than fields behind the peer locks: a counter shared by every
/// peer would reintroduce exactly the contention this design removes, and
/// `Relaxed` is right because nothing is ordered against these — they are
/// diagnostics, not synchronization.
#[derive(Debug, Default)]
struct Counters {
    unroutable: AtomicU64,
    source_violations: AtomicU64,
    mac_failures: AtomicU64,
    cookie_replies_issued: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    tx_dropped_no_session: AtomicU64,
    rx_dropped_unknown_source: AtomicU64,
    malformed: AtomicU64,
    decrypt_failures: AtomicU64,
    decrypt_failures_auth: AtomicU64,
    decrypt_failures_replay: AtomicU64,
    decrypt_failures_expired: AtomicU64,
    decrypt_failures_malformed: AtomicU64,
    acl_denied_in: AtomicU64,
    acl_denied_out: AtomicU64,
    acl_unclassifiable: AtomicU64,
    ssh_denied: AtomicU64,
    bedrock_head_agreed: AtomicU64,
    bedrock_equivocation: AtomicU64,
    file_transfer_denied: AtomicU64,
    file_transfer_completed: AtomicU64,
    file_transfer_failed: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> Stats {
        Stats {
            unroutable: self.unroutable.load(Ordering::Relaxed),
            source_violations: self.source_violations.load(Ordering::Relaxed),
            mac_failures: self.mac_failures.load(Ordering::Relaxed),
            cookie_replies_issued: self.cookie_replies_issued.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_dropped_no_session: self.tx_dropped_no_session.load(Ordering::Relaxed),
            rx_dropped_unknown_source: self.rx_dropped_unknown_source.load(Ordering::Relaxed),
            malformed: self.malformed.load(Ordering::Relaxed),
            decrypt_failures: self.decrypt_failures.load(Ordering::Relaxed),
            decrypt_failures_auth: self.decrypt_failures_auth.load(Ordering::Relaxed),
            decrypt_failures_replay: self.decrypt_failures_replay.load(Ordering::Relaxed),
            decrypt_failures_expired: self.decrypt_failures_expired.load(Ordering::Relaxed),
            decrypt_failures_malformed: self.decrypt_failures_malformed.load(Ordering::Relaxed),
            acl_denied_in: self.acl_denied_in.load(Ordering::Relaxed),
            acl_denied_out: self.acl_denied_out.load(Ordering::Relaxed),
            acl_unclassifiable: self.acl_unclassifiable.load(Ordering::Relaxed),
            ssh_denied: self.ssh_denied.load(Ordering::Relaxed),
            bedrock_head_agreed: self.bedrock_head_agreed.load(Ordering::Relaxed),
            bedrock_equivocation: self.bedrock_equivocation.load(Ordering::Relaxed),
            file_transfer_denied: self.file_transfer_denied.load(Ordering::Relaxed),
            file_transfer_completed: self.file_transfer_completed.load(Ordering::Relaxed),
            file_transfer_failed: self.file_transfer_failed.load(Ordering::Relaxed),
        }
    }

    /// Record an inbound transport-data rejection — both the aggregate
    /// `decrypt_failures` every existing dashboard and test already reads,
    /// and which specific [`TransportError`] it was, so a genuine key
    /// disagreement no longer looks identical to replay-window chatter or a
    /// session that simply expired mid-resync (#516).
    fn record_decrypt_failure(&self, error: TransportError) {
        self.decrypt_failures.fetch_add(1, Ordering::Relaxed);
        let specific = match error {
            TransportError::AuthenticationFailed => &self.decrypt_failures_auth,
            TransportError::Replay => &self.decrypt_failures_replay,
            TransportError::Expired => &self.decrypt_failures_expired,
            TransportError::Malformed => &self.decrypt_failures_malformed,
        };
        specific.fetch_add(1, Ordering::Relaxed);
    }
}

/// One peer's mutable state, behind its own lock.
///
/// The session and the endpoint are separate locks because they are taken on
/// different schedules: the endpoint is read on every outbound packet and
/// written only when a handshake authenticates, so folding it into the session
/// lock would make every send wait behind a crypto operation.
struct PeerSlot {
    session: Mutex<Session>,
    /// The Bedrock head this node last claimed to this peer, empty for none.
    ///
    /// Comparing against the current head means the claim goes out once, and
    /// again only if this node's log has actually advanced — which is a claim
    /// worth making, since the peer's copy is then behind. It also means the
    /// send is driven by *state* rather than by catching an event, which is
    /// what the first version got wrong: it hooked `Action::Established`, and
    /// that action fires only for the handshake initiator. A responder is
    /// promoted on the transport fast path and produces no action at all, so
    /// exactly half of every exchange was silently missing.
    claimed_head: Mutex<Vec<u8>>,
    endpoint: RwLock<Option<SocketAddr>>,
    /// Connection tracking for this peer's ACL — see [`crate::flow`].
    ///
    /// **Per peer, like everything else here**, so the datapath keeps the
    /// property §3.4 measured: two peers never contend. The critical section is
    /// a hash lookup and is taken alongside the session lock this path already
    /// takes, rather than being a new kind of contention.
    flows: Mutex<crate::flow::Flows>,
    /// Flows the independent SSH gate has already admitted — see
    /// [`crate::flow::SshAdmissions`]. A separate cache from `flows` above:
    /// that one remembers a rule permitted a packet, this one remembers the
    /// SSH gate specifically admitted the flow, so its check runs once per
    /// flow rather than once per packet (§3.4).
    ssh_admissions: Mutex<crate::flow::SshAdmissions>,
    /// When this node's own relay last said it could not reach this peer, in
    /// engine milliseconds. Zero means it has not — §9.1's first rule still
    /// applies.
    ///
    /// **A relay will not say who it holds**, and §5.4 makes that deliberate:
    /// answering "is this node here?" for an arbitrary id is a membership
    /// oracle across tenants on a shared relay. So presence is learned the only
    /// way it can be, by addressing the peer and reading the `PeerGone` that
    /// comes back. An atomic rather than a lock because the outbound path reads
    /// it for every packet to a peer with no direct path.
    off_home: AtomicU64,
    /// Plaintext bytes sealed and sent to this peer — plans/phase-6/13-macos-status-indicators.md
    /// §1's "throughput does not exist anywhere" gap. Counts the same payload
    /// `tx_packets` counts, so the two stay comparable; a status client
    /// differences successive reads itself, per `08-observability.md`'s
    /// existing counter-not-rate convention, rather than the daemon guessing
    /// what sampling interval a caller wants.
    tx_bytes: AtomicU64,
    /// Plaintext bytes decrypted and delivered to the host from this peer.
    rx_bytes: AtomicU64,
    /// This peer's file-transfer state, both directions — GitHub issue #212.
    /// Per peer, like `flows` above, for the same reason: two peers' transfers
    /// must never contend.
    file_transfers: Mutex<filetransfer::PeerTransfers>,
}

/// Everything a packet's handling depends on, swapped as a unit.
///
/// Held behind an `RwLock<Arc<Roster>>` and cloned out on entry to each method,
/// so the lock is held only long enough to bump a refcount. That keeps the
/// datapath's parallelism — PLAN.md §3.4 measured what a lock held *across* the
/// work costs — while making the whole peer set replaceable.
///
/// The three fields move together because they must agree: `by_hint` and the
/// filter's rules are both indexed by position in `peers`, and a swap that
/// updated one without the others would enforce the right policy against the
/// wrong peer.
struct Roster {
    config: Arc<Config>,
    /// `Arc` per slot so a new roster can carry a live session over from the
    /// old one rather than rebuilding it — which is the entire point of
    /// [`Engine::reconfigure`].
    peers: Vec<Arc<PeerSlot>>,
    /// `peer_id_hint` → index, so resolving an inbound handshake is a lookup
    /// rather than a scan of the roster (§4).
    by_hint: HashMap<[u8; 32], PeerIndex>,
    /// Each peer's Ponor node id, when it has one. `None` for a static TOML
    /// roster, which carries no server-assigned handles and therefore has no
    /// relay path — the peer is direct-only or it is nothing.
    relay_ids: Vec<Option<[u8; karst_estavelle_proto::consts::ID_LEN]>>,
    /// The reverse mapping, for attributing a relay-delivered datagram to the
    /// peer the relay says sent it.
    by_estavelle_id: HashMap<[u8; karst_estavelle_proto::consts::ID_LEN], PeerIndex>,
    /// Each peer's published home relay — §9.1 — **filtered to relays this node
    /// could actually dial**, which means present in the netmap's registry.
    ///
    /// A relay id alone names nothing dialable: reaching one needs its address,
    /// its TLS name and the ML-DSA-87 key its identity is pinned to, and all
    /// three come from the registry. Filtering here rather than at the point of
    /// use means the routing decision cannot produce a destination the
    /// transport will silently drop.
    home_estavelles: Vec<Option<[u8; karst_estavelle_proto::consts::ID_LEN]>>,
    /// Whether this node has a relay to send through at all. Without one a
    /// peer's node id names a destination nothing can reach.
    relay_configured: bool,
    /// Per-node counting of what this Aven forwards — ADR-0082. `None` unless
    /// that was asked for and this node is an Aven, so that no other node
    /// pays more than this check per packet.
    forwarding: Option<Forwarding>,
}

/// See [`Roster::forwarding`].
struct Forwarding {
    /// What this node is the Aven for, longest prefix first. Longer than a
    /// handful is unusual.
    routes: Vec<(crate::routing::Prefix, crate::route_offer::Kind)>,
    /// By peer index. `None` for a peer without a server-assigned handle.
    peers: Vec<Option<Arc<ForwardedBytes>>>,
    /// Whose destinations to record.
    audited: crate::filter::AuditScopes,
    /// Whose DNS query names to record, to which resolvers (ADR-0082 §2).
    named: crate::filter::AuditScopes,
    /// See [`Engine::set_own_endpoints`].
    own_endpoints: Vec<SocketAddr>,
    limit: Arc<destinations::Limit>,
}

/// Bytes of IP packets forwarded for one node, since last drained.
#[derive(Default)]
struct ForwardedBytes {
    from_node: AtomicU64,
    to_node: AtomicU64,
    /// Empty unless an administrator asked for this node's destinations.
    destinations: Mutex<Destinations>,
}

/// Every counter a roster refers to, by node handle. Held apart from the peer
/// slots so that a node removed from the netmap leaves its last bytes behind.
type ForwardedByNode = HashMap<[u8; karst_estavelle_proto::consts::ID_LEN], Arc<ForwardedBytes>>;

/// What [`Engine::count_forwarded_usage`] keeps across rosters.
#[derive(Default)]
struct ForwardedUsage {
    by_node: ForwardedByNode,
    /// As the control plane sent them; compiled for each roster's peers.
    scopes: Vec<karst_control_client::transport::pb::KarstTrafficAuditScope>,
    /// Resolvers whose query names to record, likewise.
    dns_scopes: Vec<karst_control_client::transport::pb::KarstTrafficAuditScope>,
    own_endpoints: Vec<SocketAddr>,
    limit: Arc<destinations::Limit>,
}

impl Roster {
    /// Count a packet a peer sent through this Aven, or received through it.
    fn count_forwarded(&self, dir: Direction, peer: PeerIndex, packet: &[u8], now_ms: u64) {
        let Some(forwarding) = &self.forwarding else {
            return;
        };
        let Some(addrs) = karst_tun::ip::addresses(packet) else {
            return;
        };
        // The address that is not the peer's.
        let far_end = match dir {
            Direction::In => addrs.destination,
            Direction::Out => addrs.source,
        };
        if self.config.addresses.iter().any(|a| a.addr == far_end) {
            return;
        }
        let Some((_, kind)) = forwarding.routes.iter().find(|(p, _)| p.contains(far_end)) else {
            return;
        };
        let Some(Some(bytes)) = forwarding.peers.get(peer) else {
            return;
        };
        let len = packet.len() as u64;
        match dir {
            Direction::In => &bytes.from_node,
            Direction::Out => &bytes.to_node,
        }
        .fetch_add(len, Ordering::Relaxed);
        // Always `Some` here: the policy refuses a packet without them.
        let Some(ports) = ip::ports(packet) else {
            return;
        };
        let (port, node_port) = match dir {
            Direction::In => (ports.destination, ports.source),
            Direction::Out => (ports.source, ports.destination),
        };
        if ports.protocol == 17
            && forwarding
                .own_endpoints
                .contains(&SocketAddr::new(far_end, port))
        {
            return;
        }
        if forwarding.audited.cover(peer, far_end, port) {
            let tcp = ports.protocol == 6;
            let exit = *kind == crate::route_offer::Kind::Exit;
            // Never through an exit, whatever the scopes say: there the
            // resolver is not one the administrator runs.
            let query =
                (!exit && ports.protocol == 17 && forwarding.named.cover(peer, far_end, port))
                    .then(|| ip::udp_payload(packet).and_then(crate::dns_query::question_name))
                    .flatten();
            let counted = destinations::Packet {
                dir,
                to: Destination {
                    ip: far_end,
                    port,
                    protocol: ports.protocol,
                },
                node_port,
                exit,
                query: query.as_deref(),
                // Only TCP says which packet is the first.
                opening: !tcp || ip::opens_tcp(packet),
                segment: ip::tcp_payload(packet),
                len,
                now_ms,
            };
            Engine::lock(&bytes.destinations).count(&counted, &forwarding.limit);
        }
    }
}

/// The node's datapath.
///
/// # Concurrency
///
/// Every method takes `&self`. There is deliberately **no lock around the
/// engine as a whole**: measurement (PLAN.md §3.4) showed that one is enough to
/// flatten throughput completely — four concurrent flows went no faster than
/// one while 46 of 48 cores sat idle.
///
/// Instead the state is split by what actually needs to be exclusive:
///
/// - **per-peer session locks**, so traffic for different peers never contends,
///   and the two directions of one peer contend only for the length of the
///   crypto;
/// - **atomic counters**, which would otherwise be a single point every packet
///   passes through;
/// - **reassembly is not the engine's state at all.** [`Self::inbound`] and
///   [`Self::inbound_from_relay`] take a `&mut Reassembler` from the caller
///   instead of locking one here. A single shared instance was invisible while
///   exactly one thread ever called each method; the moment a second inbound
///   reader thread exists (Phase 7's sharded datapath — PLAN.md §3.4/Phase 7),
///   a `Mutex<Reassembler>` inside `Engine` would become the very serialization
///   point that sharding sets out to remove. A reader thread now owns its
///   reassembler the same way it owns its socket, and pays no lock for it.
pub struct Engine {
    /// The peer set, replaceable while the daemon runs.
    roster: RwLock<Arc<Roster>>,
    /// This node's verified Bedrock log, for peer head comparison (§5 layer 3).
    ///
    /// `None` until the control client has verified one. Held here rather than
    /// passed in per call because the comparison happens on the inbound
    /// datapath, where there is no other route to it.
    bedrock: RwLock<Option<Arc<crate::bedrock::Log>>>,
    /// This node's current compliance permit snapshot (#363,
    /// spec/device-compliance-v1.md's proposed enforcement contract), if
    /// any. `None` until the control client has ever installed one, and
    /// `None` again on reconnect/capability withdrawal/an invalid trusted
    /// context -- see `control::PermitUpdate`'s own doc comment. A `Mutex`
    /// rather than `RwLock<Arc<_>>` like `roster`: unlike a netmap
    /// reconfigure, a snapshot's own `ingress_satisfied`/`egress_satisfied`
    /// need `&mut self` (they track clock-rollback/expiry internally), so
    /// nothing here can clone it out and evaluate against a stale copy. Held
    /// only across one lookup per protected packet, the same way `flows`/
    /// `ssh_admissions` already are.
    compliance_permit: Mutex<Option<karst_control_client::compliance::PermitSnapshot>>,
    /// The one key every inbound fragment is verified with — §13.7. Pre-keyed
    /// so the HMAC schedule is not rebuilt per packet.
    in_mac_key: FragMacKey,
    /// Stateless cookie issuer for §9.1's under-load path.
    ///
    /// `None` until the first [`Self::poll`] seeds it — `Engine::new` has no
    /// randomness source of its own (see [`Self::poll`]'s `seed` parameter,
    /// which every other timer in this struct already waits for). Before
    /// then, [`Self::inbound`] has no cookie to check or issue and falls back
    /// to mac1-only behavior, which is exactly what ran before this field
    /// existed — so the gap regresses nothing, it just narrows a window that
    /// closes at the first tick.
    cookie: Mutex<Option<CookieSecret>>,
    stats: Counters,
    /// The relay this node itself holds a connection to — §9.1.
    ///
    /// **Told to the engine rather than derived from the configuration**, even
    /// though today the daemon takes the first registry entry. The choice
    /// belongs to `home::Selector`, and a second place computing it is a second
    /// place that can disagree — at which point this node would route a peer
    /// onto an on-demand connection to the relay it is already sitting on.
    home_estavelle: RwLock<Option<[u8; karst_estavelle_proto::consts::ID_LEN]>>,
    /// Resolved file transfers, most recent last — GitHub issue #212. Local
    /// audit trail, in the same spirit as
    /// `server/management/internals/karst/node/node.go`'s
    /// `SessionObservation`: a self-reported fact, kept for `karst
    /// status`/IPC to read, not reported to the coordination server (see the
    /// ADR). Bounded so a peer that offers and is refused in a loop cannot
    /// grow this without limit.
    file_transfer_receipts: Mutex<VecDeque<filetransfer::Receipt>>,
    /// DNS-zone affinity pins learned from answers to a `ZoneRoutes`-bound
    /// query — ADR-0068. Held outside `roster` deliberately: unlike the
    /// authenticated `zone_routes` table itself, a learned pin is this
    /// node's own runtime state and must survive a netmap refresh that
    /// leaves the binding unchanged, rather than being wiped by every
    /// `reconfigure` the way `roster`'s wholesale swap otherwise would.
    dns_affinity: crate::zone_route::DnsAffinityCache,
    /// `None` until [`Self::count_forwarded_usage`].
    forwarded: Mutex<Option<ForwardedUsage>>,
    /// Networks where this node's own destinations may be recorded by an Aven,
    /// for `karst status` to tell its user (ADR-0082).
    recorded_networks: Mutex<Vec<String>>,
    /// The offered routes that lead there, by ID.
    recorded_routes: Mutex<Vec<String>>,
    /// Resolvers, as "ip:port", to which an Aven may record the names this
    /// node looks up (ADR-0082 §2).
    recorded_resolvers: Mutex<Vec<String>>,
}

/// How many resolved transfers [`Engine::file_transfer_receipts`] remembers
/// before the oldest is dropped.
const MAX_FILE_TRANSFER_RECEIPTS: usize = 256;

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("peers", &self.roster().peers.len())
            .field("stats", &self.stats.snapshot())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// Build an engine over a loaded configuration.
    #[must_use]
    pub fn new(config: &Arc<Config>) -> Self {
        let in_mac_key = FragMacKey::new(&mac1_key(&config.keys.kem_pk.to_bytes()));
        let roster = build_roster(config, &HashMap::new());
        Self {
            roster: RwLock::new(Arc::new(roster)),
            bedrock: RwLock::new(None),
            compliance_permit: Mutex::new(None),
            in_mac_key,
            cookie: Mutex::new(None),
            stats: Counters::default(),
            home_estavelle: RwLock::new(None),
            file_transfer_receipts: Mutex::new(VecDeque::new()),
            dns_affinity: crate::zone_route::DnsAffinityCache::default(),
            forwarded: Mutex::new(None),
            recorded_networks: Mutex::new(Vec::new()),
            recorded_routes: Mutex::new(Vec::new()),
            recorded_resolvers: Mutex::new(Vec::new()),
        }
    }

    /// Start counting what this node forwards as an Aven, per node, for
    /// [`Self::drain_forwarded`]. Without a regular drain the counters
    /// of departed nodes would accumulate. Call before carrying traffic.
    pub fn count_forwarded_usage(&self) {
        Self::lock(&self.forwarded).get_or_insert_default();
        let config = self.config();
        self.reconfigure(&config);
    }

    /// Which traffic's destinations to record, as the control plane last said.
    /// Nothing is recorded without [`Self::count_forwarded_usage`].
    pub fn set_audit_scopes(
        &self,
        scopes: &[karst_control_client::transport::pb::KarstTrafficAuditScope],
    ) {
        match Self::lock(&self.forwarded).as_mut() {
            Some(usage) if usage.scopes != scopes => usage.scopes = scopes.to_vec(),
            _ => return,
        }
        let config = self.config();
        self.reconfigure(&config);
    }

    /// To which resolvers the DNS query names of which nodes are to be
    /// recorded, as the control plane last said (ADR-0082 §2). Only traffic
    /// that [`Self::set_audit_scopes`] also covers, through a subnet route.
    pub fn set_audit_dns_scopes(
        &self,
        scopes: &[karst_control_client::transport::pb::KarstTrafficAuditScope],
    ) {
        match Self::lock(&self.forwarded).as_mut() {
            Some(usage) if usage.dns_scopes != scopes => usage.dns_scopes = scopes.to_vec(),
            _ => return,
        }
        let config = self.config();
        self.reconfigure(&config);
    }

    /// Where peers can reach this node's own UDP socket. Traffic to these is
    /// never recorded as a destination: a node looking for a direct path to
    /// this Aven probes them, and its routes may send those probes through the
    /// tunnel. The user of that node went nowhere.
    ///
    /// Must hold no address that only a peer vouches for, or a node could name
    /// a real destination and so keep it out of the records.
    pub fn set_own_endpoints(&self, endpoints: &[SocketAddr]) {
        match Self::lock(&self.forwarded).as_mut() {
            Some(usage) if usage.own_endpoints != endpoints => {
                usage.own_endpoints = endpoints.to_vec();
            }
            _ => return,
        }
        let config = self.config();
        self.reconfigure(&config);
    }

    /// Networks where an Aven may record this node's destinations, and the IDs
    /// of the offered routes that lead there.
    pub fn set_recorded_networks(&self, networks: &[String], routes: &[String]) {
        *Self::lock(&self.recorded_routes) = routes.to_vec();
        let mut current = Self::lock(&self.recorded_networks);
        if *current != networks {
            if !networks.is_empty() {
                tracing::info!(
                    "karstd: the network's administrator may record which destinations this \
                     device reaches in {networks:?}"
                );
            }
            *current = networks.to_vec();
        }
    }

    /// See [`Self::set_recorded_networks`].
    #[must_use]
    pub fn recorded_networks(&self) -> Vec<String> {
        Self::lock(&self.recorded_networks).clone()
    }

    /// See [`Self::set_recorded_networks`].
    #[must_use]
    pub fn recorded_routes(&self) -> Vec<String> {
        Self::lock(&self.recorded_routes).clone()
    }

    /// Resolvers to which an Aven may record the names this node looks up.
    pub fn set_recorded_resolvers(&self, resolvers: &[String]) {
        let mut current = Self::lock(&self.recorded_resolvers);
        if *current != resolvers {
            if !resolvers.is_empty() {
                tracing::info!(
                    "karstd: the network's administrator may record the names this device \
                     looks up at {resolvers:?}"
                );
            }
            *current = resolvers.to_vec();
        }
    }

    /// See [`Self::set_recorded_resolvers`].
    #[must_use]
    pub fn recorded_resolvers(&self) -> Vec<String> {
        Self::lock(&self.recorded_resolvers).clone()
    }

    /// What was forwarded for each node since the last call. Nodes and
    /// destinations with nothing are left out.
    #[must_use]
    pub fn drain_forwarded(&self, now_ms: u64) -> crate::traffic_audit::Drained {
        let mut out = crate::traffic_audit::Drained::default();
        if let Some(usage) = Self::lock(&self.forwarded).as_mut() {
            let limit = &usage.limit;
            usage.by_node.retain(|id, bytes| {
                // Asked before reading: once no roster holds the counter,
                // nothing can be added to it any more.
                let departed = Arc::get_mut(bytes).is_some();
                let from_node = bytes.from_node.swap(0, Ordering::Relaxed);
                let to_node = bytes.to_node.swap(0, Ordering::Relaxed);
                if from_node != 0 || to_node != 0 {
                    out.usage.push((*id, from_node, to_node));
                }
                out.destinations.extend(
                    Self::lock(&bytes.destinations)
                        .drain(now_ms, limit)
                        .into_iter()
                        .map(|to| (*id, to)),
                );
                if departed {
                    Self::lock(&bytes.destinations).release(limit);
                }
                !departed
            });
            out.destinations_omitted = limit.take_omitted();
        }
        out
    }

    /// The counters for a new roster — see [`Roster::forwarding`].
    fn forwarding(&self, roster: &Roster) -> Option<Forwarding> {
        let mut usage = Self::lock(&self.forwarded);
        let usage = usage.as_mut()?;
        let config = &roster.config;
        let mut routes: Vec<_> = config
            .route_offers
            .iter()
            .filter(|offer| config.aven_forwarding && offer.role == crate::route_offer::Role::Aven)
            .map(|offer| (offer.prefix, offer.kind))
            .collect();
        if routes.is_empty() {
            return None;
        }
        routes.sort_by_key(|(prefix, _)| std::cmp::Reverse(prefix.len()));
        let handles: Vec<_> = config.peers.iter().map(|p| p.node_id.clone()).collect();
        Some(Forwarding {
            routes,
            peers: roster
                .relay_ids
                .iter()
                .map(|id| id.map(|id| Arc::clone(usage.by_node.entry(id).or_default())))
                .collect(),
            audited: crate::filter::AuditScopes::compile(&usage.scopes, &handles),
            named: crate::filter::AuditScopes::compile(&usage.dns_scopes, &handles),
            own_endpoints: usage.own_endpoints.clone(),
            limit: Arc::clone(&usage.limit),
        })
    }

    /// Tell the engine which relay this node holds — §9.1.
    ///
    /// Routing needs it to tell the two rules apart: a peer whose published
    /// home is the relay this node is already connected to is reached on that
    /// connection, not on a second one dialed to the same address.
    pub fn set_home_estavelle(
        &self,
        estavelle_id: Option<[u8; karst_estavelle_proto::consts::ID_LEN]>,
    ) {
        *self
            .home_estavelle
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = estavelle_id;
    }

    /// The registry entry for a relay id, or `None` if the netmap carries none.
    ///
    /// The engine holds the current configuration and swaps it as a unit, so
    /// asking it is what keeps a dialer from working off a registry that has
    /// been replaced since the packet was routed.
    #[must_use]
    pub fn relay(
        &self,
        estavelle_id: [u8; karst_estavelle_proto::consts::ID_LEN],
    ) -> Option<crate::netmap::Estavelle> {
        self.roster()
            .config
            .estavelles
            .iter()
            .find(|r| r.estavelle_id == estavelle_id)
            .cloned()
    }

    /// The relay registry the netmap currently carries.
    ///
    /// Read from the engine rather than from the configuration the daemon
    /// started with, because a netmap refresh replaces it: a node measuring
    /// alternatives against a registry that has been withdrawn would be dialing
    /// relays its peers are no longer told about.
    #[must_use]
    pub fn estavelles(&self) -> Vec<crate::netmap::Estavelle> {
        self.roster().config.estavelles.clone()
    }

    /// The relay this node holds — §9.1.
    #[must_use]
    pub fn home_estavelle(&self) -> Option<[u8; karst_estavelle_proto::consts::ID_LEN]> {
        *self
            .home_estavelle
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record that a datagram from `peer_id` arrived on this node's own relay —
    /// §9.1's first rule, answered in the affirmative.
    ///
    /// **The peer is there, and that outranks anything it published.** A
    /// `PeerGone` is a fact with a lifetime: the peer may join this relay's
    /// mesh, or dial this very relay on demand because *this* node is the one
    /// it cannot reach directly — which is exactly what happens when two nodes
    /// end up on two relays and only one of them can dial the other's. Without
    /// this the pair would sit either side of a mark that expires in minutes,
    /// each sending to a relay the other is not on, while both were meeting on
    /// one relay the whole time.
    ///
    /// Cheap on the datapath: a relaxed load, and a store only when a mark is
    /// actually in force.
    pub fn seen_on_home_estavelle(&self, peer_id: [u8; karst_estavelle_proto::consts::ID_LEN]) {
        let roster = self.roster();
        let Some(&peer) = roster.by_estavelle_id.get(&peer_id) else {
            return;
        };
        let Some(slot) = roster.peers.get(peer) else {
            return;
        };
        if slot.off_home.load(Ordering::Relaxed) != 0 {
            slot.off_home.store(0, Ordering::Relaxed);
        }
    }

    /// Record that this node's own relay could not deliver to `peer_id` —
    /// §9.1's first rule, answered in the negative.
    ///
    /// Returns whether the peer now has somewhere else to be tried. `false`
    /// means the peer published no reachable home relay, so this changes
    /// nothing: the traffic keeps going to the relay that just refused it,
    /// which is right, because a peer that is simply offline will be back on
    /// that same relay when it returns.
    pub fn relay_unreachable(
        &self,
        peer_id: [u8; karst_estavelle_proto::consts::ID_LEN],
        now_ms: u64,
    ) -> bool {
        let roster = self.roster();
        let Some(&peer) = roster.by_estavelle_id.get(&peer_id) else {
            return false;
        };
        let Some(slot) = roster.peers.get(peer) else {
            return false;
        };
        // Zero is "not marked", so a mark taken in the first millisecond of the
        // process must not read as one.
        slot.off_home.store(now_ms.max(1), Ordering::Relaxed);
        let elsewhere = roster.home_estavelles.get(peer).copied().flatten();
        elsewhere.is_some_and(|id| Some(id) != self.home_estavelle())
    }

    /// A snapshot of the current peer set.
    ///
    /// The read lock is held only for the `Arc` clone, so two packets for
    /// different peers never wait on each other — and a reconfiguration in
    /// progress does not stall the datapath, it just means the next packet sees
    /// the new roster.
    fn roster(&self) -> Arc<Roster> {
        Arc::clone(
            &self
                .roster
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// The current authenticated configuration, including live route offers.
    /// The `Arc` keeps this snapshot coherent if a refresh swaps the roster.
    #[must_use]
    pub(crate) fn config(&self) -> Arc<Config> {
        Arc::clone(&self.roster().config)
    }

    /// Replace the peer set without disturbing the sessions that survive it.
    ///
    /// # What is preserved, and why it matters
    ///
    /// A peer present in both rosters **keeps its live session and its learned
    /// endpoint**. Adding one peer must not cost a rehandshake with every
    /// other: on a large aquifer a single enrollment would otherwise produce a
    /// fleet-wide reconnect, and each reconnect is two ML-KEM operations and a
    /// window where traffic is dropped for want of a session.
    ///
    /// "The same peer" means the same **KEM public key**, since that is what
    /// `peer_id_hint` is derived from and what a handshake actually
    /// authenticates. A peer whose key changed is a different peer wearing the
    /// same name, and gets a fresh session.
    ///
    /// A changed **PSK or epoch** does *not* invalidate a session: §7.3 wants a
    /// rotation to complete with no interruption, so the running session keeps
    /// its keys and only the next handshake uses the new material. See
    /// [`Session::rearm`].
    ///
    /// Returns what changed, for the log line an operator will want.
    pub fn reconfigure(&self, config: &Arc<Config>) -> Reconfigured {
        let previous = self.roster();

        // Index the old roster by peer key, which is what identifies a peer
        // across a reconfiguration — not its position, which shifts whenever
        // anything is added or removed.
        let mut existing: HashMap<[u8; 32], (usize, Arc<PeerSlot>)> =
            HashMap::with_capacity(previous.peers.len());
        for (index, peer) in previous.config.peers.iter().enumerate() {
            if let Some(slot) = previous.peers.get(index) {
                existing.insert(
                    peer_id_hint(&peer.public.kem_pk.to_bytes()),
                    (index, Arc::clone(slot)),
                );
            }
        }

        let carried: HashMap<[u8; 32], Arc<PeerSlot>> = existing
            .iter()
            .map(|(hint, (_, slot))| (*hint, Arc::clone(slot)))
            .collect();
        let mut next = build_roster(config, &carried);
        next.forwarding = self.forwarding(&next);

        // Count from the two rosters rather than from the builder, so the
        // report describes what actually happened.
        let mut added = 0;
        let mut kept = 0;
        for peer in &config.peers {
            let hint = peer_id_hint(&peer.public.kem_pk.to_bytes());
            if existing.contains_key(&hint) {
                kept += 1;
            } else {
                added += 1;
            }
        }
        let removed = existing.len().saturating_sub(kept);

        // Rearm the carried sessions for the epoch and PSK now in force. Done
        // after the new roster is built so a failure to build it leaves the old
        // one untouched rather than half-updated.
        if previous.config.psk_epoch != config.psk_epoch {
            for (index, peer) in config.peers.iter().enumerate() {
                let hint = peer_id_hint(&peer.public.kem_pk.to_bytes());
                if !existing.contains_key(&hint) {
                    continue;
                }
                if let Some(slot) = next.peers.get(index) {
                    Self::lock(&slot.session).rearm(Arc::clone(&peer.public), config.psk_epoch);
                }
            }
        }

        // **A flow is a cached permission, so a new policy invalidates it.**
        // Sessions and endpoints are carried across a reconfiguration on
        // purpose — a peer that did not change should not rehandshake — but
        // carrying the flow table too would mean a policy edit that revoked
        // access left every connection it revoked still working. The cache is
        // cheap to rebuild and the alternative is a revocation that does not
        // revoke.
        //
        // **Only a new policy, though.** Most reconfigurations are not one:
        // every netmap sync lands here, `Unchanged` ones included, and so do
        // pushes about other peers, routes and audit scopes. Clearing on those
        // as well stalled live TCP transfers (GitHub issue #830): the reply
        // half of a connection is permitted only by its flow, so once the
        // table is gone the data is dropped before the receiver sees it, the
        // receiver therefore never sends again to reopen the flow, and the
        // connection hangs until something times out. The flow table is kept
        // only when every input to a verdict is the same: the compiled rules,
        // the peer each index names (rules are compiled against indices), each
        // peer's own addresses (egress reads them), this node's addresses
        // (which decide local delivery from forwarding) and whether it
        // forwards at all.
        if !Self::same_policy(&previous.config, config) {
            for slot in &next.peers {
                Self::lock(&slot.flows).clear();
            }
        }

        // **`ssh_admissions` is deliberately NOT cleared here, unlike `flows`
        // above.** The two look like the same kind of cached permission but
        // are not: `flows` only ever widens what a *stateless*, per-packet
        // filter already re-evaluates on every packet regardless, so clearing
        // it merely stops stale replies — an in-progress connection's forward
        // packets were already being checked against the live policy the
        // whole time. The SSH gate is checked once per flow specifically so
        // that is not true of it (§3.4): "a flow admitted at open time is not
        // re-checked mid-stream; a policy change ... takes effect on the next
        // connection attempt, not by tearing down one already open." Clearing
        // `ssh_admissions` on every reconfiguration — including ones with
        // nothing to do with the "ssh" block — would re-run `SshFilter::admit`
        // on the very next packet of every open SSH session, which is exactly
        // the mid-stream re-check this gate exists to avoid. Persisting it
        // across a reconfiguration, on the `Arc<PeerSlot>` a kept peer already
        // carries forward, is what makes "next connection attempt" mean what
        // it says.

        *self
            .roster
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(next);

        Reconfigured {
            added,
            removed,
            kept,
            epoch_rotated: previous.config.psk_epoch != config.psk_epoch,
        }
    }

    /// Whether `next` gives every packet the ACL verdict `previous` gives, so
    /// that a flow opened under one is still one the other would have opened.
    /// See the flow-table comment in [`Self::reconfigure`].
    fn same_policy(previous: &Config, next: &Config) -> bool {
        previous.filter.same_rules(&next.filter)
            && previous.addresses == next.addresses
            && previous.aven_forwarding == next.aven_forwarding
            && previous.peers.len() == next.peers.len()
            && previous.peers.iter().zip(&next.peers).all(|(old, new)| {
                old.identity_addresses == new.identity_addresses
                    && old.public.kem_pk.to_bytes() == new.public.kem_pk.to_bytes()
            })
    }

    /// Take a lock, recovering from poisoning.
    ///
    /// A poisoned lock means another thread panicked while holding it. Every
    /// structure here is a state machine over owned data rather than a
    /// half-written buffer, so continuing is better than taking the tunnel down
    /// for every peer because one packet caused a panic somewhere.
    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.stats.snapshot()
    }

    /// Whether a session with `peer` is usable right now.
    #[must_use]
    pub fn established(&self, peer: PeerIndex) -> bool {
        self.roster()
            .peers
            .get(peer)
            .is_some_and(|p| Self::lock(&p.session).established())
    }

    /// The endpoint currently believed for a peer.
    ///
    /// A read lock, not the session lock: this is consulted on every outbound
    /// packet, and making it wait behind an in-progress encryption would put the
    /// contention straight back.
    #[must_use]
    pub fn endpoint(&self, peer: PeerIndex) -> Option<SocketAddr> {
        self.roster().peers.get(peer).and_then(|p| {
            *p.endpoint
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        })
    }

    /// How to reach a peer right now, or `None` if there is no way at all.
    ///
    /// **This is the whole of the relay→direct upgrade, and it is a two-line
    /// rule on purpose.** A direct endpoint wins whenever there is one; the
    /// relay carries the traffic whenever there is not. Nothing else has to
    /// coordinate, because Resurgence owns whether a direct endpoint exists at all:
    /// it installs one on a confirmed path and withdraws it once it has given
    /// up on every path ([`Self::set_endpoint`], [`Self::release_endpoint`]).
    /// The upgrade and the fallback are the same decision read at different
    /// moments.
    ///
    /// **That includes the endpoint the netmap supplied.** Discovery adopts it
    /// at reconcile and can withdraw it, which is what stops a published
    /// address that has gone stale from pre-empting the relay forever — it did,
    /// and it was GitHub issue [#20](https://github.com/karst-net/karst/issues/20). A peer with no disco key is untouched
    /// by any of this and keeps its configured endpoint, which is correct: no
    /// key means no discovery, ever (`resurgence-v1.md` §5.1), so there is nothing to
    /// learn from and nothing that could responsibly take it away.
    ///
    /// Deciding it here rather than at each call site is what keeps that true.
    /// An earlier version asked `endpoint(peer)` in four places and dropped the
    /// packet when it was `None`, and a relay path added to three of them would
    /// have been a peer that could receive but not send.
    /// **Which relay is the second half of the decision, and §9.1 orders it.**
    /// This node's own relay is tried first, because the connection is already
    /// up and the peer may well be on it or on its mesh. Only once that relay
    /// has said otherwise — `PeerGone`, recorded by [`Self::relay_unreachable`]
    /// — does the peer's published home relay come into play, and then only if
    /// it is one this node could dial and is not the relay it already holds.
    fn via(&self, roster: &Roster, peer: PeerIndex) -> Option<Via> {
        if let Some(addr) = self.endpoint(peer) {
            return Some(Via::Direct(addr));
        }
        self.via_relay(roster, peer)
    }

    /// The relay half of [`Self::via`], split out so the TURN fallback above
    /// it can tell "no relay configured" and "no destination for this peer"
    /// apart from "the relay branch found something" without a second
    /// `roster.relay_ids` lookup.
    fn via_relay(&self, roster: &Roster, peer: PeerIndex) -> Option<Via> {
        if !roster.relay_configured {
            return None;
        }
        let destination = roster.relay_ids.get(peer).copied().flatten()?;
        let refused = roster
            .peers
            .get(peer)
            .is_some_and(|slot| slot.off_home.load(Ordering::Relaxed) != 0);
        if refused {
            if let Some(home) = roster.home_estavelles.get(peer).copied().flatten() {
                if Some(home) != self.home_estavelle() {
                    return Some(Via::Relay {
                        relay: Some(home),
                        destination,
                    });
                }
            }
        }
        Some(Via::Relay {
            relay: None,
            destination,
        })
    }

    /// Which relay carries traffic for the peer the relay knows as `peer_id`.
    ///
    /// The same decision [`Self::via`] makes, for the callers that hold a node
    /// id rather than a roster index — Resurgence's rendezvous, whose advertisements
    /// must reach the peer by the same route its data does. A peer with a
    /// direct path still answers here: an advertisement is what *creates* the
    /// direct path, so it goes over the relay regardless (`resurgence-v1.md` §7.3).
    #[must_use]
    pub fn relay_for(
        &self,
        peer_id: [u8; karst_estavelle_proto::consts::ID_LEN],
    ) -> Option<[u8; karst_estavelle_proto::consts::ID_LEN]> {
        let roster = self.roster();
        let &peer = roster.by_estavelle_id.get(&peer_id)?;
        let refused = roster
            .peers
            .get(peer)
            .is_some_and(|slot| slot.off_home.load(Ordering::Relaxed) != 0);
        if !refused {
            return None;
        }
        roster
            .home_estavelles
            .get(peer)
            .copied()
            .flatten()
            .filter(|&home| Some(home) != self.home_estavelle())
    }

    /// Install an authenticated Resurgence-selected endpoint for a roster peer.
    ///
    /// Unconditional: a probed and confirmed direct path is better evidence
    /// than an address learned from a handshake, and displacing the second with
    /// the first is the whole purpose of discovery.
    ///
    /// The index is bounds-checked, which is **not** the same as checking
    /// identity — see [`Self::release_endpoint`] for the caller's obligation.
    pub fn set_endpoint(&self, peer: PeerIndex, endpoint: SocketAddr) -> bool {
        let roster = self.roster();
        let Some(slot) = roster.peers.get(peer) else {
            return false;
        };
        *slot
            .endpoint
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(endpoint);
        true
    }

    /// Withdraw the direct endpoint discovery has given up on, so the peer
    /// falls back to the relay.
    ///
    /// **Conditional on `installed` still being the value in force**, and that
    /// is the point of the method. This field has a second writer — [`inbound`]
    /// learns an endpoint from a handshake that decrypted (§9.1) — and a
    /// discovery result going stale is no reason to discard an address somebody
    /// else has since established as working.
    ///
    /// Clearing it rather than keeping the dead address follows
    /// `PathSet::select`'s own rule: continuing to send into a path that has
    /// stopped answering is worse than admitting there is none. There is no
    /// revert target because there is nothing left to revert *to* — the
    /// netmap-configured endpoint is a candidate like any other, so by the time
    /// discovery says this, it has been probed and given up on as well.
    ///
    /// [`inbound`]: Self::inbound
    pub fn release_endpoint(&self, peer: PeerIndex, installed: SocketAddr) -> bool {
        let roster = self.roster();
        let Some(slot) = roster.peers.get(peer) else {
            return false;
        };
        let mut current = slot
            .endpoint
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *current != Some(installed) {
            return false;
        }
        *current = None;
        true
    }

    /// Start handshakes with every peer that has a configured endpoint.
    ///
    /// A peer with no endpoint is not contacted: there is nowhere to send. It
    /// can still connect to us, which is the intended arrangement for a node
    /// behind NAT that has not yet been discovered.
    pub fn connect_all(&self, now_ms: u64, seed: impl Fn() -> [u8; 32]) -> Output {
        let mut out = Output::default();
        let roster = self.roster();
        for index in 0..roster.peers.len() {
            // A peer with neither a direct endpoint nor a relay path is not
            // dialed: there is nowhere to send, and it is expected to contact
            // us instead.
            if self.via(&roster, index).is_none() {
                continue;
            }
            let actions = roster
                .peers
                .get(index)
                .map_or_default(|p| Self::lock(&p.session).connect(now_ms, seed()));
            self.apply(&roster, index, actions, now_ms, &mut out);
        }
        out
    }

    /// Advance every session's timers.
    pub fn poll(&self, now_ms: u64, seed: impl Fn() -> [u8; 32]) -> Output {
        let mut out = Output::default();
        // §9.3 — rotate the cookie secret, seeding it on the first tick. A
        // fresh `seed()` only when rotation is actually due, so this costs
        // nothing on the other ~99.9% of ticks.
        {
            let mut cookie = Self::lock(&self.cookie);
            let due = cookie.as_ref().is_none_or(|c| c.needs_rotation(now_ms));
            if due {
                match cookie.as_mut() {
                    Some(c) => c.rotate(seed(), now_ms),
                    None => *cookie = Some(CookieSecret::new(seed(), now_ms, COOKIE_ROTATION_MS)),
                }
            }
        }
        // One peer's lock at a time, released before the next. A timer sweep
        // must not stall the datapath for every peer while it walks the roster.
        let roster = self.roster();
        for slot in &roster.peers {
            // §9.1's first rule is retried, because a peer's absence from this
            // node's relay is a fact with a lifetime: the peer may join this
            // relay's mesh, or move onto this relay outright, and neither
            // produces a message anyone sends here. Retrying costs one datagram
            // — the one that draws the next `PeerGone` — every
            // `HOME_RELAY_RETRY`, and never retrying means a pair that could
            // share one relay hop keeps paying for two connections for as long
            // as both run.
            let marked = slot.off_home.load(Ordering::Relaxed);
            if marked != 0 && now_ms.saturating_sub(marked) >= HOME_RELAY_RETRY_MS {
                slot.off_home.store(0, Ordering::Relaxed);
            }
        }
        for index in 0..roster.peers.len() {
            // As `connect_all`: reachable by either transport is enough.
            let reconnect = self.via(&roster, index).is_some();
            let actions = roster.peers.get(index).map_or_default(|p| {
                let mut session = Self::lock(&p.session);
                let mut actions = session.poll(now_ms, seed());
                // **Re-dial an idle peer.** A session that expires, or whose
                // handshake gives up, returns to `Idle` — and `connect_all`
                // runs only at startup, so without this it would stay there
                // for the life of the process. One rekey lost to packet loss
                // would then end the tunnel permanently rather than costing
                // a round trip. `connect` is a no-op unless the session is
                // genuinely idle, and the `Handshaking` state paces the
                // retries from there.
                if reconnect {
                    actions.extend(session.connect(now_ms, seed()));
                }
                actions
            });
            self.apply(&roster, index, actions, now_ms, &mut out);
            self.claim_head_if_due(&roster, index, now_ms, &mut out);
        }
        out
    }

    /// A packet arrived from the host, destined for the tunnel.
    ///
    /// Chooses a peer by longest-prefix match on the destination and encrypts.
    /// A packet nobody owns is dropped and counted: silently discarding it is
    /// correct — the kernel routed it here, and there is no peer to ask — but
    /// silently *not counting* it turns a configuration mistake into a mystery.
    ///
    /// ADR-0068: a destination this node has learned a DNS-zone affinity pin
    /// for ([`Self::note_dns_answer`]) routes to that pinned Gateway first,
    /// ahead of the ordinary `AllowedIps` longest-prefix match — never as a
    /// fallback from it. A pin exists only for a destination `zone_route`'s
    /// module doc explains `AllowedIps` could never hold unambiguously in
    /// the first place, so there is no ordering question between the two:
    /// each destination is governed by at most one of them.
    pub fn outbound(&self, packet: &[u8], now_ms: u64) -> Output {
        let mut out = Output::default();
        let roster = self.roster();
        let Some(dst) = karst_tun::ip::destination(packet) else {
            self.stats.unroutable.fetch_add(1, Ordering::Relaxed);
            return out;
        };
        let pinned = self.dns_affinity.lookup(dst);
        let Some(peer) = pinned.or_else(|| roster.config.routes.route(dst)) else {
            self.stats.unroutable.fetch_add(1, Ordering::Relaxed);
            return out;
        };
        // **The ACL, before the endpoint and before any cryptography.** A
        // packet policy forbids should not reach a peer's crypto at all, and
        // checking here means a denied flow costs nothing beyond a route
        // lookup. The receiver checks independently — this end is the fast,
        // local answer, not the one carrying the security property.
        if !self.permit(&roster, Direction::Out, peer, packet, now_ms) {
            return out;
        }
        let Some(via) = self.via(&roster, peer) else {
            self.stats
                .tx_dropped_no_session
                .fetch_add(1, Ordering::Relaxed);
            return out;
        };
        if self.send_sealed(&roster, peer, via, packet, now_ms, &mut out) {
            roster.count_forwarded(Direction::Out, peer, packet, now_ms);
        }
        out
    }

    /// Record that `name` — which matched a `zone_routes` binding — resolved
    /// to `resolved`, each with its own answer TTL — ADR-0068. Called from
    /// `karst-dns`'s wire-answer path (`dns.rs`), never from the datapath
    /// itself.
    ///
    /// Looks up the current roster's `zone_routes` for `name` itself here,
    /// rather than have the caller do it and pass a bare peer index: the
    /// authorization check — does `name`'s zone resolve to a Gateway at all,
    /// and does each address in `resolved` actually fall inside that
    /// Gateway's authorized bound — belongs with the table that holds the
    /// authenticated binding, not with `karst-dns`, which has no notion of
    /// `AllowedIps`/`ZoneRoutes` or any reason to be trusted with one. An
    /// address outside the bound is silently not pinned; see `zone_route`'s
    /// module doc for why that is the safe default rather than a fallback to
    /// ordinary routing.
    pub fn note_dns_answer(&self, name: &str, resolved: &[(IpAddr, Duration)]) {
        let roster = self.roster();
        if roster.config.zone_routes.is_empty() {
            return;
        }
        for &(addr, ttl) in resolved {
            if let Some(peer) = roster.config.zone_routes.resolve(name, addr) {
                self.dns_affinity.pin(addr, peer, ttl);
            }
        }
    }

    /// Seal a payload to a peer and fragment it onto the wire. Returns whether
    /// that produced anything to send.
    ///
    /// Shared by [`Self::outbound`], which arrives here after routing and the
    /// ACL, and by the Bedrock head claim, which is not an IP packet and so has
    /// neither. Keeping one sealing path means a control frame cannot acquire
    /// different framing, replay or counter behavior from tunneled traffic by
    /// drifting apart from it.
    fn send_sealed(
        &self,
        roster: &Roster,
        peer: PeerIndex,
        via: Via,
        packet: &[u8],
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        let Some(slot) = roster.peers.get(peer) else {
            return false;
        };

        // **The lock is held only to clone two handles**, not across the
        // cryptography. Sealing needs no exclusive access — the counter is
        // atomic — so holding the session lock around it would serialize every
        // flow to this peer behind every other, which measured as a hard
        // ~500 Mbps ceiling regardless of flow count (PLAN.md §3.4).
        let handles = {
            let mut session = Self::lock(&slot.session);
            session
                .transport()
                .map(|t| (t, session.out_mac_key(), session.next_reassembly_id()))
        };
        let Some((transport, mac_key, reassembly_id)) = handles else {
            self.stats
                .tx_dropped_no_session
                .fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let sealed = transport
            .seal(packet, now_ms)
            .ok()
            .and_then(|msg| fragment(MessageType::TransportData, reassembly_id, &msg, &mac_key));
        // No session yet. Dropping the packet is what WireGuard does too;
        // the handshake is already in flight from `connect_all`, and TCP
        // will retransmit. Queueing it here would mean buffering
        // unbounded traffic for a peer that may never answer.
        let Some(frags) = sealed else {
            self.stats
                .tx_dropped_no_session
                .fetch_add(1, Ordering::Relaxed);
            return false;
        };
        self.stats.tx_packets.fetch_add(1, Ordering::Relaxed);
        // Plaintext length, matching what `tx_packets` counted — not the
        // sealed/fragmented wire size, which carries AEAD overhead and
        // padding that would make this number depend on suite choice
        // rather than on the traffic actually asked for.
        slot.tx_bytes
            .fetch_add(packet.len() as u64, Ordering::Relaxed);
        for f in frags {
            out.datagrams.push((f, via));
        }
        true
    }

    /// Publish the verified Bedrock log, so inbound head claims can be checked.
    pub fn set_bedrock(&self, log: Arc<crate::bedrock::Log>) {
        if let Ok(mut slot) = self.bedrock.write() {
            *slot = Some(log);
        }
    }

    /// The verified Bedrock log last published by [`Self::set_bedrock`], for
    /// `bugreport`'s chain-depth and anchor-age sections
    /// (plans/phase-6/08-observability.md §5 W6 item 3). `None` before the
    /// first `sync` — no different from `is_present()` being false on the
    /// log itself, just one lock away from a caller that only has the
    /// engine.
    #[must_use]
    pub fn bedrock(&self) -> Option<Arc<crate::bedrock::Log>> {
        self.bedrock.read().ok().and_then(|slot| slot.clone())
    }

    /// Apply a [`crate::control::PermitUpdate`] from the latest `sync`.
    /// `Unchanged` leaves whatever is held alone; `Fresh` replaces it
    /// (dropping the old one, never merging); `Lost` clears it -- see
    /// `PermitUpdate`'s own doc comment on why that case exists at all
    /// rather than waiting on the old snapshot's own expiry.
    pub fn set_compliance_permit(&self, update: crate::control::PermitUpdate) {
        use crate::control::PermitUpdate;
        match update {
            PermitUpdate::Unchanged => {}
            PermitUpdate::Fresh(snapshot) => *Self::lock(&self.compliance_permit) = Some(snapshot),
            PermitUpdate::Lost => *Self::lock(&self.compliance_permit) = None,
        }
    }

    /// Send this node's verified head to a peer, if it has not already been
    /// told this one — spec §5, layer 3.
    ///
    /// Driven from [`Self::poll`] and gated on state rather than fired from an
    /// event, because there is no single event both roles reach.
    /// `Action::Established` is produced for the handshake *initiator* only; a
    /// responder adopts its keys on the transport fast path, which emits no
    /// action. Hooking that action sent exactly half of every exchange, and
    /// `tests/equivocation.rs` is what found it.
    ///
    /// Comparing the current head against the last one claimed makes this
    /// naturally once-per-head rather than once-per-session: no repetition
    /// while nothing changes, and a fresh claim when this node's log advances
    /// and the peer's copy is therefore behind.
    fn claim_head_if_due(&self, roster: &Roster, peer: PeerIndex, now_ms: u64, out: &mut Output) {
        if !self.established(peer) {
            return;
        }
        let Some(slot) = roster.peers.get(peer) else {
            return;
        };
        let head = {
            let Ok(guard) = self.bedrock.read() else {
                return;
            };
            match guard.as_ref() {
                Some(log) if log.is_present() => log.head().to_vec(),
                _ => return,
            }
        };
        {
            let mut claimed = Self::lock(&slot.claimed_head);
            if *claimed == head {
                return;
            }
            claimed.clone_from(&head);
        }
        self.send_head_claim(roster, peer, now_ms, out);
    }

    /// Build and send the claim. Callers gate on whether it is due.
    fn send_head_claim(&self, roster: &Roster, peer: PeerIndex, now_ms: u64, out: &mut Output) {
        let claim = {
            let Ok(slot) = self.bedrock.read() else {
                return;
            };
            let Some(log) = slot.as_ref() else {
                return;
            };
            if !log.is_present() {
                return;
            }
            crate::bedrock::encode_head_claim(log.head(), log.verified_seq())
        };
        let Some(via) = self.via(roster, peer) else {
            return;
        };
        self.send_sealed(roster, peer, via, &claim, now_ms, out);
    }

    /// Compare a peer's head claim against this node's chain.
    ///
    /// Returns `true` when the payload was a claim and has been handled, so the
    /// caller knows not to treat it as a tunneled packet.
    ///
    /// **A divergence does not tear the session down.** Both nodes verified
    /// their peer against a valid chain, and the fault is the server's; cutting
    /// the link would be a self-inflicted outage on exactly the network an
    /// operator needs in order to investigate. The correct response is a loud,
    /// counted alarm to a human — which is why this raises a counter and a log
    /// line and does nothing else.
    fn on_head_claim(&self, peer: PeerIndex, payload: &[u8]) -> bool {
        let Some((hash, seq)) = crate::bedrock::decode_head_claim(payload) else {
            return false;
        };
        let Ok(slot) = self.bedrock.read() else {
            return true;
        };
        let Some(log) = slot.as_ref() else {
            return true;
        };
        match log.compare_head(&hash, seq) {
            crate::bedrock::HeadComparison::Agrees => {
                self.stats
                    .bedrock_head_agreed
                    .fetch_add(1, Ordering::Relaxed);
            }
            crate::bedrock::HeadComparison::Diverges { seq } => {
                self.stats
                    .bedrock_equivocation
                    .fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    %peer,
                    seq,
                    "BEDROCK EQUIVOCATION: peer reports a different log than this node \
                     verified. The coordination server has served two histories. The \
                     session is left up deliberately; investigate before trusting any \
                     coverage decision."
                );
            }
            crate::bedrock::HeadComparison::PeerAhead { .. }
            | crate::bedrock::HeadComparison::Unknown => {}
        }
        true
    }

    /// Derive `enc_cookie`'s AEAD nonce from a fresh handshake-randomness draw.
    ///
    /// `Engine::inbound` has no randomness source of its own beyond `rand`,
    /// which the caller already draws fresh (real CSPRNG output) for every
    /// call — see `run.rs`'s `responder_randomness`. Hashing its three fields
    /// under a distinct label yields a second, independent-looking value from
    /// that same fresh draw rather than reusing any of them directly, without
    /// threading a new parameter through every `inbound` call site (several,
    /// across multiple test files) for a nonce that is issued far more rarely
    /// than a handshake is answered.
    fn cookie_reply_nonce(rand: &ResponderRandomness) -> [u8; 12] {
        let d = hash::Algorithm::Sha512.digest(&[
            b"Karst cookie-reply nonce v1",
            &rand.encap_rand_e,
            &rand.encap_rand_s,
        ]);
        let mut n = [0u8; 12];
        if let Some(head) = d.as_bytes().get(..12) {
            n.copy_from_slice(head);
        }
        n
    }

    /// Same fresh `rand` draw, hashed under its own label, for
    /// [`Session::adopt_responder`]/`repeat_response`/`handle_cookie_reply`'s
    /// `seed` parameter — GitHub issue #80: those derive `reassembly_id` from
    /// it rather than the predictable counter §5 forbids. A distinct label
    /// from [`Self::cookie_reply_nonce`]'s keeps the two outputs independent
    /// even on the one call where both are drawn from the same `rand`.
    fn seed_from(rand: &ResponderRandomness) -> [u8; 32] {
        let d = hash::Algorithm::Sha512.digest(&[
            b"Karst per-datagram seed v1",
            &rand.encap_rand_e,
            &rand.encap_rand_s,
        ]);
        let mut s = [0u8; 32];
        if let Some(head) = d.as_bytes().get(..32) {
            s.copy_from_slice(head);
        }
        s
    }

    /// Answer a fragment §9.1 refused under load with a `CookieReply` — §6.3,
    /// §9.1, §9.3.
    ///
    /// Built without resolving anything about the sender: the reply's own
    /// fragment MAC is keyed by **this node's own** static key — `in_mac_key`,
    /// the same key the triggering fragment's `mac1` was already checked
    /// against — rather than the initiator's. That is a deliberate divergence
    /// from §13.7's general table, recorded at `spec/phreatic-v1.md` §13.10
    /// and in `karst_proto::dos`'s module note: a responder issuing this under
    /// load has not reassembled, let alone decrypted, anything, so it cannot
    /// know who it is answering, and signing with a key it does not have is
    /// not an option.
    fn issue_cookie_reply(
        &self,
        from: SocketAddr,
        reassembly_id: u32,
        rand: &ResponderRandomness,
        out: &mut Output,
    ) {
        let Some(secret) = Self::lock(&self.cookie).clone() else {
            return; // Not seeded yet — see the field's doc comment.
        };
        let cookie = secret.issue(&source_key(from));
        let nonce = Self::cookie_reply_nonce(rand);
        let own_pk = self.roster().config.keys.kem_pk.to_bytes();
        let Some(body) = build_cookie_reply(&own_pk, reassembly_id, &cookie, nonce) else {
            return;
        };
        let Some(frags) = fragment(
            MessageType::CookieReply,
            reassembly_id,
            &body,
            &self.in_mac_key,
        ) else {
            return;
        };
        self.stats
            .cookie_replies_issued
            .fetch_add(1, Ordering::Relaxed);
        out.datagrams
            .extend(frags.into_iter().map(|d| (d, Via::Direct(from))));
    }

    /// §9.2 — one key, checked before anything is allocated. The type byte is
    /// only visible on fragment 0, so later fragments are checked against
    /// every type they could belong to and the AEAD settles it.
    ///
    /// §9.1/§13.10 — a source is address-validated only if the fragment
    /// instead verifies against `mac2`, keyed by the cookie this address
    /// would hold only by having received a `CookieReply` sent *to* it — a
    /// spoofed source cannot have one. The cookie is self-computed
    /// statelessly (one HMAC, keyed by a secret this node already holds), so
    /// this costs nothing extra on the ordinary mac1-only path, which is why
    /// it can run before deciding whether to allocate anything.
    ///
    /// Returns `(mac_ok, addr_validated)`.
    fn check_frag_mac(
        &self,
        hdr: &FragmentHeader,
        payload: &[u8],
        from: SocketAddr,
    ) -> (bool, bool) {
        let claimed = payload.first().copied().unwrap_or(0);
        let candidates = [claimed, 0x01, 0x02, 0x04];
        let mac1_ok = candidates.iter().any(|t| {
            self.in_mac_key.verify(
                *t,
                hdr.reassembly_id,
                hdr.idx,
                hdr.count,
                payload,
                &hdr.frag_mac,
            )
        });
        if mac1_ok {
            return (true, false);
        }
        let source = source_key(from);
        // Both the current secret's cookie and, during its one-period grace,
        // the previous one's — a sender that received a cookie moments
        // before a rotation must still be able to use it.
        let mac2_ok = Self::lock(&self.cookie).as_ref().is_some_and(|c| {
            c.candidates(&source).any(|cookie| {
                let key = FragMacKey::new(&mac2_key(&cookie));
                candidates.iter().any(|t| {
                    key.verify(
                        *t,
                        hdr.reassembly_id,
                        hdr.idx,
                        hdr.count,
                        payload,
                        &hdr.frag_mac,
                    )
                })
            })
        });
        (mac2_ok, mac2_ok)
    }

    /// A datagram arrived on the UDP socket.
    ///
    /// `reasm` is the caller's, not the engine's — see the note on
    /// [`Engine`]'s fields. The daemon's UDP-reader thread owns one for the
    /// life of the thread and passes it in on every call; tests do the same.
    pub fn inbound(
        &self,
        reasm: &mut Reassembler,
        datagram: &[u8],
        from: SocketAddr,
        now_ms: u64,
        rand: &ResponderRandomness,
    ) -> Output {
        let mut out = Output::default();
        let roster = self.roster();
        let Ok((hdr, payload)) = split_datagram(datagram) else {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return out;
        };

        // `CookieReply` (§6.3) cannot pass the check below: its fragment MAC
        // is keyed by the *issuing responder's own* static key, not this
        // node's — the divergence from §13.7's general table recorded at
        // `spec/phreatic-v1.md` §13.10 and in `karst_proto::dos`'s module
        // note. Resolved and dispatched here instead, to whichever peer's
        // session holds the outstanding handshake it answers — that session
        // already has the one key that can verify it (`out_mac_key`, keyed
        // by this peer's static key, the same key `Session::connect` used to
        // address the `HandshakeInit` this replies to). Always exactly one
        // fragment (64 B, §6.3), so no reassembly is needed either.
        if hdr.count == 1 && payload.first() == Some(&0x03) {
            // `None` — no peer at this address, or the reply's own MAC did
            // not verify against the one it resolved to — is an ordinary MAC
            // failure, same accounting as the general path below.
            let handled = self.peer_at(from).and_then(|peer| {
                roster.peers.get(peer).map(|p| {
                    (
                        peer,
                        Self::lock(&p.session).handle_cookie_reply(
                            payload,
                            &hdr,
                            Self::seed_from(rand),
                        ),
                    )
                })
            });
            match handled {
                Some((peer, Some(actions))) => {
                    self.apply(&roster, peer, actions, now_ms, &mut out);
                }
                _ => {
                    self.stats.mac_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
            return out;
        }

        let (mac_ok, addr_validated) = self.check_frag_mac(&hdr, payload, from);
        if !mac_ok {
            self.stats.mac_failures.fetch_add(1, Ordering::Relaxed);
            return out;
        }

        // No lock to take any more — `reasm` is this thread's own — but the
        // message is still copied out before any session work starts, so a
        // handshake (which runs ML-KEM) never holds the caller's reassembler
        // borrowed any longer than this block.
        let msg = {
            match reasm.push(source_key(from), addr_validated, &hdr, payload, now_ms) {
                Accept::Complete(msg) => msg.to_vec(),
                // §9.1 — no state was allocated for this. Answer with a
                // `CookieReply` so a genuine sender can retry address-validated;
                // an off-path spoofer gets nothing back it can use, and the
                // 64-byte reply against a ≥1208-byte trigger keeps the
                // amplification ratio under 0.06 (§6.4 invariant 3).
                Accept::Rejected(Reject::CookieRequired) => {
                    self.issue_cookie_reply(from, hdr.reassembly_id, rand, &mut out);
                    return out;
                }
                _ => return out,
            }
        };

        if msg.first() == Some(&0x01) {
            self.accept_handshake(&roster, &msg, from, now_ms, rand, &mut out);
            return out;
        }

        let Some((peer, by_address)) = self.attribute(&roster, &msg, from) else {
            if msg.first() == Some(&0x02)
                && self.deliver_unattributed_response(&roster, &msg, from, now_ms, &mut out)
            {
                return out;
            }
            self.stats
                .rx_dropped_unknown_source
                .fetch_add(1, Ordering::Relaxed);
            return out;
        };
        // Transport data is the hot path and takes the same treatment as the
        // outbound one: clone the handle under the lock, decrypt outside it.
        // Anything else — a handshake response — is rare and goes through the
        // session state machine as before.
        if msg.first() == Some(&0x04) {
            let inbound = roster
                .peers
                .get(peer)
                .and_then(|p| Self::lock(&p.session).inbound());
            if let Some(inbound) = inbound {
                // Decryption happens with no lock held. A forged or replayed
                // message is rejected inside `open`, which takes the replay
                // window's own lock only after the AEAD has decided (§8).
                match inbound.open(&msg, now_ms) {
                    Ok(opened) => {
                        if !by_address {
                            Self::roam(&roster, peer, from);
                        }
                        // §12.6: a message that opens under the keys this node
                        // was holding as responder is the assurance it was
                        // waiting for, and the only thing that adopts them.
                        if matches!(opened, karst_node::Opened::Pending(_)) {
                            if let Some(slot) = roster.peers.get(peer) {
                                Self::lock(&slot.session).promote(&inbound);
                            }
                        }
                        let payload = opened.into_payload();
                        // A keepalive (`Session::keepalive`, #516) proves keys
                        // and carries no packet.
                        if !payload.is_empty() {
                            self.deliver_to_host(&roster, peer, &payload, now_ms, &mut out);
                        }
                    }
                    // Counted, not just dropped. A replay is expected traffic;
                    // a *sustained* rate here means the two ends disagree about
                    // their keys, which is otherwise indistinguishable from the
                    // peer having gone quiet.
                    Err(error) => {
                        self.stats.record_decrypt_failure(error);
                    }
                }
                return out;
            }
        }

        let actions = roster
            .peers
            .get(peer)
            .map_or_default(|p| Self::lock(&p.session).deliver(&msg, now_ms));
        self.apply(&roster, peer, actions, now_ms, &mut out);
        out
    }

    /// A datagram arrived over the authenticated relay.
    ///
    /// Separate from [`Self::inbound`] rather than a flag on it, because the
    /// two differ in what they may conclude from where a datagram came from:
    ///
    /// - **No endpoint is learned.** `inbound` learns one from a handshake that
    ///   decrypted, which is how a peer whose NAT mapping moved becomes
    ///   reachable again. A relay-delivered datagram carries no UDP source at
    ///   all — the address it arrived from is the *relay's*. Learning it would
    ///   point this peer's traffic at the relay's TLS port, which is not even a
    ///   PHREATIC listener.
    /// - **Attribution is by the relay-stamped source, not by address.**
    ///   `peer_at(from)` guesses from the endpoint table; here the relay has
    ///   already told us, having authenticated the sender under Ponor.
    /// - **Reassembly is keyed apart from every UDP source.** Two transports
    ///   feeding one reassembly key would let a peer interleave fragments
    ///   across them, and let one relay-delivered stream collide with a
    ///   direct one from the same peer mid-upgrade.
    ///
    /// A handshake must additionally name the same peer the relay says sent it.
    /// Both bindings are independent — the relay authenticated a Ponor identity,
    /// the AEAD resolves a `peer_id_hint` — and requiring them to agree is what
    /// stops one admitted peer from replaying another's handshake under its own
    /// relay identity.
    ///
    /// `reasm` is the caller's, same as [`Self::inbound`] — and in practice a
    /// *different* instance from the one the UDP-reader thread holds, since
    /// each relay connection runs on its own thread. The disjoint key
    /// namespaces (`source_key` above vs. [`relay_source_key`] here) were
    /// always what kept a shared reassembler safe, not the sharing itself, so
    /// splitting the instance apart loses nothing and narrows the relay path's
    /// reassembly budget to its own connection rather than the whole node's.
    pub fn inbound_from_relay(
        &self,
        reasm: &mut Reassembler,
        source_id: [u8; karst_estavelle_proto::consts::ID_LEN],
        datagram: &[u8],
        now_ms: u64,
        rand: &ResponderRandomness,
    ) -> Output {
        let mut out = Output::default();
        let roster = self.roster();
        let Some(peer) = roster.by_estavelle_id.get(&source_id).copied() else {
            return out;
        };
        let Ok((hdr, payload)) = split_datagram(datagram) else {
            self.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return out;
        };

        let claimed = payload.first().copied().unwrap_or(0);
        let mac_ok = [claimed, 0x01, 0x02, 0x04].iter().any(|t| {
            self.in_mac_key.verify(
                *t,
                hdr.reassembly_id,
                hdr.idx,
                hdr.count,
                payload,
                &hdr.frag_mac,
            )
        });
        if !mac_ok {
            self.stats.mac_failures.fetch_add(1, Ordering::Relaxed);
            return out;
        }

        let msg = {
            let Accept::Complete(msg) =
                reasm.push(relay_source_key(&source_id), true, &hdr, payload, now_ms)
            else {
                return out;
            };
            msg.to_vec()
        };

        if msg.first() == Some(&0x01) {
            self.accept_relayed_handshake(&roster, &msg, peer, now_ms, rand, &mut out);
            return out;
        }

        if msg.first() == Some(&0x04) {
            let inbound = roster
                .peers
                .get(peer)
                .and_then(|p| Self::lock(&p.session).inbound());
            if let Some(inbound) = inbound {
                match inbound.open(&msg, now_ms) {
                    Ok(opened) => {
                        // §12.6, as on the direct path.
                        if matches!(opened, karst_node::Opened::Pending(_)) {
                            if let Some(slot) = roster.peers.get(peer) {
                                Self::lock(&slot.session).promote(&inbound);
                            }
                        }
                        let payload = opened.into_payload();
                        // A keepalive (`Session::keepalive`, #516) proves keys
                        // and carries no packet.
                        if !payload.is_empty() {
                            self.deliver_to_host(&roster, peer, &payload, now_ms, &mut out);
                        }
                    }
                    Err(error) => {
                        self.stats.record_decrypt_failure(error);
                    }
                }
                return out;
            }
        }

        let actions = roster
            .peers
            .get(peer)
            .map_or_default(|p| Self::lock(&p.session).deliver(&msg, now_ms));
        self.apply(&roster, peer, actions, now_ms, &mut out);
        out
    }

    /// Answer a `HandshakeInit` the relay delivered.
    ///
    /// The same work as [`Self::accept_handshake`] minus the endpoint learning,
    /// plus the check that the peer the AEAD resolves is the peer the relay
    /// named.
    /// Resolve which `PeerPublic` — and so which PSK — a `HandshakeInit`
    /// claiming `offered_epoch` should be answered with, per §7.3: "Responders
    /// MUST accept epoch *n* and *n−1* and MUST reject any other."
    ///
    /// `PeerPublic` carries one PSK, meant for a session's own *outbound*
    /// handshakes, which always dial at this node's current epoch — so the
    /// substitution below is a per-answer clone, not a change to `peer.public`
    /// itself. `checked_sub` rather than wrapping: epoch 0 has no predecessor
    /// (the netmap never sends `psk_previous` for it either — GitHub issue
    /// #77, `server/…/netmap.go`'s `if h.Epoch > 0`), and a wrapped `u32::MAX`
    /// must not accidentally satisfy an attacker-chosen `offered_epoch`.
    fn peer_public_at_epoch(
        peer: &crate::config::Peer,
        current_epoch: u32,
        offered_epoch: u32,
    ) -> Option<PeerPublic> {
        if offered_epoch == current_epoch {
            return Some((*peer.public).clone());
        }
        if current_epoch.checked_sub(1) == Some(offered_epoch) {
            let previous = peer.psk_previous?;
            // Clone, then overwrite: `PeerPublic` wipes its PSK on drop, so
            // struct-update syntax (which moves fields out) is not allowed.
            let mut at_previous = (*peer.public).clone();
            at_previous.psk = previous;
            return Some(at_previous);
        }
        None
    }

    fn accept_relayed_handshake(
        &self,
        roster: &Roster,
        msg: &[u8],
        expected: PeerIndex,
        now_ms: u64,
        rand: &ResponderRandomness,
        out: &mut Output,
    ) {
        // **The same `HandshakeInit` gets the same `HandshakeResponse`.** An
        // initiator retransmits the identical message until it hears back
        // (§10), and answering the retransmission afresh derives keys that
        // displace the ones the initiator has already completed under — leaving
        // a pair that both ends call `established` and neither can decrypt.
        // Checked before the ML-KEM work, so a repeat costs nothing.
        let repeated = roster
            .peers
            .get(expected)
            .and_then(|p| Self::lock(&p.session).repeat_response(msg, Self::seed_from(rand)));
        if let Some(actions) = repeated {
            self.apply(roster, expected, actions, now_ms, out);
            return;
        }

        let index = u32::try_from(expected).unwrap_or(u32::MAX).wrapping_add(1);
        let by_hint = &roster.by_hint;
        let peers = &roster.config.peers;
        let current_epoch = roster.config.psk_epoch;
        let mut matched: Option<PeerIndex> = None;

        let result = karst_noise::handshake::respond(
            &roster.config.keys,
            msg,
            |hint, epoch| {
                let index = *by_hint.get(hint)?;
                let peer = peers.get(index)?;
                let public = Self::peer_public_at_epoch(peer, current_epoch, epoch)?;
                matched = Some(index);
                Some(public)
            },
            rand,
            index,
        );

        let (Ok((msg2, pending)), Some(peer)) = (result, matched) else {
            return;
        };
        // The two bindings must agree. Silent, like every other §11 discard:
        // saying which check failed would distinguish "not a peer" from "not
        // *that* peer", and the second is a roster-membership oracle.
        if peer != expected {
            return;
        }
        let actions = roster.peers.get(peer).map_or_default(|p| {
            Self::lock(&p.session).adopt_responder(
                msg,
                &pending.confirm(),
                &msg2,
                now_ms,
                Self::seed_from(rand),
            )
        });
        self.apply(roster, peer, actions, now_ms, out);
    }

    /// Answer an inbound `HandshakeInit`.
    ///
    /// One call to `respond` performs **one** ML-KEM decapsulation and resolves
    /// the initiator through `peer_id_hint` — the O(1) lookup §4 exists for.
    /// Offering the message to each session in turn would instead cost a
    /// decapsulation per peer for every unrecognized handshake, so a stream of
    /// garbage from one address would consume CPU proportional to roster size.
    fn accept_handshake(
        &self,
        roster: &Roster,
        msg: &[u8],
        from: SocketAddr,
        now_ms: u64,
        rand: &ResponderRandomness,
        out: &mut Output,
    ) {
        // **The same `HandshakeInit` gets the same `HandshakeResponse`.** An
        // initiator retransmits the identical message until it hears back
        // (§10), and answering the retransmission afresh derives keys that
        // displace the ones the initiator has already completed under — leaving
        // a pair that both ends call `established` and neither can decrypt.
        // Checked before the ML-KEM work, so a repeat costs nothing.
        let repeated = self.peer_at(from).and_then(|peer| {
            roster
                .peers
                .get(peer)
                .and_then(|p| Self::lock(&p.session).repeat_response(msg, Self::seed_from(rand)))
                .map(|actions| (peer, actions))
        });
        if let Some((peer, actions)) = repeated {
            self.apply(roster, peer, actions, now_ms, out);
            return;
        }

        let by_hint = &roster.by_hint;
        let peers = &roster.config.peers;
        let current_epoch = roster.config.psk_epoch;
        let mut matched: Option<PeerIndex> = None;

        // The index announced in the response is this node's slot for the
        // peer the hint resolves to — known only once it resolves, so it
        // comes back from the lookup. Taking it from `peer_at(from)` instead
        // announced 0 for any sender at an unrecorded address, and the peer
        // then echoed a `receiver_index` no slot holds (#674).
        let result = karst_noise::handshake::respond_indexed(
            &roster.config.keys,
            msg,
            |hint, epoch| {
                let index = *by_hint.get(hint)?;
                let peer = peers.get(index)?;
                // §7.3: accept `epoch` n or n-1, reject anything else — the
                // half of the MUST GitHub issue #77 found missing. A plain
                // `.clone()` when it's n; a clone with `psk_previous`
                // substituted in when it's n-1 (`peer_public_at_epoch`).
                let public = Self::peer_public_at_epoch(peer, current_epoch, epoch)?;
                matched = Some(index);
                Some((
                    public,
                    u32::try_from(index).unwrap_or(u32::MAX).wrapping_add(1),
                ))
            },
            rand,
        );

        // §11: an unresolvable hint, a refused suite and a failed AEAD are all
        // silent discards, and deliberately indistinguishable — answering would
        // make this node an oracle for roster membership.
        let (Ok((msg2, pending)), Some(peer)) = (result, matched) else {
            return;
        };

        // Learn the endpoint from a handshake that decrypted, which is how a
        // peer whose NAT mapping changed becomes reachable again. It is not yet
        // proof of anything (§12.6) — the AEAD on the first transport message
        // is — but a wrong guess only costs a dropped datagram.
        if let Some(slot) = roster.peers.get(peer) {
            if let Ok(mut endpoint) = slot.endpoint.write() {
                *endpoint = Some(from);
            }
        }
        let actions = roster.peers.get(peer).map_or_default(|p| {
            Self::lock(&p.session).adopt_responder(
                msg,
                &pending.confirm(),
                &msg2,
                now_ms,
                Self::seed_from(rand),
            )
        });
        self.apply(roster, peer, actions, now_ms, out);
    }

    /// Turn a session's actions into I/O.
    fn apply(
        &self,
        roster: &Roster,
        peer: PeerIndex,
        actions: Vec<Action>,
        now_ms: u64,
        out: &mut Output,
    ) {
        let via = self.via(roster, peer);
        for action in actions {
            match action {
                Action::Send(d) => {
                    if let Some(to) = via {
                        out.datagrams.push((d, to));
                    }
                }
                Action::Deliver(packet) => self.deliver_to_host(roster, peer, &packet, now_ms, out),
                Action::Established | Action::Closed(_) => {}
            }
        }
    }

    /// Write a decrypted packet to the host — after checking the sender is
    /// entitled to the source address it claims.
    ///
    /// This is the inbound half of cryptokey routing. Authentication proved the
    /// packet came from this peer; it did not entitle the peer to impersonate
    /// another. Without this check any peer on the roster could inject traffic
    /// appearing to come from any address in the network.
    fn deliver_to_host(
        &self,
        roster: &Roster,
        peer: PeerIndex,
        packet: &[u8],
        now_ms: u64,
        out: &mut Output,
    ) {
        // Karst inner control frames are multiplexed ahead of the IP path.
        // The marker byte is zero, which is not a legal IP version, so this
        // cannot shadow a tunneled packet — and it is inside the AEAD, unlike
        // the transport's outer type byte.
        if self.on_head_claim(peer, packet) {
            return;
        }
        if self.on_file_transfer_frame(roster, peer, packet, now_ms, out) {
            return;
        }
        let Some(addrs) = karst_tun::ip::addresses(packet) else {
            self.stats.source_violations.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if !roster.config.routes.permits(peer, addrs.source) {
            self.stats.source_violations.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // **The ACL check that carries the security property.** It runs after
        // cryptokey routing, not before: a rule about a peer means nothing
        // until the packet is known to have come from that peer and to be
        // entitled to the source address it claims.
        //
        // A compromised peer will ignore its own egress filter, so this is the
        // check that stops it — which is why the same policy is enforced at
        // both ends rather than trusted to the sender.
        if !self.permit(roster, Direction::In, peer, packet, now_ms) {
            return;
        }
        // §8: the transport layer pads and carries no length field, so the
        // unpadded length comes from the inner IP header.
        let Some(len) = ip_total_length(packet) else {
            self.stats.source_violations.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match packet.get(..len) {
            Some(trimmed) => {
                self.stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                if let Some(slot) = roster.peers.get(peer) {
                    slot.rx_bytes
                        .fetch_add(trimmed.len() as u64, Ordering::Relaxed);
                }
                roster.count_forwarded(Direction::In, peer, trimmed, now_ms);
                out.packets.push(trimmed.to_vec());
            }
            None => {
                self.stats.source_violations.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Whether the ACL — rules *and* connection tracking — permits a packet.
    ///
    /// Exported for `tests/acl_flows.rs`, in the same spirit as
    /// [`crate::run::bug_report_for_test`]: the property under test is a
    /// conversation, and reaching the ingress check the ordinary way needs an
    /// established session, a decrypted packet and a peer to have sent it. A
    /// test that stood all that up would be testing the handshake.
    ///
    /// It has side effects, deliberately — a permitted packet opens a flow,
    /// because that is what the real path does and a hook that skipped it would
    /// not be testing the real path.
    pub fn permits_for_test(
        &self,
        direction: Direction,
        peer: PeerIndex,
        packet: &[u8],
        now_ms: u64,
    ) -> bool {
        let roster = self.roster();
        self.permit(&roster, direction, peer, packet, now_ms)
    }

    /// Whether a peer's packet is addressed to this node's DNS stub.
    ///
    /// The stub is this host's own resolver. On macOS and Windows kernel TUN
    /// it listens on an alias of the tunnel interface (`100.100.100.153`),
    /// so a packet a peer addresses there would otherwise be delivered to it
    /// by the host: the overlay-address guard above is skipped while Aven
    /// forwarding is on (the default), and ordinary ingress grants match
    /// sender and port, not destination. Such a peer could then use this
    /// node's resolver, including Gateway DNS upstreams it reaches only
    /// through a consented exit, and stall its TCP DNS (#703).
    ///
    /// No grant makes it reachable: the alias is not a machine address. An
    /// operator who points `dns.stub_address` at one of the node's own
    /// overlay addresses has made it one, and ordinary ingress applies.
    fn addressed_to_dns_stub(roster: &Roster, packet: &[u8]) -> bool {
        let stub = roster.config.dns.stub_address.ip();
        ip::destination(packet) == Some(stub)
            && !roster.config.addresses.iter().any(|a| a.addr == stub)
    }

    /// Evaluate the ACL and count the refusal.
    ///
    /// One function for both directions so the two can never drift into
    /// different treatments of the same verdict — in particular so that
    /// `Unclassifiable` cannot come to mean "permit" on one side.
    fn permit(
        &self,
        roster: &Roster,
        dir: Direction,
        peer: PeerIndex,
        packet: &[u8],
        now_ms: u64,
    ) -> bool {
        // Local refusal must hold even when host forwarding was already on,
        // or a crashed daemon left nftables rules behind. Apply before the
        // flow table too, so an established transit flow cannot bypass it.
        if dir == Direction::In
            && (!roster.config.aven_forwarding || !roster.config.filter.scoped_ready())
            && ip::destination(packet).is_some_and(|destination| {
                !roster
                    .config
                    .addresses
                    .iter()
                    .any(|address| address.addr == destination)
            })
        {
            self.stats.acl_denied_in.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if dir == Direction::In && Self::addressed_to_dns_stub(roster, packet) {
            self.stats.acl_denied_in.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let verdict = match dir {
            Direction::In => {
                let local = ip::destination(packet).is_some_and(|destination| {
                    roster
                        .config
                        .addresses
                        .iter()
                        .any(|a| a.addr == destination)
                });
                if local {
                    roster.config.filter.ingress(peer, packet)
                } else {
                    roster.config.filter.ingress_forward(peer, packet)
                }
            }
            Direction::Out => {
                // `to`'s own advertised ranges, so an egress node-handle grant
                // cannot double as unrestricted permission to route arbitrary
                // traffic through `to` when it is a route's gateway — see
                // `PacketFilter::egress`'s doc comment.
                let to_addresses = roster
                    .config
                    .peers
                    .get(peer)
                    .map_or(&[][..], |p| &p.identity_addresses);
                roster.config.filter.egress(peer, packet, to_addresses)
            }
        };
        match verdict {
            Verdict::Permit => {
                if let Some(slot) = roster.peers.get(peer) {
                    // The independent compliance gate (#363): a third
                    // mandatory check, alongside the general ACL permit
                    // above and the SSH gate below, never instead of either.
                    // Never cached per flow, unlike the SSH gate just below
                    // -- spec/device-compliance-v1.md's proposed enforcement
                    // contract requires every protected packet to pass this,
                    // not just the one that opened the flow.
                    if !self.compliance_permits(roster, dir, peer, packet) {
                        return false;
                    }
                    // The independent SSH gate (§3.1): a second, separately
                    // evaluated check for a new inbound flow to port 22, on
                    // top of the general ingress filter's permit above —
                    // never instead of it. Checked before the flow is
                    // recorded, so a gate denial leaves no trace an attacker
                    // could reuse.
                    if dir == Direction::In
                        && ip::ports(packet).is_some_and(|p| p.destination == 22)
                        && !self.ssh_gate_permits(roster, slot, peer, packet, now_ms)
                    {
                        return false;
                    }
                    // **Recorded only here**, where a *rule* said yes. That is
                    // what makes a flow un-forgeable: a packet no rule
                    // permits never reaches this arm, so nothing an attacker
                    // sends can open one.
                    Self::lock(&slot.flows).record(dir, packet, now_ms);
                }
                return true;
            }
            Verdict::Denied => {
                // No rule permits it. **That is not the end of the question**:
                // Karst's ACLs are unidirectional grants (§4.3), so the reply
                // to a permitted request never matches a rule and would be
                // dropped here — which is finding 17, and is why no TCP
                // connection could complete before this lookup existed.
                if let Some(slot) = roster.peers.get(peer) {
                    if Self::lock(&slot.flows).permits(dir, packet, now_ms) {
                        return true;
                    }
                }
                let counter = match dir {
                    Direction::In => &self.stats.acl_denied_in,
                    Direction::Out => &self.stats.acl_denied_out,
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }
            // Not offered to the flow table either. A packet whose ports cannot
            // be read cannot be attributed to a flow, and guessing at two bytes
            // would let a fragment claim any permission it liked.
            Verdict::Unclassifiable => {
                self.stats
                    .acl_unclassifiable
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        false
    }

    /// The independent compliance gate (#363). `true` when nothing is held
    /// (no guardrail configured anywhere yet -- see `control::PermitHandler`'s
    /// own doc comment on why that is every real deployment today) or the
    /// packet's protocol cannot be classified as TCP/UDP, which a compliance
    /// guardrail's own wire protocol has no third case for either. Reads
    /// `crate::compliance::elapsed_now()` directly rather than accepting
    /// `now_ms`: that parameter is this engine's own millisecond clock, a
    /// different basis than the permit snapshot's request-relative one.
    fn compliance_permits(
        &self,
        roster: &Roster,
        dir: Direction,
        peer: PeerIndex,
        packet: &[u8],
    ) -> bool {
        use karst_control_client::compliance::Protocol;
        let mut guard = Self::lock(&self.compliance_permit);
        let Some(snapshot) = guard.as_mut() else {
            return true;
        };
        let Some(ports) = ip::ports(packet) else {
            return true;
        };
        let Some(destination) = ip::destination(packet) else {
            return true;
        };
        let protocol = match ports.protocol {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            _ => return true,
        };
        let now = crate::compliance::elapsed_now();
        match dir {
            Direction::In => {
                let Some(source) = roster
                    .config
                    .peers
                    .get(peer)
                    .map(|p| p.handle.as_str())
                    .filter(|h| !h.is_empty())
                else {
                    // A static-roster peer (empty handle) or an index the
                    // config no longer has -- compliance is a netmap-only
                    // feature with nothing to say about either.
                    return true;
                };
                snapshot.ingress_satisfied(source, destination, protocol, ports.destination, now)
            }
            Direction::Out => {
                snapshot.egress_satisfied(destination, protocol, ports.destination, now)
            }
        }
    }

    /// Whether `peer` may open this new flow to port 22, consulting the
    /// independent SSH gate at most once per flow.
    ///
    /// If `slot.ssh_admissions` already has this flow, the gate already ran
    /// for it and is not run again — a policy revocation since then applies
    /// to the *next* connection attempt, not to one already carrying traffic
    /// (§3.4). Only a genuinely new (or previously-expired) flow reaches
    /// [`crate::filter::SshFilter::admit`].
    fn ssh_gate_permits(
        &self,
        roster: &Roster,
        slot: &PeerSlot,
        peer: PeerIndex,
        packet: &[u8],
        now_ms: u64,
    ) -> bool {
        if Self::lock(&slot.ssh_admissions).is_admitted(Direction::In, packet, now_ms) {
            return true;
        }
        if roster.config.ssh_filter.admit(peer).permitted() {
            Self::lock(&slot.ssh_admissions).admit(Direction::In, packet, now_ms);
            true
        } else {
            self.stats.ssh_denied.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    fn peer_at(&self, addr: SocketAddr) -> Option<PeerIndex> {
        (0..self.roster().peers.len()).find(|i| self.endpoint(*i) == Some(addr))
    }

    /// Which peer sent an inbound message, and whether it was found by its
    /// source address (`true`) rather than by its `receiver_index`.
    ///
    /// A response or transport message belongs to whichever peer is at this
    /// address. Attribution by address is provisional — the AEAD is what
    /// actually decides — so a wrong guess costs a dropped datagram, not a
    /// security property.
    ///
    /// **Not only by address (#667).** Transport data also names its session:
    /// `receiver_index` is this node's index for the sending peer. A peer's
    /// packets need not come from the address recorded for it — a second
    /// interface, a docker bridge, a NAT whose mapping depends on the
    /// destination — and dropping them on that alone lost every packet while
    /// both ends reported `established`. The index only *nominates* a peer;
    /// the AEAD still decides, and nothing about the peer changes unless it
    /// opens (see [`Self::roam`]).
    fn attribute(
        &self,
        roster: &Roster,
        msg: &[u8],
        from: SocketAddr,
    ) -> Option<(PeerIndex, bool)> {
        if let Some(peer) = self.peer_at(from) {
            return Some((peer, true));
        }
        Self::peer_by_receiver_index(roster, msg).map(|peer| (peer, false))
    }

    /// Move a peer's endpoint to where an authenticated message just came
    /// from (#667): a transport message that opened, or a `HandshakeResponse`
    /// that completed a handshake (see [`Self::deliver_unattributed_response`]).
    ///
    /// The peer has proved it holds the session keys from `from`, so that is
    /// where it is now — the roaming `WireGuard` does too. Called only after
    /// that proof: a forged or replayed message from a new address proved
    /// nothing and moves nothing.
    fn roam(roster: &Roster, peer: PeerIndex, from: SocketAddr) {
        if let Some(slot) = roster.peers.get(peer) {
            *slot
                .endpoint
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(from);
        }
    }

    /// Offer a `HandshakeResponse` that came from no peer's address to each
    /// peer with a handshake of this node's in flight (#667). True if one
    /// took it.
    ///
    /// The kind job's case: an aven pod, replaced, dials the client at one of
    /// its candidates, and the client's answer comes back from another address
    /// (its docker bridge). Matched by address alone it went nowhere, and the
    /// aven stayed `connecting`. A response names no initiator
    /// ([`Self::peer_by_receiver_index`]), but only a session it was sealed
    /// for can finish with it — the rest fail `try_finish` with no state
    /// changed — so trying each in-flight one is safe. It is also cheap: the
    /// fragment MAC has already admitted the datagram, and a node seldom has
    /// more than a few handshakes in flight.
    ///
    /// The session that finishes has proved the sender holds the keys, so its
    /// endpoint moves to `from`, as for an opened transport message.
    fn deliver_unattributed_response(
        &self,
        roster: &Roster,
        msg: &[u8],
        from: SocketAddr,
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        for (peer, slot) in roster.peers.iter().enumerate() {
            let actions = {
                let mut session = Self::lock(&slot.session);
                if !session.awaiting_response() {
                    continue;
                }
                session.deliver(msg, now_ms)
            };
            let completed = actions.iter().any(|a| matches!(a, Action::Established));
            if completed {
                Self::roam(roster, peer, from);
            }
            if completed || !actions.is_empty() {
                self.apply(roster, peer, actions, now_ms, out);
                return true;
            }
        }
        false
    }

    /// The peer a transport message's `receiver_index` names — this node's
    /// own session index for that peer, which the peer echoes (§8).
    ///
    /// Transport data only. §6.2 gives a `HandshakeResponse` a
    /// `receiver_index` too, but `karst-noise` writes it as zero, and it is
    /// bound into the handshake transcript, so filling it in would break every
    /// existing node; [`Self::deliver_unattributed_response`] handles those.
    ///
    /// Compared against each session rather than derived from the roster
    /// position: a slot carried across a netmap change keeps the index it was
    /// built with. Reached only when the source address matched no peer, so
    /// the scan is off the hot path.
    fn peer_by_receiver_index(roster: &Roster, msg: &[u8]) -> Option<PeerIndex> {
        if msg.first() != Some(&0x04) {
            return None;
        }
        let index = u32::from_le_bytes(msg.get(4..8)?.try_into().ok()?);
        if index == 0 {
            return None;
        }
        roster
            .peers
            .iter()
            .position(|slot| Self::lock(&slot.session).index() == index)
    }

    /// The peer that owns an address, for diagnostics.
    #[must_use]
    pub fn peer_for(&self, addr: IpAddr) -> Option<PeerIndex> {
        self.roster().config.routes.route(addr)
    }

    /// A snapshot for `karst status`.
    ///
    /// Reports names, endpoints and session state. It reports **no key
    /// material**: not the PSK, not the private key, not even a full public key
    /// — a truncated `peer_id_hint` identifies a peer without filling a
    /// terminal, and nothing here can leak a secret into a support bundle
    /// (THREAT-MODEL R5).
    #[must_use]
    pub fn status(&self) -> Vec<PeerStatus> {
        let roster = self.roster();
        roster
            .config
            .peers
            .iter()
            .enumerate()
            .map(|(index, peer)| PeerStatus {
                name: peer.name.clone(),
                node_id: peer.node_id.clone(),
                hint: short_hint(&peer.public.kem_pk),
                endpoint: self.endpoint(index),
                established: self.established(index),
                rekeying: roster
                    .peers
                    .get(index)
                    .is_some_and(|p| Self::lock(&p.session).rekeying()),
                allowed_ips: peer.allowed_ips.iter().map(ToString::to_string).collect(),
                psk_is_fallback: peer.psk_is_fallback,
                suite: karst_crypto::SUITE_NAME.to_owned(),
                transport: match self.via(&roster, index) {
                    Some(Via::Direct(_)) => Transport::Direct,
                    Some(Via::Relay { .. }) => Transport::Estavelle,
                    None => Transport::Unreachable,
                },
                tx_bytes: roster
                    .peers
                    .get(index)
                    .map_or(0, |p| p.tx_bytes.load(Ordering::Relaxed)),
                rx_bytes: roster
                    .peers
                    .get(index)
                    .map_or(0, |p| p.rx_bytes.load(Ordering::Relaxed)),
            })
            .collect()
    }

    // ── file transfer (GitHub issue #212) ───────────────────────────────

    /// Offer `data`, named `name`, to `peer`.
    ///
    /// Only builds the outgoing transfer state and the `Offer` frame; the
    /// bytes move only once the peer's `Accept` is processed by
    /// [`Self::inbound`]/[`Self::inbound_from_relay`] and turned into
    /// `Chunk`/`Complete` frames there.
    ///
    /// # Errors
    /// [`FileTransferError::NoSession`] without a live session to `peer`
    /// yet. [`FileTransferError::NotPermitted`] if this node's own egress
    /// ACL does not cover [`filetransfer::SERVICE_PORT`] for `peer` —
    /// checked here so a forbidden transfer fails locally and immediately,
    /// the same reasoning `crate::filter`'s own module doc gives for
    /// checking egress at all; the receiver's ingress check
    /// (`crate::filter::PacketFilter::ingress_service`) is the one that
    /// actually carries the security property, so this is a courtesy, not
    /// the whole enforcement. [`FileTransferError::NameTooLong`] and
    /// [`FileTransferError::Random`] name themselves.
    pub fn offer_file(
        &self,
        peer: PeerIndex,
        name: String,
        data: Vec<u8>,
        now_ms: u64,
    ) -> Result<(filetransfer::TransferId, Output), FileTransferError> {
        if name.len() > filetransfer::MAX_NAME_LEN {
            return Err(FileTransferError::NameTooLong);
        }
        let roster = self.roster();
        if !self.established(peer) {
            return Err(FileTransferError::NoSession);
        }
        let Some(slot) = roster.peers.get(peer) else {
            return Err(FileTransferError::UnknownPeer);
        };
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| FileTransferError::Random)?;

        if roster
            .config
            .filter
            .egress_service(peer, filetransfer::SERVICE_PORT)
            != Verdict::Permit
        {
            self.stats
                .file_transfer_denied
                .fetch_add(1, Ordering::Relaxed);
            self.push_receipt(filetransfer::Receipt {
                peer,
                transfer: id,
                name,
                size: data.len() as u64,
                direction: filetransfer::TransferDirection::Sent,
                outcome: filetransfer::Outcome::DeniedByPolicy,
                at_ms: now_ms,
            });
            return Err(FileTransferError::NotPermitted);
        }

        let size = data.len() as u64;
        let checksum = Self::lock(&slot.file_transfers).begin_outgoing(id, name.clone(), data);
        let mut out = Output::default();
        if let Some(via) = self.via(&roster, peer) {
            let frame = filetransfer::encode_offer(&id, &name, size, &checksum);
            self.send_sealed(&roster, peer, via, &frame, now_ms, &mut out);
        }
        Ok((id, out))
    }

    /// This node's own decision: accept a pending inbound offer from `peer`.
    ///
    /// # Errors
    /// [`FileTransferError::UnknownPeer`] or
    /// [`FileTransferError::UnknownTransfer`] if `id` does not currently
    /// name a pending offer from `peer` — including one already resolved,
    /// so a duplicate accept is a no-op rather than a second `Accept` frame.
    pub fn accept_transfer(
        &self,
        peer: PeerIndex,
        id: filetransfer::TransferId,
        now_ms: u64,
    ) -> Result<Output, FileTransferError> {
        let roster = self.roster();
        let slot = roster
            .peers
            .get(peer)
            .ok_or(FileTransferError::UnknownPeer)?;
        Self::lock(&slot.file_transfers)
            .accept(&id)
            .ok_or(FileTransferError::UnknownTransfer)?;
        let mut out = Output::default();
        if let Some(via) = self.via(&roster, peer) {
            let frame = filetransfer::encode_accept(&id);
            self.send_sealed(&roster, peer, via, &frame, now_ms, &mut out);
        }
        Ok(out)
    }

    /// This node's own decision: reject a pending inbound offer from `peer`.
    /// Logs a local `Declined` receipt and tells the peer why.
    ///
    /// # Errors
    /// Same as [`Self::accept_transfer`].
    pub fn reject_transfer(
        &self,
        peer: PeerIndex,
        id: filetransfer::TransferId,
        reason: filetransfer::RejectReason,
        now_ms: u64,
    ) -> Result<Output, FileTransferError> {
        let roster = self.roster();
        let slot = roster
            .peers
            .get(peer)
            .ok_or(FileTransferError::UnknownPeer)?;
        let summary = Self::lock(&slot.file_transfers)
            .reject(&id)
            .ok_or(FileTransferError::UnknownTransfer)?;
        self.push_receipt(filetransfer::Receipt {
            peer,
            transfer: id,
            name: summary.name,
            size: summary.size,
            direction: filetransfer::TransferDirection::Received,
            outcome: filetransfer::Outcome::Declined,
            at_ms: now_ms,
        });
        let mut out = Output::default();
        if let Some(via) = self.via(&roster, peer) {
            let frame = filetransfer::encode_reject(&id, reason);
            self.send_sealed(&roster, peer, via, &frame, now_ms, &mut out);
        }
        Ok(out)
    }

    /// Pending inbound offers awaiting this node's own accept/reject
    /// decision, across every peer — for `karst status`/IPC.
    #[must_use]
    pub fn pending_transfers(
        &self,
    ) -> Vec<(
        PeerIndex,
        filetransfer::TransferId,
        filetransfer::PendingOffer,
    )> {
        let roster = self.roster();
        let mut out = Vec::new();
        for (index, slot) in roster.peers.iter().enumerate() {
            let guard = Self::lock(&slot.file_transfers);
            out.extend(
                guard
                    .pending_offers()
                    .map(|(id, offer)| (index, *id, offer.clone())),
            );
        }
        out
    }

    /// The bounded local audit log of resolved transfers — `karst
    /// status`/IPC. Most recent last.
    #[must_use]
    pub fn file_transfer_receipts(&self) -> Vec<filetransfer::Receipt> {
        Self::lock(&self.file_transfer_receipts)
            .iter()
            .cloned()
            .collect()
    }

    /// Append to the bounded receipt log, dropping the oldest entry once
    /// full — `MAX_FILE_TRANSFER_RECEIPTS` bounds it so a peer that offers
    /// and is refused in a loop cannot grow this without limit.
    fn push_receipt(&self, receipt: filetransfer::Receipt) {
        let mut log = Self::lock(&self.file_transfer_receipts);
        if log.len() >= MAX_FILE_TRANSFER_RECEIPTS {
            log.pop_front();
        }
        log.push_back(receipt);
    }

    /// Karst's own file-transfer control frames (GitHub issue #212) —
    /// checked right after the Bedrock head claim and before the
    /// tunneled-IP-packet path, for the same reason: both ride the
    /// zero-marker inner control channel inside the AEAD
    /// (`crate::filetransfer`'s module doc).
    ///
    /// Returns `true` when the payload was a file-transfer frame and has
    /// been handled, so the caller knows not to treat it as a tunneled
    /// packet.
    fn on_file_transfer_frame(
        &self,
        roster: &Roster,
        peer: PeerIndex,
        payload: &[u8],
        now_ms: u64,
        out: &mut Output,
    ) -> bool {
        if !filetransfer::is_file_transfer_frame(payload) {
            return false;
        }
        let Some(slot) = roster.peers.get(peer) else {
            return true;
        };

        if let Some(offer) = filetransfer::decode_offer(payload) {
            self.on_transfer_offer(roster, slot, peer, offer, now_ms);
        } else if let Some(id) = filetransfer::decode_accept(payload) {
            self.on_transfer_accept(roster, slot, peer, &id, now_ms, out);
        } else if let Some((id, reason)) = filetransfer::decode_reject(payload) {
            self.on_transfer_reject(slot, peer, &id, reason, now_ms);
        } else if let Some((id, offset, data)) = filetransfer::decode_chunk(payload) {
            let _ = Self::lock(&slot.file_transfers).on_chunk(&id, offset, data);
        } else if let Some(id) = filetransfer::decode_complete(payload) {
            self.on_transfer_complete(roster, slot, peer, &id, now_ms, out);
        } else if let Some((id, status)) = filetransfer::decode_receipt(payload) {
            self.on_transfer_receipt(slot, peer, &id, status, now_ms);
        }
        // Every other case — a recognized marker/kind pair that failed to
        // decode past that — is malformed rather than merely unknown.
        // Silent discard, §11's discipline, reused here for the same reason
        // `on_head_claim` never answers a bad claim either.
        true
    }

    /// An `Offer` arrived — the security-carrying ACL check happens here, on
    /// receipt. A compromised peer will ignore its own egress filter (see
    /// `crate::filter`'s own module doc on why ingress is the direction that
    /// carries the property). No reply either way on denial: a well-behaved
    /// peer's own [`Self::offer_file`] egress check already stopped it
    /// before anything was sent, and answering a denied offer would turn
    /// this node into a probe for its own policy.
    fn on_transfer_offer(
        &self,
        roster: &Roster,
        slot: &PeerSlot,
        peer: PeerIndex,
        offer: filetransfer::Offer,
        now_ms: u64,
    ) {
        if roster
            .config
            .filter
            .ingress_service(peer, filetransfer::SERVICE_PORT)
            != Verdict::Permit
        {
            self.stats
                .file_transfer_denied
                .fetch_add(1, Ordering::Relaxed);
            self.push_receipt(filetransfer::Receipt {
                peer,
                transfer: offer.id,
                name: offer.name,
                size: offer.size,
                direction: filetransfer::TransferDirection::Received,
                outcome: filetransfer::Outcome::DeniedByPolicy,
                at_ms: now_ms,
            });
            return;
        }
        let (name, size) = (offer.name.clone(), offer.size);
        if Self::lock(&slot.file_transfers).on_offer(offer) {
            tracing::info!(
                %peer,
                name,
                size,
                "incoming file-transfer offer — awaiting local accept/reject"
            );
        }
    }

    /// The peer accepted a transfer this node offered: send the chunks.
    fn on_transfer_accept(
        &self,
        roster: &Roster,
        slot: &PeerSlot,
        peer: PeerIndex,
        id: &filetransfer::TransferId,
        now_ms: u64,
        out: &mut Output,
    ) {
        let Some(frames) = Self::lock(&slot.file_transfers).on_accept(id) else {
            return;
        };
        if let Some(via) = self.via(roster, peer) {
            for frame in frames {
                self.send_sealed(roster, peer, via, &frame, now_ms, out);
            }
        }
    }

    /// The peer rejected a transfer this node offered: audit it locally.
    fn on_transfer_reject(
        &self,
        slot: &PeerSlot,
        peer: PeerIndex,
        id: &filetransfer::TransferId,
        reason: filetransfer::RejectReason,
        now_ms: u64,
    ) {
        let Some(summary) = Self::lock(&slot.file_transfers).on_reject(id) else {
            return;
        };
        self.stats
            .file_transfer_failed
            .fetch_add(1, Ordering::Relaxed);
        self.push_receipt(filetransfer::Receipt {
            peer,
            transfer: *id,
            name: summary.name,
            size: summary.size,
            direction: filetransfer::TransferDirection::Sent,
            outcome: filetransfer::Outcome::Declined,
            at_ms: now_ms,
        });
        tracing::info!(%peer, ?reason, "file transfer declined by peer");
    }

    /// The sender says every chunk has been sent: verify, audit, answer with
    /// a `Receipt`, and — if it checked out — hand the bytes to the caller
    /// to land on disk via `Output::files_received`.
    fn on_transfer_complete(
        &self,
        roster: &Roster,
        slot: &PeerSlot,
        peer: PeerIndex,
        id: &filetransfer::TransferId,
        now_ms: u64,
        out: &mut Output,
    ) {
        let Some(completed) = Self::lock(&slot.file_transfers).on_complete(id) else {
            return;
        };
        let status = completed.status;
        self.count_transfer_outcome(status);
        self.push_receipt(filetransfer::Receipt {
            peer,
            transfer: *id,
            name: completed.name.clone(),
            size: completed.bytes.len() as u64,
            direction: filetransfer::TransferDirection::Received,
            outcome: filetransfer::Outcome::from(status),
            at_ms: now_ms,
        });
        if let Some(via) = self.via(roster, peer) {
            let frame = filetransfer::encode_receipt(id, status);
            self.send_sealed(roster, peer, via, &frame, now_ms, out);
        }
        if status == filetransfer::ReceiptStatus::Ok {
            let peer_name = roster
                .config
                .peers
                .get(peer)
                .map_or_else(|| "unknown".to_owned(), |p| p.name.clone());
            out.files_received.push(filetransfer::ReceivedFile {
                peer_name,
                name: completed.name,
                bytes: completed.bytes,
            });
        }
    }

    /// The receiver's final word on a transfer this node sent: audit it.
    fn on_transfer_receipt(
        &self,
        slot: &PeerSlot,
        peer: PeerIndex,
        id: &filetransfer::TransferId,
        status: filetransfer::ReceiptStatus,
        now_ms: u64,
    ) {
        let Some(summary) = Self::lock(&slot.file_transfers).on_receipt(id) else {
            return;
        };
        self.count_transfer_outcome(status);
        self.push_receipt(filetransfer::Receipt {
            peer,
            transfer: *id,
            name: summary.name,
            size: summary.size,
            direction: filetransfer::TransferDirection::Sent,
            outcome: filetransfer::Outcome::from(status),
            at_ms: now_ms,
        });
    }

    /// The counter half of resolving a transfer, shared by the completing
    /// and the receiving end so the two can never drift apart.
    fn count_transfer_outcome(&self, status: filetransfer::ReceiptStatus) {
        match status {
            filetransfer::ReceiptStatus::Ok => {
                self.stats
                    .file_transfer_completed
                    .fetch_add(1, Ordering::Relaxed);
            }
            filetransfer::ReceiptStatus::ChecksumMismatch
            | filetransfer::ReceiptStatus::Incomplete => {
                self.stats
                    .file_transfer_failed
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Why [`Engine::offer_file`], [`Engine::accept_transfer`] or
/// [`Engine::reject_transfer`] refused — GitHub issue #212.
#[derive(Debug, thiserror::Error)]
pub enum FileTransferError {
    #[error("no established session with this peer yet")]
    NoSession,
    #[error("no such peer")]
    UnknownPeer,
    #[error("this node's own policy does not permit a file transfer with this peer")]
    NotPermitted,
    #[error("file name is too long")]
    NameTooLong,
    #[error("could not draw randomness for a transfer id")]
    Random,
    #[error("no matching pending or outstanding transfer")]
    UnknownTransfer,
}

/// What a [`Engine::reconfigure`] actually did.
///
/// Reported rather than inferred from the peer count: an operator seeing a
/// tunnel drop needs to know whether that peer was removed, replaced, or merely
/// carried through a rotation, and the three look identical in a total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reconfigured {
    /// Peers that were not in the previous roster.
    pub added: usize,
    /// Peers dropped from it.
    pub removed: usize,
    /// Peers carried over **with their live session intact**.
    pub kept: usize,
    /// Whether the PSK epoch advanced. Carried sessions keep their keys; only
    /// the next handshake uses the new PSK (§7.3).
    pub epoch_rotated: bool,
}

/// Build a roster, reusing any slot in `carried` whose peer is unchanged.
///
/// Reuse is keyed by `peer_id_hint`, a function of the peer's KEM public key —
/// what a handshake authenticates, and so what makes two entries the *same*
/// peer rather than two peers with one name.
/// A reassembly key for a relay-delivered stream.
///
/// **Disjoint from every [`source_key`] by construction**, and that is the
/// point rather than a nicety. A `SourceKey` is an IPv6-mapped address and a
/// port, so the first byte of a UDP source is either an IPv6 prefix byte or the
/// leading zero of a mapped IPv4 address. Prefixing with a byte no address
/// encoding produces means a relayed stream and a direct stream from the same
/// peer cannot land in the same reassembly slot — which matters exactly during
/// an upgrade, when both are briefly in flight.
fn relay_source_key(
    id: &[u8; karst_estavelle_proto::consts::ID_LEN],
) -> karst_transport::SourceKey {
    let mut key = [0u8; 18];
    // 0xFF cannot begin a source key: an IPv6 address starting FF00::/8 is
    // multicast, which is not a source address a datagram can arrive from.
    key[0] = 0xFF;
    if let (Some(dst), Some(src)) = (key.get_mut(1..18), id.get(..17)) {
        dst.copy_from_slice(src);
    }
    key
}

fn build_roster(config: &Arc<Config>, carried: &HashMap<[u8; 32], Arc<PeerSlot>>) -> Roster {
    let mut peers = Vec::with_capacity(config.peers.len());
    let mut by_hint = HashMap::with_capacity(config.peers.len());
    let mut relay_ids = Vec::with_capacity(config.peers.len());
    let mut by_estavelle_id = HashMap::with_capacity(config.peers.len());
    let mut home_estavelles = Vec::with_capacity(config.peers.len());

    for (index, peer) in config.peers.iter().enumerate() {
        let hint = peer_id_hint(&peer.public.kem_pk.to_bytes());
        // The control plane renders node ids in base64; Ponor carries the
        // digest. Converted once here rather than on every packet, and a handle
        // that will not decode simply leaves the peer without a relay path
        // instead of failing the whole roster — the direct path, if it has one,
        // still works.
        let estavelle_id = std::str::from_utf8(&peer.node_id)
            .ok()
            .and_then(karst_control_client::handle_bytes);
        if let Some(id) = estavelle_id {
            by_estavelle_id.insert(id, index);
        }
        relay_ids.push(estavelle_id);
        // §9.1. A published relay this node's registry does not carry is a
        // relay it has no address, TLS name or pinned key for — so it is
        // dropped here, where the peer still has every other route, rather
        // than surfacing as a destination the transport quietly discards.
        home_estavelles.push(peer.home_estavelle.filter(|id| {
            config
                .estavelles
                .iter()
                .any(|registered| registered.estavelle_id == *id)
        }));
        // The same peer as before keeps its session and its learned endpoint;
        // rebuilding would cost a rehandshake for a change that had nothing to
        // do with this peer.
        let slot = if let Some(existing) = carried.get(&hint) {
            Arc::clone(existing)
        } else {
            // The local session index is what a peer echoes back as
            // `receiver_index`; it must be non-zero and distinct per peer.
            let local_index = u32::try_from(index).unwrap_or(u32::MAX).wrapping_add(1);
            Arc::new(PeerSlot {
                session: Mutex::new(Session::new(
                    Arc::clone(&config.keys),
                    Arc::clone(&peer.public),
                    config.psk_epoch,
                    local_index,
                )),
                endpoint: RwLock::new(peer.endpoint),
                claimed_head: Mutex::new(Vec::new()),
                flows: Mutex::new(crate::flow::Flows::new()),
                ssh_admissions: Mutex::new(crate::flow::SshAdmissions::new()),
                off_home: AtomicU64::new(0),
                tx_bytes: AtomicU64::new(0),
                rx_bytes: AtomicU64::new(0),
                file_transfers: Mutex::new(filetransfer::PeerTransfers::new()),
            })
        };
        peers.push(slot);
        by_hint.insert(hint, index);
    }

    Roster {
        relay_configured: !config.estavelles.is_empty(),
        config: Arc::clone(config),
        peers,
        by_hint,
        relay_ids,
        by_estavelle_id,
        home_estavelles,
        forwarding: None,
    }
}

/// One peer's state, for `karst status`.
#[derive(Debug, Clone)]
pub struct PeerStatus {
    /// Configured name.
    pub name: String,
    /// Stable control-plane node handle. Unlike `name`, this is never derived
    /// from a DNS label and therefore survives label-less peers.
    pub node_id: Vec<u8>,
    /// First bytes of the `peer_id_hint`, hex — enough to identify a peer in a
    /// bug report without disclosing a key.
    pub hint: String,
    /// Where it was last heard from.
    pub endpoint: Option<SocketAddr>,
    /// Whether traffic can flow.
    pub established: bool,
    /// Whether a rekey handshake is in flight.
    pub rekeying: bool,
    /// Ranges this peer owns.
    pub allowed_ips: Vec<String>,
    /// Whether the §7.3 zero-PSK fallback is in use.
    pub psk_is_fallback: bool,
    /// The suite bound into this peer's active handshake state.
    pub suite: String,
    /// How this peer's traffic currently leaves the node.
    ///
    /// **Not decoration, and not a bool.** A relayed peer works, and works more
    /// slowly, by more hops, and through a third party that sees the timing and
    /// volume of the traffic (`resurgence-v1.md` §9) — an operator asking "why is
    /// this slow" cannot tell that from the outside. Neither can they tell it
    /// from a peer with *no* path at all, which is a different problem with a
    /// different fix, and which a `relayed: false` would have quietly merged
    /// with the healthy case.
    pub transport: Transport,
    /// Plaintext bytes sealed and sent to this peer since the session slot was
    /// created (survives `Engine::reconfigure` for a carried-over peer, like
    /// the engine-wide packet counters — see [`Stats`]). A running total, not
    /// a rate: plans/phase-6/13-macos-status-indicators.md leaves differencing
    /// to the caller, matching how `08-observability.md`'s Prometheus counters
    /// already work.
    pub tx_bytes: u64,
    /// Plaintext bytes decrypted and delivered to the host from this peer.
    pub rx_bytes: u64,
}

/// Eight bytes of `peer_id_hint`, hex.
fn short_hint(pk: &KemPublicKey) -> String {
    let hint = peer_id_hint(&pk.to_bytes());
    crate::config::encode_hex(hint.get(..8).unwrap_or_default())
}

/// Recover a packet's real length from its IP header.
///
/// Transport plaintext is padded to a 16-byte multiple and carries no length
/// field (§8), so trailing padding must be trimmed using the inner header.
/// Handing the padding to the kernel would present malformed packets to the
/// host stack.
fn ip_total_length(packet: &[u8]) -> Option<usize> {
    match karst_tun::ip::version(packet)? {
        // IPv4 total length covers header plus payload.
        karst_tun::ip::Version::V4 => {
            let b = packet.get(2..4)?.first_chunk::<2>()?;
            let len = usize::from(u16::from_be_bytes(*b));
            (len >= 20 && len <= packet.len()).then_some(len)
        }
        // IPv6 payload length excludes the 40-byte fixed header.
        karst_tun::ip::Version::V6 => {
            let b = packet.get(4..6)?.first_chunk::<2>()?;
            let len = usize::from(u16::from_be_bytes(*b)).checked_add(40)?;
            (len <= packet.len()).then_some(len)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::*;

    fn v4(src: [u8; 4], dst: [u8; 4], payload: usize) -> Vec<u8> {
        let mut p = vec![0u8; 20 + payload];
        p[0] = 0x45;
        let total = u16::try_from(20 + payload).expect("small");
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    #[test]
    fn ipv4_length_comes_from_the_header() {
        let p = v4([10, 0, 0, 1], [10, 0, 0, 2], 8);
        assert_eq!(ip_total_length(&p), Some(28));
    }

    /// The padding §8 adds must be trimmed off using the inner header, or the
    /// host stack is handed a packet longer than it claims to be.
    #[test]
    fn padding_is_trimmed_using_the_inner_header() {
        let mut p = v4([10, 0, 0, 1], [10, 0, 0, 2], 8);
        p.extend_from_slice(&[0u8; 4]); // pad to a 16-byte multiple
        assert_eq!(ip_total_length(&p), Some(28), "padding must not be counted");
    }

    /// A header claiming more than arrived is a malformed packet, not a reason
    /// to read past the buffer.
    #[test]
    fn a_length_beyond_the_buffer_is_rejected() {
        let mut p = v4([10, 0, 0, 1], [10, 0, 0, 2], 8);
        p[2..4].copy_from_slice(&9000u16.to_be_bytes());
        assert_eq!(ip_total_length(&p), None);
    }

    #[test]
    fn an_ipv4_length_below_the_header_is_rejected() {
        let mut p = v4([10, 0, 0, 1], [10, 0, 0, 2], 8);
        p[2..4].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(ip_total_length(&p), None);
    }

    #[test]
    fn ipv6_length_excludes_the_fixed_header() {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(ip_total_length(&p), Some(48));
    }

    #[test]
    fn garbage_has_no_length() {
        assert_eq!(ip_total_length(&[]), None);
        assert_eq!(ip_total_length(&[0xFF; 64]), None);
        assert_eq!(ip_total_length(&[0x45]), None);
    }

    // ── the relay transport ───────────────────────────────────────────────

    /// **The reassembler must never confuse a relayed stream with a direct
    /// one.** Both carry PHREATIC fragments from the same peer, and during an
    /// upgrade both are briefly in flight; a shared key would let fragments
    /// from one interleave into the other's message.
    ///
    /// The property is structural rather than probabilistic: a `SourceKey`
    /// begins with the first byte of an IPv6 address, and `0xFF` there is
    /// multicast — not something a datagram can arrive *from*.
    #[test]
    fn a_relayed_stream_cannot_collide_with_any_udp_source() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let relayed = relay_source_key(&[0x11; 32]);
        assert_eq!(relayed.first(), Some(&0xFF));

        // Every address family, including the ones whose encodings are most
        // likely to collide: IPv4-mapped (leading zeros) and a v6 address
        // chosen to start as high as a unicast address can.
        let sources = [
            SocketAddr::from((Ipv4Addr::BROADCAST, 65535)),
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::from((Ipv6Addr::from([0xFE; 16]), 51820)),
            SocketAddr::from((Ipv6Addr::from([0xFF; 16]), 51820)),
        ];
        for source in sources {
            assert_ne!(
                source_key(source),
                relayed,
                "a relayed stream collided with the UDP source {source}"
            );
        }
    }

    /// Two peers on the relay get different reassembly keys, or one peer's
    /// fragments would complete another's message.
    #[test]
    fn each_relayed_peer_has_its_own_reassembly_key() {
        let mut a = [0x11; 32];
        let mut b = [0x11; 32];
        assert_ne!(
            relay_source_key(&a),
            relay_source_key(&{
                b[0] = 0x12;
                b
            })
        );
        // And a difference beyond the truncation point is *not* distinguished,
        // which is a real limit rather than an oversight: a `SourceKey` is 18
        // bytes and a node id is 32, so the key carries the leading 17. Two ids
        // agreeing on all of those are a 136-bit collision, and the cost of
        // being wrong is one dropped message rather than a security property.
        a[31] = 0x99;
        assert_eq!(relay_source_key(&[0x11; 32]), relay_source_key(&a));
    }
}
