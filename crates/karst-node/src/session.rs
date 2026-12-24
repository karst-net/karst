// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Per-peer session state machine — `spec/phreatic-v1.md` §2.4, §10.
//!
//! Drives a peer from idle through handshake to an established session, then
//! through rekeying and expiry. **Sans-io**: it consumes datagrams and a clock
//! reading and emits [`Action`]s; it never touches a socket, a timer, or an
//! RNG. Randomness arrives as caller-supplied seeds.
//!
//! That is what makes the deterministic simulation harness possible — the same
//! code runs against a real socket and against a virtual network with injected
//! loss and reordering, and a failing seed replays exactly.

use std::collections::VecDeque;
use std::sync::Arc;

use karst_crypto::hash;
use karst_noise::handshake::{
    initiate, respond, HandshakeError, Initiator, InitiatorRandomness, PeerPublic,
    ResponderRandomness, SessionParams, StaticKeys,
};
use karst_noise::symmetric::TransportKeys;
use karst_noise::transport::{Role, TransportError, TransportSession, REJECT_AFTER_MS};
use karst_proto::dos::{mac1_key, mac2_key, open_cookie_reply, FragMacKey};
use karst_proto::reassembly::{Accept, Config as ReasmConfig, Reassembler, SourceKey};
use karst_proto::{fragment, split_datagram, FragmentHeader, MessageType};

/// First handshake retransmission delay — §10, `HANDSHAKE_RETRY_INITIAL`.
pub const RETRY_INITIAL_MS: u64 = 300;

/// Ceiling on the retransmission interval — §10, `HANDSHAKE_RETRY_MAX`.
///
/// Without a cap, doubling from 300 ms reaches minutes within a handful of
/// attempts, so a bounded give-up window yields very few tries. Measured in the
/// simulation harness: uncapped doubling allowed only **6 attempts in 15 s**,
/// and 2 of 25 seeds failed to connect through 40% loss. Capping at 5 s — the
/// same interval `WireGuard` uses — gives ~20 attempts in 90 s.
pub const RETRY_MAX_MS: u64 = 5_000;

/// Abandon a handshake after this long and return to idle — §10.
///
/// 90 s matches `WireGuard`'s `REKEY_ATTEMPT_TIME`. At 40% per-datagram loss each
/// attempt succeeds with probability 0.6² = 36%, so ~20 attempts leave a
/// failure probability near 1e-4 rather than 7%.
pub const HANDSHAKE_GIVE_UP_MS: u64 = 90_000;

/// How long a simultaneous-open tie-break loser waits for its kept responder
/// session to be proven before falling back to its own handshake's keys —
/// GitHub issue #516.
///
/// The winner sends a keepalive the moment its own handshake completes (see
/// [`Session::keepalive`]), so in the ordinary collision proof arrives within
/// one round trip. Several round trips of slack keep a slow path from
/// tripping the fallback, while staying far inside the seconds a stranded
/// pair would otherwise sit at `established` decrypting nothing.
pub const YIELD_PROOF_MS: u64 = 2_000;

/// How many answered `HandshakeInit`s a session remembers, so that a
/// retransmission of any of them gets the answer already given — #666.
///
/// One was not enough. Across a peer restart two processes hold the same
/// static key, and both may be retransmitting their own `HandshakeInit`:
/// the old one's are still on the wire when the new one starts. Their
/// retransmissions interleave, and with a single slot each one evicts the
/// other, so every arrival looks new and is answered afresh — deriving new
/// keys each time, the very thing [`Session::answered`] exists to prevent.
const ANSWERED_KEPT: usize = 4;

/// How many times an initiator repeats its post-handshake keepalive, one
/// `YIELD_PROOF_MS` apart, while nothing has authenticated under its new
/// keys — #666.
///
/// The peer answered as responder and, per §12.6, keeps sealing under its old
/// session until a transport message proves the new keys. If the one
/// keepalive is lost and this node has no traffic of its own, that proof
/// never comes: the peer goes on sealing under keys this node may no longer
/// hold — after a restart, keys only its previous incarnation held — and
/// nothing changes until the next rekey. Bounded, so an idle tunnel pays at
/// most this many extra datagrams per handshake.
const KEEPALIVE_REPEATS: u8 = 3;

/// What the caller should do. The session never acts on the world itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Transmit this datagram to the peer.
    Send(Vec<u8>),
    /// A session is now established and usable.
    Established,
    /// The peer's payload, recovered from a transport message.
    Deliver(Vec<u8>),
    /// The handshake failed or the session expired; the peer is idle again.
    Closed(CloseReason),
}

/// Why a session ended. Local diagnostics only — never sent on the wire (§11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// No response within `HANDSHAKE_GIVE_UP_MS`.
    HandshakeTimeout,
    /// Past `REJECT_AFTER_TIME` (§10).
    Expired,
    /// A peer message failed authentication.
    Rejected,
}

/// A handshake in flight, retransmitting on a capped backoff.
struct Handshake {
    initiator: Box<Initiator>,
    msg1: Vec<u8>,
    started_ms: u64,
    next_retry_ms: u64,
    backoff_ms: u64,
}

impl Handshake {
    /// Whether the give-up window has passed — §13.5.
    fn abandoned(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.started_ms) >= HANDSHAKE_GIVE_UP_MS
    }

    /// Whether a retransmission is due, advancing the backoff if so.
    fn retry_due(&mut self, now_ms: u64) -> bool {
        if now_ms < self.next_retry_ms {
            return false;
        }
        // Exponential backoff, capped. Real deployments MUST jitter this to
        // avoid synchronized retry storms after a shared outage; the simulation
        // keeps it deterministic on purpose.
        self.backoff_ms = self.backoff_ms.saturating_mul(2).min(RETRY_MAX_MS);
        self.next_retry_ms = now_ms.saturating_add(self.backoff_ms);
        true
    }
}

/// Keys a simultaneous-open tie-break loser completed and set aside — #516.
///
/// Losing §13.12's tie-break keeps the responder session derived from the
/// winner's `HandshakeInit`, on the assumption that the winner completes that
/// handshake with *this* node's response. Nothing guarantees it: the winner
/// may already have completed the same `HandshakeInit` with another process
/// holding this node's key — the previous incarnation, before a restart — or
/// the `HandshakeInit` may be a replay. The loser would then seal everything
/// under keys the peer never holds, while discarding the one key set it
/// *knows* the peer holds: its own handshake, whose response authenticated.
/// These are those keys, kept until the responder session proves itself.
struct Yielded {
    session: Arc<TransportSession>,
    deadline_ms: u64,
}

enum State {
    Idle,
    /// First handshake for this peer; nothing to carry traffic yet.
    Handshaking(Box<Handshake>),
    Established {
        session: Arc<TransportSession>,
        /// Whether **we** initiated the handshake that produced this session.
        ///
        /// Only the initiator rekeys. If both sides did, they race: each starts
        /// a handshake, each then adopts the *other's* as responder — discarding
        /// its own in flight — and the two sessions end up derived from
        /// different handshakes, so neither can decrypt the other. Traffic then
        /// stops silently, because an AEAD failure is a drop rather than a
        /// counted error, until `REJECT_AFTER_TIME` expires both sides and the
        /// re-dial produces one clean handshake.
        ///
        /// Measured before this rule existed: **9 stalls in 7.8 hours, 253–765
        /// seconds each, 13% of samples**, with the session reporting
        /// `established` throughout. `WireGuard` avoids it the same way — the
        /// responder never initiates a rekey, and if the initiator goes away the
        /// responder's session simply expires and it dials out itself.
        initiated: bool,
        /// A **rekey** handshake in flight, if one is.
        ///
        /// §2.4 rekeys by running a fresh handshake, and the established
        /// session must stay usable throughout. Replacing it at the moment the
        /// rekey *starts* would stall traffic for a full round trip every
        /// `REKEY_AFTER_TIME` — and for up to `HANDSHAKE_GIVE_UP` if the
        /// handshake were then lost, even though the old session had another
        /// minute of validity left. The rekey therefore lives alongside the
        /// session it will replace, and swaps in only once it completes.
        rekey: Option<Box<Handshake>>,
        /// Keys derived as **responder** while `session` was still carrying
        /// traffic — `phreatic-v1.md` §12.6.
        ///
        /// "The responder has no assurance until the first transport message":
        /// a `HandshakeInit` is forgeable by anyone holding this node's public
        /// keys (§12.5), so §12.6 forbids emitting a `HandshakeResponse` from
        /// tearing down a working session. Until something authenticates under
        /// these keys they are a claim, not a session. Without this slot a
        /// single forged `HandshakeInit` — one datagram, no secrets, off-path
        /// — silently breaks a live tunnel, which is the denial of service
        /// §12.5 warns the unauthenticated handshake invites.
        pending: Option<Arc<TransportSession>>,
        /// The claim `pending` displaced, still awaiting the same proof — #666.
        ///
        /// A newer `HandshakeInit` is not evidence that an older one was
        /// abandoned. After a peer restart the older may be the live
        /// process's and the newer a retransmission from the process that
        /// died, still on the wire; overwriting would then discard the only
        /// keys the live peer holds, and nothing it sends would ever open.
        /// Two slots, not an unbounded list: each is one answered handshake,
        /// and whichever authenticates first is promoted.
        pending_older: Option<Arc<TransportSession>>,
        /// The session a **rekey** replaced, kept for decryption only.
        ///
        /// The two ends switch at different moments: the initiator seals with
        /// the new keys as soon as its rekey completes, while the responder
        /// keeps using the old ones until a message proves the new ones. Every
        /// datagram already in flight, in either direction, was sealed under
        /// the keys that were current when it left. Dropping them at the swap
        /// discards exactly that traffic — invisibly, since an AEAD failure is
        /// a drop.
        previous: Option<Arc<TransportSession>>,
        /// Whether **we** initiated the handshake `previous` came from — what
        /// `initiated` becomes again if [`Session::poll`] restores it.
        previous_initiated: bool,
        /// When `session` became the live session, for #666's check that
        /// keys nothing has proven do not outlast keys the peer is using.
        installed_ms: u64,
        /// Keepalives repeated since `installed_ms` — see
        /// [`KEEPALIVE_REPEATS`].
        repeats: u8,
        /// This node's own completed handshake, set aside after losing a
        /// simultaneous-open tie-break — see [`Yielded`]. Dropped once the
        /// live session authenticates anything; adopted at `deadline_ms` if it
        /// has not.
        yielded: Option<Yielded>,
    },
}

/// The keys an inbound transport message may have been sealed under.
///
/// Cloned out from under the session's lock — three `Arc` bumps at most — so
/// the AEAD runs without holding it, which is the property PLAN.md §3.4
/// measured and the reason [`Session::transport`] hands out an `Arc` too.
#[derive(Debug, Clone)]
pub struct Inbound {
    current: Arc<TransportSession>,
    pending: Option<Arc<TransportSession>>,
    pending_older: Option<Arc<TransportSession>>,
    previous: Option<Arc<TransportSession>>,
}

/// Which keys opened a transport message.
///
/// The distinction is not bookkeeping: [`Opened::Pending`] is §12.6's "first
/// authenticated transport message", the evidence a responder was waiting for,
/// and the caller **must** answer it with [`Session::promote`].
#[derive(Debug)]
pub enum Opened {
    /// The live session.
    Current(Vec<u8>),
    /// The session a rekey replaced, still inside its validity.
    Previous(Vec<u8>),
    /// Keys this node derived as responder and had no assurance about until
    /// now. The peer completed that handshake, which a forged `HandshakeInit`
    /// cannot fake.
    Pending(Vec<u8>),
}

impl Opened {
    /// The plaintext, whichever keys carried it.
    #[must_use]
    pub fn into_payload(self) -> Vec<u8> {
        match self {
            Self::Current(p) | Self::Previous(p) | Self::Pending(p) => p,
        }
    }
}

impl Inbound {
    /// Try the live keys, then the ones a rekey replaced, then the ones
    /// awaiting assurance.
    ///
    /// In that order because that is their frequency: the ordinary packet costs
    /// one AEAD operation and the others are reached only when it fails. A
    /// failed `open` leaves no state behind — the replay window is touched only
    /// after the AEAD has decided (§8) — so trying several is safe.
    ///
    /// # Errors
    /// [`TransportError`] from the live session when none of them opens it, so
    /// an expired session is still reported as expired rather than as a forgery.
    pub fn open(&self, datagram: &[u8], now_ms: u64) -> Result<Opened, TransportError> {
        let first = match self.current.open(datagram, now_ms) {
            Ok(payload) => return Ok(Opened::Current(payload)),
            Err(e) => e,
        };
        if let Some(previous) = &self.previous {
            if let Ok(payload) = previous.open(datagram, now_ms) {
                return Ok(Opened::Previous(payload));
            }
        }
        for pending in [&self.pending, &self.pending_older].into_iter().flatten() {
            if let Ok(payload) = pending.open(datagram, now_ms) {
                return Ok(Opened::Pending(payload));
            }
        }
        Err(first)
    }
}

/// A session with one peer.
///
/// Borrows the local keys and the peer's netmap entry rather than owning them:
/// the netmap is the source of truth and a session must never outlive it.
pub struct Session {
    /// This node's long-term keys, and the peer's public half.
    ///
    /// Shared by `Arc` rather than borrowed. They were `&'a`, which propagated
    /// a lifetime up through the daemon's engine and so pinned the entire peer
    /// set to one owner for the life of the process — a netmap that added a
    /// peer could then only be applied by restarting. `Arc` rather than owned
    /// copies because `StaticKeys` holds this node's private key, and cloning
    /// it once per peer would put the same secret in N places to be zeroized.
    keys: Arc<StaticKeys>,
    peer: Arc<PeerPublic>,

    psk_epoch: u32,
    index: u32,
    state: State,
    /// Monotonic counter so each retry uses fresh ephemerals.
    attempt: u32,
    /// Inbound fragment reassembly (§9.1). Bounded at construction.
    reasm: Reassembler,
    /// `mac1` key for fragments **we send**: keyed by the recipient's public
    /// static key, so the peer can verify with the one key it already has.
    /// A scanning filter, not an authenticator (§9.2).
    ///
    /// Pre-keyed once here rather than per packet — see [`FragMacKey`].
    out_mac_key: FragMacKey,
    /// `mac1` key for fragments **we receive**: keyed by our own public static
    /// key. Every inbound fragment on this node uses this key regardless of
    /// sender or session role, which is what lets a receiver discard a flood
    /// before identifying anybody — see §13.7.
    in_mac_key: FragMacKey,
    /// Distinguishes successive outbound messages for reassembly.
    reassembly_id: u32,
    /// The last `HandshakeInit` this session answered, and the
    /// `HandshakeResponse` it sent for it.
    ///
    /// **The same question gets the same answer.** An initiator retransmits the
    /// *identical* `HandshakeInit` until it hears back (§10), and answering the
    /// retransmission afresh derives new keys — which discards the session the
    /// initiator has already completed under the first answer. Both ends then
    /// report `established`, neither can decrypt the other, and nothing
    /// re-handshakes because neither has any reason to: the pair is wedged
    /// until the keys expire. It takes only a path slow enough that a
    /// retransmission crosses the response, which any relayed path can be.
    ///
    /// Replaying the response instead is also the cheaper answer — a repeated
    /// `HandshakeInit` costs no ML-KEM decapsulation at all.
    ///
    /// The last [`ANSWERED_KEPT`] of them, newest first, rather than only the
    /// last one — see that constant.
    answered: VecDeque<(Vec<u8>, Vec<u8>)>,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self.state {
            State::Idle => "Idle",
            State::Handshaking(_) => "Handshaking",
            State::Established { rekey: None, .. } => "Established",
            State::Established { rekey: Some(_), .. } => "Established+rekeying",
        };
        let mut d = f.debug_struct("Session");
        d.field("state", &s)
            .field("index", &self.index)
            .field("attempt", &self.attempt);
        // Which slots are occupied, never what is in them: enough to follow a
        // handshake schedule (tests/explore.rs) without any key material.
        if let State::Established {
            session,
            initiated,
            pending,
            previous,
            yielded,
            ..
        } = &self.state
        {
            d.field("initiated", initiated)
                .field("proven", &session.has_received())
                .field("pending", &pending.is_some())
                .field("previous", &previous.is_some())
                .field("yielded", &yielded.is_some());
        }
        d.finish_non_exhaustive()
    }
}

impl Session {
    /// Create an idle session for a peer.
    #[must_use]
    pub fn new(keys: Arc<StaticKeys>, peer: Arc<PeerPublic>, psk_epoch: u32, index: u32) -> Self {
        // Both MAC keys are derived before the two `Arc`s are moved into the
        // struct, so neither has to be re-read afterwards.
        let out_mac_key = FragMacKey::new(&mac1_key(&peer.kem_pk.to_bytes()));
        let in_mac_key = FragMacKey::new(&mac1_key(&keys.kem_pk.to_bytes()));
        Self {
            keys,
            peer,

            psk_epoch,
            index,
            state: State::Idle,
            attempt: 0,
            // Not `ReasmConfig::default()` — that's sized for the whole-node
            // pre-authentication reassembler (§9.1). This one only ever sees
            // fragments from the single peer this session already handshaked
            // with (GitHub issue #139).
            reasm: Reassembler::new(ReasmConfig::per_session()),
            out_mac_key,
            in_mac_key,
            reassembly_id: 0,
            answered: VecDeque::with_capacity(ANSWERED_KEPT),
        }
    }

    /// Split an outbound message into MTU-sized authenticated fragments (§5).
    ///
    /// The session emits **datagrams**, never whole messages: a 2378-byte
    /// `HandshakeInit` cannot cross a link with a 1280-byte MTU, and a caller
    /// handed an over-sized buffer has no way to know it must fragment.
    ///
    /// `seed` must be fresh per call — it is what makes `reassembly_id` the
    /// CSPRNG draw §5 requires rather than the predictable counter it was
    /// (GitHub issue #80). Reusing a `seed` already spent on something else
    /// in the same call (e.g. `new_handshake`'s ephemeral randomness) is
    /// fine: [`derive_reassembly_id`]'s domain-separation label keeps the
    /// two outputs independent.
    fn emit(&mut self, ty: MessageType, msg: &[u8], seed: [u8; 32]) -> Vec<Action> {
        self.reassembly_id = derive_reassembly_id(&seed);
        match fragment(ty, self.reassembly_id, msg, &self.out_mac_key) {
            Some(frags) => frags.into_iter().map(Action::Send).collect(),
            // Only possible past the 4-fragment cap, which no defined suite
            // reaches; treat as a local fault rather than emitting a bad packet.
            None => vec![Action::Closed(CloseReason::Rejected)],
        }
    }

    /// Point this session at a refreshed view of its peer.
    ///
    /// Used when the netmap changes something about a peer that does not
    /// invalidate the session already running — in practice a **PSK epoch
    /// rotation**, where §7.3 requires the rotation to complete "with no
    /// session interruption".
    ///
    /// So this deliberately does **not** touch the established session, or any
    /// handshake in flight. An established session's keys were derived from the
    /// old PSK and stay valid until it expires; a handshake already running
    /// holds its own `Arc` to the peer it started with, so it completes against
    /// the PSK both ends agreed on rather than one that changed underneath it.
    /// Only the *next* handshake uses the new material.
    ///
    /// Tearing the session down instead would turn every epoch rotation into a
    /// fleet-wide reconnect — the outage §7.3 exists to avoid.
    ///
    /// The caller must not use this to swap in a *different peer*: the KEM key
    /// identifies the peer, and changing it means the session is talking to
    /// somebody else. `Engine::reconfigure` builds a fresh session for that.
    pub fn rearm(&mut self, peer: Arc<PeerPublic>, psk_epoch: u32) {
        // The outbound fragment MAC is keyed by the recipient's static key, so
        // it only changes if the peer's KEM key did — which is not this path.
        self.peer = peer;
        self.psk_epoch = psk_epoch;
    }

    /// Whether traffic can flow right now.
    ///
    /// True during a rekey: that is the entire point of keeping the old session
    /// alive while the new handshake runs.
    #[must_use]
    pub fn established(&self) -> bool {
        matches!(self.state, State::Established { .. })
    }

    /// Whether a handshake this node started — a first one or a rekey — is
    /// waiting for its `HandshakeResponse`.
    ///
    /// What a daemon may offer a response to when nothing else identifies its
    /// sender: a response carries no index naming its initiator (`karst-noise`
    /// writes `receiver_index` as zero), and handing it to a session with
    /// nothing in flight is a no-op anyway. See [`Self::handle_response`].
    #[must_use]
    pub fn awaiting_response(&self) -> bool {
        match &self.state {
            State::Handshaking(_) => true,
            State::Established { rekey, .. } => rekey.is_some(),
            State::Idle => false,
        }
    }

    /// Whether **this node** initiated the handshake the live session came
    /// from — `false` for any state that is not yet established.
    ///
    /// Exposed for tests: it is the observable signature of which side of a
    /// simultaneous-open tie-break (§14 item 9, spec §13.12) won. Only the
    /// initiator rekeys (`State::Established::initiated`'s own doc), so this
    /// is also a preview of which side will dial first at the next rekey.
    #[must_use]
    pub fn initiated(&self) -> bool {
        matches!(
            self.state,
            State::Established {
                initiated: true,
                ..
            }
        )
    }

    /// The live transport session, if there is one.
    ///
    /// Handing out an `Arc` is what lets a caller encrypt and decrypt **without
    /// holding this session's lock**: [`TransportSession`] synchronizes itself,
    /// and the expensive part — the AEAD — needs no exclusive access at all.
    /// A caller clones this under the lock (one refcount bump) and then does the
    /// work outside it. See PLAN.md §3.4 for what holding the lock cost.
    #[must_use]
    pub fn transport(&self) -> Option<Arc<TransportSession>> {
        match &self.state {
            State::Established { session, .. } => Some(Arc::clone(session)),
            _ => None,
        }
    }

    /// The `mac1` key for fragments this session sends, so a caller framing a
    /// datagram outside the lock can authenticate it.
    #[must_use]
    pub fn out_mac_key(&self) -> FragMacKey {
        self.out_mac_key.clone()
    }

    /// A fresh reassembly identifier for an outbound message.
    pub fn next_reassembly_id(&mut self) -> u32 {
        self.reassembly_id = self.reassembly_id.wrapping_add(1);
        self.reassembly_id
    }

    /// Whether a rekey handshake is in flight — for `karst status` and tests.
    #[must_use]
    pub fn rekeying(&self) -> bool {
        matches!(self.state, State::Established { rekey: Some(_), .. })
    }

    /// Begin a handshake. No-op if one is already in flight or established.
    ///
    pub fn connect(&mut self, now_ms: u64, seed: [u8; 32]) -> Vec<Action> {
        if !matches!(self.state, State::Idle) {
            return Vec::new();
        }
        self.start_handshake(now_ms, seed)
    }

    /// Build a fresh handshake without deciding where it belongs.
    ///
    /// Returning the handshake rather than installing it is what lets a rekey
    /// sit beside a live session instead of replacing it.
    fn new_handshake(&mut self, now_ms: u64, seed: [u8; 32]) -> Option<Handshake> {
        self.attempt = self.attempt.wrapping_add(1);
        let rand = derive_initiator_randomness(&seed, self.attempt);
        let params = SessionParams {
            psk_epoch: self.psk_epoch,
            sender_index: self.index,
        };
        let (initiator, msg1) = initiate(
            Arc::clone(&self.keys),
            Arc::clone(&self.peer),
            params,
            &rand,
        )
        .ok()?;
        Some(Handshake {
            initiator: Box::new(initiator),
            msg1,
            started_ms: now_ms,
            next_retry_ms: now_ms.saturating_add(RETRY_INITIAL_MS),
            backoff_ms: RETRY_INITIAL_MS,
        })
    }

    fn start_handshake(&mut self, now_ms: u64, seed: [u8; 32]) -> Vec<Action> {
        let Some(hs) = self.new_handshake(now_ms, seed) else {
            return vec![Action::Closed(CloseReason::Rejected)];
        };
        let msg1 = hs.msg1.clone();
        self.state = State::Handshaking(Box::new(hs));
        self.emit(MessageType::HandshakeInit, &msg1, seed)
    }

    /// Advance timers. Call regularly; it is cheap and idempotent.
    pub fn poll(&mut self, now_ms: u64, seed: [u8; 32]) -> Vec<Action> {
        match &mut self.state {
            State::Idle => Vec::new(),

            State::Handshaking(hs) => {
                if hs.abandoned(now_ms) {
                    self.state = State::Idle;
                    return vec![Action::Closed(CloseReason::HandshakeTimeout)];
                }
                if hs.retry_due(now_ms) {
                    let msg = hs.msg1.clone();
                    return self.emit(MessageType::HandshakeInit, &msg, seed);
                }
                Vec::new()
            }

            State::Established { .. } => {
                if let Some(actions) = self.settle_keys(now_ms) {
                    return actions;
                }
                self.poll_dial(now_ms, seed)
            }
        }
    }

    /// `poll`'s bookkeeping for an established session: expiry, keys that can
    /// no longer be used, and which key set should be live — #516's yielded
    /// fallback and #666's swap-back and keepalive repeats. `Some` when it
    /// has decided this poll's actions.
    fn settle_keys(&mut self, now_ms: u64) -> Option<Vec<Action>> {
        let State::Established {
            session,
            rekey,
            initiated,
            pending,
            pending_older,
            previous,
            previous_initiated,
            installed_ms,
            repeats,
            yielded,
        } = &mut self.state
        else {
            return None;
        };
        // Expiry outranks everything: past `REJECT_AFTER_TIME` the keys
        // must not be used, rekey in flight or not.
        if session.expired(now_ms) {
            self.state = State::Idle;
            return Some(vec![Action::Closed(CloseReason::Expired)]);
        }
        // Let go of keys that can no longer be used. **This is hygiene
        // rather than the refusal itself** — `TransportSession::open`
        // rejects an expired session whoever holds it, which is why
        // removing these two lines fails no test — but key material
        // that cannot serve any purpose should not sit in memory
        // waiting to be zeroized by a state change that may not come
        // for minutes.
        if pending.as_ref().is_some_and(|p| p.expired(now_ms)) {
            *pending = None;
        }
        if pending_older.as_ref().is_some_and(|p| p.expired(now_ms)) {
            *pending_older = None;
        }
        if previous.as_ref().is_some_and(|p| p.expired(now_ms)) {
            *previous = None;
        }

        // #516: a tie-break loser's kept session either proved itself
        // — the peer authenticated something under it — or the peer
        // never completed the handshake it came from. In the second
        // case switch to this node's own completed handshake, which
        // the peer provably holds (its response authenticated), and
        // say so at once with a keepalive rather than waiting for
        // traffic. The kept session stays readable as `previous`.
        if let Some(deadline_ms) = yielded.as_ref().map(|y| y.deadline_ms) {
            if session.has_received() {
                *yielded = None;
            } else if now_ms >= deadline_ms {
                if let Some(own) = yielded.take() {
                    *previous = Some(core::mem::replace(session, own.session));
                    *previous_initiated = core::mem::replace(initiated, true);
                    *installed_ms = now_ms;
                    *repeats = 0;
                }
                return Some(self.keepalive(now_ms));
            }
        }

        // #666: **keys nothing has proven yield to keys the peer is
        // still using.** Every swap above and in `handle_response`
        // installs a session on the strength of a `HandshakeResponse`
        // — and a response proves only that *some* process holding
        // the peer's static key answered. After a restart that can be
        // the peer's previous incarnation: its answer to a
        // retransmitted `HandshakeInit`, still on the wire when it
        // died. This node would then seal for keys no live process
        // holds, while the restarted peer's own handshake — which
        // this node answered, and the peer completed — sits in
        // `previous`, where traffic under it opens but changes
        // nothing. Both ends report `established`; one direction
        // never decrypts.
        //
        // The evidence is in the slots: the live session has heard
        // nothing for `YIELD_PROOF_MS` since it was installed, while
        // the peer has authenticated something under `previous` in
        // that time. So the peer is sealing under `previous`, and
        // has had a round trip and more to move to the live keys if
        // it held them. Restore `previous`. An ordinary rekey never
        // gets here — the peer moves to the new keys on the
        // initiator's keepalive, one round trip in — and if that
        // keepalive was lost, the peer is still on the old keys, so
        // restoring them is right there too; the initiator rekeys
        // again because the old session is already due.
        //
        // Judged by recency, not by "ever": the live keys are
        // silent if nothing has arrived under them for
        // `YIELD_PROOF_MS` since they were installed or last heard,
        // and the peer uses `previous` if something arrived under it
        // after both. A datagram the peer's previous incarnation left
        // on the wire can land in either slot late; recency keeps one
        // from pinning the choice, because the live peer's traffic
        // keeps arriving and the stale process's does not.
        let live_since = session
            .last_received_ms()
            .map_or(*installed_ms, |at| at.max(*installed_ms));
        let peer_uses_previous = previous
            .as_ref()
            .is_some_and(|p| p.last_received_ms().is_some_and(|at| at > live_since));
        if peer_uses_previous && now_ms.saturating_sub(live_since) >= YIELD_PROOF_MS {
            if let Some(restored) = previous.take() {
                *previous = Some(core::mem::replace(session, restored));
                core::mem::swap(initiated, previous_initiated);
                *installed_ms = now_ms;
                *repeats = 0;
                *yielded = None;
                // Only the initiator rekeys, and `rekey` beside
                // `initiated: false` is the simultaneous-open
                // signature `handle_response` acts on.
                if !*initiated {
                    *rekey = None;
                }
            }
            return Some(Vec::new());
        }

        // See `KEEPALIVE_REPEATS`. Only in the seconds after the
        // handshake, which is when a keepalive can be lost before the
        // peer switches: a flow that simply never answers (one-way
        // UDP, say) leaves the keys unproven for good, and must not
        // collect late repeats — or have one stand in for the rekey
        // `poll` owes it below.
        let since_install = now_ms.saturating_sub(*installed_ms);
        if *initiated
            && !heard_since(session, *installed_ms)
            && *repeats < KEEPALIVE_REPEATS
            && since_install >= YIELD_PROOF_MS.saturating_mul(u64::from(*repeats) + 1)
            && since_install < YIELD_PROOF_MS.saturating_mul(u64::from(KEEPALIVE_REPEATS) + 1)
        {
            *repeats += 1;
            return Some(self.keepalive(now_ms));
        }
        None
    }

    /// `poll`'s dialing for an established session: the rekey in flight, a
    /// rekey that is due, and #666's dial by an unproven responder.
    fn poll_dial(&mut self, now_ms: u64, seed: [u8; 32]) -> Vec<Action> {
        let State::Established {
            session,
            rekey,
            initiated,
            installed_ms,
            yielded,
            ..
        } = &mut self.state
        else {
            return Vec::new();
        };
        match rekey {
            // A rekey is running. Retransmit it, and abandon it if the
            // window passes — but keep the live session, which is still
            // valid until `REJECT_AFTER_TIME`. Dropping to Idle here
            // would tear down a working tunnel because a *replacement*
            // failed, which is strictly worse than not rekeying.
            Some(hs) => {
                if hs.abandoned(now_ms) {
                    *rekey = None;
                    return Vec::new();
                }
                if hs.retry_due(now_ms) {
                    let msg = hs.msg1.clone();
                    return self.emit(MessageType::HandshakeInit, &msg, seed);
                }
                Vec::new()
            }
            // #666: **a responder whose keys never proved itself
            // dials.** From `Idle`, `adopt_responder` installs the
            // keys of whatever `HandshakeInit` arrives first as the
            // live session — and after a restart that can be a stale
            // retransmission, sent before this process existed by a
            // peer that has since completed that handshake with this
            // node's previous incarnation. The peer holds nothing
            // that matches, and a genuine initiator sends a keepalive
            // the moment it completes and repeats it
            // (`KEEPALIVE_REPEATS`), so silence through all of those
            // means it never completed *this* one — the last resort,
            // so it waits out the repeats rather than racing them.
            // Without this, neither end acts: the
            // responder never rekeys, and `connect` is a no-op on an
            // established session — both report `established` until
            // the peer's own rekey, up to `REKEY_AFTER_MS` later.
            //
            // The handshake goes in `rekey` beside `initiated:
            // false`, the simultaneous-open shape `handle_response`
            // already resolves: winning installs it; losing keeps the
            // live session with this one `yielded`, and the fallback
            // above takes it if the live keys still prove nothing.
            None if !*initiated
                && yielded.is_none()
                && !heard_since(session, *installed_ms)
                && now_ms.saturating_sub(*installed_ms)
                    >= YIELD_PROOF_MS.saturating_mul(u64::from(KEEPALIVE_REPEATS) + 1) =>
            {
                let Some(hs) = self.new_handshake(now_ms, seed) else {
                    return Vec::new();
                };
                let msg1 = hs.msg1.clone();
                if let State::Established { rekey, .. } = &mut self.state {
                    *rekey = Some(Box::new(hs));
                }
                self.emit(MessageType::HandshakeInit, &msg1, seed)
            }
            // §2.4: rekey by running a fresh handshake alongside the
            // session it will replace, so traffic never stalls.
            //
            // **Only if we initiated this session.** See `initiated`.
            None if *initiated && session.needs_rekey(now_ms) => {
                let Some(hs) = self.new_handshake(now_ms, seed) else {
                    // The session is still good; a failed *rekey* is not
                    // a reason to close it.
                    return Vec::new();
                };
                let msg1 = hs.msg1.clone();
                if let State::Established { rekey, .. } = &mut self.state {
                    *rekey = Some(Box::new(hs));
                }
                self.emit(MessageType::HandshakeInit, &msg1, seed)
            }
            None => Vec::new(),
        }
    }

    /// Feed a **datagram** received from this peer.
    ///
    /// Datagrams are fragments (§5). This verifies the fragment MAC, reassembles,
    /// and dispatches only complete messages. Anything malformed is discarded
    /// silently (§11).
    pub fn handle(&mut self, datagram: &[u8], source: SourceKey, now_ms: u64) -> Vec<Action> {
        let Ok((hdr, payload)) = split_datagram(datagram) else {
            return Vec::new();
        };
        // Type lives in the first payload byte of fragment 0; for later
        // fragments we cannot know it yet, so authenticate against both
        // plausible types and let reassembly + AEAD settle it.
        let ty = payload.first().copied().unwrap_or(0);
        let mac_ok = [ty, 0x02, 0x04].iter().any(|t| {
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
            return Vec::new(); // §9.2 — dropped before touching a buffer
        }

        // Address validation is the caller's; a session only ever talks to a
        // peer it already initiated toward, so it passes `true` here.
        let Accept::Complete(msg) = self.reasm.push(source, true, &hdr, payload, now_ms) else {
            return Vec::new();
        };
        let msg = msg.to_vec();
        match msg.first() {
            Some(0x02) => self.handle_response(&msg, now_ms),
            Some(0x04) => self.handle_transport(&msg, now_ms),
            _ => Vec::new(),
        }
    }

    /// Complete a handshake — the first one, or a rekey.
    ///
    /// A response that does not authenticate is discarded and the handshake
    /// continues. `frag_mac` is keyed by a *public* key (§9.2), so anyone can
    /// produce fragments that reach here; treating a bad response as fatal would
    /// hand an off-path attacker a way to cancel every connection attempt on the
    /// network. [`Initiator::try_finish`] is what makes surviving it possible.
    fn handle_response(&mut self, datagram: &[u8], now_ms: u64) -> Vec<Action> {
        // Borrow the in-flight handshake wherever it lives. A rekey and a first
        // handshake complete identically; only the destination differs.
        let in_flight = match &self.state {
            State::Handshaking(hs) => Some(hs),
            State::Established { rekey, .. } => rekey.as_ref(),
            State::Idle => None,
        };
        // Nothing outstanding: unsolicited or late, so drop it.
        let Some(hs) = in_flight else {
            return Vec::new();
        };
        let Ok(keys) = hs.initiator.try_finish(datagram) else {
            return Vec::new(); // not ours, or forged — keep retrying
        };

        // §13.12's simultaneous-open tie-break. `rekey: Some(_)` alongside
        // `initiated: false` is that collision's exact signature: the only
        // way to reach it is `adopt_responder` carrying an outstanding
        // `Handshaking` attempt into the `rekey` slot when the peer's own
        // dial answers first (`poll` only ever populates `rekey` when
        // `initiated` is already `true`). Losing means the handshake that
        // just completed is the redundant half of the pair — the existing,
        // already-working responder-derived session stays exactly as it is.
        if matches!(
            &self.state,
            State::Established {
                rekey: Some(_),
                initiated: false,
                ..
            }
        ) && !self.wins_simultaneous_open_tiebreak()
        {
            if let State::Established {
                session,
                rekey,
                yielded,
                ..
            } = &mut self.state
            {
                *rekey = None;
                // #516: the kept session is only an assumption until the peer
                // authenticates something under it. Keep this handshake's keys
                // — which the peer provably holds — so `poll` can fall back to
                // them if that assumption turns out wrong.
                if !session.has_received() {
                    *yielded = Some(Yielded {
                        session: Arc::new(TransportSession::new(
                            &keys,
                            Role::Initiator,
                            announced_index(datagram),
                            now_ms,
                        )),
                        deadline_ms: now_ms.saturating_add(YIELD_PROOF_MS),
                    });
                }
            }
            return Vec::new();
        }

        // `now_ms`, not zero: `established_ms` is what `REKEY_AFTER_TIME` and
        // `REJECT_AFTER_TIME` are measured from. Anchoring it at zero would make
        // every session appear to expire 180 s after the *daemon* started,
        // whatever time it was actually created — so a node could not hold a
        // session beyond three minutes of uptime.
        // **The keys being replaced are kept for decryption.** A rekey swaps
        // the sending key here, but the peer has not switched yet — it does so
        // only when a message under the new keys reaches it — and everything
        // already in flight was sealed under the old ones. Dropping them at
        // this instant discards that traffic silently, and leaves this node
        // unable to read the peer's replies until it catches up.
        // **Keys awaiting §12.6's assurance survive this too.** They are an
        // independent claim — the peer's own handshake, answered but not yet
        // proven — and completing a handshake of *ours* says nothing about it.
        // Dropping them here breaks the simultaneous rekey, which is not a rare
        // case but the expected one: two sessions created in the same second
        // reach `REKEY_AFTER_TIME` in the same second, so both ends dial, both
        // answer, and each then discards the answer it owes the other. The
        // symptom is the one `initiated` documents — both ends reporting
        // `established` while nothing decrypts.
        let (replaced, replaced_initiated, waiting, waiting_older) = match &self.state {
            State::Established {
                session,
                pending,
                pending_older,
                initiated,
                ..
            } => (
                Some(Arc::clone(session)),
                *initiated,
                pending.clone(),
                pending_older.clone(),
            ),
            _ => (None, false, None, None),
        };
        self.state = State::Established {
            session: Arc::new(TransportSession::new(
                &keys,
                Role::Initiator,
                announced_index(datagram),
                now_ms,
            )),
            rekey: None,
            initiated: true,
            pending: waiting,
            pending_older: waiting_older,
            previous: replaced,
            previous_initiated: replaced_initiated,
            installed_ms: now_ms,
            repeats: 0,
            yielded: None,
        };
        let mut actions = vec![Action::Established];
        actions.extend(self.keepalive(now_ms));
        actions
    }

    /// An empty transport message under the live session — #516.
    ///
    /// §12.6 leaves the responder holding new keys as a claim until a
    /// transport message proves them, and an initiator with no traffic of its
    /// own would otherwise never send one: the responder then keeps sealing
    /// under keys the initiator may no longer hold. Sent whenever this node
    /// starts sealing under keys from a handshake *it* initiated, the same
    /// role `WireGuard`'s post-handshake keepalive plays. Receivers recognize
    /// it by its empty payload and deliver nothing.
    fn keepalive(&mut self, now_ms: u64) -> Vec<Action> {
        self.send(&[], now_ms)
            .map_or_default(|frags| frags.into_iter().map(Action::Send).collect())
    }

    /// §13.12's simultaneous-open tie-break: the higher static KEM public key
    /// wins, and its holder's initiator handshake is the one both ends keep.
    ///
    /// Both peers compare their static ML-KEM-1024 public keys from the netmap.
    /// This is the sole session identity key, and both encodings have equal length.
    fn wins_simultaneous_open_tiebreak(&self) -> bool {
        self.keys.kem_pk.to_bytes() > self.peer.kem_pk.to_bytes()
    }

    fn handle_transport(&mut self, datagram: &[u8], now_ms: u64) -> Vec<Action> {
        let Some(inbound) = self.inbound() else {
            return Vec::new();
        };
        match inbound.open(datagram, now_ms) {
            Ok(opened) => {
                if matches!(opened, Opened::Pending(_)) {
                    // §12.6's first authenticated transport message: the peer
                    // completed the handshake this node answered, so the keys
                    // it was holding become the session.
                    self.promote(&inbound);
                }
                let payload = opened.into_payload();
                // A keepalive ([`Self::keepalive`]) proves keys and carries
                // nothing; there is no packet to deliver.
                if payload.is_empty() {
                    return Vec::new();
                }
                vec![Action::Deliver(payload)]
            }
            Err(TransportError::Expired) => {
                self.state = State::Idle;
                vec![Action::Closed(CloseReason::Expired)]
            }
            // Replay and forgery are dropped, never fatal: making them fatal
            // would hand an off-path attacker a session-teardown primitive.
            Err(_) => Vec::new(),
        }
    }

    /// Seal a payload for transmission.
    ///
    /// # Errors
    /// [`TransportError`] if no session is established or the session is spent.
    pub fn send(&mut self, payload: &[u8], now_ms: u64) -> Result<Vec<Vec<u8>>, TransportError> {
        let sealed = match &mut self.state {
            // A rekey in flight does not stop the live session sending — that
            // is exactly why it is kept.
            State::Established { session, .. } => session.seal(payload, now_ms)?,
            _ => return Err(TransportError::Expired),
        };
        // Deliberately still a counter, not `derive_reassembly_id` — unlike
        // `emit`'s handshake fragments (GitHub issue #80), `TransportData`
        // always fragments to exactly one datagram (§13.6; `fragment` below
        // returns `None` rather than splitting one that doesn't fit), so
        // `reassembly_id` never reaches `Reassembler::push`'s multi-fragment,
        // `(source, reassembly_id)`-keyed matching at all — `push` returns
        // `complete_unfragmented` on `count == 1` before reading it
        // (`reassembly.rs:211-213`). §5's CSPRNG requirement exists to avoid
        // *that* collision; there is nothing here for a predictable value to
        // collide with, and this is the hot data-path send call, so paying a
        // hash per packet for it would be exactly the cost §13.8 already
        // argued against paying without a property behind it.
        self.reassembly_id = self.reassembly_id.wrapping_add(1);
        fragment(
            MessageType::TransportData,
            self.reassembly_id,
            &sealed,
            &self.out_mac_key,
        )
        .ok_or(TransportError::Malformed)
    }

    /// Accept an inbound handshake, becoming the responder.
    ///
    /// # Errors
    /// [`HandshakeError`] on malformed input, refused suite, unknown peer, or
    /// failed authentication.
    pub fn accept(
        keys: &StaticKeys,

        datagram: &[u8],
        peer: &PeerPublic,
        rand: &ResponderRandomness,
        index: u32,
        now_ms: u64,
    ) -> Result<(Vec<u8>, TransportSession), HandshakeError> {
        let expected = karst_noise::handshake::peer_id_hint(&peer.kem_pk.to_bytes());
        let (msg2, pending) = respond(
            keys,
            datagram,
            |h, _epoch| {
                if *h != expected {
                    return None;
                }
                Some(PeerPublic {
                    kem_pk: peer.kem_pk.clone(),

                    psk: peer.psk,
                })
            },
            rand,
            index,
        )?;
        // §12.6: the responder has no assurance until a transport message
        // authenticates, so `confirm()` is the caller's to call.
        let keys = pending.confirm();
        Ok((
            msg2,
            TransportSession::new(&keys, Role::Responder, announced_index(datagram), now_ms),
        ))
    }

    /// This session's local index: announced as `sender_index` in its
    /// handshake messages, and echoed by the peer as `receiver_index`.
    #[must_use]
    pub fn index(&self) -> u32 {
        self.index
    }

    /// Install a responder session the caller negotiated itself.
    ///
    /// A daemon resolves `peer_id_hint` across the whole roster in one call to
    /// [`karst_noise::handshake::respond`], which is the O(1) lookup §4 exists
    /// to enable. Offering the message to each session in turn would instead
    /// cost one ML-KEM decapsulation *per peer* for every unrecognized
    /// `HandshakeInit` — a denial-of-service amplifier that grows with the
    /// roster. Having resolved the peer, the caller hands the result here.
    ///
    /// Returns the `HandshakeResponse` fragments followed by
    /// [`Action::Established`].
    pub fn adopt_responder(
        &mut self,
        init: &[u8],
        keys: &TransportKeys,
        msg2: &[u8],
        now_ms: u64,

        seed: [u8; 32],
    ) -> Vec<Action> {
        if self.answered.len() == ANSWERED_KEPT {
            self.answered.pop_back();
        }
        self.answered.push_front((init.to_vec(), msg2.to_vec()));
        let mut actions = self.emit(MessageType::HandshakeResponse, msg2, seed);
        let derived = Arc::new(TransportSession::new(
            keys,
            Role::Responder,
            announced_index(init),
            now_ms,
        ));
        // §12.6: a working session is not torn down on the strength of a
        // `HandshakeInit`, which anyone can fabricate. The keys wait beside it
        // until a transport message authenticates under them — see
        // [`Session::promote`] — and the session in use carries traffic
        // meanwhile. Nothing is announced as established, because from this
        // node's side nothing has changed yet.
        if let State::Established {
            pending,
            pending_older,
            ..
        } = &mut self.state
        {
            if let Some(displaced) = pending.replace(derived) {
                *pending_older = Some(displaced);
            }
            return actions;
        }
        // Nothing is carrying traffic yet, so these keys become the session —
        // but **a handshake this node started may still be outstanding**, and
        // it is carried across rather than discarded.
        //
        // Dropping it is what breaks a *simultaneous open*, which every pair
        // that knows both endpoints performs at startup: each side dials, each
        // side then answers the other's `HandshakeInit`, and the answer
        // overwrites the state holding its own attempt. The peer's
        // `HandshakeResponse` then arrives with nothing left to complete, and
        // the two ends settle on key sets that cannot read each other — both
        // reporting `established`, nothing decrypting, exactly the stall
        // `initiated` documents for the rekey race. It survives here in the
        // slot that already means "a handshake in flight beside a live
        // session"; §12.6 is untouched, because there is no working session to
        // protect at this point.
        let outstanding = match core::mem::replace(&mut self.state, State::Idle) {
            State::Handshaking(hs) => Some(hs),
            _ => None,
        };
        self.state = State::Established {
            session: derived,
            rekey: outstanding,
            initiated: false,
            pending: None,
            pending_older: None,
            previous: None,
            previous_initiated: false,
            installed_ms: now_ms,
            repeats: 0,
            yielded: None,
        };
        actions.push(Action::Established);
        actions
    }

    /// The keys an inbound transport message may be sealed under.
    #[must_use]
    pub fn inbound(&self) -> Option<Inbound> {
        match &self.state {
            State::Established {
                session,
                pending,
                pending_older,
                previous,
                ..
            } => Some(Inbound {
                current: Arc::clone(session),
                pending: pending.clone(),
                pending_older: pending_older.clone(),
                previous: previous.clone(),
            }),
            _ => None,
        }
    }

    /// Adopt the keys a responder was holding, because a transport message
    /// authenticated under them — §12.6's "first authenticated transport
    /// message".
    ///
    /// That message is the assurance: the peer decapsulated `ct_ss` and
    /// computed `dh_se`, neither of which a forged `HandshakeInit` can produce.
    /// The keys being replaced become [`Opened::Previous`] rather than being
    /// dropped, because the peer may still have traffic in flight under them.
    ///
    /// **The keys adopted are the ones that opened the message, not whatever is
    /// waiting when this is called.** The AEAD runs outside this session's
    /// lock, so another handshake can land in between — a forged
    /// `HandshakeInit` is one datagram and its timing is the attacker's to
    /// choose. Adopting what happens to be there now would install keys nothing
    /// has proven, by a race, which is the property §12.6 exists to keep;
    /// refusing outright instead would drop a set that *was* proven and leave
    /// this node sealing for a peer that has moved on.
    pub fn promote(&mut self, proven: &Inbound) {
        // Of the claims the message was tried against, the one it opened is
        // the one that has now received something. A claim that opened
        // nothing has received nothing: no message reaches it any other way.
        let Some(proven) = [&proven.pending, &proven.pending_older]
            .into_iter()
            .flatten()
            .find(|p| p.has_received())
        else {
            return;
        };
        let State::Established {
            session,
            rekey,
            initiated,
            pending,
            pending_older,
            previous,
            previous_initiated,
            installed_ms,
            repeats,
            yielded,
        } = &mut self.state
        else {
            return;
        };
        if Arc::ptr_eq(session, proven) {
            return; // already adopted, by an earlier message under the same keys
        }
        // A newer handshake may be waiting behind this one. It stays waiting:
        // it has proven nothing yet, and it may still.
        if pending.as_ref().is_some_and(|p| Arc::ptr_eq(p, proven)) {
            *pending = pending_older.take();
        } else if pending_older
            .as_ref()
            .is_some_and(|p| Arc::ptr_eq(p, proven))
        {
            *pending_older = None;
        }
        *previous = Some(core::mem::replace(session, Arc::clone(proven)));
        *previous_initiated = *initiated;
        // Proven on arrival, so #666's check in `poll` never weighs it; the
        // time only has to be no earlier than anything `previous` received.
        *installed_ms = proven.last_received_ms().unwrap_or(*installed_ms);
        *repeats = 0;
        // Newer proof than anything set aside: the peer is using these keys.
        *yielded = None;
        // The peer handshaked from its side, so this node is the responder for
        // this session: any rekey of its own is abandoned, and only the
        // initiator rekeys.
        *rekey = None;
        *initiated = false;
    }

    /// The response already sent for this exact `HandshakeInit`, if it is the
    /// retransmission of one this session has answered.
    ///
    /// Callers MUST try this before deriving anything: see [`Self::answered`]
    /// for what answering a retransmission afresh costs. `None` means the
    /// `HandshakeInit` is new and must be handled normally.
    pub fn repeat_response(&mut self, init: &[u8], seed: [u8; 32]) -> Option<Vec<Action>> {
        let response = self
            .answered
            .iter()
            .find(|(answered, _)| answered.as_slice() == init)
            .map(|(_, response)| response.clone())?;
        Some(self.emit(MessageType::HandshakeResponse, &response, seed))
    }

    /// A `CookieReply` arrived answering a `HandshakeInit` this session sent —
    /// §6.3, §9.1, §9.3.
    ///
    /// Dispatched apart from [`Self::handle`]: the reply's fragment MAC is
    /// keyed by the **peer's** own static key (the same key [`Self::out_mac_key`]
    /// already is), not this node's — the responder that issued it had not
    /// resolved anything about this session yet, so it could only sign with a
    /// key it already had. `Engine` verifies that half before calling this;
    /// `open_cookie_reply` and the `receiver_index` correlation below are
    /// this method's own checks. See the divergence from §13.7's general
    /// table recorded at `spec/phreatic-v1.md` §13.10.
    ///
    /// On success, retransmits the outstanding `HandshakeInit` **once**,
    /// immediately, under `mac2` keyed by the cookie — proof this address can
    /// receive at the address it claims. Deliberately not persisted: a later
    /// retry (if this one is also lost) falls back to the ordinary `mac1`
    /// path and may be challenged again, rather than keeping a cookie whose
    /// validity outlives the responder's own rotation (§9.3) and silently
    /// wedging every future attempt on a key nothing will accept any more.
    ///
    /// Returns `None` only when the reply's own fragment MAC does not verify
    /// — the caller's cue to count it as an ordinary MAC failure (§9.2), the
    /// same as any other unverified fragment. Every other outcome (a `Some`,
    /// possibly carrying no actions) means the MAC *did* verify and whatever
    /// followed — a decrypt failure, a stale correlation, nothing currently
    /// outstanding to retry — is not evidence of forgery, just of a reply
    /// that arrived too late or for the wrong attempt to act on.
    pub fn handle_cookie_reply(
        &mut self,
        payload: &[u8],
        hdr: &FragmentHeader,
        seed: [u8; 32],
    ) -> Option<Vec<Action>> {
        if !self.out_mac_key.verify(
            0x03,
            hdr.reassembly_id,
            hdr.idx,
            hdr.count,
            payload,
            &hdr.frag_mac,
        ) {
            return None;
        }
        let Some((receiver_index, cookie)) =
            open_cookie_reply(&self.peer.kem_pk.to_bytes(), payload)
        else {
            return Some(Vec::new());
        };
        // Correlates to the fragment that triggered it: the `reassembly_id`
        // this session most recently sent a `HandshakeInit` fragment under.
        if receiver_index != self.reassembly_id {
            return Some(Vec::new());
        }
        let msg1 = match &self.state {
            State::Handshaking(hs)
            | State::Established {
                rekey: Some(hs), ..
            } => hs.msg1.clone(),
            _ => return Some(Vec::new()), // nothing outstanding to retry
        };
        self.reassembly_id = derive_reassembly_id(&seed);
        let key = FragMacKey::new(&mac2_key(&cookie));
        Some(
            match fragment(MessageType::HandshakeInit, self.reassembly_id, &msg1, &key) {
                Some(frags) => frags.into_iter().map(Action::Send).collect(),
                None => Vec::new(),
            },
        )
    }

    /// Accept an inbound handshake into *this* session, becoming the responder.
    ///
    /// The initiator side has [`Session::connect`]; this is its counterpart, and
    /// without it a node could only ever start conversations, never answer one.
    /// [`Session::accept`] exists too, but it is an associated function that
    /// hands back a bare [`TransportSession`] — fine for a test driving one
    /// exchange, no use to a daemon that must then route traffic through the
    /// peer's session.
    ///
    /// Returns the actions to take: the `HandshakeResponse` fragments followed
    /// by [`Action::Established`]. An unacceptable handshake yields no actions
    /// at all — §11 requires a silent discard, and in particular a node must not
    /// reveal whether the initiator is on its roster.
    ///
    /// Note the response is fragmented with the **initiator's** MAC key, not
    /// this session's usual outbound key, because at this point the two are the
    /// same thing: `self.peer` is the initiator. See §13.7.
    pub fn respond_to(
        &mut self,
        datagram: &[u8],
        rand: &ResponderRandomness,
        now_ms: u64,
    ) -> Vec<Action> {
        let seed = seed_from_responder_randomness(rand);
        // The retransmission of a `HandshakeInit` already answered gets the
        // answer already given, rather than a second set of keys — see
        // [`Self::answered`].
        if let Some(actions) = self.repeat_response(datagram, seed) {
            return actions;
        }
        // An established session is not torn down by an inbound handshake:
        // otherwise anyone able to replay a recorded `HandshakeInit` could reset
        // a working tunnel at will. The new session simply replaces the old once
        // it completes.
        let expected = karst_noise::handshake::peer_id_hint(&self.peer.kem_pk.to_bytes());
        let peer = Arc::clone(&self.peer);
        let result = respond(
            &self.keys,
            datagram,
            |h, _epoch| {
                if *h != expected {
                    return None;
                }
                Some(PeerPublic {
                    kem_pk: peer.kem_pk.clone(),

                    psk: peer.psk,
                })
            },
            rand,
            self.index,
        );
        let Ok((msg2, pending)) = result else {
            return Vec::new(); // §11 — silent discard
        };
        // §12.6: no assurance until a transport message authenticates. The
        // session is usable for sending, but `Established` here means "keys
        // agreed", not "peer verified".
        self.adopt_responder(datagram, &pending.confirm(), &msg2, now_ms, seed)
    }

    /// Dispatch an already-reassembled message.
    ///
    /// [`Session::handle`] reassembles per session, which suits a caller that
    /// already knows which peer a datagram came from. A daemon does not: an
    /// inbound `HandshakeInit` cannot be attributed to a peer until it has been
    /// reassembled *and* decrypted, so reassembly has to happen once at the node
    /// level, above any session. This is the entry point for that caller.
    ///
    /// Unknown or unexpected message types are discarded silently (§11).
    pub fn deliver(&mut self, msg: &[u8], now_ms: u64) -> Vec<Action> {
        match msg.first() {
            Some(0x02) => self.handle_response(msg, now_ms),
            Some(0x04) => self.handle_transport(msg, now_ms),
            _ => Vec::new(),
        }
    }
}

/// The index the peer announced in its handshake message — the
/// `sender_index` at bytes 4..8 of a `HandshakeInit` or `HandshakeResponse`
/// (§6.1, §6.2) — which this end writes as `receiver_index` in every
/// transport message it seals for that peer (§8).
///
/// GitHub issue #674: this end used to write its **own** index there, so the
/// field named the sender's slot for the receiver rather than the receiver's
/// slot for the sender, and a receiver attributing a message by it (#669)
/// matched only where both ends happened to use the same slot. Read from the
/// message the keys came from, which the transcript authenticates.
fn announced_index(msg: &[u8]) -> u32 {
    msg.get(4..8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

/// Whether anything has authenticated under `session` since `since_ms` —
/// #666's notion of "proven" for keys installed at `since_ms`.
///
/// Not [`TransportSession::has_received`]: a session restored from
/// `previous` may have received long ago, from a process that has since
/// died, and a datagram that process left on the wire can arrive after its
/// restart. Evidence from before the keys were installed says nothing about
/// whether the peer uses them now.
fn heard_since(session: &TransportSession, since_ms: u64) -> bool {
    session.last_received_ms().is_some_and(|at| at >= since_ms)
}

/// Derive per-attempt ephemeral seeds from one caller-supplied seed.
///
/// Every retry must use fresh ephemerals — reusing them across attempts would
/// reuse the KEM encapsulation randomness, which is a real key-recovery risk,
/// not merely untidy.
///
/// Each output is a domain-separated SHA-512 of `(seed, attempt)` under its
/// own label, so the outputs are independent of each other and none reveals
/// `seed`. That independence is what forward secrecy rests on:
/// `encap_rand` is the ML-KEM message `m` for `ct_s`, and anyone holding the
/// responder's static decapsulation key — including an adversary who steals
/// it long after the handshake — recovers `m` from a recorded
/// `HandshakeInit`. An earlier version built both outputs from `seed` by
/// byte-wise XOR and addition with the attempt counter, so `m` gave back
/// `seed`, `seed` gave back `e_kem_seed`, and `e_kem_seed` gave back the
/// ephemeral secret key that decapsulates `ct_e` — the whole session, from one
/// static-key compromise. With a one-way derivation, learning `m` yields
/// nothing about `e_kem_seed`.
///
/// The full 32-bit attempt counter is bound, not just its low byte, so
/// attempts 256 apart under a reused seed cannot collide either.
fn derive_initiator_randomness(seed: &[u8; 32], attempt: u32) -> InitiatorRandomness {
    let att = attempt.to_le_bytes();

    // Written straight into the struct rather than into locals moved in at the
    // end: the arrays are `Copy`, so a move would leave a second, unwiped
    // copy of the ephemeral seed in this frame.
    let mut rand = InitiatorRandomness {
        e_kem_seed: [0; 64],

        encap_rand: [0; 32],
        // §6.1: always zeros. It is no replay defence, because anyone can
        // forge a HandshakeInit (§12.5, §13.17).
        timestamp: [0; 12],
    };
    let d = hash::Algorithm::Sha512.digest(&[b"Karst initiator e_kem_seed v1", seed, &att]);
    if let Some(all) = d.as_bytes().get(..64) {
        rand.e_kem_seed.copy_from_slice(all);
    }
    let d = hash::Algorithm::Sha512.digest(&[b"Karst initiator encap_rand v1", seed, &att]);
    if let Some(head) = d.as_bytes().get(..32) {
        rand.encap_rand.copy_from_slice(head);
    }
    rand
}

/// Draw a `reassembly_id` from a caller-supplied seed — §5: "sender-chosen,
/// MUST be drawn from a CSPRNG." GitHub issue #80: this used to be
/// `wrapping_add(1)` from a fixed start, so every peer pair's first
/// fragmented handshake message carried the same value fleet-wide, and
/// every retry after that was a five-term arithmetic sequence from a known
/// start — predictable enough that, combined with `mac1`'s already-documented
/// forgeability (§9.2), an attacker needed no observation of any traffic at
/// all to inject forged fragments into a targeted handshake's exact
/// `(source, reassembly_id)` slot.
///
/// `seed` must be fresh per call, the same requirement every other
/// caller-supplied seed in this module already carries. Hashing with a
/// domain-separation label — rather than returning `seed`'s own leading
/// bytes — is what lets a caller safely reuse one fresh seed for both this
/// and, e.g., [`derive_initiator_randomness`] in the same call.
fn derive_reassembly_id(seed: &[u8; 32]) -> u32 {
    let d = hash::Algorithm::Sha512.digest(&[b"Karst reassembly-id v1", seed]);
    let mut b = [0u8; 4];
    if let Some(head) = d.as_bytes().get(..4) {
        b.copy_from_slice(head);
    }
    u32::from_le_bytes(b)
}

/// [`Self::respond_to`] only has [`ResponderRandomness`] to work with — it
/// predates `emit`'s `seed` parameter and is the test harness's entry point,
/// not the daemon's (`bins/karstd/engine.rs`'s `accept_handshake` and
/// `accept_relayed_handshake` are the real ones, and derive their own seed
/// the same way). `rand` is fresh per inbound datagram wherever a caller
/// constructs it, same requirement as any other seed here.
fn seed_from_responder_randomness(rand: &ResponderRandomness) -> [u8; 32] {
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

/// Re-exported so callers need not depend on `karst-noise` directly.
pub use karst_noise::transport::REJECT_AFTER_MS as SESSION_LIFETIME_MS;

const _: () = assert!(REJECT_AFTER_MS > HANDSHAKE_GIVE_UP_MS);

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::derive_initiator_randomness;
    use karst_crypto::kem::{keypair_from_seed, KemKind};

    fn seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        s
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap())
            .collect()
    }

    /// Known-answer vectors, computed independently of this crate
    /// (Python `hashlib.sha512(label + seed + attempt.to_bytes(4, "little"))`
    /// with `seed = bytes(range(32))`). They pin the derivation so a change
    /// to it is deliberate, and they cover attempt 257, which the old
    /// low-byte-only derivation could not tell apart from attempt 1.
    /// §6.1, §13.17: the initiator always sends an all-zero timestamp.
    #[test]
    fn the_timestamp_is_always_zero() {
        for attempt in [0, 1, 2, 255, 256, 257, u32::MAX] {
            assert_eq!(
                derive_initiator_randomness(&seed(), attempt).timestamp,
                [0; 12]
            );
        }
    }

    #[test]
    fn known_answer_vectors() {
        let r1 = derive_initiator_randomness(&seed(), 1);
        assert_eq!(
            r1.e_kem_seed.to_vec(),
            hex(
                "f3ae63d52df032aaf4557f7a290542598148703cfbaef7118726a81ed326ac2f\
                 bd39d65f295eeb0c878b4376dabc088ef98b5da04bdb0e138cc1f467fbc77965"
            )
        );
        assert_eq!(
            r1.encap_rand.to_vec(),
            hex("80861f67c6528b2dea13906c472a8af6454ac3f1275331c53d7ca7969da0860d")
        );

        let r257 = derive_initiator_randomness(&seed(), 257);
        assert_eq!(
            r257.e_kem_seed.to_vec(),
            hex(
                "853036d8a01056137d4e6cc4a75f71f4ef8c06998687753d18fac12ee81cec79\
                 ff2a67345fdd0bb97b34beb04ee22e6d30e0a0274eabb8cf27497dc3416a9ff7"
            )
        );
        assert_eq!(
            r257.encap_rand.to_vec(),
            hex("a09c8f77f1d8121b6a7b1febc99d0888034551a98f25399c2b83e469af11762f")
        );
    }

    /// Forward secrecy regression. `encap_rand` is the ML-KEM message `m` for
    /// `ct_s`, so a later compromise of the responder's static key reveals
    /// it. Run the attack the old derivation allowed — invert `encap_rand`
    /// back to the seed for every possible attempt byte, rebuild
    /// `e_kem_seed`, and compare the resulting ephemeral public key with the
    /// real one — and require that no guess succeeds.
    #[test]
    fn encap_rand_does_not_reveal_the_ephemeral_key() {
        for attempt in [1u32, 2, 7, 300] {
            let real = derive_initiator_randomness(&seed(), attempt);
            let (_, real_pk) = keypair_from_seed(KemKind::MlKem1024, &real.e_kem_seed);
            let real_pk = real_pk.to_bytes();

            for a0 in 0..=u8::MAX {
                let mut guessed_seed = [0u8; 32];
                for (g, m) in guessed_seed.iter_mut().zip(real.encap_rand.iter()) {
                    *g = m.wrapping_sub(a0).wrapping_sub(0x22);
                }
                let mut guessed_e = [0u8; 64];
                for (i, b) in guessed_e.iter_mut().enumerate() {
                    let s = guessed_seed[i % 32];
                    *b = s ^ a0.wrapping_add(u8::try_from(i % 251).unwrap());
                }
                assert_ne!(guessed_e, real.e_kem_seed, "attempt {attempt}, a0 {a0}");
                let (_, pk) = keypair_from_seed(KemKind::MlKem1024, &guessed_e);
                assert_ne!(pk.to_bytes(), real_pk, "attempt {attempt}, a0 {a0}");
            }
        }
    }

    /// Neither output is a simple function of the seed: no constant byte
    /// offset (the old `encap_rand`) and no position-indexed XOR mask (the
    /// old `e_kem_seed`) maps the seed onto it.
    #[test]
    fn outputs_are_not_linear_in_the_seed() {
        let s = seed();
        let r = derive_initiator_randomness(&s, 1);

        let offsets: Vec<u8> = r
            .encap_rand
            .iter()
            .zip(s.iter())
            .map(|(m, s)| m.wrapping_sub(*s))
            .collect();
        assert!(offsets.windows(2).any(|w| w[0] != w[1]));

        let masks: Vec<u8> = r
            .e_kem_seed
            .iter()
            .enumerate()
            .map(|(i, e)| e ^ s[i % 32] ^ u8::try_from(i % 251).unwrap())
            .collect();
        assert!(masks.windows(2).any(|w| w[0] != w[1]));

        assert_ne!(r.e_kem_seed.get(..32).unwrap(), &r.encap_rand[..]);
        assert_ne!(r.e_kem_seed.get(32..).unwrap(), &r.encap_rand[..]);
    }

    /// Every attempt gets distinct ephemerals, including attempts whose
    /// counters share a low byte.
    #[test]
    fn attempts_never_share_randomness() {
        let s = seed();
        let mut seen_e = std::collections::HashSet::new();
        let mut seen_m = std::collections::HashSet::new();
        for attempt in (0u32..600).chain([u32::MAX - 1, u32::MAX]) {
            let r = derive_initiator_randomness(&s, attempt);
            assert!(
                seen_e.insert(r.e_kem_seed),
                "e_kem_seed repeated at {attempt}"
            );
            assert!(
                seen_m.insert(r.encap_rand),
                "encap_rand repeated at {attempt}"
            );
        }
    }

    /// A different seed changes every output, so the caller's fresh
    /// per-handshake seed still carries all the entropy.
    #[test]
    fn different_seeds_differ() {
        let mut other = seed();
        other[0] ^= 1;
        let a = derive_initiator_randomness(&seed(), 1);
        let b = derive_initiator_randomness(&other, 1);
        assert_ne!(a.e_kem_seed, b.e_kem_seed);
        assert_ne!(a.encap_rand, b.encap_rand);
    }
}
