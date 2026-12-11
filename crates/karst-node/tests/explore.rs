// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! **Randomized schedules of handshakes, restarts, loss and time** — GitHub
//! issue #666.
//!
//! `simultaneous.rs` enumerates the six orders of a clean simultaneous open
//! between two idle nodes, and `peer_restart.rs` scripts a few restarts. #666
//! is a pair that both report `established` while one side's traffic never
//! decrypts at the other, seen in an aquifer row that restarts both nodes
//! seconds apart. That puts it among schedules neither file covers: a
//! restart landing mid-handshake, keepalives arriving late or not at all,
//! retransmissions crossing responses, and the #516 yield deadline expiring
//! in between.
//!
//! Each run here is a seeded random schedule over those events, replayed
//! exactly from its seed. After the schedule the network settles — every
//! message delivered, time advanced well past every retry and yield
//! deadline — and the pair must then carry traffic both ways. A failure
//! prints the seed and the full event trace.
//!
//! The network delivers in any order within `MAX_IN_FLIGHT_MS` and loses
//! only what a schedule's drop budget allows: a model that discarded late
//! datagrams wholesale, or jumped minutes without the retries a daemon
//! sends meanwhile, strands pairs no real network would.
//!
//! The defaults keep CI fast. To search deeper, run in release with
//! `EXPLORE_RUNS=5000`; to replay one failure, `replay_one` with
//! `EXPLORE_SEED`, `EXPLORE_SWAP` and `EXPLORE_SCENARIO=chaos` as printed.
//! At the fix for #666, 5,000 runs of each scenario, with both key orders,
//! pass; the code before it failed 508.

#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use karst_node::{Action, Session};
use karst_noise::handshake::{PeerPublic, ResponderRandomness, StaticKeys};
use karst_proto::reassembly::{Accept, Config as ReasmConfig, Reassembler, SourceKey};
use karst_proto::split_datagram;

const PSK: [u8; 32] = [0x42; 32];
const SRC_A: SourceKey = [0x11; 18];
const SRC_B: SourceKey = [0x22; 18];
/// The longest a datagram spends on the wire.
const MAX_IN_FLIGHT_MS: u64 = 2_000;

fn static_keys() -> &'static (Arc<StaticKeys>, Arc<StaticKeys>) {
    static KEYS: OnceLock<(Arc<StaticKeys>, Arc<StaticKeys>)> = OnceLock::new();
    KEYS.get_or_init(|| {
        (
            Arc::new(StaticKeys::from_seed(&[0xA1; 64])),
            Arc::new(StaticKeys::from_seed(&[0xB1; 64])),
        )
    })
}

fn peer_of(k: &StaticKeys) -> Arc<PeerPublic> {
    Arc::new(PeerPublic {
        kem_pk: k.kem_pk.clone(),
        psk: PSK,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    A,
    B,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// xorshift64*: deterministic, dependency-free, good enough to pick events.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

/// One whole message on the wire — all its fragments travel together.
struct Msg {
    to: Side,
    sent_ms: u64,
    kind: u8,
    datagrams: Vec<Vec<u8>>,
}

struct World {
    /// Swap the two static keys, so the other side wins §13.12's tie-break.
    swap: bool,
    a: Session,
    b: Session,
    a_reasm: Reassembler,
    b_reasm: Reassembler,
    net: Vec<Msg>,
    now: u64,
    counter: u64,
    trace: String,
}

impl World {
    fn new(swap: bool) -> Self {
        let mut w = Self {
            swap,
            a: Self::fresh(Side::A, swap),
            b: Self::fresh(Side::B, swap),
            a_reasm: Reassembler::new(ReasmConfig::default()),
            b_reasm: Reassembler::new(ReasmConfig::default()),
            net: Vec::new(),
            now: 1_000,
            counter: 0,
            trace: String::new(),
        };
        w.log("start");
        w
    }

    fn fresh(side: Side, swap: bool) -> Session {
        let (ak, bk) = static_keys();
        let (ak, bk) = if swap { (bk, ak) } else { (ak, bk) };
        match side {
            Side::A => Session::new(Arc::clone(ak), peer_of(bk), 7, 1),
            Side::B => Session::new(Arc::clone(bk), peer_of(ak), 7, 2),
        }
    }

    fn log(&mut self, what: &str) {
        let _ = writeln!(
            self.trace,
            "  t={:>6} {what:<34} A={:?} B={:?} net={:?}",
            self.now,
            self.a,
            self.b,
            self.net
                .iter()
                .map(|m| format!("{:?}<-{:#04x}", m.to, m.kind))
                .collect::<Vec<_>>()
        );
    }

    fn seed(&mut self) -> [u8; 32] {
        self.counter += 1;
        let mut s = [0u8; 32];
        for (i, chunk) in s.chunks_mut(8).enumerate() {
            chunk.copy_from_slice(&(self.counter ^ ((i as u64) << 56)).to_le_bytes());
        }
        s
    }

    fn rrand(&mut self) -> ResponderRandomness {
        let e = self.seed();
        let mut s = self.seed();
        s[31] ^= 0xFF;
        ResponderRandomness {
            encap_rand_e: e,
            encap_rand_s: s,
        }
    }

    fn session(&mut self, side: Side) -> &mut Session {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    /// Queue a session's outbound datagrams, grouped into whole messages.
    fn emit(&mut self, from: Side, actions: Vec<Action>) -> Vec<Vec<u8>> {
        let mut delivered = Vec::new();
        let mut current: Option<(u32, Msg)> = None;
        for action in actions {
            match action {
                Action::Send(d) => {
                    let Ok((hdr, payload)) = split_datagram(&d) else {
                        continue;
                    };
                    let id = hdr.reassembly_id;
                    let kind = if hdr.idx == 0 {
                        payload.first().copied().unwrap_or(0)
                    } else {
                        0
                    };
                    match &mut current {
                        Some((cid, msg)) if *cid == id && hdr.idx != 0 => msg.datagrams.push(d),
                        _ => {
                            if let Some((_, msg)) = current.take() {
                                self.net.push(msg);
                            }
                            current = Some((
                                id,
                                Msg {
                                    to: from.other(),
                                    sent_ms: self.now,
                                    kind,
                                    datagrams: vec![d],
                                },
                            ));
                        }
                    }
                }
                Action::Deliver(p) => delivered.push(p),
                Action::Established | Action::Closed(_) => {}
            }
        }
        if let Some((_, msg)) = current.take() {
            self.net.push(msg);
        }
        delivered
    }

    /// Hand one message to its destination, the way a daemon would.
    fn deliver(&mut self, msg: &Msg) -> Vec<Vec<u8>> {
        let mut delivered = Vec::new();
        for d in &msg.datagrams {
            let Ok((hdr, payload)) = split_datagram(d) else {
                continue;
            };
            let (reasm, from) = match msg.to {
                Side::A => (&mut self.a_reasm, SRC_B),
                Side::B => (&mut self.b_reasm, SRC_A),
            };
            let Accept::Complete(whole) = reasm.push(from, true, &hdr, payload, self.now) else {
                continue;
            };
            let whole = whole.to_vec();
            let now = self.now;
            let actions = if whole.first() == Some(&0x01) {
                let rand = self.rrand();
                self.session(msg.to).respond_to(&whole, &rand, now)
            } else {
                self.session(msg.to).deliver(&whole, now)
            };
            delivered.extend(self.emit(msg.to, actions));
        }
        delivered
    }

    fn deliver_at(&mut self, i: usize) {
        let msg = self.net.remove(i);
        self.deliver(&msg);
        self.log(&format!("deliver {:#04x} to {:?}", msg.kind, msg.to));
    }

    fn position(&self, to: Side, kind: u8) -> usize {
        self.net
            .iter()
            .position(|m| m.to == to && m.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:#04x} to {to:?} on the wire\n{}", self.trace))
    }

    /// Deliver the oldest message of this kind to this side.
    fn deliver_first(&mut self, to: Side, kind: u8) {
        let i = self.position(to, kind);
        self.deliver_at(i);
    }

    /// Lose the oldest message of this kind to this side.
    fn drop_first(&mut self, to: Side, kind: u8) {
        let i = self.position(to, kind);
        self.drop_at(i);
    }

    fn drop_at(&mut self, i: usize) {
        let msg = self.net.remove(i);
        self.log(&format!("DROP {:#04x} to {:?}", msg.kind, msg.to));
    }

    fn tick(&mut self, ms: u64) {
        // Delay is bounded: whatever would exceed `MAX_IN_FLIGHT_MS` during
        // this tick arrives first. Loss is the explicit drop budget's alone —
        // discarding late messages here instead would make every long tick an
        // unbounded burst of loss. (A *replay* can arrive arbitrarily late,
        // but that is §12.5's separate question, not a schedule.)
        let deadline = self.now + ms;
        while let Some(i) = self
            .net
            .iter()
            .position(|m| m.sent_ms + MAX_IN_FLIGHT_MS <= deadline)
        {
            self.deliver_at(i);
        }
        self.now += ms;
        for side in [Side::A, Side::B] {
            let seed = self.seed();
            let now = self.now;
            let actions = self.session(side).poll(now, seed);
            self.emit(side, actions);
        }
        self.log(&format!("tick +{ms}"));
    }

    /// Let a long time pass on a healthy network: the daemons keep polling,
    /// so retries and keepalives go out, and everything is delivered. A
    /// single jump instead would skip every retransmission a real daemon
    /// makes in that time, which is a schedule no network produces.
    fn quiet(&mut self, ms: u64) {
        let mut left = ms;
        while left > 0 {
            let step = left.min(1_000);
            self.now += step;
            left -= step;
            for side in [Side::A, Side::B] {
                let seed = self.seed();
                let now = self.now;
                let actions = self.session(side).poll(now, seed);
                self.emit(side, actions);
            }
            while !self.net.is_empty() {
                let msg = self.net.remove(0);
                self.deliver(&msg);
            }
        }
        self.log(&format!("quiet +{ms}"));
    }

    fn connect(&mut self, side: Side) {
        let seed = self.seed();
        let now = self.now;
        let actions = self.session(side).connect(now, seed);
        self.emit(side, actions);
        self.log(&format!("connect {side:?}"));
    }

    /// A process restart: same static keys, nothing else. Messages already
    /// on the wire, in either direction, stay there.
    fn restart(&mut self, side: Side) {
        match side {
            Side::A => {
                self.a = Self::fresh(Side::A, self.swap);
                self.a_reasm = Reassembler::new(ReasmConfig::default());
            }
            Side::B => {
                self.b = Self::fresh(Side::B, self.swap);
                self.b_reasm = Reassembler::new(ReasmConfig::default());
            }
        }
        self.log(&format!("RESTART {side:?}"));
    }

    /// Deliver everything, in order, and let time pass past every retry and
    /// the #516 yield deadline.
    fn settle(&mut self) {
        for _ in 0..40 {
            while !self.net.is_empty() {
                self.deliver_at(0);
            }
            self.tick(500);
        }
        while !self.net.is_empty() {
            self.deliver_at(0);
        }
    }

    /// Whether `from`'s next packet decrypts at the other side. Sent three
    /// times, as a real flow would retry, so a first packet that legitimately
    /// promotes keys still counts.
    fn carries(&mut self, from: Side) -> bool {
        for attempt in 0..3_u8 {
            let now = self.now;
            let Ok(frags) = self.session(from).send(&[0xEE, attempt], now) else {
                return false;
            };
            let msg = Msg {
                to: from.other(),
                sent_ms: now,
                kind: 0x04,
                datagrams: frags,
            };
            if self
                .deliver(&msg)
                .iter()
                .any(|p| p.get(..2) == Some(&[0xEE, attempt][..]))
            {
                return true;
            }
            // Whatever the receiver answered with (keepalives) goes out too.
            while !self.net.is_empty() {
                self.deliver_at(0);
            }
            self.tick(100);
        }
        false
    }
}

#[derive(Clone, Copy, Debug)]
enum Scenario {
    /// Both idle; both dial, at random moments.
    FreshPair,
    /// A pair that is established restarts B, which dials back.
    RestartOne,
    /// A restarts and redials; a little later B restarts too — the aquifer
    /// routing topology's own sequence.
    RestartBoth,
    /// Anything at any time: restarts of either side, up to two losses, and
    /// time jumps long enough to cross `REKEY_AFTER_MS`, so rekeys race the
    /// rest.
    Chaos,
}

fn run(scenario: Scenario, seed: u64, swap: bool) -> Result<(), String> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut w = World::new(swap);

    let chaos = matches!(scenario, Scenario::Chaos);
    let random_steps = |w: &mut World, rng: &mut Rng, n: usize, drops: &mut u32| {
        for _ in 0..n {
            match rng.below(if chaos { 13 } else { 10 }) {
                0..=5 if !w.net.is_empty() => {
                    let i = rng.below(w.net.len());
                    if *drops > 0 && rng.chance(8) {
                        *drops -= 1;
                        w.drop_at(i);
                    } else {
                        w.deliver_at(i);
                    }
                }
                6 => w.connect(Side::A),
                7 => w.connect(Side::B),
                10 => {
                    let side = if rng.chance(50) { Side::A } else { Side::B };
                    w.restart(side);
                    if rng.chance(80) {
                        w.connect(side);
                    }
                }
                11 => w.quiet([30_000, 60_000, 119_000][rng.below(3)]),
                _ => {
                    let ms = [50, 300, 700, 1_500, 2_100][rng.below(5)];
                    w.tick(ms);
                }
            }
        }
    };
    let mut drops = 1;

    match scenario {
        Scenario::FreshPair => {
            random_steps(&mut w, &mut rng, 30, &mut drops);
        }
        Scenario::Chaos => {
            drops = 2;
            w.connect(Side::A);
            w.connect(Side::B);
            random_steps(&mut w, &mut rng, 60, &mut drops);
        }
        Scenario::RestartOne | Scenario::RestartBoth => {
            // An ordinary, settled pair first.
            w.connect(Side::A);
            if rng.chance(50) {
                w.connect(Side::B);
            }
            w.settle();
            if !w.carries(Side::B) || !w.carries(Side::A) {
                return Err(format!("the initial pair never worked\n{}", w.trace));
            }
            if matches!(scenario, Scenario::RestartBoth) {
                w.restart(Side::A);
                w.connect(Side::A);
                let n = rng.below(12);
                random_steps(&mut w, &mut rng, n, &mut drops);
            }
            w.restart(Side::B);
            w.connect(Side::B);
            random_steps(&mut w, &mut rng, 25, &mut drops);
        }
    }

    w.settle();
    if !w.a.established() || !w.b.established() {
        // Not #666's symptom — a pair that knows it is down redials — but
        // worth knowing about if a schedule produces it.
        return Ok(());
    }
    // B first: in the aquifer failure it was the recipient's traffic that
    // failed to decrypt at the gateway.
    for from in [Side::B, Side::A] {
        if !w.carries(from) {
            return Err(format!(
                "{scenario:?} seed {seed} swap {swap}: both established, {from:?} → {:?} never decrypts\n{}",
                from.other(),
                w.trace
            ));
        }
    }
    Ok(())
}

fn explore(scenario: Scenario, runs: u64) {
    let runs = std::env::var("EXPLORE_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(runs);
    let mut failures = Vec::new();
    for seed in 0..runs {
        for swap in [false, true] {
            if let Err(e) = run(scenario, seed, swap) {
                failures.push(e);
            }
        }
    }
    for f in &failures {
        eprintln!("{}", f.lines().next().unwrap_or_default());
    }
    if let Some(first) = failures.first() {
        panic!(
            "{} of {} {scenario:?} schedules stranded the pair; first:\n{first}",
            failures.len(),
            runs * 2
        );
    }
}

#[test]
#[ignore = "debugging aid: EXPLORE_SEED=<n> EXPLORE_SWAP=<bool>"]
fn replay_one() {
    let seed = std::env::var("EXPLORE_SEED").unwrap().parse().unwrap();
    let swap = std::env::var("EXPLORE_SWAP")
        .map(|v| v == "true")
        .unwrap_or(false);
    let scenario = match std::env::var("EXPLORE_SCENARIO").as_deref() {
        Ok("chaos") => Scenario::Chaos,
        _ => Scenario::RestartBoth,
    };
    if let Err(e) = run(scenario, seed, swap) {
        panic!("{e}");
    }
}

// ── The four ways #666's exploration found to strand a pair ─────────────────
//
// Scripted rather than seeded, so each names its mechanism and survives
// changes to the explorer's event mix. Each fails on the code before #666's
// fix, and each runs with both key orders, so both ends of §13.12's
// tie-break take each role.

const HANDSHAKE_INIT: u8 = 0x01;
const HANDSHAKE_RESPONSE: u8 = 0x02;
const TRANSPORT: u8 = 0x04;

/// A settled pair, A having dialed.
fn settled_pair(swap: bool) -> World {
    let mut w = World::new(swap);
    w.connect(Side::A);
    w.settle();
    assert!(
        w.carries(Side::B) && w.carries(Side::A),
        "the initial pair works"
    );
    w
}

fn assert_both_ways(w: &mut World, what: &str) {
    w.settle();
    for from in [Side::B, Side::A] {
        assert!(
            w.carries(from),
            "{what}: {from:?} → {:?} never decrypts\n{}",
            from.other(),
            w.trace
        );
    }
}

/// **A response from the peer's dead process completes a handshake.** A
/// restarts and dials; the old B answers, then restarts before the answer
/// lands. A meanwhile answers the new B's dial — and then completes its own
/// handshake with the dead process's response, installing keys no live
/// process holds. Fixed by restoring `previous` once the peer is evidently
/// sealing under it while the live keys stay silent.
#[test]
fn a_response_from_the_peers_previous_process_does_not_strand_the_pair() {
    for swap in [false, true] {
        let mut w = settled_pair(swap);
        w.restart(Side::A);
        w.connect(Side::A);
        w.deliver_first(Side::B, HANDSHAKE_INIT); // the old B answers…
        w.restart(Side::B); // …and is gone before its answer lands.
        w.connect(Side::B);
        w.deliver_first(Side::A, HANDSHAKE_INIT); // the new B's dial
        w.deliver_first(Side::A, HANDSHAKE_RESPONSE); // the dead B's answer
        assert_both_ways(&mut w, &format!("swap {swap}"));
    }
}

/// **Retransmissions from the peer's dead process evict the live one's
/// keys.** Two B processes' `HandshakeInit`s reach A interleaved. With one
/// remembered answer and one pending slot, every arrival looked new and
/// replaced the last — ending on the dead process's keys. Fixed by
/// `ANSWERED_KEPT` and `pending_older`.
#[test]
fn interleaved_dials_from_two_peer_processes_keep_the_live_ones_keys() {
    for swap in [false, true] {
        let mut w = settled_pair(swap);
        w.restart(Side::B);
        w.connect(Side::B);
        w.tick(300); // the first new B retransmits: two copies on the wire
        w.restart(Side::B);
        w.connect(Side::B);
        // Old, new, old: the stale process's retransmission lands last.
        w.deliver_first(Side::A, HANDSHAKE_INIT);
        let live = w
            .net
            .iter()
            .rposition(|m| m.to == Side::A && m.kind == HANDSHAKE_INIT)
            .expect("the live B's dial");
        w.deliver_at(live);
        w.deliver_first(Side::A, HANDSHAKE_INIT);
        assert_both_ways(&mut w, &format!("swap {swap}"));
    }
}

/// **An idle responder adopts a stale `HandshakeInit`.** A new B process,
/// before it dials, receives a retransmission of A's dial — one A has already
/// completed with B's previous process. From idle the keys become B's live
/// session, which nothing will ever prove, and B never dials because it is
/// "established". Fixed by an unproven responder dialing after
/// `YIELD_PROOF_MS`.
#[test]
fn a_restarted_responder_that_adopts_a_stale_dial_redials() {
    for swap in [false, true] {
        let mut w = settled_pair(swap);
        w.restart(Side::A);
        w.connect(Side::A);
        w.tick(300); // A retransmits: two copies of its dial on the wire
        w.deliver_first(Side::B, HANDSHAKE_INIT);
        w.deliver_first(Side::A, HANDSHAKE_RESPONSE);
        w.restart(Side::B); // B restarts and has not dialed yet
        w.deliver_first(Side::B, HANDSHAKE_INIT); // the stale copy
        assert!(w.b.established(), "the stale dial is adopted from idle");
        assert_both_ways(&mut w, &format!("swap {swap}"));
    }
}

/// **The initiator's one keepalive is lost, and it has nothing to send.**
/// The responder keeps sealing under its old session until a transport
/// message proves the new keys (§12.6), and after a restart the old session
/// is keys only the initiator's previous process held. Fixed by
/// `KEEPALIVE_REPEATS`.
#[test]
fn a_lost_keepalive_is_repeated_until_the_new_keys_are_proven() {
    for swap in [false, true] {
        let mut w = settled_pair(swap);
        w.restart(Side::A);
        w.connect(Side::A);
        w.deliver_first(Side::B, HANDSHAKE_INIT);
        w.deliver_first(Side::A, HANDSHAKE_RESPONSE);
        w.drop_first(Side::B, TRANSPORT);
        assert_both_ways(&mut w, &format!("swap {swap}"));
    }
}

#[test]
fn random_simultaneous_opens_always_end_up_carrying_traffic() {
    explore(Scenario::FreshPair, 60);
}

#[test]
fn a_restarted_peer_always_ends_up_carrying_traffic() {
    explore(Scenario::RestartOne, 60);
}

#[test]
fn both_peers_restarting_in_turn_always_ends_up_carrying_traffic() {
    explore(Scenario::RestartBoth, 60);
}

#[test]
fn restarts_losses_and_rekeys_at_any_moment_always_end_up_carrying_traffic() {
    explore(Scenario::Chaos, 60);
}
