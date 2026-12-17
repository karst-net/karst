// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! A peer's daemon process can restart without warning — GitHub issue #516
//! ("root cause 2")'s most recent data point: two consecutive CI failures of
//! `a_recipient_reaches_a_subnet_entirely_through_its_peers_gateway_forwarding`
//! on `main`, both showing node B (restarted mid-test to pick up a route
//! offer) sending traffic that fails AEAD at node A (never restarted) for the
//! test's entire bound, with every other readiness field already green. The
//! working hypothesis recorded in that issue was that `Engine::reconfigure`
//! applying a peer's *changed* `allowed_ips` might re-seed or replace an
//! already-established session's key material on the restarted side.
//!
//! Reading `bins/karstd/src/engine.rs`'s `build_roster` refutes that specific
//! mechanism directly: a kept peer's `Arc<PeerSlot>` — session included — is
//! `Arc::clone`d unchanged across a reconfiguration; nothing about a changed
//! `allowed_ips` ever touches `PeerSlot::session`, and the one thing that
//! does (`Session::rearm`) is gated on a changed `psk_epoch`, not on routing
//! fields. There is nothing left at the `Engine::reconfigure` level for a
//! test to catch, so this file tests the scenario the CI data actually
//! matches instead: one side's *process* restarts — a brand-new `Session`,
//! not a reconfigured one — while the other side's session for that peer is
//! never touched at all and still reports `established`.
//!
//! §12.6's own design (`Session::adopt_responder` placing freshly-derived
//! responder keys in `pending`, never overwriting a live `current`) and
//! `Inbound::open`'s current → previous → pending fallback exist for exactly
//! this case. If they work as documented, the restarted side's very first
//! post-handshake packet should decrypt immediately — not eventually, and
//! not only once a sustained rate of failures has been observed — which is
//! the assertion a bare CI status-field dump could never make on its own.

#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use karst_node::{Action, Session, YIELD_PROOF_MS};
use karst_noise::handshake::{PeerPublic, ResponderRandomness, StaticKeys};
use karst_proto::reassembly::{Accept, Config as ReasmConfig, Reassembler, SourceKey};
use karst_proto::split_datagram;

const PSK: [u8; 32] = [0x42; 32];
const SRC_A: SourceKey = [0x11; 18];
const SRC_B: SourceKey = [0x22; 18];

fn keys(seed: u8) -> Arc<StaticKeys> {
    Arc::new(StaticKeys::from_seed(&[seed; 64]))
}

fn peer_of(k: &StaticKeys) -> Arc<PeerPublic> {
    Arc::new(PeerPublic {
        kem_pk: k.kem_pk.clone(),
        psk: PSK,
    })
}

fn rrand(n: u8) -> ResponderRandomness {
    ResponderRandomness {
        encap_rand_e: [n ^ 0x0F; 32],
        encap_rand_s: [n ^ 0xF0; 32],
    }
}

/// Which node an action is happening to.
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

/// Two sessions wired symmetrically — either may initiate and either may
/// answer — which a restart needs: B comes back as a fresh initiator while A,
/// untouched, must still be able to answer it. Same shape as
/// `simultaneous.rs`'s `Both`, reused here because a restart is a simultaneous
/// open's closer cousin than a rekey is: both put a fresh handshake up
/// against a session the *other* side considers already settled.
struct Both {
    a: Session,
    b: Session,
    a_reasm: Reassembler,
    b_reasm: Reassembler,
    round: u8,
}

impl Both {
    fn new(ak: Arc<StaticKeys>, bk: Arc<StaticKeys>) -> Self {
        let (ap, bp) = (peer_of(&ak), peer_of(&bk));
        Self {
            a: Session::new(ak, bp, 7, 1),
            b: Session::new(bk, ap, 7, 2),
            a_reasm: Reassembler::new(ReasmConfig::default()),
            b_reasm: Reassembler::new(ReasmConfig::default()),
            round: 0,
        }
    }

    fn sends(actions: Vec<Action>) -> Vec<Vec<u8>> {
        actions
            .into_iter()
            .filter_map(|a| match a {
                Action::Send(d) => Some(d),
                _ => None,
            })
            .collect()
    }

    /// Hand `datagrams` to `side`, returning what it emits and what it
    /// decrypts. A `HandshakeInit` is answered here, same as
    /// `simultaneous.rs`'s `Both::feed`.
    fn feed(
        &mut self,
        side: Side,
        datagrams: Vec<Vec<u8>>,
        now: u64,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut out = Vec::new();
        let mut delivered = Vec::new();
        for d in datagrams {
            let Ok((hdr, payload)) = split_datagram(&d) else {
                continue;
            };
            let (reasm, from) = match side {
                Side::A => (&mut self.a_reasm, SRC_B),
                Side::B => (&mut self.b_reasm, SRC_A),
            };
            let Accept::Complete(msg) = reasm.push(from, true, &hdr, payload, now) else {
                continue;
            };
            let msg = msg.to_vec();
            let is_init = msg.first() == Some(&0x01);
            if is_init {
                self.round = self.round.wrapping_add(1);
            }
            let round = self.round;
            let session = match side {
                Side::A => &mut self.a,
                Side::B => &mut self.b,
            };
            let actions = if is_init {
                session.respond_to(&msg, &rrand(round), now)
            } else {
                session.deliver(&msg, now)
            };
            for a in actions {
                match a {
                    Action::Send(d) => out.push(d),
                    Action::Deliver(p) => delivered.push(p),
                    _ => {}
                }
            }
        }
        (out, delivered)
    }

    fn session(&mut self, side: Side) -> &mut Session {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    /// Send a payload one way and require it to arrive on *this* delivery —
    /// no retry loop, no second attempt. That is the whole point: the CI
    /// failures this file investigates are a sustained, not a transient,
    /// decrypt failure, so a test that let itself retry could not tell the
    /// two apart.
    fn assert_traffic(&mut self, from: Side, now: u64, what: &str) {
        let frags = self
            .session(from)
            .send(what.as_bytes(), now)
            .unwrap_or_else(|e| panic!("{from:?} could not send at {now} ms: {e:?}"));
        let (_, delivered) = self.feed(from.other(), frags, now);
        assert_eq!(
            delivered.len(),
            1,
            "{from:?} -> {:?} carried nothing at {now} ms ({what}); \
             the receiving side could not decrypt the very first packet",
            from.other()
        );
        assert_eq!(delivered[0].get(..what.len()), Some(what.as_bytes()));
    }
}

/// A dials, B answers — the ordinary direction before any restart.
fn establish(both: &mut Both, now: u64) {
    let init = Both::sends(both.a.connect(now, [0x5A; 32]));
    let (resp, _) = both.feed(Side::B, init, now);
    both.feed(Side::A, resp, now + 1);
    assert!(both.a.established(), "A must establish");
    assert!(both.b.established(), "B must establish");
}

/// **The scenario root cause 2's data actually matches.** B's process
/// restarts — a brand-new `Session`, same long-term keys, zero carried-over
/// runtime state — while A is never touched and still holds its old,
/// `established` session for B. Once new-B's own fresh handshake with A
/// completes, the very next data packet it sends must decrypt at A
/// immediately, both ways, with no window where it does not.
#[test]
fn a_restarted_peers_first_packet_decrypts_without_a_quiet_window() {
    let ak = keys(0xA1);
    let bk = keys(0xB1);
    let mut both = Both::new(Arc::clone(&ak), Arc::clone(&bk));
    establish(&mut both, 0);
    both.assert_traffic(Side::A, 100, "before the restart");
    both.assert_traffic(Side::B, 200, "before the restart");

    // B's process restarts. A's own `PeerSlot` for B is left exactly as
    // `Engine::reconfigure` would carry it across any config update that
    // still names B: completely untouched, still `Established`, still
    // holding the pre-restart session as `current`.
    both.b = Session::new(Arc::clone(&bk), peer_of(&ak), 7, 2);
    both.b_reasm = Reassembler::new(ReasmConfig::default());
    assert!(
        !both.b.established(),
        "the replacement session must start from scratch, or this is not testing a restart"
    );

    let init = Both::sends(both.session(Side::B).connect(300, [0xB2; 32]));
    assert!(!init.is_empty(), "the restarted side must dial fresh");
    let (resp, _) = both.feed(Side::A, init, 300);
    assert!(
        !resp.is_empty(),
        "A must still answer a fresh HandshakeInit from a peer it already has an established session with"
    );
    both.feed(Side::B, resp, 310);
    assert!(
        both.b.established(),
        "B must complete its own fresh handshake"
    );

    // The assertion a bare status-field dump from a failing CI run could
    // never make: not "it eventually recovers," but that there is no window
    // at all where it does not work.
    both.assert_traffic(Side::B, 320, "B's first packet after restarting");
    both.assert_traffic(Side::A, 330, "A's first reply after B's restart");
}

/// One node's session plus the reassembler its UDP reader would own.
struct Node {
    s: Session,
    reasm: Reassembler,
}

impl Node {
    fn new(me: &Arc<StaticKeys>, peer: &StaticKeys, index: u32) -> Self {
        Self {
            s: Session::new(Arc::clone(me), peer_of(peer), 7, index),
            reasm: Reassembler::new(ReasmConfig::default()),
        }
    }

    /// Deliver `datagrams` from `from`, answering any `HandshakeInit` with
    /// `rand`. Returns what this node emits and what it decrypted.
    fn feed(
        &mut self,
        from: SourceKey,
        datagrams: &[Vec<u8>],
        now: u64,
        rand: u8,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut out, mut delivered) = (Vec::new(), Vec::new());
        for d in datagrams {
            let Ok((hdr, payload)) = split_datagram(d) else {
                continue;
            };
            let Accept::Complete(msg) = self.reasm.push(from, true, &hdr, payload, now) else {
                continue;
            };
            let msg = msg.to_vec();
            let actions = if msg.first() == Some(&0x01) {
                self.s.respond_to(&msg, &rrand(rand), now)
            } else {
                self.s.deliver(&msg, now)
            };
            for a in actions {
                match a {
                    Action::Send(d) => out.push(d),
                    Action::Deliver(p) => delivered.push(p),
                    _ => {}
                }
            }
        }
        (out, delivered)
    }
}

/// GitHub issue #516, reproduced from the engine-level explorer
/// (`bins/karstd/tests/restart_race.rs`, seed 49) and scripted exactly.
///
/// A restarts and dials; old B answers, and A completes with old B's keys.
/// Then B restarts — and a stale copy of A's `HandshakeInit` reaches the
/// *new* B process, which answers it with fresh keys A never sees (A has no
/// handshake outstanding and drops the response). New B's own handshake,
/// which A did answer, then collides with that responder session in
/// §13.12's tie-break, and new B loses.
///
/// Before the fix, new B discarded its own handshake — the one key set A
/// provably held — and sealed everything under keys A never derived: both
/// ends `established`, every packet failing AEAD at A until A's 120 s rekey.
/// That is CI's signature exactly. Now new B keeps its own keys aside and,
/// with nothing authenticated under the kept session by `YIELD_PROOF_MS`,
/// switches to them and says so with a keepalive.
#[test]
fn a_tie_break_loser_whose_kept_session_never_proves_itself_falls_back_to_its_own_keys() {
    // New B must be the one that *loses* the tie-break, which compares static
    // KEM keys: give A whichever of the two keys compares higher.
    let (k1, k2) = (keys(0xA1), keys(0xB1));
    let (ak, bk) = if k1.kem_pk.to_bytes() > k2.kem_pk.to_bytes() {
        (k1, k2)
    } else {
        (k2, k1)
    };

    // Before t = 1000: a previous A process and old B share a proven session.
    let mut a_prev = Node::new(&ak, &bk, 1);
    let mut b_old = Node::new(&bk, &ak, 2);
    let init = Both::sends(a_prev.s.connect(0, [0x01; 32]));
    let (resp, _) = b_old.feed(SRC_A, &init, 1, 1);
    a_prev.feed(SRC_B, &resp, 2, 0);
    let hi = a_prev.s.send(b"hi", 3).unwrap();
    assert_eq!(b_old.feed(SRC_A, &hi, 4, 0).1.len(), 1);

    // A restarts and dials. Old B answers; A completes with old B's keys.
    let mut a = Node::new(&ak, &bk, 1);
    let init_a = Both::sends(a.s.connect(1_000, [0x02; 32]));
    let (resp_old, _) = b_old.feed(SRC_A, &init_a, 1_001, 2);
    a.feed(SRC_B, &resp_old, 1_002, 0);
    assert!(a.s.established() && a.s.initiated());

    // B restarts and dials A.
    let mut b = Node::new(&bk, &ak, 2);
    let init_b = Both::sends(b.s.connect(2_000, [0x03; 32]));

    // A stale copy of A's HandshakeInit reaches the new B process first.
    let (resp_new, _) = b.feed(SRC_A, &init_a, 2_001, 3);
    assert!(b.s.established(), "new B adopts the responder session");
    let (nothing, _) = a.feed(SRC_B, &resp_new, 2_002, 0);
    assert!(
        nothing.is_empty(),
        "A has no handshake outstanding: dropped"
    );

    // A answers new B's own handshake; new B completes it and loses the
    // tie-break.
    let (resp_b, _) = a.feed(SRC_B, &init_b, 2_003, 4);
    b.feed(SRC_A, &resp_b, 2_004, 0);
    assert!(
        !b.s.initiated(),
        "new B lost the tie-break and kept the responder session"
    );

    // Inside the yield window B still seals under the kept session, which A
    // never derived — exactly the CI symptom, but now bounded.
    let early = b.s.send(&packet(b"syn"), 2_100).unwrap();
    assert!(
        a.feed(SRC_B, &early, 2_101, 0).1.is_empty(),
        "A cannot read the kept session; if this ever passes, the scenario no longer reproduces"
    );
    assert!(
        Both::sends(b.s.poll(2_004 + YIELD_PROOF_MS - 1, [0x04; 32])).is_empty(),
        "no fallback before the deadline"
    );

    // At the deadline new B falls back to its own keys and sends a keepalive.
    let keepalive = Both::sends(b.s.poll(2_004 + YIELD_PROOF_MS, [0x05; 32]));
    assert_eq!(
        keepalive.len(),
        1,
        "the fallback announces itself with a keepalive"
    );
    assert!(
        b.s.initiated(),
        "new B now seals under its own handshake's keys"
    );
    let (_, delivered) = a.feed(SRC_B, &keepalive, 4_010, 0);
    assert!(delivered.is_empty(), "a keepalive delivers nothing");

    // Both directions now work, on the first try.
    let t = 4_100;
    let syn = b.s.send(&packet(b"syn"), t).unwrap();
    assert_eq!(
        a.feed(SRC_B, &syn, t, 0).1.len(),
        1,
        "A decrypts new B's traffic"
    );
    let ack = a.s.send(&packet(b"ack"), t + 1).unwrap();
    assert_eq!(
        b.feed(SRC_A, &ack, t + 1, 0).1.len(),
        1,
        "new B decrypts A's reply"
    );
}

/// The ordinary simultaneous open must not trip the #516 fallback: the
/// winner's post-handshake keepalive proves the loser's kept session long
/// before `YIELD_PROOF_MS`, so the loser stays the responder — §13.12's
/// convergence on one session, unchanged.
#[test]
fn an_ordinary_simultaneous_open_proves_the_kept_session_and_never_falls_back() {
    let (k1, k2) = (keys(0xA1), keys(0xB1));
    let (ak, bk) = if k1.kem_pk.to_bytes() > k2.kem_pk.to_bytes() {
        (k1, k2)
    } else {
        (k2, k1)
    };
    let mut a = Node::new(&ak, &bk, 1);
    let mut b = Node::new(&bk, &ak, 2);

    // Both dial at once; each answers the other.
    let init_a = Both::sends(a.s.connect(0, [0x11; 32]));
    let init_b = Both::sends(b.s.connect(0, [0x12; 32]));
    let (resp_to_a, _) = b.feed(SRC_A, &init_a, 1, 1);
    let (resp_to_b, _) = a.feed(SRC_B, &init_b, 1, 2);

    // A (the winner) completes and sends its keepalive; B completes and loses.
    let (a_keepalive, _) = a.feed(SRC_B, &resp_to_a, 2, 0);
    b.feed(SRC_A, &resp_to_b, 2, 0);
    assert!(a.s.initiated() && !b.s.initiated());
    assert_eq!(
        a_keepalive.len(),
        1,
        "the winner sends a keepalive on completing"
    );
    b.feed(SRC_A, &a_keepalive, 3, 0);

    // Well past the deadline, B has not switched: its kept session was proven.
    assert_eq!(
        Both::sends(b.s.poll(2 + YIELD_PROOF_MS * 2, [0x13; 32])),
        [] as [std::vec::Vec<u8>; 0]
    );
    assert!(
        !b.s.initiated(),
        "a proven responder session is kept, per §13.12"
    );
    let now = 10_000;
    let from_b = b.s.send(&packet(b"x"), now).unwrap();
    assert_eq!(a.feed(SRC_B, &from_b, now, 0).1.len(), 1);
    let from_a = a.s.send(&packet(b"y"), now).unwrap();
    assert_eq!(b.feed(SRC_A, &from_a, now, 0).1.len(), 1);
}

/// A non-empty payload, so it is never mistaken for a keepalive.
fn packet(body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45; 20];
    p.extend_from_slice(body);
    p
}
