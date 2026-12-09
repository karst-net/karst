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

use karst_node::{Action, Session};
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
