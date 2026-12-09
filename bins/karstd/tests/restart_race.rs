// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! GitHub issue #516: a peer restarted shortly after the other side restarted
//! must still end up in key agreement with it.
//!
//! A seeded, deterministic event simulation over two real [`Engine`]s per
//! side, with sockets replaced by a delayed, lossy hand-off. It models the
//! `aquifer.rs` sequence that flakes in CI: node A restarts, and a few seconds
//! later node B restarts, while A's own first handshake may still be in
//! flight. A datagram addressed to B's port is delivered to whichever B
//! process owns that port *when it arrives*, which is what a real restart
//! does to packets in flight.
//!
//! The assertion is the e2e row's: once B is back, a packet B sends to A must
//! decrypt at A within the row's bound.

#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use karst_crypto::kem::{keypair_from_seed, KemKind};
use karst_noise::handshake::ResponderRandomness;
use karst_proto::reassembly::{Config as ReasmConfig, Reassembler};
use karstd::config::{encode_hex, Config};
use karstd::engine::{Engine, Output};

const A_ADDR: &str = "127.0.0.1:51831";
const B_ADDR: &str = "127.0.0.1:51832";

/// xorshift64*: deterministic, dependency-free, plenty for scheduling.
struct Rng(Cell<u64>);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(Cell::new(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1))
    }
    fn next(&self) -> u64 {
        let mut x = self.0.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes32(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
    fn responder(&self) -> ResponderRandomness {
        ResponderRandomness {
            encap_rand_e: self.bytes32(),
            encap_rand_s: self.bytes32(),
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("karst-race-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write600(path: &Path, contents: &str) {
    std::fs::write(path, contents).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
}

/// Both sides know each other's endpoint, so both dial — as in the e2e row.
fn config_for(me: u8, peer: u8, my_octet: u8, listen: &str, peer_endpoint: &str) -> Arc<Config> {
    let dir = Scratch::new(&format!("{me:02x}"));
    let key = dir.0.join("node.key");
    write600(&key, &encode_hex(&[me; 64]));
    let (_, kem_pk) = keypair_from_seed(KemKind::MlKem1024, &[peer; 64]);
    let kem = encode_hex(&kem_pk.to_bytes());
    let peer_octet = 3 - my_octet;
    let toml = format!(
        r#"
[node]
listen = "{listen}"
interface = "karst0"
addresses = ["10.77.0.{my_octet}/24"]
private_key_file = "node.key"
psk_epoch = 3

[[peer]]
name = "other"
kem_public_key = "{kem}"
endpoint = "{peer_endpoint}"
allowed_ips = ["10.77.0.{peer_octet}/32"]
"#
    );
    let path = dir.0.join("karstd.toml");
    write600(&path, &toml);
    Arc::new(Config::load(&path).expect("config must load"))
}

fn packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    let total = u16::try_from(20 + payload.len()).expect("small");
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p.extend_from_slice(payload);
    p
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    A,
    B,
}

/// One node's process: its engine and its UDP reader's reassembler.
struct Proc {
    engine: Engine,
    reasm: Reassembler,
}

impl Proc {
    fn new(config: &Arc<Config>) -> Self {
        Self {
            engine: Engine::new(config),
            reasm: Reassembler::new(ReasmConfig::default()),
        }
    }
}

/// Messages on the wire: `(arrives_at, sequence)` -> `(to, fragments, label)`.
type InFlight = BTreeMap<(u64, u64), (Side, Vec<Vec<u8>>, String)>;

/// What one simulated run concluded.
#[derive(Debug)]
struct Outcome {
    delivered_at_a: usize,
    /// Milliseconds from B's restart to A's first delivered packet from it.
    recovered_after: Option<u64>,
    a_decrypt_failures: u64,
    /// New B answered a `HandshakeInit` from A.
    new_b_answered_a_init: bool,
    /// Old B's answer to A's init reached A after B restarted.
    old_b_answer_arrived_late: bool,
    trace: Vec<String>,
}

/// Run one schedule. `b_restart_at` is when old B dies and new B starts,
/// measured from A's restart at t = 0.
#[allow(clippy::too_many_lines)] // one linear event loop: setup, restart, deliver, poll, probe
fn run(seed: u64, b_restart_at: u64, keys: (u8, u8)) -> Outcome {
    let rng = Rng::new(seed);
    let a_cfg = config_for(keys.0, keys.1, 1, A_ADDR, B_ADDR);
    let b_cfg = config_for(keys.1, keys.0, 2, B_ADDR, A_ADDR);
    let a_addr: SocketAddr = A_ADDR.parse().unwrap();
    let b_addr: SocketAddr = B_ADDR.parse().unwrap();
    let mut trace = Vec::new();

    // Before t = 0: a previous A process and old B share a working session.
    let mut b = Proc::new(&b_cfg);
    {
        let mut a_prev = Proc::new(&a_cfg);
        let init = a_prev.engine.connect_all(0, || rng.bytes32());
        let mut resp = Output::default();
        for (d, _) in init.datagrams {
            resp.datagrams.extend(
                b.engine
                    .inbound(&mut b.reasm, &d, a_addr, 1, &rng.responder())
                    .datagrams,
            );
        }
        for (d, _) in resp.datagrams {
            a_prev
                .engine
                .inbound(&mut a_prev.reasm, &d, b_addr, 2, &rng.responder());
        }
        assert!(a_prev.engine.established(0) && b.engine.established(0));
        // One packet each way, so both ends have promoted that session.
        for (d, _) in a_prev
            .engine
            .outbound(&packet([10, 77, 0, 1], [10, 77, 0, 2], b"hi"), 3)
            .datagrams
        {
            b.engine
                .inbound(&mut b.reasm, &d, a_addr, 4, &rng.responder());
        }
    }

    // t = 0: A restarts. `base` keeps every timestamp positive and far from
    // the pre-restart session's own clock.
    let base = 10_000u64;
    let mut a = Proc::new(&a_cfg);
    let mut b_is_new = false;

    let mut inflight: InFlight = BTreeMap::new();
    let mut seq = 0u64;
    let mut send = |inflight: &mut InFlight,
                    now: u64,
                    to: Side,
                    out: Output,
                    label: &str,
                    trace: &mut Vec<String>| {
        if out.datagrams.is_empty() {
            return;
        }
        let frags: Vec<Vec<u8>> = out.datagrams.into_iter().map(|(d, _)| d).collect();
        // Mostly LAN-fast, sometimes a CI-runner stall, occasionally lost.
        let roll = rng.below(100);
        if roll < 4 {
            trace.push(format!("{now:>6} {label} -> {to:?} LOST"));
            return;
        }
        let delay = if roll < 15 {
            200 + rng.below(1_500)
        } else {
            1 + rng.below(30)
        };
        seq += 1;
        let kind = match frags
            .first()
            .and_then(|f| karst_proto::split_datagram(f).ok())
        {
            Some((_, p)) => format!("{:#04x}", p.first().copied().unwrap_or(0)),
            None => "?".into(),
        };
        trace.push(format!(
            "{now:>6} {label} -> {to:?} type {kind} arrives +{delay}"
        ));
        inflight.insert((now + delay, seq), (to, frags, label.to_string()));
    };

    let out = a.engine.connect_all(base, || rng.bytes32());
    send(&mut inflight, 0, Side::B, out, "A.connect", &mut trace);

    let end = b_restart_at + 15_000;
    let mut delivered_at_a = 0usize;
    let mut recovered_after = None;
    let mut new_b_answered_a_init = false;
    let mut old_b_answer_arrived_late = false;
    let mut next_syn = b_restart_at + 500;
    let mut t = 0u64;
    while t <= end {
        // Old B dies and new B binds the same port.
        if !b_is_new && t >= b_restart_at {
            b = Proc::new(&b_cfg);
            b_is_new = true;
            trace.push(format!("{t:>6} B RESTARTS"));
            let out = b.engine.connect_all(base + t, || rng.bytes32());
            send(&mut inflight, t, Side::A, out, "B'.connect", &mut trace);
        }

        // Deliver everything due by now, in arrival order.
        while let Some((&(at, s), _)) = inflight.iter().next() {
            if at > t {
                break;
            }
            let (to, frags, label) = inflight.remove(&(at, s)).unwrap();
            let is_init = frags
                .first()
                .and_then(|f| karst_proto::split_datagram(f).ok())
                .is_some_and(|(_, p)| p.first() == Some(&0x01));
            if to == Side::B && b_is_new && is_init {
                new_b_answered_a_init = true;
            }
            if to == Side::A && b_is_new && label.starts_with("Bold.reply-to-A") {
                old_b_answer_arrived_late = true;
            }
            let (proc_, from, me) = match to {
                Side::A => (&mut a, b_addr, "A"),
                Side::B => (&mut b, a_addr, if b_is_new { "B'" } else { "Bold" }),
            };
            let mut reply = Output::default();
            for f in frags {
                let o =
                    proc_
                        .engine
                        .inbound(&mut proc_.reasm, &f, from, base + t, &rng.responder());
                reply.datagrams.extend(o.datagrams);
                if to == Side::A && b_is_new {
                    delivered_at_a += o.packets.len();
                }
            }
            let back = if to == Side::A { Side::B } else { Side::A };
            send(
                &mut inflight,
                t,
                back,
                reply,
                &format!("{me}.reply-to-{label}"),
                &mut trace,
            );
        }

        // Timers, every 50 ms on each side.
        if t.is_multiple_of(50) {
            let out = a.engine.poll(base + t, || rng.bytes32());
            send(&mut inflight, t, Side::B, out, "A.poll", &mut trace);
            let name = if b_is_new { "B'.poll" } else { "Bold.poll" };
            let out = b.engine.poll(base + t, || rng.bytes32());
            send(&mut inflight, t, Side::A, out, name, &mut trace);
        }

        // New B keeps trying to open a connection to A, like the e2e probe.
        if b_is_new && t >= next_syn {
            next_syn = t + 500;
            let out = b
                .engine
                .outbound(&packet([10, 77, 0, 2], [10, 77, 0, 1], b"syn"), base + t);
            send(&mut inflight, t, Side::A, out, "B'.data", &mut trace);
        }
        if delivered_at_a > 0 {
            recovered_after = Some(t - b_restart_at);
            break;
        }
        t += 5;
    }

    Outcome {
        delivered_at_a,
        recovered_after,
        a_decrypt_failures: a.engine.stats().decrypt_failures,
        new_b_answered_a_init,
        old_b_answer_arrived_late,
        trace,
    }
}

/// Sweep B's restart time across A's first-handshake window and beyond.
#[test]
fn a_peer_restarted_during_the_other_sides_first_handshake_still_converges() {
    let seeds: u64 = std::env::var("RESTART_RACE_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let mut failures = Vec::new();
    let (mut reached_new, mut reached_both) = (0u64, 0u64);
    let mut slowest = 0u64;
    for seed in 0..seeds {
        let rng = Rng::new(seed ^ 0xDEAD_BEEF);
        let b_restart_at = 1 + rng.below(3_000);
        // Both key assignments, so both sides of §13.12's tie-break — which
        // compares static KEM keys — get to be the one that loses it.
        let keys = if seed % 2 == 0 {
            (0xA1, 0xB1)
        } else {
            (0xB1, 0xA1)
        };
        let outcome = run(seed, b_restart_at, keys);
        reached_new += u64::from(outcome.new_b_answered_a_init);
        slowest = slowest.max(outcome.recovered_after.unwrap_or(0));
        reached_both +=
            u64::from(outcome.new_b_answered_a_init && outcome.old_b_answer_arrived_late);
        if outcome.delivered_at_a == 0 {
            failures.push((seed, b_restart_at, outcome));
        }
    }
    eprintln!(
        "{seeds} schedules: new B answered A's init in {reached_new}; \
         that and old B's answer landing late in {reached_both}; \
         slowest recovery {slowest} ms after B's restart"
    );
    if let Some((seed, at, outcome)) = failures.first() {
        panic!(
            "{} of {seeds} schedules never delivered new B's traffic at A \
             (first: seed {seed}, B restarted at +{at} ms, A decrypt_failures {}).\n\
             Trace:\n{}",
            failures.len(),
            outcome.a_decrypt_failures,
            outcome.trace.join("\n")
        );
    }
}
