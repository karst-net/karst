// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Two engines, one virtual link.
//!
//! Drives both nodes' [`Engine`]s against each other with the sockets replaced
//! by a direct hand-off, so the whole datapath — routing, handshake, encryption,
//! reassembly, the source check — is exercised without needing `CAP_NET_ADMIN`.
//! The privileged half, where real IP packets cross real interfaces, is in
//! `tests/two_nodes.rs`.

#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use karst_control_client::transport::pb;
use karst_crypto::kem::{keypair_from_seed, KemKind};
use karst_noise::handshake::ResponderRandomness;
use karst_proto::reassembly::{Config as ReasmConfig, Reassembler};
use karstd::config::{encode_hex, Config};
use karstd::engine::{Engine, Output};
use karstd::filter::PacketFilter;

const A_ADDR: &str = "127.0.0.1:51821";
const B_ADDR: &str = "127.0.0.1:51822";

fn rand() -> ResponderRandomness {
    ResponderRandomness {
        encap_rand_e: [0xF2; 32],
        encap_rand_s: [0xF3; 32],
    }
}
fn seed() -> [u8; 32] {
    [0x5A; 32]
}

/// A temporary directory that removes itself.
///
/// Fixtures here used to create one per process and never remove it, which
/// accumulated thousands of directories in `/tmp` across repeated runs.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("karst-scratch-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write600(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, contents).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// Public keys for the node whose private seed is `n` repeated.
fn public_of(n: u8) -> String {
    let (_, kem_pk) = keypair_from_seed(KemKind::MlKem1024, &[n; 64]);

    encode_hex(&kem_pk.to_bytes())
}

/// A private key file: 64 bytes of ML-KEM-1024 seed, all `n`.
fn private_of(n: u8) -> String {
    let seed = [n; 64];

    encode_hex(&seed)
}

/// Write a config for one node of a two-node network.
fn config_for(tag: &str, me: u8, peer: u8, listen: &str, peer_endpoint: Option<&str>) -> Config {
    let dir = Scratch::new(tag);
    let key = dir.join("node.key");
    write600(&key, &private_of(me));

    let kem = public_of(peer);
    let endpoint = peer_endpoint.map_or_else(String::new, |e| format!("endpoint = \"{e}\"\n"));
    let my_octet = if me == 0xA1 { 1 } else { 2 };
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
{endpoint}allowed_ips = ["10.77.0.{peer_octet}/32"]
"#
    );
    let path = dir.join("karstd.toml");
    write600(&path, &toml);
    Config::load(&path).expect("config must load")
}

/// A roster with two peers, for testing that they do not contend.
fn config_for_two_peers(tag: &str) -> Config {
    let dir = Scratch::new(tag);
    let key = dir.join("node.key");
    write600(&key, &private_of(0xA1));

    let kem1 = public_of(0xB1);
    let kem2 = public_of(0xC1);
    let toml = format!(
        r#"
[node]
listen = "{A_ADDR}"
interface = "karst0"
addresses = ["10.77.0.1/24"]
private_key_file = "node.key"

[[peer]]
name = "one"
kem_public_key = "{kem1}"
endpoint = "{B_ADDR}"
allowed_ips = ["10.77.0.2/32"]

[[peer]]
name = "two"
kem_public_key = "{kem2}"
endpoint = "127.0.0.1:51823"
allowed_ips = ["10.77.0.3/32"]
"#
    );
    let path = dir.join("karstd.toml");
    write600(&path, &toml);
    Config::load(&path).expect("config must load")
}

/// A minimal IPv4 packet with a correct total-length field.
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

/// Hand every datagram in `out` to the other engine, returning what it emits.
///
/// `reasm` stands in for the reassembler a real UDP-reader thread would own —
/// see `Engine`'s doc comment on why it is no longer the engine's own state.
/// Each simulated node keeps exactly one across a test, reused across every
/// `deliver` call addressed to it, the same way one thread would.
fn deliver(
    to: &Engine,
    reasm: &mut Reassembler,
    from_addr: SocketAddr,
    out: Output,
    now: u64,
) -> Output {
    let mut result = Output::default();
    for (datagram, _) in out.datagrams {
        let o = to.inbound(reasm, &datagram, from_addr, now, &rand());
        result.datagrams.extend(o.datagrams);
        result.packets.extend(o.packets);
    }
    result
}

/// Run the handshake to completion in both directions.
fn establish(a: &Engine, reasm_a: &mut Reassembler, b: &Engine, reasm_b: &mut Reassembler) {
    let a_addr: SocketAddr = A_ADDR.parse().unwrap();
    let b_addr: SocketAddr = B_ADDR.parse().unwrap();

    // A initiates; B answers; A completes.
    let msg1 = a.connect_all(0, seed);
    assert_eq!(msg1.datagrams.len(), 3, "HandshakeInit is three fragments");
    let msg2 = deliver(b, reasm_b, a_addr, msg1, 1);
    assert_eq!(
        msg2.datagrams.len(),
        3,
        "HandshakeResponse is three fragments"
    );
    // Completing as initiator sends exactly one keepalive (#516), which
    // confirms the responder's keys and delivers nothing to its host.
    let keepalive = deliver(a, reasm_a, b_addr, msg2, 2);
    assert_eq!(
        keepalive.datagrams.len(),
        1,
        "the initiator confirms with one keepalive"
    );
    let quiet = deliver(b, reasm_b, a_addr, keepalive, 3);
    assert!(quiet.datagrams.is_empty() && quiet.packets.is_empty());
}

#[test]
fn two_nodes_complete_a_handshake_and_carry_a_packet() {
    let a_cfg = config_for("a1", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b1", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());

    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert!(a.established(0), "initiator must be established");
    assert!(b.established(0), "responder must be established");

    // B learned where A is from the handshake, so it can reply unprompted.
    assert_eq!(b.endpoint(0), Some(A_ADDR.parse().unwrap()));

    // A packet from the host, routed to B by its destination address.
    let p = packet([10, 77, 0, 1], [10, 77, 0, 2], b"hello karst");
    let out = a.outbound(&p, 3);
    assert!(!out.datagrams.is_empty(), "a routable packet must be sent");

    let delivered = deliver(&b, &mut reasm_b, A_ADDR.parse().unwrap(), out, 4);
    assert_eq!(delivered.packets.len(), 1, "one packet must reach the host");
    assert_eq!(
        delivered.packets[0], p,
        "the packet must arrive byte-identical, with §8's padding trimmed"
    );
    assert_eq!(b.stats().rx_packets, 1);
}

/// Both directions, because the responder's send path uses a different MAC key
/// from the initiator's (§13.7) and a one-way test would not notice.
#[test]
fn traffic_flows_in_both_directions() {
    let a_cfg = config_for("a2", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b2", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    let to_b = packet([10, 77, 0, 1], [10, 77, 0, 2], b"ping");
    let got = deliver(
        &b,
        &mut reasm_b,
        A_ADDR.parse().unwrap(),
        a.outbound(&to_b, 3),
        4,
    );
    assert_eq!(got.packets.len(), 1);

    let to_a = packet([10, 77, 0, 2], [10, 77, 0, 1], b"pong");
    let got = deliver(
        &a,
        &mut reasm_a,
        B_ADDR.parse().unwrap(),
        b.outbound(&to_a, 5),
        6,
    );
    assert_eq!(
        got.packets.len(),
        1,
        "the responder's fragments must verify"
    );
    assert_eq!(got.packets[0], to_a);
}

/// A full-MTU packet is the case §13.6 exists for: 1280 bytes in, one
/// unfragmented datagram out, 1280 bytes at the far end.
#[test]
fn a_full_mtu_packet_crosses_in_a_single_datagram() {
    let a_cfg = config_for("a3", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b3", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    let p = packet([10, 77, 0, 1], [10, 77, 0, 2], &vec![0x5A; 1260]);
    assert_eq!(p.len(), 1280, "the tunnel MTU");

    let out = a.outbound(&p, 3);
    assert_eq!(out.datagrams.len(), 1, "spec §8 — never fragmented");
    assert_eq!(
        out.datagrams[0].0.len(),
        karst_proto::consts::TRANSPORT_DATAGRAM_MAX,
        "spec §13.6"
    );

    let got = deliver(&b, &mut reasm_b, A_ADDR.parse().unwrap(), out, 4);
    assert_eq!(got.packets.len(), 1);
    assert_eq!(got.packets[0].len(), 1280, "padding must be trimmed");
    assert_eq!(got.packets[0], p);
}

/// **Cryptokey routing, inbound.** An authenticated peer that claims a source
/// address it does not own must be dropped. Without this, any peer on the
/// roster can impersonate any other.
#[test]
fn a_peer_cannot_send_from_an_address_it_does_not_own() {
    let a_cfg = config_for("a4", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b4", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    // B is entitled to 10.77.0.2 only. It sends a packet claiming to be A.
    let spoofed = packet([10, 77, 0, 1], [10, 77, 0, 1], b"i am you");
    // Route it deliberately: `outbound` would refuse on the destination, so the
    // packet is sealed directly to model a malicious peer rather than a bug.
    let legit = packet([10, 77, 0, 2], [10, 77, 0, 1], b"honest");
    let out = b.outbound(&legit, 5);
    assert!(!out.datagrams.is_empty(), "the honest packet must be sent");
    let got = deliver(&a, &mut reasm_a, B_ADDR.parse().unwrap(), out, 6);
    assert_eq!(got.packets.len(), 1, "an honest packet is delivered");

    // Now the spoof, through the same session.
    let out = b.outbound(&spoofed, 7);
    let before = a.stats().source_violations;
    let got = deliver(&a, &mut reasm_a, B_ADDR.parse().unwrap(), out, 8);
    assert!(
        got.packets.is_empty(),
        "a peer must not be able to claim another peer's source address"
    );
    assert_eq!(
        a.stats().source_violations,
        before + 1,
        "and the drop must be counted, not silent"
    );
}

/// A packet no peer owns has nowhere to go. Dropping it is right; dropping it
/// without counting turns a configuration mistake into a mystery.
#[test]
fn an_unroutable_packet_is_dropped_and_counted() {
    let cfg = config_for("a5", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let a = Engine::new(&Arc::new(cfg));

    let p = packet([10, 77, 0, 1], [192, 168, 1, 1], b"nowhere");
    let out = a.outbound(&p, 0);
    assert_eq!(
        out.datagrams,
        [] as [(std::vec::Vec<u8>, karstd::engine::Via); 0]
    );
    assert_eq!(a.stats().unroutable, 1);

    let out = a.outbound(&[0xFF; 40], 0);
    assert!(out.datagrams.is_empty(), "garbage is not a packet");
    assert_eq!(a.stats().unroutable, 2);
}

/// The fragment MAC discards a flood before any state is allocated (§9.2), and
/// with §13.7's keying it does so with one key regardless of sender.
#[test]
fn forged_datagrams_are_discarded_by_the_fragment_mac() {
    let cfg = config_for("a6", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let a = Engine::new(&Arc::new(cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let from: SocketAddr = B_ADDR.parse().unwrap();

    for i in 0..64u8 {
        let mut junk = vec![i; 300];
        junk[4] = 0; // idx 0, count 1
        let out = a.inbound(&mut reasm_a, &junk, from, 0, &rand());
        assert!(out.datagrams.is_empty() && out.packets.is_empty());
    }
    assert_eq!(
        a.stats().mac_failures,
        64,
        "every forgery must be rejected at the MAC, before reassembly"
    );
}

/// A peer with no configured endpoint is not contacted — there is nowhere to
/// send — but must still be able to contact us. That is the arrangement for a
/// node behind NAT.
#[test]
fn a_peer_without_an_endpoint_is_not_contacted_but_can_still_connect() {
    let a_cfg = config_for("a7", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b7", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());

    assert!(
        b.connect_all(0, seed).datagrams.is_empty(),
        "B has no endpoint for A, so it must not try"
    );
    assert_eq!(b.endpoint(0), None);

    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert!(b.established(0));
    assert_eq!(
        b.endpoint(0),
        Some(A_ADDR.parse().unwrap()),
        "the endpoint must be learned from the handshake"
    );
}

/// A retransmitted `HandshakeInit` must be answered again: the responder holds
/// no state until a transport message authenticates (§12.6), so refusing the
/// retry would strand an initiator whose first response was lost.
#[test]
fn a_retransmitted_handshake_is_answered_again() {
    let a_cfg = config_for("a8", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b8", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    let a_addr: SocketAddr = A_ADDR.parse().unwrap();

    let msg1 = a.connect_all(0, seed);
    let first: Vec<Vec<u8>> = msg1.datagrams.iter().map(|(d, _)| d.clone()).collect();
    let r1 = deliver(&b, &mut reasm_b, a_addr, msg1, 1);
    assert_eq!(r1.datagrams.len(), 3);

    let mut r2 = Output::default();
    for d in &first {
        let o = b.inbound(&mut reasm_b, d, a_addr, 2, &rand());
        r2.datagrams.extend(o.datagrams);
    }
    assert_eq!(
        r2.datagrams.len(),
        3,
        "the responder must answer a retransmission rather than ignore it"
    );
}

/// Transport data from an address other than the one recorded for its sender
/// is still that sender's: the message names its session (`receiver_index`)
/// and the AEAD proves it — GitHub issue #667.
///
/// A peer's packets need not leave from the address the other end recorded:
/// a docker bridge, a second interface, a NAT whose mapping depends on the
/// destination. Attributing by address alone dropped every one of them,
/// uncounted, while both ends reported `established`.
#[test]
fn transport_from_an_unrecorded_address_is_delivered_and_roams_the_endpoint() {
    let a_cfg = config_for("a10", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b10", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert_eq!(b.endpoint(0), Some(A_ADDR.parse().unwrap()));

    let a_other: SocketAddr = "127.0.0.1:51830".parse().unwrap();
    let p = packet([10, 77, 0, 1], [10, 77, 0, 2], b"from a second path");
    let delivered = deliver(&b, &mut reasm_b, a_other, a.outbound(&p, 4), 5);
    assert_eq!(
        delivered.packets,
        vec![p],
        "an authenticated message must be delivered whatever its source"
    );
    assert_eq!(
        b.endpoint(0),
        Some(a_other),
        "an authenticated message from a new address moves the endpoint"
    );
    assert_eq!(b.stats().rx_dropped_unknown_source, 0);
}

/// A node whose only peer is the two-peer roster's A — `config_for_two_peers`'s
/// peer "two", its seed `0xC1` — so the two ends hold each other in
/// **different** slots: C holds A in slot 1, A holds C in slot 2.
fn config_for_spoke(tag: &str) -> Config {
    let dir = Scratch::new(tag);
    let key = dir.join("node.key");
    write600(&key, &private_of(0xC1));
    let kem = public_of(0xA1);
    let toml = format!(
        r#"
[node]
listen = "127.0.0.1:51823"
interface = "karst0"
addresses = ["10.77.0.3/24"]
private_key_file = "node.key"

[[peer]]
name = "hub"
kem_public_key = "{kem}"
endpoint = "{A_ADDR}"
allowed_ips = ["10.77.0.1/32"]
"#
    );
    let path = dir.join("karstd.toml");
    write600(&path, &toml);
    Config::load(&path).expect("config must load")
}

/// **`receiver_index` names the receiver's slot, not the sender's** — GitHub
/// issue #674.
///
/// #669 attributes transport data from an unrecorded address by its
/// `receiver_index`. Each end used to write its *own* slot for the peer
/// there, so attribution worked only where both ends used the same slot —
/// every two-node test, which is why the tests above passed. Here they
/// differ: C holds the hub in slot 1, the hub holds C in slot 2 and B in
/// slot 1. Before the fix C's packets named slot 1 and were tried under B's
/// keys; the hub's named slot 2, which C does not have. Every message,
/// C's `HandshakeInit` included, arrives from an address its receiver has
/// not recorded, so nothing but the index can attribute it.
#[test]
fn receiver_index_names_the_receivers_slot_when_the_two_ends_differ() {
    let hub = Engine::new(&Arc::new(config_for_two_peers("h13")));
    let c = Engine::new(&Arc::new(config_for_spoke("c13")));
    let mut reasm_hub = Reassembler::new(ReasmConfig::default());
    let mut reasm_c = Reassembler::new(ReasmConfig::default());
    let hub_other: SocketAddr = "127.0.0.1:51840".parse().unwrap();
    let c_first: SocketAddr = "127.0.0.1:51841".parse().unwrap();
    let c_second: SocketAddr = "127.0.0.1:51842".parse().unwrap();

    let response = deliver(&hub, &mut reasm_hub, c_first, c.connect_all(0, seed), 1);
    assert_eq!(response.datagrams.len(), 3, "the hub answers C");
    let keepalive = deliver(&c, &mut reasm_c, hub_other, response, 2);
    assert!(c.established(0), "C completes its handshake");
    deliver(&hub, &mut reasm_hub, c_first, keepalive, 3);
    assert!(
        hub.established(1),
        "and the hub's session for C is confirmed"
    );
    assert!(
        !hub.established(0),
        "B, in the hub's slot 1, was never involved"
    );

    // C → hub, from an address the hub has not seen.
    let up = packet([10, 77, 0, 3], [10, 77, 0, 1], b"spoke to hub");
    let at_hub = deliver(&hub, &mut reasm_hub, c_second, c.outbound(&up, 4), 5);
    assert_eq!(
        at_hub.packets,
        vec![up],
        "attributed to C, not to slot 1's B"
    );
    assert_eq!(hub.endpoint(1), Some(c_second), "and C's endpoint roams");
    assert_eq!(hub.stats().rx_dropped_unknown_source, 0);

    // hub → C, from an address C has not seen.
    let down = packet([10, 77, 0, 1], [10, 77, 0, 3], b"hub to spoke");
    let at_c = deliver(&c, &mut reasm_c, hub_other, hub.outbound(&down, 6), 7);
    assert_eq!(at_c.packets, vec![down], "C attributes the hub's packet");
    assert_eq!(c.stats().rx_dropped_unknown_source, 0);
}

/// A `HandshakeResponse` from an address other than the one the initiator
/// dialed completes the handshake: it names the initiator's session by its
/// `receiver_index` — #667, the half the kind job found after an aven pod was
/// replaced. The new pod dialed the client at one of its candidates; the
/// client's answer came back from another address (its docker bridge), was
/// matched to no peer, and the aven never left `connecting`.
#[test]
fn a_handshake_response_from_another_address_completes_and_roams() {
    let a_cfg = config_for("a12", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b12", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    let a_addr: SocketAddr = A_ADDR.parse().unwrap();
    let b_other: SocketAddr = "127.0.0.1:51832".parse().unwrap();

    let response = deliver(&b, &mut reasm_b, a_addr, a.connect_all(0, seed), 1);
    assert_eq!(response.datagrams.len(), 3);
    let keepalive = deliver(&a, &mut reasm_a, b_other, response, 2);
    assert!(
        a.established(0),
        "the response must complete the handshake whatever address it came from"
    );
    assert_eq!(keepalive.datagrams.len(), 1);
    assert_eq!(a.endpoint(0), Some(b_other), "and the endpoint follows it");
    assert_eq!(a.stats().rx_dropped_unknown_source, 0);
}

/// Only an authenticated message moves an endpoint. A replay of a genuine
/// message from somewhere else opens nothing, so it must not redirect this
/// node's traffic to the replayer.
#[test]
fn a_replayed_message_from_a_new_address_does_not_move_the_endpoint() {
    let a_cfg = config_for("a11", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("b11", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    let a_addr: SocketAddr = A_ADDR.parse().unwrap();

    let p = packet([10, 77, 0, 1], [10, 77, 0, 2], b"once only");
    let sent = a.outbound(&p, 4);
    let copies: Vec<Vec<u8>> = sent.datagrams.iter().map(|(d, _)| d.clone()).collect();
    let first = deliver(&b, &mut reasm_b, a_addr, sent, 5);
    assert_eq!(first.packets, vec![p]);

    let elsewhere: SocketAddr = "127.0.0.1:51831".parse().unwrap();
    let mut replayed = Output::default();
    for d in &copies {
        replayed
            .packets
            .extend(b.inbound(&mut reasm_b, d, elsewhere, 6, &rand()).packets);
    }
    assert!(replayed.packets.is_empty(), "a replay delivers nothing");
    assert_eq!(
        b.endpoint(0),
        Some(a_addr),
        "a message that did not open must not move the endpoint"
    );
    assert_eq!(b.stats().decrypt_failures_replay, 1);
}

// ── concurrency (PLAN.md §3.4) ───────────────────────────────────────────────

/// The engine must be shareable across threads **without an external lock**.
///
/// A compile-time check, because the failure mode is silent: adding a
/// non-`Sync` field would not break any test, it would force the next person to
/// wrap the engine in a mutex — which is exactly the bottleneck §3.4 measured
/// and this design removes.
#[test]
fn the_engine_is_shareable_without_an_outer_lock() {
    const fn assert_sync<T: Sync>() {}
    assert_sync::<Engine>();
}

/// Traffic for **different peers must not contend**, which is the whole point
/// of per-peer locking.
///
/// Two threads send to two peers at once. This cannot prove the absence of
/// contention — timing tests are unreliable — but it does prove the API permits
/// concurrent use, which a single `&mut self` engine did not. A regression to a
/// global lock fails to compile here rather than merely running slowly.
#[test]
fn different_peers_can_be_driven_concurrently() {
    let cfg = config_for_two_peers("conc");
    let engine = Engine::new(&Arc::new(cfg));

    let p1 = packet([10, 77, 0, 1], [10, 77, 0, 2], b"to peer one");
    let p2 = packet([10, 77, 0, 1], [10, 77, 0, 3], b"to peer two");

    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..200 {
                let _ = engine.outbound(&p1, 0);
            }
        });
        s.spawn(|| {
            for _ in 0..200 {
                let _ = engine.outbound(&p2, 0);
            }
        });
        // A third thread walking every peer's timers, which is what the daemon
        // does and which must not require exclusive access to the engine.
        s.spawn(|| {
            for t in 0..200 {
                let _ = engine.poll(t, seed);
            }
        });
    });

    // Neither peer has a session, so every packet is counted as dropped rather
    // than sent. What matters is that 400 concurrent calls all landed.
    let stats = engine.stats();
    assert_eq!(
        stats.tx_dropped_no_session + stats.tx_packets,
        400,
        "every concurrent send must be accounted for"
    );
}

/// Counters are atomic, so concurrent updates must not lose any.
#[test]
fn counters_do_not_lose_updates_under_concurrency() {
    let cfg = config_for("count", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let engine = Engine::new(&Arc::new(cfg));

    // Unroutable: no peer owns 192.168.1.1, so each call bumps one counter.
    let p = packet([10, 77, 0, 1], [192, 168, 1, 1], b"nowhere");
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..500 {
                    let _ = engine.outbound(&p, 0);
                }
            });
        }
    });
    assert_eq!(
        engine.stats().unroutable,
        2000,
        "a lost increment means the counters are not actually atomic"
    );
}

/// **A session that dies must come back.** `connect_all` runs once at startup,
/// so an expired or abandoned session returns to `Idle` and — without a re-dial
/// on the timer — stays there for the life of the process.
///
/// This is the failure that would have ended a 12-hour soak: one rekey lost to
/// packet loss expires the session at `REJECT_AFTER_TIME`, and the tunnel is
/// then permanently dead rather than down for a round trip.
#[test]
fn an_expired_session_is_re_dialed() {
    let a_cfg = config_for("redial", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("redial-b", 0xB1, 0xA1, B_ADDR, None);
    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert!(a.established(0));

    // Past REJECT_AFTER_TIME with no successful rekey the session expires, and
    // the same tick must already be re-dialing — not leaving the peer idle.
    let expired = karst_noise::transport::REJECT_AFTER_MS + 1_000;
    let out = a.poll(expired, seed);
    assert_eq!(
        out.datagrams.len(),
        3,
        "an idle peer with an endpoint must be re-dialed (HandshakeInit is three fragments)"
    );

    // And it must actually recover, end to end.
    let reply = deliver(&b, &mut reasm_b, A_ADDR.parse().unwrap(), out, expired + 2);
    deliver(
        &a,
        &mut reasm_a,
        B_ADDR.parse().unwrap(),
        reply,
        expired + 3,
    );
    assert!(a.established(0), "the tunnel must come back on its own");
}

/// A peer with no endpoint must not be re-dialed: there is nowhere to send,
/// and a handshake storm at every tick would be the result.
#[test]
fn a_peer_without_an_endpoint_is_not_re_dialed() {
    let cfg = config_for("nodial", 0xB1, 0xA1, B_ADDR, None);
    let e = Engine::new(&Arc::new(cfg));
    for t in 0..20u64 {
        assert!(
            e.poll(t * 1_000, seed).datagrams.is_empty(),
            "a peer with no endpoint must stay silent"
        );
    }
}

// ── ACL enforcement, end to end ─────────────────────────────────────────────

/// A TCP packet with a destination port, so the ACL has something to match.
fn tcp_packet(src: [u8; 4], dst: [u8; 4], dst_port: u16) -> Vec<u8> {
    let mut p = packet(src, dst, &[0u8; 4]);
    p[9] = 6; // TCP
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dst_port.to_be_bytes());
    p
}

/// Give a loaded config a compiled filter, as a netmap-sourced one would have.
fn with_filter(
    config: &mut Config,
    ingress: &[pb::KarstFilterRule],
    egress: &[pb::KarstEgressRule],
) {
    // The peer is index 0 in these two-node configs, and the filter names peers
    // by handle, so the handle list has to line up with the roster order.
    config.filter = PacketFilter::compile(ingress, egress, &[b"other".to_vec()]);
}

fn rule(srcs: &[&str], first: u32, last: u32) -> pb::KarstFilterRule {
    pb::KarstFilterRule {
        dst_cidrs: Vec::new(),
        srcs: srcs.iter().map(|s| (*s).to_owned()).collect(),
        ports: vec![pb::KarstPortRange { first, last }],
    }
}

fn out_rule(dsts: &[&str], first: u32, last: u32) -> pb::KarstEgressRule {
    pb::KarstEgressRule {
        dsts: dsts.iter().map(|s| (*s).to_owned()).collect(),
        ports: vec![pb::KarstPortRange { first, last }],
        ..Default::default()
    }
}

/// **The exit criterion's second half, through the real datapath.** A packet
/// the receiver's ACL forbids is decrypted, authenticated, confirmed to come
/// from an address the peer owns — and then dropped, because policy says so.
#[test]
fn the_receivers_acl_drops_a_packet_the_sender_was_willing_to_send() {
    let a_cfg = config_for("acl-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let mut b_cfg = config_for("acl-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR));
    // B accepts only SSH from its peer. A has no policy at all, so it will
    // happily send anything — which is the point: the receiver's check is what
    // stops a sender that does not enforce.
    with_filter(&mut b_cfg, &[rule(&["other"], 22, 22)], &[]);

    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    let a_addr: SocketAddr = A_ADDR.parse().unwrap();

    let permitted = deliver(
        &b,
        &mut reasm_b,
        a_addr,
        a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22), 10),
        11,
    );
    assert_eq!(permitted.packets.len(), 1, "SSH is permitted");

    let refused = deliver(
        &b,
        &mut reasm_b,
        a_addr,
        a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 8080), 12),
        13,
    );
    assert!(
        refused.packets.is_empty(),
        "a packet the ACL forbids must not reach the host"
    );
    assert_eq!(b.stats().acl_denied_in, 1);
    assert_eq!(
        b.stats().source_violations,
        0,
        "an ACL denial is not a source violation; conflating them reads policy as an attack"
    );
    assert_eq!(
        b.stats().rx_packets,
        1,
        "only the permitted packet was delivered"
    );
}

/// The sender's own filter refuses before any cryptography runs, so a denied
/// flow costs a route lookup rather than a round trip.
#[test]
fn the_senders_acl_drops_a_packet_before_it_is_encrypted() {
    let mut a_cfg = config_for("acl-out-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("acl-out-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR));
    with_filter(&mut a_cfg, &[], &[out_rule(&["other"], 443, 443)]);

    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    let refused = a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22), 10);
    assert!(refused.datagrams.is_empty(), "nothing may go on the wire");
    assert_eq!(a.stats().acl_denied_out, 1);
    assert_eq!(
        a.stats().tx_packets,
        0,
        "the packet must not be counted as sent"
    );

    let allowed = a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 443), 11);
    assert_ne!(
        allowed.datagrams,
        [] as [(std::vec::Vec<u8>, karstd::engine::Via); 0]
    );
    assert_eq!(a.stats().tx_packets, 1);
    let _ = b; // established above so the send path is realiztic
}

/// `PeerStatus::tx_bytes`/`rx_bytes` — plans/phase-6/13-macos-status-indicators.md
/// §1's throughput plumbing. Counts must track plaintext length (what a
/// menu-bar app would want to show a user, not AEAD-padded wire size) and
/// must not move for a packet the ACL refused before encryption.
#[test]
fn peer_status_reports_bytes_sent_and_received() {
    let mut a_cfg = config_for("bytes-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("bytes-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR));
    with_filter(&mut a_cfg, &[], &[out_rule(&["other"], 443, 443)]);

    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    assert_eq!(a.status()[0].tx_bytes, 0, "nothing sent yet");
    assert_eq!(b.status()[0].rx_bytes, 0, "nothing received yet");

    let refused = a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22), 10);
    assert!(
        refused.datagrams.is_empty(),
        "the sender's own ACL refuses this port"
    );
    assert_eq!(
        a.status()[0].tx_bytes,
        0,
        "a packet the ACL refused before encryption must not count as sent"
    );

    let packet = tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 443);
    let sent = a.outbound(&packet, 11);
    assert_ne!(
        sent.datagrams,
        [] as [(std::vec::Vec<u8>, karstd::engine::Via); 0]
    );
    assert_eq!(
        a.status()[0].tx_bytes,
        packet.len() as u64,
        "tx_bytes must track the plaintext length, not the sealed wire size"
    );

    let delivered = deliver(&b, &mut reasm_b, A_ADDR.parse().unwrap(), sent, 12);
    assert_eq!(delivered.packets.len(), 1);
    assert_eq!(
        b.status()[0].rx_bytes,
        delivered.packets[0].len() as u64,
        "rx_bytes must track what was actually delivered to the host"
    );
}

/// **Fragmenting must not be a way around the filter.** A non-first fragment
/// carries no transport header, so its ports cannot be read; it is denied and
/// counted apart from a policy decision, because no rule was evaluated.
#[test]
fn a_fragment_cannot_slip_past_the_filter() {
    let mut a_cfg = config_for("acl-frag-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    with_filter(&mut a_cfg, &[], &[out_rule(&["other"], 443, 443)]);
    let a = Engine::new(&Arc::new(a_cfg));

    let mut fragment = tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 443);
    fragment[6] = 0x00;
    fragment[7] = 0x02; // a non-first fragment, claiming a permitted port

    let refused = a.outbound(&fragment, 10);
    assert_eq!(
        refused.datagrams,
        [] as [(std::vec::Vec<u8>, karstd::engine::Via); 0]
    );
    assert_eq!(a.stats().acl_unclassifiable, 1);
    assert_eq!(
        a.stats().acl_denied_out,
        0,
        "this is not a policy decision — no rule could be evaluated"
    );
}

/// A roster-configured node has no policy source, and must keep working. The
/// TOML path predates ACLs entirely; denying everything because no policy was
/// supplied would break a working network on upgrade.
#[test]
fn a_roster_without_a_policy_still_carries_traffic() {
    let a_cfg = config_for("acl-none-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let b_cfg = config_for("acl-none-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR));
    assert!(!b_cfg.filter.is_enforcing());

    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    let out = deliver(
        &b,
        &mut reasm_b,
        A_ADDR.parse().unwrap(),
        a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 8080), 10),
        11,
    );
    assert_eq!(out.packets.len(), 1);
    assert_eq!(b.stats().acl_denied_in, 0);
}

/// And its opposite: a netmap that shipped no rules is a policy granting
/// nothing, so the same traffic is refused. These two tests differ only in
/// which constructor built the filter, which is exactly the distinction that
/// must never collapse.
#[test]
fn an_empty_policy_denies_the_traffic_no_policy_permits() {
    let a_cfg = config_for("acl-empty-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    let mut b_cfg = config_for("acl-empty-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR));
    with_filter(&mut b_cfg, &[], &[]);
    assert!(b_cfg.filter.is_enforcing());

    let a = Engine::new(&Arc::new(a_cfg));
    let b = Engine::new(&Arc::new(b_cfg));
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    let out = deliver(
        &b,
        &mut reasm_b,
        A_ADDR.parse().unwrap(),
        a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 8080), 10),
        11,
    );
    assert_eq!(out.packets, [] as [std::vec::Vec<u8>; 0]);
    assert_eq!(b.stats().acl_denied_in, 1);
}

// ── live reconfiguration ────────────────────────────────────────────────────

/// Rebuild a config with an extra peer, keeping the first one identical.
fn config_with_two_peers(tag: &str, me: u8, first: u8, second: u8) -> Config {
    let dir = Scratch::new(tag);
    let key = dir.join("node.key");
    write600(&key, &private_of(me));

    let kem1 = public_of(first);
    let kem2 = public_of(second);
    let toml = format!(
        r#"
[node]
listen = "{A_ADDR}"
interface = "karst0"
addresses = ["10.77.0.1/24"]
private_key_file = "node.key"
psk_epoch = 3

[[peer]]
name = "other"
kem_public_key = "{kem1}"
endpoint = "{B_ADDR}"
allowed_ips = ["10.77.0.2/32"]

[[peer]]
name = "newcomer"
kem_public_key = "{kem2}"
allowed_ips = ["10.77.0.3/32"]
"#
    );
    let path = dir.join("karstd.toml");
    write600(&path, &toml);
    Config::load(&path).expect("config must load")
}

/// **The property live reconfiguration exists for.** Adding a peer must not
/// cost a rehandshake with every other one — on a large aquifer a single
/// enrollment would otherwise produce a fleet-wide reconnect, each costing two
/// ML-KEM operations and a window where traffic is dropped for want of a
/// session.
#[test]
fn adding_a_peer_leaves_the_existing_session_alone() {
    let a_cfg = Arc::new(config_for("recfg-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR)));
    let b_cfg = Arc::new(config_for("recfg-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR)));

    let a = Engine::new(&a_cfg);
    let b = Engine::new(&b_cfg);
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert!(a.established(0), "the session must be up before the change");

    let grown = Arc::new(config_with_two_peers("recfg-grow", 0xA1, 0xB1, 0xC1));
    let report = a.reconfigure(&grown);

    assert_eq!(report.added, 1, "one peer arrived");
    assert_eq!(report.kept, 1, "and one was carried over");
    assert_eq!(report.removed, 0);
    assert!(!report.epoch_rotated);

    assert!(
        a.established(0),
        "the existing peer's session must survive a netmap change about somebody else"
    );
    assert!(
        !a.established(1),
        "and the new peer must start from scratch"
    );

    // And traffic still flows on the surviving session, without a new handshake.
    let out = deliver(
        &b,
        &mut reasm_b,
        A_ADDR.parse().unwrap(),
        a.outbound(&packet([10, 77, 0, 1], [10, 77, 0, 2], b"after"), 100),
        101,
    );
    assert_eq!(out.packets.len(), 1, "the carried session must still carry");
}

/// The learned endpoint survives too. A peer whose NAT mapping was discovered
/// by a handshake would otherwise become unreachable on the next netmap poll —
/// and the netmap does not know the mapping, so nothing would restore it.
#[test]
fn a_learned_endpoint_survives_a_reconfiguration() {
    let a_cfg = Arc::new(config_for("recfg-ep-a", 0xA1, 0xB1, A_ADDR, None));
    let b_cfg = Arc::new(config_for("recfg-ep-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR)));

    let a = Engine::new(&a_cfg);
    let b = Engine::new(&b_cfg);
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());

    // B dials A, so A learns B's endpoint from the handshake rather than from
    // configuration — the roster gave it none.
    assert_eq!(a.endpoint(0), None, "A starts with no endpoint for B");
    let msg1 = b.connect_all(0, seed);
    let msg2 = deliver(&a, &mut reasm_a, B_ADDR.parse().unwrap(), msg1, 1);
    let _ = deliver(&b, &mut reasm_b, A_ADDR.parse().unwrap(), msg2, 2);
    assert_eq!(
        a.endpoint(0),
        Some(B_ADDR.parse().unwrap()),
        "A must have learned it"
    );

    let same = Arc::new(config_for("recfg-ep-a2", 0xA1, 0xB1, A_ADDR, None));
    a.reconfigure(&same);

    assert_eq!(
        a.endpoint(0),
        Some(B_ADDR.parse().unwrap()),
        "a reconfiguration must not forget where a peer was last heard from"
    );
}

/// A peer that leaves the netmap is dropped, and its address stops routing.
#[test]
fn a_removed_peer_is_dropped() {
    let grown = Arc::new(config_with_two_peers("recfg-shrink", 0xA1, 0xB1, 0xC1));
    let a = Engine::new(&grown);
    assert_eq!(a.status().len(), 2);

    let shrunk = Arc::new(config_for("recfg-shrunk", 0xA1, 0xB1, A_ADDR, Some(B_ADDR)));
    let report = a.reconfigure(&shrunk);

    assert_eq!(report.removed, 1);
    assert_eq!(report.kept, 1);
    assert_eq!(a.status().len(), 1);
    assert_eq!(
        a.peer_for("10.77.0.3".parse().unwrap()),
        None,
        "the removed peer's address must stop routing"
    );
}

/// **A peer whose key changed is a different peer.** The KEM key is what a
/// handshake authenticates, so carrying a session across a key change would
/// mean talking to somebody else on keys agreed with the original.
#[test]
fn a_peer_whose_key_changed_gets_a_fresh_session() {
    let a_cfg = Arc::new(config_for("recfg-key-a", 0xA1, 0xB1, A_ADDR, Some(B_ADDR)));
    let b_cfg = Arc::new(config_for("recfg-key-b", 0xB1, 0xA1, B_ADDR, Some(A_ADDR)));

    let a = Engine::new(&a_cfg);
    let b = Engine::new(&b_cfg);
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert!(a.established(0));

    // Same name, same address, different key.
    let rekeyed = Arc::new(config_for("recfg-key-a2", 0xA1, 0xC1, A_ADDR, Some(B_ADDR)));
    let report = a.reconfigure(&rekeyed);

    assert_eq!(report.kept, 0, "a changed key is not the same peer");
    assert_eq!(report.added, 1);
    assert_eq!(report.removed, 1);
    assert!(
        !a.established(0),
        "the session must not be carried across a key change"
    );
}

/// **§7.3: a PSK epoch rotation completes with no session interruption.**
/// Tearing sessions down on rotation would turn a routine, scheduled event into
/// a fleet-wide reconnect — the outage the two-epoch rule exists to avoid.
#[test]
fn a_psk_epoch_rotation_does_not_interrupt_a_live_session() {
    let dir = Scratch::new("recfg-epoch");
    let key = dir.join("node.key");
    write600(&key, &private_of(0xA1));
    let kem = public_of(0xB1);
    let write_epoch = |epoch: u32, name: &str| {
        let toml = format!(
            r#"
[node]
listen = "{A_ADDR}"
interface = "karst0"
addresses = ["10.77.0.1/24"]
private_key_file = "node.key"
psk_epoch = {epoch}

[[peer]]
name = "other"
kem_public_key = "{kem}"
endpoint = "{B_ADDR}"
allowed_ips = ["10.77.0.2/32"]
"#
        );
        let path = dir.join(name);
        write600(&path, &toml);
        Arc::new(Config::load(&path).expect("config must load"))
    };

    let a_cfg = write_epoch(3, "epoch3.toml");
    let b_cfg = Arc::new(config_for(
        "recfg-epoch-b",
        0xB1,
        0xA1,
        B_ADDR,
        Some(A_ADDR),
    ));
    let a = Engine::new(&a_cfg);
    let b = Engine::new(&b_cfg);
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());
    establish(&a, &mut reasm_a, &b, &mut reasm_b);
    assert!(a.established(0));

    let rotated = write_epoch(4, "epoch4.toml");
    let report = a.reconfigure(&rotated);

    assert!(report.epoch_rotated);
    assert_eq!(report.kept, 1);
    assert!(
        a.established(0),
        "a rotation must not tear the session down — §7.3 requires no interruption"
    );

    // And traffic keeps flowing on the keys derived from the *old* epoch.
    let out = deliver(
        &b,
        &mut reasm_b,
        A_ADDR.parse().unwrap(),
        a.outbound(&packet([10, 77, 0, 1], [10, 77, 0, 2], b"rotated"), 200),
        201,
    );
    assert_eq!(
        out.packets.len(),
        1,
        "the session's keys stay valid across the rotation"
    );
}

/// §7.3's actual grace period: a *fresh* handshake landing during the window
/// where one node has rotated its epoch and the other has not — GitHub issue
/// #77. The test above only ever covers an *established* session surviving a
/// rearm; this is the case #77 was filed over, where nothing is established
/// yet and the two ends' `psk_epoch` genuinely disagree.
///
/// Modeled at the responder: `b`'s current epoch is one ahead of `a`'s, with
/// `psk_previous` on `b`'s side matching what `a`'s `psk` still is — the
/// state both ends are actually in for the seconds between the coordination
/// server rotating and every node's netmap catching up.
#[derive(Clone, Copy)]
struct EpochConfig<'a> {
    name: &'a str,
    me: u8,
    peer: u8,
    listen: &'a str,
    peer_endpoint: &'a str,
    epoch: u32,
    psk: &'a str,
    psk_previous: Option<&'a str>,
}

fn config_at_epoch(dir: &Scratch, p: EpochConfig<'_>) -> Arc<Config> {
    let key = dir.join(&format!("{}.key", p.name));
    write600(&key, &private_of(p.me));
    let kem = public_of(p.peer);
    let my_octet = if p.me == 0xA1 { 1 } else { 2 };
    let peer_octet = 3 - my_octet;
    let prev_line = p
        .psk_previous
        .map_or_else(String::new, |psk| format!("psk_previous = \"{psk}\"\n"));
    let toml = format!(
        r#"
[node]
listen = "{listen}"
interface = "karst0"
addresses = ["10.78.0.{my_octet}/24"]
private_key_file = "{name}.key"
psk_epoch = {epoch}

[[peer]]
name = "other"
kem_public_key = "{kem}"
psk = "{psk}"
{prev_line}endpoint = "{peer_endpoint}"
allowed_ips = ["10.78.0.{peer_octet}/32"]
"#,
        listen = p.listen,
        name = p.name,
        epoch = p.epoch,
        psk = p.psk,
        peer_endpoint = p.peer_endpoint,
    );
    let path = dir.join(&format!("{}.toml", p.name));
    write600(&path, &toml);
    Arc::new(Config::load(&path).expect("config must load"))
}

#[test]
fn a_fresh_handshake_survives_the_responder_being_one_epoch_ahead() {
    let dir = Scratch::new("epoch-race-behind");
    let psk_n_minus_1 = "77".repeat(32);
    let psk_n = "88".repeat(32);

    // A hasn't rotated: still offering epoch n-1 with the old PSK.
    let a_cfg = config_at_epoch(
        &dir,
        EpochConfig {
            name: "a",
            me: 0xA1,
            peer: 0xB1,
            listen: A_ADDR,
            peer_endpoint: B_ADDR,
            epoch: 6,
            psk: &psk_n_minus_1,
            psk_previous: None,
        },
    );
    // B has: current epoch n, but still holds n-1's PSK as `psk_previous`,
    // matching what a real netmap push carries during the grace window.
    let b_cfg = config_at_epoch(
        &dir,
        EpochConfig {
            name: "b",
            me: 0xB1,
            peer: 0xA1,
            listen: B_ADDR,
            peer_endpoint: A_ADDR,
            epoch: 7,
            psk: &psk_n,
            psk_previous: Some(&psk_n_minus_1),
        },
    );
    let a = Engine::new(&a_cfg);
    let b = Engine::new(&b_cfg);
    let mut reasm_a = Reassembler::new(ReasmConfig::default());
    let mut reasm_b = Reassembler::new(ReasmConfig::default());

    establish(&a, &mut reasm_a, &b, &mut reasm_b);

    assert!(
        a.established(0),
        "the initiator, one epoch behind, must still complete the handshake"
    );
    assert!(
        b.established(0),
        "the responder must accept epoch n-1 per §7.3, not just n"
    );
}

#[test]
fn a_handshake_two_epochs_behind_is_still_rejected() {
    let dir = Scratch::new("epoch-race-too-far");
    let psk_n_minus_2 = "66".repeat(32);
    let psk_n = "88".repeat(32);
    let psk_n_minus_1 = "77".repeat(32);

    // A offers epoch n-2 — neither of the two epochs B will accept.
    let a_cfg = config_at_epoch(
        &dir,
        EpochConfig {
            name: "a",
            me: 0xA1,
            peer: 0xB1,
            listen: A_ADDR,
            peer_endpoint: B_ADDR,
            epoch: 5,
            psk: &psk_n_minus_2,
            psk_previous: None,
        },
    );
    let b_cfg = config_at_epoch(
        &dir,
        EpochConfig {
            name: "b",
            me: 0xB1,
            peer: 0xA1,
            listen: B_ADDR,
            peer_endpoint: A_ADDR,
            epoch: 7,
            psk: &psk_n,
            psk_previous: Some(&psk_n_minus_1),
        },
    );
    let a = Engine::new(&a_cfg);
    let b = Engine::new(&b_cfg);
    let mut reasm_b = Reassembler::new(ReasmConfig::default());

    let a_addr: SocketAddr = A_ADDR.parse().unwrap();
    let msg1 = a.connect_all(0, seed);
    let msg2 = deliver(&b, &mut reasm_b, a_addr, msg1, 1);

    assert!(
        msg2.datagrams.is_empty(),
        "§7.3 requires rejecting anything but n and n-1 — a HandshakeResponse here would be the MUST's silent absence going unenforced"
    );
    assert!(!b.established(0));
}

/// A reconfiguration swaps the filter with the peer set, so a rule cannot end
/// up applied against the wrong peer.
#[test]
fn reconfiguring_swaps_the_filter_with_the_roster() {
    let a_cfg = Arc::new(config_for("recfg-filter", 0xA1, 0xB1, A_ADDR, Some(B_ADDR)));
    let a = Engine::new(&a_cfg);

    let mut denied = config_for("recfg-filter2", 0xA1, 0xB1, A_ADDR, Some(B_ADDR));
    with_filter(&mut denied, &[], &[]); // an empty policy: default deny
    let denied = Arc::new(denied);

    // Before: no policy source at all, so nothing is refused.
    let _ = a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22), 10);
    assert_eq!(
        a.stats().acl_denied_out,
        0,
        "a roster has no policy, so nothing should have been refused yet"
    );

    a.reconfigure(&denied);
    let _ = a.outbound(&tcp_packet([10, 77, 0, 1], [10, 77, 0, 2], 22), 11);
    assert_eq!(
        a.stats().acl_denied_out,
        1,
        "the new filter must take effect with the new roster"
    );
}

/// The hub of [`config_for_two_peers`] as the Aven for 10.99.0.0/24, with "two"
/// known to the control plane as the node `[7; 32]`.
fn aven_config(tag: &str) -> Config {
    use karst_control_client::transport::pb;
    let mut config = config_for_two_peers(tag);
    config.aven_forwarding = true;
    config.peers[1].node_id = handle_of(&[7; 32]).into_bytes();
    config.route_offers = vec![karstd::route_offer::Offer::from_wire(
        pb::KarstRouteOffer {
            route_id: "lan".to_owned(),
            prefix: "10.99.0.0/24".to_owned(),
            aven_id: b"hub".to_vec(),
            metric: 100,
            kind: pb::KarstRouteKind::Subnet as i32,
            role: pb::KarstRouteRole::Aven as i32,
            ..Default::default()
        },
        b"hub",
    )
    .expect("offer")];
    config
}

fn handle_of(id: &[u8; 32]) -> String {
    use base64ct::Encoding as _;
    base64ct::Base64::encode_string(id)
}

/// A session between the hub and its spoke, and a way to pass packets.
struct AvenPair {
    hub: Engine,
    spoke: Engine,
    reasm_hub: Reassembler,
    now: u64,
}

impl AvenPair {
    fn new(tag: &str, hub: Config, count: bool) -> Self {
        let hub = Engine::new(&Arc::new(hub));
        if count {
            hub.count_forwarded_usage();
        }
        let mut spoke = config_for_spoke(&format!("{tag}-spoke"));
        // What a route offer adds on the recipient.
        let lan: karstd::Prefix = "10.99.0.0/24".parse().unwrap();
        spoke.peers[0].allowed_ips.push(lan);
        spoke.routes =
            karstd::routing::AllowedIps::build(spoke.peers[0].allowed_ips.iter().map(|p| (*p, 0)))
                .expect("no conflicts");
        let spoke = Engine::new(&Arc::new(spoke));
        let mut reasm_hub = Reassembler::new(ReasmConfig::default());
        let mut reasm_spoke = Reassembler::new(ReasmConfig::default());
        let spoke_addr: SocketAddr = "127.0.0.1:51823".parse().unwrap();
        let hub_addr: SocketAddr = A_ADDR.parse().unwrap();
        let msg1 = spoke.connect_all(0, seed);
        let msg2 = deliver(&hub, &mut reasm_hub, spoke_addr, msg1, 1);
        let confirm = deliver(&spoke, &mut reasm_spoke, hub_addr, msg2, 2);
        deliver(&hub, &mut reasm_hub, spoke_addr, confirm, 3);
        assert!(hub.established(1) && spoke.established(0));
        Self {
            hub,
            spoke,
            reasm_hub,
            now: 4,
        }
    }

    /// The spoke sends `payload` bytes to `dst` through the hub.
    fn up(&mut self, dst: [u8; 4], payload: usize) {
        self.now += 1;
        let p = packet([10, 77, 0, 3], dst, &vec![1; payload]);
        let out = self.spoke.outbound(&p, self.now);
        let from = "127.0.0.1:51823".parse().unwrap();
        let got = deliver(&self.hub, &mut self.reasm_hub, from, out, self.now);
        assert_eq!(got.packets, vec![p], "the hub must accept it");
    }

    /// The hub sends the spoke `payload` bytes that came from `src`.
    fn down(&mut self, src: [u8; 4], payload: usize) {
        self.now += 1;
        let p = packet(src, [10, 77, 0, 3], &vec![1; payload]);
        assert!(!self.hub.outbound(&p, self.now).datagrams.is_empty());
    }
}

#[test]
fn an_aven_counts_what_each_node_sends_and_receives_through_it() {
    let mut pair = AvenPair::new("aven1", aven_config("aven1"), true);
    pair.up([10, 99, 0, 9], 100);
    pair.up([10, 99, 0, 8], 13);
    pair.down([10, 99, 0, 9], 500);
    assert_eq!(
        pair.hub.drain_forwarded(pair.now).usage,
        [([7; 32], 100 + 13 + 40, 520)],
        "IP packet lengths, without the tunnel's padding or overhead"
    );
    assert_eq!(pair.hub.drain_forwarded(pair.now).usage, [], "drained");
}

#[test]
fn traffic_with_the_aven_itself_is_not_forwarded_traffic() {
    // An exit's prefix contains the Aven's own overlay address.
    let mut config = aven_config("aven2");
    config.route_offers[0].prefix = "0.0.0.0/0".parse().unwrap();
    let mut pair = AvenPair::new("aven2", config, true);
    pair.up([10, 77, 0, 1], 100);
    pair.down([10, 77, 0, 1], 100);
    assert_eq!(pair.hub.drain_forwarded(pair.now).usage, []);
    pair.up([10, 99, 0, 9], 100);
    assert_eq!(
        pair.hub.drain_forwarded(pair.now).usage,
        [([7; 32], 120, 0)]
    );
}

#[test]
fn nothing_is_counted_unless_asked_for_and_only_on_an_aven() {
    let mut off = AvenPair::new("aven3", aven_config("aven3"), false);
    off.up([10, 99, 0, 9], 100);
    assert_eq!(off.hub.drain_forwarded(off.now).usage, []);

    let mut config = aven_config("aven4");
    config.route_offers.clear();
    let mut plain = AvenPair::new("aven4", config, true);
    plain.down([10, 99, 0, 9], 100);
    assert_eq!(plain.hub.drain_forwarded(plain.now).usage, []);
}

#[test]
fn a_node_removed_from_the_netmap_keeps_its_last_bytes() {
    let mut pair = AvenPair::new("aven5", aven_config("aven5"), true);
    pair.up([10, 99, 0, 9], 100);
    let mut without = aven_config("aven5b");
    without.peers.truncate(1);
    without.routes = karstd::routing::AllowedIps::build(vec![(without.peers[0].allowed_ips[0], 0)])
        .expect("no conflicts");
    pair.hub.reconfigure(&Arc::new(without));
    assert_eq!(
        pair.hub.drain_forwarded(pair.now).usage,
        [([7; 32], 120, 0)]
    );
    assert_eq!(pair.hub.drain_forwarded(pair.now).usage, []);
}

#[test]
fn a_netmap_change_does_not_disturb_the_counts() {
    let mut pair = AvenPair::new("aven6", aven_config("aven6"), true);
    pair.up([10, 99, 0, 9], 100);
    pair.hub.reconfigure(&Arc::new(aven_config("aven6b")));
    pair.up([10, 99, 0, 9], 100);
    assert_eq!(
        pair.hub.drain_forwarded(pair.now).usage,
        [([7; 32], 240, 0)]
    );
}

/// Destinations in 10.99.0.0/25 are recorded for the node `[7; 32]`.
fn audit_scope() -> karst_control_client::transport::pb::KarstTrafficAuditScope {
    use karst_control_client::transport::pb;
    pb::KarstTrafficAuditScope {
        srcs: vec![handle_of(&[7; 32])],
        dst_cidrs: vec!["10.99.0.0/25".to_owned()],
        ports: vec![pb::KarstPortRange {
            first: 0,
            last: 65535,
        }],
    }
}

/// (last byte of the address, from the node, to it, ms since first and last).
fn destinations(pair: &AvenPair) -> Vec<(u8, u64, u64, u64, u64)> {
    let mut out: Vec<_> = pair
        .hub
        .drain_forwarded(pair.now)
        .destinations
        .into_iter()
        .map(|(node, to)| {
            assert_eq!(node, [7; 32]);
            let std::net::IpAddr::V4(ip) = to.contact.destination.ip else {
                panic!("{to:?}");
            };
            let ago = |d: std::time::Duration| u64::try_from(d.as_millis()).unwrap();
            let (first, last) = (ago(to.first_ago), ago(to.last_ago));
            (ip.octets()[3], to.from_node, to.to_node, first, last)
        })
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn an_aven_records_destinations_only_where_it_is_asked_to() {
    let mut pair = AvenPair::new("dest1", aven_config("dest1"), true);
    pair.up([10, 99, 0, 9], 100);
    assert_eq!(destinations(&pair), [], "not asked");

    pair.hub.set_audit_scopes(&[audit_scope()]);
    pair.up([10, 99, 0, 9], 100);
    pair.down([10, 99, 0, 9], 500);
    pair.up([10, 99, 0, 200], 100);
    pair.up([10, 99, 0, 8], 0);
    assert_eq!(
        destinations(&pair),
        [(8, 20, 0, 0, 0), (9, 120, 520, 3, 2)],
        "10.99.0.200 is outside the audited half"
    );
    assert_eq!(destinations(&pair), [], "drained");

    // Another node's destinations are not this grant's business.
    let mut other = audit_scope();
    other.srcs = vec![handle_of(&[8; 32])];
    pair.hub.set_audit_scopes(&[other]);
    pair.up([10, 99, 0, 9], 100);
    assert_eq!(destinations(&pair), []);
}

#[test]
fn a_download_is_recorded_even_while_the_node_sends_nothing() {
    let mut pair = AvenPair::new("dest2", aven_config("dest2"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    pair.up([10, 99, 0, 9], 0);
    assert_eq!(destinations(&pair), [(9, 20, 0, 0, 0)]);
    pair.down([10, 99, 0, 9], 500);
    assert_eq!(destinations(&pair), [(9, 0, 520, 0, 0)]);
}

/// Without this, an answer to a host in the subnet would be reported as the
/// node having contacted that host.
#[test]
fn a_connection_opened_from_the_subnet_is_not_a_destination() {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    let mut pair = AvenPair::new("dest6", aven_config("dest6"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    // Portless, then TCP. The packet of the node's own to .8 is recorded.
    pair.down([10, 99, 0, 9], 500);
    pair.up([10, 99, 0, 9], 100);
    pair.up([10, 99, 0, 8], 0);
    assert_eq!(destinations(&pair), [(8, 20, 0, 0, 0)]);

    let (node, server) = ([10, 77, 0, 3], [10, 99, 0, 7]);
    let segment = |src, dst, flags| {
        let mut p = packet(src, dst, &[0; 20]);
        p[9] = 6;
        // The same port at both ends, so that one helper serves both ways.
        p[20..22].copy_from_slice(&7000u16.to_be_bytes());
        p[22..24].copy_from_slice(&7000u16.to_be_bytes());
        p[33] = flags;
        p
    };
    let pass = |pair: &mut AvenPair, up: bool, flags: u8| {
        pair.now += 1;
        if up {
            let out = pair.spoke.outbound(&segment(node, server, flags), pair.now);
            let from = "127.0.0.1:51823".parse().unwrap();
            deliver(&pair.hub, &mut pair.reasm_hub, from, out, pair.now);
        } else {
            let _ = pair.hub.outbound(&segment(server, node, flags), pair.now);
        }
    };
    pass(&mut pair, false, SYN);
    pass(&mut pair, true, SYN | ACK);
    pass(&mut pair, false, ACK);
    assert_eq!(destinations(&pair), []);

    // The same exchange without having seen a SYN from the subnet: it is not
    // known who opened it, and what the node sends is recorded.
    let mut pair = AvenPair::new("dest7", aven_config("dest7"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    pass(&mut pair, false, ACK);
    pass(&mut pair, true, ACK);
    assert_eq!(destinations(&pair), [(7, 40, 0, 0, 0)]);
}

#[test]
fn a_reply_belongs_to_the_service_it_comes_from() {
    let mut pair = AvenPair::new("dest5", aven_config("dest5"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    let (node, server) = ([10, 77, 0, 3], [10, 99, 0, 9]);
    // `tcp_packet` always sends from port 40000, so that is the service here.
    for (up, port) in [(true, 40000), (false, 5), (true, 22)] {
        pair.now += 1;
        if up {
            let out = pair
                .spoke
                .outbound(&tcp_packet(node, server, port), pair.now);
            let from = "127.0.0.1:51823".parse().unwrap();
            deliver(&pair.hub, &mut pair.reasm_hub, from, out, pair.now);
        } else {
            let _ = pair.hub.outbound(&tcp_packet(server, node, port), pair.now);
        }
    }
    let mut got: Vec<_> = pair
        .hub
        .drain_forwarded(pair.now)
        .destinations
        .into_iter()
        .map(|(_, to)| {
            assert_eq!(to.contact.destination.protocol, 6);
            (to.contact.destination.port, to.from_node, to.to_node)
        })
        .collect();
    got.sort_unstable();
    assert_eq!(got, [(22, 24, 0), (40000, 24, 24)]);
}

#[test]
fn an_exit_is_recorded_as_one() {
    let mut config = aven_config("dest3");
    config.route_offers[0].kind = karstd::route_offer::Kind::Exit;
    let mut pair = AvenPair::new("dest3", config, true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    pair.up([10, 99, 0, 9], 100);
    let drained = pair.hub.drain_forwarded(pair.now);
    let [(_, to)] = drained.destinations.as_slice() else {
        panic!("{drained:?}");
    };
    assert!(to.contact.exit);
    assert_eq!((to.from_node, to.contact.host.as_ref()), (120, None));
}

/// A node looks for a direct path to its Aven at every address the Aven has,
/// and one inside the served subnet is routed through the Aven itself.
#[test]
fn a_probe_of_the_avens_own_socket_is_not_a_destination() {
    let mut pair = AvenPair::new("dest8", aven_config("dest8"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    pair.hub
        .set_own_endpoints(&["10.99.0.5:51820".parse().unwrap()]);
    let node = [10, 77, 0, 3];
    let datagram = |src, dst, protocol: u8, from: u16, to: u16| {
        let mut p = packet(src, dst, &[0; 20]);
        p[9] = protocol;
        p[20..22].copy_from_slice(&from.to_be_bytes());
        p[22..24].copy_from_slice(&to.to_be_bytes());
        p
    };
    for (server, protocol, port) in [
        ([10, 99, 0, 5], 17, 51820),
        // Another port, protocol or host is somewhere the node went.
        ([10, 99, 0, 5], 17, 53),
        ([10, 99, 0, 5], 6, 51820),
        ([10, 99, 0, 6], 17, 51820),
    ] {
        pair.now += 1;
        let up = datagram(node, server, protocol, 51820, port);
        let out = pair.spoke.outbound(&up, pair.now);
        let from = "127.0.0.1:51823".parse().unwrap();
        deliver(&pair.hub, &mut pair.reasm_hub, from, out, pair.now);
        let down = datagram(server, node, protocol, port, 51820);
        let _ = pair.hub.outbound(&down, pair.now);
    }
    let drained = pair.hub.drain_forwarded(pair.now);
    let mut got: Vec<_> = drained
        .destinations
        .iter()
        .map(|(_, to)| {
            let to = to.contact.destination;
            (to.ip.to_string(), to.protocol, to.port)
        })
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [
            ("10.99.0.5".to_owned(), 6, 51820),
            ("10.99.0.5".to_owned(), 17, 53),
            ("10.99.0.6".to_owned(), 17, 51820),
        ]
    );
    assert_eq!(drained.usage.len(), 1);
}

#[test]
fn one_node_cannot_use_up_the_room_for_destinations() {
    let mut pair = AvenPair::new("dest4", aven_config("dest4"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    // One address, many ports: a port scan.
    for port in 1..=4097u16 {
        pair.now += 1;
        let p = tcp_packet([10, 77, 0, 3], [10, 99, 0, 9], port);
        let out = pair.spoke.outbound(&p, pair.now);
        let from = "127.0.0.1:51823".parse().unwrap();
        deliver(&pair.hub, &mut pair.reasm_hub, from, out, pair.now);
    }
    let drained = pair.hub.drain_forwarded(pair.now);
    assert_eq!(drained.destinations.len(), 4096);
    assert!(drained.destinations_omitted);
    assert_eq!(drained.usage.len(), 1, "usage is complete regardless");

    // Silent for two minutes, they make room again.
    let later = pair.hub.drain_forwarded(pair.now + 121_000);
    assert!(later.destinations.is_empty());
    pair.up([10, 99, 0, 8], 0);
    let drained = pair.hub.drain_forwarded(pair.now);
    assert_eq!(drained.destinations.len(), 1);
    assert!(!drained.destinations_omitted);
}

/// A plain DNS message for `name`, as a UDP packet between `src` and `dst`.
fn dns_packet(
    src: [u8; 4],
    dst: [u8; 4],
    to_resolver: bool,
    name: &str,
    response: bool,
) -> Vec<u8> {
    let mut dns = vec![0x12, 0x34, if response { 0x81 } else { 0x01 }, 0x00];
    dns.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        dns.push(u8::try_from(label.len()).unwrap());
        dns.extend_from_slice(label.as_bytes());
    }
    dns.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut udp = vec![0u8; 8];
    let (sport, dport) = if to_resolver {
        (40000u16, 53u16)
    } else {
        (53, 40000)
    };
    udp[0..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&u16::try_from(8 + dns.len()).unwrap().to_be_bytes());
    udp.extend_from_slice(&dns);
    let mut p = packet(src, dst, &udp);
    p[9] = 17;
    p
}

/// The resolver at 10.99.0.53:53, for the node `[7; 32]`.
fn dns_scope() -> karst_control_client::transport::pb::KarstTrafficAuditScope {
    use karst_control_client::transport::pb;
    pb::KarstTrafficAuditScope {
        srcs: vec![handle_of(&[7; 32])],
        dst_cidrs: vec!["10.99.0.53/32".to_owned()],
        ports: vec![pb::KarstPortRange {
            first: 53,
            last: 53,
        }],
    }
}

/// (last byte of the address, the name asked for), as drained.
fn names(pair: &AvenPair) -> Vec<(u8, Option<String>)> {
    let mut out: Vec<_> = pair
        .hub
        .drain_forwarded(pair.now)
        .destinations
        .into_iter()
        .map(|(_, to)| {
            let std::net::IpAddr::V4(ip) = to.contact.destination.ip else {
                panic!("{to:?}");
            };
            (ip.octets()[3], to.contact.host.map(|h| h.to_string()))
        })
        .collect();
    out.sort_unstable();
    out
}

#[test]
fn names_asked_of_an_administrators_resolver_are_recorded_once_per_name() {
    let (node, resolver) = ([10, 77, 0, 3], [10, 99, 0, 53]);
    let ask = |pair: &mut AvenPair, name: &str| {
        pair.now += 1;
        let p = dns_packet(node, resolver, true, name, false);
        let out = pair.spoke.outbound(&p, pair.now);
        let from = "127.0.0.1:51823".parse().unwrap();
        let got = deliver(&pair.hub, &mut pair.reasm_hub, from, out, pair.now);
        assert_eq!(got.packets, vec![p]);
        pair.now += 1;
        let answer = dns_packet(resolver, node, false, name, true);
        assert!(!pair.hub.outbound(&answer, pair.now).datagrams.is_empty());
    };

    // Destinations audited, names not asked for.
    let mut pair = AvenPair::new("dns1", aven_config("dns1"), true);
    pair.hub.set_audit_scopes(&[audit_scope()]);
    ask(&mut pair, "payroll.corp.example");
    assert_eq!(names(&pair), [(53, None)]);

    pair.hub.set_audit_dns_scopes(&[dns_scope()]);
    ask(&mut pair, "payroll.corp.example");
    ask(&mut pair, "payroll.corp.example");
    ask(&mut pair, "wiki.corp.example");
    assert_eq!(
        names(&pair),
        [
            (53, Some("payroll.corp.example".to_owned())),
            (53, Some("wiki.corp.example".to_owned())),
        ],
        "the answer joins the question's row"
    );

    // Names only where destinations are recorded at all.
    pair.hub.set_audit_scopes(&[]);
    ask(&mut pair, "payroll.corp.example");
    assert_eq!(names(&pair), []);
}
