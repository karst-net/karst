// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! **A whole aquifer: coordination server, relay, and two daemons.**
//!
//! Everything else in this repository tests a layer, or two layers meeting.
//! This starts four processes — the Go control server, `karst-relay`, and two
//! `karstd` instances in separate network namespaces with real TUN devices —
//! and asserts the thing Phase 4 exists to deliver: **two nodes that begin on
//! the relay end up talking directly, and traffic crosses under an ACL.**
//!
//! It is here because running it by hand found three defects that every unit
//! test passed, and none of them was in a layer:
//!
//! - **Finding 17** — the packet filter was stateless, so a port-scoped ACL
//!   permitted a request and denied its reply. No TCP connection could
//!   complete, while both ends reported `established` and `direct`.
//! - **Finding 19** — a node advertised its candidates once and never again, so
//!   a peer that joined later never learned where it was and the pair stayed
//!   relayed.
//! - **Finding 18** — a relay that could not be reached logged nothing at all,
//!   which is what made the first two take as long to find as they did.
//!
//! Each was invisible from inside a component and obvious from outside one.
//!
//! Needs root/network namespace privileges and a Go toolchain (unless a
//! prebuilt fixture is supplied), so it is `#[ignore]`d. Run it with:
//!
//! ```text
//! just test-aquifer
//! ```
//!
//! To exercise a published client package rather than the workspace products,
//! extract it and point `KARST_AQUIFER_BIN_DIR` at its `usr/bin` directory:
//!
//! ```text
//! dpkg-deb -x karst-client-linux_*.deb /tmp/karst-client
//! KARST_AQUIFER_BIN_DIR=/tmp/karst-client/usr/bin just test-aquifer
//! ```
//!
//! `scripts/test-aquifer-container.sh` builds products and the SQLite-enabled
//! Go fixture on the host, then runs them in an isolated container. Only staged
//! binaries are mounted, read-only. `KARST_AQUIFER_TESTSERVER` can explicitly
//! name that prebuilt fixture; an invalid path fails instead of rebuilding.
//!
//! The override is deliberately all-or-nothing: `karstd`, `karst`, and
//! `karst-relay` must all come from the same directory. A package drill that
//! silently ran one workspace binary would not be evidence about the package.
#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use karst_bedrock::{encode_log, genesis_body, node_sign_body, Builder, Op, Signature};
use karst_control_client::transport::Signer as _;
use karst_crypto::sign::{AuthorityKey, RootKey, ROOT_SEED};

const NS_A: &str = "karst-tn-a";
const NS_B: &str = "karst-tn-b";
/// The public segment, where the relay and the coordination server always live.
const NS_PUB: &str = "karst-tn-pub";
/// A NAT in front of each node, present only in the shapes that use one.
const NS_NAT_A: &str = "karst-tn-nata";
const NS_NAT_B: &str = "karst-tn-natb";
/// The carrier's NAT, for [`Shape::DoubleNat`] only — a second translation
/// stage in front of node A's own router.
const NS_CG: &str = "karst-tn-cg";
/// A private segment behind node A — a destination host reachable *only*
/// through a gateway's own forwarding, never directly. Shared by the
/// subnet-router, exit-node, and dual-stack rows, all through node A.
const NS_DEST: &str = "karst-tn-dest";
/// A third node, on the public segment exactly like node A —
/// [`Shape::Flat`]'s own wiring, extended by one participant — for the
/// failover row only: a standby gateway node B's route reassigns to.
const NS_C: &str = "karst-tn-c";
/// The failover row's *second* destination segment, behind node C rather
/// than node A. A distinct namespace from [`NS_DEST`] so both gateways can
/// be live at once during the row, even though [`DEST_PREFIX`] and
/// [`DEST_HOST`] are reused verbatim — each is isolated inside its own
/// namespace, and reusing the addressing is what makes "the same advertised
/// subnet, now behind a different gateway" the row's own point rather than
/// an accident of two unrelated prefixes.
const NS_DEST_C: &str = "karst-tn-dest-c";

/// Everything on the public segment hangs off a bridge in [`NS_PUB`], so the
/// same wiring carries two, three or four participants.
const IP_PUB: &str = "51.75.10.10";
/// Where each node sits when it is *on* the public segment.
const IP_A_PUBLIC: &str = "51.75.10.1";
const IP_B_PUBLIC: &str = "51.75.10.20";
/// The failover row's standby gateway, node C.
const IP_C_PUBLIC: &str = "51.75.10.30";
/// The outside of each NAT.
const NAT_A_OUTER: &str = "51.75.10.2";
const NAT_B_OUTER: &str = "51.75.10.3";
/// And the inside.
const IP_A_PRIVATE: &str = "10.98.1.2";
const NAT_A_INNER: &str = "10.98.1.1";
const IP_B_PRIVATE: &str = "10.98.2.2";
/// Node B's address when it shares node A's private segment — [`Shape::SameLan`].
const IP_B_SAME_LAN: &str = "10.98.1.3";
const NAT_B_INNER: &str = "10.98.2.1";

/// [`attach_destination_lan`]'s segment. `DEST_GATEWAY` is the attaching
/// gateway's own address on it; `DEST_PREFIX` is what the route offer
/// advertises — see [`NS_DEST_C`] for why the failover row reuses these
/// same values on its own, separate segment behind node C.
const DEST_GATEWAY: &str = "10.99.0.1";
const DEST_HOST: &str = "10.99.0.2";
const DEST_PREFIX: &str = "10.99.0.0/24";

/// The carrier's public address, and its side of the shared-space segment.
///
/// **RFC 6598 space is the point of the row, not decoration.** 100.64.0.0/10
/// exists precisely so a carrier can address subscriber routers without
/// spending public addresses or colliding with the RFC 1918 range those routers
/// already use inside. A subscriber's router therefore holds an address that
/// looks routable to anything checking only for RFC 1918, and is not.
const CG_OUTER: &str = "51.75.10.4";
const CG_INNER: &str = "100.64.0.1";
/// Node A's own router's outward address — inside the carrier, not on the
/// internet.
const NAT_A_CG: &str = "100.64.0.2";

/// [`Shape::Nat64`]'s IPv6-only inside: node A's address and its gateway's.
///
/// **Node A holds no IPv4 address at all** on this shape, which is the whole of
/// what makes it a NAT64 row rather than a dual-stack one. `lo` still carries
/// `127.0.0.1`, because the kernel puts it there and a daemon's control socket
/// is a unix socket anyway.
const IP_A_V6: &str = "fd00:11::2";
/// The same address in the form `listen = "{ip}:51820"` needs it. Spelled out
/// rather than built, because a `const fn` that brackets a string is more
/// machinery than one literal is worth.
const IP_A_V6_LISTEN: &str = "[fd00:11::2]";
const NAT64_GW_V6: &str = "fd00:11::1";
/// **The well-known prefix**, and this fixture is entitled to it.
///
/// RFC 6052 §3.1 forbids pairing `64:ff9b::/96` with non-global IPv4 addresses,
/// and `tayga` enforces it — `nat_matrix.rs` uses a local prefix for exactly
/// that reason, since its outside is 10.10.2.0/24. This aquifer's public
/// segment is 51.75.10.0/24, which is global address space, so the realiztic
/// prefix is also the legal one here.
const NAT64_PREFIX: &str = "64:ff9b::/96";
/// `tayga`'s own two addresses and the pool it draws client mappings from.
const NAT64_TAYGA_V4: &str = "192.168.255.1";
/// RFC 7050 §3's name, which is what the node asks a resolver for.
const IPV4ONLY_ARPA: &str = "ipv4only.arpa";
/// Where `ip netns exec` looks for a namespace's own `/etc/resolv.conf`.
const NETNS_ETC: &str = "/etc/netns";
const NAT64_TAYGA_V6: &str = "fd00:64::1";
const NAT64_POOL: &str = "192.168.255.0/24";

const RELAY_PORT: u16 = 8443;
/// A second relay on the same segment, for `ponor-v1.md` §9.1's two rules.
const RELAY_PORT_2: u16 = 8444;
/// The relay's Resurgence reflector — `resurgence-v1.md` §7.6. Its own **UDP** socket,
/// because a NAT maps TCP and UDP separately and the Ponor connection's
/// mapping is not the one Resurgence needs.
const REFLECT_PORT: u16 = 3478;
const SERVER_PORT: u16 = 9443;
/// The fixture's out-of-band control surface. Only the revocation row uses it:
/// there is no other way to change the account while nodes are connected,
/// because the control channel carries node-initiated requests only.
const CONTROL_PORT: u16 = 9444;
/// The netmap poll plus room for one probe interval and convergence — the
/// **fallback** bound for a node whose control connection is not currently
/// live to receive a push, e.g. because it just reconnected. `control.rs`'s
/// `REFRESH` is 60 seconds and a settled node with no live push notices a
/// revocation on the next tick, so this is the floor push is layered on top
/// of rather than a replacement for (GitHub issue [#73](https://github.com/karst-net/karst/issues/73), spec/karst-control-v1.md
/// §5.3.1) — kept here as a documented ceiling, not asserted directly by any
/// row in this file since every row here keeps its connection live.
const REFRESH_BOUND: Duration = Duration::from_secs(75);

/// The bound the deprovisioning push (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)) is actually held to,
/// for a node whose control connection is live when the revocation happens —
/// every row in this file. One push, one out-of-cycle
/// `KarstNetmapRequest`/response round trip, and the datapath teardown that
/// already runs on any netmap change: comfortably inside a few seconds on a
/// loopback-speed test network, and comfortably inside
/// `plans/phase-5/09-exit-criteria.md` §6's 30-second CI gate with room to
/// spare for scheduler jitter under a loaded CI host.
const PUSH_BOUND: Duration = Duration::from_secs(10);

/// Seeds for the nodes' control identities. Fixed, so the relay roster can
/// be written before any daemon has ever run.
const SEED_A: u8 = 0xA1;
const SEED_B: u8 = 0xB2;
/// The failover row's standby gateway, node C.
const SEED_C: u8 = 0xC3;

// ── prerequisites ───────────────────────────────────────────────────────────

fn effective_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))?
                .split_whitespace()
                .nth(2)?
                .parse()
                .ok()
        })
        .unwrap_or(1)
}

/// Everything this fixture needs and does not have.
///
/// `miniupnpd` and `nft` are named because two rows are silently *wrong*
/// without them rather than merely absent: rows 8b and 9 turn on a port mapping
/// being served, and a fixture that cannot serve one would report the product
/// failing to reach a path that is in fact unreachable in that fixture. Finding
/// 23 is what an instrument that lies about its own shape costs. `tayga` and
/// `dnsmasq` are named on the same ground — without the first, the NAT64 row's
/// node A is not on a NAT64 network but on an IPv6 island; without the second
/// it is on one with no DNS64, and the row would report the daemon failing to
/// discover a prefix that nothing was offering.
fn missing_prerequisites() -> Vec<&'static str> {
    let mut missing = Vec::new();
    if effective_uid() != 0 {
        missing.push("root");
    }
    // **Probes that need no privilege**, so this reports what is *installed*
    // rather than what this process may do. `nft list ruleset` would fail as an
    // ordinary user and name `nft` as missing when it is present — a message
    // that sends someone to install a package they already have.
    for (tool, probe) in [
        ("ip", "-Version"),
        ("nft", "--version"),
        ("go", "version"),
        ("python3", "--version"),
        ("miniupnpd", "--help"),
        ("tayga", "--help"),
        ("dnsmasq", "--version"),
        // The revocation row drives the fixture's control surface with it.
        ("curl", "--version"),
    ] {
        if tool == "go" && std::env::var_os("KARST_AQUIFER_TESTSERVER").is_some() {
            continue;
        }
        // `miniupnpd --help` exits non-zero, as usage output usually does, so
        // the test is whether the program ran at all.
        if Command::new(tool).arg(probe).output().is_err() {
            missing.push(tool);
        }
    }
    missing
}

/// Whether to run, **and a refusal to be quietly green**.
///
/// Skipping is for a developer without the tooling. In CI it must fail instead:
/// a privileged suite that skips itself is a suite that passes while testing
/// nothing, which is the exact failure mode `ci.yml`'s TUN job comments warn
/// about one layer down. `KARST_REQUIRE_PREREQUISITES=1` is how CI says "these
/// are supposed to be here" — so a runner image that stops shipping `miniupnpd`
/// turns the matrix red instead of turning it into a no-op.
fn have_prerequisites() -> bool {
    let missing = missing_prerequisites();
    if missing.is_empty() {
        return true;
    }
    assert!(
        std::env::var_os("KARST_REQUIRE_PREREQUISITES").is_none(),
        "KARST_REQUIRE_PREREQUISITES is set, so skipping is not allowed — \
         missing: {missing:?}"
    );
    eprintln!("skipping: missing {missing:?}");
    false
}

fn sh(args: &[&str]) -> bool {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn must(args: &[&str]) {
    let out = Command::new(args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|e| panic!("failed to run {args:?}: {e}"));
    assert!(
        out.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn repo() -> String {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../..").to_owned()
}

fn bin(name: &str) -> String {
    if let Some(directory) = std::env::var_os("KARST_AQUIFER_BIN_DIR") {
        let p = PathBuf::from(directory).join(name);
        assert!(
            p.is_file(),
            "KARST_AQUIFER_BIN_DIR must contain {name}: {}",
            p.display()
        );
        return p.to_string_lossy().into_owned();
    }
    // Walk up from the test executable to the first directory holding it,
    // rather than assuming a fixed depth: cargo has put test executables in
    // target/<profile>/deps/ and, from Rust 1.100, in
    // target/<profile>/build/<package>/<hash>/out/. `is_file` matters: the
    // newer layout has a target/<profile>/build/<package>/ *directory* that
    // can share a binary's name. Derived rather than hard-coded so a
    // `--release` run works.
    let exe = std::env::current_exe().expect("test binary path");
    let Some(p) = exe
        .ancestors()
        .skip(1)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
    else {
        panic!(
            "{name} is missing from every directory above {} — build the workspace first",
            exe.display()
        );
    };
    p.to_string_lossy().into_owned()
}

// ── the fixture ─────────────────────────────────────────────────────────────

/// Tears down everything, however the test ended.
struct Aquifer {
    dir: PathBuf,
    /// The relay and the coordination server, which run for the whole test.
    services: Vec<Child>,
    /// The daemons, by tag. **Not a `Vec`**: node A is restarted below, and an
    /// earlier version of this popped the most recently spawned child instead —
    /// which was B. The second A then collided with the first one's TUN device
    /// and the whole thing timed out with `TUNSETIFF: Device or resource busy`.
    nodes: Vec<(String, Child)>,
}

impl Drop for Aquifer {
    fn drop(&mut self) {
        for c in self
            .nodes
            .iter_mut()
            .map(|(_, c)| c)
            .chain(&mut self.services)
        {
            let _ = c.kill();
            let _ = c.wait();
        }
        // NS_NAT too, even in the topologies that never create it: deleting a
        // namespace that is not there is free, and an earlier version listed
        // only the two it knew about and left the third behind.
        for ns in [
            NS_A, NS_B, NS_PUB, NS_NAT_A, NS_NAT_B, NS_CG, NS_DEST, NS_C, NS_DEST_C,
        ] {
            let _ = sh(&["ip", "netns", "del", ns]);
            // The NAT64 row writes a per-namespace `resolv.conf` under `/etc`,
            // which is the one thing this fixture leaves outside its own
            // namespaces and temporary directory. Removing all six costs
            // nothing and means the cleanup cannot drift from the row that
            // needs it.
            let _ = std::fs::remove_dir_all(Path::new(NETNS_ETC).join(ns));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Aquifer {
    fn launch(&self, ns: &str, program: &str, args: &[&str], log: &str) -> Child {
        let path = self.dir.join(log);
        let out = std::fs::File::create(&path).expect("log file");
        let err = out.try_clone().expect("log file");
        let mut argv = vec!["netns", "exec", ns, program];
        argv.extend_from_slice(args);
        Command::new("ip")
            .args(&argv)
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {program}: {e}"))
    }

    fn spawn_service(&mut self, ns: &str, program: &str, args: &[&str], log: &str) {
        let child = self.launch(ns, program, args, log);
        self.services.push(child);
    }

    /// Stop a daemon and wait for its TUN device to go with it.
    ///
    /// The device is removed when the last descriptor closes, which is after
    /// the process is reaped — so restarting immediately races the kernel, and
    /// the loser reports `TUNSETIFF: Device or resource busy`.
    fn stop_node(&mut self, tag: &str, ns: &str) {
        let Some(at) = self.nodes.iter().position(|(t, _)| t == tag) else {
            return;
        };
        let (_, mut child) = self.nodes.remove(at);
        let _ = child.kill();
        let _ = child.wait();

        let device = format!("karst-tn{tag}");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if !sh(&["ip", "netns", "exec", ns, "ip", "link", "show", &device]) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("{device} outlived the daemon that created it");
    }

    /// The OS pid of the daemon currently running under `tag`, straight from
    /// the `Child` this fixture itself spawned — no IPC round trip, so it
    /// cannot land on a different process than the one `self.nodes` holds.
    fn pid(&self, tag: &str) -> Option<u32> {
        self.nodes
            .iter()
            .find(|(t, _)| t == tag)
            .map(|(_, c)| c.id())
    }

    fn log(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
    }
}

/// The node's ML-DSA-87 public key, for the relay roster — derived here rather
/// than read back from a running daemon, so the roster exists before it does.
fn node_public(seed: u8) -> Vec<u8> {
    let id = karstd::control::Identity::from_seed(&[seed; 32]);
    <karstd::control::Identity as karst_control_client::transport::Signer>::public_key(&id)
}

/// The compact log produced by the offline root/bootstrap and authority
/// signing ceremony for node A. The Go server only verifies and distributes
/// these bytes; it is never given a private Bedrock key.
fn offline_ceremony_for_node_a() -> Vec<u8> {
    let root = RootKey::from_seed(&[0xC1; ROOT_SEED]).expect("root");
    let authority = AuthorityKey::from_seed(&[0xD2; 32]).expect("authority");
    let identity = karstd::control::Identity::from_seed(&[SEED_A; 32]);
    let static_keys = karst_noise::handshake::StaticKeys::from_seed(&[SEED_A; 64]);

    let mut builder = Builder::new();
    let (genesis, input) = builder.prepare(
        1_000,
        Op::Genesis,
        genesis_body(
            "fixture.karst.",
            &[root.public_key()],
            1,
            &[authority.public_key()],
            1,
            &[],
        ),
    );
    builder
        .commit(
            genesis,
            vec![Signature {
                signer_index: 0,
                sig: root.sign(&input).expect("root signs genesis"),
            }],
        )
        .expect("commit genesis");

    let (node_sign, input) = builder.prepare(
        1_001,
        Op::NodeSign,
        node_sign_body(
            &identity.handle(),
            &identity.public_key(),
            &static_keys.kem_pk.to_bytes(),
            0,
            0,
        ),
    );
    builder
        .commit(
            node_sign,
            vec![Signature {
                signer_index: 0,
                sig: authority.sign(&input).expect("authority signs node"),
            }],
        )
        .expect("commit node-sign");
    encode_log(&builder.into_entries())
}

fn write_secret(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, text).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Where the two nodes sit relative to one another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    /// Both nodes on the public segment. A direct path needs no hole punching —
    /// the baseline that proves the rest of the stack before a NAT is added.
    Flat,
    /// Node A behind a port-restricted cone; node B public.
    ///
    /// The address A advertises is private and useless to B, so a direct path
    /// can only come from B learning A's *mapped* address from the probe that
    /// arrives through the NAT.
    NatA,
    /// **Both** nodes behind port-restricted cones — two laptops on two home
    /// networks, which is the ordinary case rather than an exotic one.
    ///
    /// Neither can name an address the other can reach, and neither learns its
    /// own mapped address from anywhere, because nothing has yet told it: the
    /// relay speaks TCP and Ponor has no frame for reporting an observed
    /// address. PLAN.md §6 lists "STUN against our relays" as the piece that
    /// closes this and it is unbuilt, so the honest expectation is a permanent
    /// relay path — and this row exists to hold that behavior to *graceful*,
    /// which is the other half of the exit criterion.
    BothNat,
    /// Node A behind a **symmetric** NAT; node B public.
    ///
    /// A's mapped port differs per destination, so its reflexive address — the
    /// mapping toward the *reflector* — is worthless to B, and every candidate
    /// A can name is either private or wrong. The direct path exists anyway,
    /// and the reason is worth stating: B is publicly reachable, so A's probe
    /// crosses first and B adopts the address it *arrived from*. That address
    /// is the mapping toward B specifically, which is the only one that works.
    ///
    /// This is the row that separates "symmetric NAT" from "hopeless". Half of
    /// the symmetric cases in §6's matrix have a reachable peer on the far
    /// side, and those are direct today with nothing added.
    SymmetricA,
    /// **Both** nodes behind symmetric NATs — the CGNAT-to-CGNAT row the exit
    /// criterion names.
    ///
    /// Neither reflexive address predicts the mapping the other side needs,
    /// because a symmetric NAT allocates per destination and neither node has
    /// ever sent to the other. Port prediction is the piece that would close
    /// it (PLAN.md §6, `resurgence-v1.md` §12.4) and it is unbuilt, so the honest
    /// expectation today is a permanent relay path.
    ///
    /// **The row is here while it still fails to go direct**, because the
    /// assertion that matters in the meantime is the one that catches the worse
    /// outcome: claiming `direct` on an address that does not carry traffic.
    /// When port prediction lands, this row's expectation changes and nothing
    /// else about it does.
    BothSymmetric,
    /// Node A behind a symmetric NAT that **also offers an explicit port
    /// mapping**; node B behind a different symmetric NAT.
    ///
    /// This is the restated third exit criterion in one row. A's reflexive
    /// address is still the mapping toward the reflector and still useless to
    /// B, but A can now advertise something stronger than a reflexive report:
    /// the port its own gateway is holding open on purpose. B probes that
    /// mapped address, A learns B from the probe that arrives through it, and
    /// the pair upgrades to a direct path without prediction.
    SymmetricAndMapped,
    /// **Both nodes behind the same NAT, on one private segment.**
    ///
    /// Two laptops on one home network — as ordinary as [`Shape::BothNat`] and
    /// missing from the matrix until now. The interesting part is that the
    /// obvious path does *not* work: both nodes learn a reflexive address from
    /// the relay, both advertise it, and both then probe **the NAT's own outer
    /// address**, which Linux does not loop back.
    /// `crates/karst-resurgence/tests/nat_matrix.rs` pins that separately —
    /// `a_masquerading_nat_does_not_hairpin`.
    ///
    /// So this row goes direct over the **private** addresses, and that is what
    /// it asserts: each node must end up holding the other's `10.98.1.x`
    /// address, not the NAT's. It is the row that makes `resurgence-v1.md` §7.2's
    /// interface-address tier load-bearing rather than decorative — on this
    /// topology it is the only tier that works, and a node advertising only
    /// reflexive addresses would relay two machines on the same desk through
    /// the internet.
    SameLan,
    /// Node A behind a NAT that forwards **no UDP at all**; node B public.
    ///
    /// The corporate-firewall case, and the only row that tests the second exit
    /// criterion on its own terms: Resurgence cannot work, so the relay is not a
    /// fallback that discovery happens to lose out to — it is the only path
    /// there is, and traffic has to cross it losslessly and stay there.
    UdpBlocked,
    /// Node A behind a symmetric NAT; node B behind an **address-restricted**
    /// cone.
    ///
    /// The row that shows [`Shape::BothSymmetric`] is a statement about a
    /// *pair*, not about symmetric NATs. A's mapped port is unpredictable, so B
    /// can never name it — but an address-restricted cone does not ask it to.
    /// It admits any port from an address it has already sent to, and B has
    /// sent to A's outer address, so A's probe is let in on the first attempt
    /// from a port nobody predicted.
    ///
    /// **The reflector is load-bearing here in a way that is easy to miss.**
    /// A's reflexive address is the mapping toward the reflector and is a dead
    /// letter as a destination — B's probe to it is dropped. Its value is that
    /// it makes B *send toward A's outer address at all*, which is what opens
    /// B's filter. A useless candidate doing useful work, and the reason
    /// §7.2's tiers keep addresses that have never answered.
    SymmetricAndAddressRestricted,
    /// Node A behind a symmetric NAT; node B behind a **port-restricted** cone.
    ///
    /// Tailscale's "hard/easy" pairing, and the common real one: a subscriber
    /// on CGNAT talking to somebody on an ordinary home router. It is missing
    /// from the first six rows and it is the case the literature's
    /// birthday-paradox technique actually targets.
    ///
    /// Contrast with [`Shape::SymmetricAndAddressRestricted`], which differs by
    /// one word in B's filter and goes direct. Here B's NAT checks the source
    /// *port* as well as the address, and A's probe arrives from a port B never
    /// sent to, so nothing crosses in either direction.
    SymmetricAndPortRestricted,
    /// The same pairing, with **B's home router offering a port mapping** —
    /// row 8 with the one capability the real version of B usually has.
    ///
    /// This row exists because the row above it is not, in the end, a statement
    /// about what Karst can reach: it is a statement about what a NAT with no
    /// port-mapping service can be made to admit. Separating the two is the
    /// point. The pairing is the common one, so leaving it recorded as "does
    /// not connect" without saying *under what conditions* is the kind of
    /// summary that is true and useless.
    ///
    /// **What closes it is not a new address.** A cone's external port is
    /// stable, so B already advertises a reachable address in the reflexive
    /// tier and A already probes it; the row fails because B's NAT refuses a
    /// datagram from a source port B never sent to. The mapping's inbound half
    /// is an endpoint-independent DNAT, and *that* is what lets A's probe
    /// through — after which B adopts the source it arrived from, which is A's
    /// symmetric mapping toward B specifically, the one allocation that works.
    ///
    /// So the fourth candidate tier (`resurgence-v1.md` §7.2) is **not** the operative
    /// part here, which is the opposite of [`Shape::SymmetricAndMapped`]. Both
    /// rows need a mapping and they need it for different reasons; a summary
    /// that said "explicit port mapping fixes both" would be right by accident.
    SymmetricAndPortRestrictedMapped,
    /// Node A behind **two** translation stages — its own router, behind a
    /// carrier's — with node B public.
    ///
    /// The exit criterion names double NAT by name, and until now it existed
    /// only in `crates/karst-resurgence/tests/nat_matrix.rs`, which pins how such a
    /// path treats a *datagram* and says nothing about what a node does on one.
    /// Every other row with a NAT has exactly one translation, so nothing in
    /// this tree had ever run a daemon behind a second.
    ///
    /// **The direct path is reached the way [`Shape::SymmetricA`] reaches it**,
    /// which is what makes the row a measurement rather than a hope: B is
    /// publicly reachable, so A's probe crosses first and B adopts the address
    /// it arrived from. Two stages do not change that argument — they only
    /// change which address it is. What the row establishes is that the address
    /// B ends up holding is the **carrier's**, two translations out, and not
    /// either of the two closer ones that also exist and cannot work.
    ///
    /// **And it is where the port-mapping client meets the case it cannot
    /// help.** A's router is a real gateway serving PCP, and it is behind
    /// carrier equipment, so every mapping it could grant would name an address
    /// in RFC 6598 space that no peer can reach. `miniupnpd` refuses on exactly
    /// that ground — "Reserved / private IP address … Port forwarding is
    /// impossible", answering `NETWORK_FAILURE` rather than granting something
    /// useless — so the row asserts that `karstd` ends with **no mapping and a
    /// stated reason**, which is a different outcome from having found no
    /// gateway at all.
    DoubleNat,
    /// Node A on an **IPv6-only** network behind a NAT64 translator; node B
    /// public IPv4.
    ///
    /// The last shape §6's matrix names and the last one built. It differs from
    /// every other row in kind rather than degree: elsewhere node A cannot be
    /// *addressed*, and here it cannot address *anyone*. Every literal it is
    /// handed — the control server from its own configuration, the relay from
    /// the netmap, the peer from a call-me-maybe — is an IPv4 address, and node
    /// A has no IPv4 route to reach one with.
    ///
    /// **What the row therefore measures is whether Karst can name a
    /// destination it can reach**, which is a question no other topology asks.
    /// A NAT64 network answers it with the prefix: `prefix::v4` is the IPv6
    /// address the translator turns back into the IPv4 one, so a node that
    /// knows the prefix can reach the whole IPv4 internet and a node that does
    /// not is confined to its own segment. GitHub issue [#50](https://github.com/karst-net/karst/issues/50) recorded that nothing
    /// in Karst learned a prefix; GitHub issue [#51](https://github.com/karst-net/karst/issues/51) is what running this row for
    /// the first time found.
    ///
    /// Expected direct, and for the same reason as [`Shape::NatA`]: the
    /// masquerade behind the translator is an ordinary port-restricted cone, B
    /// is publicly reachable, so A's probe crosses first and B adopts the
    /// address it arrived from. The translation is invisible to B, which is the
    /// interesting half — B holds a plain IPv4 address for a peer that has none.
    Nat64,
}

/// How a NAT allocates external ports, and what it lets back through.
///
/// The distinction that matters to Resurgence is whether one external port is reused
/// across destinations. `crates/karst-resurgence/tests/nat_matrix.rs` pins each of
/// these behaviors with a negative assertion before any of them is used to
/// draw a conclusion about the product — finding 23 is what that discipline
/// costs when it is skipped.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavor {
    /// Linux's default masquerade: one external port reused across
    /// destinations, return traffic accepted per flow.
    PortRestrictedCone,
    /// `masquerade fully-random`: a fresh, unpredictable external port per
    /// destination.
    Symmetric,
    /// A symmetric NAT that also runs `miniupnpd`, so the node behind it can
    /// reserve its datapath port explicitly.
    SymmetricWithPortMapping,
    /// A port-restricted cone that also runs `miniupnpd` — **an ordinary home
    /// router**, which is the point of the flavor.
    ///
    /// The mapping does something different here than it does on a symmetric
    /// NAT, and the difference is the whole of row 8b. A cone's external port
    /// is already stable, so the node behind it already advertises a *correct*
    /// address; what it cannot do is accept a datagram from a port it has never
    /// sent to. The mapping's **inbound** half — an endpoint-independent DNAT —
    /// is what removes that filter. On a symmetric NAT the mapping is valuable
    /// for the opposite reason: it makes an address knowable that otherwise is
    /// not.
    PortRestrictedWithPortMapping,
    /// A cone that drops every forwarded UDP datagram in both directions. TCP
    /// still crosses, so Ponor and the control channel are unaffected.
    UdpBlocked,
    /// Endpoint-independent mapping **and** endpoint-independent *port*
    /// filtering: any source port from an address this NAT has sent to is
    /// admitted.
    ///
    /// Linux gives no such mode, so it is built rather than configured — a
    /// static `dnat` for the datapath port, and a `seen` set of contacted
    /// addresses driving the forward chain. The same construction as
    /// `nat_matrix.rs`'s row of the same name, which pins that it admits a new
    /// port and still refuses a new address.
    AddressRestrictedCone,
}

/// What a topology is expected to reach, and how long it is given to get there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// A direct path in both directions, within `budget`.
    Direct,
    /// The relay, permanently. Traffic must still cross it, and the pair must
    /// **not** claim a direct path it cannot actually use.
    Relay,
}

impl Shape {
    fn expect(self) -> Expect {
        match self {
            Self::Flat
            | Self::NatA
            | Self::BothNat
            | Self::SymmetricA
            | Self::SymmetricAndMapped
            | Self::SymmetricAndAddressRestricted
            | Self::SymmetricAndPortRestrictedMapped
            | Self::DoubleNat
            | Self::Nat64
            | Self::SameLan => Expect::Direct,
            // **Not "not yet".** §7.7's birthday-paradox port search is the
            // only technique that reaches this row without help from the NAT,
            // and it was specified, implemented, measured and then *declined*
            // on 2026-08-19 — 64% after eight minutes at §7.5's allowance, and
            // it needs a datapath change against §4's single shared socket
            // (finding 28). The row above it is what the same pairing does when
            // B's router offers a mapping, which is the answer this project
            // adopted for it.
            Self::BothSymmetric | Self::UdpBlocked | Self::SymmetricAndPortRestricted => {
                Expect::Relay
            }
        }
    }

    /// How long the pair is given to reach [`Expect::Direct`].
    ///
    /// Longer for the doubly-NATed row: it needs a `Reflect` round trip to each
    /// node before either has anything worth advertising.
    fn budget(self) -> Duration {
        Duration::from_secs(match self {
            Self::BothNat
            | Self::SymmetricAndMapped
            | Self::SymmetricAndAddressRestricted
            | Self::SymmetricAndPortRestrictedMapped => 210,
            _ => 150,
        })
    }
}

/// One end of a veth, and where it goes.
#[derive(Clone, Copy)]
struct End<'a> {
    dev: &'a str,
    ns: &'a str,
    ip: Option<&'a str>,
}

/// Build the namespaces, and return the addresses the two nodes listen on.
fn build_topology(net: &mut Aquifer, shape: Shape) -> (&'static str, &'static str) {
    for ns in [
        NS_A, NS_B, NS_PUB, NS_NAT_A, NS_NAT_B, NS_CG, NS_DEST, NS_C, NS_DEST_C,
    ] {
        let _ = sh(&["ip", "netns", "del", ns]);
    }
    for ns in [NS_A, NS_B, NS_PUB] {
        must(&["ip", "netns", "add", ns]);
        must(&nsr(ns, &["ip", "link", "set", "lo", "up"]));
    }

    // The public segment: a bridge the servers and everything public attach to.
    must(&nsr(
        NS_PUB,
        &["ip", "link", "add", "ktn-br", "type", "bridge"],
    ));
    must(&nsr(NS_PUB, &["ip", "link", "set", "ktn-br", "up"]));
    let cidr = format!("{IP_PUB}/24");
    must(&nsr(NS_PUB, &["ip", "addr", "add", &cidr, "dev", "ktn-br"]));

    // One NAT with both nodes behind it is a different shape rather than a
    // different flavor, so it gets its own builder instead of a third arm in
    // each of the two matches below.
    if shape == Shape::SameLan {
        return build_same_lan(net);
    }
    // Two translation stages is a different shape rather than a different
    // flavor, by the same argument as the row above: `nat_in_front_of` puts a
    // NAT's outward leg on the public bridge, and this one's belongs on the
    // carrier's segment.
    if shape == Shape::DoubleNat {
        return build_double_nat(net);
    }
    // An IPv6-only inside is a topology rather than a NAT flavor: `nat_rules`
    // configures how a translation allocates ports, and this row changes which
    // address family arrives at it in the first place.
    if shape == Shape::Nat64 {
        return build_nat64(net);
    }

    // Node A is behind a NAT in every shape but `Flat`; only the flavor
    // changes.
    let ip_a = match shape {
        // Handled by their own builders above, which return before this match.
        // Spelled out rather than caught by a wildcard so that adding a shape
        // is a compile error here, which is how every other arm behaves.
        Shape::SameLan => unreachable!("same-LAN is built by its own function"),
        Shape::DoubleNat => unreachable!("double NAT is built by its own function"),
        Shape::Nat64 => unreachable!("NAT64 is built by its own function"),
        Shape::Flat => {
            public_leg("ktn-a", NS_A, IP_A_PUBLIC);
            IP_A_PUBLIC
        }
        Shape::NatA
        | Shape::BothNat
        | Shape::SymmetricA
        | Shape::BothSymmetric
        | Shape::SymmetricAndMapped
        | Shape::UdpBlocked
        | Shape::SymmetricAndAddressRestricted
        | Shape::SymmetricAndPortRestricted
        | Shape::SymmetricAndPortRestrictedMapped => {
            let flavor = flavor_for_a(shape);
            nat_in_front_of(
                net,
                "a",
                NS_NAT_A,
                NAT_A_OUTER,
                NAT_A_INNER,
                NS_A,
                IP_A_PRIVATE,
                flavor,
            );
            IP_A_PRIVATE
        }
    };
    let ip_b = match shape {
        // Handled by their own builders above, which return before this match.
        // Spelled out rather than caught by a wildcard so that adding a shape
        // is a compile error here, which is how every other arm behaves.
        Shape::SameLan => unreachable!("same-LAN is built by its own function"),
        Shape::DoubleNat => unreachable!("double NAT is built by its own function"),
        Shape::Nat64 => unreachable!("NAT64 is built by its own function"),
        Shape::Flat | Shape::NatA | Shape::SymmetricA | Shape::UdpBlocked => {
            public_leg("ktn-b", NS_B, IP_B_PUBLIC);
            IP_B_PUBLIC
        }
        Shape::BothNat
        | Shape::BothSymmetric
        | Shape::SymmetricAndMapped
        | Shape::SymmetricAndAddressRestricted
        | Shape::SymmetricAndPortRestricted
        | Shape::SymmetricAndPortRestrictedMapped => {
            let flavor = flavor_for_b(shape);
            nat_in_front_of(
                net,
                "b",
                NS_NAT_B,
                NAT_B_OUTER,
                NAT_B_INNER,
                NS_B,
                IP_B_PRIVATE,
                flavor,
            );
            IP_B_PRIVATE
        }
    };
    (ip_a, ip_b)
}

/// How node A's NAT allocates ports, for every shape [`build_topology`]
/// builds it a NAT at all — split out so that match stays short enough to
/// read alongside the six other things `build_topology` already does.
fn flavor_for_a(shape: Shape) -> Flavor {
    match shape {
        Shape::SymmetricAndMapped => Flavor::SymmetricWithPortMapping,
        Shape::SymmetricA
        | Shape::BothSymmetric
        | Shape::SymmetricAndAddressRestricted
        | Shape::SymmetricAndPortRestricted
        | Shape::SymmetricAndPortRestrictedMapped => Flavor::Symmetric,
        Shape::UdpBlocked => Flavor::UdpBlocked,
        _ => Flavor::PortRestrictedCone,
    }
}

/// The same for node B's NAT — [`flavor_for_a`]'s reasoning, mirrored.
fn flavor_for_b(shape: Shape) -> Flavor {
    match shape {
        Shape::SymmetricAndMapped | Shape::BothSymmetric => Flavor::Symmetric,
        Shape::SymmetricAndAddressRestricted => Flavor::AddressRestrictedCone,
        Shape::SymmetricAndPortRestrictedMapped => Flavor::PortRestrictedWithPortMapping,
        _ => Flavor::PortRestrictedCone,
    }
}

/// A gateway's destination LAN: a private segment behind `gateway_ns`,
/// reachable only through that node's own gateway forwarding.
///
/// **No bridge, unlike [`build_same_lan`].** That row puts two Karst nodes on
/// one inside segment on purpose — the point is that neither is privileged
/// over the other. Here there is exactly one thing behind the gateway and
/// nothing else needs to share the segment, so a bare veth is the whole
/// topology.
///
/// **No manual `ip_forward` or masquerade rule, on purpose.** Enabling
/// forwarding here would test the fixture's own plumbing instead of the
/// gateway's own `gateway::Manager` — the row exists to prove that
/// reconciling a route offer with `role = Gateway` is what turns a plain
/// node into a router, not to assume it and check the traffic crosses.
///
/// **The destination host's own default route, not a route to any specific
/// overlay prefix.** The test route offer that names this segment sets
/// `masquerade = true`, so every packet the destination host ever sees from
/// the recipient arrives already rewritten to the gateway's own address on
/// this segment (`DEST_GATEWAY`) — an ordinary host on an ordinary LAN, with
/// one neighbor, needs nothing more specific than a default route to answer
/// it.
fn attach_destination_lan_to(gateway_ns: &str, dest_ns: &str, gw_dev: &str, dest_dev: &str) {
    must(&["ip", "netns", "add", dest_ns]);
    must(&nsr(dest_ns, &["ip", "link", "set", "lo", "up"]));
    veth(
        End {
            dev: gw_dev,
            ns: gateway_ns,
            ip: Some(DEST_GATEWAY),
        },
        End {
            dev: dest_dev,
            ns: dest_ns,
            ip: Some(DEST_HOST),
        },
    );
    must(&nsr(
        dest_ns,
        &["ip", "route", "add", "default", "via", DEST_GATEWAY],
    ));
}

/// The subnet-router, exit-node, and dual-stack rows' shared shape: node A's
/// own destination LAN, via [`attach_destination_lan_to`].
fn attach_destination_lan() {
    attach_destination_lan_to(NS_A, NS_DEST, "ktn-a-dest", "ktn-dest-a");
}

/// Both nodes on one private segment behind a single NAT.
///
/// The inside is a bridge rather than two routed subnets, because two laptops
/// on one home network are on one segment — and the distinction is the whole
/// row. Across two subnets the NAT would merely *forward* between them, which
/// works trivially and would prove nothing about the case being measured.
fn build_same_lan(net: &mut Aquifer) -> (&'static str, &'static str) {
    must(&["ip", "netns", "add", NS_NAT_A]);
    must(&nsr(NS_NAT_A, &["ip", "link", "set", "lo", "up"]));

    // Outside: one leg to the public bridge, as every other NATed shape.
    veth(
        End {
            dev: "ktn-ao",
            ns: NS_NAT_A,
            ip: Some(NAT_A_OUTER),
        },
        End {
            dev: "ktn-aop",
            ns: NS_PUB,
            ip: None,
        },
    );
    must(&nsr(
        NS_PUB,
        &["ip", "link", "set", "ktn-aop", "master", "ktn-br"],
    ));
    must(&nsr(
        NS_NAT_A,
        &["ip", "route", "add", "default", "via", IP_PUB],
    ));

    // Inside: a bridge holding both nodes.
    must(&nsr(
        NS_NAT_A,
        &["ip", "link", "add", "ktn-lan", "type", "bridge"],
    ));
    must(&nsr(NS_NAT_A, &["ip", "link", "set", "ktn-lan", "up"]));
    let inner = format!("{NAT_A_INNER}/24");
    must(&nsr(
        NS_NAT_A,
        &["ip", "addr", "add", &inner, "dev", "ktn-lan"],
    ));
    for (ns, dev, br, ip) in [
        (NS_A, "ktn-an", "ktn-ai", IP_A_PRIVATE),
        (NS_B, "ktn-bn", "ktn-bi", IP_B_SAME_LAN),
    ] {
        veth(
            End {
                dev,
                ns,
                ip: Some(ip),
            },
            End {
                dev: br,
                ns: NS_NAT_A,
                ip: None,
            },
        );
        must(&nsr(
            NS_NAT_A,
            &["ip", "link", "set", br, "master", "ktn-lan"],
        ));
        must(&nsr(
            ns,
            &["ip", "route", "add", "default", "via", NAT_A_INNER],
        ));
    }

    must(&nsr(
        NS_NAT_A,
        &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
    ));
    let _ = net;
    nat_rules(
        NS_NAT_A,
        "ktn-ao",
        "ktn-lan",
        IP_A_PRIVATE,
        NAT_A_OUTER,
        Flavor::PortRestrictedCone,
    );
    (IP_A_PRIVATE, IP_B_SAME_LAN)
}

/// Node A behind its own router, behind a carrier's — [`Shape::DoubleNat`].
///
/// Four namespaces on A's side of the wire: the node, its router, the carrier,
/// and the public segment. The stages are deliberately **different flavors**,
/// because that is what the deployment is: an ordinary consumer masquerade at
/// home, and carrier equipment that scatters ports. Two cones would make the
/// row a long path rather than a hard one.
///
/// The carrier gets **no route toward the subscriber's LAN**, and that is not
/// an omission. A real carrier has none: the subscriber's router has already
/// translated 10.98.1.2 into its own [`NAT_A_CG`] address before anything
/// reaches the carrier, and the return path is conntrack's, not routing's.
fn build_double_nat(net: &mut Aquifer) -> (&'static str, &'static str) {
    for ns in [NS_CG, NS_NAT_A] {
        must(&["ip", "netns", "add", ns]);
        must(&nsr(ns, &["ip", "link", "set", "lo", "up"]));
    }

    // The carrier's outward leg, on the public bridge like every other NAT's.
    veth(
        End {
            dev: "ktn-cgo",
            ns: NS_CG,
            ip: Some(CG_OUTER),
        },
        End {
            dev: "ktn-cgop",
            ns: NS_PUB,
            ip: None,
        },
    );
    must(&nsr(
        NS_PUB,
        &["ip", "link", "set", "ktn-cgop", "master", "ktn-br"],
    ));
    must(&nsr(
        NS_CG,
        &["ip", "route", "add", "default", "via", IP_PUB],
    ));

    // The shared-space segment between the carrier and the subscriber's router.
    veth(
        End {
            dev: "ktn-cgi",
            ns: NS_CG,
            ip: Some(CG_INNER),
        },
        End {
            dev: "ktn-ao",
            ns: NS_NAT_A,
            ip: Some(NAT_A_CG),
        },
    );
    must(&nsr(
        NS_NAT_A,
        &["ip", "route", "add", "default", "via", CG_INNER],
    ));

    // And the subscriber's LAN, holding node A alone.
    veth(
        End {
            dev: "ktn-ai",
            ns: NS_NAT_A,
            ip: Some(NAT_A_INNER),
        },
        End {
            dev: "ktn-an",
            ns: NS_A,
            ip: Some(IP_A_PRIVATE),
        },
    );
    must(&nsr(
        NS_A,
        &["ip", "route", "add", "default", "via", NAT_A_INNER],
    ));

    for ns in [NS_CG, NS_NAT_A] {
        must(&nsr(
            ns,
            &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
        ));
    }
    // Stage one: the subscriber's own router, an ordinary cone.
    nat_rules(
        NS_NAT_A,
        "ktn-ao",
        "ktn-ai",
        IP_A_PRIVATE,
        NAT_A_CG,
        Flavor::PortRestrictedCone,
    );
    // Stage two: the carrier's, symmetric — which is what makes this the hard
    // shape and not merely a long one. What sits behind it is the router, so
    // that is the address named here.
    nat_rules(
        NS_CG,
        "ktn-cgo",
        "ktn-cgi",
        NAT_A_CG,
        CG_OUTER,
        Flavor::Symmetric,
    );

    // **The router serves PCP and can grant nothing**, which is the case the
    // row exists to put in front of the port-mapping client. Started here
    // rather than through a `Flavor`, because the mapping flavors also pin a
    // fixed source translation for the mapping to be consistent with, and there
    // is going to be no mapping.
    start_miniupnpd(net, "a", NS_NAT_A, "ktn-ao", "ktn-ai", IP_A_PRIVATE);

    public_leg("ktn-b", NS_B, IP_B_PUBLIC);
    (IP_A_PRIVATE, IP_B_PUBLIC)
}

/// Attach a namespace directly to the public bridge.
/// An IPv6-only node behind a NAT64 translator, and a public IPv4 peer.
///
/// Built the way `crates/karst-resurgence/tests/nat_matrix.rs` builds its instrument
/// row, and deliberately so: `tayga` does the protocol translation and an
/// **ordinary masquerade** behind it does the port sharing, so the NAT
/// semantics this row runs a daemon on are the ones that file has already
/// characterized rather than a second implementation's taken on trust.
/// GitHub issue [#32](https://github.com/karst-net/karst/issues/32) records why, and why an out-of-tree kernel module was not
/// needed to get here.
///
/// Node A's namespace gets **no IPv4 address**. That is the entire fixture in
/// one sentence — everything the row goes on to measure follows from a node
/// that cannot send an IPv4 packet no matter what address it is given.
fn build_nat64(net: &mut Aquifer) -> (&'static str, &'static str) {
    must(&["ip", "netns", "add", NS_NAT_A]);
    must(&nsr(NS_NAT_A, &["ip", "link", "set", "lo", "up"]));

    // Outside: IPv4 only, onto the public bridge, exactly as every other NATed
    // shape attaches.
    veth(
        End {
            dev: "ktn-ao",
            ns: NS_NAT_A,
            ip: Some(NAT_A_OUTER),
        },
        End {
            dev: "ktn-aop",
            ns: NS_PUB,
            ip: None,
        },
    );
    must(&nsr(
        NS_PUB,
        &["ip", "link", "set", "ktn-aop", "master", "ktn-br"],
    ));
    must(&nsr(
        NS_NAT_A,
        &["ip", "route", "add", "default", "via", IP_PUB],
    ));

    // Inside: IPv6 only. `nodad` because duplicate-address detection would
    // otherwise hold the address tentative for a second, and a bind to it fails
    // with EADDRNOTAVAIL while it is — a race the daemon would lose.
    veth(
        End {
            dev: "ktn-ai",
            ns: NS_NAT_A,
            ip: None,
        },
        End {
            dev: "ktn-an",
            ns: NS_A,
            ip: None,
        },
    );
    let gw = format!("{NAT64_GW_V6}/64");
    let node = format!("{IP_A_V6}/64");
    must(&nsr(
        NS_NAT_A,
        &["ip", "-6", "addr", "add", &gw, "dev", "ktn-ai", "nodad"],
    ));
    must(&nsr(NS_NAT_A, &["ip", "link", "set", "ktn-ai", "up"]));
    must(&nsr(
        NS_A,
        &["ip", "-6", "addr", "add", &node, "dev", "ktn-an", "nodad"],
    ));
    must(&nsr(NS_A, &["ip", "link", "set", "ktn-an", "up"]));
    must(&nsr(
        NS_A,
        &["ip", "-6", "route", "add", "default", "via", NAT64_GW_V6],
    ));

    must(&nsr(
        NS_NAT_A,
        &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
    ));
    must(&nsr(
        NS_NAT_A,
        &[
            "sh",
            "-c",
            "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding",
        ],
    ));

    start_translator(net);
    start_dns64(net);
    public_leg("ktn-b", NS_B, IP_B_PUBLIC);

    (IP_A_V6_LISTEN, IP_B_PUBLIC)
}

/// A resolver that answers `ipv4only.arpa` the way a DNS64 resolver does, and
/// a `resolv.conf` inside node A's namespace that points at it.
///
/// **This is the fixture's half of RFC 7050, and it is a fixture and not a
/// DNS64 implementation.** A real DNS64 resolver synthesizes AAAA for every
/// name with only an A record; all this one does is serve the single name the
/// standard reserves for prefix discovery, with the AAAA a real one would
/// return for it — `prefix::192.0.0.170`. That is the entire input the node
/// takes from DNS, so serving more would test `dnsmasq` rather than Karst.
///
/// The resolver is reached over IPv6 from an IPv6-only namespace, which is the
/// case that matters: a node behind NAT64 cannot talk to an IPv4 resolver
/// either.
fn start_dns64(net: &mut Aquifer) {
    // 192.0.0.170 embedded in `64:ff9b::/96`. Written out rather than computed,
    // so this constant is an independent statement of what the daemon must work
    // out for itself — a fixture that derived it the same way the product does
    // would agree with a wrong answer.
    const SYNTHESIZED_WKA: &str = "64:ff9b::c000:aa";

    let record = format!("{IPV4ONLY_ARPA},{SYNTHESIZED_WKA}");
    let listen = format!("--listen-address={NAT64_GW_V6}");
    net.spawn_service(
        NS_NAT_A,
        "dnsmasq",
        &[
            "--keep-in-foreground",
            // Answer from the host-record alone: no upstream, no `/etc/hosts`,
            // and no cache carried in from the machine running the test.
            "--no-resolv",
            "--no-hosts",
            "--conf-file=/dev/null",
            &listen,
            "--bind-interfaces",
            &format!("--host-record={record}"),
            "--pid-file=",
        ],
        "dnsmasq.log",
    );

    // **`ip netns exec` bind-mounts this over `/etc/resolv.conf`.** It is how a
    // namespace gets its own resolver, and it is why the daemon can read
    // `/etc/resolv.conf` in the ordinary way and still see node A's network
    // rather than the test machine's. Removed by `Aquifer::drop`.
    let dir = Path::new(NETNS_ETC).join(NS_A);
    std::fs::create_dir_all(&dir).expect("per-namespace /etc");
    std::fs::write(
        dir.join("resolv.conf"),
        format!("nameserver {NAT64_GW_V6}\n"),
    )
    .expect("write the namespace's resolv.conf");
    std::thread::sleep(Duration::from_millis(300));
}

/// Configure and start `tayga` in the already-wired NAT namespace.
fn start_translator(net: &mut Aquifer) {
    // **The tun device name is per-process, not the literal `nat64`.**
    // `tayga --mktun` creates a *persistent* device, so a fixed name is shared
    // with any other tayga on the machine — including one left behind by a
    // crashed run. `nat_matrix.rs` records the run this cost.
    let tun = format!("ktn64-{}", std::process::id());
    let data = net.dir.join("tayga-data");
    std::fs::create_dir_all(&data).expect("tayga data dir");
    let conf = net.dir.join("tayga.conf");
    std::fs::write(
        &conf,
        format!(
            "tun-device {tun}\n\
             ipv4-addr {NAT64_TAYGA_V4}\n\
             ipv6-addr {NAT64_TAYGA_V6}\n\
             prefix {NAT64_PREFIX}\n\
             dynamic-pool {NAT64_POOL}\n\
             data-dir {}\n",
            data.display()
        ),
    )
    .expect("write tayga config");
    let conf_path = conf.to_string_lossy().into_owned();

    must(&nsr(NS_NAT_A, &["tayga", "--mktun", "-c", &conf_path]));
    must(&nsr(NS_NAT_A, &["ip", "link", "set", &tun, "up"]));
    must(&nsr(
        NS_NAT_A,
        &["ip", "addr", "add", NAT64_TAYGA_V4, "dev", &tun],
    ));
    must(&nsr(
        NS_NAT_A,
        &["ip", "route", "add", NAT64_POOL, "dev", &tun],
    ));
    must(&nsr(
        NS_NAT_A,
        &["ip", "-6", "route", "add", NAT64_PREFIX, "dev", &tun],
    ));

    // **Where the port sharing comes from.** `tayga` is stateless: each IPv6
    // client gets its own address out of the pool with ports untouched, which
    // on its own is barely distinguishable from a plain IPv6 path and would
    // report a comfortable result about a topology nobody is on. The masquerade
    // collapses the pool onto one address and shares it by port, which is what
    // a carrier does — and it is Linux's default masquerade, so the flavor
    // node A ends up behind is the port-restricted cone `Shape::NatA` uses.
    must(&nsr(NS_NAT_A, &["nft", "add", "table", "ip", "karst"]));
    must(&nsr(
        NS_NAT_A,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "karst",
            "post",
            "{ type nat hook postrouting priority 100 ; }",
        ],
    ));
    must(&nsr(
        NS_NAT_A,
        &[
            "nft",
            "add",
            "rule",
            "ip",
            "karst",
            "post",
            "oifname ktn-ao masquerade",
        ],
    ));

    net.spawn_service(NS_NAT_A, "tayga", &["-d", "-c", &conf_path], "tayga.log");
    std::thread::sleep(Duration::from_millis(600));
}

fn public_leg(dev: &str, ns: &str, ip: &str) {
    let peer = format!("{dev}-p");
    veth(
        End {
            dev,
            ns,
            ip: Some(ip),
        },
        End {
            dev: &peer,
            ns: NS_PUB,
            ip: None,
        },
    );
    must(&nsr(
        NS_PUB,
        &["ip", "link", "set", &peer, "master", "ktn-br"],
    ));
    must(&nsr(ns, &["ip", "route", "add", "default", "via", IP_PUB]));
}

/// Put a NAT of the given flavor between a node and the public segment.
///
/// **No route from the public side into the private prefix**, which is what
/// makes this a NAT rather than a router. An earlier version added one "so the
/// relay's replies can get back" — they do not need it, because they return
/// through conntrack's translation — and with it the far node reached the
/// private address directly and reported a direct path no real NAT would allow.
#[allow(clippy::too_many_arguments)]
fn nat_in_front_of(
    net: &mut Aquifer,
    tag: &str,
    nat_ns: &str,
    outer: &str,
    inner: &str,
    node_ns: &str,
    node: &str,
    flavor: Flavor,
) {
    must(&["ip", "netns", "add", nat_ns]);
    must(&nsr(nat_ns, &["ip", "link", "set", "lo", "up"]));

    let out_dev = format!("ktn-{tag}o");
    let out_peer = format!("ktn-{tag}op");
    veth(
        End {
            dev: &out_dev,
            ns: nat_ns,
            ip: Some(outer),
        },
        End {
            dev: &out_peer,
            ns: NS_PUB,
            ip: None,
        },
    );
    must(&nsr(
        NS_PUB,
        &["ip", "link", "set", &out_peer, "master", "ktn-br"],
    ));
    must(&nsr(
        nat_ns,
        &["ip", "route", "add", "default", "via", IP_PUB],
    ));

    let in_dev = format!("ktn-{tag}i");
    let node_dev = format!("ktn-{tag}n");
    veth(
        End {
            dev: &in_dev,
            ns: nat_ns,
            ip: Some(inner),
        },
        End {
            dev: &node_dev,
            ns: node_ns,
            ip: Some(node),
        },
    );
    must(&nsr(
        node_ns,
        &["ip", "route", "add", "default", "via", inner],
    ));

    // Written to `/proc` rather than shelled out to `sysctl`, which lives in
    // `/usr/sbin` and so depends on how `sudo` was invoked.
    must(&nsr(
        nat_ns,
        &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"],
    ));
    nat_rules(nat_ns, &out_dev, &in_dev, node, outer, flavor);
    if matches!(
        flavor,
        Flavor::SymmetricWithPortMapping | Flavor::PortRestrictedWithPortMapping
    ) {
        start_miniupnpd(net, tag, nat_ns, &out_dev, &in_dev, node);
    }
}

/// The datapath port every node listens on. A NAT that has to name a port
/// names this one.
const DATA_PORT: u16 = 51820;

/// Build an address-restricted cone, which Linux does not offer as a mode.
///
/// Two halves, and both are needed. A static `dnat` makes the mapping
/// endpoint-*independent* — `outer:51820` reaches the node whatever the source,
/// which plain masquerade will not do, because masquerade's reverse translation
/// only exists for a flow the inside started. A `seen` set then restores the
/// restriction that gives the flavor its name: an address the node has sent to
/// may come back **on any port**, and an address it has not may not come back
/// at all.
///
/// The timeout on the set matters. Without one an address is admitted forever
/// once contacted, which is a full cone wearing this row's name — and finding
/// 23 is what a fixture that lies about its own shape costs.
fn address_restricted(nat_ns: &str, out_dev: &str, in_dev: &str, node: &str) {
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "karst",
            "pre",
            "{ type nat hook prerouting priority -100 ; }",
        ],
    ));
    let dnat = format!("iifname {out_dev} udp dport {DATA_PORT} dnat to {node}:{DATA_PORT}");
    must(&nsr(
        nat_ns,
        &["nft", "add", "rule", "ip", "karst", "pre", &dnat],
    ));

    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "set",
            "ip",
            "karst",
            "seen",
            "{ type ipv4_addr ; flags timeout ; timeout 60s ; }",
        ],
    ));
    // Not `fwd`: that is a reserved word in nft and the chain creation fails
    // with a syntax error pointing at the name.
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "karst",
            "filt",
            "{ type filter hook forward priority 0 ; }",
        ],
    ));
    for rule in [
        format!("iifname {in_dev} update @seen {{ ip daddr }} accept"),
        format!("iifname {out_dev} ip saddr @seen accept"),
        format!("iifname {out_dev} drop"),
    ] {
        must(&nsr(
            nat_ns,
            &["nft", "add", "rule", "ip", "karst", "filt", &rule],
        ));
    }
}

/// The translation and filtering rules, which are all that distinguishes one
/// [`Flavor`] from another.
fn nat_rules(nat_ns: &str, out_dev: &str, in_dev: &str, node: &str, outer: &str, flavor: Flavor) {
    // Linux conntrack's default masquerade: one external port reused across
    // destinations, return traffic accepted per flow — a port-restricted cone,
    // which `karst-resurgence`'s NAT matrix pins as behaving the way that name says.
    // `fully-random` is the one word that turns it symmetric, and the matrix
    // pins that too, with an assertion that fails if the ports come out equal.
    must(&nsr(nat_ns, &["nft", "add", "table", "ip", "karst"]));
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "karst",
            "post",
            "{ type nat hook postrouting priority 100 ; }",
        ],
    ));
    // **The outbound half of the mapping, installed by the fixture.** A real
    // NAT-PMP or PCP grant is bidirectional: the external port is reserved for
    // the internal one in both directions. `miniupnpd` writes the inbound DNAT
    // when the node asks; this pins the matching source translation so the pair
    // is consistent rather than dependent on masquerade's port-availability
    // heuristic. It grants nothing on its own — with the mapping refused, the
    // inbound side is still dropped, which is what the defect check turns on.
    if matches!(
        flavor,
        Flavor::SymmetricWithPortMapping | Flavor::PortRestrictedWithPortMapping
    ) {
        let fixed = format!(
            "oifname {out_dev} ip saddr {node} udp sport {DATA_PORT} snat to {outer}:{DATA_PORT}"
        );
        must(&nsr(
            nat_ns,
            &["nft", "add", "rule", "ip", "karst", "post", &fixed],
        ));
    }

    let rule = match flavor {
        Flavor::Symmetric | Flavor::SymmetricWithPortMapping => {
            format!("oifname {out_dev} masquerade fully-random")
        }
        Flavor::PortRestrictedCone
        | Flavor::PortRestrictedWithPortMapping
        | Flavor::UdpBlocked
        | Flavor::AddressRestrictedCone => {
            format!("oifname {out_dev} masquerade")
        }
    };
    must(&nsr(
        nat_ns,
        &["nft", "add", "rule", "ip", "karst", "post", &rule],
    ));

    if flavor == Flavor::AddressRestrictedCone {
        address_restricted(nat_ns, out_dev, in_dev, node);
    }

    // The firewall that forwards TCP and nothing else. Dropping UDP in the
    // **forward** hook rather than on one interface is deliberate: it blocks
    // the datapath socket in both directions, so Resurgence cannot probe, cannot be
    // probed, and cannot reach the reflector either. That is the whole point of
    // the row — the relay has to be the answer, not merely the current best.
    if flavor == Flavor::UdpBlocked {
        must(&nsr(
            nat_ns,
            &[
                "nft",
                "add",
                "chain",
                "ip",
                "karst",
                "crossing",
                "{ type filter hook forward priority 0 ; }",
            ],
        ));
        must(&nsr(
            nat_ns,
            &[
                "nft", "add", "rule", "ip", "karst", "crossing", "meta", "l4proto", "udp", "drop",
            ],
        ));
    }

    // **Drop unsolicited inbound on the outer interface**, which is what makes
    // this a NAT rather than a host that happens to masquerade — and it is
    // load-bearing in a way that is not obvious.
    //
    // Without it, a peer's probe to this NAT's outer address is delivered to
    // the NAT namespace itself, which has no listener, so the kernel answers
    // ICMP unreachable and — the part that matters — **confirms a conntrack
    // entry for it**. That entry occupies the reply tuple
    // `(peer:51820 → outer:51820)`, so when the inside host later sends to that
    // same peer, masquerade cannot keep port 51820 and allocates a random one.
    // The node then advertises the mapped address it learned from the reflector
    // while actually sending from a different port, the two directions never
    // meet, and a port-restricted cone behaves like a symmetric NAT.
    //
    // A DROP here runs at filter priority 0, well before conntrack's confirm
    // hook, so the entry is never confirmed and the tuple is never taken. That
    // is also what a real NAT does, and `crates/karst-resurgence/tests/nat_matrix.rs`
    // already pins the forwarded half of the same rule.
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "karst",
            "input",
            "{ type filter hook input priority 0 ; }",
        ],
    ));
    for rule in [
        format!("iifname {out_dev} ct state established,related accept"),
        format!("iifname {out_dev} drop"),
    ] {
        must(&nsr(
            nat_ns,
            &["nft", "add", "rule", "ip", "karst", "input", &rule],
        ));
    }
}

/// Start `miniupnpd` on a NAT namespace whose outside address is globally
/// routable-looking, so PCP and NAT-PMP are actually served.
fn start_miniupnpd(
    net: &mut Aquifer,
    tag: &str,
    nat_ns: &str,
    out_dev: &str,
    in_dev: &str,
    node: &str,
) {
    must(&nsr(nat_ns, &["nft", "add", "table", "inet", "miniupnpd"]));
    for (chain, spec) in [
        ("prerouting", "{ type nat hook prerouting priority -100 ; }"),
        (
            "postrouting",
            "{ type nat hook postrouting priority 100 ; }",
        ),
        ("forward", "{ type filter hook forward priority 0 ; }"),
        ("miniupnpd", ""),
        ("prerouting-miniupnpd", ""),
        ("postrouting-miniupnpd", ""),
    ] {
        let mut args = vec!["nft", "add", "chain", "inet", "miniupnpd", chain];
        if !spec.is_empty() {
            args.push(spec);
        }
        must(&nsr(nat_ns, &args));
    }

    // miniupnpd writes the mapping rules into these named subchains. The hook
    // chains still need to jump to them, or the packets reach the NAT's outer
    // interface, hit no DNAT, and die on the namespace itself instead of ever
    // reaching the node behind it. That was measured in this row with a packet
    // capture: probes to the mapped port arrived on `ktn-ao`, but no reply was
    // possible because nothing forwarded them any further.
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "rule",
            "inet",
            "miniupnpd",
            "prerouting",
            "jump prerouting-miniupnpd",
        ],
    ));
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "rule",
            "inet",
            "miniupnpd",
            "postrouting",
            "jump postrouting-miniupnpd",
        ],
    ));
    must(&nsr(
        nat_ns,
        &[
            "nft",
            "add",
            "rule",
            "inet",
            "miniupnpd",
            "forward",
            "jump miniupnpd",
        ],
    ));

    let conf = net.dir.join(format!("miniupnpd-{tag}.conf"));
    std::fs::write(
        &conf,
        format!(
            "ext_ifname={out_dev}\n\
             listening_ip={in_dev}\n\
             enable_natpmp=yes\n\
             enable_upnp=no\n\
             secure_mode=no\n\
             system_uptime=yes\n\
             upnp_table_name=miniupnpd\n\
             upnp_nat_table_name=miniupnpd\n\
             upnp_forward_chain=miniupnpd\n\
             upnp_nat_chain=prerouting-miniupnpd\n\
             upnp_nat_postrouting_chain=postrouting-miniupnpd\n\
             allow 1024-65535 {node}/32 1024-65535\n\
             deny 0-65535 0.0.0.0/0 0-65535\n"
        ),
    )
    .expect("write miniupnpd config");
    net.spawn_service(
        nat_ns,
        "miniupnpd",
        &["-d", "-f", &conf.to_string_lossy()],
        &format!("miniupnpd-{tag}.log"),
    );
    std::thread::sleep(Duration::from_millis(800));
}

/// A veth pair, each end placed and optionally addressed.
fn veth(a: End<'_>, b: End<'_>) {
    must(&[
        "ip", "link", "add", a.dev, "type", "veth", "peer", "name", b.dev,
    ]);
    for end in [&a, &b] {
        must(&["ip", "link", "set", end.dev, "netns", end.ns]);
        if let Some(ip) = end.ip {
            let cidr = format!("{ip}/24");
            must(&nsr(end.ns, &["ip", "addr", "add", &cidr, "dev", end.dev]));
        }
        must(&nsr(end.ns, &["ip", "link", "set", end.dev, "up"]));
    }
}

/// `ip netns exec` with a leaked argv, for setup commands only.
fn nsr(ns: &str, args: &[&str]) -> Vec<&'static str> {
    let mut v: Vec<String> = vec!["ip".into(), "netns".into(), "exec".into(), ns.into()];
    v.extend(args.iter().map(|s| (*s).to_owned()));
    v.into_iter()
        .map(|s| &*Box::leak(s.into_boxed_str()))
        .collect()
}

/// Everything a node needs to reach the server and the relay.
struct Pins {
    kem: String,
    verify: String,
}

/// TLS material for the relays, written once and shared by all of them.
///
/// **One certificate, however many relays.** A node trusts a single
/// `estavelle_ca_file`, and what §4.2 pins is the relay's ML-DSA-87 identity rather
/// than its certificate — the TLS hop underneath is an ordinary validated one.
/// Two self-signed certificates would need the node to trust two anchors, which
/// tests the CA file rather than anything in the protocol.
fn relay_tls(net: &Aquifer) -> (PathBuf, PathBuf) {
    let cert_path = net.dir.join("relay.crt");
    let key_path = net.dir.join("relay.pem");
    if !cert_path.exists() {
        // Self-signed, which §4.2 makes fine and finding 16 made expressible:
        // this is the deployment `ponor-v1.md` calls the realiztic self-hosted
        // one.
        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()])
            .expect("self-signed certificate");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
        write_secret(&key_path, &cert.signing_key.serialize_pem());
    }
    (cert_path, key_path)
}

/// The roster both relays admit, written once.
///
/// From keys derived here rather than read back from a daemon that has not
/// started. A relay cannot verify a node it has not been told about (§5.3), so
/// it has to be told first.
fn relay_roster(net: &Aquifer) -> PathBuf {
    let roster_path = net.dir.join("roster.toml");
    if roster_path.exists() {
        return roster_path;
    }
    let mut roster = String::new();
    // SEED_C too, unconditionally: the failover row is the only one that
    // ever starts a node C, and admitting an identity that never connects
    // costs the other rows nothing — cheaper than a second, row-specific
    // roster-building path for one extra `[[client]]` entry.
    for seed in [SEED_A, SEED_B, SEED_C] {
        use std::fmt::Write as _;
        let _ = write!(
            roster,
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"t1\"\n\n",
            Base64::encode_string(&node_public(seed))
        );
    }
    std::fs::write(&roster_path, roster).expect("write roster");

    // **Renewed, because a relay that is not told its roster is current stops
    // admitting anyone** — `roster::MAX_AGE`, and deliberately so: a roster is
    // a membership list, and one nobody is refreshing is one nobody is
    // maintaining. A real deployment's control plane rewrites it; here a thread
    // touches it, which moves the fingerprint's mtime and renews the lease.
    //
    // The thread ends when the file does, which is when the fixture's directory
    // is removed. Rows that finish inside ninety seconds never needed this and
    // never noticed it was missing.
    let renewing = roster_path.clone();
    std::thread::spawn(move || {
        while renewing.exists() {
            std::thread::sleep(Duration::from_secs(20));
            let _ = filetime_now(&renewing);
        }
    });
    roster_path
}

/// Touch a file, so a watcher that fingerprints mtime sees it as renewed.
fn filetime_now(path: &Path) -> std::io::Result<()> {
    let contents = std::fs::read(path)?;
    std::fs::write(path, contents)
}

/// Start one relay on the public segment, and return its ML-DSA-87 public key
/// in hex — which the coordination server publishes in its registry.
///
/// `reflect` gives it Resurgence's §7.7 reflector. Only the first relay needs one:
/// a second relay exists here to be *chosen* rather than to be discovered
/// through, and a reflector on it would be a second vantage point the tests
/// that use two relays do not exercise.
fn spawn_relay(net: &mut Aquifer, tag: &str, port: u16, reflect: bool) -> String {
    let (cert_path, key_path) = relay_tls(net);
    let roster_path = relay_roster(net);
    let relay_key = net.dir.join(format!("relay{tag}.key"));
    let relay_conf = net.dir.join(format!("relay{tag}.toml"));
    let reflect = if reflect {
        format!("\n[reflect]\nlisten = \"{IP_PUB}:{REFLECT_PORT}\"\n")
    } else {
        String::new()
    };
    // Every relay serves metrics on loopback in its namespace, at
    // [`relay_metrics_port`], so a row can read how many nodes it holds:
    // what a replacement's confirm step waits on (#684).
    let metrics = format!(
        "\n[metrics]\nlisten = \"127.0.0.1:{}\"\n",
        relay_metrics_port(port)
    );
    std::fs::write(
        &relay_conf,
        format!(
            "listen = \"{IP_PUB}:{port}\"\n\
             identity_key = \"{}\"\n\
             roster = \"{}\"\n\
             tls_cert = \"{}\"\n\
             tls_key = \"{}\"\n\
             {reflect}{metrics}",
            relay_key.display(),
            roster_path.display(),
            cert_path.display(),
            key_path.display()
        ),
    )
    .expect("write relay config");

    // Created here so the server can advertise it. The registry entry names the
    // key and the id is *derived* from it (§5.2), so the two cannot disagree.
    let identity =
        karst_estavelle::sign::Identity::load_or_create(&relay_key).expect("relay identity");
    let relay_pk = hex(identity.public_key());

    let executable =
        std::env::var("KARST_AQUIFER_RELAY_BIN").unwrap_or_else(|_| bin("karst-estavelle"));
    net.spawn_service(
        NS_PUB,
        &executable,
        &["--config", &relay_conf.to_string_lossy()],
        &format!("relay{tag}.log"),
    );
    relay_pk
}

/// The relay every topology has: reflector and all.
fn start_relay(net: &mut Aquifer) -> (PathBuf, String) {
    let relay_pk = spawn_relay(net, "", RELAY_PORT, true);
    (net.dir.join("relay.crt"), relay_pk)
}

/// Build and start the Go coordination server, advertising the running relay.
fn start_server(net: &mut Aquifer, relay_pk: &str) -> Pins {
    start_server_with(
        net,
        &[(format!("{IP_PUB}:{RELAY_PORT}"), relay_pk.to_owned())],
        "",
    )
}

/// The same, advertising a registry of several relays.
///
/// **Order is meaningful.** A node with nothing measured holds the first entry,
/// so listing a relay first is how a test decides where both nodes begin.
///
/// `dns_zone` is empty for every row except the `KarstDNS` end-to-end test.
/// **It must stay that way for the rest of this file**: a non-empty zone turns
/// on `magic_dns`, and every other row's node config leaves `host_integration`
/// at its `"auto"` default, which can fall through to the bare-`resolv.conf`
/// mechanism — a mechanism that edits `/etc/resolv.conf` directly, with no
/// regard for network namespaces. Turning DNS on for every row would risk the
/// runner's own resolver, not just the fixture's.
fn start_server_with(net: &mut Aquifer, estavelles: &[(String, String)], dns_zone: &str) -> Pins {
    start_server_with_options(net, estavelles, dns_zone, 0, &[])
}

fn start_server_with_options(
    net: &mut Aquifer,
    estavelles: &[(String, String)],
    dns_zone: &str,
    preload: usize,
    extra: &[String],
) -> Pins {
    let server_bin = if let Some(prebuilt) = std::env::var_os("KARST_AQUIFER_TESTSERVER") {
        let path = PathBuf::from(prebuilt);
        assert!(
            path.is_file(),
            "KARST_AQUIFER_TESTSERVER must name a fixture binary"
        );
        path.to_string_lossy().into_owned()
    } else {
        let path = format!("{}/target/karst-testserver", repo());
        let build = Command::new("go")
            .args([
                "build",
                "-o",
                &path,
                "./management/internals/karst/testserver/",
            ])
            .current_dir(format!("{}/server", repo()))
            .output()
            .expect("run `go build`");
        assert!(
            build.status.success(),
            "go build failed: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        path
    };

    let listen = format!("{IP_PUB}:{SERVER_PORT}");
    let mut argv: Vec<String> = [
        "netns",
        "exec",
        NS_PUB,
        &server_bin,
        "--netmap",
        &preload.to_string(),
        "--listen",
        &listen,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for (address, key) in estavelles {
        argv.push("--relay".to_owned());
        argv.push(address.clone());
        argv.push(key.clone());
    }
    if !dns_zone.is_empty() {
        argv.push("--dns-zone".to_owned());
        argv.push(dns_zone.to_owned());
    }
    argv.extend(extra.iter().cloned());
    let relay_addr = estavelles.first().map_or_default(|(a, _)| a.clone());
    let mut server = Command::new("ip")
        .args(&argv)
        // Into server.log, which a failing row can print.
        .env("KARST_TESTSERVER_LOG_LEVEL", "debug")
        .stdout(Stdio::piped())
        .stderr(Stdio::from(
            std::fs::File::create(net.dir.join("server.log")).expect("server log"),
        ))
        .spawn()
        .expect("spawn the coordination server");

    let stdout = server.stdout.take().expect("stdout");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("read the server's pins");
    net.services.push(server);
    // **Report what the server actually said.** An empty line here means it
    // exited before printing, and "EOF while parsing a value" names the JSON
    // parser rather than the process that failed to start.
    let v: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|e| {
        panic!(
            "the coordination server printed no pins ({e}); it was asked to \
             listen on {listen} and advertise a relay at {relay_addr}. Its \
             stdout was {line:?} and its stderr was:\n{}\n\
             addresses in {NS_PUB}:\n{}\n\
             relay.log:\n{}",
            std::fs::read_to_string(net.dir.join("server.log")).unwrap_or_default(),
            String::from_utf8_lossy(
                &Command::new("ip")
                    .args(["netns", "exec", NS_PUB, "ip", "-br", "addr"])
                    .output()
                    .map_or_default(|o| o.stdout)
            ),
            std::fs::read_to_string(net.dir.join("relay.log")).unwrap_or_default()
        )
    });
    Pins {
        kem: v["static_kem"].as_str().expect("static_kem").to_owned(),
        verify: v["verify_key"].as_str().expect("verify_key").to_owned(),
    }
}

/// Write both daemons' keys and configuration.
fn write_node_configs(net: &Aquifer, pins: &Pins, ca: &Path, ips: (&str, &str)) {
    write_node_configs_with(net, pins, ca, ips, "");
}

/// The same, with `extra` appended verbatim to both nodes' files. Used by the
/// `KarstDNS` end-to-end row to add a `[dns]` table; every other caller passes
/// `""`.
fn write_node_configs_with(net: &Aquifer, pins: &Pins, ca: &Path, ips: (&str, &str), extra: &str) {
    write_node_config(net, "a", SEED_A, ips.0, pins, ca, extra);
    write_node_config(net, "b", SEED_B, ips.1, pins, ca, extra);
}

/// One node's keys and configuration — the failover row's standby gateway
/// joins after the initial pair, so it needs this on its own rather than
/// through [`write_node_configs_with`]'s fixed two-node loop.
fn write_node_config(
    net: &Aquifer,
    tag: &str,
    seed: u8,
    ip: &str,
    pins: &Pins,
    ca: &Path,
    extra: &str,
) {
    let port_mapping = if std::env::var_os("KARST_AQUIFER_DISABLE_PORT_MAPPING").is_some() {
        "false"
    } else {
        "true"
    };
    let d = net.dir.join(tag);
    std::fs::create_dir_all(&d).expect("node dir");
    write_secret(&d.join("identity.key"), &hex(&[seed; 32]));
    write_secret(&d.join("private.key"), &hex(&[seed; 64]));
    std::fs::write(
        d.join("karstd.toml"),
        format!(
            "[node]\n\
             listen = \"{ip}:51820\"\n\
             port_mapping = {port_mapping}\n\
             interface = \"karst-tn{tag}\"\n\
             private_key_file = \"{}\"\n\
             psk_epoch = 7\n\
             exit_node_state_file = \"{}\"\n\n\
             [control]\n\
             server = \"http://{IP_PUB}:{SERVER_PORT}\"\n\
             server_kem_pin = \"{}\"\n\
             server_verify_pin = \"{}\"\n\
             identity_key_file = \"{}\"\n\
             setup_key = \"fixture\"\n\
             cache_file = \"{}\"\n\
             estavelle_ca_file = \"{}\"\n\
             {extra}",
            d.join("private.key").display(),
            // Under `net.dir`, never the host's real
            // `crate::exit_node::DEFAULT_STATE_FILE` — this test runs as root
            // on a shared machine, and every node in every row would
            // otherwise read and write the exact same file. Nested in its own
            // fresh `state/` subdirectory, not `d` itself: `d` already exists
            // by the time this runs (the config/keys above were just written
            // into it), and `exit_node::secure_parent` now refuses to force
            // its required `0700` onto a directory it did not create — see
            // that function's doc comment, and `ipc::secure_dir`, which it
            // mirrors.
            d.join("state").join("exit-route").display(),
            pins.kem,
            pins.verify,
            d.join("identity.key").display(),
            d.join("cache.bin").display(),
            ca.display(),
        ),
    )
    .expect("write node config");
}

fn start_node(net: &mut Aquifer, tag: &str, ns: &str) {
    let executable = std::env::var(format!(
        "KARST_AQUIFER_NODE_{}_BIN",
        tag.to_ascii_uppercase()
    ))
    .unwrap_or_else(|_| bin("karstd"));
    start_node_with_executable(net, tag, ns, &executable);
}

fn start_node_with_executable(net: &mut Aquifer, tag: &str, ns: &str, executable: &str) {
    let conf = net.dir.join(tag).join("karstd.toml");
    // Shared `run/` subdirectory under `net.dir`, not `net.dir` itself:
    // `net.dir` already exists by the time any node starts, and
    // `ipc::secure_dir` now refuses to force its required `0700` onto a
    // directory it did not create — see that function's doc comment. The
    // first node to start creates `run/` fresh; every later node in the same
    // `net` finds it already `0700` and passes.
    let sock = net.dir.join("run").join(format!("{tag}.sock"));
    let _ = std::fs::remove_file(&sock);
    let child = net.launch(
        ns,
        executable,
        &[
            "--config",
            &conf.to_string_lossy(),
            "--socket",
            &sock.to_string_lossy(),
        ],
        &format!("{tag}.log"),
    );
    net.nodes.push((tag.to_owned(), child));
}

/// Kill a node and start it again, then wait until the new process is up and
/// in sync with the coordination server.
///
/// **Every restart in this file goes through here, or ends with
/// [`wait_for_control_sync`].** A restarted daemon that cannot reach the
/// server still comes up, on its cached netmap, and its peers still show the
/// session they had with the old process. So a row that only waited for a
/// session, or for an offer, after a restart could pass against state from
/// before it, or time out waiting for a netmap that was never going to come,
/// with nothing in the dump saying why (end-to-end shard 3, Dec 19 to 22).
fn restart_node(net: &mut Aquifer, tag: &str, ns: &str) {
    net.stop_node(tag, ns);
    start_node(net, tag, ns);
    wait_for_control_sync(net, tag, ns);
}

/// [`restart_node`], for a row that goes on to require the move from relay to
/// direct: also returns whether either node was on the relay meanwhile.
///
/// The pair can go direct before the restarted node reports that it is in
/// sync, so a row that starts looking only then can miss the relay (#835).
fn restart_node_watching_relay(net: &mut Aquifer, tag: &str, ns: &str) -> bool {
    net.stop_node(tag, ns);
    start_node(net, tag, ns);
    let mut saw_relay = false;
    wait_for_control_sync_while(net, tag, ns, || saw_relay |= either_on_relay(net));
    saw_relay
}

/// Wait until `tag`'s daemon answers `karst status` and reports
/// `control_synchronized = true`.
///
/// `start_node_with_executable` removes the control socket before launching,
/// so any answer at all comes from the new process, never the one it
/// replaced.
fn wait_for_control_sync(net: &Aquifer, tag: &str, ns: &str) {
    wait_for_control_sync_while(net, tag, ns, || {});
}

/// [`wait_for_control_sync`], calling `look` before each check. Checks every
/// 100 ms, so that `look` can catch a short-lived state.
fn wait_for_control_sync_while(net: &Aquifer, tag: &str, ns: &str, mut look: impl FnMut()) {
    wait_for_every(
        net,
        &format!(
            "node {} to come back up in sync with the coordination server",
            tag.to_ascii_uppercase()
        ),
        Duration::from_secs(30),
        Duration::from_millis(100),
        || {
            look();
            field(&status(net, tag, ns), "control_synchronized").as_deref() == Some("true")
        },
    );
}

/// The peer session `status` reports is up: `"established"`, or
/// `"established (rekeying)"` for a session mid-rekey, which is a session
/// working correctly (issue #144).
fn session_established(status: &str) -> bool {
    matches!(
        field(status, "state").as_deref(),
        Some("established" | "established (rekeying)")
    )
}

/// `karst status` from inside a namespace.
fn status(net: &Aquifer, tag: &str, ns: &str) -> String {
    let sock = net.dir.join("run").join(format!("{tag}.sock"));
    let out = Command::new("ip")
        .args([
            "netns",
            "exec",
            ns,
            &bin("karst"),
            "status",
            "--socket",
            &sock.to_string_lossy(),
        ])
        .output();
    out.map_or_default(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Poll until `f` holds, or fail with everything that might explain why not.
///
/// **The diagnostic is the point.** Four processes in two namespaces fail in
/// ways no assertion message can anticipate, and the temporary directory is
/// gone by the time anyone reads the output — so a timeout prints both nodes'
/// status and every log, which is exactly what a person would go looking for.
/// Finding 18 exists because a silent relay failure was diagnosed by adding a
/// log line by hand; this is that lesson applied to the harness.
fn wait_for(net: &Aquifer, what: &str, timeout: Duration, f: impl FnMut() -> bool) {
    wait_for_every(net, what, timeout, Duration::from_millis(500), f);
}

/// [`wait_for`], checking every `interval` rather than every half second:
/// for a condition that has to catch a short-lived state on the way.
fn wait_for_every(
    net: &Aquifer,
    what: &str,
    timeout: Duration,
    interval: Duration,
    mut f: impl FnMut() -> bool,
) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if f() {
            return;
        }
        std::thread::sleep(interval);
    }
    panic!(
        "timed out after {timeout:?} waiting for {what}\n\
         ── node A ──\n{}\n── node B ──\n{}\n\
         ── a.log ──\n{}\n── b.log ──\n{}\n── relay.log ──\n{}\n\
         ── server.log (tail) ──\n{}\
         {}",
        status(net, "a", NS_A),
        status(net, "b", NS_B),
        net.log("a.log"),
        net.log("b.log"),
        net.log("relay.log"),
        // A node that cannot sync says only "handshake failed"; the reason is
        // on the server's side, so a timeout has to show it too.
        tail(&net.log("server.log"), 200),
        nat_state(),
    );
}

/// [`wait_for`], but for a reachability probe specifically: extends the
/// deadline for as long as `gateway_tag`'s `decrypt_failures` counter keeps
/// climbing, instead of racing a transient session resync against a flat
/// clock.
///
/// #516 traced a recurring "timed out waiting to reach the destination"
/// flake to exactly this: `exit_route_active`/`aven_forwarding` can read
/// green while a control-plane hiccup has left the two sides transiently
/// out of key agreement, so the gateway counts real, sustained
/// `decrypt_failures` for a window that can outlast a flat 15-30s bound
/// under CI load — a false failure, since the sides do converge, just a
/// moment too late for the probe's bound. A `settle` deadline that keeps
/// getting pushed out while the counter is still moving gives that window
/// room to close; it only fires once the counter has gone quiet (resync
/// either finished or genuinely stuck) and the probe still hasn't
/// succeeded. `hard_cap` bounds the total wait regardless, so a
/// non-resync failure (the gateway never seeing any traffic at all,
/// `decrypt_failures` never moving) still fails in reasonable time instead
/// of hanging.
fn wait_for_reachable(
    net: &Aquifer,
    what: &str,
    settle: Duration,
    gateway_tag: &str,
    gateway_ns: &str,
    mut probe: impl FnMut() -> bool,
) {
    let hard_cap = Instant::now() + Duration::from_secs(120).max(settle * 2);
    let mut last_decrypt_failures =
        field(&status(net, gateway_tag, gateway_ns), "decrypt_failures");
    let mut deadline = Instant::now() + settle;
    loop {
        if probe() {
            return;
        }
        let now = Instant::now();
        if now >= deadline || now >= hard_cap {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        let current = field(&status(net, gateway_tag, gateway_ns), "decrypt_failures");
        if current != last_decrypt_failures {
            last_decrypt_failures = current;
            deadline = (Instant::now() + settle).min(hard_cap);
        }
    }
    panic!(
        "timed out waiting for {what} ({gateway_tag}'s decrypt_failures settled at \
         {last_decrypt_failures:?} without reachability)\n\
         ── node A ──\n{}\n── node B ──\n{}\n\
         ── a.log ──\n{}\n── b.log ──\n{}\n── relay.log ──\n{}",
        status(net, "a", NS_A),
        status(net, "b", NS_B),
        net.log("a.log"),
        net.log("b.log"),
        net.log("relay.log"),
    );
}

/// What each NAT is actually holding, at the moment the assertion gave up.
///
/// **The mapping is the thing under test in the NAT rows**, and it lives in the
/// kernel rather than in any process this fixture starts — so a failure with
/// four logs and no conntrack table names every component except the one that
/// decided the outcome. Empty when `conntrack` is not installed, which is a
/// missing tool rather than a reason to fail differently.
fn nat_state() -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for ns in [NS_NAT_A, NS_NAT_B] {
        // `/proc/net/nf_conntrack` rather than the `conntrack` command,
        // which is a separate package and not installed on every CI image. The
        // file is there whenever the module is, which it is by the time a
        // masquerade rule has matched anything.
        let Ok(o) = Command::new("ip")
            .args([
                "netns",
                "exec",
                ns,
                "sh",
                "-c",
                "grep udp /proc/net/nf_conntrack || true",
            ])
            .output()
        else {
            return String::new();
        };
        let _ = write!(
            out,
            "\n── {ns} udp conntrack ──\n{}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
    out
}

fn field(status: &str, key: &str) -> Option<String> {
    status
        .lines()
        .find(|l| l.starts_with(&format!("{key} = ")))
        .map(|l| {
            l.trim_start_matches(&format!("{key} = "))
                .trim_matches('"')
                .to_owned()
        })
}

/// [`field`], scoped to the `[[route]]` block whose own `route_id` matches —
/// for a status with more than one route present, where `field`'s
/// first-match-in-the-whole-text search would silently read whichever
/// route happens to be listed first rather than the one a caller actually
/// asked about. `route_changes_converge_through_push_not_restart` never
/// needed this because it never has more than one route active at a time.
fn route_field(status: &str, route_id: &str, key: &str) -> Option<String> {
    let lines: Vec<&str> = status.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        if lines[i] != "[[route]]" {
            i += 1;
            continue;
        }
        let start = i + 1;
        let mut end = start;
        while end < lines.len() && !lines[end].starts_with('[') {
            end += 1;
        }
        let block = &lines[start..end];
        if block.contains(&format!("route_id = {route_id:?}").as_str()) {
            for l in block {
                if let Some(value) = l.strip_prefix(&format!("{key} = ")) {
                    return Some(value.trim_matches('"').to_owned());
                }
            }
        }
        i = end;
    }
    None
}

// ── the test ────────────────────────────────────────────────────────────────

/// **The Phase 4 deliverable, end to end.**
///
/// Enrollment, a netmap carrying disco keys and a relay registry, a Ponor
/// connection over TLS, a PHREATIC handshake **through the relay**, a Resurgence
/// rendezvous over it, probes on the shared UDP socket, the upgrade to a direct
/// path, and a TCP conversation under a port-scoped ACL.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn two_nodes_meet_on_the_relay_and_end_up_direct() {
    run(Shape::Flat);
}

/// A complete Bedrock ceremony protects the actual daemon boundary, not just
/// a configuration builder. Node A receives a Go-served, Rust-signed log that
/// covers its exact enrolled identity and datapath keys. A normal enrolled
/// peer is deliberately absent from that authority response, and enforcing
/// mode must leave it out of node A's running datapath.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn an_offline_ceremony_excludes_an_uncovered_peer_from_a_running_aquifer() {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-bedrock-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");
    let ips = build_topology(&mut net, Shape::Flat);
    let (ca, relay_pk) = start_relay(&mut net);

    let log = net.dir.join("offline-ceremony.bedrock");
    std::fs::write(&log, offline_ceremony_for_node_a()).expect("write ceremony");
    // One regular peer is present in the netmap but not in the signed log.
    // The server's --netmap argument is added by the custom fixture startup
    // below so the real node has a peer to reject before any second daemon
    // runs.
    let pins = start_server_with_options(
        &mut net,
        &[(format!("{IP_PUB}:{RELAY_PORT}"), relay_pk)],
        "",
        1,
        &[
            "--bedrock-log".to_owned(),
            log.to_string_lossy().into_owned(),
            "--bedrock-mode".to_owned(),
            "enforcing".to_owned(),
        ],
    );
    write_node_configs(&net, &pins, &ca, ips);
    start_node(&mut net, "a", NS_A);

    wait_for(
        &net,
        "covered node A to come up",
        Duration::from_secs(30),
        || net.log("a.log").contains("up, mtu"),
    );
    let report = status(&net, "a", NS_A);
    assert_eq!(
        field(&report, "skipped_peers").as_deref(),
        Some("1"),
        "the uncovered peer reached the running datapath:\n{report}"
    );
    assert!(
        net.log("a.log").contains("not countersigned"),
        "the running daemon did not log the Bedrock rejection reason:\n{}",
        net.log("a.log")
    );
}

/// **The same thing with a NAT in the way**, which is what §6 measures.
///
/// Node A is behind a port-restricted cone. Every address it can name is
/// private, so the direct path can only come from the sequence Resurgence exists for:
/// B advertises a reachable address, A probes it through the NAT, and B learns
/// A's *mapped* address from the probe that arrives — the rule finding 20 added.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn two_nodes_punch_through_a_port_restricted_cone() {
    run(Shape::NatA);
}

/// **Both nodes behind NATs — two laptops on two home networks.**
///
/// The ordinary case, and the one that needed §7.6. Neither node can see its
/// own mapped address and neither can learn it from the other, because no probe
/// can cross until one of them has already advertised something reachable —
/// the reflexive mechanism needing a working path to bootstrap a working path.
/// That was finding 21, and this row is what it produced.
///
/// The reflector breaks the cycle from outside: each node asks the relay, over
/// **UDP from its datapath socket**, what address it is seen at, advertises
/// that, and the pair punches through in both directions at once.
///
/// **This row is the one that proves the reflector is load-bearing.** Every
/// other topology reaches a direct path without it — `Flat` needs no mapping at
/// all, and `NatA` gets one from finding 20's probe-source rule, because the
/// public node's probe crosses first. Removing `[reflect]` from the relay's
/// configuration fails this test and only this one.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn two_nodes_behind_nats_punch_through_with_a_reflector() {
    run(Shape::BothNat);
}

/// **A symmetric NAT is not the end of the road when the peer is reachable.**
///
/// Node A is behind a NAT that allocates a fresh external port per destination,
/// so nothing A knows about itself is useful: its interface addresses are
/// private and its reflexive address is the mapping toward the *reflector*,
/// which no peer shares. Every candidate A advertises is wrong.
///
/// The pair goes direct anyway, and the mechanism is finding 20's rule doing
/// the work `CallMeMaybe` cannot: A probes B's public address, and B takes the
/// address the probe **arrived from** in preference to anything A claimed. That
/// address is the mapping toward B, the one allocation of A's NAT that is
/// relevant, and it is knowable only by receiving a packet through it.
///
/// This row is why "symmetric NAT" is not a single number in §6. It is only
/// fatal when *both* ends are behind one — see
/// [`two_symmetric_nats_stay_on_the_relay_until_port_prediction_lands`].
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_symmetric_nat_reaches_a_reachable_peer_directly() {
    run(Shape::SymmetricA);
}

/// **One mapped side is enough for the doubly-symmetric case.**
///
/// A and B are both behind symmetric NATs, so the reflexive addresses each
/// learns from the reflector are still wrong for the peer. The difference from
/// [`two_symmetric_nats_stay_on_the_relay_until_port_prediction_lands`] is
/// that A's NAT also runs `miniupnpd`, and the daemon asks it for an explicit
/// mapping on the datapath port. B probes the mapped address A advertises, A
/// learns B from the probe that arrives, and the pair upgrades without any port
/// prediction at all.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_symmetric_nat_with_an_explicit_mapping_reaches_another_symmetric_nat_directly() {
    run(Shape::SymmetricAndMapped);
}

/// **The CGNAT-to-CGNAT row, asserting today's behavior rather than the
/// intended one.**
///
/// Both nodes are behind symmetric NATs, so each reflexive address predicts a
/// mapping toward the reflector and neither predicts the mapping toward the
/// other. Port prediction is the piece that closes this (`resurgence-v1.md` §12.4)
/// and it is unbuilt, so the pair stays on the relay.
///
/// **The failure mode being guarded against is not "no direct path".** It is a
/// node advertising a reflexive address, a peer believing it, and the pair
/// reporting `direct` over an address that carries nothing — which looks like
/// success in `karst status` and is a black hole in practice. The settle window
/// exists for that, and the traffic assertion at the end is what makes the
/// relay path a *degradation* rather than an outage.
///
/// When port prediction lands, the expectation in [`Shape::expect`] changes and
/// nothing else here does.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn two_symmetric_nats_stay_on_the_relay_until_port_prediction_lands() {
    run(Shape::BothSymmetric);
}

/// **The second exit criterion, on its own terms: no UDP at all.**
///
/// Every other row lets Resurgence work and watches the relay lose to it. Here the
/// NAT in front of A forwards TCP and drops every UDP datagram in both
/// directions, so there is no discovery to lose to: no probe leaves, no probe
/// arrives, and the reflector is unreachable, which also means A never learns a
/// reflexive address to advertise.
///
/// What has to hold is that the tunnel does not notice. Ponor is TCP, PHREATIC
/// rides it, and `Engine::via` picks the relay because no direct endpoint
/// exists — so the pair establishes, stays established, and carries a TCP
/// conversation under the ACL with nothing dropped.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_node_with_no_udp_at_all_still_carries_traffic_over_the_relay() {
    run(Shape::UdpBlocked);
}

/// **A symmetric NAT reaches a peer behind a NAT, when that NAT restricts
/// by address rather than by port.**
///
/// The row that keeps [`two_symmetric_nats_stay_on_the_relay_until_port_prediction_lands`]
/// from being read as "symmetric NAT means relayed". Nobody predicts A's mapped
/// port here either; the difference is that B's NAT does not require anyone to.
/// It admits any port from an address B has sent to, and B sends to A's outer
/// address because A advertised a reflexive candidate — one that is itself a
/// dead letter, and that earns its keep anyway.
///
/// Port prediction, when it lands, changes
/// [`Shape::BothSymmetric`] and leaves this row exactly as it is.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_symmetric_nat_reaches_an_address_restricted_peer_directly() {
    run(Shape::SymmetricAndAddressRestricted);
}

/// **The hard/easy pairing, which is where the literature's technique lives.**
///
/// A is behind a symmetric NAT, B behind a port-restricted cone — a CGNAT
/// subscriber talking to somebody on a home router. One word separates this
/// from [`a_symmetric_nat_reaches_an_address_restricted_peer_directly`]: B's
/// NAT checks the source port too.
///
/// **Stays relayed, and that is a settled answer rather than a pending one.**
/// The technique for it — §7.7's port search — was built, measured and declined
/// (finding 28). The row below is the same pairing when B's router offers a
/// port mapping, which is the answer this project did adopt; read the two
/// together or neither says anything useful.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_symmetric_nat_and_a_port_restricted_peer_stay_on_the_relay() {
    run(Shape::SymmetricAndPortRestricted);
}

/// **The same pairing, with the router offering a port mapping — and it goes
/// direct.**
///
/// The row above and this one differ by whether B's home router serves
/// NAT-PMP/PCP, and that is the whole distance between "relayed" and "direct"
/// for the commonest hard pairing there is. Recording only the row above would
/// be true and would misinform: it would read as a limit of the protocol when
/// it is a property of one NAT with nothing to ask.
///
/// **The mapping's inbound half is what does the work**, which is worth being
/// precise about because it is not why the mapping matters on
/// [`a_symmetric_nat_with_an_explicit_mapping_reaches_another_symmetric_nat_directly`].
/// B is a cone, so B's external port is already stable and A is already
/// probing the right address; B's NAT simply refuses a source port it has
/// never sent to. The DNAT removes that refusal. A's probe lands, B adopts the
/// source it arrived from — A's symmetric mapping toward B, the one allocation
/// that works — and the pair is direct.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_symmetric_nat_reaches_a_port_restricted_peer_that_can_map_a_port() {
    run(Shape::SymmetricAndPortRestrictedMapped);
}

/// **A subscriber behind carrier-grade NAT — two translations, not one.**
///
/// The exit criterion names double NAT, and every other row with a NAT has a
/// single stage. `crates/karst-resurgence/tests/nat_matrix.rs` already pins what two
/// stages do to a datagram; this is the first thing in the tree that runs a
/// *daemon* behind one, which is a different question: an instrument row can
/// say the source address changes twice, and only a whole aquifer can say which
/// of the three addresses that now exist a peer ends up holding.
///
/// It also puts the port-mapping client in front of the one case it cannot
/// help. A's router speaks PCP and is itself behind the carrier, so every
/// mapping it could grant would name an address in RFC 6598 shared space —
/// unroutable from anywhere but that carrier. The right outcome is no mapping
/// and a reason, and both are asserted, because a node that advertised one
/// would put an address no peer can reach at the top of every peer's probe
/// queue (`resurgence-v1.md` §7.2).
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_subscriber_behind_carrier_grade_nat_reaches_a_public_peer() {
    run(Shape::DoubleNat);
}

/// **Two laptops on one home network.**
///
/// As ordinary as any row here, and missing until now. Both nodes learn a
/// reflexive address from the relay, both advertise it, and both then probe the
/// NAT's own outer address — which does not work, because Linux does not
/// hairpin (`nat_matrix.rs`'s `a_masquerading_nat_does_not_hairpin` pins that
/// with no Karst code involved).
///
/// The pair goes direct anyway, over the private segment, and the assertion is
/// that each node holds the other's `10.98.1.x` address. That makes
/// `resurgence-v1.md` §7.2's interface-address tier load-bearing rather than
/// decorative: on this topology it is the **only** tier that works, so a node
/// advertising reflexive addresses alone — the tempting simplification once
/// §7.6 exists, since they work on every other row — would relay two machines
/// on the same desk through the internet.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn two_nodes_on_one_home_network_go_direct_over_the_lan() {
    run(Shape::SameLan);
}

/// **`KarstDNS` end to end: a node resolves its peer by mesh name and opens the
/// TCP connection to the resolved address, not a literal.**
///
/// Every other row in this file reads the peer's address out of `karst
/// status` and dials it directly — which proves the datapath but never
/// exercises the resolver at all. This row is `plans/phase-5/01-karstdns.md`
/// §9's "Aquifer" test row: the one that proves the feature by using it,
/// rather than by testing it in isolation.
///
/// **DNS is opt-in for this row only.** The coordination server's
/// `NetmapHandler.DNSZone` is empty for every other test in this file — see
/// the warning on [`start_server_with`] — and this row's own node config
/// pins `host_integration = "none"`, so `karstd` runs its resolver and
/// answers on the stub address without ever touching this machine's real
/// `/etc/resolv.conf`, `systemd-resolved`, or `NetworkManager` state. Those
/// mechanisms have their own tests in `crates/karst-dns/src/host/`; this row
/// is about resolution, not host integration.
///
/// **The query name.** `ip netns exec` isolates the network namespace, not
/// the UTS namespace, so both nodes read the same `/proc/sys/kernel/hostname`
/// (`bins/karstd/src/control.rs::hostname`) and register under the same DNS
/// label. That is harmless here — each side's netmap holds exactly one peer,
/// so there is nothing for the shared label to be ambiguous *between* — but
/// it does mean the expected name has to be read from that file rather than
/// hard-coded.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_node_resolves_its_peer_by_mesh_name_before_connecting() {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-dns-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");
    let ips = build_topology(&mut net, Shape::SameLan);
    let (ca, relay_pk) = start_relay(&mut net);
    let pins = start_server_with(
        &mut net,
        &[(format!("{IP_PUB}:{RELAY_PORT}"), relay_pk)],
        "aquifer.karst",
    );
    write_node_configs_with(
        &net,
        &pins,
        &ca,
        ips,
        "[dns]\nhost_integration = \"none\"\n",
    );

    // Same bring-up order as `run`, and for the same reason: A's first netmap
    // must already include B, which means A has to start twice.
    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );
    restart_node(&mut net, "a", NS_A);
    converge_and_assert_endpoints(&net, Shape::SameLan, Transition::Ignore);

    resolve_peer_and_exchange_tcp(&mut net);
}

/// Resolve node A's one peer by mesh name and dial the resolved address —
/// the assertions that are the actual point of
/// [`a_node_resolves_its_peer_by_mesh_name_before_connecting`], split out only
/// to keep that function under the line-count lint.
fn resolve_peer_and_exchange_tcp(net: &mut Aquifer) {
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .expect("read this machine's hostname")
        .trim()
        .to_owned();
    let query_name = format!("{hostname}.aquifer.karst");

    let reply = dns_query(net, "a", NS_A, &query_name);
    assert_eq!(
        field(&reply, "path").as_deref(),
        Some("authoritative"),
        "node A did not resolve its peer authoritatively:\n{reply}"
    );
    let records = field(&reply, "records").unwrap_or_default();
    let resolved_ip = first_ipv4(&records).unwrap_or_else(|| {
        panic!("no IPv4 address in KarstDNS response records {records:?}: {reply}")
    });

    // The resolver's answer must be the peer's *real* overlay address, not a
    // coincidentally-parseable one — cross-check it against what `karst
    // status` reports directly, the same source every other row in this file
    // trusts.
    let ranges = field(&status(net, "a", NS_A), "allowed_ips").expect("the peer's ranges");
    let status_ip = ranges
        .trim_matches(|c: char| !c.is_ascii_digit())
        .split('/')
        .next()
        .expect("an address")
        .to_owned();
    assert_eq!(
        resolved_ip.to_string(),
        status_ip,
        "KarstDNS resolved a different address than the netmap assigned the peer"
    );

    // And then — the point of the row — dial the *resolved* address rather
    // than the one just read from status.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{status_ip}',22)); s.listen(1)\n\
         c,_=s.accept(); c.sendall(b'over the tunnel'); c.close()\n"
    );
    net.spawn_service(NS_B, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(1500));

    let client = format!(
        "import socket\n\
         s=socket.create_connection(('{resolved_ip}',22),timeout=15)\n\
         print(s.recv(64).decode())\n"
    );
    let out = Command::new("ip")
        .args(["netns", "exec", NS_A, "python3", "-c", &client])
        .output()
        .expect("run the client");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("over the tunnel"),
        "no TCP conversation across the tunnel to the resolved address: {} {}\n\
         ── DNS reply ──\n{reply}\n── node A ──\n{}\n── node B ──\n{}\n\
         ── a.log ──\n{}\n── b.log ──\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        status(net, "a", NS_A),
        status(net, "b", NS_B),
        net.log("a.log"),
        net.log("b.log"),
    );
}

/// `karst dns query NAME` from inside a namespace — the resolver-path
/// counterpart of [`status`].
fn dns_query(net: &Aquifer, tag: &str, ns: &str, name: &str) -> String {
    let sock = net.dir.join("run").join(format!("{tag}.sock"));
    let out = Command::new("ip")
        .args([
            "netns",
            "exec",
            ns,
            &bin("karst"),
            "dns",
            "query",
            name,
            "--socket",
            &sock.to_string_lossy(),
        ])
        .output();
    out.map_or_default(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The first IPv4-shaped token in a `KarstDNS` `records` debug line, e.g.
/// `[A(100.64.0.2)]` → `100.64.0.2`. Written by hand rather than pulled in as
/// a dependency: this is the one place in the suite that needs to parse one,
/// and it is four lines.
fn first_ipv4(records: &str) -> Option<std::net::Ipv4Addr> {
    records
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .find_map(|token| token.parse().ok())
}

/// The last shape §6's matrix names: an IPv6-only node reaches an IPv4 mesh.
///
/// **Every address node A is handed is one it cannot use.** Its control server
/// comes from its own configuration file, its relay from the netmap, and its
/// peer from a call-me-maybe — all three IPv4 literals arriving at a node with
/// no IPv4 route. The row asserts that it reaches all three anyway, which on a
/// NAT64 network means synthesizing `prefix::v4` and therefore first learning
/// the prefix.
///
/// Node B is the control: it is an ordinary public IPv4 node that is told
/// nothing, and it must end up holding a plain IPv4 endpoint for a peer that
/// does not have one. The translation is node A's business and no part of the
/// protocol's.
#[test]
#[ignore = "needs root, network namespaces, a Go toolchain and tayga"]
fn an_ipv6_only_node_behind_nat64_reaches_an_ipv4_mesh() {
    run(Shape::Nat64);
}

fn run(shape: Shape) {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");
    let ips = build_topology(&mut net, shape);
    let (ca, relay_pk) = start_relay(&mut net);
    let pins = start_server(&mut net, &relay_pk);
    write_node_configs(&net, &pins, &ca, ips);

    // **A first, then B, then A again.** Each node's netmap is a snapshot taken
    // when it asks, and the server has no way to push. Starting A, letting it
    // enroll, then starting B gives B a netmap that already names A; restarting A
    // gives A one that names B. The alternative is waiting out the sixty-second
    // refresh, which is a real property of the daemon and a poor use of a test's
    // time.
    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );

    // Restart A so its first netmap includes B.
    let saw_relay = restart_node_watching_relay(&mut net, "a", NS_A);

    // Both begin on the relay: neither has an address for the other, because
    // the server never learned one. This is finding 12's whole point — a peer
    // with no endpoint is reachable, not dropped.
    converge_and_assert_endpoints(&net, shape, Transition::Observe { saw_relay });
    exchange_tcp_under_the_acl(&mut net);
}

/// Read both nodes' `transport` field at one moment.
fn transports(net: &Aquifer) -> (Option<String>, Option<String>) {
    (
        field(&status(net, "a", NS_A), "transport"),
        field(&status(net, "b", NS_B), "transport"),
    )
}

/// Whether either node would send to its peer through the relay right now.
fn either_on_relay(net: &Aquifer) -> bool {
    let (a, b) = transports(net);
    a.as_deref() == Some("relay") || b.as_deref() == Some("relay")
}

/// What [`converge`] asks of a pair that goes direct.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transition {
    /// Require having seen the pair on the relay first: for the topology
    /// rows, whose subject is the move from relay to direct. `saw_relay` is
    /// what [`restart_node_watching_relay`] returned.
    Observe { saw_relay: bool },
    /// Only require the direct path. On a flat network the relayed phase can
    /// be over in well under a second, since a push hands each node the
    /// other's candidates as it arrives, and a row about something else (an
    /// SSH policy, a revocation, name resolution) must not fail for having
    /// missed it (#714).
    Ignore,
}

/// Hold the pair to what its topology permits — and only to that.
///
/// **A path is not a session.** `transport` says where a node would send to
/// its peer (`engine.rs`'s `status()` derives it from the endpoint alone), so
/// it reads `"direct"` the moment a node holds an address, whether or not a
/// handshake has completed over it. Right after a restart, the new process
/// gets its peer's address in its first netmap, and the peer still shows the
/// path it had to the old process: both read `"direct"` at `uptime_seconds =
/// 0`, with A's session still `connecting` (end-to-end shard 3, Dec 20 and
/// 22). So each branch here waits for the session too, on both sides.
///
/// Every caller restarts through [`restart_node`] first, which returns only
/// once the new process answers `karst status`: so every reading this
/// function takes is from after the restart. The relayed phase can be over by
/// then, which is why [`Transition::Observe`] brings in what was seen during
/// the restart.
fn converge(net: &Aquifer, shape: Shape, transition: Transition) {
    match shape.expect() {
        Expect::Direct => {
            let mut saw_relay = matches!(transition, Transition::Observe { saw_relay: true });
            // Every 100 ms rather than every half second: the relayed phase
            // this has to see can be short (#714).
            wait_for_every(
                net,
                "both nodes to reach a direct path with an established session",
                shape.budget(),
                Duration::from_millis(100),
                || {
                    let a = status(net, "a", NS_A);
                    let b = status(net, "b", NS_B);
                    let (ta, tb) = (field(&a, "transport"), field(&b, "transport"));
                    if ta.as_deref() == Some("relay") || tb.as_deref() == Some("relay") {
                        saw_relay = true;
                    }
                    ta.as_deref() == Some("direct")
                        && tb.as_deref() == Some("direct")
                        && session_established(&a)
                        && session_established(&b)
                },
            );
            assert!(
                saw_relay || transition == Transition::Ignore,
                "the pair never appeared on the relay, so this test did not \
                 observe the transition it exists to observe"
            );
        }
        Expect::Relay => {
            wait_for(
                net,
                "both sessions to establish on the relay",
                Duration::from_secs(60),
                || {
                    let a = status(net, "a", NS_A);
                    let b = status(net, "b", NS_B);
                    field(&a, "transport").as_deref() == Some("relay")
                        && field(&b, "transport").as_deref() == Some("relay")
                        && session_established(&a)
                        && session_established(&b)
                },
            );
            // **Then wait, and keep watching.** Establishing on the relay is
            // the easy half; the assertion worth making is that discovery does
            // not talk itself into a direct path it cannot use. Long enough for
            // several `Reflect` round trips (§7.5, ten seconds), a candidate's
            // whole probe backoff, and one re-probe of every alternative
            // (thirty seconds) — so a wrong candidate has had every chance to
            // be believed.
            let settle = Instant::now();
            while settle.elapsed() < Duration::from_secs(75) {
                let (a, b) = transports(net);
                assert_eq!(
                    (a.as_deref(), b.as_deref()),
                    (Some("relay"), Some("relay")),
                    "the pair claimed a direct path {:?} into the settle window, \
                     on a topology where no direct path exists — a node that \
                     advertises an address it is not reachable at is worse than \
                     one that stays relayed",
                    settle.elapsed()
                );
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
}

/// The endpoint `tag`'s status reports for its peer, waited for rather than
/// read once.
///
/// **Issue #144.** `converge()` waits for the `transport` field to reach
/// `"direct"`; every caller here reads the separately-updated
/// `endpoint` field straight after, in a fresh `status()` call. The two
/// fields settle on their own schedules, so a read taken the instant
/// `converge()` returns can still catch `endpoint` at its `"-"` placeholder
/// even though `transport` already flipped — not a fault in the daemon, a
/// fault in reading two fields as if one confirmed the other. A peer that
/// never converges still fails loudly: `wait_for` panics with the same
/// four-log diagnostic every other timeout in this file gives.
fn wait_for_endpoint(net: &Aquifer, tag: &str, ns: &str, want: &str) -> String {
    let mut last = String::new();
    wait_for(
        net,
        &format!("{tag}'s endpoint to reach {want}"),
        Duration::from_secs(15),
        || {
            last = field(&status(net, tag, ns), "endpoint").unwrap_or_default();
            last.starts_with(want)
        },
    );
    last
}

/// Both sessions are up, and each holds an address that can actually reach the
/// other.
///
/// **Behind a NAT that is not the address the peer advertised**: A's candidates
/// are all private, so B must be pointing at the mapped address the NAT
/// assigned — which is what hole punching produces, and the assertion that
/// would still pass if Resurgence had merely copied what it was told.
fn assert_endpoints(net: &Aquifer, shape: Shape) {
    for (tag, ns) in [("a", NS_A), ("b", NS_B)] {
        // "established" or "established (rekeying)" — issue #144. Several
        // shapes budget up to 210s for convergence (`Shape::budget`), well
        // past `REKEY_AFTER_MS`'s 120s (`karst-noise/src/transport.rs`), so a
        // pair that took its time reaching a direct path can already be
        // mid-rekey by the time this runs. That is a session working
        // correctly, not a fault.
        //
        // Waited for rather than read once: `converge` already requires an
        // established session, so this normally passes at once, and a session
        // that drops straight after still has to come back rather than fail
        // the row on one read (end-to-end shard 3, issue #727). One that never
        // does still fails with the full dump.
        wait_for(
            net,
            &format!(
                "node {}'s session to be established",
                tag.to_ascii_uppercase()
            ),
            Duration::from_secs(15),
            || session_established(&status(net, tag, ns)),
        );
    }
    if shape == Shape::SameLan {
        // **The assertion the row exists for.** Both nodes advertise a
        // reflexive address and both probe the NAT's outer address with it;
        // neither can work, because Linux does not hairpin. So a direct path
        // here is proof that the *interface* tier carried it — and holding the
        // peer's `10.98.1.x` address is what distinguishes that from a hairpin
        // that happened to work.
        for (tag, ns, want) in [("a", NS_A, IP_B_SAME_LAN), ("b", NS_B, IP_A_PRIVATE)] {
            let endpoint = wait_for_endpoint(net, tag, ns, want);
            assert!(
                !endpoint.starts_with(NAT_A_OUTER),
                "node {tag} reached its peer at the NAT's outer address, which \
                 would mean this NAT hairpins and the row measures something \
                 else: {endpoint}"
            );
        }
        return;
    }
    if shape == Shape::Nat64 {
        assert_nat64(net);
        return;
    }
    if matches!(
        shape,
        Shape::NatA
            | Shape::BothNat
            | Shape::SymmetricA
            | Shape::SymmetricAndMapped
            | Shape::SymmetricAndAddressRestricted
            | Shape::SymmetricAndPortRestrictedMapped
    ) {
        let endpoint = wait_for_endpoint(net, "b", NS_B, NAT_A_OUTER);
        assert!(
            !endpoint.starts_with(IP_A_PRIVATE),
            "B is using A's private address, which cannot be reachable: {endpoint}"
        );
    }
    if matches!(
        shape,
        Shape::BothNat | Shape::SymmetricAndMapped | Shape::SymmetricAndAddressRestricted
    ) {
        // And symmetrically, which is the half only this row can check: A must
        // hold B's *mapped* address, learned from a reflector rather than from
        // a probe that arrived — because no probe from B could arrive until A
        // had already advertised something reachable.
        let endpoint = wait_for_endpoint(net, "a", NS_A, NAT_B_OUTER);
        assert!(
            !endpoint.starts_with(IP_B_PRIVATE),
            "A is using B's private address, which cannot be reachable: {endpoint}"
        );
    }
    if shape == Shape::DoubleNat {
        assert_double_nat(net);
    }
    if shape == Shape::SymmetricAndMapped {
        let s = status(net, "a", NS_A);
        let mapped = field(&s, "portmap_external").unwrap_or_default();
        assert!(
            mapped.starts_with(NAT_A_OUTER),
            "A should report its explicit mapping on {NAT_A_OUTER}, not {mapped}:\n{s}"
        );
        assert_eq!(field(&s, "portmap_protocol").as_deref(), Some("pcp"), "{s}");
    }
    if shape == Shape::SymmetricAndPortRestrictedMapped {
        // **The mapping is on B here, not on A** — the router side, not the
        // CGNAT side, which is what makes this row the realiztic one. A is
        // behind carrier equipment it cannot ask for anything.
        let s = status(net, "b", NS_B);
        let mapped = field(&s, "portmap_external").unwrap_or_default();
        assert!(
            mapped.starts_with(NAT_B_OUTER),
            "B should report its explicit mapping on {NAT_B_OUTER}, not {mapped}:\n{s}"
        );
        assert_eq!(field(&s, "portmap_protocol").as_deref(), Some("pcp"), "{s}");
        // And A must have got nothing, which is the asymmetry the row is
        // about: one mapping, on one side, is enough.
        let s = status(net, "a", NS_A);
        assert_eq!(
            field(&s, "portmap_external").as_deref(),
            Some("-"),
            "A's NAT served a mapping, so this row is not the one-sided case \
             it claims to be:\n{s}"
        );
    }
}

/// [`converge`] then [`assert_endpoints`], with a pid and `uptime_seconds`
/// reading for node A bracketing the gap between them.
///
/// **Issue #727.** `assert_endpoints` has caught A back at
/// `state = "connecting"`, `uptime_seconds = 0`, right after `converge()`
/// reported both nodes on a direct path — a session cannot do that without
/// its daemon having restarted, and nothing in this fixture restarts A a
/// second time. `net.pid("a")` costs no IPC round trip and cannot itself
/// land on the wrong process, so comparing it across the gap turns the next
/// occurrence into a same-process/different-process answer: a changed pid
/// points at a harness race (a read landing on a process this fixture
/// itself replaced); an unchanged one means the running daemon reset its
/// own session, which is a daemon bug.
fn converge_and_assert_endpoints(net: &Aquifer, shape: Shape, transition: Transition) {
    converge(net, shape, transition);
    let witness_pid = net.pid("a");
    let witness_uptime = field(&status(net, "a", NS_A), "uptime_seconds");
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_endpoints(net, shape);
    })) {
        eprintln!(
            "── issue #727 diagnostic ──\n\
             node A's pid when converge() succeeded: {witness_pid:?} (uptime_seconds {witness_uptime:?})\n\
             node A's pid at the failing read:        {:?} (uptime_seconds {:?})",
            net.pid("a"),
            field(&status(net, "a", NS_A), "uptime_seconds"),
        );
        std::panic::resume_unwind(payload);
    }
}

/// The three assertions [`Shape::DoubleNat`] exists for.
///
/// Split out because they are the row's whole content and because
/// [`assert_endpoints`] is already a list of special cases; folding a fourth
/// one inline would have made the function longer than anything reading it
/// wants to hold at once.
/// What [`Shape::Nat64`] establishes beyond "the pair connected".
///
/// Three separate claims, and each one fails differently:
///
/// 1. **The prefix was discovered**, not configured and not guessed. Node A's
///    configuration says nothing about NAT64 — the row would pass just as well
///    if the well-known prefix were hard-coded somewhere, and that node would
///    then fail on every real network using a network-specific prefix. So the
///    daemon must say it read the prefix out of `ipv4only.arpa`.
/// 2. **Node A holds a plain IPv4 address for node B.** A is reaching B through
///    `prefix::51.75.10.20`, and if that address reached the engine then A
///    would advertise it as an observed address — the GitHub issue [#50](https://github.com/karst-net/karst/issues/50) failure in
///    its other spelling, and worse here, because a synthesized address is
///    meaningless outside A's own network rather than merely unreachable from
///    half of it.
/// 3. **Node B sees an ordinary IPv4 peer.** B is told nothing and does nothing
///    special; the translation is node A's business. If B held anything but the
///    masquerade's outer address, the row would be measuring a topology where
///    the far side had to cooperate, which is not the one being claimed.
fn assert_nat64(net: &Aquifer) {
    let log = net.log("a.log");
    assert!(
        log.contains(IPV4ONLY_ARPA),
        "node A never reported discovering a NAT64 prefix from {IPV4ONLY_ARPA}, \
         so whatever made this row pass was not RFC 7050 — a node that reaches \
         the mesh only because the well-known prefix happens to be right will \
         fail on any network that uses its own.\n── a.log ──\n{log}"
    );
    assert!(
        log.contains(NAT64_PREFIX),
        "node A discovered a prefix other than the {NAT64_PREFIX} this fixture \
         serves.\n── a.log ──\n{log}"
    );

    wait_for_endpoint(net, "a", NS_A, IP_B_PUBLIC);
    wait_for_endpoint(net, "b", NS_B, NAT_A_OUTER);
}

fn assert_double_nat(net: &Aquifer) {
    // **Two translations out, and neither of the closer addresses.** B can
    // only have learned this from the datagram that arrived, since nothing
    // A knows about itself names it: A holds a 10.98 address, its router
    // holds a 100.64 one, and the reflector shows A a *different* carrier
    // port than the one B sees, because the carrier is symmetric.
    let endpoint = wait_for_endpoint(net, "b", NS_B, CG_OUTER);
    assert!(
        !endpoint.starts_with(NAT_A_CG),
        "B is using the subscriber router's address inside the carrier, \
         which is unroutable from anywhere else: {endpoint}"
    );
    assert!(
        !endpoint.starts_with(IP_A_PRIVATE),
        "B is using A's private address, which cannot be reachable: {endpoint}"
    );

    // **A gateway was found, answered, and had nothing to give**, and the last
    // of those three is the one that takes an assertion of its own.
    // `portmap_gateway` comes from the routing table, so it is reported whether
    // or not anything is listening there; a row that checked only the gateway
    // and the absent mapping would pass identically against a fixture whose
    // `miniupnpd` never started — and would then be measuring nothing.
    let s = status(net, "a", NS_A);
    let gateway = field(&s, "portmap_gateway").unwrap_or_default();
    assert!(
        gateway.starts_with(NAT_A_INNER),
        "A should have found its router at {NAT_A_INNER} as the gateway, \
         not {gateway}:\n{s}"
    );
    assert_eq!(
        field(&s, "portmap_external").as_deref(),
        Some("-"),
        "a router behind carrier NAT can only grant a mapping on an address \
         no peer can reach; advertising one would put an unroutable \
         candidate in every peer's probe queue:\n{s}"
    );
    assert_ne!(field(&s, "portmap_state").as_deref(), Some("mapped"), "{s}");
    let reason = field(&s, "portmap_reason").unwrap_or_default();
    assert!(
        !reason.is_empty(),
        "the refusal must be reported: a subscriber who cannot be reached \
         directly is entitled to know it is the carrier and not Karst:\n{s}"
    );
    assert!(
        !reason.contains("did not answer"),
        "the router is supposed to have answered and refused; {reason:?} is \
         what a node reports when nothing is listening at the gateway at all, \
         which would mean this row is testing an absent daemon rather than a \
         gateway that cannot help:\n{s}"
    );

    // **And the refusal is backing off** — GitHub issue [#43](https://github.com/karst-net/karst/issues/43), whose fix this row
    // is the only end-to-end witness for. A gateway that will refuse for as
    // long as the subscriber is behind this carrier used to be asked every five
    // seconds forever. The status carries the current wait, so a schedule that
    // stopped stretching is visible here rather than only in a packet capture.
    let retry_in: u64 = field(&s, "portmap_retry_in_seconds")
        .unwrap_or_default()
        .parse()
        .unwrap_or(0);
    assert!(
        retry_in > 0,
        "a retrying node published no retry interval; the backoff is not \
         wired to the path that reports it:\n{s}"
    );
}

/// **The independent SSH gate, over the real wire and datapath** —
/// `plans/phase-6/07-acl-gated-ssh.md`'s exit demonstration (§7), scoped to
/// what a fixed test-server fixture can express without knowing either
/// node's per-run, seed-derived handle ahead of time. §7's full walkthrough
/// (grant one client, deny the other, then swap which is which after a
/// policy edit) needs a policy naming specific handles, which
/// `karst-testserver`'s document cannot do; the revocation half of that
/// (§3.4 — an already-admitted flow survives a policy change) is proven at
/// the engine level instead, by
/// `ssh_gate.rs::a_revocation_does_not_tear_down_an_already_admitted_flow`.
///
/// What this row *can* prove without a named principal: `karst-testserver`'s
/// fixed `"acls"` block already grants `*:22` to every row in this file. This
/// one starts the server with `--ssh-policy deny`, adding a present-but-empty
/// `"ssh"` block on top of that unchanged grant — §3.2's "empty is not
/// absent" distinction, carried over the real netmap wire
/// (`ssh_filter`/`ssh_filter_present`) and enforced by the real `karstd`
/// datapath, not asserted against a value the test itself constructed.
///
/// The client's connection attempt must time out, not merely be refused: §7
/// step 3 draws exactly that distinction — no RST, no application-layer
/// rejection, because the flow is never admitted to reach the tunnel's IP
/// stack at all.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn an_ssh_policy_denies_what_the_acl_alone_would_permit() {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-ssh-gate-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");
    let ips = build_topology(&mut net, Shape::Flat);
    let (ca, relay_pk) = start_relay(&mut net);
    let pins = start_server_with_options(
        &mut net,
        &[(format!("{IP_PUB}:{RELAY_PORT}"), relay_pk)],
        "",
        0,
        &["--ssh-policy".to_owned(), "deny".to_owned()],
    );
    write_node_configs(&net, &pins, &ca, ips);

    // Same enroll-then-restart choreography as `run`: a node's netmap is a
    // snapshot taken when it asks, and the server has no way to push, so A
    // must come up again after B exists to learn about it.
    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );
    restart_node(&mut net, "a", NS_A);

    converge_and_assert_endpoints(&net, Shape::Flat, Transition::Ignore);

    let ranges = field(&status(&net, "a", NS_A), "allowed_ips").expect("the peer's ranges");
    let peer_ip = ranges
        .trim_matches(|c: char| !c.is_ascii_digit())
        .split('/')
        .next()
        .expect("an address")
        .to_owned();
    assert!(
        peer_ip.parse::<std::net::Ipv4Addr>().is_ok(),
        "could not read the peer's overlay address out of {ranges:?}"
    );

    // A listener really does run — if the gate silently failed open, this is
    // what proves it, rather than a pass that only shows nothing was
    // listening at all.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{peer_ip}',22)); s.listen(1)\n\
         c,_=s.accept(); c.sendall(b'should never be sent'); c.close()\n"
    );
    net.spawn_service(NS_B, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(1500));

    let client = format!(
        "import socket\n\
         try:\n\
         \x20   socket.create_connection(('{peer_ip}',22), timeout=5)\n\
         \x20   print('CONNECTED')\n\
         except (socket.timeout, TimeoutError):\n\
         \x20   print('TIMED_OUT')\n\
         except Exception as e:\n\
         \x20   print(f'OTHER:{{e}}')\n"
    );
    let out = Command::new("ip")
        .args(["netns", "exec", NS_A, "python3", "-c", &client])
        .output()
        .expect("run the client");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("TIMED_OUT"),
        "the ssh gate did not block a connection the acl alone would have \
         permitted: {stdout} {}\n── node A ──\n{}\n── node B ──\n{}\n\
         ── a.log ──\n{}\n── b.log ──\n{}",
        String::from_utf8_lossy(&out.stderr),
        status(&net, "a", NS_A),
        status(&net, "b", NS_B),
        net.log("a.log"),
        net.log("b.log"),
    );

    // The general ACL still permits the packet — this is the ssh gate
    // refusing it, not the acl. If acl_denied_in on B ever moved, the test
    // would be exercising the wrong mechanism entirely.
    let b_status = status(&net, "b", NS_B);
    assert_eq!(
        field(&b_status, "acl_denied_in").as_deref(),
        Some("0"),
        "the acl denied the packet itself, so this did not test the ssh gate:\n{b_status}"
    );
    assert_ne!(
        field(&b_status, "ssh_denied").as_deref(),
        Some("0"),
        "the ssh gate's own counter never moved:\n{b_status}"
    );
}

/// A request **and its reply**, under a policy that permits `*:22` and nothing
/// else.
///
/// Split out because it is the half that finding 17 broke, and because it is
/// the only part of this test that would still be worth running if discovery
/// were removed entirely.
fn exchange_tcp_under_the_acl(net: &mut Aquifer) {
    // `allowed_ips = ["100.64.0.3/32"]` — the address, without the prefix
    // length, which is what a socket wants.
    let ranges = field(&status(net, "a", NS_A), "allowed_ips").expect("the peer's ranges");
    let peer_ip = ranges
        .trim_matches(|c: char| !c.is_ascii_digit())
        .split('/')
        .next()
        .expect("an address")
        .to_owned();
    assert!(
        peer_ip.parse::<std::net::Ipv4Addr>().is_ok(),
        "could not read the peer's overlay address out of {ranges:?}"
    );
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{peer_ip}',22)); s.listen(1)\n\
         c,_=s.accept(); c.sendall(b'over the tunnel'); c.close()\n"
    );
    net.spawn_service(NS_B, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(1500));

    let client = format!(
        "import socket\n\
         s=socket.create_connection(('{peer_ip}',22),timeout=15)\n\
         print(s.recv(64).decode())\n"
    );
    let out = Command::new("ip")
        .args(["netns", "exec", NS_A, "python3", "-c", &client])
        .output()
        .expect("run the client");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("over the tunnel"),
        // **The counters, not just the traceback.** A timeout here says a
        // packet did not arrive and nothing about which end stopped carrying
        // it; `tx_packets` against `rx_packets` at both ends separates "never
        // sent" from "sent and lost" from "arrived and dropped by the ACL",
        // which are three different bugs that look identical from Python.
        "no TCP conversation across the tunnel: {} {}\n── node A ──\n{}\n\
         ── node B ──\n{}\n── a.log ──\n{}\n── b.log ──\n{}\n\
         ── relay.log ──\n{}\n── relay2.log ──\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        status(net, "a", NS_A),
        status(net, "b", NS_B),
        net.log("a.log"),
        net.log("b.log"),
        net.log("relay.log"),
        net.log("relay2.log"),
    );

    // Nothing was dropped by the ACL on the way. A reply denied here is exactly
    // what finding 17 looked like from the outside, and the counter is the only
    // place it was visible.
    for (tag, ns) in [("a", NS_A), ("b", NS_B)] {
        let s = status(net, tag, ns);
        assert_eq!(
            field(&s, "acl_denied_out").as_deref(),
            Some("0"),
            "node {tag} denied its own traffic:\n{s}"
        );
    }
}

/// **Two nodes on two relays, reaching each other — `ponor-v1.md` §9.1 end to
/// end.**
///
/// Every other row in this file has one relay, and with one relay §9.1's second
/// rule can never fire: both nodes hold the same connection and the relay
/// forwards between them. This row is the one that puts them on different
/// relays and makes the pair depend on the published `home_estavelle` — the field
/// that crosses the control plane, enters both content hashes, and until now
/// was never *read* by anything that carried a packet.
///
/// **How the two are separated is itself the point.** Node B cannot reach relay
/// 1 at all: a filter in its namespace drops the connection, which is what a
/// relay a node is not admitted to looks like from the outside (§10.1 makes a
/// roster miss deliberately indistinguishable from a relay that is down). So B
/// has to leave the relay its registry lists first and take the other, which is
/// the behavior a per-region or per-tenant registry needs and which nothing
/// else here exercises.
///
/// Then A — still on relay 1, and with no way to know where B is — has to
/// discover B's absence by addressing it, read the relay B published, dial that
/// relay on demand, and carry a TCP conversation over it.
///
/// The topology is [`Shape::UdpBlocked`] so that the pair *stays* relayed:
/// on any shape where Resurgence can work the direct path would displace the relay
/// within seconds, and this row would stop testing the thing it is here for.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn two_nodes_on_two_relays_reach_each_other() {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");

    let ips = build_topology(&mut net, Shape::UdpBlocked);
    let (ca, relay_pk) = start_relay(&mut net);
    let relay_pk_2 = spawn_relay(&mut net, "2", RELAY_PORT_2, false);
    let pins = start_server_with(
        &mut net,
        &[
            (format!("{IP_PUB}:{RELAY_PORT}"), relay_pk),
            (format!("{IP_PUB}:{RELAY_PORT_2}"), relay_pk_2),
        ],
        "",
    );
    write_node_configs(&net, &pins, &ca, ips);

    // **Relay 1 is unreachable from node B, and only from node B.** Dropped in
    // B's own namespace rather than at the relay, so that what B sees is a
    // connection that will not complete — which is all §10.1 lets a node see of
    // a relay that will not have it.
    must(&nsr(NS_B, &["nft", "add", "table", "ip", "karst"]));
    must(&nsr(
        NS_B,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "karst",
            "out",
            "{ type filter hook output priority 0 ; }",
        ],
    ));
    must(&nsr(
        NS_B,
        &[
            "nft",
            "add",
            "rule",
            "ip",
            "karst",
            "out",
            "tcp",
            "dport",
            &RELAY_PORT.to_string(),
            "drop",
        ],
    ));

    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);

    // B gives up on the relay it cannot reach and takes the other. Without
    // this a node whose registry lists a relay it is not admitted to first
    // would retry that one for the life of the process — nothing measures a
    // relay it has no connection to, so the alternatives would never be tried.
    wait_for(
        &net,
        "node B to leave the relay it cannot reach",
        Duration::from_secs(120),
        || net.log("b.log").contains("giving up on relay"),
    );
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(60),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );

    // B publishes its move as soon as it happens, so restarting A here — the
    // same trick every other row uses for peers — gives A a netmap whose entry
    // for B already names relay 2. Without the restart A would wait out its own
    // sixty-second refresh, which is a real property of the daemon and a poor
    // use of a test's time.
    restart_node(&mut net, "a", NS_A);

    // **The assertion this row exists for.** A is on relay 1, B is on relay 2,
    // and the only way a packet crosses is A reading what B published and
    // dialing it.
    wait_for(
        &net,
        "node A to dial the relay its peer published",
        Duration::from_secs(90),
        || {
            net.log("a.log")
                .contains("to reach a peer that published it as its home relay")
        },
    );
    wait_for(
        &net,
        "both nodes to establish over two relays",
        Duration::from_secs(90),
        || {
            let (a, b) = transports(&net);
            a.as_deref() == Some("relay")
                && b.as_deref() == Some("relay")
                && field(&status(&net, "a", NS_A), "state").as_deref() == Some("established")
                && field(&status(&net, "b", NS_B), "state").as_deref() == Some("established")
        },
    );

    // And traffic crosses it, which is the difference between a path that is
    // reported and a path that carries.
    exchange_tcp_under_the_acl(&mut net);

    // Node A never left the relay it started on: the second rule is about
    // reaching a peer elsewhere, not about following it.
    assert!(
        !net.log("a.log").contains("giving up on relay"),
        "node A moved relay too, so this row did not test two nodes on two \
         estavelles:\n{}",
        net.log("a.log")
    );
}

/// The loopback port a relay listening on `port` serves metrics on.
fn relay_metrics_port(port: u16) -> u16 {
    port + 2000
}

/// How many nodes the relay listening on `port` holds, from its own metrics.
fn relay_clients(port: u16) -> Option<u64> {
    let out = Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "--max-time",
            "5",
            &format!("http://127.0.0.1:{}/metrics", relay_metrics_port(port)),
        ])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("karst_relay_clients "))
        .and_then(|v| v.trim().parse().ok())
}

/// `POST /relays` — register a relay, or mark one retiring, in the fixture's
/// registry, which pushes the change to every node.
fn fixture_post_relay(address: &str, identity_key_hex: &str, retiring: bool) -> bool {
    let payload = format!(
        "{{\"address\":\"{address}\",\"identity_key_hex\":\"{identity_key_hex}\",\"retiring\":{retiring}}}"
    );
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
            &payload,
            &format!("http://{IP_PUB}:{CONTROL_PORT}/relays"),
        ])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
}

/// `DELETE /relays?address=<addr>` — deenroll a relay, pushed the same way.
fn fixture_delete_relay(address: &str) -> bool {
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "DELETE",
            &format!("http://{IP_PUB}:{CONTROL_PORT}/relays?address={address}"),
        ])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
}

/// The interval between the datagrams of [`a_relayed_session_survives_its_relay_being_replaced`]'s
/// stream, in milliseconds.
const STREAM_INTERVAL_MS: u64 = 20;

/// The longest delivery gap that row accepts. Before ADR-0080 a replacement
/// cost clients homed on the old relay a two-second reconnect delay at the
/// very least, and a minute or more of retries in practice; a move made
/// before the old relay goes costs nothing but a datagram or two in flight.
const MAX_DELIVERY_GAP_MS: u64 = 1_000;

/// #684's acceptance case (ADR-0080): a relayed session between two nodes
/// homed on a relay survives that relay being replaced, with no delivery gap.
///
/// The replacement is acted out the way control's state machine drives it,
/// through the fixture's `/relays`, each step pushed to the nodes:
///
/// 1. **Stand up** a second relay and register it.
/// 2. **Advertise:** mark the first one retiring. Both nodes move their
///    homes to the second, make-before-break (#682).
/// 3. **Confirm:** wait until the first relay holds no node. A node keeps
///    its old home as an on-demand connection until nothing has arrived
///    there for `ON_DEMAND_IDLE_MS`, so this takes a couple of minutes.
/// 4. **Retire:** deenroll the first relay, then stop it with `SIGTERM`.
///
/// Throughout, node A sends node B a numbered UDP datagram every
/// [`STREAM_INTERVAL_MS`] and B echoes each one, so every datagram the
/// replacement costs is counted, not just whether a connection survives.
/// [`Shape::UdpBlocked`] keeps the pair relayed: on a shape where a direct
/// path could form, the relay would stop carrying the session and the row
/// would test nothing.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn a_relayed_session_survives_its_relay_being_replaced() {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");

    let ips = build_topology(&mut net, Shape::UdpBlocked);
    let (ca, relay_pk) = start_relay(&mut net);
    let old = format!("{IP_PUB}:{RELAY_PORT}");
    let new = format!("{IP_PUB}:{RELAY_PORT_2}");
    let pins = start_server_with_options(
        &mut net,
        &[(old.clone(), relay_pk)],
        "",
        0,
        &["--control".to_owned(), format!("{IP_PUB}:{CONTROL_PORT}")],
    );
    write_node_configs(&net, &pins, &ca, ips);

    // The usual bring-up: A, then B, then A again so its first netmap names B.
    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );
    restart_node(&mut net, "a", NS_A);
    wait_for(
        &net,
        "both sessions to establish on the relay",
        Duration::from_secs(60),
        || {
            let (a, b) = transports(&net);
            a.as_deref() == Some("relay") && b.as_deref() == Some("relay")
        },
    );
    wait_for(
        &net,
        "the relay to hold both nodes",
        Duration::from_secs(30),
        || relay_clients(RELAY_PORT) == Some(2),
    );

    // B's overlay address, as A's status names it.
    let ranges = field(&status(&net, "a", NS_A), "allowed_ips").expect("the peer's ranges");
    let peer_ip = ranges
        .trim_matches(|c: char| !c.is_ascii_digit())
        .split('/')
        .next()
        .expect("an address")
        .to_owned();

    // B echoes; A streams, and reports what came back once told to stop.
    let echo = format!(
        "import socket\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('{peer_ip}',22))\n\
         while True:\n    d,a=s.recvfrom(64); s.sendto(d,a)\n"
    );
    net.spawn_service(NS_B, "python3", &["-c", &echo], "echo.log");
    let stop_stream = net.dir.join("stop-stream");
    let stream = format!(
        "import os,socket,sys,time\n\
         peer,stop,interval=sys.argv[1],sys.argv[2],{STREAM_INTERVAL_MS}/1000\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setblocking(False)\n\
         got=set(); sent=0; start=time.time(); due=start\n\
         def drain():\n\
         \x20   try:\n\
         \x20       while True:\n\
         \x20           d,_=s.recvfrom(64); got.add(int.from_bytes(d[:4],'big'))\n\
         \x20   except BlockingIOError: pass\n\
         while not os.path.exists(stop) and time.time()-start<900:\n\
         \x20   if time.time()>=due:\n\
         \x20       s.sendto(sent.to_bytes(4,'big'),(peer,22)); sent+=1; due+=interval\n\
         \x20   drain(); time.sleep(0.002)\n\
         end=time.time()+2\n\
         while time.time()<end: drain(); time.sleep(0.01)\n\
         first=min(got) if got else sent\n\
         longest=run=0; at=0\n\
         for i in range(first,sent):\n\
         \x20   if i in got: run=0\n\
         \x20   else:\n\
         \x20       run+=1\n\
         \x20       if run>longest: longest=run; at=i-run+1\n\
         tail=sum(1 for i in range(max(first,sent-250),sent) if i in got)\n\
         print(f'sent={{sent}} received={{len(got)}} first={{first}} longest_gap={{longest}} gap_at_s={{at*interval:.2f}} tail_received={{tail}}')\n"
    );
    let streamer = Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_A,
            "python3",
            "-c",
            &stream,
            &peer_ip,
            &stop_stream.to_string_lossy(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the stream");
    let streaming = Instant::now();
    std::thread::sleep(Duration::from_secs(5));

    // 1. Stand up the replacement.
    let relay_pk_2 = spawn_relay(&mut net, "2", RELAY_PORT_2, false);
    wait_for(
        &net,
        "the new relay to serve metrics",
        Duration::from_secs(30),
        || relay_clients(RELAY_PORT_2).is_some(),
    );
    assert!(
        fixture_post_relay(&new, &relay_pk_2, false),
        "registering the new relay"
    );
    std::thread::sleep(PUSH_BOUND);

    // 2. Advertise: both nodes move their homes to it.
    assert!(
        fixture_post_relay(&old, "", true),
        "marking the old relay retiring"
    );
    let moved = format!("moving home relay from {old} to {new}");
    wait_for(
        &net,
        "both nodes to move their homes to the new relay",
        Duration::from_secs(60),
        || net.log("a.log").contains(&moved) && net.log("b.log").contains(&moved),
    );

    // 3. Confirm: the old relay holds nobody.
    wait_for(
        &net,
        "the old relay to hold no node",
        Duration::from_secs(240),
        || relay_clients(RELAY_PORT) == Some(0),
    );

    // 4. Retire: deenroll it, then stop it as a driver would.
    assert!(fixture_delete_relay(&old), "deenrolling the old relay");
    std::thread::sleep(PUSH_BOUND);
    let relay_conf = net.dir.join("relay.toml");
    assert!(
        sh(&["pkill", "-TERM", "-f", &relay_conf.to_string_lossy()]),
        "stopping the old relay"
    );
    // Long enough after the stop for anything still depending on the old
    // relay to show up as a gap.
    std::thread::sleep(Duration::from_secs(15));

    std::fs::write(&stop_stream, b"").expect("stop the stream");
    let out = streamer.wait_with_output().expect("the stream's report");
    let report = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let value = |key: &str| -> u64 {
        report
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
            .and_then(|v| v.split('.').next())
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| {
                panic!(
                    "no {key} in the stream's report {report:?}\n{}",
                    String::from_utf8_lossy(&out.stderr)
                )
            })
    };
    eprintln!(
        "replacement stream over {:?}: {report}",
        streaming.elapsed()
    );

    let gap_ms = value("longest_gap") * STREAM_INTERVAL_MS;
    assert!(
        value("received") > 0 && value("tail_received") > 200,
        "the session did not carry on after the old relay stopped: {report}\n\
         ── a.log ──\n{}\n── b.log ──\n{}",
        net.log("a.log"),
        net.log("b.log"),
    );
    assert!(
        gap_ms <= MAX_DELIVERY_GAP_MS,
        "the replacement cost the session {gap_ms} ms of delivery: {report}\n\
         ── a.log ──\n{}\n── b.log ──\n{}\n── relay.log ──\n{}\n── relay2.log ──\n{}",
        net.log("a.log"),
        net.log("b.log"),
        net.log("relay.log"),
        net.log("relay2.log"),
    );
    let (a, b) = transports(&net);
    assert_eq!(
        (a.as_deref(), b.as_deref()),
        (Some("relay"), Some("relay")),
        "the pair left the relay, so this row did not test a relayed session"
    );
}

/// **How long does a revoked device keep working?**
///
/// PLAN.md §4.4 and the Phase 5 exit criterion both put a number on this:
/// removing a user in the identity provider "must expire their node keys and
/// drop their sessions **within 60 seconds**", and
/// `plans/phase-5/09-exit-criteria.md` §6 wants it measured under 30 seconds in
/// CI. `plans/phase-5/08-scim-and-groups.md` §2 found the 60-second poll alone
/// could not meet it (GitHub issue [#72](https://github.com/karst-net/karst/issues/72)) and costed a server-initiated push
/// instead (GitHub issue [#73](https://github.com/karst-net/karst/issues/73)); that push is what this row now exercises,
/// through `testserver`'s own wiring of it rather than the poll.
///
/// This is that measurement. Two nodes converge on a direct path and prove it
/// carries traffic; the fixture then removes one of them from the account, the
/// way deprovisioning a user or revoking a device does; and the surviving node
/// is pinged over the overlay once a second until it stops answering.
///
/// It asserts two separate things, and the difference between them is the
/// point:
///
///   - **The session dies at all.** If a peer removed from the netmap keeps its
///     established PHREATIC session, no amount of push latency work would meet
///     the requirement and the fix would be in the datapath instead.
///   - **It dies inside `PUSH_BOUND`, not merely inside the 60-second poll.**
///     The elapsed time is printed either way, because the number is the
///     deliverable — a pass that took 48.9s (GitHub issue [#72](https://github.com/karst-net/karst/issues/72)'s original
///     measurement) and a pass that took 2 are different engineering
///     situations, and only the second is what the push was built for.
#[test]
#[ignore = "privileged: needs root and network namespaces"]
fn a_revoked_peer_loses_its_session_inside_the_deprovisioning_budget() {
    if !have_prerequisites() {
        return;
    }
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-revoke-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");
    let ips = build_topology(&mut net, Shape::SameLan);
    let (ca, relay_pk) = start_relay(&mut net);
    let pins = start_server_with_options(
        &mut net,
        &[(format!("{IP_PUB}:{RELAY_PORT}"), relay_pk)],
        "",
        0,
        &["--control".to_owned(), format!("{IP_PUB}:{CONTROL_PORT}")],
    );
    write_node_configs(&net, &pins, &ca, ips);

    // Same bring-up as every other row: A has to start twice for its first
    // netmap to include B.
    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );
    restart_node(&mut net, "a", NS_A);
    converge(&net, Shape::SameLan, Transition::Ignore);

    // The overlay address A holds for B, read from A rather than assumed: the
    // fixture assigns addresses in registration order and this row restarts a
    // node, so hardcoding one would be a guess.
    let peer_ip = overlay_peer_address(&net, "a", NS_A);

    // A TCP probe rather than a ping. The fixture's policy accepts port 22 and
    // nothing else, so ICMP is denied by the ACL — a pinged peer looks revoked
    // from the first probe, and this row would report a revocation that had
    // not happened yet.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{peer_ip}',22)); s.listen(8)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'still here'); c.close()\n"
    );
    net.spawn_service(NS_B, "python3", &["-c", &listener], "listener.log");
    wait_for(
        &net,
        "the peer's listener to accept",
        Duration::from_secs(20),
        || overlay_reachable(&peer_ip),
    );

    // **Let the node settle before starting the clock.**
    //
    // `run.rs`'s control loop syncs early whenever this node's home relay
    // changes — "a move is published at once rather than on the timer" — and a
    // node that has just started changes it several times while Resurgence and the
    // relay reflector settle. Revoking during that window measures relay churn
    // rather than revocation: the first run of this row reported 4.1s, and the
    // removal had been picked up by an early sync that would not have happened
    // on a node that had been connected for an hour.
    //
    // A settled node is the one the requirement is about, so the test waits for
    // one. Longer than the startup churn, shorter than the refresh interval, so
    // the sync that notices the revocation is the timer's.
    std::thread::sleep(Duration::from_secs(15));
    assert!(
        overlay_reachable(&peer_ip),
        "the peer stopped answering while the node settled, before anything \
         was revoked:\n{}",
        status(&net, "a", NS_A)
    );

    let handle = fixture_handle_for(&peer_ip);
    let removed = fixture_remove(&handle);
    assert!(
        removed,
        "the fixture did not remove {handle} ({peer_ip}); the account listing \
         was:\n{}",
        fixture_peers()
    );

    // The measurement. One probe a second, up to twice `REFRESH_BOUND`'s poll
    // floor, so a failure reports how far past even the *fallback* bound it
    // got rather than just "no" — a push regression that fell all the way
    // back to poll-only behavior should still show up as a number, not a
    // bare timeout.
    let started = Instant::now();
    let mut elapsed = None;
    while started.elapsed() < REFRESH_BOUND * 2 {
        if !overlay_reachable(&peer_ip) {
            elapsed = Some(started.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    let Some(elapsed) = elapsed else {
        panic!(
            "a revoked peer was still reachable at {peer_ip} after {:?}. \
             Removal from the netmap did not tear the session down, which is \
             plans/phase-5/08-scim-and-groups.md §3's datapath case rather \
             than its latency one.\nnode A:\n{}\nserver log:\n{}",
            REFRESH_BOUND * 2,
            status(&net, "a", NS_A),
            net.log("server.log")
        );
    };

    println!(
        "revocation took effect in {:.1}s (push bound {}s)",
        elapsed.as_secs_f64(),
        PUSH_BOUND.as_secs()
    );
    assert!(
        elapsed <= PUSH_BOUND,
        "revocation took {:.1}s, past the {}s push bound (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)) — \
         node A was subscribed the whole time it was settled, so a pass this \
         slow means the fallback poll fired instead of the push.\nnode A:\n{}\n\
         server log:\n{}",
        elapsed.as_secs_f64(),
        PUSH_BOUND.as_secs(),
        status(&net, "a", NS_A),
        net.log("server.log")
    );
}

/// Shared bring-up for the W7 routing rows: a flat A/B pairing plus node A's
/// isolated destination LAN ([`attach_destination_lan`]) and the
/// coordination server's `/routes` admin surface, with both sessions
/// established by the time this returns. `suffix` only distinguishes each
/// row's own temp directory — the same reason [`Aquifer`]'s other bespoke
/// tests each pick their own.
/// Returns the pins and CA alongside the fixture, not just `net`, for a row
/// that needs to bring up a further node afterward — the failover row's
/// standby gateway is the one caller that does.
fn start_routing_topology(suffix: &str) -> (Aquifer, Pins, PathBuf) {
    start_routing_topology_with(suffix, "", &[])
}

fn start_routing_topology_with(
    suffix: &str,
    node_extra: &str,
    server_extra: &[String],
) -> (Aquifer, Pins, PathBuf) {
    let mut net = Aquifer {
        dir: std::env::temp_dir().join(format!("karst-aquifer-{suffix}-{}", std::process::id())),
        services: Vec::new(),
        nodes: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&net.dir);
    std::fs::create_dir_all(&net.dir).expect("temp dir");
    let ips = build_topology(&mut net, Shape::Flat);
    attach_destination_lan();
    let (ca, relay_pk) = start_relay(&mut net);
    let mut options = vec!["--control".to_owned(), format!("{IP_PUB}:{CONTROL_PORT}")];
    options.extend_from_slice(server_extra);
    let pins = start_server_with_options(
        &mut net,
        &[(format!("{IP_PUB}:{RELAY_PORT}"), relay_pk)],
        "",
        0,
        &options,
    );
    write_node_configs_with(&net, &pins, &ca, ips, node_extra);

    start_node(&mut net, "a", NS_A);
    wait_for(&net, "node A to come up", Duration::from_secs(30), || {
        net.log("a.log").contains("up, mtu")
    });
    start_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to see its peer",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "name").is_some(),
    );
    restart_node(&mut net, "a", NS_A);
    wait_for(
        &net,
        "both sessions to establish",
        Duration::from_secs(60),
        || {
            field(&status(&net, "a", NS_A), "state").as_deref() == Some("established")
                && field(&status(&net, "b", NS_B), "state").as_deref() == Some("established")
        },
    );
    (net, pins, ca)
}

/// **W7's first row**: a recipient reaches a subnet it has no direct route to
/// at all, entirely through its peer's own gateway forwarding —
/// `plans/phase-6/06-subnet-routers-and-exit-nodes.md` §7's exit demonstration,
/// step 1 through 3, minus the console (there is no console to drive from a
/// namespace test; `karst-testserver`'s new `/routes` admin surface stands in
/// for it, the same way it already stands in for revoking a device).
///
/// **Node A is the gateway and the recipient is node B**, on an ordinary
/// [`Shape::Flat`] pairing — this row is about the route projection, kernel
/// forwarding, and consent machinery, not NAT traversal, which every other
/// row already covers on its own terms. [`attach_destination_lan`] gives node
/// A a private segment nothing else on the fixture can reach directly: the
/// destination host has no route to [`NS_PUB`] or [`NS_B`] at all, so the
/// only way traffic crosses is through node A's tunnel and its own
/// `gateway::Manager`.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_recipient_reaches_a_subnet_entirely_through_its_peers_gateway_forwarding() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("route");

    // Node A's own overlay address, read the same way the revocation row
    // reads node B's — the fixture assigns addresses in registration order,
    // and this row restarts node A, so hardcoding one would be a guess.
    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    // Nothing before this point could have reached the destination host: it
    // has no route to anything on the fixture but node A. This is the
    // assertion that the row's topology actually isolates what it claims to.
    assert!(
        !dest_reachable(),
        "the destination host was reachable before any route offer existed — \
         the topology does not isolate it the way this row assumes"
    );

    let created = fixture_create_route(&RouteOfferBody {
        route_id: "dest-lan",
        prefix: DEST_PREFIX,
        aven_handle: &aven_handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    });
    assert!(
        created,
        "the fixture rejected the route offer (gateway handle {aven_handle:?})"
    );

    // The same restart-to-pick-up-a-server-side-change pattern the offline-
    // ceremony and revocation rows already use — a deliberate choice here,
    // not a limitation: `/routes` does push now (`routeRegistry.upsert`
    // calls `memoryAccount.notify`, and `route_changes_converge_through_
    // push_not_restart` measures it), but this row's own subject is the
    // route projection and kernel forwarding, and a restart is the simpler
    // way to get a *fresh* node's first netmap to already contain the
    // offer, same as node A's own restart above did to learn about node B.
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to re-establish with the route offer in its first netmap",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "state").as_deref() == Some("established"),
    );
    // "established" is peer transport state (disco/handshake), which can
    // complete before the *specific* netmap carrying the route offer does —
    // GitHub issue #109's excludeOfflineGateways makes a gateway's candidacy
    // depend on a cross-node liveness signal (control/routes.go's
    // ConnectedHandles), a real, variable round trip that this row's
    // original single "established" wait predates and does not account for.
    // Waiting for the offer itself to appear is the actual precondition the
    // rest of this row needs, not a proxy for it.
    wait_for(
        &net,
        "node B's netmap to actually carry the route offer",
        Duration::from_secs(10),
        || field(&status(&net, "b", NS_B), "offers").as_deref() != Some("0"),
    );

    // Port 22, not some arbitrary port: the fixture's compiled ACL
    // (`buildNetmapServer` in `karst-testserver`) explicitly grants this
    // destination CIDR only on port 22. A separate `*:22` node grant keeps
    // ordinary peer traffic working without authorizing forwarded traffic.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(1)\n\
         c,_=s.accept(); c.sendall(b'behind the gateway'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(500));

    let probe = format!(
        "import socket,sys\n\
         s=socket.create_connection(('{DEST_HOST}',22),timeout=15)\n\
         sys.stdout.write(s.recv(64).decode())\n"
    );
    let out = Command::new("ip")
        .args(["netns", "exec", NS_B, "python3", "-c", &probe])
        .output()
        .expect("run the recipient's probe");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("behind the gateway"),
        "the recipient could not reach the destination through the gateway: \
         {} {}\n── node A ──\n{}\n── node B ──\n{}\n── a.log ──\n{}\n\
         ── b.log ──\n{}\n── server log ──\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
        status(&net, "a", NS_A),
        status(&net, "b", NS_B),
        net.log("a.log"),
        net.log("b.log"),
        net.log("server.log"),
    );
}

/// ADR-0082: an Aven with `[traffic_audit]` reports how much each node sent
/// through it, and a node that is not an Aven reports nothing even with the
/// same section. Stopping the Aven saves and delivers what the current window
/// has counted: the second transfer happens inside a window that is still open
/// when SIGTERM arrives.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn an_aven_reports_what_each_node_sent_through_it() {
    const SIZE: u64 = 200_000;
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology_with(
        "usage",
        "\n[traffic_audit]\nspool_dir = \"audit\"\nwindow_secs = 10\n",
        &["--usage-audit", "--audit", DEST_PREFIX].map(str::to_owned),
    );
    let aven_handle = fixture_handle_for(&overlay_peer_address(&net, "b", NS_B));
    let node_handle = fixture_handle_for(&overlay_peer_address(&net, "a", NS_A));
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "dest-lan",
        prefix: DEST_PREFIX,
        aven_handle: &aven_handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    }));
    wait_for(
        &net,
        "node A to learn that it is an Aven",
        Duration::from_secs(30),
        || net.log("a.log").contains("reporting per-node usage"),
    );
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(8)\n\
         while True:\n c,_=s.accept(); c.sendall(b'x'*{SIZE}); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    let fetch = || {
        let probe = format!(
            "import socket,sys\n\
             s=socket.create_connection(('{DEST_HOST}',22),timeout=10)\n\
             n=0\n\
             while True:\n d=s.recv(65536)\n if not d: break\n n+=len(d)\n\
             sys.exit(n!={SIZE})\n"
        );
        sh(&["ip", "netns", "exec", NS_B, "python3", "-c", &probe])
    };
    wait_for(
        &net,
        "node B to reach the destination",
        Duration::from_secs(30),
        &fetch,
    );
    let of_kind = |usage: &serde_json::Value, kind: &str| -> Vec<serde_json::Value> {
        let samples = usage["samples"].as_array().cloned().unwrap_or_default();
        samples.into_iter().filter(|s| s["Kind"] == kind).collect()
    };
    let sum = |samples: &[serde_json::Value], field: &str| -> u64 {
        samples.iter().filter_map(|s| s[field].as_u64()).sum()
    };
    let to_node = |usage: &serde_json::Value| sum(&of_kind(usage, "aven_usage"), "BytesOut");
    wait_for(
        &net,
        "the first transfer to be reported",
        Duration::from_secs(40),
        || to_node(&fixture_usage()) >= SIZE,
    );
    let first = fixture_usage();
    for sample in first["samples"].as_array().expect("samples") {
        assert_eq!(sample["ReporterID"], aven_handle.as_str(), "{first}");
        assert_eq!(sample["SourceNodeID"], node_handle.as_str(), "{first}");
        assert_eq!(sample["Quarantine"], "", "{first}");
    }
    let from_node = sum(&of_kind(&first, "aven_usage"), "BytesIn");
    assert!(from_node > 0 && from_node < SIZE, "{first}");
    assert!(to_node(&first) < SIZE * 3 / 2, "{first}");

    // The grant names the subnet, so its destinations are recorded too, and
    // node B can tell its user.
    let flows = of_kind(&first, "aven_subnet_flow");
    assert!(!flows.is_empty(), "{first}");
    for flow in &flows {
        assert_eq!(flow["DestinationIP"], DEST_HOST, "{first}");
        assert_eq!(flow["DestinationPort"], 22, "{first}");
        assert_eq!(flow["Protocol"], 6, "{first}");
        assert!(flow["FirstSeen"].is_string(), "{first}");
    }
    assert_eq!(
        sum(&flows, "BytesOut"),
        to_node(&first),
        "all of this traffic went there: {first}"
    );
    let disclosed = format!("[\"{DEST_PREFIX}\"]");
    wait_for(
        &net,
        "node B to say that its destinations may be recorded",
        Duration::from_secs(10),
        || {
            field(&status(&net, "b", NS_B), "destinations_may_be_recorded_in")
                .is_some_and(|networks| networks == disclosed)
        },
    );

    assert!(fetch(), "the second transfer");
    let pid = net.pid("a").expect("node A runs").to_string();
    let asked = Instant::now();
    assert!(sh(&["kill", "-TERM", &pid]));
    wait_for(&net, "node A to stop", Duration::from_secs(10), || {
        !Path::new(&format!("/proc/{pid}/exe")).exists()
    });
    println!("node A stopped {:?} after SIGTERM", asked.elapsed());
    let last = fixture_usage();
    assert!(to_node(&last) >= 2 * SIZE, "{last}\n{}", net.log("a.log"));
    let reporters = last["reporters"].as_array().expect("reporters");
    assert_eq!(reporters.len(), 1, "node B is not an aven: {last}");
    assert_eq!(reporters[0]["Type"], "aven", "{last}");
}

/// ADR-0082: an exit Aven whose exit an administrator asked to have audited
/// reports the host name a real TLS client sends, here in a `ClientHello` too
/// long for one packet. The device can learn that before consenting.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn an_exit_aven_reports_the_hosts_a_node_asked_for() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology_with(
        "exitaudit",
        "\n[traffic_audit]\nspool_dir = \"audit\"\nwindow_secs = 10\n",
        &["--usage-audit", "--audit", "0.0.0.0/0"].map(str::to_owned),
    );
    let aven_handle = fixture_handle_for(&overlay_peer_address(&net, "b", NS_B));
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "internet",
        prefix: "0.0.0.0/0",
        aven_handle: &aven_handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    }));
    let sock = net.dir.join("run").join("b.sock");
    let exit = |args: &[&str]| {
        let out = Command::new("ip")
            .args(["netns", "exec", NS_B, &bin("karst"), "aven", "exit"])
            .args(args)
            .args(["--socket", &sock.to_string_lossy()])
            .output()
            .expect("run `karst aven exit`");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let disclosed = "destinations_may_be_recorded = true";
    wait_for(
        &net,
        "the exit to be offered as one that may be recorded",
        Duration::from_secs(30),
        || exit(&["list"]).contains(disclosed),
    );
    wait_for(
        &net,
        "node A to learn that it is an Aven",
        Duration::from_secs(30),
        || net.log("a.log").contains("reporting per-node usage"),
    );
    let consent = exit(&["use", "internet"]);
    assert!(
        consent.contains("selected") && consent.contains(disclosed),
        "{consent}"
    );

    // It need not answer in TLS: the client has sent its hello by then.
    let listener = format!(
        "import socket,time\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(8)\n\
         while True:\n c,_=s.accept(); time.sleep(0.5); c.sendall(b'not TLS'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    let connect = format!(
        "import socket,ssl,sys\n\
         c=ssl._create_unverified_context()\n\
         c.set_alpn_protocols(['x'*200+str(i) for i in range(8)])\n\
         s=socket.create_connection(('{DEST_HOST}',22),timeout=5)\n\
         try: c.wrap_socket(s,server_hostname='Audited.Example')\n\
         except ssl.SSLError: sys.exit(0)\n"
    );
    wait_for(
        &net,
        "node B to reach a host through the exit",
        Duration::from_secs(30),
        || sh(&["ip", "netns", "exec", NS_B, "python3", "-c", &connect]),
    );
    let flows = || -> Vec<serde_json::Value> {
        let usage = fixture_usage();
        let samples = usage["samples"].as_array().cloned().unwrap_or_default();
        samples
            .into_iter()
            .filter(|s| s["Kind"] == "aven_exit_flow" && s["SNIHost"] == "audited.example")
            .collect()
    };
    wait_for(
        &net,
        "the host name to be reported",
        Duration::from_secs(40),
        || !flows().is_empty(),
    );
    for flow in flows() {
        assert_eq!(flow["DestinationIP"], DEST_HOST, "{flow}");
        assert_eq!(flow["DestinationPort"], 22, "{flow}");
        assert!(flow["BytesIn"].as_u64() > Some(1600), "{flow}");
    }
}

fn fixture_usage() -> serde_json::Value {
    let url = format!("http://{IP_PUB}:{CONTROL_PORT}/usage");
    let out = Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "--max-time",
            "5",
            &url,
        ])
        .output()
        .expect("run curl");
    serde_json::from_slice(&out.stdout).unwrap_or_default()
}

/// Issue #761: a host table whose `forward` chain has `policy drop` (Docker's
/// or ufw's `ip filter FORWARD`, as on the demo aven) silently discards
/// everything `karst_routes` accepts. The gateway must say so in
/// `gateway_error` rather than report healthy forwarding, and must stop
/// saying so once traffic is delivered again.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_gateway_reports_forwarding_that_another_tables_drop_policy_discards() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("fwddrop");
    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "dest-lan",
        prefix: DEST_PREFIX,
        aven_handle: &aven_handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    }));
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B's netmap to carry the route offer",
        Duration::from_secs(30),
        || {
            let b = status(&net, "b", NS_B);
            field(&b, "state").as_deref() == Some("established")
                && field(&b, "offers").as_deref() != Some("0")
        },
    );

    // The operator's firewall: a separate table, default-drop forwarding,
    // no exception for the Karst interface.
    must(&nsr(NS_A, &["nft", "add", "table", "ip", "hostfw"]));
    must(&nsr(
        NS_A,
        &[
            "nft",
            "add",
            "chain",
            "ip",
            "hostfw",
            "FORWARD",
            "{ type filter hook forward priority 0 ; policy drop ; }",
        ],
    ));

    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(8)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'behind the gateway'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(500));
    // Port 22: the only one the fixture's ACL grants for this prefix. Each
    // short attempt is a SYN plus a retransmit, so a handful of them is
    // well past the detector's evidence threshold.
    let attempts = |n: u32| {
        let probe = format!(
            "import socket,sys\n\
             for _ in range({n}):\n\
             \x20   try:\n\
             \x20       s=socket.create_connection(('{DEST_HOST}',22),timeout=1.5)\n\
             \x20       sys.stdout.write(s.recv(64).decode()); sys.exit(0)\n\
             \x20   except OSError:\n\
             \x20       pass\n\
             sys.exit(1)\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &probe])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    assert!(
        !attempts(8),
        "the destination was reachable through a host table with policy drop; \
         the row does not model the black hole it claims to"
    );
    wait_for(
        &net,
        "the gateway to report the downstream drop",
        // The check runs on the sync tick: every 60s, sooner on a push.
        Duration::from_secs(150),
        || {
            field(&status(&net, "a", NS_A), "gateway_error").is_some_and(|e| {
                e.contains("another forward chain drops traffic karst_routes accepted")
                    && e.contains("route dest-lan outbound")
                    && e.contains("ip hostfw FORWARD (priority 0)")
            })
        },
    );

    // The operator allows the Karst interface (here: by removing the drop).
    must(&nsr(NS_A, &["nft", "delete", "table", "ip", "hostfw"]));
    assert!(
        attempts(5),
        "the destination stayed unreachable after the host table was removed: {}",
        status(&net, "a", NS_A)
    );
    wait_for(
        &net,
        "the gateway to clear the report once traffic is delivered",
        // The check runs on the sync tick: every 60s, sooner on a push.
        Duration::from_secs(150),
        || field(&status(&net, "a", NS_A), "gateway_error").as_deref() == Some("None"),
    );
}

/// **W7 item 3, "daemon crash"**: a gateway's forwarding state survives an
/// abrupt kill and restart with no netmap change involved. `net.stop_node`
/// sends `SIGKILL` (`Child::kill()`), not a graceful shutdown, so every
/// restart every other row in this file uses is already a crash simulation
/// — this row is the one that isolates "gateway forwarding after a bare
/// crash" as its own subject rather than a side effect of also picking up a
/// route change. `State::reconcile`'s own `"File exists"` tolerance on
/// `nft add table` (`gateway.rs`) exists for exactly this: the crashed
/// process's table outlives it — `Drop` does not run under `SIGKILL` — and
/// the fresh process must reconcile against its own orphaned state rather
/// than fail to come up at all.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn gateway_forwarding_survives_a_daemon_crash_and_restart() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("crash");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &aven_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected the route offer"
    );
    assert_push_converges(&net, "route creation", || {
        field(&status(&net, "b", NS_B), "route_id").is_some()
    });

    // A looping listener: this row proves reachability twice, before and
    // after the crash, and a one-shot listener would only ever answer once.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(5)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'behind the gateway'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(500));
    let probe = || -> bool {
        let script = format!(
            "import socket\n\
             socket.create_connection(('{DEST_HOST}',22),timeout=5).close()\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    assert!(
        probe(),
        "the gateway did not forward before any crash — nothing to recover \
         from\n── node A ──\n{}",
        status(&net, "a", NS_A)
    );

    // The crash: an abrupt kill, no netmap change involved. `start_node`
    // reconnects with the *same* config node A had before, so any recovery
    // this row observes is the daemon's own idempotent reconciliation, not
    // a fresh netmap doing the work for it.
    restart_node(&mut net, "a", NS_A);
    wait_for(
        &net,
        "node A to re-establish with node B after the crash",
        Duration::from_secs(30),
        || field(&status(&net, "a", NS_A), "state").as_deref() == Some("established"),
    );

    // **Not `PUSH_BOUND`, and not a small number.** A route or peer change
    // reaches an already-live session over the control channel in seconds
    // (every other row's own bound). This row's recovery instead rides on
    // PHREATIC's own session liveness: node B's session with node A looks
    // perfectly established right up until the crash, and spec §7's "only
    // the initiator rekeys" means the *surviving* side has no reason to
    // dial a fresh handshake on its own until its existing session reaches
    // `REKEY_AFTER_TIME` (`spec/phreatic-v1.md`, 120s) — node A's own fresh
    // process finding nothing to resume is a routing-layer concern; how
    // long node B takes to notice is not. Measured in practice at a little
    // over two minutes; the margin above 120s is for the handshake itself
    // and this row's own polling granularity, not a second unexplained gap.
    wait_for(
        &net,
        "the gateway to resume forwarding after a crash and restart with no \
         netmap change involved",
        Duration::from_secs(150),
        probe,
    );
}

/// Whether the destination host answers on its private segment at all — the
/// isolation check [`a_recipient_reaches_a_subnet_entirely_through_its_peers_gateway_forwarding`]
/// makes before any route exists. A bare TCP connect to a port nothing is
/// listening on still completes or refuses at the IP layer either way
/// reachability actually is, so this checks routability with a UDP probe
/// instead: a delivered-but-refused datagram proves the network path exists,
/// which a `python3 -c socket.create_connection(...)` failing either way
/// (`ConnectionRefusedError` vs `OSError: Network is unreachable`) does not
/// distinguish from the shell alone.
fn dest_reachable() -> bool {
    let probe = format!(
        "import socket,sys\n\
         s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
         s.settimeout(2)\n\
         try:\n\
         \x20   s.connect(('{DEST_HOST}', 1))\n\
         \x20   s.send(b'x')\n\
         \x20   s.recv(1)\n\
         \x20   sys.exit(0)\n\
         except ConnectionRefusedError:\n\
         \x20   sys.exit(0)\n\
         except Exception:\n\
         \x20   sys.exit(1)\n"
    );
    Command::new("ip")
        .args(["netns", "exec", NS_B, "python3", "-c", &probe])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// The `POST /routes` body — see `karst-testserver`'s `routeOfferRequest`.
struct RouteOfferBody<'a> {
    route_id: &'a str,
    prefix: &'a str,
    aven_handle: &'a str,
    metric: u32,
    masquerade: bool,
    keep_route: bool,
    /// `None` omits the field, matching `routeOfferRequest.Enabled`'s own
    /// `*bool` — absent means "enabled", the common case every row but the
    /// push-CRUD row's own disable step wants.
    enabled: Option<bool>,
}

fn fixture_create_route(body: &RouteOfferBody<'_>) -> bool {
    let enabled_field = match body.enabled {
        Some(value) => format!(",\"enabled\":{value}"),
        None => String::new(),
    };
    let payload = format!(
        "{{\"route_id\":{:?},\"prefix\":{:?},\"aven_handle\":{:?},\
         \"metric\":{},\"masquerade\":{},\"keep_route\":{}{enabled_field}}}",
        body.route_id, body.prefix, body.aven_handle, body.metric, body.masquerade, body.keep_route,
    );
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
            &payload,
            &format!("http://{IP_PUB}:{CONTROL_PORT}/routes"),
        ])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
}

/// `DELETE /routes?id=<route_id>` — [`fixture_remove`]'s pattern, for a route
/// rather than a peer.
fn fixture_delete_route(route_id: &str) -> bool {
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "DELETE",
            &format!("http://{IP_PUB}:{CONTROL_PORT}/routes?id={route_id}"),
        ])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
}

/// **W7's second row**: the same masquerade-based reachability as the
/// subnet-router row, but through the client-consent gate a default-route
/// ("exit") offer requires instead of installing itself. Plan §3.2's
/// "default-route consent belongs to the client": the server offering
/// `0.0.0.0/0` changes nothing on the wire until the recipient calls `karst
/// gateway exit use`, which this row drives the same way an operator's terminal
/// would — the daemon's own control socket, live, with no restart needed
/// (`ipc::Command::ExitUse`'s handler in `run.rs` reconciles immediately,
/// unlike the route *projection* itself, which this fixture can only refresh
/// by restarting the node — see the subnet row's own comment on that gap).
///
/// The row proves both halves of the gate: the offer is inert on its own
/// (`dest_reachable` stays false immediately after node B re-establishes
/// with the exit offer in its netmap, before any consent is given), and it
/// activates the instant — and only the instant — consent is given.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_recipient_reaches_the_internet_only_after_locally_consenting_to_an_exit_offer() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("exit");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    assert!(
        !dest_reachable(),
        "the destination host was reachable before any route offer existed — \
         the topology does not isolate it the way this row assumes"
    );

    let created = fixture_create_route(&RouteOfferBody {
        route_id: "internet",
        prefix: "0.0.0.0/0",
        aven_handle: &aven_handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    });
    assert!(
        created,
        "the fixture rejected the exit offer (gateway handle {aven_handle:?})"
    );

    // Same restart-to-pick-up-a-server-side-change pattern the subnet row
    // uses, and the same reason — see its own comment on why this is a
    // choice and not a limitation.
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to re-establish with the exit offer in its first netmap",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "state").as_deref() == Some("established"),
    );
    // Peer transport can establish before the netmap that carries a route
    // offer arrives. In particular, gateway eligibility includes a separate
    // control-plane liveness round trip, so `established` is not the
    // precondition that makes an exit selectable. This mirrors the explicit
    // offer wait in the subnet-route row above.
    wait_for(
        &net,
        "node B's netmap to actually carry the exit offer",
        Duration::from_secs(10),
        || field(&status(&net, "b", NS_B), "offers").as_deref() != Some("0"),
    );

    // Keep serving while the restarted peer's first authenticated packets
    // converge. A one-shot listener turns a successful but slow first TCP
    // attempt into a false failure in the actual post-consent assertion.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(5)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'via the exit'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(500));

    // Offered, not yet consented to: must still be unreachable.
    assert!(
        !dest_reachable(),
        "the destination was reachable before local consent — an offered exit \
         route must not become an active default route on its own"
    );

    let sock = net.dir.join("run").join("b.sock");
    let use_out = Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_B,
            &bin("karst"),
            "aven",
            "exit",
            "use",
            "internet",
            "--socket",
            &sock.to_string_lossy(),
        ])
        .output()
        .expect("run `karst gateway exit use`");
    assert!(
        String::from_utf8_lossy(&use_out.stdout).contains("selected"),
        "`karst gateway exit use` did not report success: {} {}",
        String::from_utf8_lossy(&use_out.stdout),
        String::from_utf8_lossy(&use_out.stderr),
    );

    wait_for(
        &net,
        "the selected exit route to become active",
        Duration::from_secs(15),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("true"),
    );
    let probe = || {
        let script = format!(
            "import socket,sys\n\
             s=socket.create_connection(('{DEST_HOST}',22),timeout=5)\n\
             sys.exit(0 if s.recv(64) == b'via the exit' else 1)\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|out| out.status.success())
    };
    wait_for_reachable(
        &net,
        "the recipient to reach the destination after consenting to the exit route",
        Duration::from_secs(15),
        "a",
        NS_A,
        probe,
    );
}

/// **W7 item 3, "daemon crash"** and §6's "Restart restores consent and
/// effective rules" — the exit-route half. `exit_node::Selection::load`
/// exists specifically so a durable, root-owned choice survives exactly
/// this: an abrupt kill (`net.stop_node` sends `SIGKILL`, not a graceful
/// shutdown) followed by a restart, with no `karst exit-node use` run a
/// second time. `gateway_forwarding_survives_a_daemon_crash_and_restart` is
/// this same requirement's gateway-side half; this row is its
/// recipient-side counterpart.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn exit_node_consent_survives_a_daemon_crash_and_restart() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("consent");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "internet",
            prefix: "0.0.0.0/0",
            aven_handle: &aven_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected the exit offer"
    );
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to re-establish with the exit offer in its first netmap",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "state").as_deref() == Some("established"),
    );

    // A looping listener: this row proves reachability twice, before and
    // after the crash.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(5)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'via the exit'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(500));
    let probe = || -> bool {
        let script = format!(
            "import socket\n\
             socket.create_connection(('{DEST_HOST}',22),timeout=5).close()\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|o| o.status.success())
    };

    let sock = net.dir.join("run").join("b.sock");
    let use_out = Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_B,
            &bin("karst"),
            "exit-node",
            "use",
            "internet",
            "--socket",
            &sock.to_string_lossy(),
        ])
        .output()
        .expect("run `karst exit-node use`");
    assert!(
        String::from_utf8_lossy(&use_out.stdout).contains("selected"),
        "`karst exit-node use` did not report success: {} {}",
        String::from_utf8_lossy(&use_out.stdout),
        String::from_utf8_lossy(&use_out.stderr),
    );
    // Selecting the route persists consent synchronously, but installing the
    // kernel forwarding state is asynchronous. Wait for the observable
    // behavior instead of assuming it completes within one probe.
    wait_for_reachable(
        &net,
        "the recipient to reach the destination through the selected exit route",
        Duration::from_secs(30),
        "a",
        NS_A,
        probe,
    );

    // The crash: an abrupt kill, with no `karst exit-node use` run again
    // afterward. `exit_node_state_file` is under `net.dir`, the same path
    // across the restart (see `write_node_config`) — that durability is the
    // entire point being tested.
    net.stop_node("b", NS_B);
    // Promote to the current binary when a legacy node-B override is used.
    // Persisted consent and the configuration remain unchanged.
    start_node_with_executable(&mut net, "b", NS_B, &bin("karstd"));
    wait_for_control_sync(&net, "b", NS_B);
    wait_for(
        &net,
        "node B to re-establish after the crash",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "state").as_deref() == Some("established"),
    );

    // Immediate, not polled: `Selection::load` reads the durable consent
    // record synchronously at startup, before the daemon serves any control
    // request at all, so this is correct the instant the socket answers.
    assert_eq!(
        field(&status(&net, "b", NS_B), "selected_exit").as_deref(),
        Some("Some(\"internet\")"),
        "the exit route selection did not survive a crash and restart \
         without re-running `karst exit-node use`\n── node B ──\n{}",
        status(&net, "b", NS_B)
    );
    // Polled, unlike the selection above: re-activating the selection is
    // kernel-level reconciliation, driven separately from session
    // establishment, so it settling a moment later is expected, not a bug.
    wait_for(
        &net,
        "the exit route to re-activate after the crash",
        Duration::from_secs(15),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("true"),
    );
    wait_for_reachable(
        &net,
        "the recipient to reach the destination through the exit route \
         after the crash",
        Duration::from_secs(15),
        "a",
        NS_A,
        probe,
    );
}

/// GitHub issue #626: a selected exit fails closed on Linux. Between
/// selecting an exit and its aven's session coming up -- or for as long as
/// that session cannot be made -- the recipient's default route already
/// points into the tunnel, so its traffic is dropped rather than leaving directly
/// from its own address. `exit_route_active` stays false until the session
/// is up, then traffic flows through the exit, and `exit disable` hands the
/// default back to the main table.
///
/// The window is made by cutting node B's data path to the aven while control
/// stays reachable. The destination is isolated in this topology, so a leak
/// would not show up as reachability. The row asks the kernel instead: `ip route get` names
/// the device a packet to the destination would leave through.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn a_selected_exit_fails_closed_until_its_session_is_up() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("exitclosed");
    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "internet",
        prefix: "0.0.0.0/0",
        aven_handle: &aven_handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    }));
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B's netmap to carry the exit offer",
        Duration::from_secs(30),
        || {
            field(&status(&net, "b", NS_B), "offers")
                .as_deref()
                .is_some_and(|n| n != "0")
        },
    );

    let route_device = || {
        let out = Command::new("ip")
            .args(["netns", "exec", NS_B, "ip", "route", "get", DEST_HOST])
            .output()
            .expect("ip route get");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(
        !route_device().contains("dev karst-tnb"),
        "the exit's default route was in place before any consent: {}",
        route_device()
    );

    // Cut node B's data path to the aven -- node A directly and the relay --
    // and restart B so no session survives. Control stays reachable, and
    // node A stays connected to it, so the exit is still offered: this is
    // the window between selecting an exit and its session coming up.
    // (An aven that drops off control entirely is withdrawn from the offer
    // instead, on Linux and macOS alike; that is a separate question.)
    let relay_port = RELAY_PORT.to_string();
    let block = [
        vec!["nft", "add", "table", "inet", "exittest"],
        vec![
            "nft",
            "add",
            "chain",
            "inet",
            "exittest",
            "out",
            "{ type filter hook output priority 0 ; }",
        ],
        vec![
            "nft",
            "add",
            "rule",
            "inet",
            "exittest",
            "out",
            "ip",
            "daddr",
            IP_A_PUBLIC,
            "drop",
        ],
        vec![
            "nft",
            "add",
            "rule",
            "inet",
            "exittest",
            "out",
            "ip",
            "daddr",
            IP_PUB,
            "tcp",
            "dport",
            relay_port.as_str(),
            "drop",
        ],
        vec![
            "nft",
            "add",
            "rule",
            "inet",
            "exittest",
            "out",
            "ip",
            "daddr",
            IP_PUB,
            "udp",
            "dport",
            relay_port.as_str(),
            "drop",
        ],
    ];
    net.stop_node("b", NS_B);
    for rule in &block {
        must(&nsr(NS_B, rule));
    }
    start_node(&mut net, "b", NS_B);
    wait_for_control_sync(&net, "b", NS_B);
    wait_for(
        &net,
        "node B's netmap to carry the exit offer with its data path cut",
        Duration::from_secs(30),
        || {
            field(&status(&net, "b", NS_B), "offers")
                .as_deref()
                .is_some_and(|n| n != "0")
        },
    );

    aven_exit_action(&net, "use", Some("internet"));
    wait_for(
        &net,
        "the exit's default route to point into the tunnel before its session is up",
        Duration::from_secs(15),
        || route_device().contains("dev karst-tnb"),
    );
    assert_eq!(
        field(&status(&net, "b", NS_B), "exit_route_active").as_deref(),
        Some("false"),
        "status reported an exit active whose session is not up"
    );
    assert!(
        !dest_reachable(),
        "the destination was reachable before the exit's session was up"
    );

    // The data path comes back: the session comes up, and the exit carries
    // traffic without being selected again.
    must(&nsr(NS_B, &["nft", "delete", "table", "inet", "exittest"]));
    wait_for(
        &net,
        "the selected exit to become active once its session is up",
        Duration::from_secs(60),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("true"),
    );
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(5)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'via the exit'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    let probe = || {
        let script = format!(
            "import socket,sys\n\
             s=socket.create_connection(('{DEST_HOST}',22),timeout=5)\n\
             sys.exit(0 if s.recv(64) == b'via the exit' else 1)\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|out| out.status.success())
    };
    wait_for_reachable(
        &net,
        "the recipient to reach the destination through the recovered exit",
        Duration::from_secs(30),
        "a",
        NS_A,
        probe,
    );

    aven_exit_action(&net, "disable", None);
    wait_for(
        &net,
        "disabling the exit to hand the default back to the main table",
        Duration::from_secs(15),
        || !route_device().contains("dev karst-tnb"),
    );
}

/// **W7's third row**: plan §6's own assertion — "Activating IPv4 exit
/// routing does not implicitly activate IPv6, or vice versa." The daemon
/// holds exactly one [`crate::exit_policy::Manager`]-equivalent (`run.rs`'s
/// single `policy` field), so cross-family independence is a structural
/// property of the code, not a runtime coincidence — but that is exactly the
/// kind of claim worth checking against a real kernel rather than trusting
/// the design: the previous row's own bug was found by looking past what the
/// daemon *reports* to what the kernel actually holds, and this row applies
/// the same discipline to family isolation, inspecting `ip rule`/`ip -6
/// rule` inside the recipient's namespace after each selection rather than
/// asserting on `karst status` alone.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn selecting_one_ip_familys_exit_route_does_not_activate_the_other() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("dualstack");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    for (route_id, prefix) in [("internet-v4", "0.0.0.0/0"), ("internet-v6", "::/0")] {
        let created = fixture_create_route(&RouteOfferBody {
            route_id,
            prefix,
            aven_handle: &aven_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        });
        assert!(created, "the fixture rejected the {route_id} offer");
    }

    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to re-establish with both exit offers in its first netmap",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "state").as_deref() == Some("established"),
    );

    let sock = net.dir.join("run").join("b.sock");
    let use_route = |route_id: &str| {
        let out = Command::new("ip")
            .args([
                "netns",
                "exec",
                NS_B,
                &bin("karst"),
                "exit-node",
                "use",
                route_id,
                "--socket",
                &sock.to_string_lossy(),
            ])
            .output()
            .expect("run `karst exit-node use`");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("selected"),
            "`karst exit-node use {route_id}` did not report success: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    };
    // The exit table's own catch-all rule — `EXIT_PRIORITY` in
    // `exit_policy.rs` — is the one rule that only exists while some family
    // is actively selected, so its presence per address family is exactly
    // what "activated" means here.
    let catch_all_installed = |family: &str| {
        Command::new("ip")
            .args(["netns", "exec", NS_B, "ip", family, "rule", "show"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("lookup 51888"))
    };

    use_route("internet-v4");
    assert!(
        catch_all_installed("-4"),
        "selecting the IPv4 exit route did not install IPv4 catch-all routing"
    );
    assert!(
        !catch_all_installed("-6"),
        "selecting the IPv4 exit route also activated IPv6 catch-all routing"
    );

    use_route("internet-v6");
    assert!(
        catch_all_installed("-6"),
        "selecting the IPv6 exit route did not install IPv6 catch-all routing"
    );
    assert!(
        !catch_all_installed("-4"),
        "selecting the IPv6 exit route left the IPv4 catch-all routing it \
         replaced still installed — the two families are not independent"
    );
}

/// **W7's fourth row**: a route's effective gateway changes to a standby —
/// plan §6's "An HA gateway loss converges to the standby without two peers
/// owning the route" and §5 W7 item 1's "two-gateway failover" topology.
///
/// This fixture's `routeRegistry` deliberately does not reimplement the
/// inherited account manager's own HA-group selection (see its own doc
/// comment) — that algorithm, and the liveness signal that would drive it in
/// production, already have their own tests. What this row proves instead is
/// the half that *is* Karst's own: does a recipient correctly follow a route
/// whose effective gateway has changed, tearing down the old path and
/// bringing up the new one — the same reasoning the revocation row applies
/// to "how does the server decide" versus "does the client react correctly
/// once it has decided."
///
/// Node C joins after node A and B are already established, mirroring how a
/// real standby gateway enrolls independently of the row it will later
/// serve. Both A and C get their own private destination LAN
/// ([`attach_destination_lan_to`]), holding the identical prefix — on
/// purpose, since "the same advertised subnet, now behind a different
/// gateway" is the whole point — but each with a listener that answers with
/// its own gateway's name, so reachability alone proves *which* gateway
/// carried the traffic.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn a_recipients_route_follows_its_effective_gateway_to_a_standby() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, pins, ca) = start_routing_topology("failover");

    let gateway_a_ip = overlay_peer_address(&net, "b", NS_B);
    let gateway_a_handle = fixture_handle_for(&gateway_a_ip);

    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &gateway_a_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected the initial route offer to node A"
    );
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to re-establish with the route offer pointed at node A",
        Duration::from_secs(30),
        || field(&status(&net, "b", NS_B), "state").as_deref() == Some("established"),
    );
    // "established" is peer transport state (disco/handshake), which can
    // complete before the *specific* netmap carrying the route offer does —
    // excludeOfflineGateways (#109) makes a gateway's candidacy depend on a
    // separate cross-node liveness round trip, a real and variable delay
    // this row's original single "established" wait predates and does not
    // account for. Same fix as the subnet row
    // (`a_recipient_reaches_a_subnet_entirely_through_its_peers_gateway_forwarding`,
    // 55d0ad5): wait for the offer itself to appear, not a proxy for it.
    wait_for(
        &net,
        "node B's netmap to actually carry the route offer to node A",
        Duration::from_secs(10),
        || field(&status(&net, "b", NS_B), "offers").as_deref() != Some("0"),
    );

    let listener_on = |net: &mut Aquifer, ns: &str, label: &str| {
        let listener = format!(
            "import socket\n\
             s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
             s.bind(('{DEST_HOST}',22)); s.listen(1)\n\
             c,_=s.accept(); c.sendall(b'{label}'); c.close()\n"
        );
        net.spawn_service(
            ns,
            "python3",
            &["-c", &listener],
            &format!("listener-{}.log", label.replace(' ', "-")),
        );
    };
    let dial = || -> (String, String) {
        let probe = format!(
            "import socket,sys\n\
             s=socket.create_connection(('{DEST_HOST}',22),timeout=15)\n\
             sys.stdout.write(s.recv(64).decode())\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &probe])
            .output()
            .map_or_default(|o| {
                (
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                )
            })
    };

    listener_on(&mut net, NS_DEST, "via A");
    // A single dial right after "offers" turns non-zero raced the same gap
    // #109's excludeOfflineGateways comment above already names: the netmap
    // carrying the offer and the recipient's own route activation are two
    // separate steps, and a flat 500ms sleep does not reliably cover the
    // second one under CI load. Retry for a bounded window instead, the
    // same fix the failover dial below already applies to the identical
    // "offers non-zero but not yet actually active" gap.
    //
    // The window has to be well past `dial`'s own 15s connect timeout: a
    // route that is not active yet does not refuse the connection, it just
    // never answers, so a failed attempt consumes the whole 15s on its own.
    // A 15s deadline here let exactly one attempt run before CI flagged it
    // flaky; mirror the failover loop below's 10x margin over that timeout.
    let deadline = Instant::now() + Duration::from_secs(150);
    let (reply, reply_err) = loop {
        let result = dial();
        if result.0.contains("via A") || Instant::now() >= deadline {
            break result;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        reply.contains("via A"),
        "the recipient could not reach the destination through the initial \
         gateway A: stdout={reply:?} stderr={reply_err:?}\n\
         ── node A ──\n{}\n── node B ──\n{}",
        status(&net, "a", NS_A),
        status(&net, "b", NS_B),
    );

    // Bring up the standby gateway, node C — its own leg on the public
    // segment, but *not yet* its destination LAN. Every node's very first
    // netmap fetch sees the fixture's one-route roster as it stands at that
    // moment, and "dest-lan" is still A's until it is explicitly re-pointed
    // below — so node C necessarily glimpses itself as a plain *recipient*
    // of its own future prefix first. Attaching the destination LAN only
    // once that has settled to `role = "aven"` (below) means the window
    // is harmless: nothing yet claims 10.99.0.0/24 on node C's kernel for
    // the transient recipient-side tunnel route to collide with — see
    // `Routes::wanted`'s own doc comment on the collision this sidesteps.
    must(&["ip", "netns", "add", NS_C]);
    must(&nsr(NS_C, &["ip", "link", "set", "lo", "up"]));
    public_leg("ktn-c", NS_C, IP_C_PUBLIC);
    write_node_config(&net, "c", SEED_C, IP_C_PUBLIC, &pins, &ca, "");
    start_node(&mut net, "c", NS_C);
    wait_for(&net, "node C to come up", Duration::from_secs(30), || {
        net.log("c.log").contains("up, mtu")
    });

    // Node C's own overlay address is read from its *own* status, not a peer
    // block — nothing else has discovered it yet, and nothing needs to.
    let gateway_c_ip = overlay_peer_address_self(&net, "c", NS_C);
    let gateway_c_handle = fixture_handle_for(&gateway_c_ip);

    // The failover itself: re-point the same route_id at the standby. This
    // fixture upserts by ID rather than accumulating a second entry — the
    // same "replaces rather than accumulating" behavior `routeRegistry`'s own
    // unit tests already cover — here exercised as the observable effect of
    // an HA selection production's account manager would make on its own.
    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &gateway_c_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected re-pointing the route at node C"
    );
    // No restart: node C's own control connection stays live and picks the
    // change up on its next poll, same as node A's own role flipping to
    // recipient did above — restarting here would reset the in-memory
    // `Routes` state that `wanted`'s fix depends on to withdraw the stale
    // recipient-side tunnel route it installed a moment ago.
    wait_for(
        &net,
        "node C's own netmap to reflect its new role as gateway",
        Duration::from_secs(30),
        || field(&status(&net, "c", NS_C), "role").as_deref() == Some("aven"),
    );

    attach_destination_lan_to(NS_C, NS_DEST_C, "ktn-c-dest", "ktn-dest-c");

    // Establish the old session before restarting its recipient so this row
    // consistently exercises the surviving gateway's recovery, rather than
    // depending on whether C happened to finish its handshake first.
    wait_for(
        &net,
        "the standby gateway to establish with the original recipient process",
        Duration::from_secs(30),
        || peer_established_other_than(&status(&net, "c", NS_C), IP_A_PUBLIC),
    );

    // Node B's last netmap fetch predates node C and the re-pointed route
    // alike; the same restart-to-refresh pattern every routing row uses.
    restart_node(&mut net, "b", NS_B);
    wait_for(
        &net,
        "node B to establish a session with the standby gateway",
        Duration::from_secs(60),
        || peer_established_other_than(&status(&net, "b", NS_B), IP_A_PUBLIC),
    );

    listener_on(&mut net, NS_DEST_C, "via C");
    std::thread::sleep(Duration::from_millis(500));
    // Restarting B can leave C holding a session to B's old process even
    // while B reports a new established session. As in the daemon-crash row,
    // recovery may require PHREATIC's 120-second REKEY_AFTER_TIME. Keep the
    // restart and verify actual traffic through C, allowing the same 150s
    // recovery budget instead of treating one 15s dial as convergence.
    let deadline = Instant::now() + Duration::from_secs(150);
    let (reply, reply_err) = loop {
        let result = dial();
        if result.0.contains("via C") || Instant::now() >= deadline {
            break result;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        reply.contains("via C"),
        "the recipient did not converge to the standby gateway after \
         failover: stdout={reply:?} stderr={reply_err:?}\n\
         ── node A ──\n{}\n── node B ──\n{}\n\
         ── node C ──\n{}\n── a.log ──\n{}\n── b.log ──\n{}\n── c.log ──\n{}\n\
         ── server log ──\n{}",
        status(&net, "a", NS_A),
        status(&net, "b", NS_B),
        status(&net, "c", NS_C),
        net.log("a.log"),
        net.log("b.log"),
        net.log("c.log"),
        net.log("server.log"),
    );
}

/// A handle, safe in a query string. Handles are standard base64, and a `+`
/// left as it is reads back as a space, naming a node that does not exist.
fn query_escape(value: &str) -> String {
    value
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

/// A request to the fixture's control surface; true on a 200.
fn fixture_call(method: &str, path: &str, body: Option<&str>) -> bool {
    let url = format!("http://{IP_PUB}:{CONTROL_PORT}{path}");
    let mut args = vec![
        "netns",
        "exec",
        NS_PUB,
        "curl",
        "-s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "-X",
        method,
    ];
    if let Some(body) = body {
        args.extend(["-H", "content-type: application/json", "-d", body]);
    }
    args.push(&url);
    Command::new("ip")
        .args(&args)
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
}

/// #687's acceptance case (ADR-0080): a recipient with an Aven's exit selected
/// moves to that Aven's replacement with the same route ID selected, and no
/// packet of its could leave from its own address at any point.
///
/// The replacement is acted out the way avenalloc's drive loop does it,
/// through the fixture's control surface, each step pushed:
///
/// 1. **Enroll** a second Aven, node C, as another candidate of the route —
///    held back first, so nobody but C itself is offered it.
/// 2. **Admit** it once it forwards, and **advertise**: mark the old Aven,
///    node A, retiring. The recipient moves to C without being asked.
/// 3. **Retire:** take A out of the route and the account, then stop it.
///
/// Throughout, two samplers run in the recipient's namespace: one asks the
/// kernel every 100 ms which device a packet to the destination would leave
/// through, and what `karst status` says is selected; the other connects to
/// the destination every 200 ms and records which Aven's copy of it answered.
/// The destination is isolated, so a leak would not show up as reachability:
/// the kernel's answer is the leak check, as in
/// [`a_selected_exit_fails_closed_until_its_session_is_up`].
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn an_exit_moves_to_its_avens_replacement_without_leaving_the_tunnel() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, pins, ca) = start_routing_topology("avenreplace");
    let old_ip = overlay_peer_address(&net, "b", NS_B);
    let old = fixture_handle_for(&old_ip);
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "internet",
        prefix: "0.0.0.0/0",
        aven_handle: &old,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None,
    }));
    wait_for(
        &net,
        "node B's netmap to carry the exit offer",
        PUSH_BOUND,
        || {
            field(&status(&net, "b", NS_B), "offers")
                .as_deref()
                .is_some_and(|n| n != "0")
        },
    );
    aven_exit_action(&net, "use", Some("internet"));
    wait_for(
        &net,
        "the selected exit to become active",
        Duration::from_secs(60),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("true"),
    );

    // Each Aven's copy of the destination answers with its own name, so the
    // prober can tell which one carried a connection.
    let listener = |label: &str| {
        format!(
            "import socket\n\
             s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
             s.bind(('{DEST_HOST}',22)); s.listen(16)\n\
             while True:\n\
             \x20   c,_=s.accept(); c.sendall(b'{label}'); c.close()\n"
        )
    };
    net.spawn_service(
        NS_DEST,
        "python3",
        &["-c", &listener("via A")],
        "listener-a.log",
    );
    let probe_once = || {
        let script = format!(
            "import socket,sys\n\
             s=socket.create_connection(('{DEST_HOST}',22),timeout=5)\n\
             sys.exit(0 if s.recv(64) == b'via A' else 1)\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|out| out.status.success())
    };
    wait_for_reachable(
        &net,
        "the recipient to reach the destination through Aven A",
        Duration::from_secs(30),
        "a",
        NS_A,
        probe_once,
    );

    // The samplers, from here to the end.
    let socket = net.dir.join("run/b.sock");
    let karst = bin("karst");
    let sampler = format!(
        "import subprocess,sys,time\n\
         sock,karst=sys.argv[1],sys.argv[2]\n\
         while True:\n\
         \x20   r=subprocess.run(['ip','route','get','{DEST_HOST}'],capture_output=True,text=True).stdout\n\
         \x20   s=subprocess.run([karst,'status','--socket',sock],capture_output=True,text=True).stdout\n\
         \x20   sel=next((l.split('=',1)[1].strip() for l in s.splitlines() if l.startswith('selected_exit')),'?')\n\
         \x20   where='tunnel' if 'dev karst-tnb' in r else 'LEAK '+r.strip().replace(' ','_')\n\
         \x20   print(f'{{time.time():.3f}} {{where}} {{sel}}',flush=True)\n\
         \x20   time.sleep(0.1)\n"
    );
    net.spawn_service(
        NS_B,
        "python3",
        &["-c", &sampler, &socket.to_string_lossy(), &karst],
        "route-sampler.log",
    );
    let prober = format!(
        "import socket,time\n\
         while True:\n\
         \x20   try:\n\
         \x20       s=socket.create_connection(('{DEST_HOST}',22),timeout=1); got=s.recv(64).decode() or 'empty'; s.close()\n\
         \x20   except Exception as e: got='fail'\n\
         \x20   print(f'{{time.time():.3f}} {{got.replace(\" \",\"_\")}}',flush=True)\n\
         \x20   time.sleep(0.2)\n"
    );
    net.spawn_service(NS_B, "python3", &["-c", &prober], "prober.log");
    std::thread::sleep(Duration::from_secs(3));

    // The window the samplers must cover, on the same clock as their own
    // timestamps (`time.time()`).
    let wall = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    };
    let began = wall();

    // 1. Stand up the replacement, node C, and enroll it into the route held
    //    back: other nodes are offered only A.
    must(&["ip", "netns", "add", NS_C]);
    must(&nsr(NS_C, &["ip", "link", "set", "lo", "up"]));
    public_leg("ktn-c", NS_C, IP_C_PUBLIC);
    write_node_config(&net, "c", SEED_C, IP_C_PUBLIC, &pins, &ca, "");
    start_node(&mut net, "c", NS_C);
    wait_for(&net, "node C to come up", Duration::from_secs(30), || {
        net.log("c.log").contains("up, mtu")
    });
    let new = fixture_handle_for(&overlay_peer_address_self(&net, "c", NS_C));
    let hold = format!("{{\"route_id\":\"internet\",\"aven_handle\":{old:?}}}");
    assert!(
        fixture_call("POST", "/routes/hold", Some(&hold)),
        "holding the route"
    );
    let candidate = format!("{{\"route_id\":\"internet\",\"aven_handle\":{new:?}}}");
    assert!(
        fixture_call("POST", "/routes/candidates", Some(&candidate)),
        "enrolling node C into the route"
    );
    wait_for(
        &net,
        "node C to forward for the route it was enrolled into",
        Duration::from_secs(30),
        || field(&status(&net, "c", NS_C), "gateway_active").as_deref() == Some("true"),
    );
    attach_destination_lan_to(NS_C, NS_DEST_C, "ktn-c-dest", "ktn-dest-c");
    net.spawn_service(
        NS_DEST_C,
        "python3",
        &["-c", &listener("via C")],
        "listener-c.log",
    );
    wait_for(
        &net,
        "node B to establish a session with node C",
        Duration::from_secs(60),
        || peer_established_other_than(&status(&net, "b", NS_B), IP_A_PUBLIC),
    );
    // Held: B is offered A alone, however long it waits.
    std::thread::sleep(PUSH_BOUND);
    let offered = status(&net, "b", NS_B)
        .matches("route_id = \"internet\"")
        .count();
    assert_eq!(
        offered,
        1,
        "node B was offered a held-back Aven:\n{}",
        status(&net, "b", NS_B)
    );
    assert!(
        !net.log("prober.log").contains("via_C"),
        "traffic reached node C while it was held back"
    );

    // 2. Admit, and advertise: A retiring moves B to C.
    assert!(
        fixture_call("DELETE", "/routes/hold?route_id=internet", None),
        "admitting node C"
    );
    let retiring = format!("{{\"aven_handle\":{old:?},\"retiring\":true}}");
    assert!(
        fixture_call("POST", "/avens/retiring", Some(&retiring)),
        "marking node A retiring"
    );
    let moved_at = Instant::now();
    wait_for_every(
        &net,
        "node B's traffic to move to node C",
        Duration::from_secs(60),
        Duration::from_millis(200),
        || {
            net.log("prober.log")
                .lines()
                .rev()
                .take(5)
                .filter(|l| l.ends_with("via_C"))
                .count()
                == 5
        },
    );
    let move_took = moved_at.elapsed();

    // 3. Retire A: out of the route, out of the account, stopped.
    let remove = format!(
        "/routes/candidates?route_id=internet&aven_handle={}",
        query_escape(&old)
    );
    assert!(
        fixture_call("DELETE", &remove, None),
        "taking node A out of the route"
    );
    assert!(fixture_remove(&old), "removing node A's peer");
    net.stop_node("a", NS_A);
    // Long enough after the stop for anything still depending on A to show.
    std::thread::sleep(Duration::from_secs(10));
    let ended = wall();

    let samples = net.log("route-sampler.log");
    let probes = net.log("prober.log");
    let diagnostics = || {
        format!(
            "── route samples ──\n{samples}\n── probes ──\n{probes}\n── node B ──\n{}\n\
             ── b.log ──\n{}\n── c.log ──\n{}\n── server log ──\n{}",
            status(&net, "b", NS_B),
            net.log("b.log"),
            net.log("c.log"),
            net.log("server.log"),
        )
    };
    let leaks: Vec<&str> = samples.lines().filter(|l| l.contains(" LEAK ")).collect();
    assert!(
        leaks.is_empty(),
        "the recipient's traffic would have left outside the tunnel:\n{}\n{}",
        leaks.join("\n"),
        diagnostics()
    );
    let deselected: Vec<&str> = samples
        .lines()
        // `?` is a status call that failed: no reading, not a change.
        .filter(|l| !l.ends_with("Some(\"internet\")") && !l.ends_with(" ?"))
        .collect();
    let unread = samples.lines().filter(|l| l.ends_with(" ?")).count();
    assert!(
        unread * 10 < samples.lines().count(),
        "{unread} of the recipient's status reads failed:\n{}",
        diagnostics()
    );
    assert!(
        deselected.is_empty(),
        "the recipient's exit selection changed during the replacement:\n{}\n{}",
        deselected.join("\n"),
        diagnostics()
    );
    // The leak check is only as good as its coverage: the sampler must have
    // run from before the replacement began until after the old Aven was
    // gone, at least once a second throughout. One a second, not a fixed
    // count: a round is two subprocesses, slower on a slow runner, and the
    // window itself is as long as the replacement takes.
    let stamps: Vec<f64> = samples
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect();
    let (first, last) = (
        stamps.first().copied().unwrap_or(f64::MAX),
        stamps.last().copied().unwrap_or(0.0),
    );
    let in_window = stamps.iter().filter(|&&t| t >= began && t <= ended).count();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let floor = (ended - began).ceil() as usize;
    assert!(
        first <= began && last >= ended - 2.0 && in_window >= floor,
        "the route sampler did not cover the replacement: {in_window} samples in a \
         {:.1} s window (at least {floor} needed), first at {first:.3}, last at \
         {last:.3}, window {began:.3}..{ended:.3}\n{}",
        ended - began,
        diagnostics()
    );
    // How long new connections failed at a stretch: what the move cost.
    let mut outage = Duration::ZERO;
    let mut since: Option<f64> = None;
    let mut last_via = "";
    for line in probes.lines() {
        let Some((at, got)) = line.split_once(' ') else {
            continue;
        };
        let Ok(at) = at.parse::<f64>() else {
            continue;
        };
        if got == "fail" {
            since.get_or_insert(at);
        } else if let Some(start) = since.take() {
            outage = outage.max(Duration::from_secs_f64(at - start));
        }
        if got.starts_with("via_") {
            last_via = got;
        }
    }
    eprintln!(
        "aven replacement: moved in {move_took:?}; longest probe outage {outage:?}; {in_window} route samples over {:.1} s, {} probes",
        ended - began,
        probes.lines().count()
    );
    assert_eq!(
        last_via,
        "via_C",
        "the recipient did not end on node C:\n{}",
        diagnostics()
    );
    assert!(
        since.is_none(),
        "the recipient lost the destination after the old Aven was retired:\n{}",
        diagnostics()
    );
    assert!(
        outage <= Duration::from_secs(5),
        "new connections failed for {outage:?} at a stretch:\n{}",
        diagnostics()
    );
}

/// The `[[peer]]` block in `status` that is not the peer at `exclude_ip`'s
/// `:51820` endpoint. [`field`] alone (first-match) cannot distinguish peers
/// once a row has more than one — the failover row is the only one that
/// does, and it wants "node C" rather than "whoever is on this address":
/// **a peer stuck on relay never gets a direct `endpoint`, so it stays `"-"`
/// indefinitely** — matching *by* endpoint would wait forever for exactly
/// the case worth tolerating. `endpoint` narrows out node A instead, whose
/// address the failover row already knows before this ever runs.
fn peer_block_other_than<'a>(status: &'a str, exclude_ip: &str) -> Option<&'a str> {
    let exclude = format!("\"{exclude_ip}:51820\"");
    status
        .split("[[peer]]")
        .find(|block| block.contains("hint = ") && !block.contains(&exclude))
}

/// Whether the peer other than `exclude_ip` has reached the established
/// state, direct or relayed either way.
fn peer_established_other_than(status: &str, exclude_ip: &str) -> bool {
    peer_block_other_than(status, exclude_ip)
        .and_then(|block| field(block, "state"))
        .as_deref()
        == Some("established")
}

/// `allowed_ips = ["100.64.0.3/32"]` — the first address, without its prefix
/// length. Shared by every helper that reads a peer's overlay address off
/// `karst status`.
fn first_allowed_address(allowed: &str) -> Option<&str> {
    allowed
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .next()
        .and_then(|entry| entry.trim().trim_matches('"').split('/').next())
}

/// The overlay address of the one peer `tag` holds.
fn overlay_peer_address(net: &Aquifer, tag: &str, ns: &str) -> String {
    let text = status(net, tag, ns);
    let allowed =
        field(&text, "allowed_ips").unwrap_or_else(|| panic!("node {tag} lists no peer:\n{text}"));
    first_allowed_address(&allowed)
        .unwrap_or_else(|| panic!("could not read a peer address from {allowed:?}"))
        .to_owned()
}

/// A node's own overlay address, read from its own status rather than a
/// peer's — for a node nothing else has discovered yet, so there is no peer
/// block naming it anywhere else to read this from instead.
fn overlay_peer_address_self(net: &Aquifer, tag: &str, ns: &str) -> String {
    let text = status(net, tag, ns);
    let addresses = field(&text, "addresses")
        .unwrap_or_else(|| panic!("node {tag} reported no addresses:\n{text}"));
    first_allowed_address(&addresses)
        .unwrap_or_else(|| panic!("could not read node {tag}'s own address from {addresses:?}"))
        .to_owned()
}

/// **W7 item 2**: create, update, disable, re-enable and delete a route
/// through the real HTTP admin surface, converging through the push path
/// every time — never a restart. Every other routing row in this file
/// restarts the recipient to pick up a `/routes` change deterministically,
/// documented at each call site as working around exactly this gap:
/// `karst-testserver`'s admin surface had no push of its own until
/// `routeRegistry.upsert`/`delete` started calling `memoryAccount.notify`,
/// the same production path (`PeersUpdateManager.SendNotification` and
/// `SendUpdate`) the revocation row already measures for peer removal. This
/// row is that same measurement, applied to a route.
///
/// [`assert_push_converges`] is the revocation row's own "inside
/// `PUSH_BOUND`, not merely inside the fallback poll" discipline, factored
/// out so this row does not have to duplicate its five-line shape four
/// times over.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
#[allow(clippy::too_many_lines)]
fn route_changes_converge_through_push_not_restart() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("push");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    assert!(
        !dest_reachable(),
        "the destination host was reachable before any route offer existed — \
         the topology does not isolate it the way this row assumes"
    );

    // A looping listener, unlike every other row's one-shot accept: this row
    // proves reachability more than once (after create, after re-enable),
    // and a one-shot listener would only ever answer the first of those.
    let listener = format!(
        "import socket\n\
         s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n\
         s.bind(('{DEST_HOST}',22)); s.listen(5)\n\
         while True:\n\
         \x20   c,_=s.accept(); c.sendall(b'reachable'); c.close()\n"
    );
    net.spawn_service(NS_DEST, "python3", &["-c", &listener], "listener.log");
    std::thread::sleep(Duration::from_millis(500));
    let probe = || -> bool {
        let script = format!(
            "import socket\n\
             socket.create_connection(('{DEST_HOST}',22),timeout=5).close()\n"
        );
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|o| o.status.success())
    };

    // Create.
    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &aven_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected the route offer"
    );
    assert_push_converges(&net, "route creation", || {
        field(&status(&net, "b", NS_B), "metric").as_deref() == Some("100")
    });
    assert!(
        probe(),
        "the route converged in status but the recipient still could not \
         reach the destination\n── node B ──\n{}",
        status(&net, "b", NS_B)
    );

    // Update: change the metric.
    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &aven_handle,
            metric: 250,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected the route update"
    );
    assert_push_converges(&net, "route update", || {
        field(&status(&net, "b", NS_B), "metric").as_deref() == Some("250")
    });

    // Disable.
    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &aven_handle,
            metric: 250,
            masquerade: true,
            keep_route: false,
            enabled: Some(false),
        }),
        "the fixture rejected disabling the route"
    );
    assert_push_converges(&net, "route disable", || {
        field(&status(&net, "b", NS_B), "route_id").is_none()
    });
    assert!(
        !probe(),
        "a disabled route was still reachable after the disable converged\n\
         ── node B ──\n{}",
        status(&net, "b", NS_B)
    );

    // Re-enable, so the row also proves delete removes a route that is
    // actually active rather than one already dormant.
    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &aven_handle,
            metric: 250,
            masquerade: true,
            keep_route: false,
            enabled: Some(true),
        }),
        "the fixture rejected re-enabling the route"
    );
    assert_push_converges(&net, "route re-enable", probe);

    // Delete.
    assert!(
        fixture_delete_route("dest-lan"),
        "the fixture rejected deleting the route"
    );
    assert_push_converges(&net, "route delete", || {
        field(&status(&net, "b", NS_B), "route_id").is_none()
    });
    assert!(
        !probe(),
        "a deleted route was still reachable after the delete converged\n\
         ── node B ──\n{}",
        status(&net, "b", NS_B)
    );
}

/// How long control keeps counting an ended session as connected
/// (`node.ConnectedGracePeriod`, 15 s) plus the second the server waits past
/// it before pushing a gateway's departure (GitHub issue #681).
const GATEWAY_DEPARTURE_DELAY: Duration = Duration::from_secs(16);

/// Time for a restarted gateway node to start and open its control session,
/// before which nothing can be pushed about its return.
const GATEWAY_RESTART_ALLOWANCE: Duration = Duration::from_secs(10);

/// **GitHub issue #681**: a route gateway going offline, and coming back,
/// reaches a recipient by push. Before #681 nothing told a recipient when a
/// gateway's session ended or began: control withdrew the offline gateway's
/// offer (`excludeOfflineGateways`, #109) only from the next netmap the
/// recipient happened to poll for, up to [`REFRESH_BOUND`] later.
///
/// Departure is held to [`GATEWAY_DEPARTURE_DELAY`] plus [`PUSH_BOUND`], not
/// [`PUSH_BOUND`] alone: the server cannot withdraw the offer until the
/// grace period that absorbs a node's routine reconnect has run out.
/// Arrival has no such delay.
///
/// Node A is the gateway and node B the recipient, as in
/// [`route_changes_converge_through_push_not_restart`]. A is stopped with
/// SIGKILL, so its control stream ends when its process does, with no
/// goodbye for the server to act on early.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn a_gateway_going_offline_and_returning_reaches_recipients_by_push() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("gwpush");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);
    assert!(
        fixture_create_route(&RouteOfferBody {
            route_id: "dest-lan",
            prefix: DEST_PREFIX,
            aven_handle: &aven_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }),
        "the fixture rejected the route offer"
    );
    assert_push_converges(&net, "the route offer", || {
        field(&status(&net, "b", NS_B), "offers").as_deref() != Some("0")
    });

    // A poll that happens to land inside the bound would pass the timing
    // check without any push, so each step also requires node B to have
    // applied a push-triggered netmap since the step began: its log marks
    // every sync a push caused (`push_triggered=true`).
    let pushed_syncs = |net: &Aquifer| -> usize {
        strip_ansi(&net.log("b.log"))
            .lines()
            .filter(|l| l.contains("netmap updated") && l.contains("push_triggered=true"))
            .count()
    };

    let before_stop = pushed_syncs(&net);
    net.stop_node("a", NS_A);
    assert_converges_within(
        &net,
        "the offline gateway's withdrawal",
        GATEWAY_DEPARTURE_DELAY + PUSH_BOUND,
        || field(&status(&net, "b", NS_B), "offers").as_deref() == Some("0"),
    );
    assert!(
        pushed_syncs(&net) > before_stop,
        "the withdrawal reached node B without a push after the gateway \
         stopped\n── b.log ──\n{}",
        net.log("b.log")
    );

    // Measured from the restart, so the bound also covers node A's own
    // startup and control handshake before its session can open.
    let before_restart = pushed_syncs(&net);
    start_node(&mut net, "a", NS_A);
    assert_converges_within(
        &net,
        "the returning gateway's offer",
        GATEWAY_RESTART_ALLOWANCE + PUSH_BOUND,
        || field(&status(&net, "b", NS_B), "offers").as_deref() != Some("0"),
    );
    assert!(
        pushed_syncs(&net) > before_restart,
        "the returning gateway's offer reached node B without a push\n\
         ── b.log ──\n{}",
        net.log("b.log")
    );
}

/// **GitHub issue #155**: overlapping, rapid-fire pushes with no peer-list
/// churn, against a control server kept busy with unrelated route traffic —
/// the exact condition the issue's live trials hit (three genuinely distinct
/// policy writes to an already-connected, already-synced node; total
/// client-side silence on two of the three), and specifically the condition
/// neither `route_changes_converge_through_push_not_restart` (one write,
/// full convergence wait, then the next write) nor the diagnostic session's
/// own `aquifer.rs` runs exercised — every push in those rows was isolated
/// and converged in single-digit milliseconds. The issue names this
/// directly: "notification-channel delivery timing under concurrent/
/// rapid-fire conditions... is a notification ever silently dropped or
/// coalesced away before a slow-to-drain stream picks it up?"
///
/// Each round fires a burst of concurrent, in-flight-overlapping route
/// updates for the *same* `route_id` (so the server's `notify` fans out many
/// times in close succession, same peer set throughout — no peer connects or
/// disconnects, matching the live trials), interleaved with unrelated
/// `"noise"` route writes racing them for the same lock and the same
/// `PeersUpdateManager`, then a background thread hammering the control
/// server with more unrelated writes for the round's whole duration — the
/// "busier control-plane thread" half of the issue's own suggested
/// reproduction conditions. Because concurrent completion order for the
/// burst's own writes is not guaranteed, the round closes with one more
/// *synchronous* write (issued only after every burst request has been
/// spawned and joined, so it is strictly last into the server's single
/// mutex) to a known sentinel metric — that is the value
/// [`assert_push_converges`] checks node B against, so this row stays
/// deterministic despite the deliberate chaos leading up to it.
#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn overlapping_pushes_under_control_plane_load_still_converge_to_the_final_state() {
    const ROUNDS: u32 = 10;
    const BURST_WIDTH: u32 = 10;

    if !have_prerequisites() {
        return;
    }
    let (net, _pins, _ca) = start_routing_topology("burst");

    let gateway_ip = overlay_peer_address(&net, "b", NS_B);
    let aven_handle = fixture_handle_for(&gateway_ip);

    let stop_noise = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let noise_thread = {
        let stop_noise = stop_noise.clone();
        let aven_handle = aven_handle.clone();
        std::thread::spawn(move || {
            let mut metric = 100_u32;
            // A tight loop of unrelated route writes, for the round loop's
            // whole duration below — every one of these also calls
            // `memoryAccount.notify` and so also calls `SendNotification`/
            // `SendUpdate` for node B, exactly like the writes under test,
            // which is the point: this is what makes the control server's
            // dispatch path "busy" rather than idle between the writes this
            // row actually checks.
            while !stop_noise.load(std::sync::atomic::Ordering::Relaxed) {
                // Routes accept metrics 1..=9999 (`server/route/route.go`'s
                // `MinMetric`/`MaxMetric`) — wrap inside that range rather
                // than incrementing without bound, which the first version
                // of this row did not do and so failed every node sync with
                // "invalid metric" once the counter walked past 9999,
                // masking the row's actual point behind an unrelated error.
                metric = 100 + (metric + 1 - 100) % 9800;
                fixture_create_route(&RouteOfferBody {
                    route_id: "background-noise",
                    prefix: "203.0.113.0/24",
                    aven_handle: &aven_handle,
                    metric,
                    masquerade: true,
                    keep_route: false,
                    enabled: None,
                });
            }
        })
    };

    for round in 0..ROUNDS {
        let mut children = Vec::new();
        for step in 0..BURST_WIDTH {
            let metric = 200 + round * BURST_WIDTH + step;
            children.push(fixture_create_route_spawn(&RouteOfferBody {
                route_id: "dest-lan",
                prefix: DEST_PREFIX,
                aven_handle: &aven_handle,
                metric,
                masquerade: true,
                keep_route: false,
                enabled: None,
            }));
            children.push(fixture_create_route_spawn(&RouteOfferBody {
                route_id: "concurrent-noise",
                prefix: "198.51.100.0/24",
                aven_handle: &aven_handle,
                metric: 200 + step,
                masquerade: true,
                keep_route: false,
                enabled: None,
            }));
        }
        for mut child in children {
            let _ = child.wait();
        }

        // The barrier write: synchronous, issued only after every concurrent
        // request above has been both spawned and joined, so it is strictly
        // the last "dest-lan" upsert into the server's route map regardless
        // of how the concurrent ones above actually interleaved.
        let sentinel_metric = 900 + round;
        assert!(
            fixture_create_route(&RouteOfferBody {
                route_id: "dest-lan",
                prefix: DEST_PREFIX,
                aven_handle: &aven_handle,
                metric: sentinel_metric,
                masquerade: true,
                keep_route: false,
                enabled: None,
            }),
            "round {round}: the fixture rejected the barrier route write"
        );
        assert_push_converges(
            &net,
            &format!("round {round}'s post-burst barrier write"),
            || {
                route_field(&status(&net, "b", NS_B), "dest-lan", "metric").as_deref()
                    == Some(sentinel_metric.to_string()).as_deref()
            },
        );
    }

    stop_noise.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = noise_thread.join();
}

/// Like [`fixture_create_route`], but returns as soon as the request is
/// in flight instead of waiting for it — so a caller can fire several at
/// once and let them race each other and the control server's own
/// dispatch, rather than serializing them the way waiting on each `curl`
/// in turn would.
fn fixture_create_route_spawn(body: &RouteOfferBody<'_>) -> Child {
    let enabled_field = match body.enabled {
        Some(value) => format!(",\"enabled\":{value}"),
        None => String::new(),
    };
    let payload = format!(
        "{{\"route_id\":{:?},\"prefix\":{:?},\"aven_handle\":{:?},\
         \"metric\":{},\"masquerade\":{},\"keep_route\":{}{enabled_field}}}",
        body.route_id, body.prefix, body.aven_handle, body.metric, body.masquerade, body.keep_route,
    );
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-X",
            "POST",
            "-H",
            "content-type: application/json",
            "-d",
            &payload,
            &format!("http://{IP_PUB}:{CONTROL_PORT}/routes"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn curl")
}

/// Poll `predicate` until it holds, failing unless it does so within
/// [`PUSH_BOUND`] — the revocation row's own "the session dies inside
/// `PUSH_BOUND`, not merely inside the fallback poll" discipline, shared so
/// a row that checks this more than once does not restate it each time.
/// Polling continues to `REFRESH_BOUND * 2` past the bound before giving up
/// outright, so a genuine push regression that fell back to poll-only
/// behavior is reported as a number rather than a bare timeout.
fn assert_push_converges(net: &Aquifer, what: &str, predicate: impl FnMut() -> bool) {
    assert_converges_within(net, what, PUSH_BOUND, predicate);
}

/// [`assert_push_converges`] with a caller-chosen bound, for a change the
/// server only acts on after a delay of its own (an offline gateway counts
/// as connected for `node.ConnectedGracePeriod`), so the push is expected at
/// that delay plus [`PUSH_BOUND`] rather than at [`PUSH_BOUND`].
/// A debug-level server log cut down to what explains a missed push: every
/// line above debug, and the debug lines about notification channels. The
/// last `lines` of those.
/// A log with its terminal colour codes removed, for matching on text.
fn strip_ansi(log: &str) -> String {
    let mut out = String::with_capacity(log.len());
    let mut chars = log.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn tail(log: &str, lines: usize) -> String {
    let kept: Vec<&str> = log
        .lines()
        .filter(|l| !l.contains("level=debug") || l.contains("notification channel"))
        .collect();
    kept[kept.len().saturating_sub(lines)..].join("\n")
}

fn assert_converges_within(
    net: &Aquifer,
    what: &str,
    bound: Duration,
    mut predicate: impl FnMut() -> bool,
) {
    let started = Instant::now();
    let mut elapsed = None;
    while started.elapsed() < REFRESH_BOUND * 2 {
        if predicate() {
            elapsed = Some(started.elapsed());
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let Some(elapsed) = elapsed else {
        panic!(
            "{what} did not converge within {:?}\n── node B ──\n{}\n── b.log ──\n{}",
            REFRESH_BOUND * 2,
            status(net, "b", NS_B),
            net.log("b.log"),
        );
    };
    println!(
        "{what} converged in {:.1}s (push bound {}s)",
        elapsed.as_secs_f64(),
        bound.as_secs()
    );
    assert!(
        elapsed <= bound,
        "{what} took {:.1}s, past the {}s push bound — node B was subscribed \
         the whole time, so a pass this slow means the fallback poll fired \
         instead of the push.\n── node B ──\n{}\n── b.log ──\n{}\n── a.log ──\n{}\n── server.log ──\n{}",
        elapsed.as_secs_f64(),
        bound.as_secs(),
        status(net, "b", NS_B),
        net.log("b.log"),
        net.log("a.log"),
        tail(&net.log("server.log"), 300),
    );
}

/// One TCP connect over the overlay from node A's namespace.
///
/// Port 22 because that is the only thing the fixture's ACL accepts. The probe
/// is deliberately short-lived and repeated rather than one long-lived
/// connection: the question is whether a *new* flow can still be established
/// through the revoked peer's session, which is what an attacker with a
/// deprovisioned laptop would be trying.
fn overlay_reachable(peer_ip: &str) -> bool {
    let probe = format!(
        "import socket,sys\n\
         try:\n\
         \x20   s=socket.create_connection(('{peer_ip}',22),timeout=2)\n\
         \x20   sys.exit(0 if s.recv(32) else 1)\n\
         except Exception:\n\
         \x20   sys.exit(1)\n"
    );
    Command::new("ip")
        .args(["netns", "exec", NS_A, "python3", "-c", &probe])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn fixture_peers() -> String {
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            &format!("http://{IP_PUB}:{CONTROL_PORT}/peers"),
        ])
        .output()
        .map_or_default(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The fixture's handle for the peer holding `peer_ip`.
fn fixture_handle_for(peer_ip: &str) -> String {
    let listing = fixture_peers();
    let rows: serde_json::Value =
        serde_json::from_str(&listing).unwrap_or_else(|e| panic!("peer listing {listing:?}: {e}"));
    rows.as_array()
        .into_iter()
        .flatten()
        .find(|row| row["ip"].as_str() == Some(peer_ip))
        .and_then(|row| row["handle"].as_str())
        .unwrap_or_else(|| panic!("no fixture peer holds {peer_ip}; listing was {listing}"))
        .to_owned()
}

fn fixture_remove(handle: &str) -> bool {
    Command::new("ip")
        .args([
            "netns",
            "exec",
            NS_PUB,
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            &format!(
                "http://{IP_PUB}:{CONTROL_PORT}/remove?handle={}",
                query_escape(handle)
            ),
        ])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
}

/// One enrolled Gateway must serve a specific prefix and a default route at
/// once. Subnet access does not imply consent to default-route use, and
/// withdrawing consent must preserve the subnet's established reachability.
#[test]
#[ignore = "needs root and network namespaces"]
#[allow(clippy::too_many_lines)]
fn one_gateway_serves_a_subnet_and_exit_without_combining_client_consent() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _pins, _ca) = start_routing_topology("combined-gateway");
    let aven_handle = fixture_handle_for(&overlay_peer_address(&net, "b", NS_B));
    let exit_destination = "10.99.0.3";
    must(&nsr(
        NS_DEST,
        &["ip", "addr", "add", "10.99.0.3/24", "dev", "ktn-dest-a"],
    ));
    for (route_id, prefix) in [("subnet", "10.99.0.2/32"), ("internet", "0.0.0.0/0")] {
        assert!(fixture_create_route(&RouteOfferBody {
            route_id,
            prefix,
            aven_handle: &aven_handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None,
        }));
    }
    let listener = "import socket\ns=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('0.0.0.0',22)); s.listen(5)\nwhile True:\n c,_=s.accept(); c.sendall(b'combined gateway'); c.close()\n";
    net.spawn_service(NS_DEST, "python3", &["-c", listener], "listener.log");
    let probe = |destination: &str| {
        let script = format!("import socket,sys\ns=socket.create_connection(('{destination}',22),timeout=2)\nsys.exit(0 if s.recv(64)==b'combined gateway' else 1)\n");
        Command::new("ip")
            .args(["netns", "exec", NS_B, "python3", "-c", &script])
            .output()
            .is_ok_and(|out| out.status.success())
    };
    wait_for(
        &net,
        "subnet traffic through the combined gateway before exit consent",
        Duration::from_secs(30),
        || probe(DEST_HOST),
    );
    assert!(
        !probe(exit_destination),
        "a subnet grant must not activate the offered default route"
    );
    wait_for(
        &net,
        "both subnet and default offers in the recipient netmap",
        Duration::from_secs(10),
        || field(&status(&net, "b", NS_B), "offers").as_deref() == Some("2"),
    );
    let socket = net.dir.join("run").join("b.sock");
    let consent = |action: &str| {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", NS_B, &bin("karst"), "aven", "exit", action]);
        if action == "use" {
            command.arg("internet");
        }
        let out = command
            .args(["--socket", &socket.to_string_lossy()])
            .output()
            .expect("Gateway consent CLI");
        assert!(
            out.status.success(),
            "Gateway consent failed: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    consent("use");
    wait_for(
        &net,
        "default-route traffic through the same gateway after consent",
        Duration::from_secs(20),
        || probe(exit_destination),
    );
    assert!(
        probe(DEST_HOST),
        "specific-prefix access must survive default-route activation"
    );
    consent("disable");
    wait_for(
        &net,
        "default-route withdrawal after consent removal",
        Duration::from_secs(15),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("false"),
    );
    assert!(
        !probe(exit_destination),
        "withdrawing consent must remove default-route reachability"
    );
    assert!(
        probe(DEST_HOST),
        "withdrawing exit consent must preserve subnet access"
    );

    // A crash leaves the old nftables table and forwarding sysctl behind.
    // Local refusal must survive that state, while leaving client consent alone.
    consent("use");
    net.stop_node("a", NS_A);
    let config_path = net.dir.join("a/karstd.toml");
    let mut config = std::fs::read_to_string(&config_path).expect("Gateway config");
    config.push_str("\n[aven]\nforwarding = false\n");
    std::fs::write(&config_path, config).expect("disable local forwarding");
    start_node(&mut net, "a", NS_A);
    wait_for_control_sync(&net, "a", NS_A);
    wait_for(
        &net,
        "Gateway local refusal after crash",
        Duration::from_secs(30),
        || {
            let report = status(&net, "a", NS_A);
            field(&report, "aven_forwarding").as_deref() == Some("false")
                && field(&report, "state").as_deref() == Some("established")
        },
    );
    assert!(
        !sh(&nsr(
            NS_A,
            &["nft", "list", "table", "inet", "karst_routes"]
        )),
        "explicit refusal must remove the crashed daemon's owned table"
    );
    assert!(!probe(DEST_HOST), "local refusal must block subnet traffic");
    assert!(
        !probe(exit_destination),
        "local refusal must block default egress"
    );
}

// IPv6 destination LAN uses a different prefix from both overlay and underlay.
// Only karstd enables forwarding/NAT; the fixture supplies host addresses/routes.
fn attach_ipv6_gateway_lan() {
    for (ns, dev, address) in [
        (NS_A, "ktn-a-dest", "fd99::1/64"),
        (NS_DEST, "ktn-dest-a", "fd99::2/64"),
        (NS_DEST, "ktn-dest-a", "fd99::3/64"),
    ] {
        must(&nsr(
            ns,
            &["ip", "-6", "addr", "add", address, "dev", dev, "nodad"],
        ));
    }
    must(&nsr(
        NS_DEST,
        &["ip", "-6", "route", "add", "default", "via", "fd99::1"],
    ));
}

fn aven_exit_action(net: &Aquifer, action: &str, route_id: Option<&str>) {
    let socket = net.dir.join("run/b.sock");
    let mut command = Command::new("ip");
    command.args(["netns", "exec", NS_B, &bin("karst"), "aven", "exit", action]);
    if let Some(id) = route_id {
        command.arg(id);
    }
    let out = command
        .args(["--socket", &socket.to_string_lossy()])
        .output()
        .expect("Gateway exit CLI");
    assert!(
        out.status.success(),
        "exit action failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn ipv6_gateway_probe(destination: &str) -> Option<String> {
    let script = format!("import socket\ns=socket.create_connection(('{destination}',22),timeout=1)\nprint(s.recv(128).decode())\n");
    let out = Command::new("ip")
        .args(["netns", "exec", NS_B, "python3", "-c", &script])
        .output()
        .expect("IPv6 TCP probe");
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn ipv6_gateway_forwards_specific_and_default_prefixes_with_independent_consent() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _, _) =
        start_routing_topology_with("ipv6-gateway", "", &["--gateway-verification".to_owned()]);
    attach_ipv6_gateway_lan();
    let handle = fixture_handle_for(&overlay_peer_address(&net, "b", NS_B));
    for (route_id, prefix) in [("lan-v6", "fd99::2/128"), ("exit-v6", "::/0")] {
        assert!(fixture_create_route(&RouteOfferBody {
            route_id,
            prefix,
            aven_handle: &handle,
            metric: 100,
            masquerade: true,
            keep_route: false,
            enabled: None
        }));
    }
    let listener = "import socket\ns=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('::',22)); s.listen(16)\nwhile True:\n c,a=s.accept(); c.sendall(a[0].encode()); c.close()\n";
    net.spawn_service(NS_DEST, "python3", &["-c", listener], "ipv6-listener.log");
    wait_for(
        &net,
        "IPv6 subnet through Gateway with NAT66",
        Duration::from_secs(30),
        || ipv6_gateway_probe("fd99::2").as_deref() == Some("fd99::1"),
    );
    assert!(
        ipv6_gateway_probe("fd99::3").is_none(),
        "specific-prefix access must not activate IPv6 default egress"
    );
    aven_exit_action(&net, "use", Some("exit-v6"));
    wait_for(
        &net,
        "IPv6 default egress after consent",
        Duration::from_secs(20),
        || ipv6_gateway_probe("fd99::3").as_deref() == Some("fd99::1"),
    );
    aven_exit_action(&net, "disable", None);
    wait_for(
        &net,
        "IPv6 default withdrawal",
        Duration::from_secs(10),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("false"),
    );
    assert!(ipv6_gateway_probe("fd99::3").is_none());
    assert_eq!(ipv6_gateway_probe("fd99::2").as_deref(), Some("fd99::1"));

    // Also prove the supported alternative to NAT66: a real return route.
    must(&nsr(
        NS_DEST,
        &[
            "ip",
            "-6",
            "route",
            "add",
            "fd42:6b61:7273::/64",
            "via",
            "fd99::1",
        ],
    ));
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "lan-v6",
        prefix: "fd99::2/128",
        aven_handle: &handle,
        metric: 100,
        masquerade: false,
        keep_route: false,
        enabled: None
    }));
    wait_for(
        &net,
        "IPv6 explicit return routing without NAT",
        Duration::from_secs(20),
        || {
            ipv6_gateway_probe("fd99::2")
                .is_some_and(|source| source.starts_with("fd42:6b61:7273::"))
        },
    );
}

/// One query to node B's DNS stub for a fresh `egress.test` name, which only
/// the Gateway DNS upstream answers. `Err` says why it did not get the
/// fixture's answer: a refused or timed-out socket, a short read, or the
/// response code karstd sent (SERVFAIL when its one upstream attempt was lost).
fn gateway_dns_probe(tcp: bool) -> Result<(), String> {
    // Unique names and zero-TTL fixture answers prevent cached success after
    // consent withdrawal. Query the actual stub socket, not `dns query` (explain).
    let script = format!(
        r"import socket,struct,time
name='q'+str(time.monotonic_ns())+'.egress.test'
question=b''.join(bytes([len(label)])+label.encode() for label in name.split('.'))+b'\0'+struct.pack('!HH',1,1)
query=struct.pack('!HHHHHH',1234,256,1,0,0,0)+question
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM if {tcp} else socket.SOCK_DGRAM)
s.settimeout(3)
s.connect(('127.0.0.153',53))
if {tcp}:
 s.sendall(struct.pack('!H',len(query))+query)
 def read(n):
  data=b''
  while len(data)<n:
   chunk=s.recv(n-len(data))
   if not chunk: raise RuntimeError('short DNS response')
   data+=chunk
  return data
 reply=read(struct.unpack('!H',read(2))[0])
else:
 s.send(query); reply=s.recv(4096)
ident,flags,_,answers,_,_=struct.unpack('!HHHHHH',reply[:12])
assert ident==1234 and flags&32768 and flags&15==0 and answers>0 and bytes([198,51,100,7]) in reply, 'id %d rcode %d answers %d' % (ident,flags&15,answers)
",
        tcp = if tcp { "True" } else { "False" }
    );
    let out = Command::new("ip")
        .args(["netns", "exec", NS_B, "python3", "-c", &script])
        .output()
        .map_err(|error| format!("running the probe: {error}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    Err(stderr
        .lines()
        .last()
        .unwrap_or("no output")
        .trim()
        .to_owned())
}

/// Waits for a [`gateway_dns_probe`] to succeed, printing each failure.
///
/// karstd makes one 2s attempt at its upstream per query, so a single packet
/// lost on the overlay (a session resync, a path change) turns a query into
/// SERVFAIL even though the path works. That is what a real stub resolver
/// retries through, so the positive checks retry too; the negative checks
/// stay single-shot, as a lost packet can only make them pass.
fn wait_for_gateway_dns(net: &Aquifer, what: &str, tcp: bool) {
    wait_for(
        net,
        what,
        Duration::from_secs(20),
        || match gateway_dns_probe(tcp) {
            Ok(()) => true,
            Err(why) => {
                eprintln!("{what}: not yet: {why}");
                false
            }
        },
    );
}

#[test]
#[ignore = "needs root, network namespaces and a Go toolchain"]
fn ipv6_gateway_dns_upstream_requires_consent_and_stops_after_withdrawal() {
    if !have_prerequisites() {
        return;
    }
    let (mut net, _, _) = start_routing_topology_with(
        "gateway-dns",
        "[dns]\nhost_integration = \"none\"\nupstream = [\"[fd99::3]:53\"]\n",
        &[
            "--gateway-verification".to_owned(),
            "--dns-zone".to_owned(),
            "aquifer.test".to_owned(),
        ],
    );
    attach_ipv6_gateway_lan();
    net.spawn_service(
        NS_DEST,
        "dnsmasq",
        &[
            "--no-daemon",
            "--no-resolv",
            "--no-hosts",
            "--bind-interfaces",
            "--listen-address=fd99::3",
            "--address=/egress.test/198.51.100.7",
            "--local-ttl=0",
        ],
        "gateway-dns.log",
    );
    let handle = fixture_handle_for(&overlay_peer_address(&net, "b", NS_B));
    assert!(fixture_create_route(&RouteOfferBody {
        route_id: "dns-exit-v6",
        prefix: "::/0",
        aven_handle: &handle,
        metric: 100,
        masquerade: true,
        keep_route: false,
        enabled: None
    }));
    wait_for(
        &net,
        "IPv6 DNS exit offered",
        Duration::from_secs(20),
        || field(&status(&net, "b", NS_B), "offers").as_deref() == Some("1"),
    );
    assert!(
        gateway_dns_probe(false).is_err(),
        "DNS must not reach the exit-only upstream before consent"
    );
    aven_exit_action(&net, "use", Some("dns-exit-v6"));
    wait_for_gateway_dns(
        &net,
        "UDP stub query through IPv6 Gateway DNS upstream",
        false,
    );
    // TCP stub queries must use the same Gateway DNS path.
    wait_for_gateway_dns(
        &net,
        "TCP stub query through IPv6 Gateway DNS upstream",
        true,
    );
    aven_exit_action(&net, "disable", None);
    wait_for(
        &net,
        "IPv6 DNS exit withdrawal",
        Duration::from_secs(10),
        || field(&status(&net, "b", NS_B), "exit_route_active").as_deref() == Some("false"),
    );
    assert!(
        gateway_dns_probe(false).is_err(),
        "a fresh DNS name must fail after exit withdrawal"
    );
    assert!(
        gateway_dns_probe(true).is_err(),
        "TCP stub must not bypass exit withdrawal"
    );
}
