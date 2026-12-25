// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The I/O loop — the only part of the daemon that touches the world.
//!
//! Two blocking reads have to proceed independently: a packet from the host and
//! a datagram from a peer arrive on unrelated schedules, and neither may be
//! starved by the other. That is two threads plus a timer, sharing the engine
//! by reference — **not behind a lock**. The engine synchronizes per peer
//! internally, and an outer mutex here would serialize the whole datapath,
//! which is precisely the bottleneck PLAN.md §3.4 measured.
//!
//! An async runtime would do the same job with more machinery. The engine is
//! sans-io, so it can be moved onto `epoll`, `io_uring` or a runtime later
//! without touching anything below this file — which is the point of the
//! separation, and why this file is small enough to replace.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, ToSocketAddrs as _};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use karst_control_client::transport::pb;
use karst_noise::handshake::ResponderRandomness;
use karst_portmap::Protocol;
use karst_proto::reassembly::{Config as ReasmConfig, Reassembler};
use karst_resurgence::TxId;
use karst_transport::{Received, UdpTransport, BATCH, MAX_GRO_READ};
use karst_tun::{Tun, TunConfig, Userspace};

use crate::config::Config;
use crate::disco;
use crate::engine::{Engine, Output, Via};
use crate::filetransfer;
use crate::ipc;
use crate::portmap;
use crate::random_seed;
use crate::routing::PeerIndex;

/// How often timers are advanced. Handshake retransmission starts at 300 ms
/// (§10), so this has to be comfortably finer than that.
const TICK: Duration = Duration::from_millis(100);

/// GitHub issue #155 diagnostic threshold: how long a push notification may
/// sit decoded-but-unactioned before `refresh_netmap` warns about it. Set
/// well above `TICK` so ordinary scheduling jitter between the reader task
/// and the next `pushed.notified()` check never fires this — it exists to
/// catch the multi-second-and-up stalls #155's live trials reported, not to
/// second-guess normal latency.
const PUSH_STALL_WARNING: Duration = Duration::from_secs(2);

/// Read timeout on the UDP socket, so the receive thread notices a shutdown
/// request rather than blocking on a socket that will never speak again.
const POLL_TIMEOUT: Duration = Duration::from_millis(250);

/// The only operations the I/O loop needs from its packet attachment.
///
/// TUN remains the default. The userspace variant deliberately has the same
/// bare-IP boundary, so `dispatch` and the engine do not know which mode chose
/// the packet and cannot accidentally weaken the established path.
#[derive(Debug)]
enum NetworkDevice {
    Tun(Tun),
    Userspace(Userspace),
}

impl NetworkDevice {
    fn name(&self) -> &str {
        match self {
            Self::Tun(tun) => tun.name(),
            Self::Userspace(stack) => stack.name(),
        }
    }

    fn mtu(&self) -> usize {
        match self {
            Self::Tun(tun) => tun.mtu(),
            Self::Userspace(stack) => stack.mtu(),
        }
    }

    fn offload(&self) -> bool {
        match self {
            Self::Tun(tun) => tun.offload(),
            Self::Userspace(stack) => stack.offload(),
        }
    }

    fn recv_segments(
        &self,
        buf: &mut [u8],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<usize, karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.recv_segments(buf, out),
            Self::Userspace(stack) => stack.recv_segments(buf, out),
        }
    }

    fn send(&self, packet: &[u8]) -> Result<usize, karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.send(packet),
            Self::Userspace(stack) => stack.send(packet),
        }
    }

    /// Assign the interface's address. A no-op under
    /// `network-extension` (ADR-0030 item 4): `NEPacketTunnelNetworkSettings`
    /// owns addressing for that build (ADR-0026 item 3), and
    /// `karst_tun::Tun` (`mobile.rs`'s fd-adoption backend, which is what
    /// this build's `Tun` actually is) has no `set_address` to call.
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    fn set_address(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(_) => Ok(()),
            Self::Userspace(stack) => stack.set_address(address, prefix_len),
        }
    }

    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    fn set_address(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.set_address(address, prefix_len),
            Self::Userspace(stack) => stack.set_address(address, prefix_len),
        }
    }

    /// Add an address alongside those already assigned, with its on-link
    /// route, or remove one — how a node follows the control server moving
    /// it to a new overlay address (#586) without a restart. No-ops under
    /// `network-extension` for the reason [`Self::set_address`] gives: there
    /// the extension re-derives `NEPacketTunnelNetworkSettings` from
    /// `status_json()`'s `addresses`, which report the live config.
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    fn add_address(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(_) => Ok(()),
            Self::Userspace(stack) => stack.add_address(address, prefix_len),
        }
    }

    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    fn add_address(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.add_address(address, prefix_len),
            Self::Userspace(stack) => stack.add_address(address, prefix_len),
        }
    }

    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    fn remove_address(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(_) => Ok(()),
            Self::Userspace(stack) => stack.remove_address(address, prefix_len),
        }
    }

    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    fn remove_address(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.remove_address(address, prefix_len),
            Self::Userspace(stack) => stack.remove_address(address, prefix_len),
        }
    }

    /// Add a route. A no-op under `network-extension` for the same reason
    /// [`Self::set_address`] is — see that method's doc comment.
    ///
    /// This stays a no-op at this layer, but the mid-session problem it once
    /// left unsolved (ADR-0030 item 4: a subnet-router/exit-node policy
    /// change arriving after startup, not only at it) is handled now — one
    /// layer up, in Swift. `PacketTunnelProvider`'s health-poll timer
    /// periodically re-derives and reapplies the full
    /// `NEPacketTunnelNetworkSettings` from the latest `status_json()`
    /// snapshot whenever the routing signature changes, which is what
    /// actually carries a changed route to the interface on this build
    /// (verified end to end on hardware, #193). Nothing calls `add_route`
    /// under `network-extension` expecting it to do anything.
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    fn add_route(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(_) => Ok(()),
            Self::Userspace(stack) => stack.add_route(address, prefix_len),
        }
    }

    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    fn add_route(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.add_route(address, prefix_len),
            Self::Userspace(stack) => stack.add_route(address, prefix_len),
        }
    }

    /// Remove a route. Same no-op posture as [`Self::add_route`] under
    /// `network-extension`, for the same reason — see that method's doc
    /// comment for how a mid-session change actually reaches the interface
    /// on this build.
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    fn remove_route(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(_) => Ok(()),
            Self::Userspace(stack) => stack.remove_route(address, prefix_len),
        }
    }

    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    fn remove_route(
        &self,
        address: std::net::IpAddr,
        prefix_len: u8,
    ) -> Result<(), karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.remove_route(address, prefix_len),
            Self::Userspace(stack) => stack.remove_route(address, prefix_len),
        }
    }

    fn userspace(&self) -> Option<Userspace> {
        match self {
            Self::Tun(_) => None,
            Self::Userspace(stack) => Some(stack.clone()),
        }
    }

    /// The interface's kernel index, when it has one. Always `None` under
    /// `network-extension` — there is no kernel-visible index for an
    /// adopted `packetFlow` fd the way there is for a kernel `utun` — which
    /// is harmless: the only callers of a `Tun` arm's `Some` today
    /// (`HostRuntime::new`'s `resolved`/`network_manager` closures) are
    /// Linux-only and never reached on this build anyway.
    // `Result` here only for signature parity with the non-`network-extension`
    // arm below — every caller matches on `NetworkDevice::ifindex` without
    // knowing which build it is, so the two must return the same type even
    // though this one never actually errs.
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    #[allow(clippy::unnecessary_wraps)]
    fn ifindex(&self) -> Result<Option<u32>, karst_tun::TunError> {
        match self {
            Self::Tun(_) | Self::Userspace(_) => Ok(None),
        }
    }

    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    fn ifindex(&self) -> Result<Option<u32>, karst_tun::TunError> {
        match self {
            Self::Tun(tun) => tun.ifindex().map(Some),
            Self::Userspace(_) => Ok(None),
        }
    }
}

/// Signals shutdown to every thread.
#[derive(Debug, Default)]
pub struct Shutdown(AtomicBool);

impl Shutdown {
    /// Ask the daemon to stop.
    pub fn request(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    /// Whether a stop has been requested.
    #[must_use]
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Fresh responder randomness for one handshake.
///
/// Every response must use fresh ephemerals: reusing KEM encapsulation
/// randomness across handshakes is a key-recovery risk, not untidiness.
fn responder_randomness() -> ResponderRandomness {
    ResponderRandomness {
        encap_rand_e: random_seed(),
        encap_rand_s: random_seed(),
    }
}

/// Milliseconds since the daemon started.
///
/// A monotonic clock, deliberately: every timeout in the protocol is a duration,
/// and none of them should be affected by an NTP step or a leap second.
fn now_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Bring up the interface and run until shutdown.
///
/// # Errors
/// Any failure creating the TUN device or binding the socket. Once running,
/// per-packet errors are counted and logged rather than fatal — a daemon that
/// exits on one bad packet is a denial-of-service primitive.
pub fn run(config: &Arc<Config>, shutdown: &Shutdown) -> io::Result<()> {
    run_with_socket(config, shutdown, &ipc::socket_path(None))
}

/// As [`run`], with an explicit control-socket path — for tests, and for
/// running more than one daemon on a host.
///
/// # Errors
/// As [`run`].
pub fn run_with_socket(
    config: &Arc<Config>,
    shutdown: &Shutdown,
    socket_path: &std::path::Path,
) -> io::Result<()> {
    run_with_control(config, shutdown, socket_path, None, None)
}

/// As [`run_with_socket`], with a control-server client that keeps the netmap
/// current, and optionally a second, unprivileged status listener —
/// `ipc::bind_unprivileged_status`'s module note has the reasoning.
/// `status_socket_path` is `None` unless `karstd` was started with
/// `--status-socket`; nothing binds by default.
///
/// # Errors
/// As [`run`].
pub fn run_with_control(
    config: &Arc<Config>,
    shutdown: &Shutdown,
    socket_path: &std::path::Path,
    control_client: Option<crate::control::Client>,
    status_socket_path: Option<&std::path::Path>,
) -> io::Result<()> {
    run_engine(
        config,
        shutdown,
        socket_path,
        control_client,
        status_socket_path,
        DeviceOrigin::Create,
        None,
        None,
    )
}

/// As [`run_with_control`], for an embedding application with no kernel
/// device at all — a Go or Rust backend process linking in a mesh node
/// directly (GitHub issue #214), as distinct from [`run_with_adopted_fd`]'s
/// mobile/`NetworkExtension` shape, which adopts a *platform-owned*
/// descriptor rather than driving sockets itself.
///
/// Requires `config.network_mode` to already be
/// [`crate::config::NetworkMode::Userspace`] — refused immediately
/// otherwise, since [`crate::config::NetworkMode::Tun`] hands this function
/// nothing an embedding caller could address (a kernel `Tun` has no socket
/// API; only [`karst_tun::Userspace`] does). Needs no `unsafe`, no root, and
/// no platform-specific feature: [`karst_tun::Userspace::create`] already
/// runs on any OS, which is the whole reason this needs so little new code
/// here — see `docs/adr/0044-embedded-library-mode.md`.
///
/// `userspace_ready` is sent exactly once, at the same point
/// [`run_with_adopted_fd`]'s own `ready` channel fires — right after
/// `socket_path` is bound, not merely once the interface exists. **Found
/// chasing the identical race #161 already named for `ready`**: this used to
/// fire immediately after the interface came up, which handed back a
/// `Userspace` whose first real use (`crates/karst-embed::MeshNode::start`
/// calling `status_json()` right after `start` returns) could race the
/// socket bind further down this function — the connect side fails fast
/// (the socket path does not exist as a file yet), which read as `start`
/// succeeding but every following call failing with "not found." A crashed
/// or early-exiting engine thread simply drops the sender, which
/// `MeshNode::start`'s bounded `recv_timeout` turns into a prompt error
/// rather than an indefinite hang.
///
/// # Errors
/// As [`run`], plus the `network_mode` refusal above.
// `userspace_ready` must stay by-value: `crates/karst-embed::MeshNode::start`
// moves its sender into the thread that calls this, the same reasoning
// `run_with_adopted_fd`'s own `ready` parameter already carries this
// identical allow for.
#[allow(clippy::needless_pass_by_value)]
pub fn run_embedded(
    config: &Arc<Config>,
    shutdown: &Shutdown,
    socket_path: &std::path::Path,
    control_client: Option<crate::control::Client>,
    userspace_ready: std::sync::mpsc::SyncSender<Userspace>,
) -> io::Result<()> {
    if config.network_mode != crate::config::NetworkMode::Userspace {
        return Err(io::Error::other(
            "run_embedded requires network_mode = \"userspace\": an embedding \
             caller has no kernel device to create or adopt",
        ));
    }
    run_engine(
        config,
        shutdown,
        socket_path,
        control_client,
        None,
        DeviceOrigin::Create,
        None,
        Some(&userspace_ready),
    )
}

#[cfg(test)]
mod run_embedded_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    /// A config this module owns, trimmed to what [`run_embedded`]'s own
    /// refusal check reaches before anything else — it must never create an
    /// interface, bind a socket, or touch the network, so most of
    /// `Config`'s fields are irrelevant filler.
    fn config(network_mode: crate::config::NetworkMode) -> Config {
        Config {
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            metrics_listen: None,
            tracing_collector: None,
            route_offers: Vec::new(),
            exit_node_state_file: None,
            aven_forwarding: true,
            keys: Arc::new(karst_noise::handshake::StaticKeys::from_seed(&[0x11; 64])),
            listen: "0.0.0.0:51820".parse().expect("addr"),
            port_mapping: true,
            interface: "karst0".to_owned(),
            network_mode,
            dns: crate::config::DnsSettings::default(),
            netmap_dns: crate::netmap::DNSConfig::default(),
            userspace_socks5_listen: None,
            userspace_publish: Vec::new(),
            nat64: None,
            addresses: Vec::new(),
            psk_epoch: 1,
            node_id: Vec::new(),
            estavelles: Vec::new(),
            peers: Vec::new(),
            routes: crate::routing::AllowedIps::build(Vec::new()).expect("no conflicts"),
            zone_routes: crate::zone_route::ZoneRoutes::build(Vec::new()).expect("no conflicts"),
            skipped: Vec::new(),
            filter: crate::filter::PacketFilter::unrestricted(),
            ssh_filter: crate::filter::SshFilter::absent(),
            datapath_workers: 1,
            anchor_probe_enabled: false,
        }
    }

    /// GitHub issue #214: an embedding caller gets a prompt, specific error
    /// rather than a kernel-`Tun`-creation attempt (which would need
    /// `CAP_NET_ADMIN` an embedding process may not have) or a silent
    /// misconfiguration.
    #[test]
    fn refuses_tun_network_mode_before_touching_anything() {
        let config = Arc::new(config(crate::config::NetworkMode::Tun));
        let shutdown = Shutdown::default();
        let (ready_tx, _ready_rx) = std::sync::mpsc::sync_channel(1);
        let error = run_embedded(
            &config,
            &shutdown,
            std::path::Path::new("/nonexistent/karst-embed-test.sock"),
            None,
            ready_tx,
        )
        .expect_err("Tun mode must be refused");
        assert!(error.to_string().contains("userspace"), "{error}");
    }
}

/// As [`run_with_control`], adopting an already-open tunnel descriptor
/// instead of creating one — the embedding path a macOS
/// `NEPacketTunnelProvider` needs, since it may not create the interface
/// itself (ADR-0022, ADR-0030). `status_socket_path` has no counterpart
/// here: nothing inside the same sandboxed process needs a *second*,
/// unprivileged listener the way an external per-user client does — the one
/// `socket_path` given is reached only from within this process either way.
///
/// `ready`, if given, is sent exactly once — right after `socket_path` is
/// bound and ready to accept connections, well before the engine has
/// finished the rest of its own startup. **Found on real hardware
/// (#161), not anticipated**: `EngineHandle::start` (`crates/karst-ffi`)
/// returns to its caller as soon as this function is handed its own
/// thread, deliberately not waiting for the engine's whole lifetime — but
/// `PacketTunnelProvider.startTunnel` calls `statusJson()` immediately
/// after, over the very socket this function has not bound yet at that
/// point. The connect side of that race fails fast (`ENOENT`/
/// `ConnectionRefused`, not a slow timeout — `socket_path` simply does
/// not exist as a file yet), which read on real hardware as `startTunnel`
/// failing near-instantly, tearing the just-created `utun` back down
/// within milliseconds. `ready` closes that window: `EngineHandle::start`
/// waits on it, bounded, before ever handing a caller a handle whose
/// socket might not exist yet.
///
/// # Safety
/// As [`karst_tun::Tun::from_fd`], forwarded verbatim: `fd` must be a live
/// tunnel descriptor whose exclusive ownership transfers to this call. This
/// function performs no unsafe operation itself — `fd` is plain data until
/// `adopt_tun` reaches it, several safe calls further in — but it is the
/// point where that untrusted raw value first enters this crate, which is
/// where the obligation belongs, not scattered across every safe function
/// that merely threads it along.
///
/// # Errors
/// As [`run`].
#[cfg(all(target_os = "macos", feature = "network-extension"))]
#[allow(unsafe_code)]
// `ready` must stay by-value: `EngineHandle::start` moves its sender into
// the thread that calls this, and that thread outlives `start`'s own stack
// frame — a borrow could not, so this is not the needless case the lint
// otherwise catches, the same reasoning `config_path`/`socket_path`/`fd`
// already have on the FFI functions that hand them into a spawned thread.
#[allow(clippy::needless_pass_by_value)]
pub unsafe fn run_with_adopted_fd(
    config: &Arc<Config>,
    shutdown: &Shutdown,
    fd: std::os::fd::RawFd,
    socket_path: &std::path::Path,
    control_client: Option<crate::control::Client>,
    ready: Option<std::sync::mpsc::SyncSender<()>>,
) -> io::Result<()> {
    run_engine(
        config,
        shutdown,
        socket_path,
        control_client,
        None,
        DeviceOrigin::AdoptFd(fd),
        ready.as_ref(),
        None,
    )
}

/// The shared implementation behind [`run_with_control`],
/// [`run_with_adopted_fd`] and [`run_embedded`] — ADR-0030 extracted this out
/// from the previously `pub fn run_with_control` so the entry points differ
/// only in how the interface comes to exist, not in a second, forked copy of
/// everything after that.
///
/// # Errors
/// As [`run`].
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn run_engine(
    config: &Arc<Config>,
    shutdown: &Shutdown,
    socket_path: &std::path::Path,
    control_client: Option<crate::control::Client>,
    status_socket_path: Option<&std::path::Path>,
    attachment: DeviceOrigin,
    ready: Option<&std::sync::mpsc::SyncSender<()>>,
    userspace_ready: Option<&std::sync::mpsc::SyncSender<Userspace>>,
) -> io::Result<()> {
    let control_endpoint = control_client
        .as_ref()
        .map(|client| client.endpoint().to_owned());
    // Before anything is changed on the host: if the audit trail that was asked
    // for cannot be kept, the daemon must not run without it.
    let auditor = control_client
        .as_ref()
        .and_then(crate::control::Client::traffic_audit)
        .map(crate::traffic_audit::Auditor::open)
        .transpose()?;
    let audit_flush = auditor.is_some().then(crate::traffic_audit::Flush::default);
    let tun = bring_up_interface(config, attachment)?;
    let gateway = Mutex::new(crate::aven::Manager::default());
    let gateway_error = Mutex::new(None);
    apply_gateway(&gateway, &gateway_error, config);

    // ADR-0068: a DNS-zone affinity pin needs the live `Engine` — its
    // `zone_routes` can change on every netmap refresh — but the DNS
    // listener below must be able to start before `Engine::new` runs a few
    // hundred lines down (`run_engine`'s long-established sequencing: ready
    // signals, the status socket, and `announce` all sit between the two,
    // and reordering past them is its own review, not a side effect of this
    // feature). `dns_engine` is the deferred link: empty until `engine`
    // exists below, after which every call the hook makes finds it. Before
    // then, a learned answer is simply dropped — there is no datapath for
    // it to route through yet regardless.
    let dns_engine: Arc<std::sync::OnceLock<Arc<Engine>>> = Arc::new(std::sync::OnceLock::new());
    let dns_hook: Arc<crate::dns::AnswerHook> = {
        let dns_engine = Arc::clone(&dns_engine);
        Arc::new(move |name: &str, resolved: &[(IpAddr, Duration)]| {
            if let Some(engine) = dns_engine.get() {
                engine.note_dns_answer(name, resolved);
            }
        })
    };

    // DNS is an authenticated netmap service, not an ambient host service: a
    // static roster or MagicDNS-off map starts no listener. A failed bind is
    // reported but never changes host DNS, so it cannot turn daemon startup
    // into a machine-wide resolver outage.
    let dns_runtime = match crate::dns::from_config(config) {
        Ok(Some(resolver)) => match match tun.userspace() {
            Some(stack) => crate::dns::Runtime::start_userspace(
                stack,
                config.dns.stub_address.port(),
                resolver,
                Arc::clone(&dns_hook),
            ),
            None => {
                crate::dns::Runtime::start(config.dns.stub_address, resolver, Arc::clone(&dns_hook))
            }
        } {
            Ok(runtime) => Some(runtime),
            Err(error) => {
                tracing::warn!(error = %error, "DNS listener did not start");
                None
            }
        },
        Ok(None) => None,
        Err(error) => {
            tracing::warn!(error = %error, "DNS config rejected");
            None
        }
    };
    let dns_runtime = Mutex::new(dns_runtime);
    // The resolver must be listening before host DNS points at it. This is the
    // ordering that prevents a failed bind from becoming a machine-wide DNS
    // outage. A bare resolv.conf controller also recovers a stale state file
    // here before it can apply a fresh netmap.
    let mut dns_host = if tun.userspace().is_some() {
        // The userspace resolver is reachable only through the encrypted
        // overlay. Pointing the *host* resolver at its stub address would
        // replace working host DNS with an endpoint no host socket owns.
        crate::dns::HostRuntime::None
    } else {
        match crate::dns::HostRuntime::new(
            &config.dns,
            tun.ifindex()
                .map_err(|error| io::Error::other(error.to_string()))?,
            tun.name(),
        ) {
            Ok(host) => host,
            Err(error) => {
                tracing::warn!(error = %error, "DNS host integration unavailable");
                crate::dns::HostRuntime::None
            }
        }
    };
    if dns_runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some()
    {
        if let Err(error) = dns_host.update(config) {
            tracing::warn!(error = %error, "DNS host integration was not applied");
        }
    }
    let dns_host = Mutex::new(dns_host);

    // How many TUN-queue/UDP-socket workers this run actually gets —
    // `node.datapath_workers`, reduced to what this platform and attachment
    // mode support (karst-net/karst#118).
    let workers = effective_datapath_workers(config, &tun);

    // Every peer endpoint the datapath is given is an IPv4 literal from a
    // netmap or a call-me-maybe. On a NAT64 node the socket is what turns those
    // into addresses it can reach, and turns the answers back — so the engine
    // above it goes on comparing plain IPv4 addresses and never learns that its
    // own network spells them differently.
    //
    // **`SO_REUSEPORT` only when sharded.** More than one worker means more
    // than one socket on this port, which needs every one of them — this one
    // included — to set the flag; one worker keeps the plain bind every
    // version before #118 had, so a fleet that is not sharded sees no change
    // at all, not even a different socket option.
    let socket = bind_datapath_socket(config, workers)?;
    socket.set_read_timeout(Some(POLL_TIMEOUT))?;

    // Queue/socket 1..workers, each paired the same way worker 0 is. Built
    // before the scope so every worker's thread below can borrow its own pair
    // for the daemon's whole life, the same as `tun`/`socket` themselves.
    let extra_workers = open_extra_workers(config, &tun, workers)?;

    // Routes for anything outside the interface's own on-link prefix — a
    // subnet router, say. Without them the kernel sends that traffic to the
    // default gateway rather than to the tunnel, which is worse than dropping
    // it.
    let routes = Mutex::new(Routes::default());
    let exit_policy = Mutex::new(crate::exit_policy::Manager::default());
    // When the control connection's push signal (GitHub issues #72/#73) last
    // actually fired — `bugreport`'s control-session-health section
    // (plans/phase-6/08-observability.md §5 W6 item 3). `None` until the
    // first one arrives, which `refresh_netmap` reports as absent rather
    // than a fabricated age.
    let last_push = Mutex::new(None::<Instant>);
    let control_synchronized = std::sync::atomic::AtomicBool::new(
        control_client
            .as_ref()
            .is_some_and(crate::control::Client::has_live_connection),
    );
    // When a control sync last succeeded, in Unix seconds; 0 for never.
    // Reported beside `control_synchronized` so a client can say how long a
    // device has been out of sync, not only that it is (GitHub issue #657).
    let last_synchronized =
        std::sync::atomic::AtomicU64::new(if control_synchronized.load(Ordering::Relaxed) {
            unix_now_secs()
        } else {
            0
        });
    // When `refresh_netmap`'s loop last went round, in `now_ms(started)`; 0
    // until it first does (and forever on a node with no control client).
    // The main loop below watches it: GitHub issue #635 found that loop
    // silently stuck for 18 hours, leaving the netmap frozen and a tunnel
    // stop waiting on it forever.
    let netmap_progress = std::sync::atomic::AtomicU64::new(0);
    // A netmap fetch asked for from outside the refresh loop: by the wake
    // detector below, and by a relay worker that has run out of relays (#690).
    let refresh_request = RefreshRequest::default();
    let exit_node = config
        .exit_node_state_file
        .as_ref()
        .map(crate::exit_node::Selection::load)
        .transpose()?
        .map(Mutex::new);
    let selected_exit = exit_node.as_ref().and_then(|selection| {
        selection
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active()
            .map(str::to_owned)
    });
    if let Err(error) = reconcile_exit(
        &routes,
        &exit_policy,
        &tun,
        config,
        None,
        control_endpoint.as_deref(),
        selected_exit.as_deref(),
    ) {
        tracing::warn!("karstd: persisted exit selection is dormant: {error}");
    }

    announce(config, &tun, &socket, workers)?;

    let control = ipc::bind(socket_path)?;
    // A short accept timeout is what lets the control thread notice a shutdown
    // request; a blocking accept would hold the daemon open until someone
    // connected.
    control.set_nonblocking(true)?;
    // `run_with_adopted_fd`'s own doc comment has the reasoning. `try_send`
    // on a capacity-1 channel, not `send`: the receiver either is waiting
    // (common case, succeeds) or has already given up and moved on (its own
    // timeout elapsed) or was never sent at all (`run_with_control`'s
    // `None`) — none of those should block this thread for even an instant
    // on something the caller stopped caring about.
    if let Some(ready) = ready {
        let _ = ready.try_send(());
    }
    // GitHub issue #214: sent at the same point as `ready` above, for the
    // identical reason — `crates/karst-embed::MeshNode::start`'s first real
    // use of the handle it gets back is `status_json()` over this very
    // socket, so handing the handle out any earlier would reintroduce #161's
    // race in a new guise.
    if let Some(userspace_ready) = userspace_ready {
        if let Some(stack) = tun.userspace() {
            let _ = userspace_ready.try_send(stack);
        }
    }

    // The unprivileged status listener — absent unless `--status-socket` named
    // a path. Bound here, alongside the admin socket, so both fail startup
    // together rather than one of them silently never coming up.
    let status_control = status_socket_path
        .map(ipc::bind_unprivileged_status)
        .transpose()?;
    if let Some(listener) = &status_control {
        listener.set_nonblocking(true)?;
    }

    let started = Instant::now();
    // No mutex. The engine locks per peer internally — see its module docs and
    // PLAN.md §3.4. Wrapping it in one here would undo all of that.
    //
    // `Arc`, not a bare value, solely so `dns_engine` above can hold a
    // `'static`-safe handle for the DNS listener's detached background
    // threads to reach through — every other reference to `engine` in this
    // function is still an ordinary borrow, as it always was.
    let engine = Arc::new(Engine::new(config));
    if auditor.is_some() {
        engine.count_forwarded_usage();
    }
    let _ = dns_engine.set(Arc::clone(&engine));

    // Resurgence state, shared between the receive loop and the timer that drives
    // probing. A static roster has no server-issued handles or disco keys, so
    // reconciliation leaves it empty; a netmap roster immediately seeds its
    // direct endpoints as unconfirmed candidates.
    let disco = Mutex::new(disco::Disco::new(config.psk_epoch));
    let portmap = portmap::Shared::new(config.port_mapping);
    // The port the socket is *actually* bound to, which is not always the
    // configured one: a node listening on port 0 gets an ephemeral port, and a
    // candidate naming port 0 names nothing.
    let listen_port = socket
        .local_addr()
        .map_or(config.listen.port(), |a| a.port());
    {
        let mut state = disco
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.reconcile(config, now_ms(started));
        state.set_interfaces(&gather_interfaces(config), listen_port);
    }

    let relay = config.estavelles.first().cloned();
    let relay_node_id = config.node_id.clone();
    let relay_ca = config.estavelle_ca_file.clone();
    let relay_prefer_quic = config.prefer_quic_estavelle;
    // Keep bounded queues available before the first handshake, including
    // when service publication initially has no Ponor endpoint. The workers
    // wait without opening a connection until authenticated configuration arrives.
    let relay_dropped = Arc::new(AtomicU64::new(0));
    let (relay_out, relay_in, on_demand_in) = {
        let (tx, rx) = tokio::sync::mpsc::channel(RELAY_QUEUE);
        let (on_demand_tx, on_demand_rx) = tokio::sync::mpsc::channel(RELAY_QUEUE);
        (
            Some(RelaySender {
                queue: tx,
                on_demand: on_demand_tx,
                dropped: Arc::clone(&relay_dropped),
            }),
            Some(rx),
            Some(on_demand_rx),
        )
    };
    let relay_out = relay_out.as_ref();
    // §9.1. The engine routes by it, so it is set from the same value the relay
    // worker connects to rather than recomputed from the registry.
    engine.set_home_estavelle(relay.as_ref().map(|r| r.estavelle_id));

    // §9.1. The probes are per-connection state and the selector is the node's;
    // both are held here so every relay worker and the timer thread see the same
    // ones, and so a reconnection clears one relay's probes without clearing the
    // choice or anything another relay is waiting on.
    let rtt_probes = Mutex::new(crate::home::Probes::default());
    let home_selector = Mutex::new(crate::home::Selector::new());
    // Per-relay reachability, keyed by address — `bugreport`'s [[relay]]
    // section (plans/phase-6/08-observability.md §5 W6 item 3), beyond the
    // aggregate relay_dropped counter: which specific one, and since when.
    // Shared for the same reason rtt_probes/home_selector are: every relay
    // worker (the home connection and whichever on-demand ones are live)
    // writes into the one map a report reads from.
    let relay_health: Mutex<HashMap<String, Reachability>> = Mutex::new(HashMap::new());
    // §9.2. Which alternative is being measured, and when the next one's turn
    // comes. Only the timer thread touches it.
    let mut rotation = crate::home::Rotation::default();
    // How often a network change starts a sweep, how many of those ended in
    // a home-relay change, and how long they took — `metrics_report`'s
    // payload for GitHub issue #240. Written only by the timer thread,
    // alongside `rotation`; read through the `_ctl` handles taken below,
    // the same way every other counter here is.
    let home_sweeps_started = Arc::new(AtomicU64::new(0));
    let home_sweeps_changed = Arc::new(AtomicU64::new(0));
    let home_sweep_duration_ms_sum = Arc::new(AtomicU64::new(0));
    let home_sweep_duration_ms_count = Arc::new(AtomicU64::new(0));
    let mut sweep = SweepTracker::new(
        Arc::clone(&home_sweeps_started),
        Arc::clone(&home_sweeps_changed),
        Arc::clone(&home_sweep_duration_ms_sum),
        Arc::clone(&home_sweep_duration_ms_count),
    );

    // ADR-0045 §4b. `allowed_regions` is the refresh loop's own projection of
    // whatever netmap it currently holds — refreshed after every successful
    // sync, the same way `routes`/`gateway`/`dns_runtime` already are —
    // because `anchor_probe::run` cannot read `client.netmap()` itself: the
    // refresh loop owns the one `control::Client` value exclusively for the
    // daemon's lifetime. `anchor_rtt_pending` carries the opposite
    // direction: measurements queued here by the probe thread, drained by
    // the refresh loop right before its next request, mirroring how
    // `sessions` is built fresh from `engine.status()` on the same line.
    let allowed_regions = Mutex::new(crate::netmap::AllowedRegions::default());
    let anchor_rtt_pending: Mutex<Vec<pb::KarstAnchorRtt>> = Mutex::new(Vec::new());
    // ADR-0045 §4d. Identical shape and reasoning to the pair just above,
    // for ephemeral anchors instead of provider-region anchors.
    let ephemeral_anchors = Mutex::new(crate::netmap::EphemeralAnchors::default());
    let ephemeral_anchor_rtt_pending: Mutex<Vec<pb::KarstEphemeralAnchorRtt>> =
        Mutex::new(Vec::new());

    // Initial handshakes, before any thread starts.
    dispatch(
        engine.connect_all(now_ms(started), random_seed),
        &socket,
        &tun,
        relay_out,
    );

    // The local settings the netmap does not supply. Cloned once here because
    // the refresh thread needs them on every reconfiguration and they never
    // change.
    let local = || crate::config::LocalSettings {
        keys: Arc::clone(&config.keys),
        listen: config.listen,
        port_mapping: config.port_mapping,
        interface: config.interface.clone(),
        network_mode: config.network_mode,
        dns: config.dns.clone(),
        userspace_socks5_listen: config.userspace_socks5_listen,
        userspace_publish: config.userspace_publish.clone(),
        nat64: config.nat64,
        metrics_listen: config.metrics_listen,
        tracing_collector: config.tracing_collector.as_ref().map(|c| c.address),
        tracing_collector_server_name: config
            .tracing_collector
            .as_ref()
            .map(|c| c.server_name.clone()),
        tracing_collector_pin_hex: config
            .tracing_collector
            .as_ref()
            .and_then(|c| c.pin)
            .map(|pin| crate::config::encode_hex(&pin)),
        estavelle_ca_file: config.estavelle_ca_file.clone(),
        prefer_quic_estavelle: config.prefer_quic_estavelle,
        exit_node_state_file: config.exit_node_state_file.clone(),
        // Read on every rebuild, not captured once: `karst aven exit use`
        // changes it at run time and marks the selection for the refresh
        // loop to apply (#591).
        selected_exit: exit_node.as_ref().and_then(|selection| {
            selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active()
                .map(str::to_owned)
        }),
        aven_forwarding: config.aven_forwarding,
        datapath_workers: config.datapath_workers,
        anchor_probe_enabled: config.anchor_probe_enabled,
    };
    // The control client owns the ML-DSA identity. Clone its `Arc` before the
    // refresh worker takes ownership of the client, so the relay reader can
    // authenticate independently without reading the secret file again.
    let relay_identity = control_client
        .as_ref()
        .map(crate::control::Client::relay_identity);

    // Everything a Ponor connection needs that does not depend on *which* relay
    // it is. Built before the scope, because the on-demand connections of
    // §9.1's second rule are dialed while the daemon runs and each needs the
    // same set.
    let relay_common = relay_identity
        .zip(relay_out)
        .map(|(identity, relayed)| RelayCommon {
            shutdown,
            rtt: &rtt_probes,
            home: &home_selector,
            identity,
            node_id: relay_node_id,
            estavelle_ca_file: relay_ca,
            prefer_quic_estavelle: relay_prefer_quic,
            disco: &disco,
            engine: &engine,
            socket: &socket,
            tun: &tun,
            relayed,
            started,
            relay_health: &relay_health,
            refresh: &refresh_request,
        });

    std::thread::scope(|scope| {
        if let Some(listen) = config.metrics_listen {
            // Loopback-only is already enforced at config load time
            // (config::validate_metrics_listen) — this just starts the
            // listener an operator asked for.
            scope.spawn(move || {
                if let Err(e) = crate::metrics_http::serve(listen, socket_path, shutdown) {
                    tracing::error!(%listen, error = %e, "metrics HTTP listener stopped");
                }
            });
        }
        if let Some(listen) = config.userspace_socks5_listen {
            // Configuration validation guarantees this is the userspace
            // variant. Keep the endpoint inside the scoped daemon lifetime so
            // it cannot survive the packet engine it depends on.
            if let Some(stack) = tun.userspace() {
                scope.spawn(move || {
                    if let Err(e) = crate::socks5::serve(&stack, listen, shutdown) {
                        tracing::warn!("karstd: userspace SOCKS5 listener {listen} stopped: {e}");
                    }
                });
            }
        }
        // The inbound half. One thread per published port: each holds a
        // listening socket on the stack, and a port whose backend is down must
        // not stop the others being reachable.
        for entry in &config.userspace_publish {
            if let Some(stack) = tun.userspace() {
                let (port, to) = (entry.port, entry.to);
                // Named at startup, because a node's inbound surface is
                // something an operator should be able to read out of the log
                // rather than reconstruct from the configuration file.
                tracing::info!(overlay_port = port, destination = %to, "publishing overlay port");
                scope.spawn(move || crate::publish::serve(&stack, port, to, shutdown));
            }
        }

        // ── datapath workers ─────────────────────────────────────────────────
        // Worker 0 is `tun`/`socket`, the pair every daemon has always had;
        // `extra_workers` (empty unless `node.datapath_workers` asked for more
        // and the platform granted it — see `effective_datapath_workers`)
        // holds the rest. Each gets both directions, on its own two threads,
        // exactly as worker 0 always did — see `host_to_tunnel_worker`'s doc
        // comment for why running N of these is what karst-net/karst#118 is.
        let egress = Egress { relay: relay_out };
        let engine_host = &engine;
        let socket_host = &socket;
        let tun_host = &tun;
        scope.spawn(move || {
            host_to_tunnel_worker(
                shutdown,
                started,
                engine_host,
                tun_host,
                socket_host,
                egress,
            );
        });
        for (worker_tun, worker_socket) in &extra_workers {
            let engine_w = &engine;
            scope.spawn(move || {
                host_to_tunnel_worker(
                    shutdown,
                    started,
                    engine_w,
                    worker_tun,
                    worker_socket,
                    egress,
                );
            });
        }

        // ── the relay ─────────────────────────────────────────────────────
        // Both protocols and both directions. Resurgence's rendezvous made this
        // connection necessary; PHREATIC's fallback is what makes a peer with
        // no direct path reachable rather than merely known about.
        if let (Some(common), Some(mut relay_in), Some(on_demand_in)) =
            (relay_common.as_ref(), relay_in, on_demand_in)
        {
            scope.spawn(move || {
                while !common.shutdown.requested() {
                    if let Some(relay) = first_eligible_home(&common.engine.estavelles()) {
                        common.engine.set_home_estavelle(Some(relay.estavelle_id));
                        relay_worker(
                            RelayContext {
                                common,
                                relay,
                                role: RelayRole::Home,
                            },
                            relay_in,
                        );
                        return;
                    }
                    while relay_in.try_recv().is_ok() {}
                    std::thread::sleep(TICK);
                }
            });
            // §9.1's second rule. Its own thread, which dials the relays peers
            // published and closes them again when they fall idle — the home
            // connection must not be stalled behind a handshake with a relay
            // this node has never spoken to.
            scope.spawn(move || on_demand_hub(scope, common, on_demand_in));
        }

        // ── tunnel → host ──────────────────────────────────────────────────
        let disco_rx = &disco;
        let engine_rx = &engine;
        let socket_rx = &socket;
        let tun_rx = &tun;
        scope.spawn(move || {
            tunnel_to_host_worker(
                shutdown, started, disco_rx, engine_rx, tun_rx, socket_rx, egress,
            );
        });
        for (worker_tun, worker_socket) in &extra_workers {
            let disco_w = &disco;
            let engine_w = &engine;
            scope.spawn(move || {
                tunnel_to_host_worker(
                    shutdown,
                    started,
                    disco_w,
                    engine_w,
                    worker_tun,
                    worker_socket,
                    egress,
                );
            });
        }

        // ── control socket ─────────────────────────────────────────────────
        let engine_ctl = &engine;
        let tun_ctl = &tun;
        let socket_ctl = &socket;
        let portmap_state = &portmap;
        let dns_runtime_ctl = &dns_runtime;
        let dns_host_ctl = &dns_host;
        let routes_ctl = &routes;
        let exit_node_ctl = exit_node.as_ref();
        let exit_policy_ctl = &exit_policy;
        let control_endpoint_ctl = control_endpoint.as_deref();
        let gateway_ctl = &gateway;
        let gateway_error_ctl = &gateway_error;
        let last_push_ctl = &last_push;
        let control_synchronized_ctl = &control_synchronized;
        let last_synchronized_ctl = &last_synchronized;
        let disco_ctl = &disco;
        let relay_health_ctl = &relay_health;
        let home_sweeps_started_ctl = &home_sweeps_started;
        let home_sweeps_changed_ctl = &home_sweeps_changed;
        let home_sweep_duration_ms_sum_ctl = &home_sweep_duration_ms_sum;
        let home_sweep_duration_ms_count_ctl = &home_sweep_duration_ms_count;
        // A second handle: the block below moves `relay_dropped` itself into
        // this closure, so anything after it needs its own `Arc`.
        let relay_dropped_status = Arc::clone(&relay_dropped);
        let audit_flush_ctl = audit_flush.as_ref();
        #[cfg(unix)]
        if let Some(flush) = audit_flush_ctl {
            scope.spawn(move || {
                save_audit_on_signal(shutdown, flush, socket_path, status_socket_path);
            });
        }
        scope.spawn(move || {
            while !shutdown.requested() {
                // `_`, not `()`: the second tuple element is a real
                // `SocketAddr` on Unix and only `()` on Windows
                // (`karst_ipc::Listener::accept` has no peer address to
                // give), so `_` is the one pattern valid on both.
                #[allow(clippy::ignored_unit_patterns)]
                match control.accept() {
                    Ok((mut stream, _)) => {
                        // Back to blocking for the conversation itself: the
                        // non-blocking flag is inherited by accepted sockets,
                        // and a partial read here would be reported as an error
                        // rather than waited on.
                        let _ = stream.set_nonblocking(false);
                        let handled = ipc::serve(&mut stream, |command| {
                            if matches!(
                                command,
                                ipc::Command::ExitList
                                    | ipc::Command::ExitUse(_)
                                    | ipc::Command::ExitDisable
                            ) {
                                let current = engine_ctl.config();
                                return exit_node_command(
                                    &command,
                                    exit_node_ctl,
                                    &current,
                                    routes_ctl,
                                    exit_policy_ctl,
                                    tun_ctl,
                                    engine_ctl,
                                    control_endpoint_ctl,
                                );
                            }
                            if let ipc::Command::DnsQuery(name) = &command {
                                return dns_query_report(config, name);
                            }
                            if command == ipc::Command::DnsStatus {
                                let runtime = dns_runtime_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let listener_live = runtime.is_some();
                                let cache = runtime.as_ref().map(crate::dns::Runtime::cache_stats);
                                let failures = runtime
                                    .as_ref()
                                    .map_or_default(crate::dns::Runtime::recent_failures);
                                let host = dns_host_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let host_state = host.observe().unwrap_or("observation failed");
                                return dns_report(
                                    config,
                                    listener_live,
                                    host.mechanism(),
                                    host_state,
                                    host.search_list(),
                                    cache,
                                    &failures,
                                );
                            }
                            if command == ipc::Command::Metrics {
                                let current = engine_ctl.config();
                                let selected = exit_node_ctl.and_then(|state| {
                                    state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .active()
                                        .map(str::to_owned)
                                });
                                let exit_route_active = exit_policy_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .active()
                                    && exit_peer_established(
                                        &current,
                                        selected.as_deref(),
                                        engine_ctl,
                                    );
                                let gateway_active = gateway_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .active();
                                let active_exit = active_exit_route(
                                    &current,
                                    selected.as_deref(),
                                    exit_route_active,
                                );
                                let mut report = metrics_report(
                                    &engine_ctl.stats(),
                                    relay_dropped.load(Ordering::Relaxed),
                                    current.route_offers.len(),
                                    gateway_active,
                                    active_exit.is_some(),
                                    HomeSweepMetrics {
                                        started: home_sweeps_started_ctl.load(Ordering::Relaxed),
                                        changed: home_sweeps_changed_ctl.load(Ordering::Relaxed),
                                        duration_ms_sum: home_sweep_duration_ms_sum_ctl
                                            .load(Ordering::Relaxed),
                                        duration_ms_count: home_sweep_duration_ms_count_ctl
                                            .load(Ordering::Relaxed),
                                    },
                                );
                                report.push_str(&gateway_health_metrics(&current, gateway_active));
                                return report;
                            }
                            if matches!(
                                command,
                                ipc::Command::FileSend { .. }
                                    | ipc::Command::FileAccept { .. }
                                    | ipc::Command::FileReject { .. }
                                    | ipc::Command::FilePending
                                    | ipc::Command::FileReceipts
                            ) {
                                return file_transfer_command(
                                    &command, engine_ctl, socket_ctl, tun_ctl, relay_out, started,
                                );
                            }
                            if matches!(
                                command,
                                ipc::Command::AvenStatus | ipc::Command::StatusJson
                            ) {
                                let current = engine_ctl.config();
                                let selected = exit_node_ctl.and_then(|state| {
                                    state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .active()
                                        .map(str::to_owned)
                                });
                                let exit_route_active = exit_policy_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .active()
                                    && exit_peer_established(
                                        &current,
                                        selected.as_deref(),
                                        engine_ctl,
                                    );
                                let gateway_active = gateway_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .active();
                                let gateway_error = gateway_error_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .clone();
                                let installed_routes = routes_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .installed()
                                    .clone();
                                if command == ipc::Command::AvenStatus {
                                    return routing_report(
                                        &current,
                                        selected.as_deref(),
                                        exit_route_active,
                                        gateway_active,
                                        gateway_error.as_deref(),
                                        &installed_routes,
                                    );
                                }
                                return status_json(
                                    config,
                                    engine_ctl,
                                    &Attachment {
                                        name: tun_ctl.name(),
                                        mtu: tun_ctl.mtu(),
                                        sockets: tun_ctl
                                            .userspace()
                                            .map(|stack| stack.socket_count()),
                                        unreachable_family: socket_ctl
                                            .is_ipv4_only()
                                            .then(|| socket_ctl.unreachable_family()),
                                    },
                                    started,
                                    &relay_dropped,
                                    Some(portmap_state.snapshot()),
                                    Some(ControlJson {
                                        control_synchronized: control_synchronized_ctl
                                            .load(Ordering::Relaxed),
                                        last_synchronized_unix: match last_synchronized_ctl
                                            .load(Ordering::Relaxed)
                                        {
                                            0 => None,
                                            secs => Some(secs),
                                        },
                                        control_peers: current.peers.len(),
                                        routing: routing_json(
                                            &current,
                                            selected.as_deref(),
                                            exit_route_active,
                                            gateway_active,
                                            gateway_error.as_deref(),
                                            &installed_routes,
                                            &engine_ctl.recorded_routes(),
                                        ),
                                        discovery: DiscoveryJson::of(disco_ctl),
                                    }),
                                );
                            }
                            let mut output = report(
                                &command,
                                config,
                                engine_ctl,
                                Attachment {
                                    name: tun_ctl.name(),
                                    mtu: tun_ctl.mtu(),
                                    sockets: tun_ctl.userspace().map(|stack| stack.socket_count()),
                                    unreachable_family: socket_ctl
                                        .is_ipv4_only()
                                        .then(|| socket_ctl.unreachable_family()),
                                },
                                started,
                                &relay_dropped,
                                Some(portmap_state.snapshot()),
                                BugReportExtras {
                                    since_last_push: last_push_ctl
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .map(|at| at.elapsed()),
                                    // Snapshotted regardless of which command
                                    // this is — cheap (a handful of entries,
                                    // an uncontended lock) and keeps `report`
                                    // itself free of a command-specific
                                    // branch that would otherwise have to
                                    // live here instead.
                                    relay_health: relay_health_ctl
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .iter()
                                        .map(|(k, v)| (k.clone(), *v))
                                        .collect(),
                                },
                            );
                            if command == ipc::Command::Status {
                                output = format!(
                                    "control_synchronized = {}\ncontrol_peers = {}\n{output}",
                                    control_synchronized_ctl.load(Ordering::Relaxed),
                                    engine_ctl.config().peers.len()
                                );
                                output.push_str(&discovery_report(&DiscoveryJson::of(disco_ctl)));
                            }
                            if matches!(command, ipc::Command::Status | ipc::Command::BugReport) {
                                let current = engine_ctl.config();
                                let selected = exit_node_ctl.and_then(|state| {
                                    state
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .active()
                                        .map(str::to_owned)
                                });
                                let exit_route_active = exit_policy_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .active()
                                    && exit_peer_established(
                                        &current,
                                        selected.as_deref(),
                                        engine_ctl,
                                    );
                                let gateway_active = gateway_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .active();
                                let gateway_error = gateway_error_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .clone();
                                let installed_routes = routes_ctl
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .installed()
                                    .clone();
                                output.push_str(&routing_report(
                                    &current,
                                    selected.as_deref(),
                                    exit_route_active,
                                    gateway_active,
                                    gateway_error.as_deref(),
                                    &installed_routes,
                                ));
                            }
                            output
                        });
                        if matches!(handled, Ok(Some(ipc::Command::Down))) {
                            if let Some(flush) = audit_flush_ctl {
                                flush.run();
                            }
                            shutdown.request();
                            stop(socket_path, status_socket_path);
                        }
                    }
                    // Nothing waiting. Sleeping beats spinning, and the
                    // latency is irrelevant for an administrative socket.
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(TICK);
                    }
                    Err(_) => std::thread::sleep(TICK),
                }
            }
        });

        // ── unprivileged status socket ───────────────────────────────────────
        //
        // Present only when `status_socket_path` was `Some` — see
        // `ipc::bind_unprivileged_status`'s module note. Serves exactly one
        // thing, `status`, regardless of what is sent: not `down`, not
        // `bugreport`, nothing a local user without `sudo` should be able to
        // reach through the socket the admin thread above owns.
        if let Some(status_listener) = &status_control {
            scope.spawn(move || {
                while !shutdown.requested() {
                    // See the admin-socket accept loop above for why `_`
                    // rather than `()`.
                    #[allow(clippy::ignored_unit_patterns)]
                    match status_listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = ipc::serve(&mut stream, |command| {
                                if !matches!(
                                    command,
                                    ipc::Command::Status | ipc::Command::StatusJson
                                ) {
                                    return "error = \"this socket serves status only\"\n"
                                        .to_owned();
                                }
                                if command == ipc::Command::StatusJson {
                                    // No `control` section: this socket has
                                    // no access to control-plane/routing
                                    // state, only the same subset
                                    // `Command::Status` already gives it —
                                    // see `ipc.rs`'s module note on why it
                                    // exists apart from the admin socket.
                                    return status_json(
                                        config,
                                        engine_ctl,
                                        &Attachment {
                                            name: tun_ctl.name(),
                                            mtu: tun_ctl.mtu(),
                                            sockets: tun_ctl
                                                .userspace()
                                                .map(|stack| stack.socket_count()),
                                            unreachable_family: socket_ctl
                                                .is_ipv4_only()
                                                .then(|| socket_ctl.unreachable_family()),
                                        },
                                        started,
                                        &relay_dropped_status,
                                        Some(portmap_state.snapshot()),
                                        None,
                                    );
                                }
                                report(
                                    &ipc::Command::Status,
                                    config,
                                    engine_ctl,
                                    Attachment {
                                        name: tun_ctl.name(),
                                        mtu: tun_ctl.mtu(),
                                        sockets: tun_ctl
                                            .userspace()
                                            .map(|stack| stack.socket_count()),
                                        unreachable_family: socket_ctl
                                            .is_ipv4_only()
                                            .then(|| socket_ctl.unreachable_family()),
                                    },
                                    started,
                                    &relay_dropped_status,
                                    Some(portmap_state.snapshot()),
                                    BugReportExtras {
                                        since_last_push: last_push_ctl
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .map(|at| at.elapsed()),
                                        relay_health: relay_health_ctl
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .iter()
                                            .map(|(k, v)| (k.clone(), *v))
                                            .collect(),
                                    },
                                )
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(TICK);
                        }
                        Err(_) => std::thread::sleep(TICK),
                    }
                }
            });
        }

        // ── netmap refresh ─────────────────────────────────────────────────
        if let Some(client) = control_client {
            // Only `client` is moved; everything else is shared with the other
            // threads, so it is borrowed explicitly rather than captured.
            let engine_refresh = &engine;
            let socket_refresh = &socket;
            let tun_refresh = &tun;
            let local_refresh = &local;
            let routes_refresh = &routes;
            let disco_refresh = &disco;
            let home_refresh = &home_selector;
            let dns_refresh = &dns_runtime;
            let dns_hook_refresh = &dns_hook;
            let dns_host_refresh = &dns_host;
            let exit_node_refresh = exit_node.as_ref();
            let gateway_refresh = &gateway;
            let gateway_error_refresh = &gateway_error;
            let exit_policy_refresh = &exit_policy;
            let control_endpoint_refresh = control_endpoint.as_deref();
            let last_push_refresh = &last_push;
            let control_synchronized_refresh = &control_synchronized;
            let last_synchronized_refresh = &last_synchronized;
            let netmap_progress_refresh = &netmap_progress;
            let refresh_request_refresh = &refresh_request;
            let allowed_regions_refresh = &allowed_regions;
            let anchor_rtt_refresh = &anchor_rtt_pending;
            let ephemeral_anchors_refresh = &ephemeral_anchors;
            let ephemeral_anchor_rtt_refresh = &ephemeral_anchor_rtt_pending;
            let audit_refresh = auditor.zip(audit_flush.as_ref());
            scope.spawn(move || {
                refresh_netmap(
                    client,
                    audit_refresh,
                    shutdown,
                    engine_refresh,
                    socket_refresh,
                    tun_refresh,
                    started,
                    local_refresh,
                    routes_refresh,
                    disco_refresh,
                    home_refresh,
                    exit_policy_refresh,
                    control_endpoint_refresh,
                    dns_refresh,
                    dns_hook_refresh,
                    exit_node_refresh,
                    dns_host_refresh,
                    gateway_refresh,
                    gateway_error_refresh,
                    relay_out,
                    last_push_refresh,
                    control_synchronized_refresh,
                    last_synchronized_refresh,
                    netmap_progress_refresh,
                    refresh_request_refresh,
                    allowed_regions_refresh,
                    anchor_rtt_refresh,
                    ephemeral_anchors_refresh,
                    ephemeral_anchor_rtt_refresh,
                );
            });

            // ADR-0045 §4b/§4d. Opt-in, one flag gating both: a node that has
            // not set `[probe] anchor_probe` spawns neither thread here, so it
            // never resolves a single provider hostname and never connects to
            // a single ephemeral anchor either.
            if config.anchor_probe_enabled {
                let allowed_regions_probe = &allowed_regions;
                let anchor_rtt_probe = &anchor_rtt_pending;
                scope.spawn(move || {
                    crate::anchor_probe::run(allowed_regions_probe, anchor_rtt_probe, shutdown);
                });

                let ephemeral_anchors_probe = &ephemeral_anchors;
                let ephemeral_anchor_rtt_probe = &ephemeral_anchor_rtt_pending;
                // Wall-clock, not `started` (an `Instant`): the stagger
                // offset must align to the same wall-clock window
                // boundaries the scheduler computes independently, and an
                // `Instant` carries no relationship to wall-clock time.
                let process_start_unix_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                scope.spawn(move || {
                    crate::ephemeral_anchor_probe::run(
                        ephemeral_anchors_probe,
                        ephemeral_anchor_rtt_probe,
                        process_start_unix_secs,
                        shutdown,
                    );
                });
            }
        }

        // ── explicit port mapping ──────────────────────────────────────────
        if config.port_mapping {
            let disco_pm = &disco;
            let portmap_state = &portmap;
            let listen = socket.local_addr().unwrap_or(config.listen);
            scope.spawn(move || {
                portmap::run(portmap_state, disco_pm, shutdown, listen, listen_port);
            });
        }

        // ── timers ─────────────────────────────────────────────────────────
        let mut next_scan = Instant::now() + INTERFACE_SCAN;
        // §9.1. First probe promptly: a node that has just started has nothing
        // published, and peers cannot reach it until it does.
        let mut next_probe = Instant::now() + Duration::from_secs(2);
        // A laptop that suspends comes back on a network its measurements do
        // not describe. This is what turns that into promptness rather than a
        // wait for whichever timer fires first — see `crate::wake`.
        let mut wake = crate::wake::Detector::new();
        let mut netmap_stalled = false;
        while !shutdown.requested() {
            std::thread::sleep(TICK);
            let now = now_ms(started);
            netmap_stalled = watch_netmap_progress(
                netmap_progress.load(Ordering::Relaxed),
                now,
                netmap_stalled,
                &control_synchronized,
            );
            // **Before the scan, deliberately.** Setting `next_scan` into the
            // past here is what makes the enumeration below happen on this tick
            // instead of up to fifteen seconds later, and re-enumerating is the
            // first thing a resumed machine needs: the addresses discovery is
            // about to advertise are the ones it has now.
            if let Some(gap) = wake.tick() {
                tracing::warn!(
                    "karstd: this machine did not run for {} s — re-enumerating \
                     interfaces and rediscovering every peer path",
                    gap.as_secs()
                );
                next_scan = Instant::now();
                // The netmap may be as stale as the paths: relays and exits
                // replaced while this machine slept are only learned from a
                // fetch, and the refresh timer runs on a clock that stood
                // still through the sleep (#690).
                refresh_request.woke();
                // The relay is a path too, and the connection carrying it went
                // with the rest. Re-measuring promptly is what keeps a node
                // that woke on a worse network from staying on a relay it can
                // no longer reach.
                next_probe = Instant::now();
                rotation.network_changed();
                sweep.began(now);
                disco
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rediscover(now);
            }
            // Interfaces change — a laptop moves between networks, a VPN comes
            // up, DHCP renews. Re-enumerating on a slow timer rather than on
            // every tick keeps a netlink dump off the 100 ms path, and
            // `set_interfaces` schedules an advertisement only when the list
            // actually moved, so a stable host pays nothing for this.
            if Instant::now() >= next_scan {
                next_scan = Instant::now() + INTERFACE_SCAN;
                let moved = disco
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .set_interfaces(&gather_interfaces(&engine.config()), listen_port);
                // **The relay is a path too.** A roam leaves every latency
                // measured so far describing a network this node is no longer
                // on, and without this the rotation would come round to a
                // better relay on its own schedule, tens of minutes later.
                if moved {
                    tracing::info!("karstd: interfaces changed; re-measuring home relays");
                    rotation.network_changed();
                    sweep.began(now);
                    next_probe = Instant::now();
                }
            }
            dispatch(engine.poll(now, random_seed), &socket, &tun, relay_out);
            if Instant::now() >= next_probe {
                probe_relays(
                    &rtt_probes,
                    &home_selector,
                    &mut rotation,
                    &mut sweep,
                    &engine,
                    relay_out,
                    now,
                    random_seed,
                );
                // After the round, not before: the round is what ends a sweep,
                // and the gap that follows depends on whether it did.
                next_probe = Instant::now() + rotation.interval();
            }
            sync_relay_latency(&disco, &home_selector, now);
            let own_endpoints = disco
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .own_endpoints();
            engine.set_own_endpoints(&own_endpoints);
            dispatch(
                disco_poll(&disco, &engine, now, relay_out),
                &socket,
                &tun,
                relay_out,
            );
            if apply_disco_paths(&disco, &engine) {
                let current = engine.config();
                let selected = exit_node.as_ref().and_then(|selection| {
                    selection
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .active()
                        .map(str::to_owned)
                });
                if let Err(error) = reconcile_exit(
                    &routes,
                    &exit_policy,
                    &tun,
                    &current,
                    Some(&engine),
                    control_endpoint.as_deref(),
                    selected.as_deref(),
                ) {
                    tracing::warn!(
                        "karstd: exit selection is dormant after an endpoint change: {error}"
                    );
                }
            }
        }
    });

    // The socket file outlives the process unless removed. Leaving it behind
    // makes the next start look like a stale-socket recovery rather than a
    // clean one.
    let _ = std::fs::remove_file(socket_path);
    if let Some(path) = status_socket_path {
        let _ = std::fs::remove_file(path);
    }
    if let Some(runtime) = dns_runtime
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
    {
        runtime.stop();
    }
    if let Err(error) = dns_host
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .shutdown()
    {
        tracing::warn!(error = %error, "DNS host cleanup failed");
    }
    Ok(())
}

/// Advance Resurgence's timers and turn its intents into I/O.
///
/// Resurgence owns reachability discovery, while the run loop owns the shared socket;
/// keeping the conversion here prevents the sans-io discovery crate from
/// acquiring an I/O dependency.
///
/// Probes come back as ordinary UDP output. Candidate advertisements go over
/// the relay (§7.3) and are handed to `advertise`, which belongs to the relay
/// worker — the only thread that owns a Ponor connection.
fn disco_poll(
    disco: &Mutex<disco::Disco>,
    engine: &Engine,
    now_ms: u64,
    relay: Option<&RelaySender>,
) -> Output {
    let mut state = disco
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let out = state.poll(now_ms, || {
        let seed = random_seed();
        let mut tx = [0u8; 12];
        tx.copy_from_slice(&seed[..12]);
        TxId(tx)
    });
    drop(state);

    if let Some(relay) = relay {
        for (destination, payload) in out.relayed {
            // A full queue drops rather than blocks. This is the timer thread:
            // waiting on a relay that has gone away would stop PHREATIC's own
            // timers, turning a relay outage into a tunnel outage. A dropped
            // advertisement costs one rendezvous attempt, and the next one is
            // five seconds away.
            //
            // **Routed like the data, by §9.1's rules.** A rendezvous sent to a
            // relay the peer is not on reaches nobody, and the direct path it
            // would have opened is the one thing that makes this connection
            // temporary — so an advertisement that took the wrong relay would
            // leave the pair on the relay path for as long as they both ran.
            relay.send_via(engine.relay_for(destination), destination, &payload);
        }
    }

    Output {
        // **Always direct.** A probe exists to prove a NAT binding on the
        // shared datapath socket (§4); one sent through the relay would prove
        // the relay is reachable, which was never in doubt.
        datagrams: out
            .datagrams
            .into_iter()
            .map(|(d, to)| (d, Via::Direct(to)))
            .collect(),
        packets: Vec::new(),
        files_received: Vec::new(),
    }
}

/// How often the host's interface addresses are re-enumerated.
const INTERFACE_SCAN: Duration = Duration::from_secs(15);

/// One network-change sweep, timed and counted for `metrics_report` —
/// GitHub issue #240.
///
/// **Lives beside `rotation`, in the same thread.** A sweep's start, whatever
/// home-relay change it produces, and its end are all decided across separate
/// calls to [`crate::home::Rotation::network_changed`] and
/// [`crate::home::Rotation::round`] — `home.rs` is sans-clock on purpose and
/// proves none of this, so the timer loop is the only place that sees a whole
/// sweep from start to finish.
struct SweepTracker {
    /// When the sweep in progress began, in `probe_relays`'s own clock.
    /// `None` outside a sweep.
    started_at: Option<u64>,
    /// Whether the home relay has changed since the sweep began.
    changed: bool,
    started: Arc<AtomicU64>,
    changed_total: Arc<AtomicU64>,
    duration_ms_sum: Arc<AtomicU64>,
    duration_ms_count: Arc<AtomicU64>,
}

impl SweepTracker {
    fn new(
        started: Arc<AtomicU64>,
        changed_total: Arc<AtomicU64>,
        duration_ms_sum: Arc<AtomicU64>,
        duration_ms_count: Arc<AtomicU64>,
    ) -> Self {
        Self {
            started_at: None,
            changed: false,
            started,
            changed_total,
            duration_ms_sum,
            duration_ms_count,
        }
    }

    /// A network change just started a new sweep.
    ///
    /// A sweep already in progress is abandoned rather than finished: it was
    /// interrupted before it measured what it set out to, so its partial
    /// duration describes nothing real and must not be recorded. This is
    /// `Rotation::network_changed`'s own rule — measure sooner, not decide
    /// sooner — applied to the metric instead of the choice.
    fn began(&mut self, now_ms: u64) {
        self.started_at = Some(now_ms);
        self.changed = false;
        self.started.fetch_add(1, Ordering::Relaxed);
    }

    /// This round's home-relay change, if any, counts toward the sweep it
    /// happened in. `was_sweeping` is `Rotation::sweeping` as it stood
    /// *before* this round's `Rotation::round`, which is what the change
    /// `Selector::select` just settled actually belongs to.
    fn observed_change(&mut self, was_sweeping: bool, changed: bool) {
        if was_sweeping && changed {
            self.changed = true;
        }
    }

    /// `Rotation::round` just ran; record the sweep if that is what ended
    /// it — whether because every candidate had its turn, or cut short by
    /// the registry shrinking to nothing. Either way the sweep is over and
    /// its duration is real, so both are recorded alike.
    fn round_ended(&mut self, was_sweeping: bool, is_sweeping: bool, now_ms: u64) {
        if !was_sweeping || is_sweeping {
            return;
        }
        if let Some(start) = self.started_at.take() {
            self.duration_ms_sum
                .fetch_add(now_ms.saturating_sub(start), Ordering::Relaxed);
            self.duration_ms_count.fetch_add(1, Ordering::Relaxed);
        }
        if std::mem::take(&mut self.changed) {
            self.changed_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Measure the relay this node holds and one alternative, and settle §9.1's
/// choice.
///
/// **Both halves are needed for §9.2 to be able to say anything.** The
/// incumbent's number alone can only confirm the choice already made; a
/// challenger needs its own, on the same rounds, or the sustained-margin rule
/// has nothing to compare. So one alternative at a time is dialed and measured
/// for a window long enough for the hysteresis to act ([`crate::home::Rotation`]),
/// and let go again — a Ponor connection to every relay in the registry would
/// cost a TLS and ML-DSA-87 handshake apiece and defeat the point of choosing
/// one.
#[allow(clippy::too_many_arguments)]
fn probe_relays(
    rtt: &Mutex<crate::home::Probes>,
    home: &Mutex<crate::home::Selector>,
    rotation: &mut crate::home::Rotation,
    sweep: &mut SweepTracker,
    engine: &Engine,
    relay: Option<&RelaySender>,
    now_ms: u64,
    rand: impl Fn() -> [u8; 32],
) {
    let Some(relay) = relay else {
        return;
    };
    // ADR-0080 (#682): a retiring Estavelle is not somewhere to be homed while
    // there is anywhere else. Leaving it out of what the selector may hold
    // makes `retain` release a choice on one, and the worker then moves.
    let registry = eligible_homes(&engine.estavelles());

    // Read before `Rotation::round` below, which is the only thing that can
    // end a sweep: whether the change this round produces belongs to one
    // depends on the state the sweep was in when the round started.
    let was_sweeping = rotation.sweeping();

    // Settle whatever the last round measured before asking again, so the
    // choice reflects answers rather than questions.
    // The relay the connection is actually on, which is what a `Pong` arriving
    // on it will be credited to. Between a choice moving and the worker
    // following it these differ for a round, and recording the probe against
    // the wrong one would lose the measurement.
    let held = engine.home_estavelle();
    let (chosen, changed) = {
        let mut home = home
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A relay the netmap has withdrawn is not somewhere peers are told to
        // look, so it must not go on being held or measured.
        home.retain(&registry);
        // **The relay already held is an incumbent, not a blank slate.** A
        // daemon connects to one before anything has been measured, and
        // `select`'s first selection is immediate because there is normally
        // nothing to defend — so without this the first round would hand the
        // node to whichever alternative happened to answer faster once, and
        // every restart would be a coin toss paid for in netmap updates.
        if let Some(held) = held.filter(|_| home.chosen().is_none()) {
            if registry.contains(&held) {
                home.hold(held);
            }
        }
        home.select()
    };
    sweep.observed_change(was_sweeping, changed);
    if changed {
        tracing::warn!(
            "karstd: home relay is now {}",
            chosen.map_or_else(|| "none".to_owned(), |id| hex_short(&id))
        );
    }

    if let Some(held) = held {
        send_probe(rtt, relay, None, held, now_ms, &rand);
    }

    // Everything but the relay already being measured on the home connection.
    // Probing it twice would compare it against itself.
    let candidates: Vec<crate::home::RelayId> = registry
        .into_iter()
        .filter(|id| Some(*id) != held)
        .collect();
    let candidate = rotation.round(&candidates);
    // After the round, not before: the round is what ends a sweep.
    sweep.round_ended(was_sweeping, rotation.sweeping(), now_ms);
    if let Some(candidate) = candidate {
        send_probe(rtt, relay, Some(candidate), candidate, now_ms, &rand);
    }
}

/// Mint a token, record it against `relay`, and send it — if that relay is
/// answering at all.
///
/// `queue` is `None` for the home connection and `Some` for one the on-demand
/// pool holds; `relay` is what the answer will be credited to, and the two are
/// separate because the home queue's connection is named by the worker rather
/// than by the caller.
fn send_probe(
    rtt: &Mutex<crate::home::Probes>,
    sender: &RelaySender,
    queue: Option<RelayId>,
    relay: crate::home::RelayId,
    now_ms: u64,
    rand: &impl Fn() -> [u8; 32],
) {
    let seed = rand();
    let Some(token) = seed
        .first_chunk::<{ crate::relay::PING_TOKEN_LEN }>()
        .copied()
    else {
        return;
    };
    let admitted = {
        let mut rtt = rtt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rtt.sent(relay, token, now_ms)
    };
    // A relay with probes already outstanding is one that is not answering.
    // Sending more would measure this node's willingness to ask rather than
    // the relay's willingness to reply.
    if admitted {
        sender.ping(queue, token);
    }
}

/// Put one queued item on the wire.
async fn write_relayed(
    sender: &mut crate::relay::Sender,
    item: Relayed,
) -> Result<(), crate::relay::ConnectError> {
    match item {
        Relayed::Packet {
            destination,
            payload,
        } => sender.send_packet(destination, &payload).await,
        Relayed::Ping(token) => sender.ping(token).await,
        Relayed::Pong(token) => sender.pong(token).await,
        // The connection was the request. Nothing goes on the wire.
        Relayed::Hold => Ok(()),
    }
}

/// The first four bytes of an id, for a log line.
fn hex_short(id: &[u8]) -> String {
    use std::fmt::Write as _;
    id.iter().take(4).fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The addresses this node offers as candidates — `spec/resurgence-v1.md` §7.3.
///
/// `karst_tun::local_addresses` has already dropped what a peer could not
/// reach at all — loopback, link-local, tentative, deprecated. What is left is
/// a *policy* question and is decided here, in the daemon that knows what the
/// tunnel is:
///
/// - **The node's own overlay addresses are removed.** They are reachable only
///   *through* the tunnel, so advertising one as a way to reach the tunnel is a
///   loop, and a peer that probed it would be sending discovery traffic into
///   the thing being discovered.
/// - **Addresses on host-local bridges are removed** ([`is_host_local_bridge`]):
///   Docker's `docker0` and its user networks, Podman's, libvirt's `virbr0`,
///   LXC's and LXD's, CNI's and nerdctl's. Each NATs its own subnet, and every
///   host reuses the same one (`172.17.0.1/16`, `192.168.122.1/24`), so a
///   peer that probed one would reach its own host, never this node. That
///   spends probes and slows finding a direct path; avens, which run Docker,
///   advertised `172.17.0.1` until this.
///
/// A private RFC 1918 address is deliberately **kept**. Two nodes on the same
/// LAN behind the same NAT have no other way to find each other, and that is
/// the case direct paths help most. §12.3 records the cost honestly — a
/// `CallMeMaybe` body is not encrypted, so the relay operator sees these — and
/// that is a protocol gap to close, not a reason to withhold the candidate that
/// makes local discovery work.
///
/// A failure here is not fatal. It costs candidates, which costs direct paths,
/// and the relay carries the traffic meanwhile.
fn gather_interfaces(config: &Config) -> Vec<std::net::IpAddr> {
    let addresses = match karst_tun::local_interface_addresses() {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(
                "karstd: cannot enumerate local addresses ({e}); discovery will rely on \
                       what peers report seeing"
            );
            return Vec::new();
        }
    };
    let own: Vec<std::net::IpAddr> = config.addresses.iter().map(|own| own.addr).collect();
    candidate_addresses(addresses, &own)
}

/// [`gather_interfaces`]'s policy, apart from the host it reads: every address
/// except the node's own overlay addresses and those on a host-local bridge.
fn candidate_addresses(
    addresses: Vec<karst_tun::LocalAddress>,
    own: &[std::net::IpAddr],
) -> Vec<std::net::IpAddr> {
    addresses
        .into_iter()
        .filter(|a| !own.contains(&a.ip))
        .filter(|a| !a.interface.as_deref().is_some_and(is_host_local_bridge))
        .map(|a| a.ip)
        .collect()
}

/// Whether `interface` is a bridge whose subnet only this host can reach,
/// by the names their tools give them. A bridge an operator made (`br0`,
/// carrying the host's LAN address) does not match, and its address stays a
/// candidate.
fn is_host_local_bridge(interface: &str) -> bool {
    // Docker names a user-defined network's bridge `br-` and the first 12 hex
    // digits of the network's ID.
    let docker_network = interface
        .strip_prefix("br-")
        .is_some_and(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    docker_network
        || [
            "docker", "podman", "cni", "virbr", "lxcbr", "lxdbr", "nerdctl",
        ]
        .iter()
        .any(|prefix| interface.starts_with(prefix))
}

#[cfg(test)]
mod candidate_address_tests {
    #![allow(clippy::unwrap_used)]
    use super::{candidate_addresses, is_host_local_bridge};
    use karst_tun::LocalAddress;
    use std::net::IpAddr;

    fn on(ip: &str, interface: Option<&str>) -> LocalAddress {
        LocalAddress {
            ip: ip.parse().unwrap(),
            interface: interface.map(str::to_owned),
        }
    }

    #[test]
    fn container_and_vm_bridges_are_host_local() {
        for name in [
            "docker0",
            "br-3f2a9c81d0e4",
            "podman0",
            "cni0",
            "cni-podman0",
            "virbr0",
            "lxcbr0",
            "lxdbr0",
            "nerdctl0",
        ] {
            assert!(is_host_local_bridge(name), "{name} should be skipped");
        }
    }

    /// The host's own interfaces, including a bridge an operator made to carry
    /// the LAN, are where peers reach it.
    #[test]
    fn the_hosts_own_interfaces_are_not() {
        for name in [
            "eth0",
            "eno1",
            "ens5",
            "wlp2s0",
            "br0",
            "br-lan",
            "br-3f2a9c81d0e",
            "bond0",
            "karst0",
        ] {
            assert!(!is_host_local_bridge(name), "{name} should be kept");
        }
    }

    #[test]
    fn bridge_and_overlay_addresses_are_left_out_and_the_rest_kept() {
        let addresses = vec![
            on("10.61.0.131", Some("ens5")),
            on("172.17.0.1", Some("docker0")),
            on("172.18.0.1", Some("br-3f2a9c81d0e4")),
            on("192.168.122.1", Some("virbr0")),
            on("100.93.0.7", Some("karst0")),
            on("2001:db8::5", None),
        ];
        let own: Vec<IpAddr> = vec!["100.93.0.7".parse().unwrap()];
        assert_eq!(
            candidate_addresses(addresses, &own),
            vec![
                "10.61.0.131".parse::<IpAddr>().unwrap(),
                "2001:db8::5".parse().unwrap()
            ]
        );
    }
}

/// One datagram waiting for the relay worker to put it on the wire.
///
/// Carries both Resurgence advertisements and PHREATIC data, because to the relay
/// they are the same thing: opaque bytes for a named node. Ponor reads the
/// destination id and nothing else.
#[derive(Debug)]
enum Relayed {
    /// A PHREATIC or Resurgence datagram for a peer.
    Packet {
        destination: [u8; karst_estavelle_proto::consts::ID_LEN],
        payload: Vec<u8>,
    },
    /// §9.1's latency probe, addressed to the relay itself rather than through
    /// it. It shares this queue so that it is measured behind whatever traffic
    /// is already waiting — a round trip taken past a full queue is the one the
    /// datapath would actually see, and one taken past it is not.
    Ping([u8; crate::relay::PING_TOKEN_LEN]),
    /// §7.5's reply to a `Ping` the relay sent, unprompted. Shares this queue
    /// for the same reason [`Relayed::Ping`] does — but see
    /// [`crate::relay::Sender::pong`] for why "ahead of queued traffic" is
    /// only approximated here, unlike the relay's own priority lane.
    Pong([u8; crate::relay::PING_TOKEN_LEN]),
    /// Nothing to write: a request that this connection exist, and go on
    /// existing while something keeps asking. It is how the relay this node is
    /// *leaving* stays reachable across a §9.2 move, and how an alternative
    /// under measurement is dialed before there is anything to send it.
    Hold,
}

/// The datapath's handle on the relay worker.
///
/// **Bounded, and it drops rather than blocks.** These calls happen on the
/// threads that carry the tunnel, and waiting for a relay that has gone away
/// would stop the TUN reader and PHREATIC's own timers — turning a relay outage
/// into a total outage, which is precisely what the relay path exists to
/// prevent. `ponor-v1.md` §7.3 makes the same choice one hop further on: the
/// relay's own queues are bounded and never apply backpressure to their source.
///
/// A dropped datagram is a dropped datagram. PHREATIC retransmits handshakes
/// and the traffic above the tunnel does its own recovery, which is the same
/// contract a full socket buffer already has.
#[derive(Debug)]
struct RelaySender {
    queue: tokio::sync::mpsc::Sender<Relayed>,
    /// Traffic for §9.1's second rule, handed to the thread that owns the
    /// on-demand connections.
    on_demand: tokio::sync::mpsc::Sender<(RelayId, Relayed)>,
    dropped: Arc<AtomicU64>,
}

impl RelaySender {
    /// Queue §9.1's latency probe for the relay this node holds, or for one
    /// being measured as an alternative.
    ///
    /// Dropped rather than blocked on, like everything else here: a probe lost
    /// to a full queue is a measurement not taken, and the selector treats a
    /// relay that says nothing as absent from the round rather than as fast.
    fn ping(&self, relay: Option<RelayId>, token: [u8; crate::relay::PING_TOKEN_LEN]) {
        let queued = match relay {
            None => self.queue.try_send(Relayed::Ping(token)).is_ok(),
            Some(relay) => self
                .on_demand
                .try_send((relay, Relayed::Ping(token)))
                .is_ok(),
        };
        if !queued {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Queue §7.5's reply to a `Ping` the relay sent on this connection,
    /// unprompted — home or on-demand alike, with no exception for which one
    /// asked. Dropped rather than blocked on, the same posture as
    /// [`Self::ping`]: a lost reply costs the relay one measurement, not
    /// this node's own datapath.
    fn pong(&self, relay: Option<RelayId>, token: [u8; crate::relay::PING_TOKEN_LEN]) {
        let queued = match relay {
            None => self.queue.try_send(Relayed::Pong(token)).is_ok(),
            Some(relay) => self
                .on_demand
                .try_send((relay, Relayed::Pong(token)))
                .is_ok(),
        };
        if !queued {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Ask for a connection to `relay` to exist, without sending anything.
    ///
    /// Used where the connection itself is the point: the relay this node is
    /// leaving after a §9.2 move, which peers still believe it is on.
    fn hold(&self, relay: RelayId) {
        if self.on_demand.try_send((relay, Relayed::Hold)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Queue a datagram on the relay `relay` names, or on the home connection
    /// when it names none — §9.1's two rules, as the engine decided them.
    fn send_via(&self, relay: Option<RelayId>, destination: RelayId, payload: &[u8]) {
        let relayed = Relayed::Packet {
            destination,
            payload: payload.to_vec(),
        };
        let queued = match relay {
            None => self.queue.try_send(relayed).is_ok(),
            Some(relay) => self.on_demand.try_send((relay, relayed)).is_ok(),
        };
        if !queued {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A Ponor identifier: a node id or a relay id, which are the same width and
/// derived the same way from different keys.
type RelayId = [u8; karst_estavelle_proto::consts::ID_LEN];

/// Reconnect delay bounds for the relay worker.
const RELAY_BACKOFF_MIN: Duration = Duration::from_secs(1);
const RELAY_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Wait out a reconnect delay, then double it.
///
/// Slept in `TICK`-sized pieces so a shutdown is noticed promptly rather than
/// up to a minute later.
fn sleep_backoff(shutdown: &Shutdown, backoff: &mut Duration) {
    let deadline = Instant::now() + *backoff;
    while Instant::now() < deadline && !shutdown.requested() {
        std::thread::sleep(TICK);
    }
    *backoff = (*backoff * 2).min(RELAY_BACKOFF_MAX);
}

/// Wait as a draining relay asked: its `reconnect_in_ms` plus jitter of this
/// node's own — the whole point of the notice is that clients of one relay do
/// not all come back in the same instant — and open the window in which a failed
/// dial is not held against it.
fn wait_out_restart(
    context: &RelayContext<'_>,
    restart: &mut crate::home::Restart,
    (reconnect_in_ms, try_for_ms): (u32, u32),
) {
    let wait = restart.begin(
        now_ms(context.common.started),
        reconnect_in_ms,
        try_for_ms,
        u64::from_le_bytes(first_eight(&random_seed())),
    );
    tracing::info!(
        relay = %context.relay.address,
        "relay is restarting; reconnecting in {wait} ms"
    );
    sleep_for(context.common.shutdown, Duration::from_millis(wait));
}

/// Whether a §7.6 notice says the relay is not coming back: `try_for_ms = 0`,
/// no window in which to retry it (ADR-0080, #685).
fn is_retirement((_, try_for_ms): (u32, u32)) -> bool {
    try_for_ms == 0
}

/// The most a node waits before leaving a retiring relay. Long enough that a
/// relay's clients do not all arrive at their next relay in the same instant,
/// short enough that "right away" stays true.
const RETIREMENT_JITTER_MS: u64 = 1_000;

/// How long to wait before leaving a retiring relay: the notice's own
/// `reconnect_in_ms` plus jitter drawn from `entropy`, never more than
/// [`RETIREMENT_JITTER_MS`] past it.
fn retirement_wait((reconnect_in_ms, _): (u32, u32), entropy: u64) -> u64 {
    u64::from(reconnect_in_ms) + entropy % RETIREMENT_JITTER_MS
}

/// Leave a relay that announced its retirement for the next one, after a
/// jitter and without counting it a failure or waiting out a grace window.
fn leave_retiring_relay(context: &mut RelayContext<'_>, notice: (u32, u32)) {
    let wait = retirement_wait(notice, u64::from_le_bytes(first_eight(&random_seed())));
    tracing::info!(
        relay = %context.relay.address,
        "relay is retiring; moving to another relay in {wait} ms"
    );
    sleep_for(context.common.shutdown, Duration::from_millis(wait));
    abandon_relay(context);
}

/// Wait for `duration`, in `TICK`-sized pieces so a shutdown is noticed.
fn sleep_for(shutdown: &Shutdown, duration: Duration) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline && !shutdown.requested() {
        std::thread::sleep(TICK.min(deadline.saturating_duration_since(Instant::now())));
    }
}

/// The first eight bytes of a seed.
fn first_eight(seed: &[u8; 32]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&seed[..8]);
    out
}

/// One relay's most recently observed reachability — `bugreport`'s [[relay]]
/// section (plans/phase-6/08-observability.md §5 W6 item 3).
///
/// Only a transition is recorded (see [`Reachability::record`]), not every
/// attempt: `since` is when the current state started, which is the number
/// worth reporting — "reachable for 3 hours" or "unreachable for 40
/// seconds" — not a timestamp of the last time a worker happened to check.
#[derive(Debug, Clone, Copy)]
struct Reachability {
    reachable: bool,
    since: Instant,
}

impl Reachability {
    /// Update `map[key]`, but only if `reachable` actually differs from what
    /// is already recorded there — repeated identical outcomes (a relay that
    /// stays up for hours, ticking the connect-success path once per
    /// session) must not reset `since` on every one.
    fn record(map: &Mutex<HashMap<String, Self>>, key: &str, reachable: bool) {
        let mut map = map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = map.get(key).is_none_or(|prev| prev.reachable != reachable);
        if changed {
            map.insert(
                key.to_owned(),
                Self {
                    reachable,
                    since: Instant::now(),
                },
            );
        }
    }
}

#[cfg(test)]
mod reachability_tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::Reachability;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// The property `bug_report`'s "since Xs ago" reading depends on: an
    /// unchanged outcome must not look like a fresh transition.
    #[test]
    fn only_a_real_transition_resets_since() {
        let map = Mutex::new(HashMap::new());
        Reachability::record(&map, "relay-a", false);
        let first = map.lock().expect("lock")["relay-a"].since;

        std::thread::sleep(std::time::Duration::from_millis(5));
        Reachability::record(&map, "relay-a", false);
        let second = map.lock().expect("lock")["relay-a"].since;
        assert_eq!(first, second, "an unchanged outcome must not reset `since`");

        Reachability::record(&map, "relay-a", true);
        let third = map.lock().expect("lock")["relay-a"].since;
        assert_ne!(first, third, "a real transition must update `since`");
        assert!(map.lock().expect("lock")["relay-a"].reachable);
    }

    /// Two different keys (two relays) do not interfere with each other's
    /// recorded state.
    #[test]
    fn independent_keys_are_recorded_independently() {
        let map = Mutex::new(HashMap::new());
        Reachability::record(&map, "relay-a", true);
        Reachability::record(&map, "relay-b", false);

        let locked = map.lock().expect("lock");
        assert!(locked["relay-a"].reachable);
        assert!(!locked["relay-b"].reachable);
    }
}

/// How many datagrams may wait for the relay worker.
///
/// Sized for a burst rather than a backlog. A relayed flow that outruns the TLS
/// stream should lose datagrams promptly and let the layer above notice, not
/// accumulate a queue whose only effect is latency — the classic bufferbloat
/// failure, and worse here because everything in it is already a fallback path.
const RELAY_QUEUE: usize = 256;

/// Everything the relay worker needs from the rest of the daemon.
///
/// A struct rather than nine parameters, and it is the same set the engine's
/// own threads borrow — the worker is a third datapath thread, not a side
/// channel.
struct RelayCommon<'a> {
    shutdown: &'a Shutdown,
    /// §9.1's outstanding latency probes, keyed by the relay each was sent to.
    /// Every connection this node holds may be being measured, so this is the
    /// node's state rather than any one worker's.
    rtt: &'a Mutex<crate::home::Probes>,
    /// §9.1's choice, fed by those probes.
    home: &'a Mutex<crate::home::Selector>,
    identity: Arc<crate::control::Identity>,
    node_id: Vec<u8>,
    disco: &'a Mutex<disco::Disco>,
    engine: &'a Engine,
    socket: &'a UdpTransport,
    tun: &'a NetworkDevice,
    /// Extra trust anchors for the TLS hop, from local configuration.
    estavelle_ca_file: Option<std::path::PathBuf>,
    /// Try QUIC before TCP+TLS — ADR-0020, `ControlSection::prefer_quic_estavelle`.
    prefer_quic_estavelle: bool,
    /// Where a reply to a relayed datagram goes when it is itself relayed —
    /// which every response to a relayed handshake is, until a direct path
    /// exists. Sending is non-blocking, so the receive task may use it.
    relayed: &'a RelaySender,
    started: Instant,
    /// See [`Reachability`]. Keyed by `crate::netmap::Estavelle::address`.
    relay_health: &'a Mutex<HashMap<String, Reachability>>,
    /// Where a worker with no relay left to try asks for a netmap (#690).
    refresh: &'a RefreshRequest,
}

/// Which of §9.1's connections this worker is carrying.
///
/// **Both are measured**, because §9.2 cannot move this node's choice without
/// numbers for the alternatives; what differs is the lifetime. The home
/// connection is held for as long as the daemon runs and follows the choice
/// when it changes; the others are opened for a peer or for a measurement and
/// let go when the traffic stops.
#[derive(Debug)]
enum RelayRole {
    /// The relay this node chose and publishes.
    Home,
    /// A relay a *peer* published, or one being measured as an alternative.
    /// Closing it when the traffic stops is what §9.1 asks for.
    OnDemand {
        /// Engine milliseconds at the last inbound traffic, shared with the hub
        /// that decides when this connection has been idle long enough.
        activity: Arc<AtomicU64>,
    },
}

struct RelayContext<'a> {
    common: &'a RelayCommon<'a>,
    relay: crate::netmap::Estavelle,
    role: RelayRole,
}

impl RelayContext<'_> {
    /// Whether this is the connection §9.1 keeps up.
    fn is_home(&self) -> bool {
        matches!(self.role, RelayRole::Home)
    }
}

/// Whether this connection still has a matching published transport endpoint.
fn relay_registration_current(context: &RelayContext<'_>) -> bool {
    context.common.engine.estavelles().iter().any(|entry| {
        entry.estavelle_id == context.relay.estavelle_id
            && entry.address == context.relay.address
            && entry.tls_server_name == context.relay.tls_server_name
    })
}

/// The relay this connection should be on now, if that is not the one it is on.
///
/// Only the home connection follows the choice. An on-demand connection was
/// opened to reach a particular relay — a peer's published home, or an
/// alternative under measurement — and re-pointing it at the selector's answer
/// would defeat both.
fn moved_home(context: &RelayContext<'_>) -> Option<crate::netmap::Estavelle> {
    if !context.is_home() {
        return None;
    }
    let chosen = context
        .common
        .home
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .chosen();
    home_target(
        chosen,
        context.relay.estavelle_id,
        &context.common.engine.estavelles(),
    )
}

/// The relay the home connection is about to move to, if a move is under way:
/// the same decision [`moved_home`] makes for the home worker, made from the
/// outside.
fn home_moving_to(common: &RelayCommon<'_>) -> Option<RelayId> {
    let chosen = common
        .home
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .chosen();
    moving_to(
        common.engine.home_estavelle(),
        chosen,
        &common.engine.estavelles(),
    )
}

/// [`home_moving_to`]'s decision, on its inputs alone. No home yet is no
/// move: the first connection is not a handover, and nothing else holds that
/// relay to fight it.
fn moving_to(
    current: Option<RelayId>,
    chosen: Option<RelayId>,
    registry: &[crate::netmap::Estavelle],
) -> Option<RelayId> {
    home_target(chosen, current?, registry).map(|next| next.estavelle_id)
}

/// Where the home connection belongs, given the choice and the registry.
///
/// Separated from the connection it moves so that it can be reasoned about: the
/// three inputs are the whole of it, and each of the cases below is a state a
/// running node reaches.
fn home_target(
    chosen: Option<RelayId>,
    current: RelayId,
    registry: &[crate::netmap::Estavelle],
) -> Option<crate::netmap::Estavelle> {
    let eligible = eligible_homes(registry);
    match chosen {
        // Where it already is.
        Some(id) if id == current && eligible.contains(&id) => None,
        // §9.2 moved it. A choice the registry no longer carries cannot be
        // dialed — `retain` keeps the selector from holding one, so this is
        // belt and braces, and staying put is the right answer to it anyway.
        Some(id) if eligible.contains(&id) => {
            registry.iter().find(|r| r.estavelle_id == id).cloned()
        }
        // No choice at all: either nothing has been measured yet, or the
        // netmap withdrew the relay this node was on and `retain` released it.
        // The second is worth acting on — **a node left on a withdrawn relay is
        // a node peers are no longer told to look for** — and the first is not,
        // because the relay held is exactly where it should be until something
        // has been measured.
        //
        // A retiring relay counts as withdrawn here while there is anywhere
        // else to go (ADR-0080): it still serves, but it is going away.
        //
        // **A choice no longer eligible is no choice** (#682): one that has
        // started retiring while somewhere else serves. The selector only
        // drops it on its next measurement round, up to `PROBE_INTERVAL`
        // away, and a node that waited for that would leave a retiring relay
        // a minute late; the worker asks this every second, so the answer is
        // given here.
        _ if eligible.contains(&current) => None,
        _ => first_eligible_home(registry),
    }
}

/// The relays this node may be homed on (ADR-0080, #682): every one that is
/// not retiring, or, when all of them are, all of them. Retiring is a
/// preference, never a withdrawal: a node whose only relays are being
/// replaced keeps using them.
fn eligible_homes(registry: &[crate::netmap::Estavelle]) -> Vec<RelayId> {
    let serving: Vec<RelayId> = registry
        .iter()
        .filter(|r| !r.retiring)
        .map(|r| r.estavelle_id)
        .collect();
    if serving.is_empty() {
        registry.iter().map(|r| r.estavelle_id).collect()
    } else {
        serving
    }
}

/// The first relay, in registry order, that [`eligible_homes`] allows.
fn first_eligible_home(registry: &[crate::netmap::Estavelle]) -> Option<crate::netmap::Estavelle> {
    let eligible = eligible_homes(registry);
    registry
        .iter()
        .find(|r| eligible.contains(&r.estavelle_id))
        .cloned()
}

/// How long to keep reading after the relay has closed a connection this node
/// was still writing to — long enough for what it sent first to arrive, short
/// enough that a relay that is simply gone costs one tick.
const PEER_CLOSE_READ: Duration = Duration::from_millis(500);

/// How many attempts a relay gets before this node looks for another.
///
/// Three, which the backoff spreads over a few seconds. Fewer would abandon a
/// relay over a dropped SYN; more would leave a node that a relay will not admit
/// waiting on it, which is a wait with no end — §10.1 makes a roster miss
/// deliberately indistinguishable from a relay that is simply down, so the only
/// thing to do about either is to try somewhere else.
const HOME_RELAY_ATTEMPTS: u32 = 3;

/// The next relay to try after one that will not have this node.
///
/// **Registry order, wrapping.** A node with one relay has nowhere to go and
/// must keep trying the one it has: the roster it is missing from may be
/// updated, and abandoning the only relay would make that unrecoverable.
fn next_relay(
    current: RelayId,
    registry: &[crate::netmap::Estavelle],
) -> Option<crate::netmap::Estavelle> {
    let at = registry.iter().position(|r| r.estavelle_id == current);
    match at {
        // Not in the registry at all — withdrawn while this node was on it.
        // Start from the top rather than from a position that no longer means
        // anything.
        None => registry.first().cloned(),
        Some(at) => registry
            .get((at + 1) % registry.len())
            .filter(|next| next.estavelle_id != current)
            .cloned(),
    }
}

/// Leave a relay this node cannot get onto, for the next one in the registry.
///
/// **A relay this node cannot get onto is not a relay it can be reached on**,
/// and waiting for one is a wait with no end: §10.1 makes a roster miss
/// deliberately indistinguishable from a relay that is down, so the only thing
/// to do about either is to try somewhere else. Without this a node whose
/// registry listed a relay it was not admitted to first would retry that one
/// for the life of the process, and the relays it *was* admitted to would never
/// be dialed — nothing measures a relay it has no connection to.
fn abandon_relay(context: &mut RelayContext<'_>) {
    let next = next_relay(
        context.relay.estavelle_id,
        &context.common.engine.estavelles(),
    );
    // Nowhere left that might answer: the registry this node holds may
    // describe relays replaced while it was away, and only a netmap fetch
    // says where they went. Once a relay it names is reachable, home_target
    // moves this connection there (#690).
    let exhausted = {
        let health = context
            .common
            .relay_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        relays_exhausted(next.as_ref(), &health)
    };
    if exhausted {
        context
            .common
            .refresh
            .relays_exhausted(now_ms(context.common.started));
    }
    let Some(next) = next else {
        return;
    };
    tracing::warn!(
        "karstd: giving up on relay {} for now; trying {}",
        context.relay.address,
        next.address
    );
    // The selector is told as well, or it would go on naming the relay just
    // abandoned and the next pass would move straight back to it. The abandoned
    // one stays in the registry, so the rotation will measure it again and it
    // can win its place back once it answers.
    context
        .common
        .home
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .hold(next.estavelle_id);
    context
        .common
        .engine
        .set_home_estavelle(Some(next.estavelle_id));
    context.relay = next;
}

/// Move the home connection, keeping the relay it is leaving reachable.
///
/// **The old relay is where every peer still believes this node is**, and will
/// go on believing until the netmap reaches them. The move is published at once
/// (`refresh_netmap`), but between the two a peer dialing the old relay finds
/// nobody there, and its packets are not late — they are delivered nowhere. So
/// the old relay is held as an on-demand connection: traffic arriving there
/// still lands, and the pool lets it go once none does. §9.2's argument, one
/// layer down — the cost of a move is not paid by the node that moves.
fn handover(
    engine: &Engine,
    relayed: &RelaySender,
    old: &crate::netmap::Estavelle,
    new: &crate::netmap::Estavelle,
) {
    tracing::warn!(
        "karstd: moving home relay from {} to {}",
        old.address,
        new.address
    );
    engine.set_home_estavelle(Some(new.estavelle_id));
    relayed.hold(old.estavelle_id);
}

/// The QUIC client config a relay worker dials with, if ADR-0020's opt-in is
/// set — built once, like the TCP+TLS config beside it.
///
/// `None` either because the operator has not enabled it or because this
/// build's TLS configuration cannot derive QUIC's initial keys (defensive —
/// the TCP+TLS config already only ever negotiates TLS 1.3); either way, the
/// worker then behaves as if no relay had been told to expect QUIC from this
/// node.
fn quic_client_config_if_enabled(
    context: &RelayContext<'_>,
    tls: &Arc<rustls::ClientConfig>,
) -> Option<quinn::ClientConfig> {
    if !context.common.prefer_quic_estavelle {
        return None;
    }
    match crate::relay_tls::quic_client_config(tls) {
        Ok(cfg) => Some(cfg),
        Err(e) => {
            tracing::warn!("karstd: {e}; relay connections will use tcp+tls only");
            None
        }
    }
}

/// One connection attempt, trying QUIC first when configured and falling back
/// to TCP+TLS in the same attempt on failure — ADR-0020.
///
/// Falling back immediately, rather than waiting for the next backoff tick,
/// matters for a mixed fleet: a relay this node has not yet confirmed
/// supports QUIC (or one that briefly does not) should cost one failed dial,
/// not a connection an operator has to notice is stuck.
async fn connect_preferring_quic(
    context: &RelayContext<'_>,
    tls: &Arc<rustls::ClientConfig>,
    quic_tls: Option<&quinn::ClientConfig>,
    session: crate::relay::Session,
) -> Result<crate::relay::Connection, crate::relay::ConnectError> {
    let Some(quic_cfg) = quic_tls else {
        return crate::relay::Connection::connect(
            session,
            &*context.common.identity,
            &crate::control::RelayVerifier,
            Arc::clone(tls),
            &context.relay,
        )
        .await;
    };
    match crate::relay::Connection::connect_quic(
        session,
        &*context.common.identity,
        &crate::control::RelayVerifier,
        quic_cfg.clone(),
        &context.relay,
    )
    .await
    {
        Ok(connection) => return Ok(connection),
        Err(e) => tracing::debug!(
            "karstd: quic dial to {} failed ({e}); falling back to tcp+tls",
            context.relay.address
        ),
    }
    // A fresh session and nonce: the one above is spent on the failed QUIC
    // attempt, and §5.5 binds `client_random` to the one connection it
    // authenticates — reusing it here would sign over a value tied to a
    // connection that never completed.
    let Some(session) = crate::relay::Session::from_control_handle(
        &context.common.node_id,
        &context.relay,
        random_seed(),
    ) else {
        // Unreachable: the same handle already decoded into the session this
        // function was called with. Named rather than asserted, because a
        // datapath thread has no supervisor to catch a panic.
        return Err(crate::relay::ConnectError::Protocol(
            "invalid node handle".to_owned(),
        ));
    };
    crate::relay::Connection::connect(
        session,
        &*context.common.identity,
        &crate::control::RelayVerifier,
        Arc::clone(tls),
        &context.relay,
    )
    .await
}

/// Carry relayed traffic — Resurgence rendezvous and PHREATIC data — over one
/// authenticated Ponor connection.
///
/// A dedicated current-thread runtime, because relay TCP reads must not occupy
/// the UDP receive loop. A relay outage must not take the tunnel down, so every
/// failure here is a reconnect rather than an error anyone else sees.
///
/// **The two directions run as separate tasks over a split connection.** They
/// share one TLS stream but must not share a scheduling point: a worker that
/// alternated between reading and draining the send queue would add its polling
/// interval to the latency of every relayed packet, and once this path carries
/// tunnel data rather than only rendezvous messages, that interval *is* the
/// tunnel's latency.
#[allow(clippy::needless_pass_by_value)] // owns data moved into the scoped worker
#[allow(clippy::too_many_lines)]
fn relay_worker(mut context: RelayContext<'_>, outbound: tokio::sync::mpsc::Receiver<Relayed>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        tracing::warn!("karstd: cannot start relay runtime; the relay path is disabled");
        return;
    };
    let tls = match crate::relay_tls::client_config(context.common.estavelle_ca_file.as_deref()) {
        Ok(tls) => tls,
        // Named rather than swallowed. The likeliest cause is a mistyped or
        // unreadable `estavelle_ca_file`, and "the relay path is disabled" without
        // the reason is the kind of message that costs an afternoon.
        Err(e) => {
            tracing::warn!("karstd: {e}; the relay path is disabled");
            return;
        }
    };

    let quic_tls = quic_client_config_if_enabled(&context, &tls);

    let mut outbound = outbound;
    let mut backoff = RELAY_BACKOFF_MIN;
    let mut failures = 0u32;
    // This connection's own reassembler, on the same basis as the UDP-reader
    // thread's — see `Engine`'s doc comment. One relay connection is one
    // thread, so it costs nothing to give it a private one rather than share
    // the direct path's.
    let mut reasm = Reassembler::new(ReasmConfig::default());
    // §7.6: set by a relay's `Restarting`, and what keeps a planned drain off
    // the dead-relay path.
    let mut restart = crate::home::Restart::default();
    // A connection to the relay the home is moving to, opened while the old
    // one was still up (ADR-0080's make-before-break, #682).
    let mut predialed: Option<(crate::netmap::Estavelle, crate::relay::Connection)> = None;
    while !context.common.shutdown.requested() {
        let registry = context.common.engine.estavelles();
        if registry.is_empty() {
            if !context.is_home() {
                return;
            }
            context.common.engine.set_home_estavelle(None);
            while outbound.try_recv().is_ok() {}
            backoff = RELAY_BACKOFF_MIN;
            std::thread::sleep(TICK);
            continue;
        }
        if !relay_registration_current(&context) {
            if !context.is_home() {
                return;
            }
            if let Some(next) = moved_home(&context)
                .or_else(|| {
                    registry
                        .iter()
                        .find(|entry| entry.estavelle_id == context.relay.estavelle_id)
                        .cloned()
                })
                .or_else(|| registry.first().cloned())
            {
                handover(
                    context.common.engine,
                    context.common.relayed,
                    &context.relay,
                    &next,
                );
                context.relay = next;
            }
        }
        if context.is_home() {
            context
                .common
                .engine
                .set_home_estavelle(Some(context.relay.estavelle_id));
        }

        // §9.2's decision, carried out. The home connection follows the
        // selector: this is the point where a choice that moved becomes a
        // connection that moved, and it is here rather than anywhere else
        // because a relay is changed by ending one connection and opening the
        // next, which is exactly what this loop already does.
        if let Some(next) = moved_home(&context) {
            handover(
                context.common.engine,
                context.common.relayed,
                &context.relay,
                &next,
            );
            context.relay = next;
        }
        // Whatever was outstanding belonged to a connection that no longer
        // exists, and can never be answered now.
        context
            .common
            .rtt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reset(context.relay.estavelle_id);
        let ready = predialed
            .take()
            .filter(|(relay, _)| *relay == context.relay);
        let connected = if let Some((_, connection)) = ready {
            Ok(connection)
        } else {
            let session = crate::relay::Session::from_control_handle(
                &context.common.node_id,
                &context.relay,
                random_seed(),
            );
            let Some(session) = session else {
                tracing::warn!("karstd: invalid node handle; the relay path is disabled");
                return;
            };
            runtime.block_on(connect_preferring_quic(
                &context,
                &tls,
                quic_tls.as_ref(),
                session,
            ))
        };
        let connection = match connected {
            Ok(c) => c,
            // **Said once per outage, not once per attempt.** A relay that
            // cannot be reached produced no log line at all before this, so a
            // node with a mistyped CA path, an unreachable relay or a roster it
            // is absent from looked exactly like a node with nothing to say —
            // and the symptom, a peer stuck on `state = "connecting"`, names
            // none of those.
            Err(e) => {
                Reachability::record(context.common.relay_health, &context.relay.address, false);
                if backoff == RELAY_BACKOFF_MIN {
                    tracing::warn!(
                        "karstd: cannot reach relay {} ({e}); retrying",
                        context.relay.address
                    );
                }
                // A relay that said it was restarting is allowed to take its
                // time: until the window it asked for closes, failing to
                // reach it is the restart, not a verdict on the relay.
                if !restart.in_grace(now_ms(context.common.started)) {
                    failures = failures.saturating_add(1);
                }
                if context.is_home() && failures >= HOME_RELAY_ATTEMPTS {
                    failures = 0;
                    abandon_relay(&mut context);
                }
                // The backoff deliberately survives the move: a node whose
                // relays are all unreachable must slow down, not walk the
                // registry at full speed.
                sleep_backoff(context.common.shutdown, &mut backoff);
                continue;
            }
        };
        let Some((sender, receiver)) = connection.split() else {
            // Unreachable through `connect`, which loops until established.
            // Treated as a failed attempt rather than asserted, because this is
            // a daemon carrying traffic and the alternative to being wrong here
            // is a panic in a thread nothing restarts.
            Reachability::record(context.common.relay_health, &context.relay.address, false);
            sleep_backoff(context.common.shutdown, &mut backoff);
            continue;
        };
        // Reset only once a connection is actually established. Resetting on
        // the *attempt* would make a relay that accepts and immediately closes
        // — an overloaded one, or one mid-restart — into an unthrottled
        // reconnect loop from every node at once, which is the load pattern
        // most likely to keep it down.
        Reachability::record(context.common.relay_health, &context.relay.address, true);
        if backoff != RELAY_BACKOFF_MIN {
            tracing::info!(relay = %context.relay.address, "relay reachable again");
        }
        backoff = RELAY_BACKOFF_MIN;
        failures = 0;

        // Both directions stop together. Without this the receive loop would
        // outlive a send loop whose queue has been closed — which is exactly
        // how an on-demand connection ends — and the worker would sit in
        // `join!` holding a TLS stream nobody is using until the daemon exits.
        let closing = AtomicBool::new(false);
        let peer_failed = AtomicBool::new(false);
        let notice = Mutex::new(None);
        let replaced = AtomicBool::new(false);
        let next_home = Mutex::new(None);
        runtime.block_on(async {
            tokio::join!(
                relay_move_loop(&context, &closing, &tls, quic_tls.as_ref(), &next_home),
                relay_send_loop(&context, &closing, &peer_failed, sender, &mut outbound),
                relay_receive_loop(
                    &context,
                    &closing,
                    &peer_failed,
                    &notice,
                    &replaced,
                    receiver,
                    &mut reasm
                ),
            )
        });
        let notice = notice
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        predialed = next_home
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // §7.7: the reflect key died with the connection. Keeping it would
        // mean probing a reflector that has already forgotten this node, and
        // advertising a mapping nothing is keeping alive.
        context
            .common
            .disco
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_reflector(&context.relay.estavelle_id);

        // A closed queue is the hub saying this relay is no longer needed —
        // §9.1's "SHOULD be closed after a period with no traffic". Reconnecting
        // would undo the decision immediately.
        if outbound.is_closed() && outbound.is_empty() {
            return;
        }

        // §7.6: the relay replaced this connection with a newer one from this
        // same node, which can only be the home connection moving here.
        // Redialing would replace that one in turn, and the two would take
        // turns, each losing whatever was in flight (#684). The home
        // connection is the one to keep, so an on-demand one steps aside; the
        // pool dials again if it is ever needed. The home connection redials:
        // it is the one this node must hold.
        if replaced.load(Ordering::Relaxed) {
            if !context.is_home() {
                tracing::warn!(
                    "karstd: relay {} took this node's newer connection over this \
                     on-demand one; leaving it",
                    context.relay.address
                );
                return;
            }
            tracing::warn!(
                "karstd: relay {} replaced the home connection with a newer one from \
                 this node; reconnecting",
                context.relay.address
            );
        }

        // §7.6: a relay retiring for good (ADR-0080, #685). The home moves
        // now, not after a grace window and backoff spent on a relay that is
        // not coming back.
        if let Some(notice) = notice.filter(|n| is_retirement(*n) && context.is_home()) {
            leave_retiring_relay(&mut context, notice);
            backoff = RELAY_BACKOFF_MIN;
            failures = 0;
            continue;
        }
        // §7.6: a planned drain.
        if let Some(notice) = notice {
            wait_out_restart(&context, &mut restart, notice);
            // A planned move starts the backoff over: the relay told this node
            // exactly when to return, and the doubling that follows unplanned
            // failures would stretch it past what was asked.
            backoff = RELAY_BACKOFF_MIN;
        }
    }
}

/// Carry out a home move make-before-break (ADR-0080, #682): when §9.2, or a
/// relay starting to retire, moves the choice, open the connection to the new
/// relay while this one keeps carrying traffic both ways, hand it to the
/// worker in `ready`, and only then end this one.
///
/// The worker publishes the new home once it takes the connection over, so
/// peers are only ever pointed at a relay the node is already on, and
/// `handover` keeps the old one reachable until they have all heard. A dial
/// that fails ends this connection all the same: the worker then dials
/// as it did before this existed, and its failure handling applies.
async fn relay_move_loop(
    context: &RelayContext<'_>,
    closing: &AtomicBool,
    tls: &Arc<rustls::ClientConfig>,
    quic_tls: Option<&quinn::ClientConfig>,
    ready: &Mutex<Option<(crate::netmap::Estavelle, crate::relay::Connection)>>,
) {
    if !context.is_home() {
        return;
    }
    while !closing.load(Ordering::Relaxed) && !context.common.shutdown.requested() {
        tokio::time::sleep(TICK).await;
        // A relay the netmap withdrew is the send loop's to leave: there is
        // nothing to keep open on one that is no longer listed.
        if !relay_registration_current(context) {
            continue;
        }
        let Some(next) = moved_home(context) else {
            continue;
        };
        let next_context = RelayContext {
            common: context.common,
            relay: next.clone(),
            role: RelayRole::Home,
        };
        let session = crate::relay::Session::from_control_handle(
            &context.common.node_id,
            &next,
            random_seed(),
        );
        if let Some(session) = session {
            match connect_preferring_quic(&next_context, tls, quic_tls, session).await {
                Ok(connection) => {
                    *ready
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Some((next, connection));
                }
                Err(e) => tracing::debug!(
                    "karstd: could not open the next home relay {} before leaving {} ({e})",
                    next.address,
                    context.relay.address
                ),
            }
        }
        closing.store(true, Ordering::Relaxed);
        return;
    }
}

/// Drain the queue onto the relay until it breaks or the daemon stops.
async fn relay_send_loop(
    context: &RelayContext<'_>,
    closing: &AtomicBool,
    peer_failed: &AtomicBool,
    mut sender: crate::relay::Sender,
    outbound: &mut tokio::sync::mpsc::Receiver<Relayed>,
) {
    let mut move_check = crate::home::MoveCheck::default();
    while !context.common.shutdown.requested() {
        // **Bounded, not idle-only.** A node with continuous traffic never
        // reaches the timeout below, so a move chosen by §9.2 — or forced by
        // the netmap withdrawing this relay — would wait for a lull that may
        // never come. Checked between datagrams, so nothing in flight is cut
        // off: whatever is still queued is picked up by the next connection,
        // and `handover` keeps this relay reachable for peers that have not
        // yet heard.
        //
        // `closing` itself is read every time: it is one atomic load, and it
        // is how the move loop says the next home connection is open. Left to
        // the bounded check, a busy node would hold the old home for up to
        // `MOVE_CHECK_INTERVAL_MS` after the new one was ready (#684).
        if closing.load(Ordering::Relaxed)
            || (move_check.due(now_ms(context.common.started))
                && !relay_registration_current(context))
        {
            closing.store(true, Ordering::Relaxed);
            return;
        }
        // A short timeout rather than a bare `recv`, so a quiet connection
        // still notices a shutdown request.
        let Ok(next) = tokio::time::timeout(TICK, outbound.recv()).await else {
            if closing.load(Ordering::Relaxed) {
                return;
            }
            // The netmap withdrew this relay. End this connection so the worker
            // can open the next one — checked on the idle path rather than per
            // datagram, because a relay change is a thing that happens in
            // minutes and a lock taken per packet is a thing that happens in
            // nanoseconds. A move to a relay still listed is
            // `relay_move_loop`'s, which opens the next connection first.
            if !relay_registration_current(context) {
                closing.store(true, Ordering::Relaxed);
                return;
            }
            continue;
        };
        let Some(next) = next else {
            // The queue's last sender is gone, so nothing further can be sent
            // on this connection. Tell the reader as well: it has no other way
            // to learn that this connection is finished.
            closing.store(true, Ordering::Relaxed);
            return;
        };
        if write_relayed(&mut sender, next).await.is_err() {
            peer_failed.store(true, Ordering::Relaxed);
            closing.store(true, Ordering::Relaxed);
            return;
        }
        // **Coalesce whatever else is already queued before flushing.** A
        // flush per datagram is a TLS record and a syscall each; a burst of
        // fragments belonging to one handshake should cost one of each.
        while let Ok(more) = outbound.try_recv() {
            if write_relayed(&mut sender, more).await.is_err() {
                peer_failed.store(true, Ordering::Relaxed);
                closing.store(true, Ordering::Relaxed);
                return;
            }
        }
        if sender.flush().await.is_err() {
            peer_failed.store(true, Ordering::Relaxed);
            closing.store(true, Ordering::Relaxed);
            return;
        }
    }
}

/// Deliver what the relay forwards to whichever protocol owns it.
async fn relay_receive_loop(
    context: &RelayContext<'_>,
    closing: &AtomicBool,
    peer_failed: &AtomicBool,
    notice: &Mutex<Option<(u32, u32)>>,
    replaced: &AtomicBool,
    mut receiver: crate::relay::Receiver,
    reasm: &mut Reassembler,
) {
    let mut read_on_until: Option<Instant> = None;
    while !context.common.shutdown.requested() {
        if closing.load(Ordering::Relaxed) {
            // **Who ended it decides whether to keep reading.** This node chose
            // to (a move, a closed queue): stop now. The relay did (a write
            // failed because it closed): read on briefly, because whatever it
            // said first — a `Restarting` above all (`ponor-v1.md` §7.6) — is
            // already on the wire, and a node busy enough to notice the close
            // by writing would otherwise leave before reading it and take a
            // planned drain for a dead relay.
            if !peer_failed.load(Ordering::Relaxed) {
                return;
            }
            let until = *read_on_until.get_or_insert_with(|| Instant::now() + PEER_CLOSE_READ);
            if Instant::now() >= until {
                return;
            }
        }
        let received = tokio::time::timeout(
            TICK,
            receiver.receive(&*context.common.identity, &crate::control::RelayVerifier),
        )
        .await;
        let events = match received {
            Ok(Ok(events)) => events,
            // A timeout is the normal case, not a failure: it is what lets this
            // loop notice a shutdown on a connection that happens to be quiet.
            Err(_) => continue,
            Ok(Err(_)) => {
                closing.store(true, Ordering::Relaxed);
                return;
            }
        };
        if let RelayRole::OnDemand { activity } = &context.role {
            if events.iter().any(keeps_on_demand_open) {
                activity.store(now_ms(context.common.started), Ordering::Relaxed);
            }
        }
        for event in events {
            // §7.6. Recorded for the worker, which acts on it once the relay
            // closes — acting here would redial while the old connection is
            // still draining.
            if let crate::relay::Event::Restarting {
                reconnect_in_ms,
                try_for_ms,
            } = event
            {
                *notice
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some((reconnect_in_ms, try_for_ms));
                continue;
            }
            // §10: the end of the stream follows. Only `Replaced` changes
            // what the worker does next.
            if let crate::relay::Event::Closed { reason } = event {
                if reason == karst_estavelle_proto::frame::Reason::Replaced {
                    replaced.store(true, Ordering::Relaxed);
                }
                continue;
            }
            on_relay_event(context, event, reasm);
        }
    }
}

/// Which queue a §7.5 `Pong` reply belongs on — [`RelaySender::pong`]'s
/// `relay` argument, named so the one-line call site in [`on_relay_event`]
/// reads as a decision rather than a boolean juggled inline, and so a test
/// can check the decision without going through a live connection to make
/// it.
fn ping_reply_target(is_home: bool, estavelle_id: RelayId) -> Option<RelayId> {
    (!is_home).then_some(estavelle_id)
}

/// Act on one event from a relay, whichever of §9.1's two connections it
/// arrived on.
fn on_relay_event(context: &RelayContext<'_>, event: crate::relay::Event, reasm: &mut Reassembler) {
    // §9.1's first rule, answered. The relay this node holds cannot
    // deliver to this peer, so anything further for it goes to the
    // relay the peer published — if it published one this node can
    // reach.
    //
    // **Only the home connection is believed.** An on-demand relay
    // saying a peer is not there means the peer's published home is
    // wrong or stale, and re-marking on that answer would send the next
    // packet back to the relay that has already refused it, and the one
    // after that here again.
    if let crate::relay::Event::Gone { peer_id, reason } = event {
        if context.is_home()
            && context
                .common
                .engine
                .relay_unreachable(peer_id, now_ms(context.common.started))
        {
            tracing::warn!(
                "karstd: relay {} cannot reach {} ({reason:?}); using the relay it \
                     published",
                context.relay.address,
                hex_short(&peer_id)
            );
        }
        return;
    }
    // §7.7: this relay runs a reflector, and here is the key. Handed
    // straight to discovery — the address inside is Resurgence's encoding,
    // and `karst-resurgence` owns that.
    //
    // **Only from the home connection.** A reflector is a vantage point
    // Resurgence probes over minutes; taking one from a connection that
    // closes as soon as its traffic stops would leave discovery
    // advertising a mapping nothing is keeping alive, which is the
    // failure `clear_reflector` exists to prevent.
    if let crate::relay::Event::Reflector { key, endpoint } = event {
        if !context.is_home() {
            return;
        }
        let Ok(endpoint) = karst_resurgence::Endpoint::from_wire(&endpoint) else {
            // A relay this node authenticated sent an endpoint it
            // cannot parse. Nothing to do but ignore the offer; the
            // connection is still good for carrying traffic, which is
            // what it is chiefly for.
            return;
        };
        let taken = context
            .common
            .disco
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_reflector(context.relay.estavelle_id, key, endpoint.0);
        // Once per connection, not per datagram. A node that never
        // learns its mapped address stays on the relay forever, and
        // "the relay offered no reflector" and "the reflector never
        // answered" are different problems that look identical from
        // `karst status` — which is finding 18's lesson applied one
        // subsystem over.
        tracing::warn!(
            "karstd: relay {} offers a reflector at {} ({})",
            context.relay.address,
            endpoint.0,
            if taken {
                "accepted"
            } else {
                "declined, too many"
            }
        );
        return;
    }
    // §9.1's measurement, answered on the connection it was sent on — and
    // credited to *this* relay. §9.2 needs numbers for the alternatives as well
    // as for the incumbent, so this runs on every connection; what makes it
    // safe is that the token was recorded against the relay it went to, so a
    // relay echoing something it did not answer resolves nothing.
    if let crate::relay::Event::Pong { token } = event {
        let resolved = context
            .common
            .rtt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve(
                context.relay.estavelle_id,
                token,
                now_ms(context.common.started),
            );
        if let Some(measured) = resolved {
            context
                .common
                .home
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .observe(context.relay.estavelle_id, measured);
        }
        return;
    }
    // §7.5's other half: the relay asked, so this node owes a reply —
    // whichever connection it arrived on, home or on-demand, since §7.5 is
    // unconditional about who initiated it.
    if let crate::relay::Event::Ping { token } = event {
        context.common.relayed.pong(
            ping_reply_target(context.is_home(), context.relay.estavelle_id),
            token,
        );
        return;
    }
    let crate::relay::Event::Packet { source_id, payload } = event else {
        return;
    };
    // §9.1's first rule, answered by the peer itself: it is on the relay this
    // node holds, whatever it published and whatever that relay said earlier.
    if context.is_home() {
        context.common.engine.seen_on_home_estavelle(source_id);
    }
    let now = now_ms(context.common.started);
    // **Resurgence is asked first, exactly as on the UDP socket**, and for the
    // same reason: the two protocols share this transport too, and only
    // one of them can authenticate any given datagram. `Disco` reports
    // whether the payload was its own; anything else is PHREATIC's.
    let handled = context
        .common
        .disco
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .inbound_from_relay(source_id, &payload, now);
    if handled {
        return;
    }
    let out = context.common.engine.inbound_from_relay(
        reasm,
        source_id,
        &payload,
        now,
        &responder_randomness(),
    );
    // **The reply goes back over the relay**, and it has to: the
    // response to a relayed `HandshakeInit` is what completes the
    // handshake, and until it does there is no session and no direct
    // path to upgrade to. The engine has already chosen the transport,
    // so this only has to honor it — and the queue is non-blocking, so
    // handing work to the send task cannot stall this one.
    dispatch(
        out,
        context.common.socket,
        context.common.tun,
        Some(context.common.relayed),
    );
}

/// Whether a request to an on-demand relay is worth dialing it for, when no
/// connection to it is open. Everything but a `Pong` is: see the pool
/// thread's own comment where this is checked (#684).
fn opens_a_connection(item: &Relayed) -> bool {
    !matches!(item, Relayed::Pong(_))
}

/// Whether an event arriving on an on-demand connection is traffic that
/// should keep it open.
///
/// **Only a peer's datagram is.** The relay pings every client it holds every
/// 30 seconds to measure its round trip (ADR-0045 §4a), and §7.5 obliges a
/// reply; a connection kept open by that would never go idle at all, so a
/// node that moved its home would stay on the relay it left for as long as
/// that relay ran. ADR-0080's replacement waits for exactly that relay to
/// empty (#684). The rest — a `Pong` to this node's own probe, a `NotHere`,
/// a notice — is the relay talking, not a peer using the path.
fn keeps_on_demand_open(event: &crate::relay::Event) -> bool {
    matches!(event, crate::relay::Event::Packet { .. })
}

/// How long an on-demand connection is kept after its last datagram.
///
/// §9.1 says these "SHOULD be closed after a period with no traffic" and does
/// not say how long. Two minutes: long enough that an interactive flow with
/// gaps in it — a shell session, a paused transfer — does not pay for a TLS and
/// ML-DSA-87 handshake every time the user stops typing, and short enough that a
/// peer this node spoke to once does not leave a connection on somebody else's
/// relay for the rest of the day.
const ON_DEMAND_IDLE_MS: u64 = 120_000;

/// Hold the connections §9.1's second rule needs, and only for as long as it
/// needs them.
///
/// One thread owning the whole set rather than a shared map: dialing a relay is
/// a TLS and ML-DSA-87 handshake, and the datapath thread that happened to send
/// the first packet to a peer must not be the thread that waits for it. Every
/// datagram arrives here already addressed to a relay — the engine decided that
/// — so all this does is find the connection or start one.
fn on_demand_hub<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    common: &'scope RelayCommon<'scope>,
    mut requests: tokio::sync::mpsc::Receiver<(RelayId, Relayed)>,
) {
    // A runtime only to wait on the queue: the connections themselves are
    // driven by their own threads and runtimes, so nothing here can be starved
    // by a slow relay.
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        tracing::warn!(
            "karstd: cannot start the on-demand relay runtime; peers on other relays will \
                   be unreachable"
        );
        return;
    };
    let mut open: crate::ondemand::Pool<tokio::sync::mpsc::Sender<Relayed>> =
        crate::ondemand::Pool::new(ON_DEMAND_IDLE_MS);
    let mut next_sweep = Instant::now() + TICK;

    while !common.shutdown.requested() {
        // On a timer rather than only when the queue goes quiet. A node with
        // one busy peer elsewhere and one that has gone silent must still close
        // the second connection, and a sweep that only ran between requests
        // would never reach it while the first peer keeps talking.
        if Instant::now() >= next_sweep {
            next_sweep = Instant::now() + TICK;
            // **The relay this node holds is never also in the pool.** A relay
            // measured as an alternative and then adopted as the home relay
            // would otherwise be reached by two connections at once, and a
            // relay replaces an older connection for the same node id with the
            // newer one — so the two would take turns, each killing the other,
            // losing whatever was in flight. That is how a fragmented message
            // loses its second fragment and a tunnel carries handshakes but no
            // data.
            if let Some(home) = common.engine.home_estavelle() {
                if open.close(home) {
                    tracing::warn!(
                        "karstd: letting go of the on-demand connection to the relay this \
                         node now holds"
                    );
                }
            }
            let closed = open.expire(now_ms(common.started));
            if closed > 0 {
                tracing::warn!("karstd: closed {closed} idle on-demand relay connection(s)");
            }
        }
        // **The timeout is built inside the runtime, not passed into it.**
        // `tokio::time::timeout` arms a timer as it is constructed, and doing
        // that on a plain thread panics with "there is no reactor running" —
        // which killed this thread the moment the daemon started and left every
        // peer on another relay unreachable, while every test of the pool
        // itself went on passing.
        let Ok(request) =
            runtime.block_on(async { tokio::time::timeout(TICK, requests.recv()).await })
        else {
            continue;
        };
        let Some((estavelle_id, item)) = request else {
            return;
        };
        // Anything addressed to the relay this node already holds goes on the
        // connection it already has, rather than opening a second one to the
        // same place. This is the same rule as the sweep above, applied to the
        // request that would otherwise create the duplicate.
        if common.engine.home_estavelle() == Some(estavelle_id) {
            match item {
                Relayed::Packet {
                    destination,
                    payload,
                } => common.relayed.send_via(None, destination, &payload),
                Relayed::Ping(token) => common.relayed.ping(None, token),
                Relayed::Pong(token) => common.relayed.pong(None, token),
                // The connection was the request, and it exists.
                Relayed::Hold => {}
            }
            continue;
        }
        let now = now_ms(common.started);
        if open.peek(estavelle_id).is_none() {
            // **A `Pong` never opens a connection.** The ping it answers came
            // on one that has since closed, and the relay that sent it is
            // waiting on nothing a new connection could deliver: a relay
            // matches a `Pong` to the connection its `Ping` went out on.
            // Dialing for it is worse than waste: the relay pings every
            // client every 30 s, so a held connection closing just after a
            // ping would be reopened for another idle period, and a node
            // could keep going back to a relay it left (#684).
            if !opens_a_connection(&item) {
                continue;
            }
            // **Nor is the relay the home connection is moving to.** The move
            // opens its own connection there before leaving the old relay
            // (#682), and a second one from the pool would replace it, or be
            // replaced by it, and the two would take turns (#684). What this
            // drops is only what arrives in the moment before the home moves:
            // from then on it is the home relay, and the rule above sends
            // everything there on the home connection.
            if home_moving_to(common) == Some(estavelle_id) {
                common.relayed.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            // The registry is the only place a relay id becomes something
            // dialable. A peer publishing one this node does not have is
            // already filtered out when the roster is built, so reaching here
            // with an unknown id means the netmap changed underneath the packet
            // — drop it and let the next one be routed against the roster that
            // replaced it.
            let Some(relay) = common.engine.relay(estavelle_id) else {
                common.relayed.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            // **Why, not just what.** All three of §9.1's on-demand reasons
            // share this queue, and "dialing a relay" without the reason is
            // the kind of line that looks like an explanation and answers
            // nothing — an operator reading it cannot tell a peer being
            // reached from a relay being measured.
            tracing::warn!(
                "karstd: dialing {} {}",
                relay.address,
                match item {
                    Relayed::Packet { .. } => "to reach a peer that published it as its home relay",
                    Relayed::Ping(_) => "to measure it against the relay this node holds",
                    // Never dialed for (see the check above); named only so
                    // the match stays exhaustive.
                    Relayed::Pong(_) => "to answer a ping",
                    Relayed::Hold => "to stay reachable there while peers learn this node moved",
                }
            );
            let (tx, rx) = tokio::sync::mpsc::channel(RELAY_QUEUE);
            let last = Arc::new(AtomicU64::new(now));
            let activity = Arc::clone(&last);
            scope.spawn(move || {
                relay_worker(
                    RelayContext {
                        common,
                        relay,
                        role: RelayRole::OnDemand { activity },
                    },
                    rx,
                );
            });
            open.insert(estavelle_id, tx, last);
        }
        // Only a peer's datagram, or this node's own measurement, is use of
        // the path. A `Pong` answers the relay's ping, which it sends every
        // client every 30 s; a `Hold` only opened the connection. Neither
        // keeps it open, or a node would never leave the relay it moved off
        // (#684).
        let used = matches!(item, Relayed::Packet { .. } | Relayed::Ping(_));
        let queue = if used {
            open.route(estavelle_id, now)
        } else {
            open.peek(estavelle_id)
        };
        let Some(queue) = queue else {
            continue;
        };
        if queue.try_send(item).is_err() {
            common.relayed.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Feed this node's currently held relay's latest measured latency into every
/// peer's §8.4 comparison — GitHub issue #121, ADR-0019.
///
/// Ahead of [`apply_disco_paths`] in the tick on purpose, so a relay that just
/// connected or disconnected is reflected before `path_changes` decides
/// anything this tick, rather than one tick late.
fn sync_relay_latency(
    disco: &Mutex<disco::Disco>,
    home_selector: &Mutex<crate::home::Selector>,
    now: u64,
) {
    let latency = home_selector
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .chosen_latency_ms();
    let mut disco = disco
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match latency {
        Some(latency_ms) => disco.set_relay_latency(latency_ms, now),
        None => disco.clear_relay(now),
    }
}

/// Apply only Resurgence-confirmed paths to the PHREATIC roster. Candidates never
/// reach this boundary, so an unauthenticated endpoint cannot redirect data.
fn apply_disco_paths(disco: &Mutex<disco::Disco>, engine: &Engine) -> bool {
    let changes = disco
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .path_changes();
    let changed = !changes.is_empty();
    apply_path_changes(&changes, engine);
    changed
}

/// Perform the endpoint changes discovery asked for.
///
/// The two directions are not symmetric. An install displaces whatever was
/// there, because a confirmed direct path is better evidence than an address
/// learned from a handshake. A release is conditional on the installed address
/// still being in force, because a peer that rehandshakes teaches the datapath
/// its own endpoint, and discovery giving up is no reason to throw that away.
fn apply_path_changes(changes: &[disco::PathChange], engine: &Engine) {
    for change in changes {
        match *change {
            disco::PathChange::Install { peer, endpoint } => {
                let _ = engine.set_endpoint(peer, endpoint);
            }
            disco::PathChange::Release { peer, installed } => {
                let _ = engine.release_endpoint(peer, installed);
            }
        }
    }
}

/// Move the datapath and discovery to the roster in `updated` together.
///
/// **The caller holds the discovery lock across the whole swap**, and the order
/// inside it is load-bearing. A roster index names a different peer after
/// `reconfigure`, so the endpoints discovery installed for peers that are going
/// away or being replaced are withdrawn first, while the indices still mean what
/// they meant when they were written. The lock is what stops the timer thread
/// from applying a path in the middle and pointing one peer's traffic at
/// another's address.
///
/// Every netmap refresh comes through here, unchanged ones included, so a peer
/// that is still the same peer has to keep its direct path throughout (#727).
fn replace_roster(
    discovery: &mut disco::Disco,
    engine: &Engine,
    updated: &Arc<Config>,
    now: u64,
) -> crate::engine::Reconfigured {
    apply_path_changes(&discovery.release_replaced(updated), engine);
    let report = engine.reconfigure(updated);
    discovery.reconcile(updated, now);
    apply_path_changes(&discovery.confirmed_paths(), engine);
    report
}

/// Update the installed routes, recovering from a poisoned lock.
///
/// A poisoned lock means a thread panicked while holding it; the tracked set is
/// plain data rather than a half-written buffer, so continuing with it beats
/// taking the tunnel down for every peer.
fn apply_routes(
    routes: &Mutex<Routes>,
    tun: &NetworkDevice,
    config: &Config,
    selected_exit: Option<&str>,
) {
    routes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .apply(tun, config, selected_exit);
}

/// Apply gateway state fail-closed and retain the last readiness error for
/// status and diagnostics.
fn apply_gateway(
    gateway: &Mutex<crate::aven::Manager>,
    status: &Mutex<Option<String>>,
    config: &Config,
) {
    let mut manager = gateway
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let result = manager.reconcile(config);
    let warning = manager.warning();
    config
        .filter
        .require_kernel_guard(manager.input_guard_required());
    config
        .filter
        .set_scoped_ready(result.is_ok() && cfg!(target_os = "linux") && config.aven_forwarding);
    drop(manager);
    let error = match result {
        // Forwarding runs, but not completely (IPv6 off): say so where an
        // operator looks for gateway problems.
        Ok(_) => warning,
        Err(error) => {
            tracing::warn!(%error, "gateway forwarding is not ready");
            Some(error.to_string())
        }
    };
    *status
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = error;
}

#[cfg_attr(
    all(target_os = "macos", feature = "network-extension"),
    allow(dead_code)
)]
fn underlay_addresses(
    config: &Config,
    engine: Option<&Engine>,
    control_endpoint: Option<&str>,
) -> io::Result<BTreeSet<IpAddr>> {
    let mut out = BTreeSet::new();
    for peer in &config.peers {
        if let Some(endpoint) = peer.endpoint {
            out.insert(endpoint.ip());
        }
    }
    if let Some(engine) = engine {
        for peer in engine.status() {
            if let Some(endpoint) = peer.endpoint {
                out.insert(endpoint.ip());
            }
        }
    }
    for relay in &config.estavelles {
        resolve_socket_name(&relay.address, &mut out)?;
    }
    if let Some(endpoint) = control_endpoint {
        let (host, port) = url_authority(endpoint)?;
        resolve_host_port(host, port, &mut out)?;
    }
    Ok(out)
}

fn resolve_socket_name(value: &str, out: &mut BTreeSet<IpAddr>) -> io::Result<()> {
    if let Ok(endpoint) = value.parse::<std::net::SocketAddr>() {
        out.insert(endpoint.ip());
        return Ok(());
    }
    let resolved: Vec<_> = value.to_socket_addrs()?.collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("underlay endpoint {value:?} resolved to no addresses"),
        ));
    }
    out.extend(resolved.into_iter().map(|endpoint| endpoint.ip()));
    Ok(())
}

fn resolve_host_port(host: &str, port: u16, out: &mut BTreeSet<IpAddr>) -> io::Result<()> {
    if let Ok(address) = host.parse::<IpAddr>() {
        out.insert(address);
        return Ok(());
    }
    let resolved: Vec<_> = (host, port).to_socket_addrs()?.collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("underlay host {host:?} resolved to no addresses"),
        ));
    }
    out.extend(resolved.into_iter().map(|endpoint| endpoint.ip()));
    Ok(())
}

fn url_authority(endpoint: &str) -> io::Result<(&str, u16)> {
    let (_, rest) = endpoint.split_once("://").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "control endpoint has no URL scheme",
        )
    })?;
    let authority = rest.split('/').next().unwrap_or_default();
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "control endpoint has invalid IPv6 authority",
            )
        })?;
        let port = tail.strip_prefix(':').map_or(Ok(443), |value| {
            value
                .parse::<u16>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
        })?;
        return Ok((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (
            host,
            port.parse::<u16>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        ),
        _ => (authority, 443),
    };
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control endpoint has no host",
        ));
    }
    Ok((host, port))
}

// Infallible on Network Extension builds, where the provider owns routing;
// the signature stays fallible for Linux policy routing.
#[cfg_attr(
    all(target_os = "macos", feature = "network-extension"),
    allow(clippy::unnecessary_wraps)
)]
fn reconcile_exit(
    routes: &Mutex<Routes>,
    policy: &Mutex<crate::exit_policy::Manager>,
    tun: &NetworkDevice,
    config: &Config,
    engine: Option<&Engine>,
    control_endpoint: Option<&str>,
    selected: Option<&str>,
) -> io::Result<()> {
    if tun.userspace().is_some() {
        policy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .disable();
        apply_routes(routes, tun, config, selected);
        return Ok(());
    }

    // Main-table routes never include /0 on a kernel TUN. Subnets are applied
    // normally; the selected default is owned by the dedicated policy manager.
    apply_routes(routes, tun, config, None);
    let offer = selected.and_then(|route_id| {
        config.route_offers.iter().find(|offer| {
            offer.route_id == route_id
                && offer.kind == crate::route_offer::Kind::Exit
                && offer.role == crate::route_offer::Role::Recipient
        })
    });
    let mut policy = policy
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(offer) = offer else {
        policy.disable();
        return Ok(());
    };
    // A Network Extension's provider owns routing: it maps an active
    // recipient exit into its tunnel's default route, and the system keeps
    // its own sockets (control, relay, peers) out of that tunnel. So there is
    // no policy routing to stage — and no `ip` on macOS to stage it with
    // (ADR-0036).
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    {
        let _ = (engine, control_endpoint);
        policy.delegate(offer.prefix.base());
        Ok(())
    }
    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    {
        // Fails closed (GitHub issue #626, matching macOS since #609): the
        // exit's default route goes into the tunnel as soon as the exit is
        // selected, whether or not its gateway peer has a session yet. Until
        // it does, the engine has nowhere to send that traffic and drops it,
        // rather than letting it leave from the host's own address while the
        // user believes it leaves through the exit. Karst's own transport
        // still escapes: control, every relay (and so its reflector), and
        // every peer endpoint known so far keep main-table rules, and LAN
        // routes stay in the main table, so the exit's session can still come
        // up -- over a relay if nothing else. `karst aven exit disable`
        // restores direct access.
        //
        // `exit_route_active` stays false until the peer is established
        // (`exit_peer_established`), so status never reports an exit that
        // cannot carry traffic yet. `engine: None` (startup, before the
        // engine exists) fails closed too, with the escapes config alone
        // knows about; the reconcile once the engine is up adds its peers'.
        let escapes = underlay_addresses(config, engine, control_endpoint)?;
        policy.activate(tun.name(), offer.prefix.base(), escapes)
    }
}

/// Whether `route_id` names a currently offered, eligible exit route.
///
/// Pulled out of `exit_node_command`'s `ExitList` arm so `selected_offered`'s
/// logic — the operator-visible sign of dormant, dangling consent (GitHub
/// issue #109) — has a unit test that does not need the rest of that
/// function's dependencies.
fn exit_offer_is_present(route_offers: &[crate::route_offer::Offer], route_id: &str) -> bool {
    route_offers.iter().any(|offer| {
        offer.kind == crate::route_offer::Kind::Exit
            && offer.role == crate::route_offer::Role::Recipient
            && offer.route_id == route_id
    })
}

/// One `[[offers]]` row of `karst aven exit list`.
fn write_exit_offer(
    out: &mut String,
    offer: &crate::route_offer::Offer,
    active: bool,
    recorded: bool,
) {
    use std::fmt::Write as _;

    let _ = writeln!(out, "[[offers]]");
    let _ = writeln!(out, "route_id = {:?}", offer.route_id);
    // The route's name -- what tells one exit from another, since they all
    // share 0.0.0.0/0. Left out, not printed empty, when control predates
    // KarstRouteOffer.name.
    if !offer.name.is_empty() {
        let _ = writeln!(out, "name = {:?}", offer.name);
    }
    let _ = writeln!(out, "prefix = {:?}", offer.prefix.to_string());
    let _ = writeln!(out, "metric = {}", offer.metric);
    let _ = writeln!(out, "active = {active}");
    // ADR-0074 (issue #629): every candidate aven behind this exit is
    // offline, but control kept the offer instead of withdrawing it -- the
    // operator-visible reason a selected exit is failing closed right now
    // instead of routing.
    let _ = writeln!(out, "offline = {}", offer.aven_offline);
    // ADR-0082: said here so that it is known before consenting.
    let _ = writeln!(out, "destinations_may_be_recorded = {recorded}");
}

/// What `ExitUse` adds to its answer for an exit that may record.
fn exit_recording_notice(recorded: &[String], route_id: &str) -> &'static str {
    if recorded.iter().any(|id| id == route_id) {
        "destinations_may_be_recorded = true\n"
    } else {
        ""
    }
}

/// Handle the three local-consent commands against the current authenticated
/// netmap. The server can offer an exit, but only this state transition can
/// install its kernel route.
#[allow(clippy::too_many_arguments)]
fn exit_node_command(
    command: &ipc::Command,
    selection: Option<&Mutex<crate::exit_node::Selection>>,
    config: &Config,
    routes: &Mutex<Routes>,
    policy: &Mutex<crate::exit_policy::Manager>,
    tun: &NetworkDevice,
    engine: &Engine,
    control_endpoint: Option<&str>,
) -> String {
    use std::fmt::Write as _;

    let eligible = |offer: &&crate::route_offer::Offer| {
        offer.kind == crate::route_offer::Kind::Exit
            && offer.role == crate::route_offer::Role::Recipient
    };
    match command {
        ipc::Command::ExitList => {
            let selected = selection.and_then(|state| {
                state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active()
                    .map(str::to_owned)
            });
            let installed = tun.userspace().is_some()
                || policy
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active();
            let mut out = String::new();
            let _ = writeln!(out, "selected = {selected:?}");
            // The wire carries no distinction between a route the server
            // temporarily disabled and one deleted for good — both are
            // simply absent from config.route_offers (GitHub issue #109) —
            // so consent for an offer that has vanished is kept dormant
            // rather than guessed at automatically (docs/subnet-routers-
            // and-exit-nodes.md's Recovery table). This line is the operator-
            // visible signal for that state: a selected ID this daemon has
            // not seen offered in its current netmap, which `karst exit-node
            // disable` clears locally when that is really what is wanted.
            if let Some(route_id) = selected.as_deref() {
                let offered = exit_offer_is_present(&config.route_offers, route_id);
                let _ = writeln!(out, "selected_offered = {offered}");
            }
            let recorded = engine.recorded_routes();
            for offer in config.route_offers.iter().filter(eligible) {
                let active = installed && selected.as_deref() == Some(offer.route_id.as_str());
                write_exit_offer(&mut out, offer, active, recorded.contains(&offer.route_id));
            }
            out
        }
        ipc::Command::ExitUse(route_id) => {
            if !config
                .route_offers
                .iter()
                .filter(eligible)
                .any(|offer| offer.route_id == *route_id)
            {
                return format!("error = {:?}\n", "unknown or ineligible exit route");
            }
            let Some(selection) = selection else {
                return format!("error = {:?}\n", "exit-node consent is unavailable");
            };
            let mut state = selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = state.select(route_id) {
                return format!("error = {:?}\n", error.to_string());
            }
            let notice = exit_recording_notice(&engine.recorded_routes(), route_id);
            // #591: when another exit's gateway still owns the default prefix
            // in the running config, routing to it now would send this
            // node's traffic to the wrong exit. The refresh loop rebuilds the
            // config for the new selection on its next tick and applies it.
            if !exit_owned_by(config, route_id) {
                state.request_apply();
                return format!("selected = {route_id:?}\napplying = true\n{notice}");
            }
            if let Err(error) = reconcile_exit(
                routes,
                policy,
                tun,
                config,
                Some(engine),
                control_endpoint,
                Some(route_id),
            ) {
                return format!("error = {:?}\n", error.to_string());
            }
            format!("selected = {route_id:?}\n{notice}")
        }
        ipc::Command::ExitDisable => {
            let Some(selection) = selection else {
                return format!("error = {:?}\n", "exit-node consent is unavailable");
            };
            let mut state = selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = state.disable() {
                return format!("error = {:?}\n", error.to_string());
            }
            // #591: with nothing selected the default prefix belongs to the
            // deterministic owner again. Rebuild only if a previous choice
            // had moved it elsewhere; otherwise there is nothing to undo.
            if !default_exit_owners_in_place(config) {
                state.request_apply();
            }
            if let Err(error) = reconcile_exit(
                routes,
                policy,
                tun,
                config,
                Some(engine),
                control_endpoint,
                None,
            ) {
                return format!("error = {:?}\n", error.to_string());
            }
            "selected = None\n".to_owned()
        }
        _ => unreachable!("only exit-node commands reach this handler"),
    }
}

/// Whether `route_id`'s gateway already owns its exit prefix in `config`'s
/// cryptokey routing (#591): true for the deterministic owner, and for any
/// exit once the config has been rebuilt for that selection.
fn exit_owned_by(config: &Config, route_id: &str) -> bool {
    config
        .route_offers
        .iter()
        .find(|offer| {
            offer.route_id == route_id
                && offer.kind == crate::route_offer::Kind::Exit
                && offer.role == crate::route_offer::Role::Recipient
        })
        .is_some_and(|offer| {
            config.peers.iter().any(|peer| {
                peer.node_id == offer.aven_id && peer.allowed_ips.contains(&offer.prefix)
            })
        })
}

/// Whether every default prefix is owned by the gateway it would have with no
/// exit selected (#591), i.e. whether withdrawing a selection needs no
/// config rebuild.
fn default_exit_owners_in_place(config: &Config) -> bool {
    crate::route_offer::exit_owners(&config.route_offers, None)
        .iter()
        .all(|route_id| exit_owned_by(config, route_id))
}

/// The routes this node has installed, so a reconfiguration can diff them.
///
/// Tracked rather than recomputed from the kernel: reading the table back would
/// mean parsing `/proc` or speaking netlink in the other direction, and it
/// would also pick up routes somebody else installed — which are not ours to
/// remove.
#[derive(Debug, Default)]
struct Routes(std::collections::BTreeSet<(std::net::IpAddr, u8)>);

impl Routes {
    /// The prefixes actually installed over the tunnel right now — the
    /// ground truth `routing_report`/`routing_json` read a subnet
    /// recipient's own readiness from, since those routes live in the main
    /// table rather than behind a policy manager like the exit case.
    fn installed(&self) -> &std::collections::BTreeSet<(std::net::IpAddr, u8)> {
        &self.0
    }

    /// Which prefixes a configuration needs routed over the tunnel.
    ///
    /// A prefix already inside an interface address's on-link network is
    /// skipped: the kernel routes it for free from the address alone, and
    /// installing a second, identical route would be noise in `ip route` for no
    /// effect.
    fn wanted(
        config: &Config,
        selected_exit: Option<&str>,
    ) -> std::collections::BTreeSet<(std::net::IpAddr, u8)> {
        // A prefix this node itself gateways is never routed over its own
        // tunnel — it is reachable through the gateway's own local network
        // instead, and that route is not karstd's to manage.
        //
        // Checked against `route_offers` directly, not merely by the absence
        // of the prefix from a peer's `allowed_ips`: a role transition (this
        // node was a plain recipient of the prefix, pointed at a *different*
        // gateway, until an HA failover just made it the gateway itself)
        // leaves a stale `(prefix, some-other-peer)` entry installed for up
        // to one more reconciliation cycle after the netmap already agrees
        // this node is now the gateway. Withdrawing that stale entry only
        // undoes what karstd itself added — it cannot know to restore a
        // kernel route it never owned, such as the gateway's own connected
        // route to its local LAN, so the prefix must never be added here in
        // the first place once this node is the gateway for it.
        let gatewayed: std::collections::BTreeSet<(std::net::IpAddr, u8)> = config
            .route_offers
            .iter()
            .filter(|offer| offer.role == crate::route_offer::Role::Aven)
            .map(|offer| (offer.prefix.base(), offer.prefix.len()))
            .collect();
        let mut out = std::collections::BTreeSet::new();
        for peer in &config.peers {
            for range in &peer.allowed_ips {
                // A default cryptokey route identifies an exit gateway. Kernel
                // routing is a separate, locally consented decision below.
                if range.len() == 0 {
                    continue;
                }
                if gatewayed.contains(&(range.base(), range.len())) {
                    continue;
                }
                let on_link = config
                    .addresses
                    .iter()
                    .any(|a| a.network().contains(range.base()));
                if !on_link {
                    out.insert((range.base(), range.len()));
                }
            }
        }
        if let Some(selected) = selected_exit {
            if let Some(offer) = config.route_offers.iter().find(|offer| {
                offer.route_id == selected
                    && offer.kind == crate::route_offer::Kind::Exit
                    && offer.role == crate::route_offer::Role::Recipient
            }) {
                out.insert((offer.prefix.base(), offer.prefix.len()));
            }
        }
        out
    }

    /// Install what is missing and withdraw what is no longer wanted.
    ///
    /// Failures are reported and skipped rather than fatal. A route that cannot
    /// be installed costs reachability to one peer; giving up would cost the
    /// whole tunnel, and the node is already carrying traffic for everybody
    /// else by the time this runs.
    fn apply(&mut self, tun: &NetworkDevice, config: &Config, selected_exit: Option<&str>) {
        let wanted = Self::wanted(config, selected_exit);

        for (dst, len) in self.0.difference(&wanted) {
            match tun.remove_route(*dst, *len) {
                Ok(()) => {}
                Err(e) => tracing::warn!(%dst, len, error = %e, "could not withdraw route"),
            }
        }
        let mut installed = std::collections::BTreeSet::new();
        for (dst, len) in &wanted {
            match tun.add_route(*dst, *len) {
                Ok(()) => {
                    installed.insert((*dst, *len));
                }
                Err(e) => tracing::warn!(
                    %dst, len, error = %e,
                    "could not route over the tunnel; that peer will be unreachable"
                ),
            }
        }
        self.0 = installed;
    }
}

/// The node's overlay addresses as the engine holds them now — not the
/// startup `Config`'s, which go stale once the control server re-addresses
/// the node (#586). The macOS extension re-derives its tunnel settings from
/// these, so reporting stale ones would keep it on the old address.
fn live_addresses(engine: &Engine) -> Vec<String> {
    engine
        .config()
        .addresses
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Move the interface from `old` to `new` overlay addresses — the control
/// server re-addressed this node, e.g. because an admin changed the account's
/// network range (#586). Until this existed the TUN kept the address it was
/// created with, so a re-addressed node sent every packet from an address no
/// peer accepted until `karstd` restarted.
///
/// **New before old.** Adding first means there is never a moment with no
/// overlay address at all, and on Linux it keeps the old primary from taking
/// the new address down with it as a secondary of the same subnet.
///
/// Failures are logged, not fatal: the rest of the netmap still applies, and
/// the next refresh that changes addresses tries again. Returns whether
/// anything changed.
fn reconcile_addresses(
    tun: &NetworkDevice,
    old: &[crate::routing::InterfaceAddress],
    new: &[crate::routing::InterfaceAddress],
) -> bool {
    let (added, removed) = address_changes(old, new);
    if added.is_empty() && removed.is_empty() {
        return false;
    }
    tracing::info!(
        old = ?old.iter().map(ToString::to_string).collect::<Vec<_>>(),
        new = ?new.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "karstd: the control server moved this node to new overlay addresses"
    );
    for address in added {
        if let Err(error) = tun.add_address(address.addr, address.prefix_len) {
            tracing::warn!("karstd: cannot add overlay address {address}: {error}");
        }
    }
    for address in removed {
        if let Err(error) = tun.remove_address(address.addr, address.prefix_len) {
            tracing::warn!("karstd: cannot remove old overlay address {address}: {error}");
        }
    }
    true
}

/// Which addresses `new` adds to `old`, and which it drops, by address *and*
/// prefix length: the same host address on a wider network is a different
/// assignment, and the kernel matches removals on both.
fn address_changes(
    old: &[crate::routing::InterfaceAddress],
    new: &[crate::routing::InterfaceAddress],
) -> (
    Vec<crate::routing::InterfaceAddress>,
    Vec<crate::routing::InterfaceAddress>,
) {
    let added = new.iter().filter(|a| !old.contains(a)).copied().collect();
    let removed = old.iter().filter(|a| !new.contains(a)).copied().collect();
    (added, removed)
}

/// Create the TUN device and give it its addresses.
/// The running kernel's release string, for `karst status`.
///
/// Not sensitive, and it explains an offload, netlink or `utun` difference
/// better than any amount of guessing — which is exactly what a bug report from
/// a platform the maintainers do not run needs to carry.
#[cfg(target_os = "linux")]
fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_owned())
}

/// As above, where there is no `/proc`. `uname(1)` is POSIX and this runs once
/// per status request.
#[cfg(not(target_os = "linux"))]
fn kernel_release() -> String {
    std::process::Command::new("/usr/bin/uname")
        .arg("-r")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|release| !release.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Create the kernel TUN device, hiding the one signature difference Windows
/// has from Linux and macOS: `karst_tun::windows::Tun::create` also takes the
/// path to `wintun.dll`, which the other two platforms have no counterpart
/// to.
#[cfg(not(any(
    target_os = "windows",
    all(target_os = "macos", feature = "network-extension")
)))]
fn create_tun(cfg: &TunConfig) -> Result<Tun, karst_tun::TunError> {
    Tun::create(cfg)
}

/// `network-extension` replaces `create` with `from_fd` entirely (ADR-0026
/// item 2) — under this feature `karst_tun::Tun` is `mobile.rs`'s
/// fd-adoption backend, which has no `create` to call. `DeviceOrigin::Create`
/// still has to type-check under this build regardless — `run_with_control`
/// (the `LaunchDaemon` entry point) is not excluded by this feature, only
/// `run_with_adopted_fd` is added alongside it — so this refuses at runtime
/// rather than failing to compile, the same honesty
/// `PacketTunnelProvider.swift`'s own still-open gaps already hold
/// themselves to: this build has no device to create, only one to adopt.
#[cfg(all(target_os = "macos", feature = "network-extension"))]
fn create_tun(_cfg: &TunConfig) -> Result<Tun, karst_tun::TunError> {
    Err(karst_tun::TunError::OpenDevice(io::Error::other(
        "this build has no device-creation backend; the network-extension \
         feature only supports run_with_adopted_fd",
    )))
}

/// As above, on Windows: locate `wintun.dll` and create the adapter.
///
/// Fixed at `%ProgramFiles%\Karst\wintun.dll` — the MSI's install layout
/// (`plans/phase-6/10-windows-client.md` §7, ADR-0017) — with no
/// configuration knob to override it. There is nothing yet to point at
/// besides that path: no MSI exists to install anywhere else, and a future
/// privileged CI job can place `wintun.dll` at this well-known location
/// itself rather than this daemon needing to be told where to look.
#[cfg(target_os = "windows")]
fn create_tun(cfg: &TunConfig) -> Result<Tun, karst_tun::TunError> {
    let program_files = std::env::var_os("ProgramFiles").ok_or_else(|| {
        karst_tun::TunError::OpenDevice(io::Error::other(
            "%ProgramFiles% is not set; cannot locate wintun.dll",
        ))
    })?;
    let dll_path = std::path::Path::new(&program_files)
        .join("Karst")
        .join("wintun.dll");
    Tun::create(cfg, &dll_path)
}

/// How [`bring_up_interface`] obtains a tunnel device — ADR-0030.
#[derive(Clone, Copy)]
enum DeviceOrigin {
    /// Create one — the `LaunchDaemon` path, needing `CAP_NET_ADMIN`/root.
    Create,
    /// Adopt an already-open descriptor — the embedding path a sandboxed
    /// `NEPacketTunnelProvider` needs, since it may not create the interface
    /// itself (ADR-0022, ADR-0030).
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    AdoptFd(std::os::fd::RawFd),
}

/// Adopt a tunnel descriptor the platform side already created, instead of
/// creating one — the one `unsafe` *operation* in this crate (ADR-0030,
/// ADR-0003's "confined and self-documenting" posture applied here the way
/// it already applies to `karst-tun` itself). Not itself an `unsafe fn`:
/// the obligation belongs on [`run_with_adopted_fd`], the point where `fd`
/// first enters this crate as untrusted data — restating it here too would
/// scatter the same contract across every layer that merely forwards it.
#[cfg(all(target_os = "macos", feature = "network-extension"))]
#[allow(unsafe_code)]
fn adopt_tun(fd: std::os::fd::RawFd, cfg: &TunConfig) -> Result<Tun, karst_tun::TunError> {
    // SAFETY: `run_with_adopted_fd`'s own `unsafe fn` contract — this
    // function's only caller (`bring_up_interface`'s `AdoptFd` arm) is
    // reachable only from there.
    unsafe { Tun::from_fd(fd, cfg) }
}

fn bring_up_interface(config: &Config, attachment: DeviceOrigin) -> io::Result<NetworkDevice> {
    let tun_config = TunConfig {
        name: config.interface.clone(),
        // Segmentation offload, if the kernel offers it. One read can then
        // return a coalesced TCP stream instead of a single packet, which is
        // the syscall the datapath was bound by (PLAN.md §3.4).
        offload: true,
        ..TunConfig::default()
    };
    let tun = match attachment {
        DeviceOrigin::Create => match config.network_mode {
            crate::config::NetworkMode::Tun => create_tun(&tun_config)
                .map(NetworkDevice::Tun)
                .map_err(|e| io::Error::other(e.to_string()))?,
            crate::config::NetworkMode::Userspace => Userspace::create(&tun_config)
                .map(NetworkDevice::Userspace)
                .map_err(|e| io::Error::other(e.to_string()))?,
        },
        // `adopt_tun` is a safe fn — see its own doc comment on why the
        // `unsafe` obligation lives on `run_with_adopted_fd` instead, not
        // here too.
        #[cfg(all(target_os = "macos", feature = "network-extension"))]
        DeviceOrigin::AdoptFd(fd) => NetworkDevice::Tun(
            adopt_tun(fd, &tun_config).map_err(|e| io::Error::other(e.to_string()))?,
        ),
    };

    // ADR-0030 item 3: none of what follows runs for an adopted descriptor.
    // `NEPacketTunnelNetworkSettings` — set by the extension itself, before
    // this ever runs — owns addressing entirely for that build, the same
    // way ADR-0026 item 3 already gives it routing.
    #[cfg(all(target_os = "macos", feature = "network-extension"))]
    if matches!(attachment, DeviceOrigin::AdoptFd(_)) {
        return Ok(tun);
    }

    for addr in &config.addresses {
        // `addr.addr`, not the network: assigning the masked base would leave
        // the node without an address of its own.
        tun.set_address(addr.addr, addr.prefix_len)
            .map_err(|e| io::Error::other(e.to_string()))?;
    }
    // The stub is a local service address, not a peer allocation. The control
    // allocator reserves its containing /16, so adding this host route cannot
    // shadow a mesh node. Keep it on the kernel TUN; userspace attachment owns
    // its own sockets and must not claim a host address.
    //
    // **`add_secondary_address`, not `set_address`.** `set_address` assigns
    // through `SIOCSIFADDR`, which *replaces* an interface's address — calling
    // it again here for the stub would silently discard the overlay address
    // just assigned above, leaving the node holding only the DNS stub and
    // unreachable as a mesh peer. `add_secondary_address` uses the additive
    // `RTM_NEWADDR` netlink path instead, so both addresses coexist.
    //
    // Not compiled under `network-extension`: `add_secondary_address` is a
    // `macos::Tun`-only method (ADR-0026 item 3's LaunchDaemon backend),
    // absent from `mobile.rs`'s fd-adoption `Tun` — and this arm never
    // reaches an adopted descriptor anyway, per the early return above.
    #[cfg(not(all(target_os = "macos", feature = "network-extension")))]
    if let NetworkDevice::Tun(inner) = &tun {
        if config.dns.enabled
            && config.netmap_dns.magic_dns
            && (config.dns.stub_address.ip() == karst_dns::STUB_ADDRESS
                || config.dns.stub_address.ip()
                    == std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 100, 100, 100)))
        {
            if config.dns.stub_address.ip() != karst_dns::STUB_ADDRESS {
                tracing::warn!("Explicit legacy DNS endpoint overlaps Tailscale Quad100; remove dns.stub_address to use the platform default");
            }
            inner
                .add_secondary_address(config.dns.stub_address.ip(), 32)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
    }
    Ok(tun)
}

/// How many datapath workers this run should actually spawn —
/// `node.datapath_workers`, reduced to what this platform and attachment
/// mode can support (karst-net/karst#118).
///
/// **A silent reduction, not a startup failure.** `datapath_workers` in a
/// config file is meant to be as portable as `offload` already is: a fleet
/// is not always one platform, and a value that only helps on some of it
/// should not fail startup on the rest. An operator who configured more than
/// this returns gets a log line saying why, once, at startup.
#[cfg(target_os = "linux")]
fn effective_datapath_workers(config: &Config, tun: &NetworkDevice) -> usize {
    let requested = config.datapath_workers.max(1);
    if requested == 1 {
        return 1;
    }
    match tun {
        NetworkDevice::Tun(primary) if primary.multi_queue() => requested,
        NetworkDevice::Tun(_) => {
            tracing::warn!(
                requested,
                "node.datapath_workers > 1 was requested but this kernel declined \
                 IFF_MULTI_QUEUE; carrying on with a single queue"
            );
            1
        }
        NetworkDevice::Userspace(_) => {
            tracing::warn!(
                requested,
                "node.datapath_workers > 1 has no effect in userspace attachment mode"
            );
            1
        }
    }
}

/// As above, on every platform without `IFF_MULTI_QUEUE`/`SO_REUSEPORT`
/// receive scaling — which today is every platform but Linux.
#[cfg(not(target_os = "linux"))]
fn effective_datapath_workers(config: &Config, _tun: &NetworkDevice) -> usize {
    if config.datapath_workers > 1 {
        tracing::warn!(
            requested = config.datapath_workers,
            "node.datapath_workers > 1 has no effect on this platform; \
             IFF_MULTI_QUEUE and SO_REUSEPORT receive scaling are Linux-only"
        );
    }
    1
}

/// Bind the datapath socket, with `SO_REUSEPORT` set if and only if more than
/// one worker is going to share this port.
///
/// A plain [`UdpTransport::bind_via_nat64`] for `workers == 1` rather than
/// always asking for `SO_REUSEPORT` and simply never opening a second socket:
/// the option itself has a cost even with one socket wearing it — any other
/// local process can then bind the same port and take a share of this node's
/// traffic. `effective_datapath_workers` already keeps `workers` at `1`
/// unless an operator asked for more *and* the platform can grant it, so this
/// is the one place that decision becomes a different socket option.
#[cfg(target_os = "linux")]
fn bind_datapath_socket(config: &Config, workers: usize) -> io::Result<UdpTransport> {
    if workers > 1 {
        UdpTransport::bind_reuseport_via_nat64(config.listen, config.nat64)
    } else {
        UdpTransport::bind_via_nat64(config.listen, config.nat64)
    }
}

/// As above, where `bind_reuseport_via_nat64` does not exist at all —
/// `effective_datapath_workers` already pins `workers` to `1` here, so the
/// plain bind is the only one ever needed.
#[cfg(not(target_os = "linux"))]
fn bind_datapath_socket(config: &Config, _workers: usize) -> io::Result<UdpTransport> {
    UdpTransport::bind_via_nat64(config.listen, config.nat64)
}

/// Open queue/socket `1..workers`, each paired the way worker 0 (`tun`/the
/// socket [`bind_datapath_socket`] returned) already is.
///
/// # Errors
/// Any failure opening an additional TUN queue or binding an additional
/// reuseport socket.
#[cfg(target_os = "linux")]
fn open_extra_workers(
    config: &Config,
    tun: &NetworkDevice,
    workers: usize,
) -> io::Result<Vec<(NetworkDevice, UdpTransport)>> {
    let mut extra = Vec::with_capacity(workers.saturating_sub(1));
    for _ in 1..workers {
        // `effective_datapath_workers` only returns more than `1` for a
        // `NetworkDevice::Tun` whose primary queue is itself multi-queue —
        // reaching the `Userspace` arm here would be that function's bug, not
        // a configuration this daemon can be handed at runtime.
        let NetworkDevice::Tun(primary) = tun else {
            return Err(io::Error::other(
                "datapath sharding requires network_mode = \"tun\"; this is a bug, not a \
                 configuration error, since effective_datapath_workers already checked this",
            ));
        };
        let queue = primary
            .open_queue()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let socket = UdpTransport::bind_reuseport_via_nat64(config.listen, config.nat64)?;
        socket.set_read_timeout(Some(POLL_TIMEOUT))?;
        extra.push((NetworkDevice::Tun(queue), socket));
    }
    Ok(extra)
}

/// As above, where there is never anything to open: `effective_datapath_workers`
/// already pins `workers` to `1` on every platform without `Tun::open_queue`.
///
/// `Result` in the return type is never actually needed on this platform —
/// this arm can't fail — but the signature has to match the Linux one above
/// since `run_with_control` calls whichever this `cfg` selects with `?`.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn open_extra_workers(
    _config: &Config,
    _tun: &NetworkDevice,
    _workers: usize,
) -> io::Result<Vec<(NetworkDevice, UdpTransport)>> {
    Ok(Vec::new())
}

/// Save the traffic audit's last window, then stop, on SIGTERM or SIGINT.
///
/// `main.rs` explains why there is otherwise no signal handler. This one is
/// installed only with `[traffic_audit]` configured, because without it every
/// restart would lose up to one window of counts. It has its own thread, so
/// that a refresh loop stuck on a stalled server cannot keep the process from
/// stopping: `Flush::run` gives up after a few seconds.
#[cfg(unix)]
fn save_audit_on_signal(
    shutdown: &Shutdown,
    flush: &crate::traffic_audit::Flush,
    socket_path: &std::path::Path,
    status_socket_path: Option<&std::path::Path>,
) {
    use tokio::signal::unix::{signal, SignalKind};
    let waited = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| {
            runtime.block_on(async {
                let mut terminate = signal(SignalKind::terminate())?;
                let mut interrupt = signal(SignalKind::interrupt())?;
                while !shutdown.requested() {
                    tokio::select! {
                        _ = terminate.recv() => return Ok(true),
                        _ = interrupt.recv() => return Ok(true),
                        () = tokio::time::sleep(TICK) => {}
                    }
                }
                Ok(false)
            })
        });
    match waited {
        Ok(true) => {
            flush.run();
            stop(socket_path, status_socket_path);
        }
        Ok(false) => {}
        Err(error) => tracing::warn!(
            "karstd: traffic audit: cannot catch signals, so stopping loses the last window: {error}"
        ),
    }
}

/// Save and deliver the last window, and let whoever waits for it continue.
fn finish_audit(
    runtime: &tokio::runtime::Runtime,
    audit: Option<(crate::traffic_audit::Auditor, &crate::traffic_audit::Flush)>,
    client: &mut crate::control::Client,
    engine: &Engine,
    started: Instant,
) {
    if let Some((auditor, flush)) = audit {
        runtime.block_on(auditor.finish(client, || engine.drain_forwarded(now_ms(started))));
        flush.finished();
    }
}

/// Stop the process, having been asked to.
///
/// **This exits rather than unwinding**, and the reason is worth stating.
/// The TUN reader is blocked in `read(2)` on a character device. There is no
/// safe way to wake it: a read timeout is not available on a TUN fd, and
/// `poll(2)` needs FFI, which ADR-0003 confines to `karst-tun`. Polling a
/// non-blocking device on a timer would work, but at the cost of adding that
/// timer's latency to every packet on the datapath — paying a permanent
/// throughput penalty to make one administrative command tidier.
///
/// Exiting is also *correct* rather than merely expedient: the interface is not
/// persistent, so the kernel removes it when this process's descriptor closes,
/// which happens on any exit. The only thing that would otherwise be left
/// behind is the socket file, removed here first.
fn stop(socket_path: &std::path::Path, status_socket_path: Option<&std::path::Path>) -> ! {
    let _ = std::fs::remove_file(socket_path);
    if let Some(path) = status_socket_path {
        let _ = std::fs::remove_file(path);
    }
    std::process::exit(0)
}

/// Render a reply to a control command.
///
/// TOML, because the daemon already depends on a TOML parser and because a
/// human reading `karst status` output and a script parsing it should be
/// looking at the same bytes.
/// The `karst status` body, for tests that need to scan it.
#[must_use]
pub fn status_report(
    config: &Config,
    engine: &Engine,
    device: Attachment<'_>,
    uptime_secs: u64,
) -> String {
    let _ = uptime_secs;
    report(
        &ipc::Command::Status,
        config,
        engine,
        device,
        Instant::now(),
        &AtomicU64::new(0),
        Some(portmap::Snapshot::new(config.port_mapping)),
        BugReportExtras::default(),
    )
}

/// The `karst bugreport` body, for the leak scan.
///
/// Exported rather than reachable only over the control socket, because the
/// scan that proves it carries no key material must be able to render it
/// without standing up a daemon — and a check that is awkward to run is one
/// that stops being run.
#[must_use]
pub fn bug_report_for_test(
    config: &Config,
    engine: &Engine,
    device: Attachment<'_>,
    uptime_secs: u64,
) -> String {
    let _ = uptime_secs;
    bug_report(
        config,
        engine,
        device,
        Instant::now(),
        &AtomicU64::new(0),
        BugReportExtras::default(),
    )
}

/// The live packet device, as reporting sees it.
///
/// Name and MTU travel together because both belong to the **device** rather
/// than to the configuration, and userspace mode is where that stops being a
/// pedantic distinction: it creates no host interface at all, so reporting
/// `config.interface` sends an operator to look at an `ip link` entry that does
/// not exist — and makes the two modes indistinguishable in precisely the
/// output that exists to tell them apart.
#[derive(Debug, Clone, Copy)]
pub struct Attachment<'a> {
    /// The device's own name: a TUN interface, or `"userspace"`.
    pub name: &'a str,
    /// The tunnel MTU. §13.6 requires it be reportable, because a path that
    /// black-holes full-size packets is otherwise very hard to diagnose.
    pub mtu: usize,
    /// TCP sockets the userspace stack is holding, or `None` in TUN mode where
    /// the kernel owns them.
    ///
    /// Reported because in userspace mode the daemon *is* the TCP stack, so a
    /// number that only ever rises is the visible form of GitHub issue [#49](https://github.com/karst-net/karst/issues/49) — and
    /// nothing else in the status output would show it.
    pub sockets: Option<usize>,
    /// Datagrams refused because their destination is in an address family
    /// this datapath socket cannot reach, and whether that is possible at all.
    ///
    /// `None` on a dual-stack socket, where the question does not arise.
    /// `Some(n)` on an `AF_INET` one, where every IPv6 candidate is
    /// unreachable and *nothing else in the daemon says so* — the send paths
    /// drop errors on purpose, so the symptom is silence. GitHub issue [#56](https://github.com/karst-net/karst/issues/56).
    pub unreachable_family: Option<u64>,
}

/// `SweepTracker`'s counters, read for one `metrics_report` call — GitHub
/// issue #240.
#[derive(Clone, Copy)]
struct HomeSweepMetrics {
    /// Sweeps a network change has started, including one cut short by
    /// another change before it finished. A flapping interface shows up
    /// here as a burst, which is the point: this is what makes that visible
    /// at all.
    started: u64,
    /// Of those, how many ended with a different relay held than the one
    /// the sweep began with.
    changed: u64,
    /// Milliseconds spent sweeping, summed over every sweep that has ended
    /// — paired with `duration_ms_count` rather than exposed as an average,
    /// so a scrape taken between sweeps still reports the true total instead
    /// of needing one to be in progress.
    duration_ms_sum: u64,
    /// Sweeps that have ended, cut short or not. The denominator for
    /// `duration_ms_sum`.
    duration_ms_count: u64,
}

/// Aggregate local health suitable for alerting without per-route label cardinality.
fn gateway_health_metrics(config: &Config, active: bool) -> String {
    use std::fmt::Write as _;
    let offers = config
        .route_offers
        .iter()
        .filter(|offer| offer.role == crate::route_offer::Role::Aven)
        .count();
    let disabled = if config.aven_forwarding { 0 } else { offers };
    let ready = if active && config.aven_forwarding {
        crate::aven::Ruleset::from_config(config).grants.len()
    } else {
        0
    };
    let degraded = offers.saturating_sub(ready + disabled);
    let mut out = String::from("# HELP karst_gateway_offers Gateway grants by local forwarding health.\n# TYPE karst_gateway_offers gauge\n");
    for (label, value) in [
        ("ready", ready),
        ("degraded", degraded),
        ("disabled", disabled),
    ] {
        let _ = writeln!(out, "karst_gateway_offers{{state=\"{label}\"}} {value}");
    }
    out
}

/// Render `Engine::Stats` and route/gateway state as Prometheus text —
/// `Command::Metrics`'s payload (plans/phase-6/08-observability.md §3.1,
/// §5 W6 item 1).
///
/// Field names are `bug_report`'s `[stats]` section translated to
/// `karst_<field>`, not reinvented, so a support engineer reading both a
/// bugreport and a metrics dump recognizes the same numbers.
#[allow(clippy::too_many_lines)]
fn metrics_report(
    stats: &crate::engine::Stats,
    relay_dropped: u64,
    route_offers: usize,
    gateway_active: bool,
    exit_route_active: bool,
    home_sweeps: HomeSweepMetrics,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();

    let counters: &[(&str, &str, u64)] = &[
        (
            "karst_tx_packets",
            "Packets encrypted and sent.",
            stats.tx_packets,
        ),
        (
            "karst_rx_packets",
            "Packets decrypted and delivered to the host.",
            stats.rx_packets,
        ),
        (
            "karst_unroutable",
            "Packets from the host with no peer owning the destination.",
            stats.unroutable,
        ),
        (
            "karst_source_violations",
            "Packets from a peer claiming a source address it does not own.",
            stats.source_violations,
        ),
        (
            "karst_mac_failures",
            "Datagrams discarded by the fragment MAC before any state was touched.",
            stats.mac_failures,
        ),
        (
            "karst_cookie_replies_issued",
            "CookieReply datagrams sent under load — §9.1's load-shedding path.",
            stats.cookie_replies_issued,
        ),
        (
            "karst_tx_dropped_no_session",
            "Packets dropped because no session was established yet.",
            stats.tx_dropped_no_session,
        ),
        (
            "karst_rx_dropped_unknown_source",
            "Inbound messages dropped because neither their source address nor their receiver index identified a peer.",
            stats.rx_dropped_unknown_source,
        ),
        (
            "karst_decrypt_failures",
            "Authenticated-decryption failures on inbound transport data.",
            stats.decrypt_failures,
        ),
        (
            "karst_decrypt_failures_auth",
            "Of karst_decrypt_failures: rejected as a forged or out-of-date AEAD tag.",
            stats.decrypt_failures_auth,
        ),
        (
            "karst_decrypt_failures_replay",
            "Of karst_decrypt_failures: already seen, or outside the replay window.",
            stats.decrypt_failures_replay,
        ),
        (
            "karst_decrypt_failures_expired",
            "Of karst_decrypt_failures: the session was past REJECT_AFTER_MS, or its \
             counter space was exhausted.",
            stats.decrypt_failures_expired,
        ),
        (
            "karst_decrypt_failures_malformed",
            "Of karst_decrypt_failures: too short to be a transport message at all.",
            stats.decrypt_failures_malformed,
        ),
        (
            "karst_malformed",
            "Inbound datagrams that could not even be parsed as a fragment.",
            stats.malformed,
        ),
        (
            "karst_bedrock_head_agreed",
            "Peer head claims that agreed with this node's verified Bedrock chain.",
            stats.bedrock_head_agreed,
        ),
        (
            "karst_bedrock_equivocation",
            "Peer head claims that diverged from this node's verified Bedrock chain \
             — any value above zero is an incident.",
            stats.bedrock_equivocation,
        ),
        (
            "karst_acl_denied_in",
            "Authenticated packets from a peer that the ACL refused.",
            stats.acl_denied_in,
        ),
        (
            "karst_acl_denied_out",
            "Packets from the host the ACL refused to send.",
            stats.acl_denied_out,
        ),
        (
            "karst_acl_unclassifiable",
            "Packets denied because their ports could not be established at all.",
            stats.acl_unclassifiable,
        ),
        (
            "karst_relay_dropped",
            "Packets dropped by the bounded queue to the relay worker.",
            relay_dropped,
        ),
        (
            "karst_home_sweeps_started",
            "Home-relay sweeps a network change has started — ponor-v1.md \
             §9.1/§9.2, GitHub issue #240. A burst means a flapping interface.",
            home_sweeps.started,
        ),
        (
            "karst_home_sweeps_changed",
            "Of those, how many ended on a different home relay than the one \
             the sweep began with.",
            home_sweeps.changed,
        ),
        (
            "karst_home_sweep_duration_ms_sum",
            "Milliseconds spent sweeping, summed over every sweep that has \
             ended. Divide by the matching _count metric for the mean.",
            home_sweeps.duration_ms_sum,
        ),
        (
            "karst_home_sweep_duration_ms_count",
            "Home-relay sweeps that have ended, cut short or not.",
            home_sweeps.duration_ms_count,
        ),
    ];
    for (name, help, value) in counters {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} counter");
        let _ = writeln!(out, "{name} {value}");
    }

    let gauges: &[(&str, &str, u64)] = &[
        (
            "karst_route_offers",
            "Route offers this node's netmap currently carries.",
            route_offers as u64,
        ),
        (
            "karst_gateway_active",
            "Whether this node is currently forwarding as a subnet/exit gateway.",
            u64::from(gateway_active),
        ),
        (
            "karst_exit_route_active",
            "Whether an exit-route offer is currently selected and installed.",
            u64::from(exit_route_active),
        ),
    ];
    for (name, help, value) in gauges {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} gauge");
        let _ = writeln!(out, "{name} {value}");
    }

    out
}

#[cfg(test)]
mod metrics_report_tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::{metrics_report, HomeSweepMetrics};
    use crate::engine::Stats;

    /// No sweep has run — the common case for most of a node's life.
    fn no_sweeps() -> HomeSweepMetrics {
        HomeSweepMetrics {
            started: 0,
            changed: 0,
            duration_ms_sum: 0,
            duration_ms_count: 0,
        }
    }

    /// Every counter and gauge appears with its own `# HELP`/`# TYPE`
    /// preamble and the right value — the shape a Prometheus scraper
    /// requires, and the property `tests/leakscan.rs`'s denylist test
    /// depends on finding real `karst_*` lines to check in the first place.
    #[test]
    fn every_field_gets_help_type_and_value() {
        let stats = Stats {
            tx_packets: 11,
            rx_packets: 22,
            bedrock_equivocation: 3,
            ..Stats::default()
        };
        let out = metrics_report(&stats, 7, 2, true, false, no_sweeps());

        assert!(out.contains("# TYPE karst_tx_packets counter"));
        assert!(out.contains("karst_tx_packets 11"));
        assert!(out.contains("karst_rx_packets 22"));
        assert!(out.contains("karst_bedrock_equivocation 3"));
        assert!(out.contains("karst_relay_dropped 7"));
        assert!(out.contains("# TYPE karst_route_offers gauge"));
        assert!(out.contains("karst_route_offers 2"));
        assert!(
            out.contains("karst_gateway_active 1"),
            "gateway_active=true must render as 1, not the word true"
        );
        assert!(out.contains("karst_exit_route_active 0"));
    }

    /// The sweep counters a scrape sees mid-roam: one sweep started, none
    /// finished yet, so there is nothing to sum or average — GitHub issue
    /// #240.
    #[test]
    fn home_sweep_metrics_render_as_their_own_counters() {
        let out = metrics_report(
            &Stats::default(),
            0,
            0,
            false,
            false,
            HomeSweepMetrics {
                started: 4,
                changed: 1,
                duration_ms_sum: 9_500,
                duration_ms_count: 3,
            },
        );

        assert!(out.contains("# TYPE karst_home_sweeps_started counter"));
        assert!(out.contains("karst_home_sweeps_started 4"));
        assert!(out.contains("karst_home_sweeps_changed 1"));
        assert!(out.contains("karst_home_sweep_duration_ms_sum 9500"));
        assert!(out.contains("karst_home_sweep_duration_ms_count 3"));
    }

    /// `# HELP`/`# TYPE` lines outnumber value lines only by their own count
    /// — i.e. every metric name appears exactly three times (HELP, TYPE,
    /// value), never a stray duplicate from copy-pasting the tuple table.
    ///
    /// Counts by each line's own leading token rather than a raw substring
    /// search: `karst_decrypt_failures_auth` legitimately contains
    /// `karst_decrypt_failures` as a prefix, and a substring count would
    /// charge every one of its own HELP/TYPE/value lines against the
    /// shorter name too.
    #[test]
    fn no_metric_name_is_duplicated() {
        fn leading_token(line: &str) -> &str {
            line.strip_prefix("# HELP ")
                .or_else(|| line.strip_prefix("# TYPE "))
                .unwrap_or(line)
                .split(' ')
                .next()
                .unwrap_or("")
        }

        let out = metrics_report(&Stats::default(), 0, 0, false, false, no_sweeps());
        for line in out.lines().filter(|l| l.starts_with("# TYPE ")) {
            let name = leading_token(line);
            let occurrences = out.lines().filter(|l| leading_token(l) == name).count();
            assert_eq!(
                occurrences, 3,
                "{name} appears {occurrences} times, want 3 (HELP, TYPE, value)"
            );
        }
    }
}

/// Whether the selected exit offer's backing peer has a live session: some
/// established peer carries the offer's own default prefix in its
/// `allowed_ips`.
///
/// Part of what `exit_route_active` reports (GitHub issue #609). Every
/// platform installs the exit's default route at selection, so traffic fails
/// closed while the peer connects: on Linux `reconcile_exit` activates the
/// policy at once (#626), and on macOS the Network Extension provider owns
/// the route. Without this, `exit_route_active` would read `true` the moment
/// an exit was chosen, while nothing could carry its traffic yet.
fn exit_peer_established(config: &Config, selected_exit: Option<&str>, engine: &Engine) -> bool {
    exit_peer_established_among(config, selected_exit, &engine.status())
}

/// [`exit_peer_established`] over an already-read peer list.
fn exit_peer_established_among(
    config: &Config,
    selected_exit: Option<&str>,
    peers: &[crate::engine::PeerStatus],
) -> bool {
    let Some(offer) = selected_exit.and_then(|selected| {
        config.route_offers.iter().find(|offer| {
            offer.route_id == selected
                && offer.kind == crate::route_offer::Kind::Exit
                && offer.role == crate::route_offer::Role::Recipient
        })
    }) else {
        return false;
    };
    let prefix = offer.prefix.to_string();
    peers
        .iter()
        .any(|peer| peer.established && peer.allowed_ips.contains(&prefix))
}

/// The selected exit route, but only if it is still a real `Exit`/`Recipient`
/// offer in `config` *and* actually installed and carrying traffic
/// (`exit_route_installed` includes [`exit_peer_established`]) — the same check
/// `routing_report`'s `[routing]` section and `metrics_report`'s
/// `karst_exit_route_active` gauge must agree on, so a stale selection
/// left over from a netmap that no longer offers it does not read as active
/// in one report and inactive in the other.
fn active_exit_route<'a>(
    config: &Config,
    selected_exit: Option<&'a str>,
    exit_route_installed: bool,
) -> Option<&'a str> {
    selected_exit
        .filter(|selected| {
            config.route_offers.iter().any(|offer| {
                offer.route_id == **selected
                    && offer.kind == crate::route_offer::Kind::Exit
                    && offer.role == crate::route_offer::Role::Recipient
            })
        })
        .filter(|_| exit_route_installed)
}

/// Whether a subnet recipient offer's own prefix is actually in the main
/// routing table — the `Routes::installed` counterpart to
/// `active_exit_route`'s policy check, read directly rather than through a
/// selection step: unlike an exit route, a subnet recipient route has no
/// local-consent gate, so "installed" is the only readiness signal there is.
fn subnet_route_installed(
    offer: &crate::route_offer::Offer,
    installed_routes: &std::collections::BTreeSet<(std::net::IpAddr, u8)>,
) -> bool {
    installed_routes.contains(&(offer.prefix.base(), offer.prefix.len()))
}

fn routing_report(
    config: &Config,
    selected_exit: Option<&str>,
    exit_route_installed: bool,
    gateway_active: bool,
    gateway_error: Option<&str>,
    installed_routes: &std::collections::BTreeSet<(std::net::IpAddr, u8)>,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let active_exit = active_exit_route(config, selected_exit, exit_route_installed);
    let _ = writeln!(out, "\n[routing]");
    let _ = writeln!(out, "offers = {}", config.route_offers.len());
    let _ = writeln!(out, "selected_exit = {selected_exit:?}");
    let _ = writeln!(out, "exit_route_active = {}", active_exit.is_some());
    let _ = writeln!(out, "aven_forwarding = {}", config.aven_forwarding);
    let _ = writeln!(out, "gateway_active = {gateway_active}");
    let _ = writeln!(out, "gateway_error = {gateway_error:?}");

    for offer in &config.route_offers {
        let kind = match offer.kind {
            crate::route_offer::Kind::Subnet => "subnet",
            crate::route_offer::Kind::Exit => "exit",
        };
        let role = match offer.role {
            crate::route_offer::Role::Recipient => "recipient",
            crate::route_offer::Role::Aven => "aven",
        };
        let active = role == "aven" && gateway_active
            || kind == "exit"
                && role == "recipient"
                && active_exit == Some(offer.route_id.as_str())
            || kind == "subnet"
                && role == "recipient"
                && subnet_route_installed(offer, installed_routes);
        let _ = writeln!(out, "\n[[route]]");
        let _ = writeln!(out, "route_id = {:?}", offer.route_id);
        // See exit_node_command's ExitList arm.
        if !offer.name.is_empty() {
            let _ = writeln!(out, "name = {:?}", offer.name);
        }
        let _ = writeln!(out, "prefix = {:?}", offer.prefix.to_string());
        let _ = writeln!(out, "kind = {kind:?}");
        let _ = writeln!(out, "role = {role:?}");
        let _ = writeln!(out, "metric = {}", offer.metric);
        let _ = writeln!(out, "masquerade = {}", offer.masquerade);
        let _ = writeln!(out, "keep_route = {}", offer.keep_route);
        let _ = writeln!(out, "active = {active}");
        // ADR-0074 (issue #629): see exit_node_command's ExitList arm.
        let _ = writeln!(out, "offline = {}", offer.aven_offline);
    }
    out
}

/// Data only `Command::BugReport` needs, bundled so `report`'s own signature
/// does not keep growing one positional argument per new bugreport section —
/// `Status` and every other command ignore this entirely.
#[derive(Default)]
struct BugReportExtras {
    since_last_push: Option<Duration>,
    /// See [`Reachability`]. A snapshot (not the live `Mutex`) taken once at
    /// the point a report is requested, so rendering it never holds a lock a
    /// relay worker might also want.
    relay_health: Vec<(String, Reachability)>,
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn report(
    command: &ipc::Command,
    config: &Config,
    engine: &Engine,
    device: Attachment<'_>,
    started: Instant,
    relay_dropped: &AtomicU64,
    portmap: Option<portmap::Snapshot>,
    bug_report_extras: BugReportExtras,
) -> String {
    use std::fmt::Write as _;

    match command {
        ipc::Command::Version => format!("version = \"{}\"\n", crate::VERSION),
        ipc::Command::Down => "stopping = true\n".to_owned(),
        ipc::Command::BugReport => bug_report(
            config,
            engine,
            device,
            started,
            relay_dropped,
            bug_report_extras,
        ),
        ipc::Command::DnsStatus
        | ipc::Command::DnsQuery(_)
        | ipc::Command::AvenStatus
        | ipc::Command::ExitList
        | ipc::Command::ExitUse(_)
        | ipc::Command::ExitDisable
        | ipc::Command::Metrics
        | ipc::Command::StatusJson
        | ipc::Command::FileSend { .. }
        | ipc::Command::FileAccept { .. }
        | ipc::Command::FileReject { .. }
        | ipc::Command::FilePending
        | ipc::Command::FileReceipts => {
            unreachable!("handled before general report")
        }
        ipc::Command::Status => {
            let stats = engine.stats();
            let peers = engine.status();

            let mut out = String::new();
            // Writing to a String is infallible; the `let _` keeps this
            // panic-free without an `unwrap` on every line.
            let _ = writeln!(out, "interface = \"{}\"", device.name);
            // §13.6 requires the tunnel MTU be reportable: a path that
            // black-holes full-size packets is otherwise very hard to diagnose.
            let _ = writeln!(out, "mtu = {}", device.mtu);
            let _ = writeln!(out, "listen = \"{}\"", config.listen);
            let _ = writeln!(out, "uptime_seconds = {}", started.elapsed().as_secs());
            let addrs: Vec<String> = live_addresses(engine);
            let _ = writeln!(out, "addresses = {addrs:?}");
            // The engine's live config, not the startup `config`: a netmap
            // push can rotate the epoch while the daemon is running.
            let _ = writeln!(out, "psk_epoch = {}", engine.config().psk_epoch);
            // ADR-0082: the device's user is told where an administrator may
            // see which destinations they reach.
            let recorded = engine.recorded_networks();
            if !recorded.is_empty() {
                let _ = writeln!(out, "destinations_may_be_recorded_in = {recorded:?}");
            }
            let resolvers = engine.recorded_resolvers();
            if !resolvers.is_empty() {
                let _ = writeln!(out, "dns_query_names_may_be_recorded_at = {resolvers:?}");
            }
            if let Some(sockets) = device.sockets {
                let _ = writeln!(out, "userspace_sockets = {sockets}");
            }
            if let Some(refused) = device.unreachable_family {
                // Printed on every IPv4-only node, not only when the count is
                // nonzero. "This node cannot use IPv6" is the fact an operator
                // needs, and it is true before the first peer advertises an
                // IPv6 candidate as well as after.
                let _ = writeln!(out, "ipv6 = \"unreachable (node.listen is IPv4)\"");
                let _ = writeln!(out, "ipv6_candidates_refused = {refused}");
            }

            let mapping = portmap.unwrap_or_else(|| portmap::Snapshot::new(config.port_mapping));
            let _ = writeln!(out, "\n[portmap]");
            let _ = writeln!(out, "portmap_enabled = {}", mapping.enabled);
            let _ = writeln!(out, "portmap_state = \"{}\"", mapping.state);
            let _ = writeln!(
                out,
                "portmap_gateway = \"{}\"",
                mapping
                    .gateway
                    .map_or_else(|| "-".to_owned(), |addr| addr.to_string())
            );
            let _ = writeln!(
                out,
                "portmap_protocol = \"{}\"",
                mapping.protocol.map_or("-", |protocol| match protocol {
                    Protocol::NatPmp => "natpmp",
                    Protocol::Pcp => "pcp",
                })
            );
            let _ = writeln!(
                out,
                "portmap_internal = \"{}\"",
                mapping
                    .internal
                    .map_or_else(|| "-".to_owned(), |addr| addr.to_string())
            );
            let _ = writeln!(
                out,
                "portmap_external = \"{}\"",
                mapping
                    .external
                    .map_or_else(|| "-".to_owned(), |addr| addr.to_string())
            );
            if let Some(renews) = mapping.renews_in_seconds() {
                let _ = writeln!(out, "portmap_renews_in_seconds = {renews}");
            }
            if let Some(reason) = mapping.reason {
                let _ = writeln!(out, "portmap_reason = \"{reason}\"");
            }
            if let Some(retry_in) = mapping.retry_in {
                let _ = writeln!(out, "portmap_retry_in_seconds = {}", retry_in.as_secs());
            }

            let _ = writeln!(out, "\n[stats]");
            let _ = writeln!(out, "tx_packets = {}", stats.tx_packets);
            let _ = writeln!(out, "rx_packets = {}", stats.rx_packets);
            let _ = writeln!(out, "unroutable = {}", stats.unroutable);
            let _ = writeln!(out, "source_violations = {}", stats.source_violations);
            let _ = writeln!(out, "mac_failures = {}", stats.mac_failures);
            let _ = writeln!(
                out,
                "tx_dropped_no_session = {}",
                stats.tx_dropped_no_session
            );
            let _ = writeln!(
                out,
                "rx_dropped_unknown_source = {}",
                stats.rx_dropped_unknown_source
            );
            let _ = writeln!(out, "malformed = {}", stats.malformed);
            let _ = writeln!(out, "decrypt_failures = {}", stats.decrypt_failures);
            let _ = writeln!(
                out,
                "decrypt_failures_auth = {}",
                stats.decrypt_failures_auth
            );
            let _ = writeln!(
                out,
                "decrypt_failures_replay = {}",
                stats.decrypt_failures_replay
            );
            let _ = writeln!(
                out,
                "decrypt_failures_expired = {}",
                stats.decrypt_failures_expired
            );
            let _ = writeln!(
                out,
                "decrypt_failures_malformed = {}",
                stats.decrypt_failures_malformed
            );
            let _ = writeln!(out, "acl_denied_in = {}", stats.acl_denied_in);
            let _ = writeln!(out, "acl_denied_out = {}", stats.acl_denied_out);
            let _ = writeln!(out, "acl_unclassifiable = {}", stats.acl_unclassifiable);
            let _ = writeln!(out, "ssh_denied = {}", stats.ssh_denied);
            let _ = writeln!(out, "file_transfer_denied = {}", stats.file_transfer_denied);
            let _ = writeln!(
                out,
                "file_transfer_completed = {}",
                stats.file_transfer_completed
            );
            let _ = writeln!(out, "file_transfer_failed = {}", stats.file_transfer_failed);
            // **Silent loss is the failure this line exists to prevent.** The
            // queue to the relay worker is bounded and drops rather than
            // blocking, which is the right trade — but a node quietly shedding
            // relayed traffic is indistinguishable from a node whose peers have
            // gone away, and those call for opposite responses.
            let _ = writeln!(
                out,
                "relay_dropped = {}",
                relay_dropped.load(Ordering::Relaxed)
            );

            // **Not a cosmetic line.** An operator debugging "why can I not
            // reach this host" has to be able to tell a node enforcing
            // deny-all from one enforcing nothing, and the two are
            // indistinguishable from outside in opposite directions.
            let _ = writeln!(out, "\n[policy]");
            match config.filter.rule_counts() {
                None => {
                    let _ = writeln!(out, "enforcing = false");
                    let _ = writeln!(out, "source = \"none (static roster)\"");
                }
                Some((inbound, outbound)) => {
                    let _ = writeln!(out, "enforcing = true");
                    let _ = writeln!(out, "ingress_rules = {inbound}");
                    let _ = writeln!(out, "egress_rules = {outbound}");
                    let _ = writeln!(out, "skipped_peers = {}", config.skipped.len());
                    if inbound == 0 && outbound == 0 {
                        let _ = writeln!(
                            out,
                            "note = \"no rules: this is default deny, not unfiltered\""
                        );
                    }
                }
            }

            // The independent SSH admission gate (plans/phase-6/
            // 07-acl-gated-ssh.md §3.1), reported as its own section rather
            // than folded into [policy] above: an operator must be able to
            // tell "no ssh block at all" from "an ssh block enforcing
            // deny-all" from "N ssh rules", the same three-way distinction
            // [policy] makes for the general filter, and via the identical
            // is_enforcing/rule_count shape.
            let _ = writeln!(out, "\n[ssh_policy]");
            match config.ssh_filter.rule_count() {
                None => {
                    let _ = writeln!(out, "enforcing = false");
                    let _ = writeln!(out, "source = \"none (no ssh block in policy)\"");
                }
                Some(rules) => {
                    let _ = writeln!(out, "enforcing = true");
                    let _ = writeln!(out, "rules = {rules}");
                    if rules == 0 {
                        let _ = writeln!(
                            out,
                            "note = \"no rules: this denies all ssh beyond the general policy\""
                        );
                    }
                }
            }

            for p in peers {
                let _ = writeln!(out, "\n[[peer]]");
                let _ = writeln!(out, "name = \"{}\"", p.name);
                let _ = writeln!(out, "hint = \"{}\"", p.hint);
                let _ = writeln!(
                    out,
                    "endpoint = \"{}\"",
                    p.endpoint.map_or_else(|| "-".to_owned(), |e| e.to_string())
                );
                let state = if !p.established {
                    "connecting"
                } else if p.rekeying {
                    "established (rekeying)"
                } else {
                    "established"
                };
                let _ = writeln!(out, "state = \"{state}\"");
                let _ = writeln!(out, "allowed_ips = {:?}", p.allowed_ips);
                let _ = writeln!(out, "psk_fallback = {}", p.psk_is_fallback);
                // §8.3: a relayed path is a working path, not a failure — but
                // it is slower and it discloses traffic timing to the relay, so
                // it is stated rather than left to be inferred from a latency
                // measurement. "none" is a third answer and a different problem.
                let _ = writeln!(out, "transport = \"{}\"", p.transport);
                // Running totals, not rates — a caller wanting throughput
                // samples this twice and differences it. See `PeerStatus`.
                let _ = writeln!(out, "tx_bytes = {}", p.tx_bytes);
                let _ = writeln!(out, "rx_bytes = {}", p.rx_bytes);
            }
            out
        }
    }
}

/// `Command::StatusJson`'s payload — the same facts `Command::Status` renders
/// as TOML-ish text, structured for a script instead of a person.
///
/// docs/adr/0026-macos-network-extension-backend.md item 6: an MDM health
/// check (Jamf `launchctl print` plus this) needs "control-plane: connected"
/// and "network identity: enrolled" as fields it can assert on, not lines it
/// has to pattern-match out of the text format — which this crate makes no
/// promise not to reword.
#[derive(serde::Serialize)]
struct StatusJson {
    version: &'static str,
    revision: &'static str,
    artifact_id: Option<&'static str>,
    interface: String,
    mtu: usize,
    listen: String,
    uptime_seconds: u64,
    addresses: Vec<String>,
    psk_epoch: u32,
    /// Networks where an Aven may record which destinations this device
    /// reaches (ADR-0082). Absent when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    destinations_may_be_recorded_in: Vec<String>,
    /// Resolvers, as "ip:port", at which an Aven may record the names this
    /// device looks up (ADR-0082 §2). Absent when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    dns_query_names_may_be_recorded_at: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    userspace_sockets: Option<usize>,
    /// `Some(n)` only on an IPv4-only socket — see [`Attachment::unreachable_family`].
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6_candidates_refused: Option<u64>,
    portmap: PortmapJson,
    stats: StatsJson,
    policy: PolicyJson,
    ssh_policy: SshPolicyJson,
    peers: Vec<PeerJson>,
    /// `None` on the unprivileged status socket, which serves the same
    /// narrower subset `Command::Status` already gives it there — see
    /// `ipc.rs`'s module note on why that socket exists at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    control: Option<ControlJson>,
}

#[derive(serde::Serialize)]
struct PortmapJson {
    enabled: bool,
    state: &'static str,
    gateway: Option<String>,
    protocol: Option<&'static str>,
    internal: Option<String>,
    external: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    renews_in_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_in_seconds: Option<u64>,
}

#[derive(serde::Serialize)]
struct StatsJson {
    tx_packets: u64,
    rx_packets: u64,
    unroutable: u64,
    source_violations: u64,
    mac_failures: u64,
    tx_dropped_no_session: u64,
    rx_dropped_unknown_source: u64,
    malformed: u64,
    decrypt_failures: u64,
    decrypt_failures_auth: u64,
    decrypt_failures_replay: u64,
    decrypt_failures_expired: u64,
    decrypt_failures_malformed: u64,
    acl_denied_in: u64,
    acl_denied_out: u64,
    acl_unclassifiable: u64,
    ssh_denied: u64,
    file_transfer_denied: u64,
    file_transfer_completed: u64,
    file_transfer_failed: u64,
    relay_dropped: u64,
}

/// Mirrors `report`'s `[policy]` section's three-way distinction: no ACL
/// notion at all, versus an ACL enforcing deny-all, versus one with rules —
/// see that section's comment for why collapsing these would hide a real
/// difference from an operator.
#[derive(serde::Serialize)]
struct PolicyJson {
    enforcing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ingress_rules: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    egress_rules: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped_peers: Option<usize>,
}

#[derive(serde::Serialize)]
struct SshPolicyJson {
    enforcing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules: Option<usize>,
}

#[derive(serde::Serialize)]
struct PeerJson {
    name: String,
    hint: String,
    endpoint: Option<String>,
    established: bool,
    rekeying: bool,
    allowed_ips: Vec<String>,
    psk_fallback: bool,
    /// `Transport`'s own `Display` — "direct" | "relay" | "none" — reused
    /// rather than re-matched, so a transport this struct doesn't know about
    /// yet cannot compile without also updating this string.
    transport: String,
    tx_bytes: u64,
    rx_bytes: u64,
}

/// Only present when the caller holds the control-plane state the admin
/// socket's closure already has in scope — see [`StatusJson::control`].
#[derive(serde::Serialize)]
struct ControlJson {
    control_synchronized: bool,
    /// When a control sync last succeeded, in Unix seconds; `null` if none
    /// has since start (GitHub issue #657). Stays at the last success while
    /// `control_synchronized` is false, which is the point: it is how long
    /// the device has been out of sync.
    last_synchronized_unix: Option<u64>,
    control_peers: usize,
    routing: RoutingJson,
    discovery: DiscoveryJson,
}

/// Mirrors `discovery_report`'s `[discovery]` section.
#[derive(serde::Serialize, Default)]
struct DiscoveryJson {
    reflectors: usize,
    reflexive: Vec<String>,
}

impl DiscoveryJson {
    fn of(disco: &Mutex<disco::Disco>) -> Self {
        let disco = disco
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self {
            reflectors: disco.reflectors(),
            reflexive: disco
                .reflected_addresses()
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }
}

/// `karst status`'s `[discovery]` section (#590). Without a reflector a node
/// behind NAT never learns its public address, so every session to another
/// NAT-bound node stays on the estavelle relay; the only earlier symptom was
/// the absence of a public address in debug logs, so it is said outright.
fn discovery_report(discovery: &DiscoveryJson) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("\n[discovery]\n");
    let _ = writeln!(out, "reflectors = {}", discovery.reflectors);
    let _ = writeln!(out, "reflexive = {:?}", discovery.reflexive);
    if discovery.reflectors == 0 {
        let _ = writeln!(
            out,
            "reflexive_note = \"no estavelle offered a reflector; behind NAT this node cannot learn its public address and stays relayed\""
        );
    }
    out
}

/// Mirrors `routing_report`'s `[routing]` section and its `[[route]]` rows.
#[derive(serde::Serialize)]
struct RoutingJson {
    offers: usize,
    selected_exit: Option<String>,
    exit_route_active: bool,
    gateway_active: bool,
    aven_forwarding: bool,
    gateway_error: Option<String>,
    routes: Vec<RouteJson>,
}

// These booleans are independent wire/status facts, not lifecycle states.
#[allow(clippy::struct_excessive_bools)]
#[derive(serde::Serialize)]
struct RouteJson {
    route_id: String,
    /// `KarstRouteOffer.name`, the route's operator-facing name; omitted
    /// when control predates it, so a client falls back on its own label.
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    prefix: String,
    kind: &'static str,
    role: &'static str,
    metric: u32,
    masquerade: bool,
    keep_route: bool,
    active: bool,
    /// ADR-0074 (issue #629): see `exit_node_command`'s `ExitList` arm.
    offline: bool,
    /// An Aven may record which destinations this device reaches through it
    /// (ADR-0082). To be shown before asking for consent to an exit.
    destinations_may_be_recorded: bool,
}

fn routing_json(
    config: &Config,
    selected_exit: Option<&str>,
    exit_route_installed: bool,
    gateway_active: bool,
    gateway_error: Option<&str>,
    installed_routes: &std::collections::BTreeSet<(std::net::IpAddr, u8)>,
    recorded: &[String],
) -> RoutingJson {
    let active_exit = active_exit_route(config, selected_exit, exit_route_installed);
    let routes = config
        .route_offers
        .iter()
        .map(|offer| {
            let kind = match offer.kind {
                crate::route_offer::Kind::Subnet => "subnet",
                crate::route_offer::Kind::Exit => "exit",
            };
            let role = match offer.role {
                crate::route_offer::Role::Recipient => "recipient",
                crate::route_offer::Role::Aven => "aven",
            };
            let active = role == "aven" && gateway_active
                || kind == "exit"
                    && role == "recipient"
                    && active_exit == Some(offer.route_id.as_str())
                || kind == "subnet"
                    && role == "recipient"
                    && subnet_route_installed(offer, installed_routes);
            RouteJson {
                route_id: offer.route_id.clone(),
                name: offer.name.clone(),
                prefix: offer.prefix.to_string(),
                kind,
                role,
                metric: offer.metric,
                masquerade: offer.masquerade,
                keep_route: offer.keep_route,
                active,
                offline: offer.aven_offline,
                destinations_may_be_recorded: recorded.contains(&offer.route_id),
            }
        })
        .collect();
    RoutingJson {
        offers: config.route_offers.len(),
        selected_exit: selected_exit.map(str::to_owned),
        exit_route_active: active_exit.is_some(),
        gateway_active,
        aven_forwarding: config.aven_forwarding,
        gateway_error: gateway_error.map(str::to_owned),
        routes,
    }
}

/// `Command::StatusJson`'s renderer — see [`StatusJson`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn status_json(
    config: &Config,
    engine: &Engine,
    device: &Attachment<'_>,
    started: Instant,
    relay_dropped: &AtomicU64,
    portmap: Option<portmap::Snapshot>,
    control: Option<ControlJson>,
) -> String {
    let stats = engine.stats();
    let peers = engine.status();
    let mapping = portmap.unwrap_or_else(|| portmap::Snapshot::new(config.port_mapping));
    let renews_in_seconds = mapping.renews_in_seconds();

    let policy = match config.filter.rule_counts() {
        None => PolicyJson {
            enforcing: false,
            source: Some("none (static roster)"),
            ingress_rules: None,
            egress_rules: None,
            skipped_peers: None,
        },
        Some((inbound, outbound)) => PolicyJson {
            enforcing: true,
            source: None,
            ingress_rules: Some(inbound),
            egress_rules: Some(outbound),
            skipped_peers: Some(config.skipped.len()),
        },
    };
    let ssh_policy = match config.ssh_filter.rule_count() {
        None => SshPolicyJson {
            enforcing: false,
            source: Some("none (no ssh block in policy)"),
            rules: None,
        },
        Some(rules) => SshPolicyJson {
            enforcing: true,
            source: None,
            rules: Some(rules),
        },
    };

    let json = StatusJson {
        version: crate::VERSION,
        revision: crate::REVISION,
        artifact_id: crate::build_identity::artifact_id(),
        interface: device.name.to_owned(),
        mtu: device.mtu,
        listen: config.listen.to_string(),
        uptime_seconds: started.elapsed().as_secs(),
        addresses: live_addresses(engine),
        psk_epoch: engine.config().psk_epoch,
        destinations_may_be_recorded_in: engine.recorded_networks(),
        dns_query_names_may_be_recorded_at: engine.recorded_resolvers(),
        userspace_sockets: device.sockets,
        ipv6_candidates_refused: device.unreachable_family,
        portmap: PortmapJson {
            enabled: mapping.enabled,
            state: mapping.state,
            gateway: mapping.gateway.map(|a| a.to_string()),
            protocol: mapping.protocol.map(|p| match p {
                Protocol::NatPmp => "natpmp",
                Protocol::Pcp => "pcp",
            }),
            internal: mapping.internal.map(|a| a.to_string()),
            external: mapping.external.map(|a| a.to_string()),
            renews_in_seconds,
            reason: mapping.reason,
            retry_in_seconds: mapping.retry_in.map(|d| d.as_secs()),
        },
        stats: StatsJson {
            tx_packets: stats.tx_packets,
            rx_packets: stats.rx_packets,
            unroutable: stats.unroutable,
            source_violations: stats.source_violations,
            mac_failures: stats.mac_failures,
            tx_dropped_no_session: stats.tx_dropped_no_session,
            rx_dropped_unknown_source: stats.rx_dropped_unknown_source,
            malformed: stats.malformed,
            decrypt_failures: stats.decrypt_failures,
            decrypt_failures_auth: stats.decrypt_failures_auth,
            decrypt_failures_replay: stats.decrypt_failures_replay,
            decrypt_failures_expired: stats.decrypt_failures_expired,
            decrypt_failures_malformed: stats.decrypt_failures_malformed,
            acl_denied_in: stats.acl_denied_in,
            acl_denied_out: stats.acl_denied_out,
            acl_unclassifiable: stats.acl_unclassifiable,
            ssh_denied: stats.ssh_denied,
            file_transfer_denied: stats.file_transfer_denied,
            file_transfer_completed: stats.file_transfer_completed,
            file_transfer_failed: stats.file_transfer_failed,
            relay_dropped: relay_dropped.load(Ordering::Relaxed),
        },
        policy,
        ssh_policy,
        peers: peers
            .into_iter()
            .map(|p| PeerJson {
                name: p.name,
                hint: p.hint,
                endpoint: p.endpoint.map(|e| e.to_string()),
                established: p.established,
                rekeying: p.rekeying,
                allowed_ips: p.allowed_ips,
                psk_fallback: p.psk_is_fallback,
                transport: p.transport.to_string(),
                tx_bytes: p.tx_bytes,
                rx_bytes: p.rx_bytes,
            })
            .collect(),
        control,
    };

    // `StatusJson` is all owned/plain data with no `Serialize` failure mode
    // (no maps with non-string keys, no floats that could be NaN) — this
    // fallback exists so a future field can't turn an IPC reply into a panic,
    // not because one is expected today.
    serde_json::to_string_pretty(&json)
        .unwrap_or_else(|e| format!("{{\"error\": \"failed to render status: {e}\"}}"))
}

/// Current DNS state for `karst dns status`.
fn dns_report(
    config: &Config,
    listener_live: bool,
    host_integration: &str,
    host_state: &str,
    search_list: crate::dns::SearchList,
    cache: Option<karst_dns::cache::Stats>,
    failures: &[String],
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "enabled = {}", config.dns.enabled);
    let _ = writeln!(out, "listener = {listener_live}");
    let _ = writeln!(out, "stub_address = \"{}\"", config.dns.stub_address);
    let _ = writeln!(out, "magic_dns = {}", config.netmap_dns.magic_dns);
    let _ = writeln!(out, "host_integration = \"{host_integration}\"");
    let _ = writeln!(out, "host_state = \"{host_state}\"");
    let _ = writeln!(out, "zone = \"{}\"", config.netmap_dns.zone);
    let _ = writeln!(out, "upstreams = {:?}", config.netmap_dns.nameservers);
    let _ = writeln!(
        out,
        "search_domains = {:?}",
        config.netmap_dns.search_domains
    );
    // Directly under the list it qualifies, because the two are only meaningful
    // together: `/etc/resolver` routes every name below these domains to the
    // stub and still leaves a bare hostname unqualified.
    let _ = writeln!(out, "search_list = \"{}\"", search_list.as_str());
    let _ = writeln!(out, "split_routes = {}", config.netmap_dns.routes.len());
    let cache = cache.unwrap_or_default();
    let _ = writeln!(out, "cache_entries = {}", cache.entries);
    let _ = writeln!(out, "cache_hits = {}", cache.hits);
    let _ = writeln!(out, "cache_misses = {}", cache.misses);
    let mut failures = failures.to_vec();
    if config.dns.enabled && config.netmap_dns.magic_dns && !listener_live {
        failures.push(format!("DNS listener unavailable at {}; check daemon logs for a bind/configuration error and configure dns.stub_address to a free endpoint", config.dns.stub_address));
    }
    let _ = writeln!(out, "recent_failures = {failures:?}");
    out
}

/// Explain the resolver decision for `karst dns query` without emitting a DNS
/// request. The control command is deliberately diagnostic: forwarding an
/// arbitrary operator-supplied name would make a status check generate network
/// traffic and could leak a name while diagnosing a leak-prevention policy.
fn dns_query_report(config: &Config, name: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "name = {name:?}");
    match crate::dns::from_config(config) {
        Ok(None) => {
            let _ = writeln!(out, "path = \"disabled\"");
            let _ = writeln!(out, "reason = \"MagicDNS listener is not enabled\"");
        }
        Ok(Some(resolver)) => match resolver.resolve(name, karst_dns::RecordType::A, true) {
            Ok(karst_dns::Resolution::Authoritative(response)) => {
                let _ = writeln!(out, "path = \"authoritative\"");
                let _ = writeln!(out, "response = {:?}", response.kind);
                let _ = writeln!(out, "records = {:?}", response.records);
            }
            Ok(karst_dns::Resolution::Forward { resolvers, split }) => {
                let path = if split { "split-dns" } else { "upstream" };
                let _ = writeln!(out, "path = \"{path}\"");
                let _ = writeln!(out, "upstreams = {resolvers:?}");
            }
            Ok(karst_dns::Resolution::Refused) => {
                let _ = writeln!(out, "path = \"refused\"");
            }
            Err(error) => {
                let _ = writeln!(out, "path = \"invalid\"");
                let _ = writeln!(out, "error = {error:?}");
            }
        },
        Err(error) => {
            let _ = writeln!(out, "path = \"invalid\"");
            let _ = writeln!(out, "error = {error:?}");
        }
    }
    out
}

/// Perform the I/O an engine asked for.
/// Decide which protocol an arriving datagram belongs to, and handle it.
///
/// Resurgence shares the datapath socket with PHREATIC — `resurgence-v1.md` §4, and it must,
/// because a path is only useful if it is the one PHREATIC will take and a NAT
/// binding proven on one port says nothing about another.
///
/// `Disco` is asked first and **falls through on anything it cannot
/// authenticate**, not merely on a missing magic. That distinction is the whole
/// of the demultiplexer's correctness: `phreatic-v1.md` §5 begins every datagram
/// with a CSPRNG-drawn `reassembly_id`, so roughly one in 2^32 starts with
/// Resurgence's four bytes by chance, and a decision made on the magic alone would
/// discard a real fragment about once a day on a busy node with nothing in any
/// log to explain it.
fn demultiplex(
    reasm: &mut Reassembler,
    datagram: &[u8],
    from: std::net::SocketAddr,
    now_ms: u64,
    disco: &Mutex<disco::Disco>,
    engine: &Engine,
) -> Output {
    let verdict = match disco.lock() {
        Ok(mut d) => d.inbound(datagram, from, now_ms),
        // A poisoned lock means another thread panicked holding it. Dropping
        // the datagram would be a silent connectivity failure; the discovery
        // state is a cache of reachability, so carrying on with it is safe.
        Err(poisoned) => poisoned.into_inner().inbound(datagram, from, now_ms),
    };
    match verdict {
        disco::Verdict::Handled(datagrams) => Output {
            // A `Pong` answers the socket the `Ping` arrived on, and this
            // function is only reached from that socket.
            datagrams: datagrams
                .into_iter()
                .map(|(d, to)| (d, Via::Direct(to)))
                .collect(),
            packets: Vec::new(),
            files_received: Vec::new(),
        },
        disco::Verdict::NotResurgence => {
            engine.inbound(reasm, datagram, from, now_ms, &responder_randomness())
        }
    }
}

/// Perform the I/O the engine asked for.
///
/// The two transports are split here rather than in the engine, which names a
/// destination and owns no socket. Direct datagrams keep the batched
/// `sendmmsg` path they had; relayed ones are handed to the worker that owns
/// the Ponor connection.
///
/// **The split is done without allocating on the common path.** Almost every
/// `Output` is entirely direct or entirely relayed, so the batch is built from
/// the direct ones in place and a separate pass only runs when a relayed
/// datagram is actually present.
fn dispatch(out: Output, socket: &UdpTransport, tun: &NetworkDevice, relay: Option<&RelaySender>) {
    let mut direct: Vec<(&[u8], std::net::SocketAddr)> = Vec::with_capacity(out.datagrams.len());
    for (datagram, via) in &out.datagrams {
        match via {
            Via::Direct(to) => direct.push((datagram.as_slice(), *to)),
            Via::Relay {
                relay: on,
                destination,
            } => {
                if let Some(relay) = relay {
                    relay.send_via(*on, *destination, datagram);
                }
            }
        }
    }

    match direct.len() {
        0 => {}
        // One datagram is the common case on a single flow; batching it would
        // cost an extra syscall's worth of setup for nothing.
        1 => {
            if let Some((datagram, to)) = direct.first() {
                // A send failure is per-datagram: a full buffer or an
                // unreachable host must not take the daemon down. The protocol
                // already retransmits.
                let _ = socket.send_to(datagram, *to);
            }
        }
        // A handshake is two fragments and a burst can be more. One syscall.
        _ => {
            let mut offset = 0;
            while offset < direct.len() {
                let Some(rest) = direct.get(offset..) else {
                    break;
                };
                match socket.send_batch(rest) {
                    // A short count is normal; resume from where it stopped.
                    Ok(0) | Err(_) => {
                        // A peer may honestly advertise a private address and
                        // a reachable public one in the same batch. If the
                        // first `sendmmsg` target is unroutable here, the one
                        // after it still has to be tried: one dead candidate
                        // must not suppress the working one beside it.
                        for (datagram, to) in rest {
                            let _ = socket.send_to(datagram, *to);
                        }
                        break;
                    }
                    Ok(n) => offset += n,
                }
            }
        }
    }
    for packet in out.packets {
        let _ = tun.send(&packet);
    }
    for file in out.files_received {
        land_received_file(&file);
    }
}

/// Write a verified, completed transfer to disk — GitHub issue #212. The
/// engine only decrypts and validates (mirroring the TUN write just above:
/// `Output` names the I/O, `dispatch` performs it); where the bytes land is
/// this function's job alone, same as `filetransfer::default_incoming_dir`'s
/// own doc comment describes.
///
/// Failure is logged and otherwise swallowed, the same discipline the TUN
/// write above already uses: a transfer that could not be saved must not
/// take the daemon down, and the sender has no way to be told anyway — the
/// `Receipt` frame already went out reporting a verified transfer before
/// this ever runs.
fn land_received_file(file: &filetransfer::ReceivedFile) {
    let Some(dir) = filetransfer::default_incoming_dir() else {
        tracing::warn!(
            peer = %file.peer_name,
            name = %file.name,
            "no incoming directory available (HOME/USERPROFILE unset); \
             completed file transfer was verified but not saved"
        );
        return;
    };
    match filetransfer::save_received_file(&dir, &file.name, &file.bytes) {
        Ok(path) => {
            tracing::info!(peer = %file.peer_name, name = %file.name, path = %path.display(), "file transfer complete");
        }
        Err(error) => {
            tracing::warn!(peer = %file.peer_name, name = %file.name, %error, "could not save completed file transfer");
        }
    }
}

/// Handle the five file-transfer IPC commands (GitHub issue #212) against
/// the live engine.
///
/// Unlike every other admin-socket command, these can originate real
/// traffic — `offer_file`/`accept_transfer`/`reject_transfer` each return an
/// [`Output`] the way the datapath workers' own inbound/poll handling does,
/// and it is flushed here with the exact same [`dispatch`] those workers
/// call, over the same socket: there is no separate send path to keep in
/// sync with the real one.
///
/// A file's bytes are read from disk here, by `karstd` itself — never
/// carried over the control socket, which is one line in and one reply out
/// (`ipc`'s module doc) and has no business budgeting for an arbitrarily
/// large payload.
fn file_transfer_command(
    command: &ipc::Command,
    engine: &Engine,
    socket: &UdpTransport,
    tun: &NetworkDevice,
    relay: Option<&RelaySender>,
    started: Instant,
) -> String {
    use std::fmt::Write as _;

    let now = now_ms(started);
    let config = engine.config();
    let peer_name = |index: PeerIndex| {
        config
            .peers
            .get(index)
            .map_or_else(|| "unknown".to_owned(), |p| p.name.clone())
    };

    match command {
        ipc::Command::FileSend { peer, path } => {
            let Some(index) = config.peer_index(peer) else {
                return format!("error = \"no such peer {peer:?}\"\n");
            };
            let data = match std::fs::read(path) {
                Ok(data) => data,
                Err(error) => return format!("error = \"could not read {path:?}: {error}\"\n"),
            };
            let name = std::path::Path::new(path)
                .file_name()
                .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
            match engine.offer_file(index, name, data, now) {
                Ok((id, out)) => {
                    dispatch(out, socket, tun, relay);
                    format!(
                        "transfer_id = \"{}\"\nstatus = \"offered\"\n",
                        filetransfer::id_to_hex(&id)
                    )
                }
                Err(error) => format!("error = \"{error}\"\n"),
            }
        }
        ipc::Command::FileAccept { peer, id } => {
            let Some(index) = config.peer_index(peer) else {
                return format!("error = \"no such peer {peer:?}\"\n");
            };
            let Some(id) = filetransfer::id_from_hex(id) else {
                return "error = \"malformed transfer id\"\n".to_owned();
            };
            match engine.accept_transfer(index, id, now) {
                Ok(out) => {
                    dispatch(out, socket, tun, relay);
                    "status = \"accepted\"\n".to_owned()
                }
                Err(error) => format!("error = \"{error}\"\n"),
            }
        }
        ipc::Command::FileReject { peer, id, reason } => {
            let Some(index) = config.peer_index(peer) else {
                return format!("error = \"no such peer {peer:?}\"\n");
            };
            let Some(id) = filetransfer::id_from_hex(id) else {
                return "error = \"malformed transfer id\"\n".to_owned();
            };
            match engine.reject_transfer(index, id, filetransfer::RejectReason::parse(reason), now)
            {
                Ok(out) => {
                    dispatch(out, socket, tun, relay);
                    "status = \"rejected\"\n".to_owned()
                }
                Err(error) => format!("error = \"{error}\"\n"),
            }
        }
        ipc::Command::FilePending => {
            let mut out = String::new();
            for (peer, id, offer) in engine.pending_transfers() {
                let _ = writeln!(out, "\n[[pending]]");
                let _ = writeln!(out, "peer = \"{}\"", peer_name(peer));
                let _ = writeln!(out, "transfer_id = \"{}\"", filetransfer::id_to_hex(&id));
                let _ = writeln!(out, "name = \"{}\"", offer.name);
                let _ = writeln!(out, "size = {}", offer.size);
            }
            out
        }
        ipc::Command::FileReceipts => {
            let mut out = String::new();
            for receipt in engine.file_transfer_receipts() {
                let _ = writeln!(out, "\n[[receipt]]");
                let _ = writeln!(out, "peer = \"{}\"", peer_name(receipt.peer));
                let _ = writeln!(
                    out,
                    "transfer_id = \"{}\"",
                    filetransfer::id_to_hex(&receipt.transfer)
                );
                let _ = writeln!(out, "name = \"{}\"", receipt.name);
                let _ = writeln!(out, "size = {}", receipt.size);
                let _ = writeln!(out, "direction = \"{:?}\"", receipt.direction);
                let _ = writeln!(out, "outcome = \"{:?}\"", receipt.outcome);
                let _ = writeln!(out, "at_ms = {}", receipt.at_ms);
            }
            out
        }
        _ => String::from("error = \"not a file-transfer command\"\n"),
    }
}

/// The host→tunnel half of one datapath worker: read outbound packets off
/// `tun`, encrypt them, and dispatch onto `socket`.
///
/// **One worker's queue and socket, not the daemon's.** Every worker
/// `run_with_control` spawns — one by default, more with
/// `node.datapath_workers` (karst-net/karst#118) — calls this with its own
/// pair, so that N workers are N independent read→encrypt→send pipelines
/// sharing nothing but the engine's already-thread-safe state (per-peer
/// session locks, atomics, `RwLock<Roster>`) rather than N threads
/// contending on one queue and one socket the way the pre-sharding two
/// fixed threads did.
fn host_to_tunnel_worker(
    shutdown: &Shutdown,
    started: Instant,
    engine: &Engine,
    tun: &NetworkDevice,
    socket: &UdpTransport,
    egress: Egress<'_>,
) {
    // Big enough for a coalesced read: the kernel may hand back up to 64 KB
    // behind one header.
    let mut buf = vec![0u8; 65_536 + 64];
    let mut packets: Vec<Vec<u8>> = Vec::new();
    while !shutdown.requested() {
        let Ok(count) = tun.recv_segments(&mut buf, &mut packets) else {
            continue;
        };
        // One `Output` per read rather than per packet, so a coalesced stream
        // becomes one batched `sendmmsg`.
        let mut out = Output::default();
        for packet in packets.iter().take(count) {
            let o = engine.outbound(packet, now_ms(started));
            out.datagrams.extend(o.datagrams);
            out.packets.extend(o.packets);
        }
        dispatch(out, socket, tun, egress.relay);
    }
}

/// Where a `dispatch`ed datagram may need to leave through, beyond the
/// worker's own socket — carried as one value because every caller of
/// [`host_to_tunnel_worker`]/[`tunnel_to_host_worker`] already has both or
/// neither, and because two positional `Option` reference parameters at a
/// call site is exactly the shape that is easy to swap by accident.
#[derive(Clone, Copy)]
struct Egress<'a> {
    relay: Option<&'a RelaySender>,
}

/// The tunnel→host half of one datapath worker: read inbound datagrams off
/// `socket`, decrypt them, and dispatch onto `tun` — see
/// [`host_to_tunnel_worker`]'s doc comment for why this takes one worker's
/// own queue and socket rather than the daemon's.
fn tunnel_to_host_worker(
    shutdown: &Shutdown,
    started: Instant,
    disco: &Mutex<disco::Disco>,
    engine: &Engine,
    tun: &NetworkDevice,
    socket: &UdpTransport,
    egress: Egress<'_>,
) {
    // Allocated once. `recvmmsg` fills as many as have arrived, so a busy
    // link costs one syscall per 32 datagrams instead of 32 — and with
    // `UDP_GRO` coalescing, one of those 32 slots can itself hold several
    // datagrams from one high-rate flow, which is why each slot is sized to
    // `MAX_GRO_READ` rather than one datagram.
    //
    // `clippy::large_stack_arrays` fires because each `[0u8; MAX_GRO_READ]`
    // (64 KiB) element is, syntactically, a large array value — but this
    // executes once per worker for the worker's whole lifetime, not per
    // iteration, so a one-time construction cost here is not the kind of
    // thing this lint exists to catch.
    #[allow(clippy::large_stack_arrays)]
    let mut buffers = vec![[0u8; MAX_GRO_READ]; BATCH];
    let mut meta: Vec<Received> = Vec::with_capacity(BATCH);
    // This worker's own reassembler — not the engine's. See `Engine`'s doc
    // comment on why reassembly moved out of it: a single reader thread made
    // a shared one and a private one behave identically, and only the
    // private one still works once a second reader thread exists.
    let mut reasm = Reassembler::new(ReasmConfig::default());
    while !shutdown.requested() {
        // A timeout here is normal and expected — it is what lets this
        // thread observe a shutdown request.
        let Ok(count) = socket.recv_batch(&mut buffers, &mut meta) else {
            continue;
        };
        for m in meta.iter().take(count) {
            let Some(buf) = buffers.get(m.slot) else {
                continue;
            };
            let Some(datagram) = buf.get(m.offset..m.offset + m.len) else {
                continue;
            };
            let out = demultiplex(&mut reasm, datagram, m.from, now_ms(started), disco, engine);
            dispatch(out, socket, tun, egress.relay);
        }
    }
}

/// How long `refresh_netmap`'s loop may go without completing a round
/// before the main loop reports it stuck. A round normally takes `TICK`, and
/// at most one `control::SYNC_TIMEOUT` (30 s) sync plus local work, so this
/// is far beyond anything a healthy loop does.
/// Wall-clock seconds since the Unix epoch; 0 if the clock reads before it,
/// which every caller treats as "unknown".
fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const NETMAP_STALL: Duration = Duration::from_secs(180);

/// The main loop's watchdog over `refresh_netmap` (GitHub issue #635): given
/// when that loop last went round (`last_progress_ms`, 0 = not started) and
/// whether it was already reported stuck, logs the transition either way and
/// returns the new state. A stuck loop also clears `control_synchronized`,
/// since nothing is being synchronized, so status stops reporting a sync
/// that froze.
fn watch_netmap_progress(
    last_progress_ms: u64,
    now_ms: u64,
    was_stalled: bool,
    control_synchronized: &std::sync::atomic::AtomicBool,
) -> bool {
    if last_progress_ms == 0 {
        return false;
    }
    let age = Duration::from_millis(now_ms.saturating_sub(last_progress_ms));
    let stalled = age > NETMAP_STALL;
    if stalled && !was_stalled {
        control_synchronized.store(false, Ordering::Relaxed);
        tracing::error!(
            stalled_for_secs = age.as_secs(),
            "karstd: the control sync loop has not run for {} s; the netmap is frozen \
             and stopping the tunnel may hang until it does (GitHub issue #635)",
            age.as_secs()
        );
    } else if !stalled && was_stalled {
        tracing::warn!("karstd: the control sync loop is running again");
    }
    stalled
}

#[cfg(test)]
mod netmap_watchdog_tests {
    use super::{watch_netmap_progress, NETMAP_STALL};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn ms(d: std::time::Duration) -> u64 {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
    }

    #[test]
    fn a_loop_that_never_started_is_not_stalled() {
        let synced = AtomicBool::new(true);
        assert!(!watch_netmap_progress(
            0,
            ms(NETMAP_STALL) * 10,
            false,
            &synced
        ));
        assert!(synced.load(Ordering::Relaxed));
    }

    #[test]
    fn a_loop_within_the_bound_is_not_stalled() {
        let synced = AtomicBool::new(true);
        assert!(!watch_netmap_progress(
            1_000,
            1_000 + ms(NETMAP_STALL),
            false,
            &synced
        ));
        assert!(synced.load(Ordering::Relaxed));
    }

    // GitHub issue #635: a stuck loop is reported once, clears
    // control_synchronized, and recovers when the loop runs again.
    #[test]
    fn a_stuck_loop_is_reported_clears_sync_and_recovers() {
        let synced = AtomicBool::new(true);
        let stuck_at = 1_000;
        let later = stuck_at + ms(NETMAP_STALL) + 1;
        assert!(watch_netmap_progress(stuck_at, later, false, &synced));
        assert!(
            !synced.load(Ordering::Relaxed),
            "a frozen sync must not stay reported as synchronized"
        );
        synced.store(true, Ordering::Relaxed);
        assert!(watch_netmap_progress(
            stuck_at,
            later + 60_000,
            true,
            &synced
        ));
        assert!(
            synced.load(Ordering::Relaxed),
            "reported once, not cleared on every tick"
        );
        assert!(!watch_netmap_progress(
            later + 60_000,
            later + 60_100,
            true,
            &synced
        ));
    }
}

/// A netmap fetch asked for from outside the refresh loop (#690).
///
/// Its loop otherwise fetches on a timer and on a push. Neither helps a node
/// that has just woken, whose timer runs on a clock that stood still while it
/// slept and whose push channel went with its session, nor one whose relays
/// have all stopped answering: both need the netmap that says what replaced
/// what, and both need it now.
#[derive(Debug, Default)]
struct RefreshRequest {
    woke: AtomicBool,
    relays_exhausted: AtomicBool,
    /// Engine milliseconds of the last relays-exhausted request accepted;
    /// 0 for never.
    last_exhausted_ms: AtomicU64,
}

/// What was asked for since the refresh loop last looked.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RequestedRefresh {
    woke: bool,
    relays_exhausted: bool,
}

/// How often a node whose relays all fail may ask for a netmap. A relay
/// worker reaches its last relay once per backoff round; a fetch a round
/// would put every node of a fleet whose relays are all down on the control
/// server every few seconds.
const RELAYS_EXHAUSTED_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

impl RefreshRequest {
    /// This machine did not run for a while.
    fn woke(&self) {
        self.woke.store(true, Ordering::Relaxed);
    }

    /// No relay this node knows of answers. Ignored within
    /// [`RELAYS_EXHAUSTED_REFRESH_INTERVAL`] of the last one accepted;
    /// returns whether this one was.
    fn relays_exhausted(&self, now_ms: u64) -> bool {
        let last = self.last_exhausted_ms.load(Ordering::Relaxed);
        let interval =
            u64::try_from(RELAYS_EXHAUSTED_REFRESH_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        if last != 0 && now_ms.saturating_sub(last) < interval {
            return false;
        }
        if self
            .last_exhausted_ms
            .compare_exchange(last, now_ms.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false; // another worker's request was accepted first
        }
        self.relays_exhausted.store(true, Ordering::Relaxed);
        true
    }

    /// Everything asked for since the last call, clearing it.
    fn take(&self) -> RequestedRefresh {
        RequestedRefresh {
            woke: self.woke.swap(false, Ordering::Relaxed),
            relays_exhausted: self.relays_exhausted.swap(false, Ordering::Relaxed),
        }
    }
}

/// Make a requested fetch due now. Returns whether the held control session
/// should be dropped first: after a sleep it is almost certainly dead, and a
/// sync on it would wait out `SYNC_TIMEOUT` before reconnecting (#610).
fn apply_refresh_request(requested: RequestedRefresh, next: &mut Instant) -> bool {
    if requested.woke || requested.relays_exhausted {
        *next = Instant::now();
    }
    requested.woke
}

/// Whether a home worker giving up on its relay has nowhere left to go: no
/// other relay in the registry, or the next one is already known not to
/// answer (#690).
fn relays_exhausted(
    next: Option<&crate::netmap::Estavelle>,
    health: &HashMap<String, Reachability>,
) -> bool {
    next.is_none_or(|next| health.get(&next.address).is_some_and(|h| !h.reachable))
}

/// Keep the netmap current, applying changes to the running datapath.
///
/// Its own thread, and the only async code in the daemon: `tonic` needs a
/// runtime, and a current-thread one here cannot be starved by a busy tunnel
/// because it does not share a thread with the datapath.
///
/// **Nothing here is fatal.** A server that has gone away, a netmap that will
/// not configure a datapath, a cache that cannot be written — each leaves the
/// node running on what it already had, which works. Taking the tunnel down
/// because the control plane hiccuped would turn a coordination-server outage
/// into a network outage, which is exactly what the cached netmap exists to
/// prevent.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn refresh_netmap(
    mut client: crate::control::Client,
    mut audit: Option<(crate::traffic_audit::Auditor, &crate::traffic_audit::Flush)>,
    shutdown: &Shutdown,
    engine: &Engine,
    socket: &UdpTransport,
    tun: &NetworkDevice,
    started: Instant,
    local: &dyn Fn() -> crate::config::LocalSettings,
    routes: &Mutex<Routes>,
    disco: &Mutex<disco::Disco>,
    home: &Mutex<crate::home::Selector>,
    exit_policy: &Mutex<crate::exit_policy::Manager>,
    control_endpoint: Option<&str>,
    dns_runtime: &Mutex<Option<crate::dns::Runtime>>,
    dns_hook: &Arc<crate::dns::AnswerHook>,
    exit_node: Option<&Mutex<crate::exit_node::Selection>>,
    dns_host: &Mutex<crate::dns::HostRuntime>,
    gateway: &Mutex<crate::aven::Manager>,
    gateway_error: &Mutex<Option<String>>,
    relayed: Option<&RelaySender>,
    last_push: &Mutex<Option<Instant>>,
    control_synchronized: &std::sync::atomic::AtomicBool,
    last_synchronized: &std::sync::atomic::AtomicU64,
    netmap_progress: &std::sync::atomic::AtomicU64,
    refresh_request: &RefreshRequest,
    allowed_regions: &Mutex<crate::netmap::AllowedRegions>,
    anchor_rtt: &Mutex<Vec<pb::KarstAnchorRtt>>,
    ephemeral_anchors: &Mutex<crate::netmap::EphemeralAnchors>,
    ephemeral_anchor_rtt: &Mutex<Vec<pb::KarstEphemeralAnchorRtt>>,
) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        tracing::error!("cannot start the control runtime; the netmap will not refresh");
        return;
    };

    // A signal the held connection's background reader notifies on an
    // unprompted push (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)) — stable across whatever reconnects
    // `client.sync()` does internally, so it only needs to be fetched once.
    let pushed = client.push_signal();
    // GitHub issue #155 diagnostic — see `PushTelemetry`'s own doc comment on
    // why this is tracked separately from `pushed` itself. `last_reported_pushes`
    // is what this loop has already logged, so the debug line below fires once
    // per newly observed push rather than once per 100 ms tick.
    let push_telemetry = client.push_telemetry();
    let mut last_reported_pushes = push_telemetry.count();
    // The push count as of the last time this loop actually ran a sync
    // (`due` was true). Distinct from `last_reported_pushes`: that one tracks
    // what's been logged, this one tracks what's been *acted on*, so the
    // stall check below can tell a push that was handled seconds ago from one
    // still waiting — `push_telemetry.last()` alone can't, since it never
    // resets and would otherwise re-warn on every quiet tick forever.
    let mut last_actioned_pushes = last_reported_pushes;
    // The held connection, if any, was opened on `load_config`'s runtime,
    // which is gone: sync now, on this one (see `drop_connection`).
    client.drop_connection();
    let mut next = Instant::now();
    // What the server was last told, so a change can be published without
    // waiting for the refresh timer.
    let mut published: Option<[u8; 32]> = None;
    // How soon a failed sync is retried, growing on repeated failure and
    // reset on success — the same shape `sleep_backoff` gives relay
    // reconnects, reused here for the same reason.
    //
    // This matters more than it used to: with the connection held open across
    // polls (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)), a sync failure now means the push mechanism
    // itself is down, not merely that one poll was late. Waiting out the rest
    // of a 60-second `REFRESH` before reconnecting — which is what simply
    // falling through to the next scheduled tick would do — would leave a
    // node that is, say, mid-restart on the server end back on poll-only
    // behavior for up to a minute after every blip. A quick retry is what
    // makes the connection "held open" mean something across a transient
    // failure rather than only across the quiet periods between them.
    let mut control_backoff = RELAY_BACKOFF_MIN;
    // ADR-0078: kept across ticks, not recreated per tick, since
    // cpu_percent needs the previous tick's reading to compute a delta
    // against — see karst_procstat::Sampler's own doc comment.
    let mut resource_sampler = karst_procstat::Sampler::new();
    while !shutdown.requested() {
        // Races the ordinary tick against a push notification, so a
        // deprovisioning event does not wait out the rest of `REFRESH` once a
        // connection is up to receive it. Still a short wait rather than one
        // long one when neither fires, so a shutdown is noticed promptly.
        // `pushed` carries no payload to trust — a push only ever means
        // "re-fetch now" — so this branch's only job is to make `due` true.
        let due = runtime.block_on(async {
            tokio::select! {
                () = tokio::time::sleep(TICK) => false,
                () = pushed.notified() => true,
            }
        });
        if audit.as_ref().is_some_and(|(_, flush)| flush.requested()) {
            finish_audit(&runtime, audit.take(), &mut client, engine, started);
        }
        // Never 0: 0 means "not started" to the main loop's stall watchdog.
        netmap_progress.store(now_ms(started).max(1), Ordering::Relaxed);
        let requested = refresh_request.take();
        if requested.woke {
            tracing::info!("karstd: woke from sleep; fetching the netmap now");
        }
        if requested.relays_exhausted {
            tracing::warn!("karstd: no relay in the netmap is reachable; fetching a new one");
        }
        if apply_refresh_request(requested, &mut next) {
            client.drop_connection();
        }
        if due {
            *last_push
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
        }
        // GitHub issue #155 diagnostic. `pushed` coalesces by design — this
        // reads the reader task's independent, uncoalesced count so a live
        // trial can tell "the transport decoded a push and this loop noticed
        // within a tick" from "the transport decoded a push and this loop did
        // not react to it," which read identically before this existed.
        let observed_pushes = push_telemetry.count();
        if observed_pushes != last_reported_pushes {
            tracing::debug!(
                total_pushes = observed_pushes,
                woke_this_tick = due,
                "karstd: transport decoded a push notification"
            );
            last_reported_pushes = observed_pushes;
        }
        if due {
            last_actioned_pushes = observed_pushes;
        }
        let chosen = home
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .chosen();
        // **A move is published at once rather than on the timer, and so is a
        // push.** Between the node changing relay and its peers hearing about
        // it, every peer is dialing a relay this node has left, so the
        // packets are not merely late — they are delivered nowhere. A whole
        // refresh interval of that is the one case where waiting for the next
        // tick is not free, and a deprovisioning notice is the other.
        // #591: a changed exit selection is applied by rebuilding the config
        // from the netmap this client already holds, with no round trip, so
        // the chosen exit's gateway owns the default prefix before anything
        // is routed to it.
        let exit_rebuild = exit_node.is_some_and(|selection| {
            selection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take_pending_apply()
        });
        let local_only = exit_rebuild && !due && Instant::now() < next && chosen == published;
        if !due && !exit_rebuild && Instant::now() < next && chosen == published {
            // GitHub issue #155 diagnostic: a push the reader task decoded but
            // that has sat for longer than `PUSH_STALL_WARNING` without this
            // loop reacting to it — reproducing the stall the live trials
            // reported, rather than the ordinary sub-tick gap between decode
            // and this loop noticing. Gated on `observed_pushes >
            // last_actioned_pushes`: without that, this would re-fire on
            // every quiet tick for a push that was already synced minutes
            // ago, since `push_telemetry.last()` never resets on its own.
            if observed_pushes > last_actioned_pushes {
                if let Some(last) = push_telemetry.last() {
                    let since_decoded = last.elapsed();
                    if since_decoded > PUSH_STALL_WARNING {
                        tracing::warn!(
                            since_decoded = ?since_decoded,
                            total_pushes = observed_pushes,
                            "karstd: a push notification was decoded but has not yet triggered a \
                             sync — GitHub issue #155"
                        );
                    }
                }
            }
            // ADR-0082, only while there is nothing else to do: the netmap
            // comes first, and one batch per quiet tick is plenty.
            engine.set_recorded_networks(
                client.traffic_audit_recorded(),
                client.traffic_audit_recorded_routes(),
            );
            engine.set_recorded_resolvers(client.traffic_audit_dns_recorded());
            if let Some((auditor, _)) = &mut audit {
                engine.set_audit_scopes(client.traffic_audit_scopes());
                engine.set_audit_dns_scopes(client.traffic_audit_dns_scopes());
                auditor.collect(client.traffic_audit_role(), || {
                    engine.drain_forwarded(now_ms(started))
                });
                if runtime.block_on(auditor.deliver(&mut client)).is_err() {
                    // The upload cost the connection, and with it the pushes.
                    next = Instant::now();
                }
            }
            continue;
        }
        if !local_only {
            next = Instant::now() + client.refresh_interval();
        }
        client.set_home_estavelle(chosen);
        let epoch = client.netmap().psk_epoch;
        let sessions = engine
            .status()
            .into_iter()
            .map(|status| pb::KarstSessionObservation {
                peer_id: status.node_id,
                path: match status.transport {
                    crate::engine::Transport::Direct => "direct",
                    crate::engine::Transport::Estavelle => "relay",
                    crate::engine::Transport::Unreachable => "unreachable",
                }
                .to_owned(),
                endpoint: status
                    .endpoint
                    .map_or_default(|endpoint| endpoint.to_string()),
                lattice_only: status.psk_is_fallback,
                psk_epoch: epoch,
                suite: status.suite,
                tx_bytes: status.tx_bytes,
                rx_bytes: status.rx_bytes,
            })
            .collect();
        client.set_session_observations(sessions);
        // ADR-0045 §4b. Drained, not cloned: whatever the probe thread
        // queued since the last request is sent exactly once, the same
        // "observation queued here, sent on the next request" contract
        // `sessions` above honors by being rebuilt fresh every tick.
        client.set_anchor_rtt_observations(std::mem::take(
            &mut *anchor_rtt
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ));
        // ADR-0045 §4d. Identical drain-and-send discipline as anchor_rtt
        // above, for ephemeral anchors instead of provider-region anchors.
        client.set_ephemeral_anchor_rtt_observations(std::mem::take(
            &mut *ephemeral_anchor_rtt
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        ));
        // Issue #281 (bytes/packets); issue #404 (forwarding_active). Read
        // back fresh every tick, same as `sessions` above — these are the
        // kernel's own live counters, not a buffer anything queues into
        // between ticks. One observation per `Role::Aven` offer this
        // node currently holds, not only ones with a live nftables rule:
        // the control plane's Gateway inventory had no health signal at
        // all before this (every row read a hardcoded "unreported"), and a
        // quiet-but-ready route must not look identical to one whose
        // nftables apply failed merely because neither has moved a byte
        // yet. A node with no `Role::Aven` offers reports nothing, the
        // same empty-request shape as before this field existed.
        let route_observations = {
            let mut gateway = gateway
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current = engine.config();
            let gateway_offers: Vec<&crate::route_offer::Offer> = current
                .route_offers
                .iter()
                .filter(|offer| offer.role == crate::route_offer::Role::Aven)
                .collect();
            if gateway_offers.is_empty() {
                Vec::new()
            } else {
                let live: std::collections::HashMap<String, crate::aven::RouteBytes> =
                    if gateway.active() {
                        match gateway.route_bytes() {
                            Ok(routes) => routes
                                .into_iter()
                                .map(|r| (r.route_id.clone(), r))
                                .collect(),
                            Err(error) => {
                                tracing::warn!(
                                    %error,
                                    "karstd: could not read back per-route forwarding counters"
                                );
                                std::collections::HashMap::new()
                            }
                        }
                    } else {
                        std::collections::HashMap::new()
                    };
                gateway_offers
                    .into_iter()
                    .map(|offer| {
                        // Issue #554: only worth probing when there is
                        // something to compare against — an unpinned route
                        // has no drift to detect, and probing it would just
                        // be a syscall nobody reads back.
                        let observed_egress_ip = offer
                            .pinned_egress_ip
                            .is_some()
                            .then(|| crate::aven::observed_egress_ip(&offer.prefix))
                            .flatten()
                            .map_or_default(|ip| ip.to_string());
                        match live.get(&offer.route_id) {
                            Some(route) => pb::KarstRouteObservation {
                                route_id: offer.route_id.clone(),
                                bytes: route.egress_bytes,
                                packets: route.egress_packets,
                                ingress_bytes: route.ingress_bytes,
                                ingress_packets: route.ingress_packets,
                                forwarding_active: true,
                                forwarding_readiness_reported: true,
                                observed_egress_ip,
                            },
                            None => pb::KarstRouteObservation {
                                route_id: offer.route_id.clone(),
                                bytes: 0,
                                packets: 0,
                                ingress_bytes: 0,
                                ingress_packets: 0,
                                forwarding_active: false,
                                forwarding_readiness_reported: true,
                                observed_egress_ip,
                            },
                        }
                    })
                    .collect()
            }
        };
        client.set_route_observations(route_observations);
        // Issue #761: the counter read above also checks that traffic the
        // grants accepted survives every other forward chain on the host.
        // Refresh the reported gateway problem from it each tick, not only
        // on the next netmap change. Only while forwarding is active: an
        // apply error owns this slot until a later successful reconcile.
        {
            let manager = gateway
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if manager.active() {
                let warning = manager.warning();
                drop(manager);
                *gateway_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = warning;
            }
        }
        // ADR-0078: this node's own process CPU/memory, reported the same
        // tick as route_observations above. `KarstResourceObservation`
        // carries both fields or neither, so a tick with only one
        // available (cpu_percent is None on the very first tick, with no
        // prior reading yet to compute a delta against) reports nothing
        // this time rather than inventing a 0% for the missing half, which
        // would read as a real measurement instead of "not yet known".
        let resource_sample = resource_sampler.tick();
        client.set_resource_observation(
            match (resource_sample.cpu_percent, resource_sample.mem_percent) {
                (Some(cpu_percent), Some(mem_percent)) => Some(pb::KarstResourceObservation {
                    cpu_percent,
                    mem_percent,
                }),
                _ => None,
            },
        );
        // This node's own current Resurgence candidate list — read back fresh
        // every tick, same as `sessions` above: it is a live snapshot of
        // interfaces/reflexive state, not a buffer anything queues into
        // between ticks. See `karst_control.proto`'s
        // `KarstNetmapRequest.candidates` doc comment.
        client.set_candidates(
            disco
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .candidates_wire(),
        );
        published = chosen;

        let synced = if local_only {
            Ok(crate::netmap::Outcome::Unchanged)
        } else {
            runtime.block_on(client.sync())
        };
        if synced.is_ok() {
            next = Instant::now() + client.refresh_interval();
        }
        control_synchronized.store(synced.is_ok(), Ordering::Relaxed);
        if synced.is_ok() {
            last_synchronized.store(unix_now_secs(), Ordering::Relaxed);
        }
        // Publish the verified log before the `Unchanged` early return below.
        // The Bedrock fetch runs on every sync regardless of whether the netmap
        // moved, and the two advance independently — a log that grew while the
        // netmap stood still is the ordinary case after a countersignature.
        engine.set_bedrock(client.bedrock_snapshot());
        // Drained unconditionally, the same way and for the same reason
        // set_bedrock above is: even a failed sync may have set Lost (a
        // reconnect that itself failed still means the old snapshot's
        // context is no longer trustworthy), and a successful one may have
        // nothing new to report (Unchanged, a no-op here).
        engine.set_compliance_permit(client.take_permit_update());
        // ADR-0045 §4b's other direction: project the allowlist this sync
        // just confirmed (or reconfirmed, on an `Unchanged` response) so
        // `anchor_probe::run` has a current view without ever touching
        // `client` itself. Updated on every poll, not only when the netmap
        // changes, since `Unchanged` is the overwhelmingly common case and
        // the probe thread would otherwise run against a stale allowlist for
        // as long as nothing else about the netmap happened to move.
        if synced.is_ok() {
            *allowed_regions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                client.netmap().allowed_regions.clone();
            // ADR-0045 §4d's other direction, identical reasoning to
            // allowed_regions above: `ephemeral_anchor_probe::run` needs a
            // current view without ever touching `client` itself.
            *ephemeral_anchors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                client.netmap().ephemeral_anchors.clone();
        }

        let outcome = match synced {
            // Nothing moved. The overwhelmingly common case, and the one the
            // content-hash version exists to make cheap: no peer entry crosses
            // the wire.
            Ok(crate::netmap::Outcome::Unchanged) => {
                // GitHub issue #155: previously silent. A push-triggered sync
                // that lands here — the server says nothing changed, right
                // after telling this node to re-fetch — is exactly the case
                // #155's live trials could not distinguish from a push that
                // never arrived at all, because neither path logged anything.
                if due {
                    tracing::debug!(
                        netmap_version = client.netmap().version,
                        "karstd: push-triggered sync completed; server reported the netmap \
                         unchanged — GitHub issue #155"
                    );
                }
                control_backoff = RELAY_BACKOFF_MIN;
                crate::netmap::Outcome::Unchanged
            }
            Ok(outcome) => {
                control_backoff = RELAY_BACKOFF_MIN;
                outcome
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in = ?control_backoff, push_triggered = due, "netmap refresh failed; session held open, retrying");
                // Retry soon rather than waiting out the rest of REFRESH — see
                // control_backoff's own comment for why that distinction now
                // matters.
                next = Instant::now() + control_backoff;
                control_backoff = (control_backoff * 2).min(RELAY_BACKOFF_MAX);
                continue;
            }
        };

        // The netmap arrived but cannot configure a datapath. Keeping the
        // previous roster is the right call: it works, and the alternative is a
        // node with no peers.
        let updated = match client.to_config(local()) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "the new netmap is unusable, keeping the previous one");
                continue;
            }
        };

        let updated = Arc::new(updated);
        {
            let mut listener = dns_runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = crate::dns::reconcile(
                &mut listener,
                &updated,
                tun.userspace(),
                Arc::clone(dns_hook),
            ) {
                tracing::warn!("karstd: DNS listener update failed: {error}");
            }
            let listener_live = listener.is_some();
            if !updated.netmap_dns.magic_dns || listener_live {
                if let Err(error) = dns_host
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .update(&updated)
                {
                    tracing::warn!("karstd: DNS host update failed: {error}");
                }
            }
        }
        // Addresses before routes: whether a peer's range is on-link, and so
        // needs no route of its own, is decided against the new addresses.
        reconcile_addresses(tun, &engine.config().addresses, &updated.addresses);

        // Routes before the roster: a peer that becomes reachable should have
        // somewhere for its packets to go by the time the datapath will accept
        // them.
        //
        // GitHub issue #170: the third client-side span, covering the local
        // reconciliation this node runs once a netmap actually changed — the
        // "what's opaque today" the plan's server-side spans do not reach,
        // since none of this happens on `karst-control`.
        let report = {
            let _span = tracing::info_span!("karst.route.reconcile").entered();
            let selected_exit = exit_node.and_then(|selection| {
                selection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active()
                    .map(str::to_owned)
            });
            if let Err(error) = reconcile_exit(
                routes,
                exit_policy,
                tun,
                &updated,
                Some(engine),
                control_endpoint,
                selected_exit.as_deref(),
            ) {
                tracing::warn!("karstd: exit selection is dormant after netmap refresh: {error}");
            }

            // Gateway grants are derived from the same verified snapshot. A
            // failed update removes stale Karst-owned grants and records
            // failed readiness.
            engine.config().filter.set_scoped_ready(false);
            apply_gateway(gateway, gateway_error, &updated);

            // Under the discovery lock throughout: see `replace_roster`.
            let mut discovery = disco
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let report = replace_roster(&mut discovery, engine, &updated, now_ms(started));
            drop(discovery);
            report
        };
        tracing::info!(
            outcome = ?outcome,
            added = report.added,
            removed = report.removed,
            kept = report.kept,
            epoch_rotated = report.epoch_rotated,
            // GitHub issue #155: `added`/`removed`/`kept` describe peer churn
            // only — this says whether a push is what triggered this cycle at
            // all, since a filter-only change (no peer added or removed) is
            // otherwise indistinguishable in this line from a periodic poll.
            push_triggered = due,
            "netmap updated"
        );
        if let Err(e) = client.save_cache() {
            tracing::warn!(error = %e, "could not write netmap cache");
        }
        // Dial anyone new. A peer added while the daemon runs would otherwise
        // wait for the next timer sweep.
        dispatch(
            engine.connect_all(now_ms(started), random_seed),
            socket,
            tun,
            relayed,
        );
        // #591: the reconcile above ran against the engine's previous config,
        // in which a newly chosen exit's gateway did not yet own the default
        // prefix, so its established-session check could not pass. Now that
        // the engine holds the rebuilt config, apply the selection for real.
        if exit_rebuild {
            let selected = exit_node.and_then(|selection| {
                selection
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active()
                    .map(str::to_owned)
            });
            if let Err(error) = reconcile_exit(
                routes,
                exit_policy,
                tun,
                &updated,
                Some(engine),
                control_endpoint,
                selected.as_deref(),
            ) {
                tracing::warn!("karstd: exit selection is dormant after applying it: {error}");
            }
        }
    }
    finish_audit(&runtime, audit.take(), &mut client, engine, started);
}

/// Say what came up, and what is degraded about it.
///
/// Two of these lines are obligations rather than decoration. §7.3 requires a
/// lattice-only session — one with no PSK, whose confidentiality rests on
/// ML-KEM alone — to be surfaced rather than assumed. And a peer the netmap
/// carried that this node could not use is, from the outside, indistinguishable
/// from a peer the server was never told about, which is a completely different
/// problem.
fn announce(
    config: &Config,
    tun: &NetworkDevice,
    socket: &UdpTransport,
    workers: usize,
) -> io::Result<()> {
    tracing::warn!(
        "karstd: {} up, mtu {}, listening on {}, {} peer(s){}{}",
        tun.name(),
        tun.mtu(),
        socket.local_addr()?,
        config.peers.len(),
        if tun.offload() { ", tso" } else { "" },
        // Silent at `workers == 1` — every version before karst-net/karst#118
        // printed this same line with nothing after "peer(s)", and the common
        // case should still read exactly that way.
        if workers > 1 {
            format!(", {workers} datapath workers")
        } else {
            String::new()
        }
    );
    // A peer the netmap carried and this node could not use. Said loudly at
    // startup, because from the outside it is indistinguishable from a peer the
    // server was never told about — a completely different problem.
    for skipped in &config.skipped {
        tracing::warn!("karstd: skipping unusable peer from the netmap — {skipped}");
    }
    for peer in &config.peers {
        if peer.psk_is_fallback {
            // §7.3 requires this be surfaced, not assumed. Without a PSK the
            // handshake still has both key families, but loses the pre-shared
            // secret that would survive a break of both.
            tracing::warn!(
                "karstd: peer {} has no PSK — using the zero-PSK fallback (spec §7.3)",
                peer.name
            );
        }
    }

    Ok(())
}

/// Assemble a support bundle.
///
/// # The thing this must never do
///
/// A bug report is the artifact most likely to be pasted into an issue tracker,
/// a chat window, or a vendor's support portal. So it reports **facts about**
/// the node's configuration and never the configuration itself. The tempting
/// shortcut — "attach the config file so we can see what they set" — would ship
/// every per-pair PSK in a TOML roster and the setup key with it, and the
/// person pasting it would have no way to know.
///
/// Concretely, and checked by `tests/leakscan.rs`:
///
/// - **No PSK bytes**, in any encoding. Whether a peer *has* a PSK is reported,
///   because §7.3 requires a lattice-only session to be visible; the bytes are
///   not, because knowing they exist is the diagnostic and knowing their value
///   is the compromise.
/// - **No private keys and no identity seed.** A peer is identified by its name
///   and the first eight bytes of its `peer_id_hint` — enough to correlate two
///   nodes' reports, not enough to be a key.
/// - **No setup key**, which is a bearer credential that enrolls a node.
/// - **No file contents**, only paths and the facts derived from them.
#[allow(clippy::too_many_lines)]
fn bug_report(
    config: &Config,
    engine: &Engine,
    device: Attachment<'_>,
    started: Instant,
    relay_dropped: &AtomicU64,
    extras: BugReportExtras,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();

    let _ = writeln!(out, "# karst bug report");
    let _ = writeln!(
        out,
        "# Contains no key material: no PSKs, no private keys, no setup key."
    );
    let _ = writeln!(out, "# Safe to attach to an issue.\n");

    let _ = writeln!(out, "[karst]");
    let _ = writeln!(out, "version = \"{}\"", crate::VERSION);
    let _ = writeln!(out, "uptime_seconds = {}", started.elapsed().as_secs());

    let _ = writeln!(out, "\n[host]");
    // Kernel version explains an offload or netlink difference better than any
    // amount of guessing, and is not sensitive.
    let _ = writeln!(out, "kernel = \"{}\"", kernel_release());
    let _ = writeln!(out, "arch = \"{}\"", std::env::consts::ARCH);

    let _ = writeln!(out, "\n[interface]");
    let _ = writeln!(out, "name = \"{}\"", device.name);
    let _ = writeln!(out, "mtu = {}", device.mtu);
    let _ = writeln!(out, "listen = \"{}\"", config.listen);
    let addrs: Vec<String> = live_addresses(engine);
    let _ = writeln!(out, "addresses = {addrs:?}");

    let _ = writeln!(out, "\n[control]");
    // Plaintext h2c, unconditionally: §8 of 04-pentest.md found the
    // control-channel client has no TLS support at all, a real architectural
    // gap worth stating here rather than only in that document — reporting
    // anything else would misrepresent what actually left the wire.
    let _ = writeln!(out, "transport = \"plaintext (h2c)\"");
    match extras.since_last_push {
        Some(elapsed) => {
            let _ = writeln!(out, "since_last_push_seconds = {}", elapsed.as_secs());
        }
        // Absent, not zero: no push has arrived yet in this process's life
        // (GitHub issues #72/#73's mechanism), which is a materially
        // different fact from "one just arrived".
        None => {
            let _ = writeln!(out, "since_last_push_seconds = \"never\"");
        }
    }

    let _ = writeln!(out, "\n[crypto]");
    // The epoch is a generation number, not a secret — and a mismatch between
    // two nodes' epochs is exactly the kind of thing a bug report exists to
    // make visible.
    let _ = writeln!(out, "psk_epoch = {}", engine.config().psk_epoch);
    let lattice_only = config.peers.iter().filter(|p| p.psk_is_fallback).count();
    let _ = writeln!(out, "peers_total = {}", config.peers.len());
    // §7.3 requires a lattice-only session to be surfaced. A count here, and
    // the per-peer flag below, are how it reaches a maintainer.
    let _ = writeln!(out, "peers_lattice_only = {lattice_only}");

    let _ = writeln!(out, "\n[policy]");
    match config.filter.rule_counts() {
        None => {
            let _ = writeln!(out, "enforcing = false");
            let _ = writeln!(out, "source = \"none (static roster)\"");
        }
        Some((inbound, outbound)) => {
            let _ = writeln!(out, "enforcing = true");
            let _ = writeln!(out, "ingress_rules = {inbound}");
            let _ = writeln!(out, "egress_rules = {outbound}");
            if inbound == 0 && outbound == 0 {
                let _ = writeln!(
                    out,
                    "note = \"no rules: this is default deny, not unfiltered\""
                );
            }
        }
    }

    // The independent SSH admission gate — see the identical section in the
    // `Status` arm above for why it is reported separately from [policy].
    let _ = writeln!(out, "\n[ssh_policy]");
    match config.ssh_filter.rule_count() {
        None => {
            let _ = writeln!(out, "enforcing = false");
            let _ = writeln!(out, "source = \"none (no ssh block in policy)\"");
        }
        Some(rules) => {
            let _ = writeln!(out, "enforcing = true");
            let _ = writeln!(out, "rules = {rules}");
            if rules == 0 {
                let _ = writeln!(
                    out,
                    "note = \"no rules: this denies all ssh beyond the general policy\""
                );
            }
        }
    }

    // Peers the netmap carried and this node could not use. From the outside
    // these are indistinguishable from peers the server was never told about,
    // which is a completely different problem — so they are named.
    if !config.skipped.is_empty() {
        let _ = writeln!(out, "\n[skipped]");
        for s in &config.skipped {
            let _ = writeln!(out, "peer = \"{s}\"");
        }
    }

    let stats = engine.stats();

    // **Bedrock, and the one counter here that means something is wrong with
    // the coordination server rather than with the network.**
    //
    write_bedrock(&mut out, &stats, engine.bedrock().as_deref());

    let _ = writeln!(out, "\n[stats]");
    let _ = writeln!(out, "tx_packets = {}", stats.tx_packets);
    let _ = writeln!(out, "rx_packets = {}", stats.rx_packets);
    let _ = writeln!(out, "unroutable = {}", stats.unroutable);
    let _ = writeln!(out, "source_violations = {}", stats.source_violations);
    let _ = writeln!(out, "mac_failures = {}", stats.mac_failures);
    let _ = writeln!(
        out,
        "tx_dropped_no_session = {}",
        stats.tx_dropped_no_session
    );
    let _ = writeln!(
        out,
        "rx_dropped_unknown_source = {}",
        stats.rx_dropped_unknown_source
    );
    let _ = writeln!(out, "malformed = {}", stats.malformed);
    let _ = writeln!(out, "decrypt_failures = {}", stats.decrypt_failures);
    let _ = writeln!(
        out,
        "decrypt_failures_auth = {}",
        stats.decrypt_failures_auth
    );
    let _ = writeln!(
        out,
        "decrypt_failures_replay = {}",
        stats.decrypt_failures_replay
    );
    let _ = writeln!(
        out,
        "decrypt_failures_expired = {}",
        stats.decrypt_failures_expired
    );
    let _ = writeln!(
        out,
        "decrypt_failures_malformed = {}",
        stats.decrypt_failures_malformed
    );
    let _ = writeln!(out, "acl_denied_in = {}", stats.acl_denied_in);
    let _ = writeln!(out, "acl_denied_out = {}", stats.acl_denied_out);
    let _ = writeln!(out, "acl_unclassifiable = {}", stats.acl_unclassifiable);
    let _ = writeln!(out, "ssh_denied = {}", stats.ssh_denied);
    let _ = writeln!(out, "file_transfer_denied = {}", stats.file_transfer_denied);
    let _ = writeln!(
        out,
        "file_transfer_completed = {}",
        stats.file_transfer_completed
    );
    let _ = writeln!(out, "file_transfer_failed = {}", stats.file_transfer_failed);
    let _ = writeln!(
        out,
        "relay_dropped = {}",
        relay_dropped.load(Ordering::Relaxed)
    );

    // Per-relay reachability, beyond the aggregate counter above: which
    // specific one, and since when — plans/phase-6/08-observability.md §5
    // W6 item 3. Sorted so the report is deterministic rather than
    // reflecting HashMap iteration order. TURN had its own `[[turn]]`
    // section here; removed with the rest of its now-unreachable
    // client-side datapath (issue #418) rather than kept as a section that
    // could never again have anything to report.
    let mut relay_health = extras.relay_health;
    relay_health.sort_by(|a, b| a.0.cmp(&b.0));
    for (address, health) in relay_health {
        let _ = writeln!(out, "\n[[relay]]");
        let _ = writeln!(out, "address = \"{address}\"");
        let _ = writeln!(out, "reachable = {}", health.reachable);
        let _ = writeln!(out, "since_seconds = {}", health.since.elapsed().as_secs());
    }

    for p in engine.status() {
        let _ = writeln!(out, "\n[[peer]]");
        let _ = writeln!(out, "name = \"{}\"", p.name);
        // Eight bytes of peer_id_hint: enough to correlate two nodes' reports
        // with each other, not enough to be a key.
        let _ = writeln!(out, "hint = \"{}\"", p.hint);
        let _ = writeln!(
            out,
            "endpoint = \"{}\"",
            p.endpoint.map_or_else(|| "-".to_owned(), |e| e.to_string())
        );
        let _ = writeln!(out, "established = {}", p.established);
        let _ = writeln!(out, "rekeying = {}", p.rekeying);
        let _ = writeln!(out, "allowed_ips = {:?}", p.allowed_ips);
        // Whether a PSK exists, never what it is.
        let _ = writeln!(out, "psk_fallback = {}", p.psk_is_fallback);
        let _ = writeln!(out, "transport = \"{}\"", p.transport);
        let _ = writeln!(out, "tx_bytes = {}", p.tx_bytes);
        let _ = writeln!(out, "rx_bytes = {}", p.rx_bytes);
    }

    out
}

#[cfg(test)]
mod route_tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::{
        dns_query_report, dns_report, routing_report, underlay_addresses, url_authority, Routes,
    };
    use crate::config::Config;
    use std::collections::BTreeSet;
    use std::net::IpAddr;

    /// A config with the given interface addresses and peer ranges.
    fn config(addresses: &[&str], peer_ranges: &[&[&str]]) -> Config {
        let mut peers = Vec::new();
        let mut pairs = Vec::new();
        for (index, ranges) in peer_ranges.iter().enumerate() {
            let mut allowed = Vec::new();
            for r in *ranges {
                let prefix: crate::routing::Prefix = r.parse().expect("prefix");
                allowed.push(prefix);
                pairs.push((prefix, index));
            }
            peers.push(crate::config::Peer {
                name: format!("p{index}"),
                node_id: Vec::new(),
                handle: String::new(),
                public: std::sync::Arc::new(karst_noise::handshake::PeerPublic {
                    kem_pk: {
                        use karst_crypto::kem::{keypair_from_seed, KemKind};
                        let seed = u8::try_from(index).unwrap_or(0).wrapping_add(0x22);
                        let (_, pk) = keypair_from_seed(KemKind::MlKem1024, &[seed; 64]);
                        pk
                    },

                    psk: [0u8; 32],
                }),
                endpoint: None,
                identity_addresses: allowed.clone(),
                allowed_ips: allowed,
                psk_is_fallback: true,
                psk_previous: None,
                disco_key: None,
                home_estavelle: None,
                candidates: Vec::new(),
            });
        }
        Config {
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            metrics_listen: None,
            tracing_collector: None,
            route_offers: Vec::new(),
            exit_node_state_file: None,
            aven_forwarding: true,
            keys: std::sync::Arc::new(karst_noise::handshake::StaticKeys::from_seed(&[0x11; 64])),
            listen: "0.0.0.0:51820".parse().expect("addr"),
            port_mapping: true,
            interface: "karst0".to_owned(),
            network_mode: crate::config::NetworkMode::Tun,
            dns: crate::config::DnsSettings::default(),
            netmap_dns: crate::netmap::DNSConfig::default(),
            userspace_socks5_listen: None,
            userspace_publish: Vec::new(),
            nat64: None,
            addresses: addresses
                .iter()
                .map(|a| a.parse().expect("interface address"))
                .collect(),
            psk_epoch: 1,
            node_id: Vec::new(),
            estavelles: Vec::new(),
            peers,
            routes: crate::routing::AllowedIps::build(pairs).expect("no conflicts"),
            zone_routes: crate::zone_route::ZoneRoutes::build(Vec::new()).expect("no conflicts"),
            skipped: Vec::new(),
            filter: crate::filter::PacketFilter::unrestricted(),
            ssh_filter: crate::filter::SshFilter::absent(),
            datapath_workers: 1,
            anchor_probe_enabled: false,
        }
    }

    #[test]
    fn dns_status_reports_the_live_host_selection_and_netmap_policy() {
        let mut cfg = config(&["100.64.0.1/24"], &[]);
        cfg.netmap_dns = crate::netmap::DNSConfig {
            nameservers: vec!["9.9.9.9:53".to_owned()],
            search_domains: vec!["corp.example".to_owned()],
            routes: vec![crate::netmap::DNSRoute {
                match_domain: "internal.example".to_owned(),
                resolvers: vec!["100.64.0.2:53".to_owned()],
                upstreams: vec![],
            }],
            zone: "aquifer.karst".to_owned(),
            magic_dns: true,
            upstreams: vec![],
        };
        let report = dns_report(
            &cfg,
            true,
            "systemd-resolved",
            "configured",
            crate::dns::SearchList::Applied,
            None,
            &[],
        );
        assert!(report.contains("listener = true"));
        assert!(report.contains("host_integration = \"systemd-resolved\""));
        assert!(report.contains("magic_dns = true"));
        assert!(report.contains("split_routes = 1"));
        assert!(report.contains("search_list = \"applied\""));

        // The macOS mechanism prints the same search domains and does not
        // install them. An operator has to be able to tell the two apart from
        // the status output alone.
        let resolver_directory = dns_report(
            &cfg,
            true,
            "/etc/resolver",
            "configured",
            crate::dns::SearchList::NotApplied,
            None,
            &[],
        );
        assert!(resolver_directory.contains("search_domains = [\"corp.example\"]"));
        assert!(resolver_directory.contains("search_list = \"not applied\""));
    }

    #[test]
    fn dns_query_explains_authoritative_and_split_dns_paths() {
        let mut cfg = config(&["100.64.0.1/24"], &[&["100.64.0.2/32"]]);
        cfg.peers.first_mut().expect("one configured peer").name = "atlas".to_owned();
        cfg.netmap_dns = crate::netmap::DNSConfig {
            nameservers: vec!["9.9.9.9:53".to_owned()],
            search_domains: Vec::new(),
            routes: vec![crate::netmap::DNSRoute {
                match_domain: "internal.example".to_owned(),
                resolvers: vec!["100.64.0.53:53".to_owned()],
                upstreams: vec![],
            }],
            zone: "aquifer.karst".to_owned(),
            magic_dns: true,
            upstreams: vec![],
        };
        let authoritative = dns_query_report(&cfg, "atlas.aquifer.karst");
        assert!(authoritative.contains("path = \"authoritative\""));
        assert!(authoritative.contains("A(100.64.0.2)"));
        let split = dns_query_report(&cfg, "db.internal.example");
        assert!(split.contains("path = \"split-dns\""));
        assert!(split.contains("100.64.0.53:53"));
    }

    /// **A peer inside the interface's own prefix needs no route.** The address
    /// already gives the kernel a connected route covering it, and installing a
    /// second identical one would be noise in `ip route` for no effect.
    #[test]
    fn an_on_link_peer_needs_no_route() {
        let cfg = config(
            &["100.64.0.1/16"],
            &[&["100.64.0.2/32"], &["100.64.9.9/32"]],
        );
        assert!(
            Routes::wanted(&cfg, None).is_empty(),
            "both peers are inside the interface's /16"
        );
    }

    /// **The case routes exist for.** A subnet router advertises a range
    /// nowhere near the aquifer's own prefix; without a route the kernel sends
    /// that traffic to the default gateway instead of the tunnel.
    #[test]
    fn a_peer_outside_the_prefix_needs_one() {
        let cfg = config(
            &["100.64.0.1/16"],
            &[&["100.64.0.2/32"], &["192.168.1.0/24"]],
        );
        let wanted = Routes::wanted(&cfg, None);
        assert_eq!(wanted.len(), 1, "only the off-link range needs a route");
        assert!(wanted.contains(&("192.168.1.0".parse::<IpAddr>().unwrap(), 24)));
    }

    /// A node with both families routes each independently — an IPv6 range is
    /// not covered by an IPv4 interface address, whatever the numbers look like.
    #[test]
    fn the_two_families_do_not_cover_each_other() {
        let cfg = config(
            &["100.64.0.1/16"],
            &[&["fd7a:5ea5::2/128"], &["100.64.0.2/32"]],
        );
        let wanted = Routes::wanted(&cfg, None);
        assert_eq!(wanted.len(), 1);
        assert!(wanted.contains(&("fd7a:5ea5::2".parse::<IpAddr>().unwrap(), 128)));
    }

    /// One peer owning several ranges needs a route for each off-link one, and
    /// none for the rest.
    #[test]
    fn each_off_link_range_is_routed_separately() {
        let cfg = config(
            &["100.64.0.1/16"],
            &[&["100.64.0.2/32", "10.1.0.0/16", "172.16.0.0/12"]],
        );
        assert_eq!(Routes::wanted(&cfg, None).len(), 2);
    }

    /// A node with no peers routes nothing — and in particular does not install
    /// a default route, which is what a `/0` would silently become.
    #[test]
    fn an_empty_roster_routes_nothing() {
        assert!(Routes::wanted(&config(&["100.64.0.1/16"], &[]), None).is_empty());
    }

    fn exit_offer(route_id: &str) -> crate::route_offer::Offer {
        use karst_control_client::transport::pb;
        crate::route_offer::Offer::from_wire(
            pb::KarstRouteOffer {
                route_id: route_id.to_owned(),
                prefix: "0.0.0.0/0".to_owned(),
                aven_id: vec![1],
                metric: 100,
                kind: pb::KarstRouteKind::Exit as i32,
                masquerade: true,
                keep_route: false,
                role: pb::KarstRouteRole::Recipient as i32,
                ..Default::default()
            },
            &[],
        )
        .expect("exit offer")
    }

    /// ADR-0074 (issue #629): the same offer `exit_offer` builds, but every
    /// candidate aven behind it is offline and control kept it anyway.
    fn offline_exit_offer(route_id: &str) -> crate::route_offer::Offer {
        use karst_control_client::transport::pb;
        crate::route_offer::Offer::from_wire(
            pb::KarstRouteOffer {
                route_id: route_id.to_owned(),
                prefix: "0.0.0.0/0".to_owned(),
                aven_id: vec![1],
                metric: 100,
                kind: pb::KarstRouteKind::Exit as i32,
                masquerade: true,
                keep_route: false,
                role: pb::KarstRouteRole::Recipient as i32,
                aven_offline: true,
                ..Default::default()
            },
            &[],
        )
        .expect("offline exit offer")
    }

    fn peer_status(established: bool, allowed_ips: &[&str]) -> crate::engine::PeerStatus {
        crate::engine::PeerStatus {
            name: "exit".to_owned(),
            node_id: vec![1],
            hint: String::new(),
            endpoint: None,
            established,
            rekeying: false,
            allowed_ips: allowed_ips.iter().map(|ip| (*ip).to_owned()).collect(),
            psk_is_fallback: false,
            suite: String::new(),
            transport: crate::engine::Transport::Estavelle,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    /// GitHub issue #609: a selected exit is not active until a peer that
    /// carries its default prefix has a live session, so status never claims
    /// an exit that nothing can carry traffic through yet.
    #[test]
    fn an_exit_counts_as_up_only_once_its_peer_is_established() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["0.0.0.0/0"]]);
        cfg.route_offers.push(exit_offer("exit-eu"));
        cfg.route_offers
            .push(subnet_offer("office", "10.20.0.0/16"));
        let connecting = [peer_status(false, &["100.64.0.2/32", "0.0.0.0/0"])];
        let up = [peer_status(true, &["100.64.0.2/32", "0.0.0.0/0"])];
        let up_without_default = [peer_status(true, &["100.64.0.2/32"])];

        assert!(!super::exit_peer_established_among(
            &cfg,
            Some("exit-eu"),
            &connecting
        ));
        assert!(super::exit_peer_established_among(
            &cfg,
            Some("exit-eu"),
            &up
        ));
        assert!(
            !super::exit_peer_established_among(&cfg, Some("exit-eu"), &up_without_default),
            "an established peer that does not carry the exit's prefix is not its backing peer"
        );
        assert!(!super::exit_peer_established_among(&cfg, None, &up));
        assert!(!super::exit_peer_established_among(
            &cfg,
            Some("not-offered"),
            &up
        ));
        assert!(
            !super::exit_peer_established_among(&cfg, Some("office"), &up),
            "a subnet offer is not an exit"
        );
    }

    #[test]
    fn an_exit_cryptokey_route_is_not_a_kernel_route_without_consent() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["0.0.0.0/0"]]);
        cfg.route_offers.push(exit_offer("exit-eu"));

        assert!(Routes::wanted(&cfg, None).is_empty());
        assert!(Routes::wanted(&cfg, Some("not-offered")).is_empty());
    }

    fn subnet_offer(route_id: &str, prefix: &str) -> crate::route_offer::Offer {
        use karst_control_client::transport::pb;
        crate::route_offer::Offer::from_wire(
            pb::KarstRouteOffer {
                route_id: route_id.to_owned(),
                prefix: prefix.to_owned(),
                aven_id: vec![1],
                metric: 100,
                kind: pb::KarstRouteKind::Subnet as i32,
                masquerade: false,
                keep_route: false,
                role: pb::KarstRouteRole::Recipient as i32,
                ..Default::default()
            },
            &[],
        )
        .expect("subnet offer")
    }

    fn gateway_offer(route_id: &str, prefix: &str) -> crate::route_offer::Offer {
        use karst_control_client::transport::pb;
        crate::route_offer::Offer::from_wire(
            pb::KarstRouteOffer {
                route_id: route_id.to_owned(),
                prefix: prefix.to_owned(),
                aven_id: vec![1],
                metric: 100,
                kind: if prefix.ends_with("/0") {
                    pb::KarstRouteKind::Exit
                } else {
                    pb::KarstRouteKind::Subnet
                } as i32,
                masquerade: true,
                keep_route: false,
                role: pb::KarstRouteRole::Aven as i32,
                ..Default::default()
            },
            &[1],
        )
        .expect("gateway offer")
    }

    /// **A prefix this node gateways is never routed over its own tunnel** —
    /// `plans/phase-6/06-subnet-routers-and-exit-nodes.md` §4's "Gateway
    /// nodes receive a corresponding forwarding grant but do not install
    /// their own advertised prefix into the TUN." Reachability to it is the
    /// gateway's own local network, a route karstd does not own and must not
    /// overwrite: an aquifer.rs namespace row (the failover topology) found
    /// this the hard way — an `ip route replace` for the same prefix a
    /// destination LAN's own connected route already covered silently
    /// destroyed that route, and nothing ever restored it, leaving the LAN
    /// unreachable even after the stale entry was withdrawn.
    ///
    /// A peer's `allowed_ips` still naming the prefix — as it would for one
    /// reconciliation cycle right after an HA failover reassigns the route to
    /// this node, before the peer table catches up — must not defeat this:
    /// `route_offers` is checked directly rather than trusted to have already
    /// been reflected everywhere else.
    #[test]
    fn a_route_this_node_gateways_is_never_installed_over_its_own_tunnel() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["100.64.0.2/32", "10.99.0.0/24"]]);
        cfg.route_offers
            .push(gateway_offer("dest-lan", "10.99.0.0/24"));

        assert!(
            Routes::wanted(&cfg, None).is_empty(),
            "a prefix this node gateways must never be wanted over the tunnel, \
             even while a peer's allowed_ips still names it"
        );
    }

    #[test]
    fn consent_installs_only_the_matching_authenticated_exit_offer() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["0.0.0.0/0"]]);
        cfg.route_offers.push(exit_offer("exit-eu"));

        let wanted = Routes::wanted(&cfg, Some("exit-eu"));
        assert_eq!(wanted.len(), 1);
        assert!(wanted.contains(&("0.0.0.0".parse().unwrap(), 0)));
    }

    /// ADR-0074 (issue #629): an offline exit offer counts as offered just
    /// like any other -- a selected one still keeps its default prefix
    /// wanted over the tunnel, so traffic keeps failing closed instead of
    /// going dormant the moment the offer is marked offline.
    #[test]
    fn consent_still_wants_the_prefix_for_a_selected_offline_exit() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["0.0.0.0/0"]]);
        cfg.route_offers.push(offline_exit_offer("exit-eu"));

        let wanted = Routes::wanted(&cfg, Some("exit-eu"));
        assert_eq!(wanted.len(), 1);
        assert!(wanted.contains(&("0.0.0.0".parse().unwrap(), 0)));
    }

    #[test]
    fn routing_status_distinguishes_offered_selected_and_ready() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["0.0.0.0/0"]]);
        cfg.route_offers.push(exit_offer("exit-eu"));

        let dormant = routing_report(
            &cfg,
            Some("withdrawn-id"),
            false,
            false,
            Some("nft unavailable"),
            &BTreeSet::new(),
        );
        assert!(dormant.contains("selected_exit = Some(\"withdrawn-id\")"));
        assert!(dormant.contains("exit_route_active = false"));
        assert!(dormant.contains("gateway_error = Some(\"nft unavailable\")"));

        let active = routing_report(&cfg, Some("exit-eu"), true, false, None, &BTreeSet::new());
        assert!(active.contains("exit_route_active = true"));
        assert!(active.contains("route_id = \"exit-eu\""));
        assert!(active.contains("kind = \"exit\""));
        assert!(active.contains("role = \"recipient\""));
        assert!(active.contains("active = true"));
    }

    /// GitHub issue #521: a subnet recipient offer has no selection step —
    /// unlike the exit case, there is no `active_exit_route`-style gate to
    /// mirror — so `subnet_route_installed` must be the only thing that
    /// decides its `active` field, and it must actually be able to report
    /// `true`, not just `false` by construction.
    #[test]
    fn subnet_recipient_route_reports_active_once_its_kernel_route_is_installed() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["10.99.0.0/24"]]);
        cfg.route_offers
            .push(subnet_offer("dest-lan", "10.99.0.0/24"));

        let not_yet_installed = routing_report(&cfg, None, false, false, None, &BTreeSet::new());
        assert!(not_yet_installed.contains("kind = \"subnet\""));
        assert!(not_yet_installed.contains("role = \"recipient\""));
        assert!(not_yet_installed.contains("active = false"));

        let installed_routes = Routes::wanted(&cfg, None);
        assert!(
            !installed_routes.is_empty(),
            "the subnet recipient offer's prefix must actually be wanted over the tunnel"
        );
        let installed = routing_report(&cfg, None, false, false, None, &installed_routes);
        assert!(
            installed.contains("active = true"),
            "a subnet recipient's own kernel route being installed must be \
             observable through karst status; got: {installed}"
        );
    }

    #[test]
    fn gateway_health_metrics_distinguish_disabled_from_failed_forwarding() {
        let mut cfg = config(&["100.64.0.1/24"], &[]);
        cfg.route_offers
            .push(gateway_offer("office", "10.20.0.0/16"));
        cfg.route_offers
            .push(gateway_offer("internet", "0.0.0.0/0"));
        assert!(super::gateway_health_metrics(&cfg, false).contains("state=\"degraded\"} 2"));
        assert!(super::gateway_health_metrics(&cfg, true).contains("state=\"ready\"} 2"));
        cfg.route_offers.push(gateway_offer("v6", "::/0"));
        let partial = super::gateway_health_metrics(&cfg, true);
        assert!(partial.contains("state=\"ready\"} 2"));
        assert!(
            partial.contains("state=\"degraded\"} 1"),
            "a family without source addresses has no forwarding grant"
        );
        cfg.aven_forwarding = false;
        let metrics = super::gateway_health_metrics(&cfg, false);
        assert!(metrics.contains("state=\"disabled\"} 3"));
        assert!(metrics.contains("state=\"degraded\"} 0"));
    }

    #[test]
    fn gateway_status_combines_subnet_and_exit_offers_without_granting_consent() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["0.0.0.0/0"]]);
        cfg.route_offers
            .push(gateway_offer("office-lan", "10.20.0.0/16"));
        cfg.route_offers.push(exit_offer("internet"));

        let report = routing_report(&cfg, None, false, true, None, &BTreeSet::new());
        assert!(report.contains("offers = 2"));
        assert!(report.contains("gateway_active = true"));
        assert!(report.contains("selected_exit = None"));
        assert!(report.contains("exit_route_active = false"));
        let rows: Vec<_> = report.split("[[route]]").skip(1).collect();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains("kind = \"subnet\""));
        assert!(rows[0].contains("role = \"aven\""));
        assert!(rows[0].contains("active = true"));
        assert!(rows[1].contains("kind = \"exit\""));
        assert!(rows[1].contains("role = \"recipient\""));
        assert!(rows[1].contains("active = false"));
        assert!(Routes::wanted(&cfg, None).is_empty());
    }

    /// `Command::StatusJson`'s payload, structurally — the JSON counterpart
    /// of the text-format assertions above (ADR-0026 item 6).
    #[test]
    fn status_json_reports_the_same_facts_as_status_text() {
        let engine = one_peer_engine(None);
        let cfg = config(&["100.64.0.1/16"], &[]);
        let device = super::Attachment {
            name: "karst0",
            mtu: 1420,
            sockets: None,
            unreachable_family: None,
        };

        let text = super::status_json(
            &cfg,
            &engine,
            &device,
            std::time::Instant::now(),
            &std::sync::atomic::AtomicU64::new(0),
            None,
            None,
        );
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid json");

        assert_eq!(value["version"], crate::VERSION);
        assert_eq!(value["revision"], crate::REVISION);
        assert_eq!(value["interface"], "karst0");
        assert_eq!(value["mtu"], 1420);
        assert_eq!(value["addresses"], serde_json::json!(["100.64.0.1/16"]));
        // `config()` builds an unrestricted filter/absent ssh filter — the
        // same "no ACL notion at all" state `[policy]`/`[ssh_policy]` report
        // as text.
        assert_eq!(value["policy"]["enforcing"], false);
        assert_eq!(value["policy"]["source"], "none (static roster)");
        assert_eq!(value["ssh_policy"]["enforcing"], false);
        // No control state was supplied — the unprivileged status socket's
        // own path — so the key is absent rather than null.
        assert!(value.get("control").is_none(), "{value}");

        let peers = value["peers"].as_array().expect("peers array");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0]["established"], false);
        assert_eq!(peers[0]["transport"], "none");

        // With control-plane/routing state supplied — the admin socket's
        // path — the same facts `routing_status_distinguishes_offered_selected_and_ready`
        // checks in text land in the same places in JSON.
        let mut cfg_with_offer = config(&["100.64.0.1/16"], &[]);
        cfg_with_offer.route_offers.push(exit_offer("exit-eu"));
        let control = super::ControlJson {
            control_synchronized: true,
            last_synchronized_unix: Some(1_796_000_000),
            control_peers: 3,
            routing: super::routing_json(
                &cfg_with_offer,
                Some("exit-eu"),
                true,
                false,
                None,
                &BTreeSet::new(),
                &[],
            ),
            discovery: super::DiscoveryJson {
                reflectors: 1,
                reflexive: vec!["198.51.100.4:51820".to_owned()],
            },
        };
        let text_with_control = super::status_json(
            &cfg_with_offer,
            &engine,
            &device,
            std::time::Instant::now(),
            &std::sync::atomic::AtomicU64::new(0),
            None,
            Some(control),
        );
        let with_control: serde_json::Value =
            serde_json::from_str(&text_with_control).expect("valid json");
        assert_eq!(with_control["control"]["control_synchronized"], true);
        assert_eq!(
            with_control["control"]["last_synchronized_unix"],
            1_796_000_000
        );
        assert_eq!(with_control["control"]["control_peers"], 3);
        assert_eq!(with_control["control"]["discovery"]["reflectors"], 1);
        assert_eq!(
            with_control["control"]["discovery"]["reflexive"][0],
            "198.51.100.4:51820"
        );
        assert_eq!(
            with_control["control"]["routing"]["exit_route_active"],
            true
        );
        let routes = with_control["control"]["routing"]["routes"]
            .as_array()
            .expect("routes array");
        assert_eq!(routes[0]["route_id"], "exit-eu");
        assert_eq!(routes[0]["active"], true);
    }

    /// ADR-0074 (issue #629): every candidate aven behind a selected exit is
    /// offline, but control kept the offer flagged instead of withdrawing
    /// it. All three status surfaces -- `karst aven exit list`'s TOML,
    /// `karst status`'s text, and `karst status --json` -- must say so, the
    /// operator-visible reason traffic is failing closed instead of flowing.
    #[test]
    fn offline_exit_is_reported_on_every_status_surface() {
        let mut cfg = config(&["100.64.0.1/16"], &[]);
        cfg.route_offers.push(offline_exit_offer("exit-eu"));

        let report = routing_report(&cfg, Some("exit-eu"), false, false, None, &BTreeSet::new());
        let rows: Vec<_> = report.split("[[route]]").skip(1).collect();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].contains("offline = true"));

        let json = super::routing_json(
            &cfg,
            Some("exit-eu"),
            false,
            false,
            None,
            &BTreeSet::new(),
            &[],
        );
        assert!(json.routes[0].offline);

        let engine = one_peer_engine(None);
        let device = super::Attachment {
            name: "karst0",
            mtu: 1420,
            sockets: None,
            unreachable_family: None,
        };
        let control = super::ControlJson {
            control_synchronized: true,
            last_synchronized_unix: None,
            control_peers: 1,
            routing: json,
            discovery: super::DiscoveryJson {
                reflectors: 0,
                reflexive: vec![],
            },
        };
        let text = super::status_json(
            &cfg,
            &engine,
            &device,
            std::time::Instant::now(),
            &std::sync::atomic::AtomicU64::new(0),
            None,
            Some(control),
        );
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["control"]["routing"]["routes"][0]["offline"], true);

        // A live exit's offer is unaffected: it must read false, not simply
        // absent.
        let mut live_cfg = config(&["100.64.0.1/16"], &[]);
        live_cfg.route_offers.push(exit_offer("exit-eu"));
        let live_report = routing_report(
            &live_cfg,
            Some("exit-eu"),
            false,
            false,
            None,
            &BTreeSet::new(),
        );
        assert!(live_report.contains("offline = false"));
    }

    /// Every exit shares `0.0.0.0/0`, so a client can tell two apart only by
    /// the route's name (`KarstRouteOffer.name`): `karst status`'s text and
    /// `karst status --json` must both carry it, and leave it out rather
    /// than print it empty when control predates the field.
    #[test]
    fn exit_route_names_are_reported_and_omitted_when_absent() {
        let mut named = exit_offer("exit-or");
        named.name = "aven-demo-exit-or".to_owned();
        let mut cfg = config(&["100.64.0.1/16"], &[]);
        cfg.route_offers.push(named);
        cfg.route_offers.push(exit_offer("exit-va"));

        let report = routing_report(&cfg, None, false, false, None, &BTreeSet::new());
        let rows: Vec<_> = report.split("[[route]]").skip(1).collect();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains(r#"name = "aven-demo-exit-or""#));
        assert!(!rows[1].contains("name ="));

        let recorded = [cfg.route_offers[0].route_id.clone()];
        let json = super::routing_json(&cfg, None, false, false, None, &BTreeSet::new(), &recorded);
        assert!(json.routes[0].destinations_may_be_recorded);
        assert!(!json.routes[1].destinations_may_be_recorded);
        let notice = super::exit_recording_notice(&recorded, &cfg.route_offers[0].route_id);
        assert_eq!(notice, "destinations_may_be_recorded = true\n");
        let other = super::exit_recording_notice(&recorded, &cfg.route_offers[1].route_id);
        assert_eq!(other, "");
        let value = serde_json::to_value(&json).expect("serialize");
        assert_eq!(value["routes"][0]["name"], "aven-demo-exit-or");
        assert!(value["routes"][1].get("name").is_none());

        // `karst aven exit list`, the CLI's way to pick one.
        let mut rows = String::new();
        super::write_exit_offer(&mut rows, &cfg.route_offers[0], false, true);
        assert!(rows.contains("destinations_may_be_recorded = true"));
        assert!(rows.contains(r#"name = "aven-demo-exit-or""#));
        let mut unnamed = String::new();
        super::write_exit_offer(&mut unnamed, &cfg.route_offers[1], false, false);
        assert!(unnamed.contains("destinations_may_be_recorded = false"));
        assert!(!unnamed.contains("name ="));
    }

    /// GitHub issue #109: the wire has no way to tell "the server disabled
    /// this route" from "the server deleted it" — both simply stop
    /// appearing in `route_offers`, so consent for either is kept dormant
    /// rather than guessed at (docs/subnet-routers-and-exit-nodes.md's
    /// Recovery table). `exit_offer_is_present` is the pure check behind
    /// `selected_offered`'s operator-visible signal of that dormant state.
    #[test]
    fn exit_offer_is_present_distinguishes_offered_from_vanished() {
        assert!(super::exit_offer_is_present(
            &[exit_offer("exit-eu")],
            "exit-eu"
        ));
        assert!(!super::exit_offer_is_present(
            &[exit_offer("exit-eu")],
            "exit-us-disabled-or-deleted",
        ));
        assert!(!super::exit_offer_is_present(&[], "exit-eu"));
    }

    /// A subnet offer sharing the selected exit route's ID must not count —
    /// `exit_offer_is_present` checks kind and role, not just the ID string.
    #[test]
    fn exit_offer_is_present_ignores_a_same_id_subnet_offer() {
        let mut subnet = exit_offer("shared-id");
        subnet.kind = crate::route_offer::Kind::Subnet;
        assert!(!super::exit_offer_is_present(&[subnet], "shared-id"));
    }

    #[test]
    fn control_url_authorities_cover_names_literals_and_ipv6() {
        assert_eq!(
            url_authority("https://control.example/v1").unwrap(),
            ("control.example", 443)
        );
        assert_eq!(
            url_authority("http://192.0.2.8:8080").unwrap(),
            ("192.0.2.8", 8080)
        );
        assert_eq!(
            url_authority("https://[2001:db8::8]:8443").unwrap(),
            ("2001:db8::8", 8443)
        );
        assert!(url_authority("control.example:443").is_err());
    }

    #[test]
    fn configured_peer_and_control_addresses_become_underlay_escapes() {
        let mut cfg = config(&["100.64.0.1/16"], &[&["100.64.0.2/32"]]);
        cfg.peers.first_mut().unwrap().endpoint = Some("192.0.2.20:51820".parse().unwrap());

        let escapes = underlay_addresses(&cfg, None, Some("https://198.51.100.9:443")).unwrap();
        assert_eq!(
            escapes,
            [
                "192.0.2.20".parse().unwrap(),
                "198.51.100.9".parse().unwrap()
            ]
            .into_iter()
            .collect()
        );
    }

    // ── endpoints discovery installs and withdraws ────────────────────────

    use super::apply_path_changes;
    use crate::disco::PathChange;
    use crate::engine::Engine;
    use std::net::SocketAddr;
    use std::sync::Arc;

    fn addr(a: u8) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, a], 51820))
    }

    /// One peer whose netmap-configured endpoint is `configured`.
    fn one_peer_engine(configured: Option<SocketAddr>) -> Engine {
        let mut cfg = config(&["100.64.0.1/16"], &[&["192.168.1.0/24"]]);
        cfg.peers.first_mut().expect("one peer").endpoint = configured;
        Engine::new(&Arc::new(cfg))
    }

    #[test]
    fn a_confirmed_path_displaces_the_configured_endpoint() {
        let engine = one_peer_engine(Some(addr(1)));
        apply_path_changes(
            &[PathChange::Install {
                peer: 0,
                endpoint: addr(9),
            }],
            &engine,
        );
        assert_eq!(engine.endpoint(0), Some(addr(9)));
    }

    /// A release clears the endpoint rather than reverting to the configured
    /// one, so `Engine::via` falls through to the relay. Reverting would hand
    /// the datapath back the address discovery had just given up on — the
    /// configured endpoint is a candidate like any other.
    #[test]
    fn releasing_a_path_clears_the_endpoint_so_the_relay_takes_over() {
        let engine = one_peer_engine(Some(addr(1)));
        apply_path_changes(
            &[
                PathChange::Install {
                    peer: 0,
                    endpoint: addr(9),
                },
                PathChange::Release {
                    peer: 0,
                    installed: addr(9),
                },
            ],
            &engine,
        );
        assert_eq!(engine.endpoint(0), None);
    }

    /// **The endpoint has a second writer**: `inbound` learns one from a
    /// handshake that decrypted. A release must not clobber it, because
    /// discovery going quiet is weaker evidence than a peer that has just
    /// completed a handshake from somewhere else.
    #[test]
    fn a_release_does_not_clobber_an_endpoint_learned_since() {
        let engine = one_peer_engine(Some(addr(1)));
        apply_path_changes(
            &[PathChange::Install {
                peer: 0,
                endpoint: addr(9),
            }],
            &engine,
        );
        // Stands in for the handshake learning a different address.
        assert!(engine.set_endpoint(0, addr(7)));

        apply_path_changes(
            &[PathChange::Release {
                peer: 0,
                installed: addr(9),
            }],
            &engine,
        );
        assert_eq!(
            engine.endpoint(0),
            Some(addr(7)),
            "a stale discovery result overwrote a freshly learned endpoint"
        );
    }

    // ── what a netmap refresh does to paths ───────────────────────────────

    use super::replace_roster;
    use crate::disco::{Disco, Verdict};
    use karst_resurgence::msg::{self, Endpoint, Message, TxId};
    use karst_resurgence::DiscoKey;

    const EPOCH: u32 = 1;

    fn handle_of(n: u8) -> String {
        karst_control_client::handle(&[n; 2592])
    }

    /// This node with two peers that discovery can work with.
    fn two_peers() -> Config {
        let mut cfg = config(
            &["100.64.0.1/16"],
            &[&["100.64.0.2/32"], &["100.64.0.3/32"]],
        );
        cfg.node_id = handle_of(1).into_bytes();
        for (peer, n) in cfg.peers.iter_mut().zip(2u8..) {
            peer.node_id = handle_of(n).into_bytes();
            peer.disco_key = Some([n; 32]);
        }
        cfg
    }

    /// Discovery and a datapath on [`two_peers`], each peer confirmed on a
    /// direct path: `addr(12)` for the first and `addr(13)` for the second.
    fn both_direct() -> (Disco, Engine) {
        let cfg = Arc::new(two_peers());
        let engine = Engine::new(&cfg);
        let mut disco = Disco::new(EPOCH);
        disco.reconcile(&cfg, 0);
        for (index, n) in [(0, 2u8), (1, 3u8)] {
            let at = addr(10 + n);
            let key = DiscoKey::new([n; 32]);
            disco
                .engine_mut(karst_resurgence::key::PeerIndex(index))
                .expect("peer")
                .add_peer_candidate(at, 0, true);
            let sent = disco.poll(0, || TxId([n; 12])).datagrams;
            let (probe, _) = sent.iter().find(|(_, to)| *to == at).expect("a probe");
            let Ok(Message::Ping { tx }) = msg::open(probe, &key) else {
                panic!("the probe was not a Ping");
            };
            let their_id = karst_control_client::handle_bytes(&handle_of(n)).expect("handle");
            let pong = Message::Pong {
                tx,
                observed: Endpoint(addr(1)),
            }
            .encode(&key, &key.tag(&their_id, EPOCH), EPOCH);
            assert!(matches!(disco.inbound(&pong, at, 10), Verdict::Handled(_)));
        }
        apply_path_changes(&disco.path_changes(), &engine);
        assert_eq!(engine.endpoint(0), Some(addr(12)));
        assert_eq!(engine.endpoint(1), Some(addr(13)));
        (disco, engine)
    }

    /// **#727.** A refresh that changed nothing withdrew every direct path, so
    /// once a minute each peer fell back to the relay until it was probed again.
    #[test]
    fn a_netmap_that_changes_nothing_keeps_direct_paths() {
        let (mut disco, engine) = both_direct();
        let same = Arc::new(two_peers());

        assert!(
            disco.release_replaced(&same).is_empty(),
            "a direct path was withdrawn from a peer that did not change"
        );
        replace_roster(&mut disco, &engine, &same, 20);

        assert_eq!(engine.endpoint(0), Some(addr(12)));
        assert_eq!(engine.endpoint(1), Some(addr(13)));
        assert!(
            disco.path_changes().is_empty(),
            "discovery no longer agrees with the datapath about what is installed"
        );
    }

    /// The path follows the peer, not the roster index it used to have.
    #[test]
    fn a_kept_path_moves_with_its_peer_when_the_roster_shifts() {
        let (mut disco, engine) = both_direct();
        let mut cfg = two_peers();
        cfg.peers.remove(0);

        replace_roster(&mut disco, &engine, &Arc::new(cfg), 20);
        assert_eq!(engine.endpoint(0), Some(addr(13)));

        // And back again, now as the second peer: the first is new, so nothing
        // is known about it.
        replace_roster(&mut disco, &engine, &Arc::new(two_peers()), 30);
        assert_eq!(engine.endpoint(0), None, "a new peer inherited a path");
        assert_eq!(engine.endpoint(1), Some(addr(13)));
    }

    /// A new disco key means the old probes prove nothing any more, even though
    /// the datapath keeps the peer's session.
    #[test]
    fn a_peer_with_a_new_disco_key_loses_its_path_and_the_other_does_not() {
        let (mut disco, engine) = both_direct();
        let mut cfg = two_peers();
        cfg.peers.first_mut().expect("peer").disco_key = Some([0x77; 32]);

        replace_roster(&mut disco, &engine, &Arc::new(cfg), 20);

        assert_eq!(engine.endpoint(0), None);
        assert_eq!(engine.endpoint(1), Some(addr(13)));
    }

    /// The datapath starts a peer with a new encryption key from nothing, so
    /// discovery must not go on believing its path is installed.
    #[test]
    fn a_peer_with_a_new_encryption_key_starts_over() {
        let (mut disco, engine) = both_direct();
        let mut cfg = two_peers();
        let other = config(&[], &[&[], &[], &["100.64.0.9/32"]]);
        cfg.peers.first_mut().expect("peer").public =
            Arc::clone(&other.peers.last().expect("peer").public);

        replace_roster(&mut disco, &engine, &Arc::new(cfg), 20);

        assert_eq!(engine.endpoint(0), None);
        assert!(disco.path_changes().is_empty());
        assert_eq!(engine.endpoint(1), Some(addr(13)));
    }

    /// A handshake can teach the datapath an address discovery never confirmed.
    /// A refresh puts the confirmed path back.
    #[test]
    fn a_refresh_restores_a_confirmed_path_a_handshake_displaced() {
        let (mut disco, engine) = both_direct();
        assert!(engine.set_endpoint(0, addr(99)));

        replace_roster(&mut disco, &engine, &Arc::new(two_peers()), 20);

        assert_eq!(engine.endpoint(0), Some(addr(12)));
    }

    /// Keeping a path across refreshes must not keep a dead one: with nothing
    /// answering, it is still withdrawn.
    #[test]
    fn a_kept_path_that_stops_answering_is_still_withdrawn() {
        let (mut disco, engine) = both_direct();
        let same = Arc::new(two_peers());
        for tick in 1..1_200u64 {
            let now = tick * 100;
            if tick % 600 == 0 {
                replace_roster(&mut disco, &engine, &same, now);
            }
            let mut n = 0u8;
            let _ = disco.poll(now, || {
                n = n.wrapping_add(1);
                let mut id = [n; 12];
                id[..8].copy_from_slice(&now.to_be_bytes());
                TxId(id)
            });
            apply_path_changes(&disco.path_changes(), &engine);
        }
        assert_eq!(engine.endpoint(0), None);
        assert_eq!(engine.endpoint(1), None);
    }

    #[test]
    fn a_release_for_an_index_outside_the_roster_changes_nothing() {
        let engine = one_peer_engine(Some(addr(1)));
        assert!(!engine.release_endpoint(9, addr(9)));
        assert_eq!(engine.endpoint(0), Some(addr(1)));
    }

    // ── bugreport: control-session health, per-relay reachability ─────────

    /// §5 W6 items 3a/3c of the observability plan: `[control]`'s
    /// `since_last_push_seconds` and the `[[relay]]` section actually
    /// render what `BugReportExtras` was given. `[[turn]]` is gone (issue
    /// #418) — asserted absent so a future `BugReportExtras` field
    /// resurrecting it under another name would be caught here too.
    #[test]
    fn bug_report_lists_relay_reachability() {
        let engine = one_peer_engine(None);
        let cfg = config(&["100.64.0.1/16"], &[]);
        let device = super::Attachment {
            name: "karst0",
            mtu: 1420,
            sockets: None,
            unreachable_family: None,
        };
        let extras = super::BugReportExtras {
            since_last_push: Some(std::time::Duration::from_secs(5)),
            relay_health: vec![(
                "relay.example:443".to_owned(),
                super::Reachability {
                    reachable: true,
                    since: std::time::Instant::now(),
                },
            )],
        };
        let report = super::bug_report(
            &cfg,
            &engine,
            device,
            std::time::Instant::now(),
            &std::sync::atomic::AtomicU64::new(0),
            extras,
        );

        assert!(
            report.contains("since_last_push_seconds = 5"),
            "control-session health missing: {report}"
        );
        assert!(report.contains("[[relay]]"), "{report}");
        assert!(
            report.contains("address = \"relay.example:443\""),
            "{report}"
        );
        assert!(!report.contains("[[turn]]"), "{report}");
    }

    /// The three states `[ssh_policy]` must distinguish, mirroring the
    /// `[policy]` section's own `is_enforcing`/`rule_count` shape
    /// (plans/phase-6/07-acl-gated-ssh.md §3.2): absent, present-and-empty,
    /// and present-with-rules must each read differently to an operator.
    #[test]
    fn bug_report_states_the_ssh_gate_as_its_own_three_way_section() {
        use karst_control_client::transport::pb;

        let engine = one_peer_engine(None);
        let device = super::Attachment {
            name: "karst0",
            mtu: 1420,
            sockets: None,
            unreachable_family: None,
        };
        let report_for = |ssh_filter: crate::filter::SshFilter| {
            let mut cfg = config(&["100.64.0.1/16"], &[]);
            cfg.ssh_filter = ssh_filter;
            super::bug_report(
                &cfg,
                &engine,
                device,
                std::time::Instant::now(),
                &std::sync::atomic::AtomicU64::new(0),
                super::BugReportExtras::default(),
            )
        };

        let absent = report_for(crate::filter::SshFilter::absent());
        assert!(absent.contains("[ssh_policy]"), "{absent}");
        assert!(absent.contains("enforcing = false"), "{absent}");
        assert!(absent.contains("none (no ssh block in policy)"), "{absent}");

        let deny_all = report_for(crate::filter::SshFilter::compile(&[], true, &[]));
        assert!(deny_all.contains("enforcing = true"), "{deny_all}");
        assert!(deny_all.contains("rules = 0"), "{deny_all}");
        assert!(
            deny_all.contains("denies all ssh beyond the general policy"),
            "{deny_all}"
        );

        let granting = report_for(crate::filter::SshFilter::compile(
            &[pb::KarstFilterRule {
                dst_cidrs: Vec::new(),
                srcs: vec!["*".to_owned()],
                ports: vec![pb::KarstPortRange {
                    first: 22,
                    last: 22,
                }],
            }],
            true,
            &[],
        ));
        assert!(granting.contains("rules = 1"), "{granting}");
    }
}

#[cfg(test)]
mod relay_queue_tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn sender(
        depth: usize,
    ) -> (
        RelaySender,
        tokio::sync::mpsc::Receiver<Relayed>,
        tokio::sync::mpsc::Receiver<(RelayId, Relayed)>,
    ) {
        let (queue, home_rx) = tokio::sync::mpsc::channel(depth);
        let (on_demand, on_demand_rx) = tokio::sync::mpsc::channel(depth);
        (
            RelaySender {
                queue,
                on_demand,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            home_rx,
            on_demand_rx,
        )
    }

    /// §9.1's two rules are two connections, so they are two queues. A datagram
    /// for a peer's published relay put on the home connection would be
    /// addressed to a relay that has already said it cannot deliver it.
    #[test]
    fn each_rule_reaches_its_own_connection() {
        let (sender, mut home, mut on_demand) = sender(4);
        let peer = [0xAA; karst_estavelle_proto::consts::ID_LEN];
        let elsewhere = [0xBB; karst_estavelle_proto::consts::ID_LEN];

        sender.send_via(None, peer, b"first rule");
        sender.send_via(Some(elsewhere), peer, b"second rule");

        assert!(matches!(home.try_recv(), Ok(Relayed::Packet { .. })));
        assert!(home.try_recv().is_err(), "both datagrams took one queue");
        let (relay, item) = on_demand.try_recv().expect("the second rule's datagram");
        assert_eq!(relay, elsewhere, "queued for the wrong relay");
        assert!(matches!(item, Relayed::Packet { .. }));
    }

    /// **A peer on a relay this node has not dialed cannot stall every other
    /// peer.** Reaching it costs a TLS and ML-DSA-87 handshake before the first
    /// datagram moves, and if that backlog shared the home connection's queue it
    /// would be occupying the space the traffic that *does* have a connection is
    /// waiting in.
    #[test]
    fn a_relay_that_is_not_dialed_yet_cannot_fill_the_home_queue() {
        let (sender, mut home, _on_demand) = sender(2);
        let peer = [0xAA; karst_estavelle_proto::consts::ID_LEN];
        let elsewhere = [0xBB; karst_estavelle_proto::consts::ID_LEN];

        for _ in 0..8 {
            sender.send_via(Some(elsewhere), peer, b"backlog");
        }
        assert_eq!(
            sender.dropped.load(Ordering::Relaxed),
            6,
            "a bounded queue must drop rather than block the datapath"
        );

        sender.send_via(None, peer, b"and the home connection still has room");
        assert!(
            matches!(home.try_recv(), Ok(Relayed::Packet { .. })),
            "the home connection's queue was consumed by a relay nothing has dialed"
        );
    }
}

#[cfg(test)]
mod probe_tests {
    #![allow(clippy::expect_used, clippy::panic)]

    use super::*;

    fn relay(tag: u8) -> crate::netmap::Estavelle {
        use sha2::{Digest as _, Sha256};
        let identity_key = vec![tag; 2592];
        let mut h = Sha256::new();
        h.update(b"karst-estavelle-id-v1");
        h.update(&identity_key);
        crate::netmap::Estavelle {
            address: format!("198.51.100.{tag}:443"),
            tls_server_name: "relay.test".to_owned(),
            estavelle_id: h.finalize().into(),
            identity_key,
            region: "test".to_owned(),
            retiring: false,
        }
    }

    /// An engine whose netmap carries `estavelles` and no peers.
    pub(super) fn engine(estavelles: Vec<crate::netmap::Estavelle>) -> Engine {
        Engine::new(&config(estavelles))
    }

    /// The configuration [`engine`] runs on.
    pub(super) fn config(estavelles: Vec<crate::netmap::Estavelle>) -> Arc<crate::config::Config> {
        Arc::new(crate::config::Config {
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            metrics_listen: None,
            tracing_collector: None,
            route_offers: Vec::new(),
            exit_node_state_file: None,
            aven_forwarding: true,
            keys: Arc::new(karst_noise::handshake::StaticKeys::from_seed(&[0x11; 64])),
            listen: "0.0.0.0:0".parse().expect("addr"),
            port_mapping: false,
            interface: "karst0".to_owned(),
            network_mode: crate::config::NetworkMode::Tun,
            dns: crate::config::DnsSettings::default(),
            netmap_dns: crate::netmap::DNSConfig::default(),
            userspace_socks5_listen: None,
            userspace_publish: Vec::new(),
            nat64: None,
            addresses: vec!["100.64.0.1/16".parse().expect("address")],
            psk_epoch: 1,
            node_id: Vec::new(),
            estavelles,
            peers: Vec::new(),
            routes: crate::routing::AllowedIps::build(Vec::new()).expect("no conflicts"),
            zone_routes: crate::zone_route::ZoneRoutes::build(Vec::new()).expect("no conflicts"),
            skipped: Vec::new(),
            filter: crate::filter::PacketFilter::unrestricted(),
            ssh_filter: crate::filter::SshFilter::absent(),
            datapath_workers: 1,
            anchor_probe_enabled: false,
        })
    }

    struct Queues {
        sender: RelaySender,
        home: tokio::sync::mpsc::Receiver<Relayed>,
        on_demand: tokio::sync::mpsc::Receiver<(RelayId, Relayed)>,
    }

    fn queues() -> Queues {
        let (queue, home) = tokio::sync::mpsc::channel(64);
        let (on_demand_tx, on_demand) = tokio::sync::mpsc::channel(64);
        Queues {
            sender: RelaySender {
                queue,
                on_demand: on_demand_tx,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            home,
            on_demand,
        }
    }

    /// Distinct tokens, so two probes in one round are two probes.
    fn seeds() -> impl Fn() -> [u8; 32] {
        let n = std::sync::atomic::AtomicU8::new(0);
        move || [n.fetch_add(1, Ordering::Relaxed); 32]
    }

    /// `SweepTracker`'s own atomics, kept alongside it so a test can read
    /// what it wrote — the same split `run()` itself has between the
    /// tracker's handles and the `_ctl` ones `metrics_report` reads.
    struct SweepCounters {
        started: Arc<AtomicU64>,
        changed: Arc<AtomicU64>,
        duration_ms_sum: Arc<AtomicU64>,
        duration_ms_count: Arc<AtomicU64>,
    }

    fn sweep_tracker() -> (SweepTracker, SweepCounters) {
        let counters = SweepCounters {
            started: Arc::new(AtomicU64::new(0)),
            changed: Arc::new(AtomicU64::new(0)),
            duration_ms_sum: Arc::new(AtomicU64::new(0)),
            duration_ms_count: Arc::new(AtomicU64::new(0)),
        };
        let tracker = SweepTracker::new(
            Arc::clone(&counters.started),
            Arc::clone(&counters.changed),
            Arc::clone(&counters.duration_ms_sum),
            Arc::clone(&counters.duration_ms_count),
        );
        (tracker, counters)
    }

    fn pinged_home(q: &mut Queues) -> bool {
        matches!(q.home.try_recv(), Ok(Relayed::Ping(_)))
    }

    fn pinged_elsewhere(q: &mut Queues) -> Option<RelayId> {
        match q.on_demand.try_recv() {
            Ok((relay, Relayed::Ping(_))) => Some(relay),
            _ => None,
        }
    }

    fn ponged_home(q: &mut Queues) -> Option<[u8; crate::relay::PING_TOKEN_LEN]> {
        match q.home.try_recv() {
            Ok(Relayed::Pong(token)) => Some(token),
            _ => None,
        }
    }

    fn ponged_elsewhere(q: &mut Queues) -> Option<(RelayId, [u8; crate::relay::PING_TOKEN_LEN])> {
        match q.on_demand.try_recv() {
            Ok((relay, Relayed::Pong(token))) => Some((relay, token)),
            _ => None,
        }
    }

    /// §7.5's reply, queued on the home connection — [`super::ping_reply_target`]
    /// returning `None` for the home case, and [`RelaySender::pong`] routing a
    /// `None` target there.
    #[test]
    fn a_ping_received_on_the_home_connection_is_answered_there() {
        let mut q = queues();
        let token = [0x42; crate::relay::PING_TOKEN_LEN];
        q.sender
            .pong(super::ping_reply_target(true, relay(1).estavelle_id), token);
        assert_eq!(ponged_home(&mut q), Some(token));
        assert!(
            ponged_elsewhere(&mut q).is_none(),
            "nothing queued elsewhere"
        );
    }

    /// The same reply, for a `Ping` received on an on-demand connection —
    /// routed by relay id so it reaches the connection that actually asked,
    /// not whichever one happens to be home right now.
    #[test]
    fn a_ping_received_on_an_on_demand_connection_is_answered_there() {
        let mut q = queues();
        let token = [0x42; crate::relay::PING_TOKEN_LEN];
        let r = relay(2);
        q.sender
            .pong(super::ping_reply_target(false, r.estavelle_id), token);
        assert_eq!(ponged_elsewhere(&mut q), Some((r.estavelle_id, token)));
        assert!(
            ponged_home(&mut q).is_none(),
            "nothing queued on the home connection"
        );
    }

    /// The decision itself, independent of any queue: home stays home,
    /// everything else is routed back by relay id.
    #[test]
    fn ping_reply_target_follows_the_connection_it_arrived_on() {
        let r = relay(3);
        assert_eq!(super::ping_reply_target(true, r.estavelle_id), None);
        assert_eq!(
            super::ping_reply_target(false, r.estavelle_id),
            Some(r.estavelle_id)
        );
    }

    /// One round measures the incumbent on the connection it is already on, and
    /// one alternative on a connection dialed for it. Both are needed: §9.2
    /// compares them against each other in the same round.
    #[test]
    fn a_round_measures_the_incumbent_and_one_alternative() {
        let engine = engine(vec![relay(1), relay(2), relay(3)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, _sweep_counters) = sweep_tracker();

        probe_relays(
            &rtt,
            &home,
            &mut rotation,
            &mut sweep,
            &engine,
            Some(&q.sender),
            1_000,
            seeds(),
        );

        assert!(
            pinged_home(&mut q),
            "the relay this node holds was not measured"
        );
        let candidate = pinged_elsewhere(&mut q).expect("no alternative was measured");
        assert_ne!(
            candidate,
            relay(1).estavelle_id,
            "the incumbent was measured twice, and would be compared against itself"
        );
        assert!([relay(2).estavelle_id, relay(3).estavelle_id].contains(&candidate));
    }

    /// A node whose registry holds one relay has no alternatives, and must not
    /// spend a Ponor handshake every round establishing that.
    #[test]
    fn a_lone_relay_is_not_measured_against_itself() {
        let engine = engine(vec![relay(1)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, _sweep_counters) = sweep_tracker();

        for round in 0..6 {
            probe_relays(
                &rtt,
                &home,
                &mut rotation,
                &mut sweep,
                &engine,
                Some(&q.sender),
                1_000 * (round + 1),
                seeds(),
            );
            // Drain the home probe so the table does not fill.
            let _ = q.home.try_recv();
            rtt.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reset(relay(1).estavelle_id);
        }
        assert_eq!(
            pinged_elsewhere(&mut q),
            None,
            "a node with one relay dialed something"
        );
    }

    /// **A region does not narrow the candidates, and that is the design.**
    ///
    /// `ponor-v1.md` §9.1 selects a home relay by measuring RTT and §9.2 adds
    /// hysteresis; neither mentions the region, and this test exists so the
    /// omission reads as a decision rather than as something nobody got to.
    ///
    /// The reason is that **a region belongs to a relay and a node has none**.
    /// Nothing tells a node where it is, so a node filtering "its own region"
    /// would first have to infer one — and the only evidence available is
    /// latency, which is what selection already uses. Filtering would replace a
    /// direct measurement with a guess derived from it.
    ///
    /// Region is load-bearing elsewhere and untouched by this: §8 confines a
    /// mesh to one region, so two nodes whose home relays are in different
    /// regions reach each other by §9.1's second path — an on-demand connection
    /// to the peer's home relay — rather than through relay-to-relay
    /// forwarding. That is a cost of one connection, not a failure to connect.
    #[test]
    fn relays_from_another_region_are_measured_like_any_other() {
        let mut far = relay(2);
        far.region = "eu-west".to_owned();
        let mut farther = relay(3);
        farther.region = "ap-south".to_owned();
        let engine = engine(vec![relay(1), far.clone(), farther.clone()]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));

        // Every candidate is reached across enough rounds to rule out a filter
        // that merely happens to admit the first one.
        let mut seen = std::collections::BTreeSet::new();
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, _sweep_counters) = sweep_tracker();
        for round in 0..40 {
            probe_relays(
                &rtt,
                &home,
                &mut rotation,
                &mut sweep,
                &engine,
                Some(&q.sender),
                1_000 * (round + 1),
                seeds(),
            );
            let _ = q.home.try_recv();
            if let Some(id) = pinged_elsewhere(&mut q) {
                seen.insert(id);
            }
            // Clear the in-flight tokens, or MAX_OUTSTANDING_PROBES stops the
            // probes after two rounds and the test would conclude "filtered"
            // from a relay that was simply never asked again.
            let mut probes = rtt
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for r in [&relay(1), &far, &farther] {
                probes.reset(r.estavelle_id);
            }
            drop(probes);
        }

        assert!(
            seen.contains(&far.estavelle_id) && seen.contains(&farther.estavelle_id),
            "a relay in another region was never measured; selection has grown a \
             region filter that §9.1 does not specify"
        );
    }

    /// **A relay that stops answering stops being asked.** The probe table is
    /// per relay, so this is measured as that relay's silence rather than as a
    /// node that ran out of patience with all of them.
    #[test]
    fn an_unanswered_relay_is_not_asked_forever() {
        let engine = engine(vec![relay(1), relay(2)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, _sweep_counters) = sweep_tracker();

        let mut home_probes = 0;
        for round in 0..6 {
            probe_relays(
                &rtt,
                &home,
                &mut rotation,
                &mut sweep,
                &engine,
                Some(&q.sender),
                1_000 * (round + 1),
                seeds(),
            );
            while pinged_home(&mut q) {
                home_probes += 1;
            }
        }
        assert_eq!(
            home_probes, 2,
            "nothing answered, so only the outstanding allowance should have been spent"
        );
    }

    /// The registry, not the configuration the daemon started with: a netmap
    /// that withdraws a relay must stop this node measuring it, or the choice
    /// could move onto somewhere peers are no longer told to look.
    #[test]
    fn a_withdrawn_relay_stops_being_a_candidate() {
        let engine = engine(vec![relay(1), relay(2)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, _sweep_counters) = sweep_tracker();

        probe_relays(
            &rtt,
            &home,
            &mut rotation,
            &mut sweep,
            &engine,
            Some(&q.sender),
            1_000,
            seeds(),
        );
        assert_eq!(pinged_elsewhere(&mut q), Some(relay(2).estavelle_id));

        // The netmap drops it.
        let smaller = Arc::new(crate::config::Config {
            estavelles: vec![relay(1)],
            ..engine_config(&engine)
        });
        let _ = engine.reconfigure(&smaller);
        probe_relays(
            &rtt,
            &home,
            &mut rotation,
            &mut sweep,
            &engine,
            Some(&q.sender),
            2_000,
            seeds(),
        );
        assert_eq!(
            pinged_elsewhere(&mut q),
            None,
            "a relay the netmap withdrew was still being measured"
        );
    }

    // ── sweep metrics — GitHub issue #240 ───────────────────────────────

    /// A sweep that runs its course is counted once started, timed from the
    /// network change to its last round, and marked as having changed the
    /// home relay — because this one does.
    #[test]
    fn a_completed_sweep_is_counted_timed_and_marked_as_a_change() {
        let engine = engine(vec![relay(1), relay(2), relay(3)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, counters) = sweep_tracker();

        // Nothing has swept yet.
        probe_relays(
            &rtt,
            &home,
            &mut rotation,
            &mut sweep,
            &engine,
            Some(&q.sender),
            1_000,
            seeds(),
        );
        while let Ok(item) = q.home.try_recv() {
            answer(&rtt, &home, relay(1).estavelle_id, &item, 1_000, 10);
        }
        while let Ok((id, item)) = q.on_demand.try_recv() {
            answer(&rtt, &home, id, &item, 1_000, 100);
        }
        assert_eq!(counters.started.load(Ordering::Relaxed), 0);

        // A roam starts a sweep: relay(2) is now far closer than relay(1).
        let now = std::cell::Cell::new(1_000u64);
        rotation.network_changed();
        sweep.began(now.get());

        let mut rounds = 0;
        while rotation.sweeping() {
            rounds += 1;
            assert!(
                rounds <= 10 * crate::home::PROBE_ROUNDS,
                "the sweep never finished"
            );
            now.set(
                now.get() + u64::try_from(crate::home::SWEEP_INTERVAL.as_millis()).expect("fits"),
            );
            probe_relays(
                &rtt,
                &home,
                &mut rotation,
                &mut sweep,
                &engine,
                Some(&q.sender),
                now.get(),
                seeds(),
            );
            while let Ok(item) = q.home.try_recv() {
                answer(&rtt, &home, relay(1).estavelle_id, &item, now.get(), 100);
            }
            while let Ok((id, item)) = q.on_demand.try_recv() {
                let rtt_ms = if id == relay(2).estavelle_id { 10 } else { 100 };
                answer(&rtt, &home, id, &item, now.get(), rtt_ms);
            }
        }

        assert_eq!(
            home.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .chosen(),
            Some(relay(2).estavelle_id),
            "relay(2) should have won the sweep"
        );
        assert_eq!(counters.started.load(Ordering::Relaxed), 1);
        assert_eq!(
            counters.changed.load(Ordering::Relaxed),
            1,
            "the sweep that adopted relay(2) should be the one counted as a change"
        );
        assert_eq!(counters.duration_ms_count.load(Ordering::Relaxed), 1);
        assert!(
            counters.duration_ms_sum.load(Ordering::Relaxed) > 0,
            "a sweep spanning several rounds has a nonzero duration"
        );
    }

    /// A sweep cut short by the registry shrinking to nothing still has a
    /// real start and a real end, so it is still counted and timed — just
    /// not as a change, since nothing was ever adopted.
    #[test]
    fn a_sweep_cut_short_by_a_shrinking_registry_is_still_recorded() {
        let engine = engine(vec![relay(1), relay(2)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, counters) = sweep_tracker();

        rotation.network_changed();
        sweep.began(1_000);
        probe_relays(
            &rtt,
            &home,
            &mut rotation,
            &mut sweep,
            &engine,
            Some(&q.sender),
            1_000,
            seeds(),
        );
        assert!(
            rotation.sweeping(),
            "the sweep should still be in progress after one round"
        );
        assert_eq!(
            counters.duration_ms_count.load(Ordering::Relaxed),
            0,
            "recorded before it ended"
        );

        // The netmap drops the only candidate mid-sweep.
        let smaller = Arc::new(crate::config::Config {
            estavelles: vec![relay(1)],
            ..engine_config(&engine)
        });
        let _ = engine.reconfigure(&smaller);

        probe_relays(
            &rtt,
            &home,
            &mut rotation,
            &mut sweep,
            &engine,
            Some(&q.sender),
            6_000,
            seeds(),
        );

        assert!(
            !rotation.sweeping(),
            "an empty registry should have ended the sweep"
        );
        assert_eq!(counters.started.load(Ordering::Relaxed), 1);
        assert_eq!(
            counters.duration_ms_count.load(Ordering::Relaxed),
            1,
            "a cut-short sweep still has a duration"
        );
        assert!(counters.duration_ms_sum.load(Ordering::Relaxed) > 0);
        assert_eq!(
            counters.changed.load(Ordering::Relaxed),
            0,
            "nothing was adopted before the registry shrank"
        );
    }

    /// A network change that interrupts a sweep already in progress
    /// abandons it rather than recording a partial duration: the interrupted
    /// sweep never measured what it set out to, so nothing it saw describes
    /// the network it was cut short on.
    #[test]
    fn an_interrupted_sweep_is_abandoned_not_recorded() {
        let (mut sweep, counters) = sweep_tracker();
        sweep.began(1_000);
        sweep.observed_change(true, true);

        // A second roam, before the first sweep ever reached `round_ended`.
        sweep.began(5_000);

        assert_eq!(
            counters.started.load(Ordering::Relaxed),
            2,
            "each network change starts its own sweep, interrupted or not"
        );
        assert_eq!(
            counters.duration_ms_count.load(Ordering::Relaxed),
            0,
            "the interrupted sweep's duration was never settled"
        );
        assert_eq!(
            counters.changed.load(Ordering::Relaxed),
            0,
            "the interrupted sweep's change does not carry over to the next one"
        );
    }

    // ── where the home connection belongs ───────────────────────────────

    /// #684: the pool must not dial the relay the home connection is moving
    /// to, or the two connections from this node take turns there. It may
    /// dial anywhere else, and anywhere at all while no move is under way.
    #[test]
    fn the_pool_stays_off_only_the_relay_the_home_is_moving_to() {
        let registry = vec![relay(1), relay(2), relay(3)];
        let (one, two) = (relay(1).estavelle_id, relay(2).estavelle_id);
        assert_eq!(
            moving_to(Some(one), Some(two), &registry),
            Some(two),
            "a move to relay 2 under way"
        );
        assert_eq!(moving_to(Some(one), Some(one), &registry), None, "no move");
        assert_eq!(
            moving_to(None, Some(two), &registry),
            None,
            "no home yet: the first connection is not a handover"
        );
        assert_eq!(
            moving_to(Some(one), Some([0xee; 32]), &registry),
            None,
            "a choice the registry no longer lists is not dialed by the home either"
        );
    }

    #[test]
    fn a_choice_that_has_not_moved_moves_nothing() {
        let registry = vec![relay(1), relay(2)];
        assert!(
            home_target(
                Some(relay(1).estavelle_id),
                relay(1).estavelle_id,
                &registry
            )
            .is_none(),
            "the connection was rebuilt for a choice that did not change"
        );
    }

    #[test]
    fn a_moved_choice_names_the_registry_entry_to_dial() {
        let registry = vec![relay(1), relay(2)];
        let target = home_target(
            Some(relay(2).estavelle_id),
            relay(1).estavelle_id,
            &registry,
        )
        .expect("a relay to move to");
        assert_eq!(target.estavelle_id, relay(2).estavelle_id);
        assert_eq!(
            target.address,
            relay(2).address,
            "dialed without an address"
        );
    }

    /// A choice naming a relay the registry does not carry cannot be dialed:
    /// there is no address, TLS name or pinned key for it. Staying is the only
    /// answer that keeps this node reachable.
    #[test]
    fn a_choice_the_registry_lost_leaves_the_connection_where_it_is() {
        let registry = vec![relay(1)];
        assert!(home_target(
            Some(relay(2).estavelle_id),
            relay(1).estavelle_id,
            &registry
        )
        .is_none());
    }

    /// **A node must not be left on a withdrawn relay.** `retain` releases the
    /// choice when the netmap drops it, and if nothing acted on that the node
    /// would sit on a relay its peers are no longer told to look at — reachable
    /// only by nodes that had not refreshed.
    #[test]
    fn a_withdrawn_relay_is_left_for_one_the_netmap_still_carries() {
        let registry = vec![relay(2), relay(3)];
        let target =
            home_target(None, relay(1).estavelle_id, &registry).expect("somewhere still listed");
        assert_eq!(target.estavelle_id, relay(2).estavelle_id);
    }

    /// Before anything has been measured the relay held is exactly where it
    /// should be. Moving then would be churn for its own sake.
    /// §7.6 (#685): only `try_for_ms = 0` is a retirement; any window to
    /// come back in is a restart, waited out as before.
    #[test]
    fn a_notice_with_no_retry_window_is_a_retirement() {
        assert!(is_retirement((0, 0)));
        assert!(is_retirement((2_000, 0)));
        assert!(!is_retirement((2_000, 60_000)));
    }

    /// A relay pings its clients every 30 s; a ping that arrives just as a
    /// held connection closes must not have its `Pong` dial the relay again,
    /// or the node goes back to the relay it left for another idle period
    /// (#684). Everything else still opens a connection.
    #[test]
    fn a_pong_never_reopens_a_closed_on_demand_connection() {
        use super::{opens_a_connection, Relayed};
        assert!(!opens_a_connection(&Relayed::Pong([0; 8])));
        assert!(opens_a_connection(&Relayed::Ping([0; 8])));
        assert!(opens_a_connection(&Relayed::Hold));
        assert!(opens_a_connection(&Relayed::Packet {
            destination: [1; 32],
            payload: vec![0; 4],
        }));
    }

    /// A relay's own pings, every 30 s, must not keep an on-demand connection
    /// open: a node that moved its home would otherwise stay on the relay it
    /// left for as long as that relay ran, and a replacement could never see
    /// it empty (#684). A peer's datagram does keep it open.
    #[test]
    fn only_a_peers_datagram_keeps_an_on_demand_connection_open() {
        use crate::relay::Event;
        assert!(super::keeps_on_demand_open(&Event::Packet {
            source_id: [1; 32],
            payload: vec![0; 4],
        }));
        for event in [
            Event::Ping { token: [0; 8] },
            Event::Pong { token: [0; 8] },
            Event::Restarting {
                reconnect_in_ms: 0,
                try_for_ms: 0,
            },
        ] {
            assert!(
                !super::keeps_on_demand_open(&event),
                "{event:?} kept an on-demand connection open"
            );
        }
    }

    /// A retiring relay's clients leave within a second of its notice, spread
    /// over that second rather than all at once.
    #[test]
    fn leaving_a_retiring_relay_waits_only_a_bounded_jitter() {
        let waits: Vec<u64> = (0..64u64)
            .map(|e| retirement_wait((0, 0), e.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
            .collect();
        assert!(waits.iter().all(|w| *w < RETIREMENT_JITTER_MS));
        assert!(
            waits.windows(2).any(|w| w.first() != w.last()),
            "no jitter at all"
        );
        assert_eq!(retirement_wait((500, 0), 0), 500);
    }

    #[test]
    fn nothing_measured_yet_moves_nothing() {
        let registry = vec![relay(1), relay(2)];
        assert!(home_target(None, relay(1).estavelle_id, &registry).is_none());
    }

    fn retiring(tag: u8) -> crate::netmap::Estavelle {
        crate::netmap::Estavelle {
            retiring: true,
            ..relay(tag)
        }
    }

    /// ADR-0080 (#682): a retiring relay is left for one that is not, at
    /// once, without waiting for a measurement to beat it.
    #[test]
    fn a_retiring_home_is_left_for_one_that_is_not() {
        let registry = vec![retiring(1), relay(2)];
        let target = home_target(None, relay(1).estavelle_id, &registry).expect("a move");
        assert_eq!(target.estavelle_id, relay(2).estavelle_id);
    }

    /// The same while the selector still holds the retiring relay as its
    /// choice, which is the usual case on a running node: it lets go of it
    /// only on its next measurement round, up to a minute later, and the
    /// node must not wait for that (#682).
    #[test]
    fn a_retiring_home_is_left_while_the_selector_still_holds_it() {
        let registry = vec![retiring(1), relay(2)];
        let one = relay(1).estavelle_id;
        let target = home_target(Some(one), one, &registry).expect("a move, now");
        assert_eq!(target.estavelle_id, relay(2).estavelle_id);

        // A retiring choice elsewhere is no reason to leave a relay that
        // still serves, nor to move onto the retiring one.
        let registry = vec![relay(1), retiring(2)];
        assert!(home_target(Some(relay(2).estavelle_id), one, &registry).is_none());

        // And with nowhere else to go, the retiring relay is kept.
        let registry = vec![retiring(1), retiring(2)];
        assert!(home_target(Some(one), one, &registry).is_none());
    }

    /// Retiring is a preference, not a withdrawal: with nowhere else to go the
    /// node keeps the relay it is on.
    #[test]
    fn a_retiring_home_with_no_alternative_is_kept() {
        let registry = vec![retiring(1), retiring(2)];
        assert!(home_target(None, relay(1).estavelle_id, &registry).is_none());
        assert_eq!(eligible_homes(&[retiring(1)]), vec![relay(1).estavelle_id]);
    }

    /// A node choosing a home for the first time, or after losing one, never
    /// picks a retiring relay while another is listed, wherever it sits in
    /// the registry.
    #[test]
    fn a_retiring_relay_is_never_chosen_while_another_is_eligible() {
        let registry = vec![retiring(1), relay(2), relay(3)];
        assert_eq!(
            eligible_homes(&registry),
            vec![relay(2).estavelle_id, relay(3).estavelle_id]
        );
        assert_eq!(
            first_eligible_home(&registry).map(|r| r.estavelle_id),
            Some(relay(2).estavelle_id)
        );
        let target = home_target(None, relay(9).estavelle_id, &registry).expect("a home");
        assert_eq!(target.estavelle_id, relay(2).estavelle_id);
    }

    // ── asking for a netmap from outside the refresh loop (#690) ─────────

    /// A wake makes the next fetch due at once and drops the session the
    /// sleep killed, and is acted on once.
    #[test]
    fn a_wake_makes_a_fetch_due_on_the_next_tick() {
        let request = super::RefreshRequest::default();
        request.woke();
        let requested = request.take();
        assert!(requested.woke);
        let mut next = Instant::now() + Duration::from_secs(60);
        assert!(
            super::apply_refresh_request(requested, &mut next),
            "the session a sleep killed is dropped, not waited on"
        );
        assert!(
            next <= Instant::now(),
            "the fetch is due now, not at the end of REFRESH"
        );
        assert_eq!(
            request.take(),
            super::RequestedRefresh::default(),
            "taken once"
        );
    }

    /// Relays all failing make a fetch due without dropping a session that may
    /// be fine, and no more often than the interval allows.
    #[test]
    fn running_out_of_relays_asks_for_a_netmap_at_a_bounded_rate() {
        let request = super::RefreshRequest::default();
        let interval =
            u64::try_from(super::RELAYS_EXHAUSTED_REFRESH_INTERVAL.as_millis()).expect("fits");
        assert!(request.relays_exhausted(1_000));
        assert!(
            !request.relays_exhausted(1_000 + interval - 1),
            "rate limited"
        );
        let requested = request.take();
        assert!(requested.relays_exhausted && !requested.woke);
        let mut next = Instant::now() + Duration::from_secs(60);
        assert!(!super::apply_refresh_request(requested, &mut next));
        assert!(next <= Instant::now());
        assert!(
            request.relays_exhausted(1_000 + interval),
            "allowed again after the interval"
        );
    }

    /// Nothing asked for leaves the timer alone.
    #[test]
    fn no_request_leaves_the_refresh_timer_alone() {
        let later = Instant::now() + Duration::from_secs(60);
        let mut next = later;
        assert!(!super::apply_refresh_request(
            super::RequestedRefresh::default(),
            &mut next
        ));
        assert_eq!(next, later);
    }

    /// A home worker has run out of relays when there is no other one, or the
    /// next one is already known not to answer — the case of a node whose
    /// registry lists only relays replaced while it was offline.
    #[test]
    fn relays_are_exhausted_only_when_nothing_else_might_answer() {
        let mut health = HashMap::new();
        assert!(super::relays_exhausted(None, &health), "the only relay");
        let next = relay(2);
        assert!(
            !super::relays_exhausted(Some(&next), &health),
            "never tried"
        );
        health.insert(
            next.address.clone(),
            super::Reachability {
                reachable: false,
                since: Instant::now(),
            },
        );
        assert!(
            super::relays_exhausted(Some(&next), &health),
            "already failed"
        );
        health.insert(
            next.address.clone(),
            super::Reachability {
                reachable: true,
                since: Instant::now(),
            },
        );
        assert!(!super::relays_exhausted(Some(&next), &health), "answers");
    }

    // ── a relay that will not have this node ────────────────────────────

    /// **A node that cannot get onto its relay tries another.** §10.1 makes a
    /// roster miss indistinguishable from a relay that is down, so there is
    /// nothing to diagnose and nothing to wait for — and nothing else would
    /// ever dial the alternatives, since a relay with no connection is a relay
    /// with no measurements.
    #[test]
    fn a_relay_that_will_not_take_this_node_is_left_for_the_next() {
        let registry = vec![relay(1), relay(2), relay(3)];
        let next = next_relay(relay(1).estavelle_id, &registry).expect("somewhere else");
        assert_eq!(next.estavelle_id, relay(2).estavelle_id);
        let wrapped = next_relay(relay(3).estavelle_id, &registry).expect("back to the top");
        assert_eq!(wrapped.estavelle_id, relay(1).estavelle_id);
    }

    /// A node with one relay has nowhere to go and must keep trying: the roster
    /// it is missing from may be updated, and giving up on the only relay would
    /// make that unrecoverable.
    #[test]
    fn a_registry_of_one_leaves_nowhere_to_go() {
        assert!(next_relay(relay(1).estavelle_id, &[relay(1)]).is_none());
        assert!(next_relay(relay(1).estavelle_id, &[]).is_none());
    }

    /// A relay withdrawn while this node was on it has no position in the
    /// registry any more, so the search starts from the top rather than from
    /// somewhere that no longer means anything.
    #[test]
    fn a_relay_the_registry_dropped_starts_from_the_top() {
        let next = next_relay(relay(9).estavelle_id, &[relay(1), relay(2)]).expect("a relay");
        assert_eq!(next.estavelle_id, relay(1).estavelle_id);
    }

    /// Deliver a `Pong` for whatever was just asked, at `rtt_ms`, exactly as
    /// the receive loop does — token matched against the relay it went to, then
    /// handed to the selector.
    fn answer(
        rtt: &Mutex<crate::home::Probes>,
        home: &Mutex<crate::home::Selector>,
        relay: RelayId,
        item: &Relayed,
        now_ms: u64,
        rtt_ms: u64,
    ) {
        let Relayed::Ping(token) = *item else { return };
        let measured = rtt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve(relay, token, now_ms + rtt_ms);
        if let Some(measured) = measured {
            home.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .observe(relay, measured);
        }
    }

    /// A roam is answered by measuring sooner, not by deciding sooner: after a
    /// network change the faster relay is found and adopted within the sweep —
    /// a minute or two — where the slow cycle would have taken tens of minutes,
    /// and only after the same number of consecutive wins.
    #[test]
    fn a_network_change_remeasures_the_registry_promptly() {
        let engine = engine(vec![relay(1), relay(2), relay(3)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();
        let rtt = Mutex::new(crate::home::Probes::default());
        let home = Mutex::new(crate::home::Selector::new());
        let mut rotation = crate::home::Rotation::default();
        let (mut sweep, _sweep_counters) = sweep_tracker();

        let now = std::cell::Cell::new(0u64);
        let mut round =
            |rotation: &mut crate::home::Rotation, sweep: &mut SweepTracker, fast: u64| {
                now.set(now.get() + u64::try_from(rotation.interval().as_millis()).expect("fits"));
                let now = now.get();
                probe_relays(
                    &rtt,
                    &home,
                    rotation,
                    sweep,
                    &engine,
                    Some(&q.sender),
                    now,
                    seeds(),
                );
                while let Ok(item) = q.home.try_recv() {
                    answer(&rtt, &home, relay(1).estavelle_id, &item, now, 100);
                }
                while let Ok((id, item)) = q.on_demand.try_recv() {
                    let rtt_ms = if id == relay(2).estavelle_id {
                        fast
                    } else {
                        110
                    };
                    answer(&rtt, &home, id, &item, now, rtt_ms);
                }
            };
        let chosen = |home: &Mutex<crate::home::Selector>| {
            home.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .chosen()
        };

        // Before the roam relay(2) is no better than the rest, and the node
        // settles into the slow cycle.
        for _ in 0..4 {
            round(&mut rotation, &mut sweep, 110);
        }
        assert_eq!(chosen(&home), Some(relay(1).estavelle_id));
        let before = now.get();

        // The roam: relay(2) is now much closer. Interfaces changed.
        rotation.network_changed();
        sweep.began(before);
        let mut rounds = 0;
        while chosen(&home) != Some(relay(2).estavelle_id) {
            rounds += 1;
            assert!(rounds <= 3 * crate::home::PROBE_ROUNDS, "never adopted");
            round(&mut rotation, &mut sweep, 10);
        }
        let took = now.get() - before;
        assert!(
            took < 5 * 60_000,
            "took {took} ms; the slow cycle alone needs ten minutes per candidate"
        );
        assert!(
            rounds >= karst_resurgence::consts::HYSTERESIS_SAMPLES,
            "adopted on fewer wins than §9.2 requires"
        );
    }

    /// **The whole of §9.2, driven a round at a time.** A relay four times
    /// faster is adopted, and not before the margin has been sustained.
    ///
    /// This is the daemon's own loop rather than the selector's: `home.rs`
    /// proves the rule and the rotation separately, and neither of them can see
    /// whether this file measures the same candidate on consecutive rounds. It
    /// did not have to — replacing the rotation with a fresh one each round
    /// leaves every unit test passing and makes every alternative permanently
    /// unadoptable, because a streak can never form.
    #[test]
    fn a_faster_relay_is_adopted_and_a_marginal_one_is_not() {
        for (challenger_rtt, adopted) in [(10, true), (85, false)] {
            let engine = engine(vec![relay(1), relay(2), relay(3)]);
            engine.set_home_estavelle(Some(relay(1).estavelle_id));
            let mut q = queues();
            let rtt = Mutex::new(crate::home::Probes::default());
            let home = Mutex::new(crate::home::Selector::new());
            let mut rotation = crate::home::Rotation::default();
            let (mut sweep, _sweep_counters) = sweep_tracker();
            let mut measured = Vec::new();

            let rounds = 2 * u64::from(crate::home::PROBE_ROUNDS + crate::home::REST_ROUNDS);
            for round in 0..rounds {
                let now = 1_000 * (round + 1);
                probe_relays(
                    &rtt,
                    &home,
                    &mut rotation,
                    &mut sweep,
                    &engine,
                    Some(&q.sender),
                    now,
                    seeds(),
                );
                while let Ok(item) = q.home.try_recv() {
                    answer(&rtt, &home, relay(1).estavelle_id, &item, now, 100);
                }
                while let Ok((id, item)) = q.on_demand.try_recv() {
                    measured.push(id);
                    // Only relay(2) is fast. The other candidate is no better
                    // than the incumbent, so it must not move anything.
                    let rtt_ms = if id == relay(2).estavelle_id {
                        challenger_rtt
                    } else {
                        110
                    };
                    answer(&rtt, &home, id, &item, now, rtt_ms);
                }
            }

            let chosen = home
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .chosen();
            if adopted {
                assert_eq!(
                    chosen,
                    Some(relay(2).estavelle_id),
                    "a relay {challenger_rtt} ms against 100 ms was never adopted"
                );
            } else {
                assert_eq!(
                    chosen,
                    Some(relay(1).estavelle_id),
                    "switched on {challenger_rtt} ms against 100 ms, which is inside §9.2's margin"
                );
            }
            // Each candidate's turn is a run of consecutive rounds, long
            // enough for a margin to be sustained — and every candidate gets
            // one. A rotation that did not carry across rounds would keep
            // returning the first candidate and starve the rest, while looking
            // busy; one that moved every round would leave every alternative
            // permanently unadoptable.
            let mut runs: Vec<(RelayId, usize)> = Vec::new();
            for id in &measured {
                match runs.last_mut() {
                    Some((last, n)) if last == id => *n += 1,
                    _ => runs.push((*id, 1)),
                }
            }
            assert!(
                runs.iter()
                    .all(|(_, n)| *n >= karst_resurgence::consts::HYSTERESIS_SAMPLES as usize),
                "a candidate was measured for too few consecutive rounds to sustain a \
                 margin: {runs:?}"
            );
            if !adopted {
                let took_a_turn: std::collections::BTreeSet<_> =
                    runs.iter().map(|(id, _)| *id).collect();
                assert_eq!(
                    took_a_turn.len(),
                    2,
                    "a candidate never had a turn: {} of 2",
                    took_a_turn.len()
                );
            }
        }
    }

    /// **The relay this node is leaving stays reachable.** Peers go on dialing
    /// it until the netmap reaches them, and in that window their packets are
    /// not late — they are delivered nowhere. So the move hands the old relay
    /// to the on-demand pool, which lets it go once nothing arrives there.
    #[test]
    fn a_move_keeps_the_old_relay_reachable_meanwhile() {
        let engine = engine(vec![relay(1), relay(2)]);
        engine.set_home_estavelle(Some(relay(1).estavelle_id));
        let mut q = queues();

        handover(&engine, &q.sender, &relay(1), &relay(2));

        assert_eq!(
            engine.home_estavelle(),
            Some(relay(2).estavelle_id),
            "routing was not told where this node now is"
        );
        assert!(
            matches!(q.on_demand.try_recv(), Ok((id, Relayed::Hold)) if id == relay(1).estavelle_id),
            "the relay every peer still believes this node is on was dropped at once"
        );
    }

    /// The engine's current configuration, so a test can change one field of it.
    fn engine_config(engine: &Engine) -> crate::config::Config {
        let estavelles = engine.estavelles();
        crate::config::Config {
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            metrics_listen: None,
            tracing_collector: None,
            route_offers: Vec::new(),
            exit_node_state_file: None,
            aven_forwarding: true,
            keys: Arc::new(karst_noise::handshake::StaticKeys::from_seed(&[0x11; 64])),
            listen: "0.0.0.0:0".parse().expect("addr"),
            port_mapping: false,
            interface: "karst0".to_owned(),
            network_mode: crate::config::NetworkMode::Tun,
            dns: crate::config::DnsSettings::default(),
            netmap_dns: crate::netmap::DNSConfig::default(),
            userspace_socks5_listen: None,
            userspace_publish: Vec::new(),
            nat64: None,
            addresses: vec!["100.64.0.1/16".parse().expect("address")],
            psk_epoch: 1,
            node_id: Vec::new(),
            estavelles,
            peers: Vec::new(),
            routes: crate::routing::AllowedIps::build(Vec::new()).expect("no conflicts"),
            zone_routes: crate::zone_route::ZoneRoutes::build(Vec::new()).expect("no conflicts"),
            skipped: Vec::new(),
            filter: crate::filter::PacketFilter::unrestricted(),
            ssh_filter: crate::filter::SshFilter::absent(),
            datapath_workers: 1,
            anchor_probe_enabled: false,
        }
    }
}

/// The Bedrock section of a status report — `bedrock-v1.md` §5.
///
/// `equivocation_detected` above zero is the one counter in this report that
/// means something is wrong with the *coordination server* rather than with the
/// network: a peer holds a different log at a sequence this node also holds, so
/// the server has served two histories. §5 keeps the session up deliberately,
/// which means nothing else in the report would look unusual — and is exactly
/// why this is named in prose rather than left as a number in the counter
/// block.
///
/// Omitted entirely when no head exchange has happened, so a deployment not
/// running Bedrock is not told about a mechanism it does not use.
fn write_bedrock(
    out: &mut String,
    stats: &crate::engine::Stats,
    bedrock: Option<&crate::bedrock::Log>,
) {
    use std::fmt::Write as _;

    if stats.bedrock_equivocation == 0 && stats.bedrock_head_agreed == 0 && bedrock.is_none() {
        return;
    }
    let _ = writeln!(out, "\n[bedrock]");
    // Chain depth and anchor age mirror the server's own
    // management.karst.bedrock.chain.depth/.anchor.age.seconds
    // (plans/phase-6/08-observability.md §5 W6 item 3), so a node-side
    // report and a server-side scrape describe the same chain from two
    // vantage points.
    if let Some(log) = bedrock {
        let _ = writeln!(out, "chain_depth = {}", log.verified_seq());
        match log.last_anchored_at() {
            Some(anchored_at) => {
                let now = i64::try_from(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs()),
                )
                .unwrap_or(0);
                let _ = writeln!(
                    out,
                    "anchor_age_seconds = {}",
                    now.saturating_sub(anchored_at)
                );
            }
            None => {
                let _ = writeln!(out, "anchor_age_seconds = \"never anchored\"");
            }
        }
    }
    let _ = writeln!(out, "peers_agreeing = {}", stats.bedrock_head_agreed);
    let _ = writeln!(
        out,
        "equivocation_detected = {}",
        stats.bedrock_equivocation
    );
    if stats.bedrock_equivocation > 0 {
        let _ = writeln!(
            out,
            "note = \"EQUIVOCATION: a peer holds a different Bedrock log at a \
             sequence this node also holds. The coordination server has served \
             two histories. Sessions are left up deliberately; investigate \
             before trusting any coverage decision.\""
        );
    }
}

#[cfg(test)]
mod rehome_tests;

#[cfg(test)]
mod readdress_tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::routing::InterfaceAddress;

    fn addr(s: &str, prefix_len: u8) -> InterfaceAddress {
        InterfaceAddress {
            addr: s.parse().expect("address"),
            prefix_len,
        }
    }

    #[test]
    fn an_unchanged_netmap_changes_no_addresses() {
        let same = [addr("100.73.0.2", 16), addr("fd00::2", 64)];
        assert_eq!(address_changes(&same, &same), (vec![], vec![]));
    }

    #[test]
    fn a_new_range_adds_the_new_address_and_drops_the_old_one() {
        let old = [addr("100.73.0.2", 16), addr("fd00::2", 64)];
        let new = [addr("10.16.0.2", 16), addr("fd00::2", 64)];
        assert_eq!(
            address_changes(&old, &new),
            (vec![addr("10.16.0.2", 16)], vec![addr("100.73.0.2", 16)])
        );
    }

    /// The kernel matches a removal on prefix length too, so the same host
    /// address on a wider network is a remove-and-add, not a no-op.
    #[test]
    fn a_wider_prefix_for_the_same_host_is_a_change() {
        let old = [addr("10.16.0.2", 16)];
        let new = [addr("10.16.0.2", 15)];
        assert_eq!(address_changes(&old, &new), (new.to_vec(), old.to_vec()));
    }

    #[test]
    fn a_userspace_device_follows_a_readdress_and_keeps_unrelated_addresses() {
        let stack = karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("stack");
        let device = NetworkDevice::Userspace(stack);
        let old = [addr("100.73.0.2", 16), addr("fd00::2", 64)];
        for a in &old {
            device.set_address(a.addr, a.prefix_len).expect("assign");
        }
        let new = [addr("10.16.0.2", 16), addr("fd00::2", 64)];

        assert!(reconcile_addresses(&device, &old, &new));
        assert!(!reconcile_addresses(&device, &new, &new));

        let NetworkDevice::Userspace(stack) = &device else {
            unreachable!("built as userspace above");
        };
        let mut have = stack.addresses();
        have.sort();
        let mut want: Vec<_> = new.iter().map(|a| (a.addr, a.prefix_len)).collect();
        want.sort();
        assert_eq!(have, want);
    }
}

#[cfg(test)]
mod discovery_status_tests {
    use super::{discovery_report, DiscoveryJson};

    #[test]
    fn no_reflector_is_said_outright() {
        let text = discovery_report(&DiscoveryJson::default());
        assert!(text.contains("reflectors = 0"), "{text}");
        assert!(text.contains("reflexive = []"), "{text}");
        assert!(text.contains("cannot learn its public address"), "{text}");
    }

    #[test]
    fn a_reflected_address_is_reported_without_the_warning() {
        let text = discovery_report(&DiscoveryJson {
            reflectors: 1,
            reflexive: vec!["198.51.100.4:51820".to_owned()],
        });
        assert!(text.contains("reflectors = 1"), "{text}");
        assert!(text.contains("\"198.51.100.4:51820\""), "{text}");
        assert!(!text.contains("reflexive_note"), "{text}");
    }
}
