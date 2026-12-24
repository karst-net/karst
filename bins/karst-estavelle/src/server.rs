// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The listener and the per-connection driver.
//!
//! This is the only module in the crate that touches a socket or a clock.
//! Everything it decides has already been decided somewhere testable: framing
//! in `karst-estavelle-proto`, admission in [`crate::roster`], forwarding and
//! queueing in [`crate::hub`]. What is left here is genuinely I/O — accept,
//! upgrade, hand bytes to the hub, write what the hub produces.
//!
//! # Waking the right sockets
//!
//! The hub is pull-based and holds the queues, so a connection task has to be
//! told when there is something to write for it. [`Hub::take_dirty`] names the
//! connections whose queues grew, and this module maps those to per-connection
//! [`Notify`] handles. The alternative — waking every task after every frame —
//! makes a relay's cost quadratic in its client count, which is the wrong
//! shape for the component whose whole job is to carry other people's traffic.
//!
//! # Locking
//!
//! One `std::sync::Mutex` around the hub and the waker table, never held
//! across an `await`. A frame's worth of work under it is a map lookup and a
//! `VecDeque` push; an async mutex would add a scheduling hop to buy fairness
//! nothing here needs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use karst_estavelle_proto::consts::{
    FRAME_HEADER, FRAME_PAYLOAD_MAX, HANDSHAKE_TIMEOUT_SECS, IDLE_TIMEOUT_SECS,
};
use karst_estavelle_proto::{frame::decode, Admitted, EstavelleHandshake, Frame, Reason, Roster};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Notify};

use crate::config::Config;
use crate::http;
use crate::hub::{ConnId, Hub};
use crate::reflect::Reflector;
use crate::roster::{FileRoster, Source as RosterSource};
use crate::sign::{Identity, PonorVerifier};
use crate::tls;

/// Bytes read per syscall.
const CHUNK: usize = 8192;

/// Largest the read buffer may grow to.
///
/// A whole frame is at most `FRAME_HEADER + FRAME_PAYLOAD_MAX`, and a read can
/// overshoot by one chunk. Anything beyond that means the peer is sending
/// faster than the decoder consumes, which for a protocol with no frame larger
/// than 4 KB means it is not speaking Ponor.
const READ_BUF_MAX: usize = FRAME_HEADER + FRAME_PAYLOAD_MAX + 2 * CHUNK;
/// How often the trusted roster file is polled for an atomic replacement.
const ROSTER_POLL: Duration = Duration::from_secs(5);

/// How often this relay probes a connection's RTT for ADR-0045 §4a's
/// demand-attribution histogram. Matches §7.5's own idle-keepalive cadence
/// (30s) rather than inventing a second one: that interval was already
/// chosen to be frequent enough to matter and infrequent enough not to, and
/// a continuously busy connection has no idle keepalive of its own for this
/// to ride along with, so it needs an interval regardless.
const RTT_PROBE_INTERVAL: Duration = Duration::from_secs(30);

// Asserted at compile time rather than in a test, so a future change to any of
// the three constants cannot produce a relay that stalls a valid peer.
const _: () = {
    // It has to hold the largest legal frame, or a peer sending one waits
    // forever for a decoder that will never see it whole.
    assert!(READ_BUF_MAX > FRAME_HEADER + FRAME_PAYLOAD_MAX);
    // And it must stay small, because it is per connection and allocated
    // before the peer has proved anything.
    assert!(READ_BUF_MAX < 64 * 1024);
    // An unauthenticated connection is worth less patience than an
    // authenticated one: it holds a slot and has proved nothing.
    assert!(HANDSHAKE_TIMEOUT_SECS < IDLE_TIMEOUT_SECS);
};

/// Shared mutable state. See the locking note above.
struct Shared {
    hub: Hub,
    wakers: HashMap<ConnId, Arc<Notify>>,
}

/// Everything a connection task needs.
///
/// Public so an integration test can build one and drive [`serve_on`]; its
/// fields stay private.
pub struct Ctx {
    shared: Mutex<Shared>,
    roster: RwLock<Arc<FileRoster>>,
    roster_updates: watch::Sender<u64>,
    /// `pub(crate)`: [`crate::quic`] needs it for the relay's own relay id in
    /// log lines and for mesh dialing, exactly as this module does.
    pub(crate) identity: Arc<Identity>,
    /// `pub(crate)`: [`crate::quic`] needs the same TLS configuration to
    /// derive its QUIC server config — ADR-0020. Never touched outside this
    /// crate.
    pub(crate) tls: Arc<rustls::ServerConfig>,
    started: Instant,
    /// Which region this relay serves — §8.
    region: String,
    next_conn: AtomicU64,
    /// `None` unless the operator configured one — `config::Reflect`.
    ///
    /// Its own lock rather than a field in [`Shared`]: the reflector is driven
    /// by a UDP task that runs at Resurgence's rate on every client at once, and the
    /// hub's lock is on the forwarding path. Sharing one would make a reflect
    /// datagram contend with every packet the relay carries, to protect two
    /// structures that never refer to each other.
    reflect: Option<Mutex<Reflector>>,
    usage_observer: RwLock<Option<crate::usage::Observer>>,
    /// Held for as long as a control channel is open: the control plane ends
    /// an identity's older session when a newer one starts.
    pub(crate) control_session: tokio::sync::Mutex<()>,
    /// Whether control has marked this relay retiring (ADR-0080, #684), as
    /// its last successful roster pull said: a replacement is moving its
    /// clients elsewhere and it will be stopped for good. See
    /// [`Ctx::set_retiring`].
    retiring: watch::Sender<bool>,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Connection counts, not the roster and not the identity.
        let (clients, mesh) = self
            .shared
            .lock()
            .map_or((0, 0), |g| (g.hub.local_clients(), g.hub.mesh_peers()));
        f.debug_struct("Ctx")
            .field("clients", &clients)
            .field("mesh_peers", &mesh)
            .finish_non_exhaustive()
    }
}

impl Ctx {
    /// Assemble the shared state a relay runs on.
    #[must_use]
    pub fn new(
        cfg: &Config,
        identity: Arc<Identity>,
        roster: Arc<FileRoster>,
        tls: Arc<rustls::ServerConfig>,
    ) -> Arc<Self> {
        let (roster_updates, _) = watch::channel(0);
        let (retiring, _) = watch::channel(false);
        Arc::new(Self {
            shared: Mutex::new(Shared {
                hub: Hub::new(cfg.hub()),
                wakers: HashMap::new(),
            }),
            roster: RwLock::new(roster),
            roster_updates,
            identity,
            tls,
            started: Instant::now(),
            region: cfg.region.clone(),
            next_conn: AtomicU64::new(1),
            reflect: cfg
                .reflect
                .as_ref()
                .map(|r| Mutex::new(Reflector::new(r.advertised()))),
            usage_observer: RwLock::new(None),
            control_session: tokio::sync::Mutex::new(()),
            retiring,
        })
    }

    /// Whether control has marked this relay retiring (ADR-0080, #684).
    #[must_use]
    pub fn is_retiring(&self) -> bool {
        *self.retiring.borrow()
    }

    /// Record whether control has marked this relay retiring, and say
    /// whether that changed. Only a successful roster pull calls this: a
    /// failed one, including the one that fails because this relay has
    /// just been deenrolled before being stopped, leaves the last answer in
    /// place.
    ///
    /// While retiring, the relay reports telemetry more often, so control
    /// sees its clients leave without waiting out a whole report interval,
    /// and an ordinary stop (`SIGTERM`) sends the retirement notice rather
    /// than `Restarting`: whatever stops it now is the orchestrator taking
    /// it away, and most drivers cannot send anything but `SIGTERM`.
    pub fn set_retiring(&self, retiring: bool) -> bool {
        self.retiring.send_if_modified(|current| {
            let changed = *current != retiring;
            *current = retiring;
            changed
        })
    }

    /// Changes to [`Ctx::is_retiring`], for a loop that waits on them.
    #[must_use]
    pub fn retiring_updates(&self) -> watch::Receiver<bool> {
        self.retiring.subscribe()
    }

    fn now_ms(&self) -> u64 {
        // Monotonic and unaffected by wall-clock adjustment, which matters
        // because the rate limiter reads it: a clock step backwards must not
        // mint tokens, and a step forwards must not hand out a year of them.
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Wake every connection whose queue grew, then clear the list.
    fn wake_dirty(&self) {
        let handles: Vec<Arc<Notify>> = {
            let mut g = match self.shared.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let ids = g.hub.take_dirty();
            ids.iter()
                .filter_map(|id| g.wakers.get(id).cloned())
                .collect()
        };
        for h in handles {
            h.notify_one();
        }
    }

    fn with_reflector<T>(&self, f: impl FnOnce(&mut Reflector) -> T) -> Option<T> {
        let lock = self.reflect.as_ref()?;
        let mut g = match lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Some(f(&mut g))
    }

    /// The `ReflectOffer` to send this client, if this relay has a reflector.
    ///
    /// Mints on the way out, so the key exists only for a connection that has
    /// actually reached this point — past TLS, past the upgrade, past the
    /// handshake.
    fn reflect_offer(&self, admitted: &Admitted) -> Option<Vec<u8>> {
        // Clients only. §7.7 offers nothing to a mesh peer: a relay does not
        // discover paths, and a key minted for one would be a credential with
        // no user.
        let Admitted::Client { node_id, .. } = admitted else {
            return None;
        };
        let now = self.now_ms();
        let key = self.with_reflector(|r| r.mint(*node_id, now))?;
        let key = match key {
            Ok(k) => k,
            Err(e) => {
                // Loud, and not fatal. A relay that cannot mint a reflect key
                // can still carry this node's traffic, which is the service it
                // exists for; refusing the connection would turn a degraded
                // reflector into an outage.
                eprintln!("karst-estavelle: {e}");
                return None;
            }
        };
        let endpoint = self.with_reflector(|r| r.wire_endpoint())?;
        Some(
            Frame::ReflectOffer {
                reflect_key: key,
                endpoint,
            }
            .to_vec(),
        )
    }

    /// A point-in-time view for the metrics endpoint.
    ///
    /// Takes the hub lock once and copies out, rather than holding it across a
    /// render: the lock is on the forwarding path, and a scrape must not make
    /// every client wait on string formatting.
    /// Whether a mesh peer serves this relay's region — §8.
    ///
    /// A peer absent from the roster cannot be admitted at all, so `false` here
    /// is a belt-and-braces answer rather than the load-bearing one.
    fn same_region(&self, estavelle_id: &crate::mesh::Id) -> bool {
        let roster = match self.roster.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        roster.mesh_region(estavelle_id) == Some(self.region.as_str())
    }

    /// `pub(crate)`: [`crate::telemetry`] needs the same point-in-time view
    /// the metrics endpoint renders, to report the same numbers rather than
    /// recomputing them a second way.
    pub(crate) fn snapshot(&self) -> crate::metrics::Snapshot {
        let (local_clients, mesh_peers, remote_clients, totals, rtt) = self.with_hub(|hub| {
            (
                hub.local_clients(),
                hub.mesh_peers(),
                hub.remote_clients(),
                hub.totals(),
                hub.rtt_histogram(),
            )
        });
        crate::metrics::Snapshot {
            local_clients,
            mesh_peers,
            remote_clients,
            totals,
            uptime_secs: self.started.elapsed().as_secs(),
            rtt,
        }
    }

    /// See [`Hub::collect_node_usage`].
    pub(crate) fn collect_node_usage(&self) {
        self.with_hub(Hub::collect_node_usage);
    }

    /// See [`Hub::drain_node_usage`].
    pub(crate) fn drain_node_usage(&self) -> Vec<karst_usage_report::NodeUsage> {
        let roster = self.roster();
        self.with_hub(|hub| hub.drain_node_usage(&roster))
    }

    fn with_hub<T>(&self, f: impl FnOnce(&mut Hub) -> T) -> T {
        let mut g = match self.shared.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&mut g.hub)
    }

    /// `pub(crate)`: [`crate::quic::dial_mesh`] looks up the same roster
    /// entry the TCP mesh dial does.
    pub(crate) fn roster(&self) -> Arc<FileRoster> {
        match self.roster.read() {
            Ok(roster) => Arc::clone(&roster),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Install a complete, already-validated roster and wake every connection.
    ///
    /// A reload is an admission boundary: existing clients removed from it (or
    /// moved to another aquifer) are closed, not grandfathered in.
    pub fn replace_roster(&self, roster: FileRoster) {
        match self.roster.write() {
            Ok(mut current) => *current = Arc::new(roster),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(roster),
        }
        self.roster_updates
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    fn remains_admitted(&self, admitted: &Admitted) -> bool {
        let roster = self.roster();
        match admitted {
            Admitted::Client { node_id, aquifer } => roster
                .client(node_id)
                .is_some_and(|entry| entry.aquifer == *aquifer),
            Admitted::Mesh { estavelle_id } => roster.mesh_peer(estavelle_id).is_some(),
        }
    }

    fn usage_observer(&self) -> Option<crate::usage::Observer> {
        self.usage_observer
            .read()
            .ok()
            .and_then(|current| current.clone())
    }

    /// Install or remove the opt-in local relay-credit gate under the hub lock.
    pub(crate) fn set_credit_gate(&self, gate: Option<Arc<dyn crate::hub::CreditGate>>) {
        let mut shared = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shared.hub.set_credit_gate(gate);
    }
}

/// Run the relay until the process is asked to stop.
///
/// # Errors
/// Anything that stops the listener from starting: a certificate that will not
/// load, a roster that will not parse, an address already in use.
#[allow(clippy::too_many_lines)]
pub async fn run(cfg: &Config) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let identity = Arc::new(Identity::load_or_create(&cfg.identity_key)?);
    let (roster_source, roster) = RosterSource::open(&cfg.roster)?;
    let roster = Arc::new(roster);
    let tls_config = tls::server_config(&cfg.tls_cert, &cfg.tls_key)?;

    let provider = tls::provider()?;
    if !tls::post_quantum_is_preferred(&provider) {
        // Offered-but-not-first is a real and weak configuration: the client
        // chooses, so one that prefers speed gets a classical exchange from a
        // relay whose operator believes it is post-quantum. Loud, not fatal.
        eprintln!(
            "karst-estavelle: warning: X25519MLKEM768 is offered but not preferred; \
             clients may negotiate a classical key exchange"
        );
    }

    let ctx = Ctx::new(cfg, identity, roster, tls_config);
    let cap_runtime = if let Some(usage) = cfg
        .usage
        .as_ref()
        .filter(|usage| usage.enforce_spending_caps)
    {
        let origin = usage.upload_url.as_deref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cap enforcement requires usage.upload_url",
            )
        })?;
        let grant_bytes = usage.cap_grant_bytes.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cap enforcement requires usage.cap_grant_bytes",
            )
        })?;
        let runtime =
            crate::credits::Runtime::start(origin, Arc::clone(&ctx.identity), grant_bytes)?;
        ctx.set_credit_gate(Some(runtime.controller()));
        Some(runtime)
    } else {
        None
    };
    let usage_runtime = if let Some(usage) = &cfg.usage {
        let runtime = crate::usage::Runtime::start(
            &usage.spool_dir,
            Arc::clone(&ctx.identity),
            usage.upload_url.clone(),
        )?;
        if let Ok(mut observer) = ctx.usage_observer.write() {
            *observer = Some(runtime.observer());
        }
        Some(runtime)
    } else {
        None
    };
    let audit_runtime = cfg
        .traffic_audit
        .as_ref()
        .map(|audit| {
            crate::traffic_audit::Runtime::start(audit, cfg.telemetry.as_ref(), Arc::clone(&ctx))
        })
        .transpose()?;
    tokio::spawn(roster_loop(roster_source, Arc::clone(&ctx)));

    if let Some(r) = &cfg.reflect {
        // Bound before the TCP listener, and fatal if it fails. A relay
        // configured with a reflector that silently is not running hands every
        // client a `ReflectOffer` naming an address nothing answers, and the
        // symptom is nodes that never leave the relay — which looks exactly
        // like having no reflector configured at all.
        let socket = UdpSocket::bind(r.listen).await?;
        eprintln!(
            "karst-estavelle: reflector on {} (advertising {})",
            socket.local_addr()?,
            r.advertised()
        );
        tokio::spawn(reflect_loop(socket, Arc::clone(&ctx)));
    }

    if let Some(m) = &cfg.metrics {
        // Bound before the client listener and fatal on failure, for the same
        // reason the reflector is: a relay whose metrics endpoint silently is
        // not running looks, to whatever is scraping it, exactly like a relay
        // that has stopped.
        let listener = TcpListener::bind(m.listen).await?;
        eprintln!("karst-estavelle: metrics on {}", listener.local_addr()?);
        tokio::spawn(metrics_loop(listener, Arc::clone(&ctx)));
    }

    if let Some(mesh) = &cfg.mesh {
        // A trust anchor that cannot be read is a relay that will never mesh,
        // and finding that out at the first dial rather than at startup means
        // finding it out from a log line nobody is reading.
        let client_tls = crate::tls::client_config(&mesh.ca)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        // Built unconditionally alongside it, for the same reason: a roster
        // reload can turn a TCP mesh peer into a QUIC one without a restart,
        // and finding out then that the QUIC client config never came up
        // would be the same silent-failure shape ADR-0020 exists to avoid.
        let quic_tls = crate::quic::client_config(&client_tls)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let dialer = crate::mesh::Dialer::new(ctx.identity.estavelle_id(), cfg.region.clone());
        eprintln!("karst-estavelle: mesh dialing enabled");
        tokio::spawn(mesh_loop(Arc::clone(&ctx), client_tls, quic_tls, dialer));
    }

    // Bound before the TCP listener and spawned rather than awaited, for the
    // same reason the reflector and metrics listeners are bound first: a
    // relay whose QUIC listener silently is not running looks, to a node
    // configured to prefer QUIC, exactly like a relay with no QUIC support at
    // all — indistinguishable from ADR-0020's opt-in default until a node
    // actually tries.
    if let Some(t) = &cfg.telemetry {
        // ADR-0078: the channel path is used exclusively once both pins are
        // configured -- not alongside the legacy POST, which would report
        // the same tick's data twice under two different trust models. An
        // existing `[telemetry]` section with no pins keeps today's HTTPS
        // behavior unchanged, so an upgrade with no config change is a
        // no-op until an operator opts in.
        match crate::channel_report::pins_from_config(t) {
            Ok(Some(pins)) => {
                eprintln!(
                    "karst-estavelle: reporting telemetry over the control channel at {} every {}s",
                    t.control_url, t.interval_secs
                );
                tokio::spawn(crate::channel_report::channel_report_loop(
                    t.clone(),
                    pins,
                    Arc::clone(&ctx),
                ));
            }
            Ok(None) => {
                eprintln!(
                    "karst-estavelle: reporting telemetry to {} every {}s",
                    t.control_url, t.interval_secs
                );
                tokio::spawn(crate::telemetry::telemetry_loop(
                    t.clone(),
                    Arc::clone(&ctx),
                ));
            }
            Err(e) => {
                eprintln!("karst-estavelle: telemetry: {e}; not reporting telemetry this run");
            }
        }
    }

    if let Some(rp) = &cfg.roster_pull {
        eprintln!(
            "karst-estavelle: pulling its own roster from {} every {}s",
            rp.control_url, rp.interval_secs
        );
        tokio::spawn(crate::roster_pull::roster_pull_loop(
            rp.clone(),
            Arc::clone(&ctx),
            cfg.roster.clone(),
        ));
    }

    if cfg.quic {
        let quic_server = crate::quic::server_config(&ctx.tls)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let endpoint = crate::quic::bind(cfg.listen, quic_server)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        tokio::spawn(crate::quic::serve_on(endpoint, Arc::clone(&ctx)));
    }

    let listener = TcpListener::bind(cfg.listen).await?;
    let result = serve_on(listener, Arc::clone(&ctx)).await;
    if let Some(runtime) = cap_runtime {
        ctx.set_credit_gate(None);
        runtime.finish().await?;
    }
    if let Some(runtime) = usage_runtime {
        if let Ok(mut observer) = ctx.usage_observer.write() {
            *observer = None;
        }
        runtime.finish().await?;
    }
    if let Some(runtime) = audit_runtime {
        runtime.finish().await?;
    }
    result
}

/// Serve `GET /metrics` until the process ends.
///
/// **One request per connection, and a short read timeout.** This is an
/// unauthenticated listener: a client that connects and says nothing must cost
/// a socket for seconds rather than for ever, or a handful of them is a denial
/// of service against the operator's visibility at the moment they need it
/// most. Nothing here touches the roster or the identity, and a failure is
/// logged and dropped rather than propagated — metrics going away must never
/// take the relay with them.
pub async fn metrics_loop(listener: TcpListener, ctx: Arc<Ctx>) {
    loop {
        let Ok((mut stream, _peer)) = listener.accept().await else {
            continue;
        };
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let read = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::io::AsyncReadExt::read(&mut stream, &mut buf),
            )
            .await;
            let n = match read {
                Ok(Ok(n)) if n > 0 => n,
                _ => return,
            };
            let request = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
            let line = request.lines().next().unwrap_or_default();
            let body = if crate::metrics::wants_metrics(line) {
                crate::metrics::http_response(&crate::metrics::render(&ctx.snapshot()))
            } else {
                crate::metrics::http_not_found()
            };
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, body.as_bytes()).await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        });
    }
}

/// Keep admission current without making a relay restart an availability
/// dependency. Invalid replacements never become active; a missing refresh
/// eventually does, by replacing the roster with one that admits nobody.
async fn roster_loop(source: RosterSource, ctx: Arc<Ctx>) {
    roster_loop_with_timing(source, ctx, crate::roster::MAX_AGE, ROSTER_POLL).await;
}

// Keep test timing out of configuration and environment variables: production
// always uses the 90-second lease and five-second poll above.
async fn roster_loop_with_timing(
    mut source: RosterSource,
    ctx: Arc<Ctx>,
    max_age: Duration,
    poll_interval: Duration,
) {
    let mut poll = tokio::time::interval(poll_interval);
    // `Burst`, the default, answers a stall with back-to-back reloads until
    // the schedule catches up. That is no use to a lease measured from the
    // last valid parse, and on a single-threaded runtime it starves every
    // other task while it lasts (#737).
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    poll.tick().await; // interval's first tick is immediate; do not reload twice at start.
    let mut failed_closed = false;
    loop {
        poll.tick().await;
        match source.reload() {
            Ok(Some(roster)) => {
                ctx.replace_roster(roster);
                failed_closed = false;
                eprintln!("karst-estavelle: roster reloaded");
            }
            Ok(None) => {}
            Err(err) => eprintln!("karst-estavelle: roster reload failed: {err}"),
        }
        if source.expired_after(max_age) && !failed_closed {
            eprintln!(
                "karst-estavelle: roster lease expired; admitting nobody until a valid reload"
            );
            ctx.replace_roster(FileRoster::empty());
            failed_closed = true;
        }
    }
}

/// Answer `Reflect` datagrams — `resurgence-v1.md` §7.6.
///
/// Every decision is [`Reflector::handle`]'s; this is the socket around it.
/// The buffer is one Resurgence datagram wide, so an over-long datagram is truncated
/// by the kernel and fails to parse rather than being read into memory this
/// task sized from an attacker's send.
pub async fn reflect_loop(socket: UdpSocket, ctx: Arc<Ctx>) {
    let mut buf = [0u8; karst_resurgence::consts::DATAGRAM_MAX];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            // A UDP receive error is per-datagram — ICMP unreachable from an
            // earlier send, most often. Continuing is right; returning would
            // end the reflector for every client because one of them went
            // away.
            continue;
        };
        let Some(datagram) = buf.get(..n) else {
            continue;
        };
        let now = ctx.now_ms();
        let Some(Ok(reply)) = ctx.with_reflector(|r| r.handle(datagram, from, now)) else {
            // §10: every failure is a silent drop, with no log line at default
            // verbosity. This runs on an unfiltered UDP port, where a line per
            // dropped datagram is a disk-filling primitive available to anyone
            // who can reach it.
            continue;
        };
        let _ = socket.send_to(&reply, from).await;
    }
}

/// Serve on an already-bound listener.
///
/// Split out from [`run`] so a test can bind port zero and learn which port it
/// got. A relay that can only be exercised on :443 is a relay whose accept
/// loop is never tested.
///
/// # Errors
/// If the listener cannot report its own address. A failed `accept` is logged
/// and skipped rather than returned: it is one client's problem, and exiting
/// would turn a transient descriptor shortage into an outage.
pub async fn serve_on(
    listener: TcpListener,
    ctx: Arc<Ctx>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    serve_until(listener, ctx, shutdown_signal()).await
}

/// Resolves when the process is asked to stop: Ctrl-C everywhere, and SIGTERM
/// on Unix.
///
/// **SIGTERM is the one that matters in production.** It is what `systemctl
/// stop`, a container runtime and an orchestrator send; Ctrl-C is what a person
/// at a terminal sends. A relay that drained only on the second would drop its
/// clients onto the dead-relay path on every planned stop (`ponor-v1.md` §7.6).
///
/// **The handlers are registered when this is called, not when the returned
/// future is first polled**, so a caller that creates it before accepting
/// anything can never miss a signal that arrives in between — and a test can
/// signal its own process without racing the registration.
///
/// What the shutdown tells clients (`ponor-v1.md` §7.6) depends on how it was
/// asked for. `SIGUSR2` always means the relay is retiring and not coming
/// back: it is what an orchestrator destroying this instance sends (ADR-0080,
/// #685). `SIGINT`/`SIGTERM` mean a restart, unless
/// `KARST_ESTAVELLE_SHUTDOWN_NOTICE=retire` says this deployment's
/// terminations are permanent.
pub fn shutdown_signal() -> impl std::future::Future<Output = ShutdownNotice> + Send {
    let default = ShutdownNotice::from_env(std::env::var(SHUTDOWN_NOTICE_ENV).ok().as_deref());
    #[cfg(unix)]
    let signals = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
            signal(SignalKind::user_defined2()),
        )
    };
    async move {
        #[cfg(unix)]
        if let (Ok(mut interrupt), Ok(mut terminate), Ok(mut retire)) = signals {
            return tokio::select! {
                _ = interrupt.recv() => default,
                _ = terminate.recv() => default,
                _ = retire.recv() => ShutdownNotice::Retire,
            };
        }
        // Not Unix, or the handlers could not be installed: fall back to the
        // portable one rather than run with no way to stop gracefully.
        let _ = tokio::signal::ctrl_c().await;
        default
    }
}

/// The environment variable that makes an ordinary stop a retirement.
pub const SHUTDOWN_NOTICE_ENV: &str = "KARST_ESTAVELLE_SHUTDOWN_NOTICE";

/// What a stopping relay tells its clients — `ponor-v1.md` §7.6.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShutdownNotice {
    /// Coming back: wait, then reconnect here.
    #[default]
    Restart,
    /// Not coming back (ADR-0080): move to another relay now.
    Retire,
}

impl ShutdownNotice {
    /// [`SHUTDOWN_NOTICE_ENV`]'s value: `retire` makes a stop a retirement;
    /// anything else, or nothing, keeps today's restart.
    #[must_use]
    pub fn from_env(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("retire") => Self::Retire,
            _ => Self::Restart,
        }
    }
}

/// A shutdown future that resolves to `()` asks for a restart, as every
/// shutdown did before retirement existed.
impl From<()> for ShutdownNotice {
    fn from((): ()) -> Self {
        Self::Restart
    }
}

/// Serve on an already-bound listener until `shutdown` resolves, then tell every
/// client the relay is going away (`ponor-v1.md` §7.6) before returning.
///
/// Split out from [`serve_on`] so the drain can be exercised without sending
/// the test process a signal.
///
/// # Errors
/// As [`serve_on`].
pub async fn serve_until(
    listener: TcpListener,
    ctx: Arc<Ctx>,
    shutdown: impl std::future::Future<Output = impl Into<ShutdownNotice>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    eprintln!(
        "karst-estavelle: listening on {} (estavelle_id {})",
        listener.local_addr()?,
        hex(&ctx.identity.estavelle_id())
    );
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    // A failed accept is one client's problem, not the
                    // relay's. Exiting here would turn a transient descriptor
                    // shortage into an outage.
                    Err(e) => { eprintln!("karst-estavelle: accept: {e}"); continue }
                };
                let ctx = Arc::clone(&ctx);
                // **Boxed.** `serve` runs the TLS handshake, the Ponor
                // handshake and then the connection loop, and an async fn's
                // future holds every local that lives across an await — so this
                // one is the sum of all three. It was close enough to a thread
                // stack's limit that doubling the frame cap for ML-DSA-87
                // (ADR-0015) overflowed it. Boxing moves the state machine to
                // the heap, where growing it is a bounded cost rather than a
                // cliff. FINDINGS 58.
                tokio::spawn(Box::pin(async move { serve(stream, peer, ctx).await }));
            }
            notice = &mut shutdown => {
                match ctx.shutdown_notice(notice.into()) {
                    ShutdownNotice::Restart => {
                        eprintln!("karst-estavelle: shutting down");
                        ctx.announce_restart().await;
                    }
                    ShutdownNotice::Retire => {
                        eprintln!("karst-estavelle: retiring; shutting down for good");
                        ctx.announce_retirement().await;
                    }
                }
                return Ok(());
            }
        }
    }
}

impl Ctx {
    /// What to tell clients on a shutdown asked for as `asked`: a restart
    /// becomes a retirement once control has marked this relay retiring
    /// (ADR-0080, #684), since what stops a retiring relay is the
    /// orchestrator removing it, not a restart.
    #[must_use]
    pub fn shutdown_notice(&self, asked: ShutdownNotice) -> ShutdownNotice {
        if asked == ShutdownNotice::Restart && self.is_retiring() {
            eprintln!(
                "karst-estavelle: control marked this relay retiring, so this stop is a retirement"
            );
            return ShutdownNotice::Retire;
        }
        asked
    }
}

/// What a draining relay asks its clients to do — `ponor-v1.md` §7.6.
///
/// The delay is a floor: clients add their own jitter on top, which is what
/// spreads the reconnects. `try_for` bounds how long they keep retrying, so a
/// relay that is not coming back is eventually given up on by the abandon path
/// rather than waited on for ever.
const RESTART_RECONNECT_IN_MS: u32 = 2_000;
const RESTART_TRY_FOR_MS: u32 = 60_000;
/// The longest a draining relay waits for its clients to be told and closed.
///
/// An upper bound, not a delay: the wait ends as soon as every directly
/// connected client has been sent the notice and closed, which on a healthy
/// link is milliseconds. The bound is for the client that is not reading — a
/// stalled peer must not hold a shutdown open — and is long enough that a slow
/// link still gets the notice out instead of seeing a bare close, which a
/// client can only read as a dead relay.
const RESTART_FLUSH_MAX: Duration = Duration::from_secs(3);
const RESTART_FLUSH_POLL: Duration = Duration::from_millis(25);

impl Ctx {
    /// Send `Restarting` to every client, then wait until they have been told
    /// and closed, or [`RESTART_FLUSH_MAX`] passes.
    ///
    /// What a graceful shutdown does first; public so a test can drive it
    /// without sending the process a signal.
    pub async fn announce_restart(&self) {
        self.announce(RESTART_RECONNECT_IN_MS, RESTART_TRY_FOR_MS)
            .await;
    }

    /// Send `Restarting(0, 0)` — §7.6's retirement notice, ADR-0080 — to
    /// every client, then wait as [`Self::announce_restart`] does: clients
    /// move to another relay at once instead of waiting for this one.
    pub async fn announce_retirement(&self) {
        self.announce(0, 0).await;
    }

    async fn announce(&self, reconnect_in_ms: u32, try_for_ms: u32) {
        let told = self.with_hub(|hub| hub.begin_restart(reconnect_in_ms, try_for_ms));
        self.wake_dirty();
        if told == 0 {
            return;
        }
        eprintln!("karst-estavelle: told {told} clients to reconnect elsewhere");
        let deadline = tokio::time::Instant::now() + RESTART_FLUSH_MAX;
        while self.local_clients() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(RESTART_FLUSH_POLL).await;
        }
    }

    /// Clients connected directly to this relay.
    #[must_use]
    pub fn local_clients(&self) -> usize {
        self.with_hub(|hub| hub.local_clients())
    }
}

async fn serve(stream: TcpStream, peer: SocketAddr, ctx: Arc<Ctx>) {
    // One deadline over TLS, the HTTP upgrade and the Ponor handshake
    // together. §7.1 bounds only the last of the three, but a connection slot
    // is the scarce resource and a peer that stalls in the first two consumes
    // one just as effectively.
    let deadline = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let Ok(Some((tls_stream, buf, admitted))) =
        tokio::time::timeout(deadline, establish(stream, &ctx)).await
    else {
        // Either the peer stalled or it was refused. Both close silently.
        return;
    };
    after_established(tls_stream, buf, admitted, peer, ctx).await;
}

/// What every transport does once its own handshake has produced an
/// [`Admitted`] connection — ADR-0020's shared tail, called by both `serve`
/// (TCP) and [`crate::quic::serve`].
pub(crate) async fn after_established<S: Stream>(
    mut stream: S,
    buf: Vec<u8>,
    admitted: Admitted,
    peer: SocketAddr,
    ctx: Arc<Ctx>,
) {
    // §8's regional boundary, on the accepting side. Guarding only the dialer
    // would leave it holding on one side of every pair: an operator who put a
    // foreign relay in the list would simply be meshed *by* it instead.
    if let Admitted::Mesh { estavelle_id } = &admitted {
        if !ctx.same_region(estavelle_id) {
            eprintln!("karst-estavelle: refused a mesh peer from another region");
            return;
        }
    }
    // §7.7: after `RelayAuth`, before any `RecvPacket`. Sent here rather than
    // through the hub's queue because the ordering is the security argument —
    // the client has verified `sig_relay` by now, so the key it is about to
    // receive comes from the ML-DSA-65 identity the netmap pinned.
    if let Some(offer) = ctx.reflect_offer(&admitted) {
        if stream.write_all(&offer).await.is_err() {
            return;
        }
    }
    drive(stream, buf, admitted, peer, ctx).await;
}

type Tls = tokio_rustls::server::TlsStream<TcpStream>;

/// What the post-handshake loop needs of a stream.
///
/// **Generic so an outbound mesh connection can use it.** `serve` accepts a
/// TLS *server* stream; a relay dialing a mesh peer holds a TLS *client*
/// stream, and everything after the handshake — framing, the hub, the write
/// queue — is identical. Duplicating the loop for the second type would give
/// the mesh path its own copy of the queue draining and the close handling,
/// free to drift from the one every client uses.
pub trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}

/// TLS, the HTTP upgrade, and the Ponor handshake.
///
/// Returns the stream, whatever bytes arrived after the handshake, and who was
/// admitted. Every failure is a silent close: §10 requires handshake
/// rejections to be uniform, because distinguishing "not in the roster" from
/// "bad signature" hands an unauthenticated caller a membership oracle.
async fn establish(stream: TcpStream, ctx: &Arc<Ctx>) -> Option<(Tls, Vec<u8>, Admitted)> {
    // Nagle off: the datapath sends small frames that are latency-sensitive,
    // and a relayed handshake that waits 40ms for a coalescing partner is a
    // connection that looks broken.
    let _ = stream.set_nodelay(true);

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&ctx.tls));
    let mut tls = acceptor.accept(stream).await.ok()?;

    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK);

    // ── HTTP upgrade — §4.1 ────────────────────────────────────────────────
    let head_len = loop {
        match http::parse(&buf) {
            Ok(Some(up)) => break up.head_len,
            Ok(None) => {
                if !read_more(&mut tls, &mut buf).await {
                    return None;
                }
            }
            Err(reject) => {
                // A rejected *upgrade* does get a reason, unlike a rejected
                // handshake: this is a scanner or a misconfigured proxy, not
                // an attempt to authenticate, so there is no membership to
                // leak and a 404 saves somebody an afternoon.
                let _ = tls.write_all(reject.response().as_bytes()).await;
                let _ = tls.flush().await;
                return None;
            }
        }
    };
    tls.write_all(http::accepted().as_bytes()).await.ok()?;
    // Bytes beyond the head are already Ponor framing.
    buf.drain(..head_len);

    establish_ponor(tls, ctx, buf).await
}

/// The Ponor handshake — §7.1. Transport-agnostic: `EstavelleHandshake` only
/// reads and writes bytes, so this runs identically after TCP's HTTP upgrade
/// and after QUIC's ALPN negotiation ([`crate::quic::establish`]).
///
/// `buf` carries whatever bytes arrived after the transport's own
/// negotiation — already-Ponor framing that must not be discarded, exactly
/// as `establish`'s HTTP-upgrade tail is not discarded.
///
/// Returns the stream, whatever bytes arrived after the handshake, and who
/// was admitted. Every failure is a silent close — §10 requires handshake
/// rejections to be uniform, because distinguishing "not in the roster" from
/// "bad signature" hands an unauthenticated caller a membership oracle.
pub(crate) async fn establish_ponor<S: Stream>(
    mut stream: S,
    ctx: &Arc<Ctx>,
    mut buf: Vec<u8>,
) -> Option<(S, Vec<u8>, Admitted)> {
    let mut relay_random = [0u8; 32];
    getrandom::fill(&mut relay_random).ok()?;
    let mut hs = EstavelleHandshake::new(ctx.identity.estavelle_id(), relay_random);

    // The relay speaks first, so the peer signs over a value it has not yet
    // seen and a captured ClientAuth is useless on any other connection.
    stream.write_all(&hs.hello().to_vec()).await.ok()?;

    loop {
        let outcome = match decode(&buf) {
            Ok(Some((frame, used))) => {
                let roster = ctx.roster();
                let r = hs.on_client_auth(&frame, &*roster, &PonorVerifier, &*ctx.identity);
                Some((r, used))
            }
            Ok(None) => None,
            Err(_) => return None,
        };
        match outcome {
            Some((Ok((admitted, reply)), used)) => {
                buf.drain(..used);
                stream.write_all(&reply).await.ok()?;
                return Some((stream, buf, admitted));
            }
            // Uniform: no Close frame, no reason, no distinction.
            Some((Err(_), _)) => return None,
            None => {
                if !read_more(&mut stream, &mut buf).await {
                    return None;
                }
            }
        }
    }
}

/// The longest a connection this relay closed is held open, read and
/// discarded, waiting for the client to close its side (#707).
///
/// Closing a TCP socket with unread data in its receive buffer makes the
/// kernel answer with a reset instead of an orderly close, and on Linux that
/// reset also throws away whatever this side had written but not yet sent.
/// When a busy client's answers have backed up, that unsent tail holds the
/// last frames this relay wrote: a `Restarting` notice (`ponor-v1.md` §7.6),
/// a retirement, or a `Close` reason. A busy client is still sending when the
/// relay closes, so without this it could lose the notice and treat a planned
/// restart as a dead relay. A client that has read the close closes its own
/// side at once, which ends the wait early. QUIC needs none of this: its
/// `poll_shutdown` already waits for the peer to acknowledge the finish.
///
/// Short enough that a client which never closes cannot hold a restart's
/// drain (`RESTART_FLUSH_MAX`) to its bound, long enough for one that is
/// reading to take the frames before the socket goes.
const CLOSE_LINGER_MAX: Duration = Duration::from_secs(1);

/// Read and discard until the client closes, fails, or [`CLOSE_LINGER_MAX`]
/// passes. The connection still counts as connected meanwhile, so a restart's
/// drain waits for it before the process exits and closes it hard.
async fn linger(tls: &mut impl Stream) {
    let mut discard = vec![0u8; CHUNK];
    let _ = tokio::time::timeout(CLOSE_LINGER_MAX, async {
        while let Ok(n) = tls.read(&mut discard).await {
            if n == 0 {
                return;
            }
        }
    })
    .await;
}

/// The steady state: read frames, hand them to the hub, write what it queues.
pub(crate) async fn drive(
    mut tls: impl Stream,
    mut buf: Vec<u8>,
    admitted: Admitted,
    peer: SocketAddr,
    ctx: Arc<Ctx>,
) {
    let id = ConnId(ctx.next_conn.fetch_add(1, Ordering::Relaxed));
    let notify = Arc::new(Notify::new());

    let replaced = {
        let roster = ctx.roster();
        let mut g = match ctx.shared.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.wakers.insert(id, Arc::clone(&notify));
        g.hub
            .admit_attributed(id, admitted.clone(), &roster, ctx.now_ms())
    };
    // §7.6: newest wins. The old connection is told why and drains.
    if let Some(old) = replaced {
        ctx.with_hub(|hub| hub.begin_close(old, Some(Reason::Replaced)));
    }
    ctx.wake_dirty();

    // `buf` may already hold a complete frame: a peer that sent its first
    // Ponor frame in the same segment as its handshake (`http.rs` names this
    // case explicitly for the TCP upgrade) or — over QUIC — in the same read
    // as `RelayAuth`, hands it here as leftover bytes rather than losing it.
    // The loop below only consumes `buf` after a *subsequent* read arrives,
    // so without processing it once up front, a frame that arrived this way
    // sits unconsumed until something else happens to be sent on the same
    // connection — which, on a fresh mesh link with nothing queued yet in
    // either direction, can be indefinitely.
    // Whether this relay chose to end the connection (a restart or retirement
    // notice, a replacement, a revocation), as opposed to the client leaving.
    let mut closed_here = false;
    if consume(&mut buf, id, &admitted, &ctx) {
        ctx.wake_dirty();

        let idle = Duration::from_secs(IDLE_TIMEOUT_SECS);
        let mut roster_updates = ctx.roster_updates.subscribe();
        let mut deadline = tokio::time::Instant::now() + idle;
        // §4a's own timer, independent of `deadline`: a continuously busy
        // connection resets `deadline` on every read and would otherwise
        // never reach this bound at all, and the RTT this exists to measure
        // is the one busy clients actually have.
        let mut next_probe = tokio::time::Instant::now() + RTT_PROBE_INTERVAL;
        // **On the heap, not the stack.** This buffer lives across every
        // `.await` in the loop below, so a stack array would sit inside this
        // function's future — and these futures nest, so the cost compounds.
        // Doubling FRAME_PAYLOAD_MAX for ML-DSA-87 (ADR-0015) was enough to
        // overflow a test thread's stack, which is how close to the edge the
        // stack version was. One allocation per connection buys the margin
        // back. FINDINGS 58.
        let mut chunk = vec![0u8; CHUNK];

        loop {
            // Write first, so a frame queued by another task on the previous
            // iteration is not held until this connection happens to read.
            if !flush(&mut tls, id, &ctx).await {
                break;
            }
            let closing = ctx.with_hub(|hub| (hub.close_reason(id), hub.pending(id)));
            if closing.0.is_some() && closing.1 == 0 {
                closed_here = true;
                break;
            }

            tokio::select! {
                read = tls.read(&mut chunk) => {
                    let Ok(n) = read else { break };
                    if n == 0 {
                        break; // orderly close
                    }
                    let Some(bytes) = chunk.get(..n) else { break };
                    buf.extend_from_slice(bytes);
                    if buf.len() > READ_BUF_MAX {
                        break; // not speaking Ponor
                    }
                    deadline = tokio::time::Instant::now() + idle;
                    if !consume(&mut buf, id, &admitted, &ctx) {
                        break;
                    }
                    ctx.wake_dirty();
                }
                () = notify.notified() => {}
                changed = roster_updates.changed() => {
                    if changed.is_err() || !ctx.remains_admitted(&admitted) {
                        // A known member learning that it was revoked is allowed
                        // this reason; §10's uniform silence is only for the
                        // unauthenticated handshake.
                        ctx.with_hub(|hub| hub.begin_close(id, Some(Reason::NotAdmitted)));
                        ctx.wake_dirty();
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    // §7.5: three missed keepalives.
                    break;
                }
                () = tokio::time::sleep_until(next_probe) => {
                    next_probe = tokio::time::Instant::now() + RTT_PROBE_INTERVAL;
                    // A no-op for a mesh connection, and for a client that
                    // already has one outstanding — `Hub::probe_rtt` decides
                    // both, so this call site does not have to know either.
                    if ctx.with_hub(|hub| hub.probe_rtt(id, ctx.now_ms())) {
                        ctx.wake_dirty();
                    }
                }
            }
        }
    }

    // Best effort: a peer that is already gone cannot be told anything.
    let _ = tls.shutdown().await;
    if closed_here {
        linger(&mut tls).await;
    }

    let released = {
        let mut g = match ctx.shared.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.wakers.remove(&id);
        // Emits the mesh gossip that retracts this node's presence — and only
        // if this connection still owns the id, so a replaced connection
        // closing later does not evict its successor.
        g.hub.disconnect(id)
    };
    // §7.7: the key's lifetime is the connection.
    //
    // Gated on what `disconnect` actually released, for the same reason it
    // gates its own gossip: a replaced connection closing later must not
    // retire its *successor's* key. `mint` keys by node, so the successor
    // overwrote this entry when it connected — releasing unconditionally would
    // take a live key away from a node that is still connected, and nothing
    // would report it but a node that quietly stopped getting reflections.
    if let Some(node_id) = released {
        ctx.with_reflector(|r| r.release(&node_id));
    }
    ctx.wake_dirty();
    let _ = peer;
}

/// Decode and dispatch every whole frame in `buf`.
///
/// Returns whether the connection may continue.
fn consume(buf: &mut Vec<u8>, id: ConnId, admitted: &Admitted, ctx: &Arc<Ctx>) -> bool {
    loop {
        if !ctx.remains_admitted(admitted) {
            return false;
        }
        let now = ctx.now_ms();
        let step = match decode(buf) {
            Ok(Some((frame, used))) => {
                let mut g = match ctx.shared.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                let roster = ctx.roster();
                Some((g.hub.on_frame_attributed(id, &frame, &roster, now), used))
            }
            Ok(None) => None,
            // §10: a malformed frame means tampering or a bug on an ordered,
            // authenticated transport. There is no recovery that does not
            // weaken the connection.
            Err(_) => return false,
        };
        match step {
            Some((result, used)) => {
                buf.drain(..used);
                if result.is_err() {
                    return false;
                }
            }
            None => return true,
        }
    }
}

/// Write everything the hub has queued for this connection.
async fn flush(tls: &mut impl Stream, id: ConnId, ctx: &Arc<Ctx>) -> bool {
    loop {
        let next = ctx.with_hub(|hub| hub.take_outbound_attributed(id));
        let Some(outbound) = next else { return true };
        match outbound.write_to(tls).await {
            Ok(Some(delivery)) => {
                if let Some(observer) = ctx.usage_observer() {
                    let completed_us = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |duration| {
                            duration.as_micros().try_into().unwrap_or(u64::MAX)
                        });
                    observer.record(completed_us, delivery);
                }
            }
            Ok(None) => {}
            Err(_) => return false,
        }
    }
}

/// Read one chunk onto the tail of `buf`.
///
/// Straight into `buf`'s own spare capacity rather than through a stack array:
/// that keeps 8 KB out of this function's future — see the comment on the
/// connection loop's buffer — and removes a copy from the read path at the same
/// time.
async fn read_more(tls: &mut impl Stream, buf: &mut Vec<u8>) -> bool {
    let start = buf.len();
    buf.resize(start.saturating_add(CHUNK), 0);
    let Some(tail) = buf.get_mut(start..) else {
        buf.truncate(start);
        return false;
    };
    match tls.read(tail).await {
        Ok(0) | Err(_) => {
            buf.truncate(start);
            false
        }
        Ok(n) => {
            buf.truncate(start.saturating_add(n));
            buf.len() <= READ_BUF_MAX
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The HTTP upgrade a dialing relay sends — §4.1, the same request a node
/// sends, because a mesh connection is an ordinary Ponor connection.
const MESH_UPGRADE: &str = "GET /ponor HTTP/1.1\r\n\
     Host: relay\r\n\
     Connection: Upgrade\r\n\
     Upgrade: ponor\r\n\
     Ponor-Version: 1\r\n\r\n";

/// Dial the mesh peers this relay is responsible for — §8.
///
/// **Only one side of a pair dials**, and `mesh::Dialer` decides which; see
/// its documentation for why, and for what happens if both do.
pub async fn mesh_loop(
    ctx: Arc<Ctx>,
    client_tls: Arc<rustls::ClientConfig>,
    quic_tls: quinn::ClientConfig,
    mut dialer: crate::mesh::Dialer,
) {
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        dialer.set_peers(
            ctx.roster
                .read()
                .map_or_else(|p| p.into_inner().mesh_dial_list(), |g| g.mesh_dial_list()),
        );
        let now = ctx.now_ms();
        let connected = |id: &crate::mesh::Id| ctx.with_hub(|hub| hub.has_mesh(id));
        for due in dialer.due(now, &connected) {
            let ctx = Arc::clone(&ctx);
            let tls = Arc::clone(&client_tls);
            let quic_tls = quic_tls.clone();
            // Outcomes are reported through the hub rather than back into the
            // dialer: the task outlives this iteration, and `due` has already
            // marked the attempt so nothing dials it again meanwhile.
            // Boxed for the reason the inbound spawn is — `dial_mesh` runs the
            // same three stages and so carries the same large state machine.
            tokio::spawn(Box::pin(async move {
                let result = if due.quic {
                    crate::quic::dial_mesh(&ctx, &quic_tls, due.id, &due.addr, &due.name).await
                } else {
                    dial_mesh(&ctx, &tls, due.id, &due.addr, &due.name).await
                };
                if let Err(e) = result {
                    eprintln!("karst-estavelle: mesh dial to {} failed: {e}", due.addr);
                }
            }));
        }
    }
}

/// One outbound mesh connection, from TCP to the steady state.
async fn dial_mesh(
    ctx: &Arc<Ctx>,
    tls: &Arc<rustls::ClientConfig>,
    peer_id: crate::mesh::Id,
    addr: &str,
    name: &str,
) -> Result<(), String> {
    let entry = ctx
        .roster
        .read()
        .map_or_else(
            |p| p.into_inner().mesh_peer(&peer_id),
            |g| g.mesh_peer(&peer_id),
        )
        .ok_or_else(|| "peer is not in the roster".to_owned())?;

    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let remote = stream.peer_addr().map_err(|e| format!("peer_addr: {e}"))?;

    // The name is only what TLS validates against the configured CA; §4.2 puts
    // the identity check on the ML-DSA-65 signature below, not here. It comes
    // from the roster rather than from the address, because a relay behind a
    // load balancer is dialed at one and presents the other.
    let server_name = rustls::pki_types::ServerName::try_from(name.to_owned())
        .map_err(|e| format!("server name: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("tls: {e}"))?;

    stream
        .write_all(MESH_UPGRADE.as_bytes())
        .await
        .map_err(|e| format!("upgrade: {e}"))?;

    // Read until the end of the HTTP head, keeping whatever came after it: a
    // relay may coalesce its `RelayHello` with the 101, and discarding the tail
    // would lose the first frame of the handshake.
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(at) = find_head_end(&buf) {
            break at;
        }
        if buf.len() > 8192 {
            return Err("upgrade response too large".to_owned());
        }
        let mut chunk = [0u8; 1024];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("upgrade read: {e}"))?;
        if n == 0 {
            return Err("peer closed during upgrade".to_owned());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = String::from_utf8_lossy(buf.get(..head_end).unwrap_or_default()).into_owned();
    if !head.starts_with("HTTP/1.1 101") {
        return Err(format!(
            "upgrade refused: {}",
            head.lines().next().unwrap_or_default()
        ));
    }
    let mut rest = buf.split_off(head_end);

    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|e| format!("no entropy: {e}"))?;
    let mut client = karst_estavelle_proto::ClientHandshake::new(
        karst_estavelle_proto::Role::Mesh,
        ctx.identity.estavelle_id(),
        peer_id,
        entry.identity_pk.clone(),
        nonce,
    );

    let hello = next_frame(&mut stream, &mut rest).await?;
    let (hello, _) = karst_estavelle_proto::frame::decode(&hello)
        .map_err(|e| format!("hello: {e:?}"))?
        .ok_or_else(|| "hello incomplete".to_owned())?;
    let auth = client
        .on_relay_hello(&hello, ctx.identity.as_ref())
        .map_err(|e| format!("sign: {e:?}"))?;
    stream
        .write_all(&auth)
        .await
        .map_err(|e| format!("auth: {e}"))?;

    let reply = next_frame(&mut stream, &mut rest).await?;
    let (reply, _) = karst_estavelle_proto::frame::decode(&reply)
        .map_err(|e| format!("relay auth: {e:?}"))?
        .ok_or_else(|| "relay auth incomplete".to_owned())?;
    client
        .on_relay_auth(&reply, &crate::sign::PonorVerifier)
        .map_err(|e| format!("verify: {e:?}"))?;
    if !client.may_send() {
        return Err("handshake did not establish".to_owned());
    }

    eprintln!("karst-estavelle: meshed with {addr}");
    drive(
        stream,
        rest,
        Admitted::Mesh {
            estavelle_id: peer_id,
        },
        remote,
        Arc::clone(ctx),
    )
    .await;
    Ok(())
}

/// The offset just past a complete HTTP head, if one has arrived.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Read one complete Ponor frame, using anything already buffered first.
pub(crate) async fn next_frame(
    stream: &mut impl Stream,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    loop {
        if let Ok(Some((_, used))) = karst_estavelle_proto::frame::decode(buf) {
            return Ok(buf.drain(..used).collect());
        }
        let mut chunk = [0u8; 2048];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("peer closed".to_owned());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
}

#[cfg(test)]
mod roster_tests;

#[cfg(test)]
mod shutdown_notice_tests {
    use super::ShutdownNotice;

    #[test]
    fn only_retire_makes_an_ordinary_stop_a_retirement() {
        assert_eq!(ShutdownNotice::from_env(None), ShutdownNotice::Restart);
        assert_eq!(ShutdownNotice::from_env(Some("")), ShutdownNotice::Restart);
        assert_eq!(
            ShutdownNotice::from_env(Some("restart")),
            ShutdownNotice::Restart
        );
        assert_eq!(
            ShutdownNotice::from_env(Some(" Retire ")),
            ShutdownNotice::Retire
        );
        assert_eq!(ShutdownNotice::from(()), ShutdownNotice::Restart);
    }
}
