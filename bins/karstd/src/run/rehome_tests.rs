// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! `relay_worker` against two **real relays**, with traffic that never stops.
//!
//! `home.rs` proves the decision and `MoveCheck` proves the cadence; neither can
//! see whether the send loop actually acts on a changed choice while its queue
//! is never empty — which is the case #233 is about. These drive the real
//! worker, on real sockets, with a feeder that keeps the queue busy throughout.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use karst_estavelle::server::{serve_on, Ctx};
use karst_transport::UdpTransport;

use super::probe_tests::{config, engine};
use super::{
    disco, relay_worker, Engine, NetworkDevice, RelayCommon, RelayContext, RelayRole, RelaySender,
    Relayed, Shutdown,
};
use crate::control::Identity;
use crate::netmap::Estavelle;

/// More than a move needs: the check is a second and a dial is milliseconds on
/// loopback. A bound this loose still fails if the move waits for idleness,
/// because the feeder never lets the queue go idle.
const MOVE_BOUND: Duration = Duration::from_secs(6);

struct LiveRelay {
    relay: Estavelle,
    ctx: Arc<Ctx>,
    /// The accept loop; aborting it closes the listener, so the relay refuses
    /// every dial from then on.
    serving: tokio::task::JoinHandle<()>,
}

/// What a scenario is given once the node is connected to relay 1 and traffic
/// is flowing.
struct Rig<'a> {
    engine: &'a Engine,
    home: &'a Mutex<crate::home::Selector>,
    one: &'a LiveRelay,
    two: &'a LiveRelay,
    sent: &'a AtomicU64,
    rt: &'a tokio::runtime::Runtime,
    refresh: &'a super::RefreshRequest,
    dir: &'a Dir,
}

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> Dir {
    let p = std::env::temp_dir().join(format!("karst-rehome-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    Dir(p)
}

/// Start a relay on loopback that admits `node`, using the shared certificate.
///
/// Each relay has its own ML-DSA identity — that is what the registry entry
/// pins — and they share a TLS certificate only so that one `estavelle_ca_file`
/// trusts both.
fn start_relay(
    rt: &tokio::runtime::Runtime,
    dir: &Dir,
    n: u8,
    node: &Identity,
    cert: &std::path::Path,
    key: &std::path::Path,
) -> LiveRelay {
    let roster = dir.0.join(format!("roster{n}.toml"));
    std::fs::write(
        &roster,
        format!(
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"t1\"\n\n",
            Base64::encode_string(
                &<Identity as karst_control_client::transport::Signer>::public_key(node)
            )
        ),
    )
    .expect("roster");
    // `{:?}`, not `"{}"`: a Windows path is full of backslashes, and `\U` in
    // `C:\Users` is a TOML unicode escape. Debug formatting escapes them.
    let cfg = karst_estavelle::config::Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\nidentity_key = {:?}\nroster = {:?}\n\
         tls_cert = {:?}\ntls_key = {:?}\n",
        dir.0.join(format!("relay{n}.key")),
        roster,
        cert,
        key
    ))
    .expect("config");
    cfg.validate().expect("valid");
    let identity = Arc::new(
        karst_estavelle::sign::Identity::load_or_create(&cfg.identity_key).expect("identity"),
    );
    let roster = Arc::new(karst_estavelle::roster::FileRoster::load(&cfg.roster).expect("roster"));
    let tls = karst_estavelle::tls::server_config(&cfg.tls_cert, &cfg.tls_key).expect("tls");
    let ctx = Ctx::new(&cfg, Arc::clone(&identity), roster, tls);
    let listener = rt
        .block_on(tokio::net::TcpListener::bind(cfg.listen))
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepting = Arc::clone(&ctx);
    let serving = rt.spawn(async move {
        let _ = serve_on(listener, accepting).await;
    });
    let identity_key = identity.public_key().to_vec();
    LiveRelay {
        relay: Estavelle {
            address: addr.to_string(),
            tls_server_name: "relay.test".to_owned(),
            estavelle_id: karst_estavelle::sign::estavelle_id(&identity_key),
            identity_key,
            region: "test".to_owned(),
            retiring: false,
        },
        ctx,
        serving,
    }
}

/// Stops the worker and the feeder however the test ends. Without it a failed
/// assertion leaves both running and `thread::scope` waits on them for ever, so
/// a regression would hang the suite instead of failing it.
struct StopOnDrop<'a>(&'a Shutdown);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.request();
    }
}

fn wait_for(what: &str, bound: Duration, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < bound, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
    start.elapsed()
}

/// Run the real home worker on relay 1 with an unbroken stream of datagrams,
/// let `scenario` act once it is connected, and return what it returns.
fn with_two_relays<T>(tag: &str, scenario: impl FnOnce(&Rig<'_>) -> T) -> T {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let dir = temp_dir(tag);
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()]).expect("cert");
    let (cert_path, key_path) = (dir.0.join("relay.crt"), dir.0.join("relay.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).expect("write");
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write");

    let node = Arc::new(Identity::from_seed(&[0x42; 32]));
    let one = start_relay(&rt, &dir, 1, &node, &cert_path, &key_path);
    let two = start_relay(&rt, &dir, 2, &node, &cert_path, &key_path);

    let engine = engine(vec![one.relay.clone(), two.relay.clone()]);
    engine.set_home_estavelle(Some(one.relay.estavelle_id));
    let home = Mutex::new(crate::home::Selector::new());
    home.lock().unwrap().hold(one.relay.estavelle_id);
    let rtt = Mutex::new(crate::home::Probes::default());
    let disco = Mutex::new(disco::Disco::new(1));
    let socket = UdpTransport::bind("127.0.0.1:0".parse().unwrap()).expect("udp");
    let tun = NetworkDevice::Userspace(
        karst_tun::Userspace::create(&karst_tun::TunConfig::default()).expect("stack"),
    );
    let (queue, outbound) = tokio::sync::mpsc::channel(64);
    let (on_demand, _on_demand_rx) = tokio::sync::mpsc::channel(64);
    let relayed = RelaySender {
        queue,
        on_demand,
        dropped: Arc::new(AtomicU64::new(0)),
    };
    let health = Mutex::new(HashMap::new());
    let refresh = super::RefreshRequest::default();
    let shutdown = Shutdown::default();
    let common = RelayCommon {
        shutdown: &shutdown,
        rtt: &rtt,
        home: &home,
        identity: Arc::clone(&node),
        node_id: node.handle().into_bytes(),
        disco: &disco,
        engine: &engine,
        socket: &socket,
        tun: &tun,
        estavelle_ca_file: Some(cert_path),
        prefer_quic_estavelle: false,
        relayed: &relayed,
        started: Instant::now(),
        relay_health: &health,
        refresh: &refresh,
    };

    let sent = AtomicU64::new(0);
    let out = std::thread::scope(|scope| {
        let _stop = StopOnDrop(&shutdown);
        scope.spawn(|| {
            relay_worker(
                RelayContext {
                    common: &common,
                    relay: one.relay.clone(),
                    role: RelayRole::Home,
                },
                outbound,
            );
        });
        // The load: a datagram every millisecond, so the send loop is never
        // idle for the 100 ms the idle path needs.
        scope.spawn(|| {
            while !shutdown.requested() {
                let item = Relayed::Packet {
                    destination: [9; 32],
                    payload: vec![0; 64],
                };
                if relayed.queue.try_send(item).is_ok() {
                    sent.fetch_add(1, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });

        wait_for("the node to reach relay 1", Duration::from_secs(10), || {
            one.ctx.local_clients() == 1
        });
        let busy_before = sent.load(Ordering::Relaxed);
        assert!(busy_before > 0, "the feeder never got going");

        scenario(&Rig {
            engine: &engine,
            home: &home,
            one: &one,
            two: &two,
            sent: &sent,
            rt: &rt,
            refresh: &refresh,
            dir: &dir,
        })
    });
    drop(rt);
    out
}

/// How long the node took to be connected to relay 2 and homed there after
/// `change`, with traffic never idle.
fn move_under_traffic(
    tag: &str,
    change: impl FnOnce(&Engine, &Mutex<crate::home::Selector>, &LiveRelay, &LiveRelay),
) -> Duration {
    with_two_relays(tag, |rig| {
        let (engine, two, sent) = (rig.engine, rig.two, rig.sent);
        let start = Instant::now();
        change(rig.engine, rig.home, rig.one, rig.two);
        // Connected first, published after (make-before-break, #682): the
        // move is done when both are true.
        wait_for(
            "the node to reach relay 2 and publish it",
            MOVE_BOUND,
            || {
                two.ctx.local_clients() == 1
                    && engine.home_estavelle() == Some(two.relay.estavelle_id)
            },
        );
        let took = start.elapsed();
        // The queue filled while the connection was being replaced, so the
        // feeder was refused for a moment. What matters is that nothing was
        // lost for good: the new connection takes the same queue over and
        // traffic flows on it again.
        let at_move = sent.load(Ordering::Relaxed);
        wait_for(
            "traffic to flow on the new relay",
            Duration::from_secs(5),
            || sent.load(Ordering::Relaxed) > at_move,
        );
        took
    })
}

#[test]
fn a_busy_home_connection_follows_a_choice_that_moved() {
    let took = move_under_traffic("chosen", |_, home, _, two| {
        // §9.2 has decided relay 2 is better.
        home.lock().unwrap().hold(two.relay.estavelle_id);
    });
    assert!(took < MOVE_BOUND, "{took:?}");
}

#[test]
fn a_busy_home_connection_leaves_a_relay_the_netmap_withdrew() {
    let took = move_under_traffic("withdrawn", |engine, home, one, two| {
        // What a netmap refresh and the next probe round do: the registry loses
        // relay 1, and the selector releases a choice it no longer lists.
        engine.reconfigure(&config(vec![two.relay.clone()]));
        home.lock().unwrap().retain(&[two.relay.estavelle_id]);
        assert!(engine
            .estavelles()
            .iter()
            .all(|r| r.estavelle_id != one.relay.estavelle_id));
    });
    assert!(took < MOVE_BOUND, "{took:?}");
}

#[test]
fn a_busy_home_worker_withdraws_all_endpoints_and_resumes_without_restart() {
    with_two_relays("disable-resume", |rig| {
        rig.engine.reconfigure(&config(Vec::new()));
        wait_for("all Ponor connections to close", MOVE_BOUND, || {
            rig.one.ctx.local_clients() == 0
                && rig.two.ctx.local_clients() == 0
                && rig.engine.home_estavelle().is_none()
        });
        rig.engine.reconfigure(&config(vec![rig.two.relay.clone()]));
        wait_for(
            "Ponor to resume on the re-enabled endpoint",
            MOVE_BOUND,
            || {
                rig.two.ctx.local_clients() == 1
                    && rig.engine.home_estavelle() == Some(rig.two.relay.estavelle_id)
            },
        );
    });
}

/// §7.6 end to end, on the real worker: a relay that announced a restart is
/// waited for. While it is away every dial is refused, which without the
/// announcement is exactly the "three failed connects" that abandons a relay
/// and walks the node onto another one.
#[test]
fn a_relay_that_announced_a_restart_is_waited_for_not_abandoned() {
    with_two_relays("restarting", |rig| {
        // The relay is going away for longer than the node will wait: stop it
        // accepting first, so that the moment its clients are told and closed
        // every dial is refused. Established connections are unaffected until
        // the drain closes them.
        rig.one.serving.abort();
        let addr: std::net::SocketAddr = rig.one.relay.address.parse().expect("address");
        wait_for(
            "the relay to stop accepting",
            Duration::from_secs(5),
            || std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
        );
        rig.rt.block_on(rig.one.ctx.announce_restart());

        // The announced wait is 2 s plus up to 2 s of jitter; the dials after
        // it fail at roughly +0, +1 and +3 s, and the third is the one that
        // abandons an unannounced relay. Watch past all of that.
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(9) {
            assert_eq!(
                rig.engine.home_estavelle(),
                Some(rig.one.relay.estavelle_id),
                "the node gave up on a relay that said it was restarting, after {:?}",
                start.elapsed()
            );
            assert_eq!(rig.two.ctx.local_clients(), 0);
            std::thread::sleep(Duration::from_millis(100));
        }
    });
}

/// #682's first acceptance case, on the real worker under unbroken traffic: a
/// node homed on a relay that starts retiring moves to the other one, and the
/// new connection is up before the old one closes (make-before-break), so
/// there is no moment with the node on neither.
#[test]
fn a_busy_home_on_a_retiring_relay_moves_without_a_gap() {
    with_two_relays("retiring", |rig| {
        let start = Instant::now();
        let mut old = rig.one.relay.clone();
        old.retiring = true;
        rig.engine
            .reconfigure(&config(vec![old, rig.two.relay.clone()]));
        // What the next probe round does with that netmap.
        rig.home
            .lock()
            .unwrap()
            .retain(&super::eligible_homes(&rig.engine.estavelles()));

        let (mut joined, mut left) = (None, None);
        while joined.is_none() || left.is_none() {
            // One timestamp per sample. Stamping each read separately made a
            // move that finished between two samples look like a gap: relay
            // 1's stamp was taken first, so it came out a few hundred
            // nanoseconds earlier than relay 2's, from the same sample.
            let now = start.elapsed();
            assert!(
                now < MOVE_BOUND,
                "no move within {MOVE_BOUND:?}: on relay 2 at {joined:?}, off relay 1 at {left:?}"
            );
            // Relay 1 first: a sample that sees it empty and only then finds
            // relay 2 without the node is exactly the gap this test exists to
            // catch, since relay 2 was read after relay 1 had already let go.
            if left.is_none() && rig.one.ctx.local_clients() == 0 {
                left = Some(now);
            }
            if joined.is_none() && rig.two.ctx.local_clients() == 1 {
                joined = Some(now);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            joined <= left,
            "relay 1 let the node go at {left:?}, before relay 2 had it at {joined:?}"
        );
        assert_eq!(
            rig.engine.home_estavelle(),
            Some(rig.two.relay.estavelle_id)
        );
        let at_move = rig.sent.load(Ordering::Relaxed);
        wait_for(
            "traffic to flow on the new relay",
            Duration::from_secs(5),
            || rig.sent.load(Ordering::Relaxed) > at_move,
        );
    });
}

/// A relay retiring with nowhere else to go keeps the node: retiring is a
/// preference, never a withdrawal.
#[test]
fn a_home_on_the_only_relay_stays_when_it_retires() {
    with_two_relays("retiring-alone", |rig| {
        let mut old = rig.one.relay.clone();
        old.retiring = true;
        rig.engine.reconfigure(&config(vec![old]));
        rig.home
            .lock()
            .unwrap()
            .retain(&super::eligible_homes(&rig.engine.estavelles()));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            assert_eq!(rig.one.ctx.local_clients(), 1, "left the only relay");
            assert_eq!(
                rig.engine.home_estavelle(),
                Some(rig.one.relay.estavelle_id)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    });
}

/// #685's acceptance case, against two real relays: a relay that announces
/// its retirement is left for the other one within seconds, not after the
/// restart grace window and the failed dials that follow it.
#[test]
fn a_relay_that_announced_its_retirement_is_left_within_seconds() {
    with_two_relays("retired", |rig| {
        // Gone for good: stop it accepting, then tell its clients.
        rig.one.serving.abort();
        let addr: std::net::SocketAddr = rig.one.relay.address.parse().expect("address");
        wait_for(
            "the relay to stop accepting",
            Duration::from_secs(5),
            || std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
        );
        rig.rt.block_on(rig.one.ctx.announce_retirement());
        let took = wait_for(
            "the node to be homed on relay 2",
            Duration::from_secs(5),
            || {
                rig.two.ctx.local_clients() == 1
                    && rig.engine.home_estavelle() == Some(rig.two.relay.estavelle_id)
            },
        );
        assert!(took < Duration::from_secs(3), "{took:?}");
    });
}

/// #690, end to end on the real worker: a node whose registry lists only a
/// relay that no longer has it (replaced while the node was away, say) asks
/// for a netmap instead of retrying for ever, and once that netmap names a
/// relay that answers it is homed there within seconds.
#[test]
fn a_node_whose_only_relay_is_gone_asks_for_a_netmap_and_moves_to_the_one_it_names() {
    with_two_relays("exhausted", |rig| {
        // The registry this node holds names relay 1 alone.
        rig.engine.reconfigure(&config(vec![rig.one.relay.clone()]));
        rig.home
            .lock()
            .unwrap()
            .retain(&[rig.one.relay.estavelle_id]);
        assert_eq!(rig.refresh.take(), super::RequestedRefresh::default());

        // Relay 1 stops admitting it: its connection is closed and every dial
        // after is refused, with no restart announced to wait out.
        let empty = rig.dir.0.join("roster-empty.toml");
        std::fs::write(&empty, "").expect("roster");
        rig.one
            .ctx
            .replace_roster(karst_estavelle::roster::FileRoster::load(&empty).expect("roster"));

        let mut asked = false;
        wait_for(
            "the node to ask for a netmap",
            Duration::from_secs(30),
            || {
                asked |= rig.refresh.take().relays_exhausted;
                asked
            },
        );

        // What the fetch it asked for brings: a registry naming relay 2.
        let fetched = Instant::now();
        rig.engine.reconfigure(&config(vec![rig.two.relay.clone()]));
        rig.home
            .lock()
            .unwrap()
            .retain(&[rig.two.relay.estavelle_id]);
        wait_for("the node to be homed on relay 2", MOVE_BOUND, || {
            rig.two.ctx.local_clients() == 1
                && rig.engine.home_estavelle() == Some(rig.two.relay.estavelle_id)
        });
        assert!(fetched.elapsed() < MOVE_BOUND, "{:?}", fetched.elapsed());
    });
}
