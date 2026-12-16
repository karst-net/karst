// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The relay over a real socket: TLS, the HTTP upgrade, the Ponor handshake
//! and a forwarded packet.
//!
//! `end_to_end.rs` drives the same components with the sockets removed. This
//! file exists because the things that go wrong *at* the socket are a
//! different set: bytes that arrive split across reads, frames that arrive
//! coalesced with the HTTP head, a 101 written before the peer is listening
//! for one. None of those are visible without a socket.
//!
//! It also asserts the property spec §4.1 makes a MUST and that nothing else
//! can check: that the connection actually negotiated `X25519MLKEM768`.

#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use base64ct::{Base64, Encoding as _};
use karst_estavelle::config::Config;
use karst_estavelle::roster::FileRoster;
use karst_estavelle::server::{metrics_loop, serve_until, Ctx, ShutdownNotice};
use karst_estavelle::sign::{node_id, Identity, PonorVerifier, SEED_LEN};
use karst_estavelle::tls;
use karst_estavelle_proto::consts::ID_LEN;
use karst_estavelle_proto::{frame::decode, ClientHandshake, Frame, Role};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;

const UPGRADE: &str = "GET /ponor HTTP/1.1\r\n\
     Host: relay.test\r\n\
     Connection: Upgrade\r\n\
     Upgrade: ponor\r\n\
     Ponor-Version: 1\r\n\r\n";

struct Harness {
    addr: std::net::SocketAddr,
    metrics_addr: std::net::SocketAddr,
    ca: rustls::pki_types::CertificateDer<'static>,
    ca_pem: String,
    relay: Arc<Identity>,
    /// Ends `serve_until`, as a shutdown signal would.
    stop: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<ShutdownNotice>>>,
    /// The serving task, so a test can see that it returned.
    serving: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    _dir: TempDir,
}

impl Harness {
    /// Ask the relay to shut down and wait for it to finish draining.
    async fn shut_down(&self) {
        self.stop_with(ShutdownNotice::Restart).await;
    }

    async fn stop_with(&self, notice: ShutdownNotice) {
        let stop = self.stop.lock().unwrap().take().expect("stopped once");
        let serving = self.serving.lock().unwrap().take().expect("serving");
        let _ = stop.send(notice);
        tokio::time::timeout(std::time::Duration::from_secs(10), serving)
            .await
            .expect("the relay did not return after its shutdown")
            .expect("the serving task panicked");
    }
}

/// A temporary directory that removes itself.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(tag: &str) -> TempDir {
    let p = std::env::temp_dir().join(format!(
        "karst-estavelle-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    TempDir(p)
}

/// Start a relay on an ephemeral port with the given nodes admitted.
async fn start(tag: &str, nodes: &[(&Identity, &str)]) -> Harness {
    let mut roster_text = String::new();
    for (id, aquifer) in nodes {
        use std::fmt::Write as _;
        let _ = write!(
            roster_text,
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"{aquifer}\"\n\n",
            Base64::encode_string(id.public_key())
        );
    }
    let (harness, _ctx, _dir) = start_with_ctx(tag, &roster_text).await;
    harness
}

/// As [`start`], but keeping the context and directory a mesh test needs.
async fn start_with_ctx(tag: &str, roster_text: &str) -> (Harness, Arc<Ctx>, std::path::PathBuf) {
    let dir = temp_dir(tag);

    // A self-signed certificate. §4.2 is the reason this is fine: relay
    // identity is an ML-DSA-65 signature over a registry key, and the
    // certificate is only what makes the connection behave like HTTPS.
    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()])
        .expect("self-signed certificate");
    let cert_path = dir.0.join("relay.crt");
    let key_path = dir.0.join("relay.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key");

    let roster_path = dir.0.join("roster.toml");
    std::fs::write(&roster_path, roster_text).expect("write roster");

    let cfg = Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\n\
         identity_key = \"{}\"\n\
         roster = \"{}\"\n\
         tls_cert = \"{}\"\n\
         tls_key = \"{}\"\n",
        dir.0.join("relay.key").display(),
        roster_path.display(),
        cert_path.display(),
        key_path.display()
    ))
    .expect("config parses");
    cfg.validate().expect("config is valid");

    let identity = Arc::new(Identity::load_or_create(&cfg.identity_key).expect("identity"));
    let roster = Arc::new(FileRoster::load(&cfg.roster).expect("roster"));
    let tls_config = tls::server_config(&cfg.tls_cert, &cfg.tls_key).expect("tls");

    let listener = TcpListener::bind(cfg.listen).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let ctx = Ctx::new(&cfg, Arc::clone(&identity), roster, tls_config);
    let ctx_handle = Arc::clone(&ctx);

    // The metrics endpoint gets its own listener here as it does in `run`,
    // rather than being folded into the client one — which is the property
    // `config::validate` refuses to let an operator break.
    let metrics = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind metrics");
    let metrics_addr = metrics.local_addr().expect("addr");
    tokio::spawn(metrics_loop(metrics, Arc::clone(&ctx)));

    // A dropped sender must not read as a shutdown: most tests never stop the
    // relay and just let the harness go at the end.
    let (stop, stopped) = tokio::sync::oneshot::channel::<ShutdownNotice>();
    let serving = tokio::spawn(async move {
        let shutdown = async move {
            match stopped.await {
                Ok(notice) => notice,
                Err(_) => std::future::pending::<ShutdownNotice>().await,
            }
        };
        let _ = serve_until(listener, ctx, shutdown).await;
    });

    let path = dir.0.clone();
    (
        Harness {
            addr,
            metrics_addr,
            ca: cert.cert.der().clone(),
            ca_pem: cert.cert.pem(),
            relay: identity,
            stop: std::sync::Mutex::new(Some(stop)),
            serving: std::sync::Mutex::new(Some(serving)),
            _dir: dir,
        },
        ctx_handle,
        path,
    )
}

/// A client connection, past TLS and past the HTTP upgrade.
struct Conn {
    tls: TlsStream<TcpStream>,
    buf: Vec<u8>,
}

impl Conn {
    async fn read_more(&mut self) {
        let mut chunk = [0u8; 4096];
        let n = self
            .tls
            .read(&mut chunk)
            .await
            .expect("read from the relay");
        assert_ne!(n, 0, "the relay closed the connection");
        self.buf.extend_from_slice(&chunk[..n]);
    }

    /// Read one whole frame, however it happens to be segmented.
    async fn frame(&mut self) -> Vec<u8> {
        loop {
            if let Some((_, used)) = decode(&self.buf).expect("decodable") {
                return self.buf.drain(..used).collect();
            }
            self.read_more().await;
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.tls.write_all(bytes).await.expect("write");
    }
}

/// TLS-connect, upgrade, and return the connection with the negotiated group.
async fn connect(h: &Harness) -> (Conn, Option<rustls::NamedGroup>) {
    let tcp = TcpStream::connect(h.addr).await.expect("connect");
    connect_over(h, tcp).await
}

/// [`connect`], over a TCP connection the caller opened.
async fn connect_over(h: &Harness, tcp: TcpStream) -> (Conn, Option<rustls::NamedGroup>) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.clone()).expect("trust the test CA");

    let provider = tls::provider().expect("provider");
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("relay.test").expect("name");
    let mut tls = connector.connect(name, tcp).await.expect("tls handshake");

    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name);

    tls.write_all(UPGRADE.as_bytes()).await.expect("upgrade");

    // Read exactly the 101 and no more, so any Ponor bytes that arrived with
    // it stay in the buffer where the frame reader will find them.
    let mut buf = Vec::new();
    let head = loop {
        let mut chunk = [0u8; 512];
        let n = tls.read(&mut chunk).await.expect("read 101");
        assert_ne!(n, 0, "relay closed before answering the upgrade");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let status = String::from_utf8_lossy(&buf[..head]).to_string();
    assert!(status.starts_with("HTTP/1.1 101 "), "{status}");
    buf.drain(..head);

    (Conn { tls, buf }, group)
}

/// A relay that can also be meshed with another.
///
/// `start` builds one relay from a roster of clients. A mesh needs each relay
/// to hold the *other's* identity key as well, and the dialing side needs its
/// address and its certificate — none of which exists until both are running.
/// So this keeps the parts and wires them in a second step.
struct Meshable {
    harness: Harness,
    ctx: Arc<Ctx>,
    dir: std::path::PathBuf,
    clients: String,
}

async fn start_meshable(tag: &str, nodes: &[(&Identity, &str)]) -> Meshable {
    let mut clients = String::new();
    for (id, aquifer) in nodes {
        use std::fmt::Write as _;
        let _ = write!(
            clients,
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"{aquifer}\"\n\n",
            Base64::encode_string(id.public_key())
        );
    }
    let (harness, ctx, dir) = start_with_ctx(tag, &clients).await;
    Meshable {
        harness,
        ctx,
        dir,
        clients,
    }
}

impl Meshable {
    /// Roster `other` on both sides and start dialing it from whichever side
    /// `mesh::Dialer` says is responsible.
    fn mesh_with(&mut self, other: &Meshable) {
        self.mesh_with_region(other, "default");
    }

    /// As [`Self::mesh_with`], but rostering the peer in a named region.
    fn mesh_with_region(&mut self, other: &Meshable, region: &str) {
        for (me, them) in [(&*self, other), (other, &*self)] {
            let roster = format!(
                "{}[[mesh]]\nidentity_pk = \"{}\"\ndial = \"{}\"\nname = \"relay.test\"\n\
                 region = \"{region}\"\n",
                me.clients,
                Base64::encode_string(them.harness.relay.public_key()),
                them.harness.addr
            );
            let path = me.dir.join("roster.toml");
            std::fs::write(&path, roster).expect("write mesh roster");
            let reloaded = FileRoster::load(&path).expect("mesh roster loads");
            me.ctx.replace_roster(reloaded);
        }

        // The dialer decides which side acts; start one on both and let the
        // rule pick, exactly as `run` does.
        for (me, them) in [(&*self, other), (other, &*self)] {
            let ca = me.dir.join("mesh-ca.pem");
            std::fs::write(&ca, them.harness.ca_pem.clone()).expect("write ca");
            let tls = karst_estavelle::tls::client_config(&ca).expect("client tls");
            let quic_tls = karst_estavelle::quic::client_config(&tls).expect("client quic tls");
            let dialer = karst_estavelle::mesh::Dialer::new(
                me.harness.relay.estavelle_id(),
                "default".to_owned(),
            );
            tokio::spawn(karst_estavelle::server::mesh_loop(
                Arc::clone(&me.ctx),
                tls,
                quic_tls,
                dialer,
            ));
        }
    }
}

/// Complete the Ponor handshake as `node`.
async fn handshake(h: &Harness, conn: &mut Conn, node: &Identity) {
    let mut client = ClientHandshake::new(
        Role::Client,
        node_id(node.public_key()),
        h.relay.estavelle_id(),
        h.relay.public_key().to_vec(),
        [0x5a; 32],
    );

    let hello_bytes = conn.frame().await;
    let (hello, _) = decode(&hello_bytes).expect("decodes").expect("complete");
    let auth = client
        .on_relay_hello(&hello, node)
        .expect("client signs the hello");
    conn.send(&auth).await;

    let reply_bytes = conn.frame().await;
    let (reply, _) = decode(&reply_bytes).expect("decodes").expect("complete");
    client
        .on_relay_auth(&reply, &PonorVerifier)
        .expect("relay authenticates");
    assert!(client.may_send(), "handshake did not establish");
}

fn identity(seed: u8) -> Identity {
    Identity::from_seed(&[seed; SEED_LEN])
}

fn nid(id: &Identity) -> [u8; ID_LEN] {
    node_id(id.public_key())
}

#[tokio::test]
async fn a_packet_crosses_the_relay_over_a_real_socket() {
    let alice = identity(0x21);
    let bob = identity(0x22);
    let h = start("fwd", &[(&alice, "acme"), (&bob, "acme")]).await;

    let (mut a, group) = connect(&h).await;
    // §4.1's MUST, observed on the connection rather than in the
    // configuration. This is the only place it can be checked.
    assert_eq!(
        group,
        Some(rustls::NamedGroup::X25519MLKEM768),
        "the relay negotiated a classical key exchange"
    );
    handshake(&h, &mut a, &alice).await;

    let (mut b, _) = connect(&h).await;
    handshake(&h, &mut b, &bob).await;

    let payload = [0xcd; 1336];
    a.send(
        &Frame::SendPacket {
            dst_id: nid(&bob),
            payload: &payload,
        }
        .to_vec(),
    )
    .await;

    let got = b.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::RecvPacket {
            src_id: nid(&alice),
            payload: &payload,
        }
    );
}

/// §7.6, ADR-0080 (#685): a relay stopped for good says so — `Restarting(0,
/// 0)`, no window to come back in — so its clients move on at once.
#[tokio::test]
async fn a_retiring_relay_tells_clients_not_to_come_back() {
    let alice = identity(0x22);
    let h = start("retire", &[(&alice, "acme")]).await;
    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;

    h.stop_with(ShutdownNotice::Retire).await;

    let got = a.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::Restarting {
            reconnect_in_ms: 0,
            try_for_ms: 0
        }
    );
}

/// ADR-0080, #684: once control has marked the relay retiring, an ordinary
/// stop retires it. Most drivers can only stop an instance with `SIGTERM`,
/// which would otherwise tell its remaining clients to wait for a relay that
/// is never coming back.
#[tokio::test]
async fn a_stop_after_control_marks_the_relay_retiring_is_a_retirement() {
    let alice = identity(0x24);
    let roster = format!(
        "[[client]]\nidentity_pk = \"{}\"\naquifer = \"acme\"\n",
        Base64::encode_string(alice.public_key())
    );
    let (h, ctx, _dir) = start_with_ctx("retiring-stop", &roster).await;
    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;

    assert!(!ctx.is_retiring());
    assert!(ctx.set_retiring(true), "marking it is a change");
    assert!(!ctx.set_retiring(true), "marking it again is not");
    assert!(
        ctx.set_retiring(false),
        "and control can take the mark back"
    );
    assert!(!ctx.is_retiring());
    assert!(ctx.set_retiring(true));

    h.shut_down().await;

    let got = a.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::Restarting {
            reconnect_in_ms: 0,
            try_for_ms: 0
        }
    );
}

/// §7.6: a relay that is stopped tells its clients before it closes them, so a
/// planned stop is a coordinated move rather than a dead relay.
#[tokio::test]
async fn a_shutdown_tells_clients_to_reconnect_before_closing_them() {
    let alice = identity(0x21);
    let h = start("shutdown", &[(&alice, "acme")]).await;
    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;

    h.shut_down().await;

    let got = a.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    let Frame::Restarting {
        reconnect_in_ms,
        try_for_ms,
    } = frame
    else {
        panic!("expected Restarting, got {frame:?}");
    };
    assert!(try_for_ms >= reconnect_in_ms);

    // And then the connection ends, rather than hanging open.
    let mut rest = [0u8; 64];
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match a.tls.read(&mut rest).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(
        ended.is_ok(),
        "the connection was left open after the drain"
    );
}

/// The idle case above is the easy one. A client that is sending all the time
/// must still hear the notice and still be closed: that is the client whose
/// relay going away costs the most.
#[tokio::test]
async fn a_shutdown_reaches_a_client_that_never_stops_sending() {
    let alice = identity(0x21);
    let h = start("shutdown-busy", &[(&alice, "acme")]).await;
    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;

    // An unbroken stream of datagrams to a peer that is not there, each of
    // which the relay answers with a `PeerGone`.
    let payload = [7u8; 64];
    let packet = Frame::SendPacket {
        dst_id: [9; ID_LEN],
        payload: &payload,
    }
    .to_vec();
    let (mut read, mut write) = tokio::io::split(a.tls);
    let writer = tokio::spawn(async move {
        loop {
            if write.write_all(&packet).await.is_err() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    });
    let mut buf = a.buf;
    let mut chunk = [0u8; 4096];
    // Make sure it is busy before the relay is stopped.
    for _ in 0..20 {
        let n = read.read(&mut chunk).await.expect("read");
        assert_ne!(n, 0);
        buf.extend_from_slice(&chunk[..n]);
    }

    let stopped = std::time::Instant::now();
    h.shut_down().await;
    assert!(
        stopped.elapsed() < std::time::Duration::from_secs(2),
        "the drain ran to its upper bound with a busy client connected: {:?}",
        stopped.elapsed()
    );

    // The notice is somewhere in what the relay sent, among the PeerGones.
    let mut told = false;
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            while let Some((frame, used)) = decode(&buf).expect("decodable") {
                if matches!(frame, Frame::Restarting { .. }) {
                    told = true;
                }
                buf.drain(..used);
            }
            match read.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await;
    writer.abort();
    assert!(ended.is_ok(), "the connection was left open");
    assert!(told, "the busy client was closed without being told why");
}

/// #707: the notice must reach a client even when the relay closes with a
/// backlog queued for it and the client's own packets still arriving.
///
/// Closing a socket with unread data in its receive buffer makes the kernel
/// reset the connection, and on Linux a reset also discards whatever the
/// closing side had written but not yet sent: here, the backlog with the
/// notice at its end. The client keeps a small receive buffer and stops
/// reading for a while, so that backlog builds up in the relay's send buffer,
/// keeps sending throughout, and starts reading again just after the relay is
/// told to stop. The relay must hold the socket open, reading and discarding,
/// until the client has had the chance to read it all.
#[tokio::test]
async fn a_notice_behind_a_backlog_survives_the_close() {
    let alice = identity(0x23);
    let h = start("shutdown-backlog", &[(&alice, "acme")]).await;
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .set_recv_buffer_size(4096)
        .expect("small receive buffer");
    let tcp = socket.connect(h.addr).await.expect("connect");
    let (mut a, _) = connect_over(&h, tcp).await;
    handshake(&h, &mut a, &alice).await;

    // Every packet is to a peer that is not there, so the relay answers each
    // with a `PeerGone`: a steady stream back to a client that is not reading.
    let payload = [7u8; 64];
    let packet = Frame::SendPacket {
        dst_id: [9; ID_LEN],
        payload: &payload,
    }
    .to_vec();
    let (mut read, mut write) = tokio::io::split(a.tls);
    let writer = tokio::spawn(async move {
        loop {
            if write.write_all(&packet).await.is_err() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let mut buf = a.buf;
    let reader = async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let mut chunk = [0u8; 4096];
        let mut told = false;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                while let Some((frame, used)) = decode(&buf).expect("decodable") {
                    told |= matches!(frame, Frame::Restarting { .. });
                    buf.drain(..used);
                }
                if told {
                    return;
                }
                match read.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
        .await;
        told
    };
    let ((), told) = tokio::join!(h.shut_down(), reader);
    writer.abort();
    assert!(told, "the notice was lost to the close");
}

#[tokio::test]
async fn a_ping_is_answered() {
    let alice = identity(0x21);
    let h = start("ping", &[(&alice, "acme")]).await;
    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;

    let token = [1, 2, 3, 4, 5, 6, 7, 8];
    a.send(&Frame::Ping(&token).to_vec()).await;
    let got = a.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(frame, Frame::Pong(&token));
}

#[tokio::test]
async fn an_offline_peer_produces_peer_gone() {
    let alice = identity(0x21);
    let bob = identity(0x22);
    // Bob is rostered but never connects.
    let h = start("gone", &[(&alice, "acme"), (&bob, "acme")]).await;
    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;

    let payload = [1u8; 32];
    a.send(
        &Frame::SendPacket {
            dst_id: nid(&bob),
            payload: &payload,
        }
        .to_vec(),
    )
    .await;

    let got = a.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::PeerGone {
            peer_id: nid(&bob),
            reason: karst_estavelle_proto::Reason::NotHere,
        }
    );
}

#[tokio::test]
async fn an_unrostered_node_is_closed_without_a_reason() {
    // §10: uniform rejection. The relay closes; it does not send a Close
    // frame, and it does not say whether the id was unknown or the signature
    // wrong, because either answer is a membership oracle.
    let alice = identity(0x21);
    let stranger = identity(0x99);
    let h = start("stranger", &[(&alice, "acme")]).await;

    let (mut c, _) = connect(&h).await;
    let mut client = ClientHandshake::new(
        Role::Client,
        nid(&stranger),
        h.relay.estavelle_id(),
        h.relay.public_key().to_vec(),
        [7; 32],
    );
    let hello_bytes = c.frame().await;
    let (hello, _) = decode(&hello_bytes).expect("decodes").expect("complete");
    let auth = client.on_relay_hello(&hello, &stranger).expect("signs");
    c.send(&auth).await;

    // The relay closes. Nothing is written first.
    let mut chunk = [0u8; 256];
    let n = c.tls.read(&mut chunk).await.unwrap_or(0);
    assert_eq!(n, 0, "the relay said something: {:?}", &chunk[..n]);
}

#[tokio::test]
async fn a_plain_get_is_refused_without_becoming_a_ponor_connection() {
    // A health checker or a scanner hitting the path must get an HTTP answer,
    // not a binary protocol.
    let alice = identity(0x21);
    let h = start("plain", &[(&alice, "acme")]).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.clone()).expect("trust");
    let provider = tls::provider().expect("provider");
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(h.addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("relay.test").expect("name");
    let mut tls = connector.connect(name, tcp).await.expect("tls");

    tls.write_all(b"GET /ponor HTTP/1.1\r\nHost: relay.test\r\n\r\n")
        .await
        .expect("write");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 400 "), "{text}");
}

#[tokio::test]
async fn a_request_for_another_path_is_a_404() {
    let alice = identity(0x21);
    let h = start("path", &[(&alice, "acme")]).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(h.ca.clone()).expect("trust");
    let provider = tls::provider().expect("provider");
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(h.addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("relay.test").expect("name");
    let mut tls = connector.connect(name, tcp).await.expect("tls");

    tls.write_all(b"GET /metrics HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\nUpgrade: ponor\r\n\r\n")
        .await
        .expect("write");
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 404 "), "{text}");
}

#[tokio::test]
async fn a_reconnecting_node_replaces_its_old_connection() {
    // §7.6, over real sockets: the old connection is closed and the new one
    // receives the traffic. Refusing the new one instead would black-hole a
    // node whose old TCP connection is a half-open zombie.
    let alice = identity(0x21);
    let bob = identity(0x22);
    let h = start("replace", &[(&alice, "acme"), (&bob, "acme")]).await;

    let (mut a1, _) = connect(&h).await;
    handshake(&h, &mut a1, &alice).await;

    let (mut a2, _) = connect(&h).await;
    handshake(&h, &mut a2, &alice).await;

    // The first connection is told why and then closed.
    let closed = a1.frame().await;
    let (frame, _) = decode(&closed).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::Close(karst_estavelle_proto::Reason::Replaced),
        "the replaced connection was not told"
    );

    // Traffic for Alice now reaches the second connection.
    let (mut b, _) = connect(&h).await;
    handshake(&h, &mut b, &bob).await;
    let payload = [9u8; 16];
    b.send(
        &Frame::SendPacket {
            dst_id: nid(&alice),
            payload: &payload,
        }
        .to_vec(),
    )
    .await;

    let got = a2.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::RecvPacket {
            src_id: nid(&bob),
            payload: &payload,
        }
    );
}

#[tokio::test]
async fn a_frame_split_across_reads_is_reassembled() {
    // The failure a socket-free test cannot see: TCP is a byte stream and a
    // 1372-byte frame does not arrive atomically just because it was written
    // that way.
    let alice = identity(0x21);
    let bob = identity(0x22);
    let h = start("split", &[(&alice, "acme"), (&bob, "acme")]).await;

    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;
    let (mut b, _) = connect(&h).await;
    handshake(&h, &mut b, &bob).await;

    let payload = [0x77; 1336];
    let bytes = Frame::SendPacket {
        dst_id: nid(&bob),
        payload: &payload,
    }
    .to_vec();

    // One byte, a pause, then the rest.
    a.send(&bytes[..1]).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    a.send(&bytes[1..7]).await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    a.send(&bytes[7..]).await;

    let got = b.frame().await;
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::RecvPacket {
            src_id: nid(&alice),
            payload: &payload,
        }
    );
}

#[tokio::test]
async fn two_frames_in_one_write_are_both_delivered() {
    let alice = identity(0x21);
    let bob = identity(0x22);
    let h = start("coalesced", &[(&alice, "acme"), (&bob, "acme")]).await;

    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;
    let (mut b, _) = connect(&h).await;
    handshake(&h, &mut b, &bob).await;

    let mut both = Vec::new();
    for n in 0u8..2 {
        let payload = [n; 64];
        both.extend_from_slice(
            &Frame::SendPacket {
                dst_id: nid(&bob),
                payload: &payload,
            }
            .to_vec(),
        );
    }
    a.send(&both).await;

    for n in 0u8..2 {
        let got = b.frame().await;
        let (frame, _) = decode(&got).expect("decodes").expect("complete");
        match frame {
            Frame::RecvPacket { payload, .. } => assert_eq!(payload, &[n; 64]),
            other => panic!("expected RecvPacket, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_frame_bundled_with_the_handshake_reply_is_delivered_without_further_traffic() {
    // Regression: `drive()` used to consume its initial buffer only after a
    // *subsequent* read arrived, so a frame a peer sent in the same segment
    // as `ClientAuth` — or, over a mesh link, in the same read as
    // `RelayAuth` — sat unprocessed until something else was sent on the
    // same connection. On a fresh connection with nothing else queued in
    // either direction, that could be indefinitely.
    let alice = identity(0x51);
    let bob = identity(0x52);
    let h = start("bundled", &[(&alice, "acme"), (&bob, "acme")]).await;

    let (mut b, _) = connect(&h).await;
    handshake(&h, &mut b, &bob).await;

    let (mut a, _) = connect(&h).await;
    let mut client = ClientHandshake::new(
        Role::Client,
        nid(&alice),
        h.relay.estavelle_id(),
        h.relay.public_key().to_vec(),
        [0x5a; 32],
    );
    let hello_bytes = a.frame().await;
    let (hello, _) = decode(&hello_bytes).expect("decodes").expect("complete");
    let auth = client
        .on_relay_hello(&hello, &alice)
        .expect("client signs the hello");

    // `ClientAuth` and Alice's first `SendPacket`, in one write — the relay
    // must not need anything past this to admit her *and* forward it.
    let payload = [0x9a; 96];
    let mut bundle = auth;
    bundle.extend_from_slice(
        &Frame::SendPacket {
            dst_id: nid(&bob),
            payload: &payload,
        }
        .to_vec(),
    );
    a.send(&bundle).await;

    let got = tokio::time::timeout(std::time::Duration::from_secs(2), b.frame())
        .await
        .expect("the bundled frame was never processed");
    let (frame, _) = decode(&got).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::RecvPacket {
            src_id: nid(&alice),
            payload: &payload,
        }
    );
}

/// Fetch one path from the metrics listener and return the whole response.
async fn scrape(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect to metrics");
    let request = format!("GET {path} HTTP/1.1\r\nHost: relay.test\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("send request");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.expect("read response");
    String::from_utf8_lossy(&out).into_owned()
}

/// **The metrics endpoint against a relay that has actually carried traffic.**
///
/// The unit tests render a `Snapshot` somebody constructed. This asserts the
/// numbers come from the hub — a forwarded packet has to move them — which is
/// the half a rendering test cannot reach, and the half that breaks when the
/// counters are wired to the wrong place.
#[tokio::test]
async fn the_metrics_endpoint_counts_traffic_the_relay_carried() {
    let alice = identity(0x51);
    let bob = identity(0x52);
    let h = start("metrics-traffic", &[(&alice, "acme"), (&bob, "acme")]).await;

    let before = scrape(h.metrics_addr, "/metrics").await;
    assert!(before.starts_with("HTTP/1.1 200 OK"), "{before}");
    assert!(
        before.contains("\nkarst_relay_frames_in_total 0\n"),
        "a fresh relay should have carried nothing: {before}"
    );

    let (mut a, _) = connect(&h).await;
    handshake(&h, &mut a, &alice).await;
    let (mut b, _) = connect(&h).await;
    handshake(&h, &mut b, &bob).await;

    let payload = [0xab; 64];
    a.send(
        &Frame::SendPacket {
            dst_id: nid(&bob),
            payload: &payload,
        }
        .to_vec(),
    )
    .await;
    let _ = b.frame().await;

    let after = scrape(h.metrics_addr, "/metrics").await;
    assert!(
        after.contains("\nkarst_relay_clients 2\n"),
        "two clients should be connected: {after}"
    );
    assert!(
        !after.contains("\nkarst_relay_frames_in_total 0\n"),
        "a forwarded frame should have moved the counter: {after}"
    );
    assert!(
        after.contains("Content-Type: text/plain; version=0.0.4"),
        "the exposition format must be declared: {after}"
    );
}

/// Anything that is not `GET /metrics` is a 404.
///
/// A relay's metrics listener is not a web server. Every path it answers is a
/// path somebody has to reason about, so it answers exactly one.
#[tokio::test]
async fn the_metrics_listener_answers_only_its_own_path() {
    let alice = identity(0x53);
    let h = start("metrics-404", &[(&alice, "acme")]).await;
    for path in ["/", "/roster", "/metrics/../roster"] {
        let response = scrape(h.metrics_addr, path).await;
        assert!(
            response.starts_with("HTTP/1.1 404"),
            "{path} was answered with {response}"
        );
    }
}

/// **Two relays mesh, and a packet crosses between them.**
///
/// The unit tests decide *when* to dial. This asserts the whole path: TLS out,
/// the HTTP upgrade, a Ponor handshake with `role = MESH`, presence gossip, and
/// a `Forward` delivered to a client on the other relay. It is the only place
/// the outbound half is exercised at all — `serve` accepts a TLS *server*
/// stream and a dialing relay holds a *client* one, so this is also what keeps
/// the generalized connection loop honest.
#[tokio::test]
async fn two_relays_mesh_and_a_packet_crosses() {
    let alice = identity(0x61);
    let bob = identity(0x62);

    // Two relays, each rostering both clients and each other.
    let mut left = start_meshable("mesh-left", &[(&alice, "acme"), (&bob, "acme")]).await;
    let right = start_meshable("mesh-right", &[(&alice, "acme"), (&bob, "acme")]).await;
    left.mesh_with(&right);

    // Alice on the left relay, Bob on the right.
    let (mut a, _) = connect(&left.harness).await;
    handshake(&left.harness, &mut a, &alice).await;
    let (mut b, _) = connect(&right.harness).await;
    handshake(&right.harness, &mut b, &bob).await;

    // Presence has to propagate before the left relay knows where Bob is.
    // Retried rather than slept on a fixed delay: §8 makes presence advisory
    // and eventually consistent, so the test asserts convergence rather than
    // a timing assumption.
    let payload = [0x7e; 96];
    let mut delivered = None;
    for _ in 0..40 {
        a.send(
            &Frame::SendPacket {
                dst_id: nid(&bob),
                payload: &payload,
            }
            .to_vec(),
        )
        .await;
        if let Ok(bytes) =
            tokio::time::timeout(std::time::Duration::from_millis(250), b.frame()).await
        {
            delivered = Some(bytes);
            break;
        }
    }

    let bytes = delivered.expect("the packet never crossed the mesh");
    let (frame, _) = decode(&bytes).expect("decodes").expect("complete");
    assert_eq!(
        frame,
        Frame::RecvPacket {
            src_id: nid(&alice),
            payload: &payload,
        },
        "the far relay delivered something other than Alice's packet"
    );
}

/// **§8's regional boundary, which is a bandwidth argument rather than a
/// security one.**
///
/// Cross-region relay-to-relay forwarding would make every relay's bandwidth
/// spendable by every other region's operator, so a relay refuses both to dial
/// and to admit a mesh peer whose region differs. Enforced rather than trusted
/// to the configuration: a foreign relay in the mesh list is then a mistake
/// that shows up at once, not a slow bandwidth transfer nobody attributes to
/// it.
///
/// It guards a misconfiguration, not a hostile operator — whoever writes one
/// file writes the other — and the test says so because the code does.
#[tokio::test]
async fn a_mesh_peer_in_another_region_is_refused() {
    let alice = identity(0x71);
    let bob = identity(0x72);

    let mut left = start_meshable("region-left", &[(&alice, "acme"), (&bob, "acme")]).await;
    let right = start_meshable("region-right", &[(&alice, "acme"), (&bob, "acme")]).await;
    // Both relays run in the default region; the roster claims otherwise.
    left.mesh_with_region(&right, "us-east");

    let (mut a, _) = connect(&left.harness).await;
    handshake(&left.harness, &mut a, &alice).await;
    let (mut b, _) = connect(&right.harness).await;
    handshake(&right.harness, &mut b, &bob).await;

    // Long enough for several dial attempts at the minimum backoff, so this is
    // "refused" rather than "had not got round to it yet".
    for _ in 0..12 {
        a.send(
            &Frame::SendPacket {
                dst_id: nid(&bob),
                payload: &[0x5c; 32],
            }
            .to_vec(),
        )
        .await;
        if let Ok(bytes) =
            tokio::time::timeout(std::time::Duration::from_millis(250), b.frame()).await
        {
            let (frame, _) = decode(&bytes).expect("decodes").expect("complete");
            panic!("a packet crossed a regional boundary: {frame:?}");
        }
    }
}
