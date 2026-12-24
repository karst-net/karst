// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! ADR-0082 across both languages: the relay as `server::run` starts it, real
//! clients, and the Go control plane's own roster writer, channel, handler
//! and store. Each side's unit tests stub the other, so only this shows that
//! they agree on node ids, account references, digests and acknowledgments.
//!
//! `#[ignore]`d because it needs a Go toolchain:
//!
//! ```sh
//! cargo test -p karst-estavelle --test traffic_audit_interop -- --ignored
//! ```

#![cfg(unix)]
#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use karst_estavelle::sign::{node_id, Identity, PonorVerifier, SEED_LEN};
use karst_estavelle::tls;
use karst_estavelle_proto::{frame::decode, ClientHandshake, Frame, Role};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

struct Killed(Child);
impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_server() -> PathBuf {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bin = repo.join("target/karst-testserver-traffic-audit");
    let build = Command::new("go")
        .args(["build", "-o"])
        .arg(&bin)
        .arg("./management/internals/karst/testserver/")
        .current_dir(repo.join("server"))
        .output()
        .expect("run `go build` (is the Go toolchain installed?)");
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    bin
}

/// Start the control plane and return what it says about itself.
fn start_server(bin: &Path, fixture: &Path) -> (Killed, serde_json::Value) {
    let mut child = Command::new(bin)
        .arg("--traffic-audit")
        .arg(fixture)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn the control plane");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let child = Killed(child);
    (child, serde_json::from_str(&line).expect("ready line"))
}

fn http_get(addr: &str, path: &str) -> String {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).unwrap();
    out
}

fn usage(server: &serde_json::Value, account: &str) -> serde_json::Value {
    let reply = http_get(
        server["api"].as_str().unwrap(),
        &format!("/usage?account={account}"),
    );
    // Go may chunk a longer body; the JSON is one line of it either way.
    let json = reply
        .lines()
        .find(|line| line.starts_with('{'))
        .unwrap_or_else(|| panic!("no JSON in {reply}"));
    serde_json::from_str(json).unwrap()
}

/// Bytes (in, out) per node handle.
fn totals(usage: &serde_json::Value) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    for sample in usage["samples"].as_array().into_iter().flatten() {
        let total: &mut (u64, u64) = out
            .entry(sample["SourceNodeID"].as_str().unwrap().to_owned())
            .or_default();
        total.0 += sample["BytesIn"].as_u64().unwrap();
        total.1 += sample["BytesOut"].as_u64().unwrap();
    }
    out
}

fn metric(addr: &str, name: &str) -> u64 {
    http_get(addr, "/metrics")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
        .unwrap_or_else(|| panic!("no {name}"))
}

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Client {
    tls: TlsStream<TcpStream>,
    buf: Vec<u8>,
}

impl Client {
    async fn connect(port: u16, ca: &Path, relay: &Identity, node: &Identity) -> Self {
        let config = tls::client_config(ca).expect("client tls");
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("relay.test").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::clone(&config))
            .connect(name, tcp)
            .await
            .expect("tls");
        tls.write_all(
            b"GET /ponor HTTP/1.1\r\nHost: relay.test\r\nConnection: Upgrade\r\n\
              Upgrade: ponor\r\nPonor-Version: 1\r\n\r\n",
        )
        .await
        .unwrap();
        let mut c = Self {
            tls,
            buf: Vec::new(),
        };
        let head = loop {
            c.read_more().await;
            if let Some(i) = c.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        c.buf.drain(..head);

        let mut handshake = ClientHandshake::new(
            Role::Client,
            node_id(node.public_key()),
            relay.estavelle_id(),
            relay.public_key().to_vec(),
            [0x5a; 32],
        );
        let hello = c.frame().await;
        let (hello, _) = decode(&hello).unwrap().unwrap();
        let auth = handshake.on_relay_hello(&hello, node).expect("hello");
        c.tls.write_all(&auth).await.unwrap();
        let reply = c.frame().await;
        let (reply, _) = decode(&reply).unwrap().unwrap();
        handshake
            .on_relay_auth(&reply, &PonorVerifier)
            .expect("relay auth");
        c
    }

    async fn read_more(&mut self) {
        let mut chunk = [0u8; 4096];
        let n = self.tls.read(&mut chunk).await.unwrap();
        assert_ne!(n, 0, "the relay closed the connection");
        self.buf.extend_from_slice(&chunk[..n]);
    }

    async fn frame(&mut self) -> Vec<u8> {
        loop {
            if let Some((_, used)) = decode(&self.buf).unwrap() {
                return self.buf.drain(..used).collect();
            }
            self.read_more().await;
        }
    }

    /// Send `count` packets to `to` and wait until all have arrived.
    async fn send_to(&mut self, to: &mut Self, dst: &Identity, count: usize) {
        let packet = Frame::SendPacket {
            dst_id: node_id(dst.public_key()),
            payload: &[0xcd; 1000],
        }
        .to_vec();
        for _ in 0..count {
            self.tls.write_all(&packet).await.unwrap();
        }
        let mut arrived = 0;
        while arrived < count {
            let bytes = to.frame().await;
            if let Some((Frame::RecvPacket { .. }, _)) = decode(&bytes).unwrap() {
                arrived += 1;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Go toolchain"]
#[allow(clippy::too_many_lines)]
async fn usage_reaches_its_account_exactly_once_across_a_control_plane_outage() {
    let bin = build_server();
    let dir = TempDir(std::env::temp_dir().join(format!("karst-audit-interop-{}", free_port())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let path = |name: &str| dir.0.join(name);

    let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()]).unwrap();
    std::fs::write(path("relay.crt"), cert.cert.pem()).unwrap();
    std::fs::write(path("relay.pem"), cert.signing_key.serialize_pem()).unwrap();
    let relay = Identity::load_or_create(&path("relay.key")).unwrap();
    let node = |seed| Identity::from_seed(&[seed; SEED_LEN]);
    let (alice, bob, carol, dave) = (node(1), node(2), node(3), node(4));

    let fixture = path("fixture.json");
    let key = |id: &Identity| Base64::encode_string(id.public_key());
    std::fs::write(
        &fixture,
        serde_json::json!({
            "listen": format!("127.0.0.1:{}", free_port()),
            "database": path("control.db"),
            "roster": path("roster.toml"),
            "estavelle": key(&relay),
            "clients": [
                {"key": key(&alice), "account": "acme"},
                {"key": key(&bob), "account": "acme"},
                {"key": key(&carol), "account": "globex"},
                {"key": key(&dave), "account": "globex"},
            ],
        })
        .to_string(),
    )
    .unwrap();
    let (server, ready) = start_server(&bin, &fixture);

    let (port, metrics) = (free_port(), format!("127.0.0.1:{}", free_port()));
    let spool = path("spool");
    let toml = |name: &str| path(name).display().to_string();
    // Parsed but not validated: `validate` insists on an https:// control
    // plane, and the test server speaks the channel over plain HTTP/2.
    let cfg = karst_estavelle::config::Config::parse(&format!(
        "listen = \"127.0.0.1:{port}\"\nidentity_key = \"{}\"\nroster = \"{}\"\n\
         tls_cert = \"{}\"\ntls_key = \"{}\"\n\n\
         [metrics]\nlisten = \"{metrics}\"\n\n\
         [telemetry]\ncontrol_url = \"http://{}\"\ninterval_secs = 10\n\
         control_kem_pin = \"{}\"\ncontrol_verify_pin = \"{}\"\n\n\
         [traffic_audit]\nspool_dir = \"{}\"\nwindow_secs = 10\n",
        toml("relay.key"),
        toml("roster.toml"),
        toml("relay.crt"),
        toml("relay.pem"),
        ready["address"].as_str().unwrap(),
        ready["static_kem"].as_str().unwrap(),
        ready["verify_key"].as_str().unwrap(),
        spool.display(),
    ))
    .unwrap();
    let estavelle = tokio::spawn(async move { karst_estavelle::server::run(&cfg).await });
    wait_for("the relay", Duration::from_secs(10), || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
            && std::net::TcpStream::connect(&metrics).is_ok()
    });

    let ca = path("relay.crt");
    let mut a = Client::connect(port, &ca, &relay, &alice).await;
    let mut b = Client::connect(port, &ca, &relay, &bob).await;
    let mut c = Client::connect(port, &ca, &relay, &carol).await;
    let mut d = Client::connect(port, &ca, &relay, &dave).await;
    a.send_to(&mut b, &bob, 20).await;
    c.send_to(&mut d, &dave, 5).await;
    wait_for("the first window", Duration::from_secs(25), || {
        totals(&usage(&ready, "acme")).len() == 2
    });

    drop(server);
    a.send_to(&mut b, &bob, 30).await;
    let batches = || {
        std::fs::read_dir(&spool)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|x| x == "batch")
            })
            .count()
    };
    wait_for("windows to queue up", Duration::from_secs(30), || {
        batches() >= 2
    });
    let (_server, ready) = start_server(&bin, &fixture);
    wait_for("the backlog", Duration::from_secs(30), || batches() == 0);

    // The last bytes are delivered on the way out, not at the next window.
    a.send_to(&mut b, &bob, 7).await;
    drop((a, b, c, d));
    wait_for("the clients to go", Duration::from_secs(10), || {
        metric(&metrics, "karst_relay_clients ") == 0
    });
    let want = (
        metric(&metrics, "karst_relay_bytes_in_total "),
        metric(&metrics, "karst_relay_bytes_out_total "),
    );
    // `run` stops on a signal to the process, which is this test.
    let pid = std::process::id().to_string();
    assert!(Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    estavelle.await.unwrap().expect("a clean stop");
    assert_eq!(batches(), 0, "the last window was not delivered");

    let handle = |id: &Identity| Base64::encode_string(&node_id(id.public_key()));
    let (acme, globex) = (usage(&ready, "acme"), usage(&ready, "globex"));
    let (acme_totals, globex_totals) = (totals(&acme), totals(&globex));
    let mut nodes: Vec<_> = acme_totals.keys().cloned().collect();
    let mut expected = vec![handle(&alice), handle(&bob)];
    nodes.sort();
    expected.sort();
    assert_eq!(nodes, expected, "acme sees its own nodes and no others");
    assert_eq!(globex_totals.len(), 2);
    assert!(acme_totals[&handle(&alice)].0 >= 57 * 1000);
    assert!(acme_totals[&handle(&bob)].1 >= 57 * 1000);

    let got = acme_totals
        .values()
        .chain(globex_totals.values())
        .fold((0, 0), |sum, n| (sum.0 + n.0, sum.1 + n.1));
    assert_eq!(got, want, "every byte the relay counted, once");
    let gaps = &acme["reporters"][0]["Gaps"];
    assert_eq!(gaps.as_array().map(Vec::len), Some(0), "{gaps}");
}
