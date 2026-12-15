// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Pull this relay's own current admission roster from the control plane
//! and overwrite its local roster file with it — the non-co-located
//! counterpart of `karst-control`'s own file-based writer
//! (`roster::Refresher` on the Go side).
//!
//! **Pull, not push**, unlike `telemetry`/`usage`: the roster this relay
//! ends up with is the control plane's own answer, not something this
//! relay asserts about itself.
//!
//! **Best-effort**, matching every other periodic loop in this crate
//! (`roster_loop`, `telemetry_loop`): a failed pull is logged and retried
//! next tick, leaving the existing file (and its own reload loop) exactly
//! as they were, never fatal.
//!
//! **Atomic replace.** `roster_loop`'s own reload reads this same file
//! concurrently; writing a sibling temp file and renaming it into place
//! means that read never sees a half-written roster.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;

use crate::config::RosterPull as RosterPullConfig;
use crate::server::Ctx;
use crate::sign::{roster_pull_signing_input, Identity};

/// The response header by which control says it has marked this relay
/// retiring (ADR-0080, #684): `1` when it has. Absent means not retiring.
/// A header rather than part of the roster, so the roster file's format and
/// every older relay reading it stay as they were.
pub const RETIRING_HEADER: &str = "karst-estavelle-retiring";

/// How long a whole pull — connect, TLS, request, response — may take
/// before this tick gives up. `telemetry_loop`'s own reasoning: a stalled
/// DNS lookup or a slow TLS handshake is exactly the failure mode this
/// bounds, not the ordinary case.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Pull one roster every `cfg.interval_secs`, until the process ends, and
/// record on `ctx` whether control says this relay is retiring.
pub async fn roster_pull_loop(cfg: RosterPullConfig, ctx: Arc<Ctx>, roster_path: PathBuf) {
    let tls = match crate::tls::webpki_client_config_with_extra_pem(cfg.ca_pem.as_deref()) {
        Ok(tls) => tls,
        Err(e) => {
            eprintln!("karst-estavelle: roster_pull: {e}; not pulling a roster this run");
            return;
        }
    };
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.interval_secs));
    loop {
        tick.tick().await;
        match tokio::time::timeout(
            REQUEST_TIMEOUT,
            pull_once(&cfg, &tls, &ctx.identity, &roster_path),
        )
        .await
        {
            Ok(Ok(retiring)) => {
                if ctx.set_retiring(retiring) {
                    eprintln!(
                        "karst-estavelle: roster_pull: control {} this relay retiring",
                        if retiring {
                            "has marked"
                        } else {
                            "no longer marks"
                        }
                    );
                }
            }
            Ok(Err(e)) => eprintln!("karst-estavelle: roster_pull: {e}"),
            Err(_) => eprintln!("karst-estavelle: roster_pull: timed out"),
        }
    }
}

async fn pull_once(
    cfg: &RosterPullConfig,
    tls: &Arc<rustls::ClientConfig>,
    identity: &Identity,
    roster_path: &Path,
) -> Result<bool, String> {
    let (host, port) = parse_authority(&cfg.control_url)?;
    let estavelle_id = identity.estavelle_id();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();
    // Fits an i64 for millennia; roster_pull_signing_input's own layout
    // (and the Go side it must match) is i64 to begin with.
    #[allow(clippy::cast_possible_wrap)]
    let timestamp_i64 = timestamp as i64;

    let msg = roster_pull_signing_input(&estavelle_id, timestamp_i64);
    let signature = identity
        .sign_roster_pull(&msg)
        .map_err(|e| format!("sign: {e}"))?;

    let estavelle_id_b64 = Base64UrlUnpadded::encode_string(&estavelle_id);
    let signature_b64 = Base64::encode_string(&signature);
    let body = format!(
        "{{\"estavelle_id\":\"{estavelle_id_b64}\",\"timestamp\":{timestamp},\
         \"signature\":\"{signature_b64}\"}}"
    );
    // control_url carries its own path prefix (deployed as
    // "https://host:port/api") -- every route this binary calls lives
    // under the "/api" subrouter server-side (boot.go's own
    // PathPrefix(apiPrefix)), the same reason enroll_url concatenates onto
    // control_api_base instead of assuming it's bare host:port. Dropping
    // this prefix, as an earlier version of this function did, is
    // invisible until a real pull against a real deployment 404s --
    // parse_authority deliberately discards it for the TCP connection, so
    // it has to be added back here for the request line.
    let path = format!(
        "{}/karst/v1/estavelles/{estavelle_id_b64}/roster",
        url_path_prefix(&cfg.control_url)?
    );

    let (roster, retiring) = post(&host, port, tls, &path, &body).await?;
    replace_atomically(roster_path, &roster)?;
    Ok(retiring)
}

/// Connect, send one HTTPS POST, and return the response body — unlike
/// `telemetry::post`, which discards it: the body here is the whole
/// point, not a fire-and-forget acknowledgment — and whether the
/// [`RETIRING_HEADER`] said this relay is retiring.
async fn post(
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    path: &str,
    body: &str,
) -> Result<(Vec<u8>, bool), String> {
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|e| format!("server name: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(tls));
    let mut stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| format!("tls: {e}"))?;

    let request = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;

    // Read the status line and headers, then exactly Content-Length body
    // bytes — never read_to_end: that demands a graceful TLS close_notify
    // before EOF, which not every server (or proxy in front of one) sends
    // on an ordinary Connection: close, and this must not depend on one.
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| format!("read status line: {e}"))?;
    let status_line = status_line.trim().to_owned();

    let mut content_length = 0usize;
    let mut retiring = false;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read header: {e}"))?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value
                .parse()
                .map_err(|_| format!("malformed Content-Length: {value:?}"))?;
        } else if name.eq_ignore_ascii_case(RETIRING_HEADER) {
            retiring = value == "1";
        }
    }

    if !(status_line.starts_with("HTTP/1.1 2") || status_line.starts_with("HTTP/1.0 2")) {
        return Err(format!("control plane rejected the pull: {status_line}"));
    }
    let mut body = vec![0u8; content_length];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| format!("read body: {e}"))?;
    Ok((body, retiring))
}

/// Writes `contents` to a sibling temp file, then renames it over `path` —
/// `roster_loop`'s own concurrent reload must never observe a half-written
/// file, the same reason the Go side's `roster.WriteFile` does the same.
fn replace_atomically(path: &Path, contents: &[u8]) -> Result<(), String> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("roster"),
        std::process::id()
    ));
    std::fs::write(&tmp, contents).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// Split a `https://host[:port]` control-plane URL into what
/// [`TcpStream::connect`] and TLS SNI each need — identical to
/// `telemetry::parse_authority`; kept local rather than shared since
/// moving it would touch a module this crate's tests already pin against.
fn parse_authority(control_url: &str) -> Result<(String, u16), String> {
    let authority = control_url
        .strip_prefix("https://")
        .ok_or_else(|| format!("control_url {control_url:?} must start with https://"))?
        .split('/')
        .next()
        .unwrap_or_default();
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse()
                .map_err(|_| format!("control_url {control_url:?} has an invalid port"))?;
            Ok((host.to_owned(), port))
        }
        None => Ok((authority.to_owned(), 443)),
    }
}

/// The path portion of a `https://host[:port][/path]` control-plane URL,
/// with any trailing slash trimmed off -- "" when there is none. Every
/// request path this module builds is `{this}/karst/v1/...`, so a bare
/// `https://host:port` `control_url` (no path at all) still produces the
/// correct `/karst/v1/...` with no leading double slash.
fn url_path_prefix(control_url: &str) -> Result<String, String> {
    let rest = control_url
        .strip_prefix("https://")
        .ok_or_else(|| format!("control_url {control_url:?} must start with https://"))?;
    match rest.find('/') {
        Some(idx) => Ok(rest[idx..].trim_end_matches('/').to_owned()),
        None => Ok(String::new()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::*;
    use rustls::pki_types::pem::PemObject as _;

    #[test]
    fn a_control_url_with_no_port_defaults_to_443() {
        assert_eq!(
            parse_authority("https://control.example.com").expect("parses"),
            ("control.example.com".to_owned(), 443)
        );
    }

    #[test]
    fn a_non_https_control_url_is_refused() {
        assert!(parse_authority("http://control.example.com").is_err());
    }

    #[test]
    fn url_path_prefix_extracts_the_deployed_api_path() {
        assert_eq!(
            url_path_prefix("https://204.57.25.202:33073/api").expect("parses"),
            "/api"
        );
    }

    #[test]
    fn url_path_prefix_is_empty_for_a_bare_authority() {
        assert_eq!(
            url_path_prefix("https://control.example.com").expect("parses"),
            ""
        );
    }

    #[test]
    fn url_path_prefix_trims_a_trailing_slash() {
        assert_eq!(
            url_path_prefix("https://control.example.com/api/").expect("parses"),
            "/api"
        );
    }

    #[test]
    fn replace_atomically_writes_the_new_contents() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-roster-pull-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("roster.toml");
        std::fs::write(&path, b"old").expect("seed");

        replace_atomically(&path, b"new").expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_atomically_leaves_no_temp_file_behind() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-roster-pull-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("roster.toml");

        replace_atomically(&path, b"new").expect("replace");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("roster.toml")]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real TLS server, pinned the same way production pins a
    /// self-signed control plane -- end to end through `pull_once` itself,
    /// not just its two halves separately. Confirms both directions the
    /// plan calls for: a successful pull replaces the file, and a failed
    /// one leaves the previous contents exactly as they were.
    #[tokio::test]
    async fn a_successful_pull_replaces_the_file_and_a_failed_one_leaves_it_untouched() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("certificate");
        let server_tls =
            rustls::ServerConfig::builder_with_provider(crate::tls::provider().expect("provider"))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::from_pem_slice(
                        cert.signing_key.serialize_pem().as_bytes(),
                    )
                    .expect("private key"),
                )
                .expect("server TLS config");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let port = listener.local_addr().expect("address").port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let server = tokio::spawn(async move {
            for status in [
                "200 OK\r\nContent-Length: 9\r\n\r\nroster-v1",
                "500 Oops\r\nContent-Length: 0\r\n\r\n",
                "200 OK\r\nKarst-Estavelle-Retiring: 1\r\ncontent-length: 9\r\n\r\nroster-v2",
                "200 OK\r\nContent-Length: 9\r\n\r\nroster-v3",
            ] {
                let (tcp, _) = listener.accept().await.expect("accept");
                let tls = acceptor.accept(tcp).await.expect("TLS accept");
                let mut stream = BufReader::new(tls);
                loop {
                    let mut line = Vec::new();
                    stream
                        .read_until(b'\n', &mut line)
                        .await
                        .expect("read header");
                    if line == b"\r\n" {
                        break;
                    }
                }
                stream
                    .get_mut()
                    .write_all(format!("HTTP/1.1 {status}").as_bytes())
                    .await
                    .expect("write response");
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-roster-pull-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let roster_path = dir.join("roster.toml");
        std::fs::write(&roster_path, b"original").expect("seed");

        let cfg = RosterPullConfig {
            control_url: format!("https://127.0.0.1:{port}"),
            interval_secs: 25,
            ca_pem: Some(cert.cert.pem()),
        };
        let tls = crate::tls::webpki_client_config_with_extra_pem(cfg.ca_pem.as_deref())
            .expect("client TLS config");
        let identity = Identity::from_seed(&[9; crate::sign::SEED_LEN]);

        let retiring = pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect("first pull succeeds");
        assert_eq!(std::fs::read(&roster_path).expect("read"), b"roster-v1");
        assert!(!retiring, "no header means not retiring");

        let err = pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect_err("second pull fails");
        assert!(err.contains("500"), "{err}");
        assert_eq!(
            std::fs::read(&roster_path).expect("read"),
            b"roster-v1",
            "a failed pull must leave the previous roster exactly as it was"
        );

        // ADR-0080, #684: control says so in a header, in any case, and
        // only while it is true.
        let retiring = pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect("third pull succeeds");
        assert!(retiring, "the header marks the relay retiring");
        assert_eq!(std::fs::read(&roster_path).expect("read"), b"roster-v2");
        let retiring = pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect("fourth pull succeeds");
        assert!(!retiring, "and its absence unmarks it");

        server.await.expect("server task");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pins the real production bug: a deployed `control_url` carries its
    /// own path ("https://host:port/api", matching boot.go's
    /// `PathPrefix(apiPrefix).Subrouter()` server-side), and every request
    /// this module sends must land under it or the control plane 404s --
    /// exactly what happened against the live Denver allocation before
    /// `url_path_prefix` existed. The mock server here captures the actual
    /// request line instead of discarding it, which the preceding test
    /// never did, which is why that one never caught this.
    #[tokio::test]
    async fn a_pull_against_a_control_url_with_a_path_prefix_requests_the_prefixed_path() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("certificate");
        let server_tls =
            rustls::ServerConfig::builder_with_provider(crate::tls::provider().expect("provider"))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::from_pem_slice(
                        cert.signing_key.serialize_pem().as_bytes(),
                    )
                    .expect("private key"),
                )
                .expect("server TLS config");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let port = listener.local_addr().expect("address").port();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let tls = acceptor.accept(tcp).await.expect("TLS accept");
            let mut stream = BufReader::new(tls);
            let mut request_line = Vec::new();
            stream
                .read_until(b'\n', &mut request_line)
                .await
                .expect("read request line");
            loop {
                let mut line = Vec::new();
                stream
                    .read_until(b'\n', &mut line)
                    .await
                    .expect("read header");
                if line == b"\r\n" {
                    break;
                }
            }
            stream
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nroster-v1")
                .await
                .expect("write response");
            request_line
        });

        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-roster-pull-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let roster_path = dir.join("roster.toml");

        let cfg = RosterPullConfig {
            control_url: format!("https://127.0.0.1:{port}/api"),
            interval_secs: 25,
            ca_pem: Some(cert.cert.pem()),
        };
        let tls = crate::tls::webpki_client_config_with_extra_pem(cfg.ca_pem.as_deref())
            .expect("client TLS config");
        let identity = Identity::from_seed(&[9; crate::sign::SEED_LEN]);

        pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect("pull succeeds");

        let request_line =
            String::from_utf8(server.await.expect("server task")).expect("request line is utf-8");
        assert!(
            request_line.starts_with("POST /api/karst/v1/estavelles/"),
            "request line {request_line:?} does not start with the control_url's own /api path prefix"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
