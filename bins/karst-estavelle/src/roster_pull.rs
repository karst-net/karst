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

    read_response(&mut BufReader::new(stream)).await
}

/// The most roster this relay accepts in one response. Each admitted node
/// is one ML-DSA-87 key, about 3.5 KB in base64, so this leaves room for
/// well over ten thousand nodes. It bounds memory against a misbehaving or
/// hostile server, which could otherwise name any `Content-Length`.
const MAX_ROSTER_BYTES: usize = 64 * 1024 * 1024;

/// How the response body is delimited, from its headers.
enum Framing {
    Length(usize),
    Chunked,
}

/// Read one HTTP/1.1 response: the status line, the headers, then the body,
/// delimited by `Content-Length` or chunked transfer encoding. Returns the
/// body and whether the [`RETIRING_HEADER`] marked this relay retiring.
///
/// Neither framing is an error, not an empty body. Control renders a roster
/// small enough to buffer with a `Content-Length`, and a larger one, such as
/// any roster with a few nodes in it, as chunked (Go's server, and Caddy in
/// front of it). Treating a missing `Content-Length` as zero used to replace
/// the roster with an empty file, which admits nobody. Refusing it keeps the
/// previous roster in place until the next tick.
///
/// Never reads to EOF: that demands a graceful TLS `close_notify` before
/// EOF, which not every server (or proxy in front of one) sends on an
/// ordinary `Connection: close`, and this must not depend on one.
async fn read_response<R>(reader: &mut R) -> Result<(Vec<u8>, bool), String>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .map_err(|e| format!("read status line: {e}"))?;
    let status_line = status_line.trim().to_owned();

    let mut content_length = None;
    let mut chunked = false;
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
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| format!("malformed Content-Length: {value:?}"))?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112 §6.1: chunked, when present, is the final coding.
            chunked = value
                .rsplit(',')
                .next()
                .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("chunked"));
        } else if name.eq_ignore_ascii_case(RETIRING_HEADER) {
            retiring = value == "1";
        }
    }

    if !(status_line.starts_with("HTTP/1.1 2") || status_line.starts_with("HTTP/1.0 2")) {
        return Err(format!("control plane rejected the pull: {status_line}"));
    }
    // RFC 9112 §6.3: Transfer-Encoding overrides Content-Length.
    let framing = match (chunked, content_length) {
        (true, _) => Framing::Chunked,
        (false, Some(length)) => Framing::Length(length),
        (false, None) => {
            return Err(
                "response has neither Content-Length nor chunked transfer encoding; \
                 keeping the previous roster"
                    .to_owned(),
            )
        }
    };
    let body = match framing {
        Framing::Length(length) => {
            if length > MAX_ROSTER_BYTES {
                return Err(format!(
                    "roster of {length} bytes exceeds the {MAX_ROSTER_BYTES}-byte limit"
                ));
            }
            let mut body = vec![0u8; length];
            reader
                .read_exact(&mut body)
                .await
                .map_err(|e| format!("read body: {e}"))?;
            body
        }
        Framing::Chunked => read_chunked(reader).await?,
    };
    Ok((body, retiring))
}

/// Decode a chunked body (RFC 9112 §7.1): hex-sized chunks, each followed by
/// CRLF, ending with a zero-size chunk and optional trailers, which are read
/// and ignored.
async fn read_chunked<R>(reader: &mut R) -> Result<Vec<u8>, String>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        let read = reader
            .read_line(&mut size_line)
            .await
            .map_err(|e| format!("read chunk size: {e}"))?;
        if read == 0 {
            return Err("chunked body ended before its last chunk".to_owned());
        }
        // A chunk extension (";name=value") may follow the size.
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("malformed chunk size: {size_hex:?}"))?;
        if size == 0 {
            loop {
                let mut trailer = String::new();
                let read = reader
                    .read_line(&mut trailer)
                    .await
                    .map_err(|e| format!("read trailer: {e}"))?;
                if read == 0 || trailer == "\r\n" {
                    return Ok(body);
                }
            }
        }
        if size > MAX_ROSTER_BYTES - body.len() {
            return Err(format!(
                "chunked roster exceeds the {MAX_ROSTER_BYTES}-byte limit"
            ));
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .await
            .map_err(|e| format!("read chunk: {e}"))?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|e| format!("read chunk terminator: {e}"))?;
        if &crlf != b"\r\n" {
            return Err("chunk is not followed by CRLF".to_owned());
        }
    }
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

    async fn parse(response: &[u8]) -> Result<(Vec<u8>, bool), String> {
        let mut reader = response;
        read_response(&mut reader).await
    }

    #[tokio::test]
    async fn a_content_length_body_is_read_exactly() {
        let (body, retiring) = parse(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nrosterTRAILING")
            .await
            .expect("parses");
        assert_eq!(body, b"roster");
        assert!(!retiring);
    }

    /// The live bug: a roster with a few nodes in it is several kilobytes,
    /// which Go's server, and Caddy in front of it, send chunked.
    #[tokio::test]
    async fn a_chunked_body_is_decoded_with_extensions_and_trailers() {
        let (body, retiring) = parse(
            b"HTTP/1.1 200 OK\r\nKarst-Estavelle-Retiring: 1\r\nTransfer-Encoding: chunked\r\n\r\n\
              a;ext=1\r\n[[client]]\r\n\
              B\r\n\nidentity_p\r\n\
              0\r\nX-Trailer: ignored\r\n\r\n",
        )
        .await
        .expect("parses");
        assert_eq!(body, b"[[client]]\nidentity_p");
        assert!(retiring);
    }

    #[tokio::test]
    async fn chunked_wins_over_content_length() {
        let (body, _) = parse(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        )
        .await
        .expect("parses");
        assert_eq!(body, b"abc");
    }

    #[tokio::test]
    async fn an_explicit_zero_length_is_an_empty_body() {
        let (body, _) = parse(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("parses");
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn a_success_without_framing_is_refused_not_read_as_empty() {
        let err = parse(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nroster")
            .await
            .expect_err("refused");
        assert!(err.contains("neither Content-Length"), "{err}");
    }

    #[tokio::test]
    async fn malformed_and_truncated_chunks_are_refused() {
        for (response, expect) in [
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"[..],
                "malformed chunk size",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab"[..],
                "read chunk",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXY0\r\n\r\n"[..],
                "not followed by CRLF",
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"[..],
                "ended before its last chunk",
            ),
        ] {
            let err = parse(response).await.expect_err("refused");
            assert!(err.contains(expect), "{expect}: {err}");
        }
    }

    #[tokio::test]
    async fn an_oversized_roster_is_refused_before_allocating() {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_ROSTER_BYTES + 1
        );
        let err = parse(header.as_bytes()).await.expect_err("refused");
        assert!(err.contains("exceeds"), "{err}");
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            MAX_ROSTER_BYTES + 1
        );
        let err = parse(chunked.as_bytes()).await.expect_err("refused");
        assert!(err.contains("exceeds"), "{err}");
    }

    /// A real TLS server, pinned the same way production pins a
    /// self-signed control plane -- end to end through `pull_once` itself,
    /// not just its two halves separately. Confirms both directions the
    /// plan calls for: a successful pull replaces the file, and a failed
    /// one leaves the previous contents exactly as they were.
    #[tokio::test]
    async fn a_successful_pull_replaces_the_file_and_a_failed_one_leaves_it_untouched() {
        let (cfg, server) = serve_responses(&[
            "200 OK\r\nContent-Length: 9\r\n\r\nroster-v1",
            "500 Oops\r\nContent-Length: 0\r\n\r\n",
            "200 OK\r\nKarst-Estavelle-Retiring: 1\r\ncontent-length: 9\r\n\r\nroster-v2",
            "200 OK\r\nContent-Length: 9\r\n\r\nroster-v3",
        ])
        .await;
        let (dir, roster_path) = seeded_roster(line!());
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

    /// The live bug, end to end through TLS: control sends any roster with a
    /// few nodes in it chunked, and a response with no framing at all must
    /// leave the previous roster in place, never empty it.
    #[tokio::test]
    async fn a_chunked_pull_is_decoded_and_an_unframed_one_keeps_the_roster() {
        let (cfg, server) = serve_responses(&[
            "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nroste\r\n4\r\nr-v1\r\n0\r\n\r\n",
            "200 OK\r\n\r\nroster-v2",
        ])
        .await;
        let (dir, roster_path) = seeded_roster(line!());
        let tls = crate::tls::webpki_client_config_with_extra_pem(cfg.ca_pem.as_deref())
            .expect("client TLS config");
        let identity = Identity::from_seed(&[9; crate::sign::SEED_LEN]);

        pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect("a chunked pull succeeds");
        assert_eq!(std::fs::read(&roster_path).expect("read"), b"roster-v1");

        let err = pull_once(&cfg, &tls, &identity, &roster_path)
            .await
            .expect_err("an unframed pull fails");
        assert!(err.contains("neither Content-Length"), "{err}");
        assert_eq!(
            std::fs::read(&roster_path).expect("read"),
            b"roster-v1",
            "an unframed response must not empty the roster"
        );

        server.await.expect("server task");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real TLS server, pinned the same way production pins a self-signed
    /// control plane, that answers one connection per entry of `responses`
    /// (each the part of a response after "HTTP/1.1 ") in order.
    async fn serve_responses(
        responses: &'static [&'static str],
    ) -> (RosterPullConfig, tokio::task::JoinHandle<()>) {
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
            for status in responses {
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
        let cfg = RosterPullConfig {
            control_url: format!("https://127.0.0.1:{port}"),
            interval_secs: 25,
            ca_pem: Some(cert.cert.pem()),
        };
        (cfg, server)
    }

    /// A fresh directory holding a roster file seeded with "original".
    fn seeded_roster(tag: u32) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-roster-pull-test-{}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let roster_path = dir.join("roster.toml");
        std::fs::write(&roster_path, b"original").expect("seed");
        (dir, roster_path)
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
