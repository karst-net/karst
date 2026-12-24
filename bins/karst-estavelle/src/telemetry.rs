// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Push this relay's own health/throughput telemetry to the control plane —
//! ADR-0021.
//!
//! **Push, not pull, and hand-rolled HTTPS**, for the reasons the ADR gives:
//! a relay can already reach the control plane outbound, the reverse is a
//! materially stronger assumption for a self-hosted deployment, and a JSON
//! body over one POST does not earn a client-library dependency any more
//! than the metrics endpoint's response or `server.rs`'s own mesh dial do.
//!
//! **Best-effort.** A failed report is logged and retried next tick, never
//! fatal — matching every other periodic loop in this crate (`roster_loop`,
//! `reflect_loop`).
//!
//! **Aggregate only**, matching `metrics.rs`'s own disclosure posture: this
//! reports totals, never a per-node field.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::cloud_location::{self, DetectedLocation};
use crate::config::Telemetry as TelemetryConfig;
use crate::server::Ctx;
use crate::sign::CONTROL_API_PREFIX;

/// Degrees-to-E7 scale (ADR-0048) — Google's S2/`LatLng` convention, not
/// "microdegree" (×1e6). ~1.1 cm of precision at the equator, far more than
/// this needs; the point of the scale is a clean, lossless fixed-point
/// encoding for a cryptographically signed message, not the precision.
pub(crate) const E7: f64 = 1e7;

/// How long a whole report — connect, TLS, request, response — may take
/// before this tick gives up. Generous relative to a single request because
/// a stalled DNS lookup or a slow TLS handshake is exactly the failure mode
/// this bounds, not the ordinary case.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// How often a retiring relay reports (ADR-0080, #684), when its configured
/// interval is longer. A replacement waits for the old instance to report
/// that its clients have left; at the default 60 s interval that report
/// would arrive up to a minute after the last client did.
pub(crate) const RETIRING_INTERVAL: Duration = Duration::from_secs(5);

/// Wait until the next report is due: `interval` after the last one, or
/// [`RETIRING_INTERVAL`] while control has marked this relay retiring. A
/// change to that mark ends the wait at once, so a relay that has just been
/// marked retiring reports straight away instead of after the rest of a
/// long interval.
pub(crate) async fn until_next_report(interval: Duration, retiring: &mut watch::Receiver<bool>) {
    let wait = report_wait(interval, *retiring.borrow_and_update());
    tokio::select! {
        () = tokio::time::sleep(wait) => {}
        changed = retiring.changed() => {
            if changed.is_err() {
                // Nothing can mark it any more: wait the interval out.
                tokio::time::sleep(wait).await;
            }
        }
    }
}

/// The wait between two reports: [`RETIRING_INTERVAL`] while retiring,
/// unless the configured interval is shorter still.
fn report_wait(interval: Duration, retiring: bool) -> Duration {
    if retiring {
        interval.min(RETIRING_INTERVAL)
    } else {
        interval
    }
}

/// Push one report every `interval_secs`, until the process ends.
pub async fn telemetry_loop(cfg: TelemetryConfig, ctx: Arc<Ctx>) {
    let tls = match crate::tls::webpki_client_config() {
        Ok(tls) => tls,
        Err(e) => {
            eprintln!("karst-estavelle: telemetry: {e}; not reporting telemetry this run");
            return;
        }
    };
    // Detected once, not every tick: an instance does not change cloud
    // region mid-process, so re-probing on every report would only add
    // latency for an answer that cannot change — ADR-0048.
    let location = cloud_location::detect(&cfg).await;
    let interval = Duration::from_secs(cfg.interval_secs);
    let mut retiring = ctx.retiring_updates();
    loop {
        match tokio::time::timeout(REQUEST_TIMEOUT, report_once(&cfg, &tls, &ctx, location)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("karst-estavelle: telemetry: {e}"),
            Err(_) => eprintln!("karst-estavelle: telemetry: timed out"),
        }
        until_next_report(interval, &mut retiring).await;
    }
}

async fn report_once(
    cfg: &TelemetryConfig,
    tls: &Arc<rustls::ClientConfig>,
    ctx: &Arc<Ctx>,
    location: Option<DetectedLocation>,
) -> Result<(), String> {
    let (host, port) = parse_authority(&cfg.control_url)?;
    let estavelle_id = ctx.identity.estavelle_id();
    let snapshot = ctx.snapshot();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_secs();

    let local_clients = snapshot.local_clients as u64;
    let mesh_peers = snapshot.mesh_peers as u64;
    let remote_clients = snapshot.remote_clients as u64;
    let bytes_total = snapshot
        .totals
        .bytes_in
        .saturating_add(snapshot.totals.bytes_out);
    let uptime_secs = snapshot.uptime_secs;
    let rtt_under_20ms = snapshot.rtt.under_20ms;
    let rtt_20_to_50ms = snapshot.rtt.ms_20_to_50;
    let rtt_50_to_100ms = snapshot.rtt.ms_50_to_100;
    let rtt_over_100ms = snapshot.rtt.over_100ms;
    let has_location = location.is_some();
    // A valid lat/lon (-90..90, -180..180) scaled by E7 fits comfortably in
    // an i64 (max ~1.8e9) -- the truncation clippy warns about can't
    // actually occur for any coordinate region_to_location ever produces.
    #[allow(clippy::cast_possible_truncation)]
    let (lat_e7, lon_e7) = (
        location.map_or(0, |l| (l.lat * E7).round() as i64),
        location.map_or(0, |l| (l.lon * E7).round() as i64),
    );

    let msg = signing_input(
        &estavelle_id,
        timestamp,
        local_clients,
        mesh_peers,
        remote_clients,
        bytes_total,
        uptime_secs,
        has_location,
        lat_e7,
        lon_e7,
        rtt_under_20ms,
        rtt_20_to_50ms,
        rtt_50_to_100ms,
        rtt_over_100ms,
    );

    let signature = ctx
        .identity
        .sign_telemetry(&msg)
        .map_err(|e| format!("sign: {e}"))?;

    let relay_id_b64 = Base64UrlUnpadded::encode_string(&estavelle_id);
    let signature_b64 = Base64::encode_string(&signature);

    let body = format!(
        "{{\"estavelle_id\":\"{relay_id_b64}\",\"timestamp\":{timestamp},\
         \"local_clients\":{local_clients},\"mesh_peers\":{mesh_peers},\
         \"remote_clients\":{remote_clients},\"bytes_total\":{bytes_total},\
         \"uptime_secs\":{uptime_secs},\"has_location\":{has_location},\
         \"lat_e7\":{lat_e7},\"lon_e7\":{lon_e7},\
         \"rtt_under_20ms\":{rtt_under_20ms},\"rtt_20_to_50ms\":{rtt_20_to_50ms},\
         \"rtt_50_to_100ms\":{rtt_50_to_100ms},\"rtt_over_100ms\":{rtt_over_100ms},\
         \"signature\":\"{signature_b64}\"}}"
    );

    let path = telemetry_path(&relay_id_b64);
    post(&host, port, tls, &path, &body).await
}

/// The server routes relay telemetry at
/// `/api/karst/v1/estavelles/{estavelleId}/telemetry` (Go's
/// `estavelletelemetry.RegisterEndpoints`, under the `/api` subrouter).
/// `control_url` is an origin, so the whole path is built here.
fn telemetry_path(relay_id_b64: &str) -> String {
    format!("{CONTROL_API_PREFIX}/karst/v1/estavelles/{relay_id_b64}/telemetry")
}

/// Connect, send one HTTPS POST, and check the status line — nothing more.
/// The response body carries nothing this relay acts on; ADR-0021's report
/// is fire-and-forget.
async fn post(
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    path: &str,
    body: &str,
) -> Result<(), String> {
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

    let mut buf = [0u8; 512];
    let n = stream
        .read(&mut buf)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let response = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    let status = response.lines().next().unwrap_or_default();
    if status.starts_with("HTTP/1.1 2") || status.starts_with("HTTP/1.0 2") {
        Ok(())
    } else {
        Err(format!("control plane rejected the report: {status}"))
    }
}

/// ADR-0021/ADR-0048/ADR-0045's exact 136-byte signed message: `estavelle_id`
/// followed by thirteen big-endian `u64` fields (the original six, plus
/// `has_location`/`lat_e7`/`lon_e7` added by ADR-0048, plus §4a's four RTT
/// histogram buckets). Never the JSON body — JSON has no canonical
/// encoding, and a signature must cover bytes both sides construct
/// identically without agreeing on field order or whitespace.
///
/// Pure and deterministic, unlike the signature over it: this is what
/// `spec/vectors/estavelle-telemetry-v1.json` pins against
/// `relaytelemetry.signingInput` on the Go side, the same way
/// `karst-control-v1.json` pins `channel.SigningInput` rather than a
/// signature — ML-DSA-87 is hedged, so a signature is never reproducible
/// vector material, but the bytes it signs over always are.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn signing_input(
    estavelle_id: &[u8; 32],
    timestamp: u64,
    local_clients: u64,
    mesh_peers: u64,
    remote_clients: u64,
    bytes_total: u64,
    uptime_secs: u64,
    has_location: bool,
    lat_e7: i64,
    lon_e7: i64,
    rtt_under_20ms: u64,
    rtt_20_to_50ms: u64,
    rtt_50_to_100ms: u64,
    rtt_over_100ms: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(136);
    msg.extend_from_slice(estavelle_id);
    msg.extend_from_slice(&timestamp.to_be_bytes());
    msg.extend_from_slice(&local_clients.to_be_bytes());
    msg.extend_from_slice(&mesh_peers.to_be_bytes());
    msg.extend_from_slice(&remote_clients.to_be_bytes());
    msg.extend_from_slice(&bytes_total.to_be_bytes());
    msg.extend_from_slice(&uptime_secs.to_be_bytes());
    msg.extend_from_slice(&u64::from(has_location).to_be_bytes());
    // Bit-pattern reinterpretation (two's complement), not a value
    // conversion -- matching the Go side's identical `uint64(int64)` cast
    // in relaytelemetry.signingInput.
    msg.extend_from_slice(&lat_e7.cast_unsigned().to_be_bytes());
    msg.extend_from_slice(&lon_e7.cast_unsigned().to_be_bytes());
    msg.extend_from_slice(&rtt_under_20ms.to_be_bytes());
    msg.extend_from_slice(&rtt_20_to_50ms.to_be_bytes());
    msg.extend_from_slice(&rtt_50_to_100ms.to_be_bytes());
    msg.extend_from_slice(&rtt_over_100ms.to_be_bytes());
    msg
}

/// Split a `https://host[:port]` control-plane URL into what
/// [`TcpStream::connect`] and TLS SNI each need.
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

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn telemetry_goes_to_the_route_the_server_serves() {
        assert_eq!(
            telemetry_path("AAEC"),
            "/api/karst/v1/estavelles/AAEC/telemetry"
        );
    }

    #[test]
    fn a_retiring_relay_reports_more_often_but_never_less() {
        let minute = Duration::from_secs(60);
        assert_eq!(report_wait(minute, false), minute);
        assert_eq!(report_wait(minute, true), RETIRING_INTERVAL);
        let second = Duration::from_secs(1);
        assert_eq!(
            report_wait(second, true),
            second,
            "a shorter configured interval is kept"
        );
    }

    /// Marked retiring partway through a long wait, the relay reports at
    /// once rather than after the rest of the interval.
    #[tokio::test]
    async fn being_marked_retiring_ends_the_wait_for_the_next_report() {
        let (mark, mut retiring) = watch::channel(false);
        let marker = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            mark.send_replace(true);
            mark
        });
        let started = std::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(5),
            until_next_report(Duration::from_secs(60), &mut retiring),
        )
        .await
        .expect("the wait ended when the relay was marked retiring");
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(marker.await.expect("marker"));
    }

    #[test]
    fn a_control_url_with_no_port_defaults_to_443() {
        assert_eq!(
            parse_authority("https://control.example.com").expect("parses"),
            ("control.example.com".to_owned(), 443)
        );
    }

    #[test]
    fn a_control_url_with_a_port_uses_it() {
        assert_eq!(
            parse_authority("https://control.example.com:8443").expect("parses"),
            ("control.example.com".to_owned(), 8443)
        );
    }

    #[test]
    fn a_non_https_control_url_is_refused() {
        assert!(parse_authority("http://control.example.com").is_err());
    }

    #[test]
    fn a_trailing_path_is_ignored() {
        // config::Config::validate does not forbid one; parsing tolerates it
        // rather than posting to a mangled authority.
        assert_eq!(
            parse_authority("https://control.example.com/anything").expect("parses"),
            ("control.example.com".to_owned(), 443)
        );
    }
}
