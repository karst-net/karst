// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Push this relay's own health/telemetry report over the KARST-CONTROL-v1
//! channel — ADR-0078, superseding `telemetry.rs`'s plain-HTTPS POST
//! (ADR-0021) for any deployment that has configured the channel pins.
//!
//! **Why this exists at all, rather than hardening the old HTTPS path**:
//! ADR-0078's own rationale, restated briefly — KARST-CONTROL-v1 keys every
//! session from an ML-KEM-768 encapsulation with no classical component to
//! downgrade to, so it already answers #662 for anything carried over it.
//! ADR-0021's HTTPS POST has no such inner layer; moving onto this channel
//! removes the exposure rather than configuring around it.
//!
//! **One-shot per report, not a held-open session.** Unlike `bins/karstd`'s
//! netmap connection — held open so the server can push a deprovisioning
//! notice between polls — a relay's report is the same fire-and-forget,
//! one-way push ADR-0021 already made it: nothing the server could push
//! back would mean anything to a relay, so there is nothing to stay
//! subscribed for. A fresh connection, authenticated by this relay's
//! already-registered identity, is opened and dropped every report tick,
//! matching ADR-0021's own stated reasoning for not bringing in a
//! heavier client.
//!
//! **Not a registration.** `present_identity` is always `false`: this
//! relay is not logging in for the first time, it is presenting the
//! `estavelle_id` its own registry entry already names — exactly the
//! identity `bootstrap.go`'s composed lookup (ADR-0078) resolves against
//! `estavellereg`, not the node store.

use std::sync::Arc;
use std::time::Duration;

use karst_control_client::transport::{
    pb, Connection, EncapRandomness, Error as TransportError, PushTelemetry, ServerPins,
    Signer as TransportSigner, Verifier as TransportVerifier, KIND_PUSH,
};
use prost::Message as _;
use tokio::sync::Notify;

use crate::cloud_location::{self, DetectedLocation};
use crate::config::Telemetry as TelemetryConfig;
use crate::server::Ctx;

/// Request kind byte this report is prefixed with — must match the Go
/// server's `control.KindEstavelleReport`. Opaque to `karst-control-client`
/// itself (see that crate's own doc comment on why `KIND_PUSH` alone is
/// shared): everything else a kind byte selects between is this crate's
/// business, not the transport's.
const KIND_ESTAVELLE_REPORT: u8 = 7;

/// How long one report — connect, handshake, request, response — may take
/// before this tick gives up. Same bound and same reasoning
/// `telemetry.rs::REQUEST_TIMEOUT` already has.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The relay's end of the KARST-CONTROL-v1 handshake signature — wraps
/// [`crate::sign::Identity`] rather than implementing the trait on it
/// directly, so this purpose-specific context (`sign_control_channel`)
/// can never be confused with `Identity`'s existing
/// `karst_estavelle_proto::Signer` impl (Ponor's own, differently-contexted
/// `sign` method) at a call site that forgets which trait bound it is
/// under.
struct ControlChannelSigner<'a>(&'a crate::sign::Identity);

impl TransportSigner for ControlChannelSigner<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        self.0.sign_control_channel(message)
    }

    fn public_key(&self) -> Vec<u8> {
        self.0.public_key().to_vec()
    }
}

/// Verifies the control plane's `ChannelHello` signature against the
/// operator-pinned verification key — the exact check `bins/karstd`'s own
/// `ServerVerifier` makes, duplicated rather than shared because the two
/// binaries do not otherwise depend on each other and a two-line ML-DSA-87
/// verify is not worth a new shared crate for.
#[derive(Debug)]
struct ServerVerifier;

impl TransportVerifier for ServerVerifier {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(pk) = <[u8; 2592]>::try_from(public_key) else {
            return false;
        };
        let Ok(sg) = <[u8; 4627]>::try_from(signature) else {
            return false;
        };
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk.into());
        let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sg.into()) else {
            return false;
        };
        vk.verify_with_context(message, b"karst-control-v1", &sig)
    }
}

/// Fill a buffer from the operating system's CSPRNG — `bins/karstd`'s own
/// `random_seed`, duplicated for the same "not worth a shared crate"
/// reason `ServerVerifier` above gives.
///
/// # Panics
/// If the OS entropy source fails — there is no safe fallback, the same
/// reasoning `karstd::random_seed`'s own doc comment gives.
fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    #[allow(clippy::panic)]
    if let Err(e) = getrandom::fill(&mut seed) {
        panic!("the OS entropy source failed ({e}); refusing to open a channel without it");
    }
    seed
}

/// The channel pins this relay's `[telemetry]` config carries, decoded —
/// `None` if either is unset, which tells the caller to keep using
/// ADR-0021's HTTPS path unchanged (see this module's own doc comment).
#[derive(Debug)]
pub struct Pins {
    server: ServerPins,
}

/// Decode `cfg`'s hex pins, if both are present. A malformed pin that *is*
/// present is a configuration error worth surfacing loudly at startup
/// (returned as `Err`), not silently falling back to the legacy path a
/// typo should not be able to select by accident.
///
/// # Errors
/// If a pin is set but is not valid hex of the expected length.
pub fn pins_from_config(cfg: &TelemetryConfig) -> Result<Option<Pins>, String> {
    let (Some(kem), Some(verify)) = (&cfg.control_kem_pin, &cfg.control_verify_pin) else {
        return Ok(None);
    };
    Ok(Some(Pins {
        server: ServerPins {
            static_kem: decode_hex(kem, "control_kem_pin")?,
            verify_key: decode_hex(verify, "control_verify_pin")?,
            minimum_version: cfg.control_minimum_version.unwrap_or(1),
        },
    }))
}

fn decode_hex(s: &str, field: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(format!("{field} has an odd number of hex digits"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| format!("{field} is not valid hex"))
        })
        .collect()
}

/// Push one report over the channel. Mirrors `telemetry.rs::report_once`'s
/// field-gathering exactly — same snapshot, same location probe, same RTT
/// histogram — only the transport differs.
///
/// # Errors
/// If the message cannot be encoded, or the channel cannot be opened or
/// does not accept the report.
pub async fn report_once(
    cfg: &TelemetryConfig,
    pins: &Pins,
    ctx: &Arc<Ctx>,
    location: Option<DetectedLocation>,
) -> Result<(), String> {
    let snapshot = ctx.snapshot();
    let bytes_total = snapshot
        .totals
        .bytes_in
        .saturating_add(snapshot.totals.bytes_out);
    let has_location = location.is_some();
    #[allow(clippy::cast_possible_truncation)] // see telemetry.rs::report_once's identical comment
    let (lat_e7, lon_e7) = (
        location.map_or(0, |l| (l.lat * crate::telemetry::E7).round() as i64),
        location.map_or(0, |l| (l.lon * crate::telemetry::E7).round() as i64),
    );

    let req = pb::KarstEstavelleReport {
        local_clients: snapshot.local_clients as u64,
        mesh_peers: snapshot.mesh_peers as u64,
        remote_clients: snapshot.remote_clients as u64,
        bytes_total,
        uptime_secs: snapshot.uptime_secs,
        has_location,
        lat_e7,
        lon_e7,
        rtt_under_20ms: snapshot.rtt.under_20ms,
        rtt_20_to_50ms: snapshot.rtt.ms_20_to_50,
        rtt_50_to_100ms: snapshot.rtt.ms_50_to_100,
        rtt_over_100ms: snapshot.rtt.over_100ms,
        resource_observation: resource_sample(),
    };

    let mut payload = Vec::with_capacity(1 + req.encoded_len());
    payload.push(KIND_ESTAVELLE_REPORT);
    payload.extend_from_slice(&req.encode_to_vec());

    let mut conn = open(&cfg.control_url, pins, &ctx.identity).await?;
    conn.request(&payload)
        .await
        .map(|_| ())
        .map_err(|e| transport_error_string(&e))
}

/// Open a channel authenticated as this relay. The control plane keeps one
/// session per identity, so callers must hold [`Ctx::control_session`] or
/// they cut each other off.
pub(crate) async fn open(
    control_url: &str,
    pins: &Pins,
    identity: &crate::sign::Identity,
) -> Result<Connection, String> {
    let randomness = EncapRandomness {
        statik: random_seed(),
        ephemeral: random_seed(),
    };
    Connection::open(
        control_url.to_owned(),
        &pins.server,
        identity.estavelle_id().to_vec(),
        &ControlChannelSigner(identity),
        &ServerVerifier,
        false, // not a registration -- see this module's own doc comment
        &randomness,
        KIND_PUSH,
        Arc::new(Notify::new()),
        Arc::new(PushTelemetry::default()),
    )
    .await
    .map_err(|e| transport_error_string(&e))
}

pub(crate) fn transport_error_string(e: &TransportError) -> String {
    format!("control channel: {e}")
}

/// This process's own CPU/memory, if the platform sampler has anything —
/// `None` of either field reports nothing at all (see
/// `karst_control.proto`'s `KarstEstavelleReport.resource_observation` doc
/// comment on why a tick with only one half available reports neither).
fn resource_sample() -> Option<pb::KarstResourceObservation> {
    use std::sync::Mutex;
    static SAMPLER: Mutex<Option<karst_procstat::Sampler>> = Mutex::new(None);
    let mut guard = SAMPLER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sample = guard
        .get_or_insert_with(karst_procstat::Sampler::new)
        .tick();
    match (sample.cpu_percent, sample.mem_percent) {
        (Some(cpu_percent), Some(mem_percent)) => Some(pb::KarstResourceObservation {
            cpu_percent,
            mem_percent,
        }),
        _ => None,
    }
}

/// Like `telemetry.rs::telemetry_loop`, but over the channel. Never
/// started unless `pins_from_config` found both pins -- `server.rs` picks
/// between this and the legacy loop once, at startup, and does not
/// re-check on every tick.
pub async fn channel_report_loop(cfg: TelemetryConfig, pins: Pins, ctx: Arc<Ctx>) {
    let location = cloud_location::detect(&cfg).await;
    let interval = Duration::from_secs(cfg.interval_secs);
    let mut retiring = ctx.retiring_updates();
    loop {
        // Waiting for the session is not part of the report's own time limit.
        let session = ctx.control_session.lock().await;
        match tokio::time::timeout(REQUEST_TIMEOUT, report_once(&cfg, &pins, &ctx, location)).await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("karst-estavelle: channel report: {e}"),
            Err(_) => eprintln!("karst-estavelle: channel report: timed out"),
        }
        drop(session);
        crate::telemetry::until_next_report(interval, &mut retiring).await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_rejects_an_odd_length() {
        assert!(decode_hex("abc", "field").is_err());
    }

    #[test]
    fn decode_hex_rejects_non_hex_characters() {
        assert!(decode_hex("zz", "field").is_err());
    }

    #[test]
    fn decode_hex_round_trips() {
        assert_eq!(
            decode_hex("00ff10", "field").unwrap(),
            vec![0x00, 0xff, 0x10]
        );
    }

    #[test]
    fn pins_from_config_is_none_when_either_pin_is_missing() {
        let mut cfg = test_telemetry_config();
        cfg.control_kem_pin = Some("00".repeat(1184));
        cfg.control_verify_pin = None;
        assert!(pins_from_config(&cfg).unwrap().is_none());
    }

    #[test]
    fn pins_from_config_decodes_both_pins_when_present() {
        let mut cfg = test_telemetry_config();
        cfg.control_kem_pin = Some("11".repeat(1184));
        cfg.control_verify_pin = Some("22".repeat(2592));
        let pins = pins_from_config(&cfg).unwrap().expect("pins present");
        assert_eq!(pins.server.static_kem, vec![0x11; 1184]);
        assert_eq!(pins.server.verify_key, vec![0x22; 2592]);
        assert_eq!(pins.server.minimum_version, 1);
    }

    fn test_telemetry_config() -> TelemetryConfig {
        TelemetryConfig {
            control_url: "https://control.example.com".to_owned(),
            interval_secs: 60,
            detect_location: false,
            control_kem_pin: None,
            control_verify_pin: None,
            control_minimum_version: None,
        }
    }
}
