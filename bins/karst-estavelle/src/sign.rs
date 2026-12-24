// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The relay's ML-DSA-87 identity — `spec/ponor-v1.md` §5.2 and §5.5.

use std::path::Path;

use rand_core::{TryCryptoRng, TryRng};

use karst_estavelle_proto::consts::{IDENTITY_PK_LEN, ID_LEN, SIG_LEN};
use karst_estavelle_proto::{Signer, Verifier};
use sha2::{Digest, Sha256};

/// FIPS 204 context string.
///
/// Distinct from `CONTROL_CHANNEL_CTX` below, and that is load-bearing
/// rather than tidy: ADR-0078 has this crate's own identity key sign under
/// both contexts now (Ponor here, the control channel there), so without
/// separation a signature produced for one protocol would be a valid value
/// in the other. (A node's control-channel signature uses the *same*
/// context string under its own, separate key — domain separation is about
/// one key's signature not being replayable across purposes, not about two
/// different keys never sharing a context, which is exactly what makes one
/// shared channel protocol usable by more than one kind of identity.)
const CTX: &[u8] = b"ponor-v1";

/// FIPS 204 context string for a relay's self-reported telemetry — ADR-0021.
///
/// A third purpose for the same identity key, alongside `CTX` (Ponor) and
/// `karst-control-v1` (the node control channel, a different key entirely but
/// the same context string this crate must never reuse). Domain separation is
/// what lets one key sign for more than one purpose without a signature for
/// one ever being mistaken for the other.
const TELEMETRY_CTX: &[u8] = b"karst-estavelle-telemetry-v1";
/// FIPS 204 context string for the KARST-CONTROL-v1 channel — ADR-0078,
/// ADR-0011. **Must byte-match the Go server's `identity.ControlContext`**:
/// this is the same context a node's own control-channel signature uses
/// under its own key, since `channel.Accept`'s verifier is generic over
/// whichever identity `node_id` resolved to (see `CTX`'s own doc comment
/// above for why reusing this string is safe despite `TELEMETRY_CTX`'s
/// older warning).
const CONTROL_CHANNEL_CTX: &[u8] = b"karst-control-v1";
/// Separate accounting purpose; a telemetry report can never be replayed as
/// a billing batch under the same relay identity.
pub const USAGE_CTX: &[u8] = b"karst-estavelle-usage-v1";
/// Fresh transport requests bind a nonce, time, route, and body separately
/// from the immutable batch signature used for retry identity.
pub const USAGE_UPLOAD_CTX: &[u8] = b"karst-estavelle-usage-upload-v1";
pub const USAGE_UPLOAD_METHOD: &str = "POST";
pub const USAGE_UPLOAD_PATH: &str = "/karst/v1/usage/estavelle-batches";
/// Relay-side managed cap grants are a distinct identity-key use.
pub const CREDIT_REQUEST_CTX: &[u8] = b"karst-estavelle-credit-request-v1";
/// A relay's own signed pull of its current admission roster — the remote
/// counterpart of karst-control's co-located file-based writer. Keep in
/// sync with Go's identity.EstavelleRosterContext.
const ROSTER_PULL_CTX: &[u8] = b"karst-estavelle-roster-v1";
pub const CREDIT_REQUEST_PATH: &str = "/karst/v1/billing/estavelle-credits";
pub const CREDIT_SURRENDER_CTX: &[u8] = b"karst-estavelle-credit-surrender-v1";
pub const CREDIT_SURRENDER_PATH: &str = "/karst/v1/billing/estavelle-credits/";
/// The control server mounts every relay-signed route under its `/api`
/// subrouter (Go's `estavelleusage.APIPrefix`), and the upload and credit
/// origins are bare `https://host[:port]`. The prefix goes on the request
/// line only: the signed transcripts above name the bare route, exactly as
/// the server rebuilds them, so adding it changes no signature.
pub const CONTROL_API_PREFIX: &str = "/api";

/// Domain label for a relay identifier — §5.2.
const ESTAVELLE_ID_LABEL: &[u8] = b"karst-estavelle-id-v1";

/// Domain label for a node identifier. The same value as the KARST-CONTROL
/// handle (§5.1); the handle is its base64 presentation.
const NODE_ID_LABEL: &[u8] = b"karst-node-handle-v1";

/// Seed from which the identity key is expanded.
pub const SEED_LEN: usize = 32;

/// `SHA-256("karst-estavelle-id-v1" ‖ relay_identity_pk)`.
#[must_use]
pub fn estavelle_id(identity_pk: &[u8]) -> [u8; ID_LEN] {
    let mut h = Sha256::new();
    h.update(ESTAVELLE_ID_LABEL);
    h.update(identity_pk);
    h.finalize().into()
}

/// `SHA-256("karst-node-handle-v1" ‖ identity_pk)`.
///
/// Separate label from [`estavelle_id`], and the disjointness is what makes §8's
/// role separation structural: a node id can never be found in the mesh
/// directory, so a role-confused `ClientAuth` fails on the lookup.
#[must_use]
pub fn node_id(identity_pk: &[u8]) -> [u8; ID_LEN] {
    let mut h = Sha256::new();
    h.update(NODE_ID_LABEL);
    h.update(identity_pk);
    h.finalize().into()
}

/// Errors loading an identity.
#[derive(Debug)]
pub enum Error {
    /// The seed file could not be read or written.
    Io(std::io::Error),
    /// The seed file is not 32 hex-encoded bytes.
    Malformed(String),
    /// The seed file is readable by somebody other than its owner.
    Permissions(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "identity: {e}"),
            Self::Malformed(m) | Self::Permissions(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// The relay's signing identity.
///
/// §5.2: this MUST NOT be the same key as any node identity, even when the
/// relay is co-located with the coordination server. The type system cannot
/// enforce that across process boundaries, so the seed lives in its own file
/// with its own path and [`Identity::load_or_create`] never reads a node's.
pub struct Identity {
    signing: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>,
    public: Vec<u8>,
    id: [u8; ID_LEN],
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The id, not the key: it names the relay in a log line without
        // printing 2592 bytes, and the private half never renders at all.
        f.debug_struct("Identity")
            .field("estavelle_id", &hex(&self.id))
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Expand an identity from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let signing = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&(*seed).into());
        let public = signing.verifying_key().encode().to_vec();
        let id = estavelle_id(&public);
        Self {
            signing,
            public,
            id,
        }
    }

    /// Load the seed, creating one on first run.
    ///
    /// # Errors
    /// [`Error::Permissions`] if an existing file is readable beyond its owner,
    /// [`Error::Malformed`] if it is not 32 hex bytes, [`Error::Io`] otherwise.
    pub fn load_or_create(path: &Path) -> Result<Self, Error> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                check_permissions(path)?;
                let seed = unhex(text.trim())?;
                let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| {
                    Error::Malformed(format!("{}: seed is not 32 bytes", path.display()))
                })?;
                Ok(Self::from_seed(&seed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut seed = [0u8; SEED_LEN];
                getrandom::fill(&mut seed)
                    .map_err(|e| Error::Io(std::io::Error::other(format!("no entropy: {e}"))))?;
                write_secret(path, &hex(&seed))?;
                Ok(Self::from_seed(&seed))
            }
            Err(source) => Err(Error::Io(source)),
        }
    }

    /// This relay's 32-byte identifier — §5.2.
    #[must_use]
    pub const fn estavelle_id(&self) -> [u8; ID_LEN] {
        self.id
    }

    /// The ML-DSA-87 verification key, for publication in the relay registry.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Sign a telemetry report — ADR-0021. Under `TELEMETRY_CTX`, never
    /// `CTX`: the same key signs Ponor handshakes, and without a distinct
    /// context a captured telemetry signature would verify as a handshake
    /// signature over the same bytes, and vice versa.
    ///
    /// # Errors
    /// If the operating system's CSPRNG cannot be read.
    pub fn sign_telemetry(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_randomized(message, TELEMETRY_CTX, &mut OsEntropy)
            .map_err(|_| "signing the telemetry report failed")?;
        Ok(sig.encode().to_vec())
    }

    /// Sign a KARST-CONTROL-v1 `ChannelInit` transcript — ADR-0078. Under
    /// `CONTROL_CHANNEL_CTX`, never `CTX`/`TELEMETRY_CTX`/any other context
    /// this key signs under. Deterministic, matching `bins/karstd`'s own
    /// `impl Signer for Identity` for this exact context — verification does
    /// not care which signing mode produced a valid signature, but matching
    /// the existing implementation here keeps the two from drifting into
    /// having a visible difference that invites someone to ask why.
    ///
    /// # Errors
    /// If signing fails.
    pub fn sign_control_channel(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_deterministic(message, CONTROL_CHANNEL_CTX)
            .map_err(|_| "signing the control channel handshake failed")?;
        Ok(sig.encode().to_vec())
    }

    /// Sign a roster-pull request — the remote counterpart of
    /// karst-control's own co-located roster writer. Under
    /// `ROSTER_PULL_CTX`, never `TELEMETRY_CTX` or `CTX`: a captured pull
    /// request must not verify as a telemetry report or a Ponor handshake
    /// over the same bytes, and vice versa.
    ///
    /// # Errors
    /// If the operating system's CSPRNG cannot be read.
    pub fn sign_roster_pull(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_randomized(message, ROSTER_PULL_CTX, &mut OsEntropy)
            .map_err(|_| "signing the roster pull request failed")?;
        Ok(sig.encode().to_vec())
    }

    /// Sign an accounting envelope under its own domain-separated context.
    /// # Errors
    /// If the operating system's CSPRNG cannot be read.
    pub fn sign_usage(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_randomized(message, USAGE_CTX, &mut OsEntropy)
            .map_err(|_| "signing the usage batch failed")?;
        Ok(sig.encode().to_vec())
    }

    /// Sign one fresh upload request; retries retain batch bytes but use a new
    /// nonce and signature.
    /// # Errors
    /// If the operating system's CSPRNG cannot be read.
    pub fn sign_usage_upload(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_randomized(message, USAGE_UPLOAD_CTX, &mut OsEntropy)
            .map_err(|_| "signing the usage upload request failed")?;
        Ok(sig.encode().to_vec())
    }

    /// Sign one idempotent byte-credit reservation for an authorized mapping.
    /// # Errors
    /// If the operating system's CSPRNG cannot be read.
    pub fn sign_credit_request(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_randomized(message, CREDIT_REQUEST_CTX, &mut OsEntropy)
            .map_err(|_| "signing the relay credit request failed")?;
        Ok(sig.encode().to_vec())
    }

    /// Sign a final consumed-byte report for an issued relay credit grant.
    /// # Errors
    /// If the operating system's CSPRNG cannot be read.
    pub fn sign_credit_surrender(
        &self,
        message: &[u8],
    ) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_randomized(message, CREDIT_SURRENDER_CTX, &mut OsEntropy)
            .map_err(|_| "signing the relay credit surrender failed")?;
        Ok(sig.encode().to_vec())
    }
}

/// Canonical signed message for a roster-pull request: `estavelle_id`
/// (32 bytes) followed by one big-endian 8-byte timestamp. Keep in sync
/// with Go's estavelleroster.signingInput. Never the JSON request body —
/// JSON has no canonical encoding, and a signature must cover bytes both
/// sides construct identically.
#[must_use]
pub fn roster_pull_signing_input(estavelle_id: &[u8; ID_LEN], timestamp: i64) -> Vec<u8> {
    let mut message = Vec::with_capacity(ID_LEN + 8);
    message.extend_from_slice(estavelle_id);
    // Bit-pattern reinterpretation (two's complement), not a value
    // conversion -- matching telemetry::signing_input's identical cast.
    message.extend_from_slice(&timestamp.cast_unsigned().to_be_bytes());
    message
}

/// Canonical fresh transport transcript for one immutable batch upload.
/// Keep in sync with the Go relayusage.UploadSigningInput implementation.
#[must_use]
pub fn usage_upload_signing_input(
    timestamp_micros: u64,
    nonce: &[u8; 32],
    encoded_batch: &[u8],
) -> Vec<u8> {
    let digest = Sha256::digest(encoded_batch);
    let mut message = Vec::with_capacity(64 + encoded_batch.len());
    message.extend_from_slice(b"karst-estavelle-usage-upload-request-v1\0");
    for field in [USAGE_UPLOAD_METHOD, USAGE_UPLOAD_PATH] {
        let Ok(length) = u16::try_from(field.len()) else {
            return Vec::new();
        };
        message.extend_from_slice(&length.to_be_bytes());
        message.extend_from_slice(field.as_bytes());
    }
    message.extend_from_slice(&timestamp_micros.to_be_bytes());
    message.extend_from_slice(nonce);
    message.extend_from_slice(&digest);
    message
}

/// Canonical cross-language transcript for one idempotent relay credit request.
/// Keep in sync with Go's `relayusage.CreditRequest.SigningInput`.
#[must_use]
pub fn credit_request_signing_input(
    estavelle_id: &str,
    deployment_id: &str,
    mapping_version: &str,
    generation: &str,
    request_id: &str,
    requested_bytes: u64,
) -> Vec<u8> {
    let fields = [
        "POST",
        CREDIT_REQUEST_PATH,
        estavelle_id,
        deployment_id,
        mapping_version,
        generation,
        request_id,
    ];
    let mut message =
        Vec::with_capacity(64 + fields.iter().map(|field| field.len()).sum::<usize>());
    message.extend_from_slice(b"karst-estavelle-credit-request-v1\0");
    for field in fields {
        let Ok(length) = u16::try_from(field.len()) else {
            return Vec::new();
        };
        message.extend_from_slice(&length.to_be_bytes());
        message.extend_from_slice(field.as_bytes());
    }
    message.extend_from_slice(&requested_bytes.to_be_bytes());
    message
}

/// Canonical cross-language transcript for returning the unused portion of a
/// relay credit grant. Keep in sync with Go's `CreditSurrender.SigningInput`.
#[must_use]
pub fn credit_surrender_signing_input(
    grant_id: &str,
    estavelle_id: &str,
    deployment_id: &str,
    mapping_version: &str,
    generation: &str,
    consumed_bytes: u64,
) -> Vec<u8> {
    let path = format!("{CREDIT_SURRENDER_PATH}{grant_id}/surrender");
    let consumed_bytes = consumed_bytes.to_string();
    let fields = [
        "POST",
        path.as_str(),
        grant_id,
        estavelle_id,
        deployment_id,
        mapping_version,
        generation,
        &consumed_bytes,
    ];
    let mut message =
        Vec::with_capacity(64 + fields.iter().map(|field| field.len()).sum::<usize>());
    message.extend_from_slice(b"karst-estavelle-credit-surrender-v1\0");
    for field in fields {
        let Ok(length) = u16::try_from(field.len()) else {
            return Vec::new();
        };
        message.extend_from_slice(&length.to_be_bytes());
        message.extend_from_slice(field.as_bytes());
    }
    message
}

impl Signer for Identity {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        // **Hedged**, per §5.5. FIPS 204 permits either form; the randomized
        // one does not hand a fault-injection attacker a repeatable target.
        //
        // Note that `karstd`'s control-channel signer uses `sign_deterministic`
        // while `karst-control-v1.md` §6.3 carries the same SHOULD. That
        // divergence is real and predates this file; it is not copied here.
        let sig = self
            .signing
            .sign_randomized(message, CTX, &mut OsEntropy)
            .map_err(|_| "signing the Ponor handshake failed")?;
        Ok(sig.encode().to_vec())
    }
}

/// The operating system's CSPRNG, as `ml-dsa` wants it.
///
/// `rand_core` 0.10 ships no `OsRng`, and pulling in `rand` for one function
/// would add a dependency tree to call `getrandom` — which is already here.
/// Fifteen lines is the cheaper trade.
struct OsEntropy;

/// `getrandom::Error` does not implement `std::error::Error`, which
/// `TryRng::Error` requires.
#[derive(Debug)]
pub struct EntropyFailure(getrandom::Error);

impl std::fmt::Display for EntropyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the operating system refused entropy: {}", self.0)
    }
}

impl std::error::Error for EntropyFailure {}

impl TryRng for OsEntropy {
    type Error = EntropyFailure;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).map_err(EntropyFailure)
    }
}

// Sound: `getrandom` is the platform CSPRNG.
impl TryCryptoRng for OsEntropy {}

/// Verifies a peer's ML-DSA-87 signature against a key from the roster or the
/// relay registry.
#[derive(Debug, Clone, Copy)]
pub struct PonorVerifier;

impl Verifier for PonorVerifier {
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        // Both arrive from the wire or from a roster file, so every failure is
        // `false` rather than a panic.
        let Ok(pk) = <[u8; IDENTITY_PK_LEN]>::try_from(public_key) else {
            return false;
        };
        let Ok(sg) = <[u8; SIG_LEN]>::try_from(signature) else {
            return false;
        };
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk.into());
        let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sg.into()) else {
            return false;
        };
        vk.verify_with_context(message, CTX, &sig)
    }
}

/// Verify a signed accounting envelope using the relay registry key.
#[must_use]
pub fn verify_usage(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = <[u8; IDENTITY_PK_LEN]>::try_from(public_key) else {
        return false;
    };
    let Ok(sg) = <[u8; SIG_LEN]>::try_from(signature) else {
        return false;
    };
    let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk.into());
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sg.into()) else {
        return false;
    };
    key.verify_with_context(message, USAGE_CTX, &sig)
}

/// Verify the freshness signature on a usage upload request.
#[must_use]
pub fn verify_usage_upload(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = <[u8; IDENTITY_PK_LEN]>::try_from(public_key) else {
        return false;
    };
    let Ok(sg) = <[u8; SIG_LEN]>::try_from(signature) else {
        return false;
    };
    let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk.into());
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sg.into()) else {
        return false;
    };
    key.verify_with_context(message, USAGE_UPLOAD_CTX, &sig)
}

/// Verify a signed roster-pull request. Only ever used by this crate's own
/// tests -- the real verification happens server-side (Go's
/// `identity.Verify`), the same reason `verify_usage`/`verify_usage_upload`
/// above have no production caller either.
#[must_use]
pub fn verify_roster_pull(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(pk) = <[u8; IDENTITY_PK_LEN]>::try_from(public_key) else {
        return false;
    };
    let Ok(sg) = <[u8; SIG_LEN]>::try_from(signature) else {
        return false;
    };
    let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk.into());
    let Some(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sg.into()) else {
        return false;
    };
    key.verify_with_context(message, ROSTER_PULL_CTX, &sig)
}

// ── helpers ─────────────────────────────────────────────────────────────────

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(text: &str) -> Result<Vec<u8>, Error> {
    if !text.len().is_multiple_of(2) {
        return Err(Error::Malformed("odd number of hex digits".to_owned()));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| Error::Malformed("not hex".to_owned()))?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| Error::Malformed("not hex".to_owned()))?);
    }
    Ok(out)
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::metadata(path).map_err(Error::Io)?;
    let mode = meta.permissions().mode() & 0o077;
    if mode != 0 {
        return Err(Error::Permissions(format!(
            "{}: readable by group or other (mode {:o}); chmod 600 it",
            path.display(),
            meta.permissions().mode() & 0o777
        )));
    }
    Ok(())
}

// Always succeeds: the relay has no supported Windows deployment (unlike
// bins/karstd, which does — see its own config.rs/control.rs for the real
// ACL-based check that platform gets), so there is nothing to enforce here.
// The `Result` return stays so callers do not need a second `#[cfg]` around
// every `check_permissions(path)?`.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn check_permissions(_: &Path) -> Result<(), Error> {
    Ok(())
}

fn write_secret(path: &Path, text: &str) -> Result<(), Error> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(Error::Io)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        // Created 0600 rather than created and then chmod-ed: between those
        // two steps the seed is world-readable, and that window is exactly
        // long enough on a busy machine.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(Error::Io)?;
        writeln!(f, "{text}").map_err(Error::Io)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, format!("{text}\n")).map_err(Error::Io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use karst_estavelle_proto::{client_auth_signing_input, Role};

    fn identity(seed: u8) -> Identity {
        Identity::from_seed(&[seed; SEED_LEN])
    }

    #[test]
    fn a_signature_verifies_against_the_matching_key() {
        let k = identity(1);
        let msg = client_auth_signing_input(&[1; 32], &[2; 32], &[3; 32], &[4; 32], Role::Client);
        let sig = k.sign(&msg).expect("signing");
        assert_eq!(sig.len(), SIG_LEN);
        assert!(PonorVerifier.verify(k.public_key(), &msg, &sig));
    }

    #[test]
    fn a_signature_does_not_verify_against_another_key() {
        let a = identity(1);
        let b = identity(2);
        let msg = [7u8; 64];
        let sig = a.sign(&msg).expect("signing");
        assert!(!PonorVerifier.verify(b.public_key(), &msg, &sig));
    }

    #[test]
    fn a_signature_does_not_verify_over_another_message() {
        let k = identity(1);
        let sig = k.sign(&[7u8; 64]).expect("signing");
        assert!(!PonorVerifier.verify(k.public_key(), &[8u8; 64], &sig));
    }

    #[test]
    fn signing_is_hedged() {
        // §5.5 asks for the randomized form. Two signatures over the same
        // message must differ, and both must verify.
        let k = identity(1);
        let msg = [7u8; 64];
        let a = k.sign(&msg).expect("signing");
        let b = k.sign(&msg).expect("signing");
        assert_ne!(a, b, "signatures are deterministic — not hedged");
        assert!(PonorVerifier.verify(k.public_key(), &msg, &a));
        assert!(PonorVerifier.verify(k.public_key(), &msg, &b));
    }

    #[test]
    fn shared_usage_upload_signing_vector_matches_go() {
        #[derive(serde::Deserialize)]
        struct Vector {
            #[serde(rename = "TimestampMicros")]
            timestamp_micros: u64,
            #[serde(rename = "NonceHex")]
            nonce_hex: String,
            #[serde(rename = "BodyHex")]
            body_hex: String,
            #[serde(rename = "SigningInputHex")]
            signing_input_hex: String,
        }
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../spec/vectors/estavelle-usage-upload-v1.json"
        ))
        .expect("valid upload vector");
        let nonce = unhex(&vector.nonce_hex).expect("nonce hex");
        let nonce: [u8; 32] = nonce.try_into().expect("nonce length");
        let body = unhex(&vector.body_hex).expect("body hex");
        let input = usage_upload_signing_input(vector.timestamp_micros, &nonce, &body);
        assert_eq!(hex(&input), vector.signing_input_hex);
    }

    #[test]
    fn shared_credit_request_signing_vector_matches_go() {
        #[derive(serde::Deserialize)]
        struct Vector {
            estavelle_id: String,
            deployment_id: String,
            mapping_version: String,
            generation: String,
            request_id: String,
            requested_bytes: u64,
            signing_input_hex: String,
        }
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../spec/vectors/estavelle-credit-request-v1.json"
        ))
        .expect("valid credit request vector");
        let input = credit_request_signing_input(
            &vector.estavelle_id,
            &vector.deployment_id,
            &vector.mapping_version,
            &vector.generation,
            &vector.request_id,
            vector.requested_bytes,
        );
        assert_eq!(hex(&input), vector.signing_input_hex);
    }

    #[test]
    fn shared_credit_surrender_signing_vector_matches_go() {
        #[derive(serde::Deserialize)]
        struct Vector {
            grant_id: String,
            estavelle_id: String,
            deployment_id: String,
            mapping_version: String,
            generation: String,
            consumed_bytes: u64,
            signing_input_hex: String,
        }
        let vector: Vector = serde_json::from_str(include_str!(
            "../../../spec/vectors/estavelle-credit-surrender-v1.json"
        ))
        .expect("valid credit surrender vector");
        let input = credit_surrender_signing_input(
            &vector.grant_id,
            &vector.estavelle_id,
            &vector.deployment_id,
            &vector.mapping_version,
            &vector.generation,
            vector.consumed_bytes,
        );
        assert_eq!(hex(&input), vector.signing_input_hex);
    }

    #[test]
    fn a_telemetry_signature_verifies_under_its_own_context() {
        let k = identity(1);
        let msg = [7u8; 64];
        let sig = k.sign_telemetry(&msg).expect("signing");
        let pk = <[u8; IDENTITY_PK_LEN]>::try_from(k.public_key()).expect("pk len");
        let sg = <[u8; SIG_LEN]>::try_from(sig.as_slice()).expect("sig len");
        let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&pk.into());
        let decoded = ml_dsa::Signature::<ml_dsa::MlDsa87>::decode(&sg.into()).expect("decode");
        assert!(vk.verify_with_context(&msg, TELEMETRY_CTX, &decoded));
    }

    #[test]
    fn a_telemetry_signature_is_not_a_ponor_signature() {
        // The whole reason for the context string: the same identity key
        // signs in both protocols.
        let k = identity(1);
        let msg = [7u8; 64];
        let telemetry = k.sign_telemetry(&msg).expect("signing");
        assert!(!PonorVerifier.verify(k.public_key(), &msg, &telemetry));
    }

    #[test]
    fn telemetry_signing_is_hedged() {
        let k = identity(1);
        let msg = [7u8; 64];
        let a = k.sign_telemetry(&msg).expect("signing");
        let b = k.sign_telemetry(&msg).expect("signing");
        assert_ne!(a, b, "signatures are deterministic — not hedged");
    }

    #[test]
    fn a_roster_pull_request_round_trips_through_verify() {
        let k = identity(1);
        let id = [3u8; ID_LEN];
        let msg = roster_pull_signing_input(&id, 1_700_000_000);
        let sig = k.sign_roster_pull(&msg).expect("signing");
        assert!(verify_roster_pull(k.public_key(), &msg, &sig));
        assert!(!verify_roster_pull(k.public_key(), &msg, &[9u8; SIG_LEN]));
    }

    #[test]
    fn a_roster_pull_signature_is_not_a_telemetry_signature() {
        // The whole reason for the context string: the same identity key
        // signs in both protocols.
        let k = identity(1);
        let msg = [7u8; 40];
        let roster_sig = k.sign_roster_pull(&msg).expect("signing");
        assert!(!verify_usage(k.public_key(), &msg, &roster_sig));
        let telemetry_sig = k.sign_telemetry(&msg).expect("signing");
        assert!(!verify_roster_pull(k.public_key(), &msg, &telemetry_sig));
    }

    #[test]
    fn roster_pull_signing_is_hedged() {
        let k = identity(1);
        let msg = [7u8; 40];
        let a = k.sign_roster_pull(&msg).expect("signing");
        let b = k.sign_roster_pull(&msg).expect("signing");
        assert_ne!(a, b, "signatures are deterministic — not hedged");
    }

    #[test]
    fn roster_pull_signing_input_matches_the_fixed_layout() {
        let id = [0x11u8; ID_LEN];
        let got = roster_pull_signing_input(&id, 0x0102_0304_0506_0708);
        let mut want = Vec::new();
        want.extend_from_slice(&id);
        want.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(got, want);
    }

    #[test]
    fn usage_signatures_are_hedged_and_domain_separated() {
        let k = identity(1);
        let msg = [9u8; 48];
        let a = k.sign_usage(&msg).expect("signing");
        let b = k.sign_usage(&msg).expect("signing");
        assert_ne!(a, b, "usage signatures are deterministic — not hedged");
        assert!(verify_usage(k.public_key(), &msg, &a));
        assert!(verify_usage(k.public_key(), &msg, &b));
        assert!(!PonorVerifier.verify(k.public_key(), &msg, &a));
        assert!(!verify_usage(
            k.public_key(),
            &msg,
            &k.sign_telemetry(&msg).expect("telemetry")
        ));
        assert!(!verify_usage(k.public_key(), &[8u8; 48], &a));
        assert!(!verify_usage(&[], &msg, &a));
        assert!(!verify_usage(k.public_key(), &msg, &[]));
    }

    #[test]
    fn a_control_channel_signature_is_not_a_ponor_signature() {
        // The whole reason for the context string: the same identity key
        // signs in both protocols.
        let k = identity(1);
        let msg = [7u8; 64];
        let control = k
            .signing
            .sign_deterministic(&msg, b"karst-control-v1")
            .expect("signing")
            .encode()
            .to_vec();
        assert!(!PonorVerifier.verify(k.public_key(), &msg, &control));
    }

    #[test]
    fn malformed_keys_and_signatures_are_false_not_panics() {
        let k = identity(1);
        let msg = [7u8; 64];
        let sig = k.sign(&msg).expect("signing");
        assert!(!PonorVerifier.verify(&[], &msg, &sig));
        assert!(!PonorVerifier.verify(&[0; 10], &msg, &sig));
        assert!(!PonorVerifier.verify(k.public_key(), &msg, &[]));
        assert!(!PonorVerifier.verify(k.public_key(), &msg, &[0; SIG_LEN]));
        assert!(!PonorVerifier.verify(&[0; IDENTITY_PK_LEN], &msg, &sig));
    }

    #[test]
    fn node_and_relay_identifiers_never_collide() {
        // §8's role separation rests on this: a node id must never be findable
        // in the mesh directory.
        let pk = identity(1).public_key().to_vec();
        assert_ne!(node_id(&pk), estavelle_id(&pk));
    }

    #[test]
    fn the_relay_id_matches_the_specified_construction() {
        let pk = identity(3).public_key().to_vec();
        let mut h = Sha256::new();
        h.update(b"karst-estavelle-id-v1");
        h.update(&pk);
        let expected: [u8; ID_LEN] = h.finalize().into();
        assert_eq!(identity(3).estavelle_id(), expected);
    }

    #[test]
    fn a_seed_round_trips_through_a_file() {
        let dir = std::env::temp_dir().join(format!("karst-estavelle-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("relay.key");

        let first = Identity::load_or_create(&path).expect("create");
        let second = Identity::load_or_create(&path).expect("load");
        assert_eq!(first.estavelle_id(), second.estavelle_id());
        assert_eq!(first.public_key(), second.public_key());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_world_readable_seed_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("karst-estavelle-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("relay.key");
        std::fs::write(&path, hex(&[9u8; SEED_LEN])).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        assert!(matches!(
            Identity::load_or_create(&path),
            Err(Error::Permissions(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_created_seed_is_not_world_readable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("karst-estavelle-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("relay.key");
        let _ = Identity::load_or_create(&path).expect("create");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o077, 0, "created mode {:o}", mode & 0o777);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
