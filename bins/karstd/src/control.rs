// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Talking to the coordination server.
//!
//! Registers the node, fetches its netmap, and keeps it current. Everything
//! cryptographic is in `karst_control_client`; this is the part that owns a
//! connection, a key file and a cache.
//!
//! # Why this is the only async code in the daemon
//!
//! The datapath is threads and blocking syscalls, deliberately — `run.rs`
//! explains why. But `tonic` is async and reimplementing HTTP/2 to avoid a
//! runtime would be a poor trade. So the control plane gets a **current-thread
//! runtime on its own thread**, and hands the datapath a finished [`Config`].
//! No future ever touches the packet path, and the executor cannot be starved
//! by a busy tunnel because it does not share a thread with one.
//!
//! # The node holds two long-term keys
//!
//! phreatic-v1.md §4: an ML-DSA-87 identity, an ML-KEM-1024 static key. The identity authenticates *this* channel and is
//! deliberately **not** used by PHREATIC; the KEM key is what peers
//! handshake with, and is registered here so peers can be given it.
//!
//! They live in separate files. A single file would mean that leaking the
//! control identity also leaks the data-plane keys, which are the ones that
//! decrypt traffic.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use karst_control_client::cache::{self, SealKey};
use karst_control_client::transport::pb;
use karst_control_client::transport::{Connection, EncapRandomness, ServerPins, Signer, Verifier};

use crate::bedrock::Mode as BedrockMode;
use crate::config::{Config, ControlSection, LocalSettings};
use crate::netmap::{Netmap, Outcome};

/// Bytes in an ML-DSA-87 seed.
pub const IDENTITY_SEED_LEN: usize = 32;

/// Request kinds, matching `bootstrap.KindLogin` and `KindNetmap` on the
/// server. These are on the wire, so their values may not drift.
const KIND_LOGIN: u8 = 1;
const KIND_NETMAP: u8 = 2;
const KIND_BEDROCK: u8 = 3;
const KIND_COMPLIANCE: u8 = 5;
const KIND_COMPLIANCE_PERMIT: u8 = 6;

/// How long one traffic audit upload may keep the refresh loop waiting.
const TRAFFIC_AUDIT_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the netmap is refetched.
///
/// A poll rather than a server push, for now. The request is cheap when nothing
/// has changed — the node sends its version, the server answers `unchanged`,
/// and no peer entry crosses the wire — which is exactly what the content-hash
/// version was designed to make cheap.
pub const REFRESH: Duration = Duration::from_secs(60);

/// The longest one [`Client::sync`] may take, connect included (GitHub issue
/// #610).
///
/// The held connection's HTTP/2 keepalive only guards a session that is
/// already up. Nothing else bounds the connect, the session handshake or a
/// request, so a peer that stops answering partway through one (a NAT
/// mapping lost while the host slept, say) would leave `sync` waiting
/// forever, with the refresh loop that calls it stopped behind it. Generous
/// next to a healthy sync: a reconnect plus every request it makes, including
/// the 5-second compliance report and permit request.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(30);

/// Anything that stopped the node from reaching the server.
#[derive(Debug)]
pub enum Error {
    /// A file could not be read or written.
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A key file was not the right shape.
    Key(String),
    /// A file holding secrets is readable beyond its owner.
    Permissions { path: PathBuf, mode: u32 },
    /// Windows counterpart of [`Self::Permissions`] — see
    /// `crate::config::ConfigError::InsecureAcl`, which this mirrors for
    /// the identity key and netmap cache instead of the PHREATIC private
    /// key.
    #[cfg(windows)]
    InsecureAcl { path: PathBuf },
    /// The server refused, or could not be reached.
    Server(String),
    /// The server's answer did not make sense.
    Protocol(String),
    /// The netmap could not be applied.
    Netmap(crate::netmap::Error),
    /// The assembled netmap could not configure a datapath.
    Config(crate::config::ConfigError),
    /// The on-disk cache could not be read.
    Cache(cache::Error),
    /// The Bedrock log could not be verified. The node retains whatever it had
    /// already verified — `bedrock-v1.md` §4.
    Bedrock(crate::bedrock::Error),
    /// Enforcement is on and this node's own key is not covered by the log.
    Uncovered,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Key(m) => write!(f, "key: {m}"),
            Self::Permissions { path, mode } => write!(
                f,
                "{} is mode {mode:04o}; it holds key material and must not be \
                 readable by group or other (chmod 600)",
                path.display()
            ),
            #[cfg(windows)]
            Self::InsecureAcl { path } => write!(
                f,
                "{} holds key material and its ACL grants access to a broad \
                 group such as Everyone, Authenticated Users, Users or Guests; \
                 restrict it to its owner and Administrators",
                path.display()
            ),
            Self::Server(m) => write!(f, "server: {m}"),
            Self::Protocol(m) => write!(f, "protocol: {m}"),
            Self::Netmap(e) => write!(f, "netmap: {e}"),
            Self::Config(e) => write!(f, "configuration: {e}"),
            Self::Cache(e) => write!(f, "cache: {e}"),
            Self::Bedrock(e) => write!(f, "bedrock: {e}"),
            Self::Uncovered => f.write_str(
                "bedrock enforcement is on and this node's own key is not countersigned, \
                 so its peers would refuse it; the interface was not brought up. \
                 An authority must countersign this node's handle and static keys",
            ),
        }
    }
}

impl std::error::Error for Error {}

// ── the node's control identity ─────────────────────────────────────────────

/// The node's ML-DSA-87 signing key.
pub struct Identity {
    signing: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>,
    public: Vec<u8>,
    /// Secret material for deriving local-at-rest keys. This is derived once
    /// from the seed rather than from `public`: an encryption key made from a
    /// public verification key protects nothing from a reader of the cache.
    cache_key: [u8; 32],
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The handle, not the key: it identifies the node in a log line without
        // printing 2592 bytes, and the private half never renders at all.
        f.debug_struct("Identity")
            .field("handle", &self.handle())
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Derive a key from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; IDENTITY_SEED_LEN]) -> Self {
        use sha2::{Digest as _, Sha256};

        let signing = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(&(*seed).into());
        let public = signing.verifying_key().encode().to_vec();
        let mut h = Sha256::new();
        h.update(b"karst-netmap-cache-key-v1");
        h.update(seed);
        let cache_key: [u8; 32] = h.finalize().into();
        Self {
            signing,
            public,
            cache_key,
        }
    }

    /// Load a seed, or create one on first run.
    ///
    /// Creating it here rather than requiring an operator to generate one is
    /// deliberate: the node's identity is not a secret anyone else needs to
    /// know, and a step that must be done by hand before enrollment is a step
    /// that gets done badly.
    ///
    /// # Errors
    ///
    /// [`Error::Permissions`] if an existing file is readable beyond its owner,
    /// and [`Error::Io`] if it cannot be read or created.
    pub fn load_or_create(path: &Path) -> Result<Self, Error> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                check_permissions(path)?;
                let seed = decode_hex(text.trim(), IDENTITY_SEED_LEN)?;
                let seed: [u8; IDENTITY_SEED_LEN] = seed
                    .try_into()
                    .map_err(|_| Error::Key("identity seed is the wrong length".to_owned()))?;
                Ok(Self::from_seed(&seed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let seed = crate::random_seed();
                write_secret(path, &encode_hex(&seed))?;
                Ok(Self::from_seed(&seed))
            }
            Err(source) => Err(Error::Io {
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// The server-assigned handle this key produces.
    #[must_use]
    pub fn handle(&self) -> String {
        karst_control_client::handle(&self.public)
    }

    /// Load an existing identity — never create one.
    ///
    /// [`Self::load_or_create`] exists for a daemon bringing itself up,
    /// where "no key yet" and "make one" are the same event. A caller
    /// asking what identity, if any, this device is already enrolled
    /// with is asking a different question: generating a fresh identity
    /// as a side effect of answering it would be a bug, not a fallback,
    /// so this returns [`Error::Io`] with `ErrorKind::NotFound` instead.
    ///
    /// # Errors
    /// [`Error::Io`] if `path` does not exist or cannot be read,
    /// [`Error::Permissions`] if it is readable beyond its owner, and
    /// [`Error::Key`] if its contents are not a valid seed.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })?;
        check_permissions(path)?;
        let seed = decode_hex(text.trim(), IDENTITY_SEED_LEN)?;
        let seed: [u8; IDENTITY_SEED_LEN] = seed
            .try_into()
            .map_err(|_| Error::Key("identity seed is the wrong length".to_owned()))?;
        Ok(Self::from_seed(&seed))
    }
}

/// Where [`Client::login`] writes `KarstLoginResponse.dns_name`, and where
/// [`device_name`] reads it back from — a sibling of `identity_key_file`,
/// the same convention [`Identity::load`]'s own caller in [`Client::new`]
/// already uses for `enrollment_file`.
fn device_name_file(identity_key_file: &Path) -> PathBuf {
    let mut path = identity_key_file.as_os_str().to_owned();
    path.push(".dns_name");
    PathBuf::from(path)
}

/// This device's control-plane-assigned name (`KarstLoginResponse.dns_name`),
/// if this device has ever completed a login — a human-readable complement
/// to [`Identity::handle`]'s opaque fingerprint. For a device enrolled via
/// an admin's invitation this is the admin's own invitation text, run
/// through DNS-label sanitization and qualified with the account's DNS
/// domain into a full FQDN (`label.domain`, e.g. `build-box.acme.example`)
/// — ADR-0032 made `DNSLabel` itself the device's real, resolvable mesh
/// identity rather than a display-only value beside it, and the FQDN
/// qualification (#163 follow-up) is what makes that identity something an
/// admin can actually hand to another user to address this device by,
/// rather than only a label unique within the account. Every other setup
/// key (reusable keys, the self-service enrollment portal) carries this
/// node's own reported hostname instead, since there is no admin-typed
/// label to derive from — still qualified into an FQDN the same way.
///
/// `None` covers "never logged in" and "logged in before this was written"
/// alike — a caller deciding what to show has exactly one thing to do
/// either way, so this does not distinguish them with an error type of
/// its own the way [`Identity::load`] distinguishes "never enrolled" from
/// a real read failure.
#[must_use]
pub fn device_name(identity_key_file: &Path) -> Option<String> {
    std::fs::read_to_string(device_name_file(identity_key_file)).ok()
}

impl Drop for Identity {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.cache_key.zeroize();
    }
}

impl Signer for Identity {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        // The FIPS 204 context string must match the server's, or the signature
        // will not verify — and the failure would look like a wrong key.
        let sig = self
            .signing
            .sign_deterministic(message, b"karst-control-v1")
            .map_err(|_| "signing the handshake failed")?;
        Ok(sig.encode().to_vec())
    }

    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }
}

// Ponor shares the node identity key but not the control-channel signature
// context. A relay signature must never be reusable as a control signature.
impl karst_estavelle_proto::Signer for Identity {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error + Send + Sync>> {
        let sig = self
            .signing
            .sign_deterministic(message, b"ponor-v1")
            .map_err(|_| "signing the relay handshake failed")?;
        Ok(sig.encode().to_vec())
    }
}

/// Verifies the server's hello against the pinned key.
#[derive(Debug)]
pub struct ServerVerifier;

impl Verifier for ServerVerifier {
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

/// Verifies a Ponor relay identity pinned by the netmap.
#[derive(Debug)]
pub struct RelayVerifier;

impl karst_estavelle_proto::Verifier for RelayVerifier {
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
        vk.verify_with_context(message, b"ponor-v1", &sig)
    }
}

// ── the client ──────────────────────────────────────────────────────────────

/// What changed to this node's held compliance permit snapshot since the
/// last call to [`Client::take_permit_update`]. The caller (`run.rs`) must
/// act on `Lost` by dropping whatever the engine currently holds, not by
/// waiting for that snapshot's own expiry -- see
/// [`crate::compliance::permit_context`]'s module doc on why reconnect,
/// capability withdrawal and an invalid trusted context all produce this.
#[derive(Debug)]
pub enum PermitUpdate {
    /// Nothing changed this cycle.
    Unchanged,
    /// A fresh snapshot to install, replacing whatever is currently held.
    Fresh(karst_control_client::compliance::PermitSnapshot),
    /// Drop whatever is currently held; nothing live to replace it with.
    Lost,
}

/// A node's relationship with its coordination server.
pub struct Client {
    endpoint: String,
    pins: ServerPins,
    identity: Arc<Identity>,
    setup_key: Option<String>,
    enrollment_file: PathBuf,
    enrollment_binding: String,
    /// Where [`login`](Client::login) writes `KarstLoginResponse.dns_name`
    /// — see [`device_name_file`] and [`device_name`] for the read side a
    /// caller with no live `Client` (an NE build showing it before a
    /// tunnel has ever started, #163) uses instead.
    dns_name_file: PathBuf,
    cache_file: Option<PathBuf>,
    seal: Option<SealKey>,
    /// Held across many [`sync`](Client::sync) calls rather than reopened per
    /// call (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)) — `None` between connections, briefly while
    /// one is in flight (see `sync`'s use of `Option::take`), or after a
    /// request has failed and the connection has been given up as dead.
    conn: Option<Connection>,
    // Transient advertisements and report timing; never restored from caches.
    compliance_ingestion_schema: u32,
    last_compliance_attempt: Option<std::time::Instant>,
    compliance_reconnect: bool,
    // Permit-snapshot client state (spec/device-compliance-v1.md's proposed
    // authorization contract, #363). permit_context is this node's own
    // trusted tenant/device/handle/revision binding, advertised on the
    // netmap alongside compliance_permit_schema -- see `fetch`'s own
    // extraction and `crate::compliance::permit_context`'s doc comment on
    // why it needs that rather than deriving it locally.
    compliance_permit_schema: u32,
    permit_context: Option<karst_control_client::compliance::PermitContext>,
    last_permit_attempt: Option<std::time::Instant>,
    permit_reconnect: bool,
    /// What `take_permit_update` hands the caller next -- a fresh snapshot,
    /// nothing changed, or a signal to drop whatever the engine currently
    /// holds. Never restored from a cache, the same as every field above.
    pending_permit: PermitUpdate,
    /// `[traffic_audit]`, for the daemon to act on.
    traffic_audit: Option<crate::traffic_audit::Settings>,
    /// Whether the server said, on the held connection, that it takes traffic
    /// audit batches.
    traffic_audit_accepted: bool,
    /// Kept across reconnects, and while a server cannot say.
    traffic_audit_role: crate::traffic_audit::Role,
    /// What to record destinations of. Kept like the role, never cached.
    traffic_audit_scopes: Vec<pb::KarstTrafficAuditScope>,
    /// Networks where Avens may record this node's own destinations.
    traffic_audit_recorded: Vec<String>,
    /// The offered routes that lead there.
    traffic_audit_recorded_routes: Vec<String>,
    /// Resolvers whose query names to record as an Aven. Kept like the scopes.
    traffic_audit_dns_scopes: Vec<pb::KarstTrafficAuditScope>,
    /// Resolvers, as "ip:port", to which an Aven may record this node's
    /// query names.
    traffic_audit_dns_recorded: Vec<String>,
    /// Notified whenever the held connection's reader task decodes a push
    /// envelope. Outlives any one `Connection` — created once here and handed
    /// to every `Connection::open` call — so a caller `select!`ing on it does
    /// not need to notice a reconnect happened underneath it.
    pushed: Arc<tokio::sync::Notify>,
    /// GitHub issue #155 diagnostics — see
    /// [`karst_control_client::transport::PushTelemetry`]'s own doc comment.
    /// Outlives any one `Connection`, the same way `pushed` does and for the
    /// same reason.
    push_telemetry: Arc<karst_control_client::transport::PushTelemetry>,
    /// [`SYNC_TIMEOUT`], except in tests that cannot wait that long.
    sync_timeout: Duration,
    /// The relay this node has chosen to hold — `ponor-v1.md` §9.1.
    ///
    /// Reported on every netmap request. Empty until something has been
    /// chosen, and empty again if the choice is released — a node that has let
    /// its relay go must be able to say so, or peers keep being sent somewhere
    /// nothing is listening.
    home_estavelle: Vec<u8>,
    sessions: Vec<pb::KarstSessionObservation>,
    /// ADR-0045 §4b: anchor RTTs this node measured since the last
    /// successful request, queued the same way `sessions` is — set by
    /// [`set_anchor_rtt_observation`](Self::set_anchor_rtt_observation) and
    /// sent on the next netmap request rather than through a second control
    /// path. Empty on a node that has not enabled `[probe] anchor_probe`,
    /// which produces a request byte-identical to one from before this field
    /// existed.
    anchor_rtt: Vec<pb::KarstAnchorRtt>,
    /// ADR-0045 §4d: the identical queued-observation shape `anchor_rtt`
    /// above uses, for ephemeral-anchor RTTs instead of provider-region
    /// anchor RTTs — see
    /// [`set_ephemeral_anchor_rtt_observations`](Self::set_ephemeral_anchor_rtt_observations).
    ephemeral_anchor_rtt: Vec<pb::KarstEphemeralAnchorRtt>,
    /// Issue #281: egress bytes/packets this node forwarded per route it
    /// gateways, queued the same way `anchor_rtt` is — set by
    /// [`set_route_observations`](Self::set_route_observations) and sent on
    /// the next netmap request. Empty on a node that is not currently a
    /// gateway for anything, which produces a request byte-identical to one
    /// from before this field existed.
    route_observations: Vec<pb::KarstRouteObservation>,
    /// ADR-0078: this node's own process CPU/memory, sampled fresh on
    /// every refresh tick the same way `candidates` below is — set by
    /// [`set_resource_observation`](Self::set_resource_observation).
    /// `None` on a platform [`karst_procstat`] has no sampler for, which
    /// produces a request byte-identical to one from before this field
    /// existed.
    resource_observation: Option<pb::KarstResourceObservation>,
    /// This node's own current Resurgence candidate list — `karst_control.proto`'s
    /// `KarstNetmapRequest.candidates`, set fresh on every refresh tick the
    /// same way `sessions` is (never a queued delta: the current list is
    /// what matters, not what changed since the last report), by
    /// [`set_candidates`](Self::set_candidates). Empty on a node with no
    /// candidates to offer yet, which produces a request byte-identical to
    /// one from before this field existed.
    candidates: Vec<String>,
    /// The node's PHREATIC public keys, registered so peers can be given them.
    kem_public: Vec<u8>,
    /// Empty until the first registration completes.
    node_id: Vec<u8>,
    netmap: Netmap,
    /// This node's verified copy of the Bedrock log — `bedrock-v1.md` §5.
    bedrock: crate::bedrock::Log,
    /// Where the verified log is kept between runs. Beside the netmap cache but
    /// unsealed: the log carries no secrets — see `crate::bedrock`.
    bedrock_file: Option<PathBuf>,
    /// The lowest enforcement level this node will accept, from local
    /// configuration. The server may raise it and may never lower it.
    bedrock_floor: BedrockMode,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .field("identity", &self.identity)
            .field("registered", &!self.node_id.is_empty())
            .field("netmap", &self.netmap)
            // Not the setup key: it is a bearer credential that enrolls a node.
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A shared signing identity for relay authentication.
    #[must_use]
    pub fn relay_identity(&self) -> Arc<Identity> {
        Arc::clone(&self.identity)
    }

    /// Configured control URL, used only to keep its resolved underlay
    /// addresses outside a locally selected exit route.
    #[must_use]
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Build a client from the `[control]` section.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] for a malformed pin, and the errors of
    /// [`Identity::load_or_create`].
    #[allow(clippy::too_many_lines)]
    pub fn new(
        section: &ControlSection,
        config_dir: &Path,
        keys: &karst_noise::handshake::StaticKeys,
    ) -> Result<Self, Error> {
        use sha2::{Digest as _, Sha384};
        let identity = Arc::new(Identity::load_or_create(&resolve(
            &section.identity_key_file,
            config_dir,
        ))?);
        let control_minimum = section.control_minimum_version.unwrap_or(1);
        let pins = ServerPins {
            static_kem: decode_hex_any(&section.server_kem_pin, "server_kem_pin")?,
            verify_key: decode_hex_any(&section.server_verify_pin, "server_verify_pin")?,
            minimum_version: control_minimum,
        };
        // `control_minimum` above is a floor, not a selection: the server
        // states its version and the node refuses anything below it, so a
        // compromised or misconfigured server cannot serve a weaker suite than
        // the operator asked for. Default 1, the only implemented suite;
        // setting 2 today refuses every server, honestly, because the CNSA
        // profile does not exist yet.
        //
        // Checked here — and before the enrollment receipt below — rather than
        // at the first handshake: a mistyped pin should stop the daemon at
        // startup with the field name in the message, not surface later as an
        // authentication failure against a server that is behaving perfectly,
        // and not be masked by a receipt mismatch that the same bad pin would
        // also trigger.
        //
        // Checked against the *suite* rather than against constants, because a
        // pin's length is its algorithm — so this also catches pins and a
        // configured version that disagree, which the constants could not.
        let suite = karst_control_client::suite::suite_for(control_minimum)
            .map_err(|e| Error::Key(e.to_string()))?;
        suite
            .check_pins(&pins.static_kem, &pins.verify_key)
            .map_err(|e| Error::Key(e.to_string()))?;

        let mut enrollment_file = resolve(&section.identity_key_file, config_dir).into_os_string();
        enrollment_file.push(".enrolled");
        let enrollment_file = PathBuf::from(enrollment_file);
        let dns_name_file = device_name_file(&resolve(&section.identity_key_file, config_dir));
        // Bind the receipt to this deployment and local identity, not to a
        // disposable topology cache. Changing pins requires explicit repair.
        let binding = format!(
            "{}\n{}\n{}\n{}",
            section.server,
            section.server_kem_pin,
            section.server_verify_pin,
            identity.handle()
        );
        let enrollment_binding = encode_hex(&Sha384::digest(binding.as_bytes()));
        let registered = match std::fs::read_to_string(&enrollment_file) {
            Ok(saved) => {
                check_permissions(&enrollment_file)?;
                if saved != enrollment_binding {
                    return Err(Error::Key("enrollment receipt does not match this identity and server; explicit re-enrollment is required".to_owned()));
                }
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(source) => {
                return Err(Error::Io {
                    path: enrollment_file.clone(),
                    source,
                });
            }
        };

        // The cache key. Derived from the node's own identity seed for now,
        // which ties it to a file already protected as a secret; PLAN.md §2.6
        // asks for an OS keystore, and that is a per-platform change confined
        // to this one binding.
        let cache_file = section.cache_file.as_ref().map(|p| resolve(p, config_dir));
        let seal = cache_file
            .as_ref()
            .map(|_| SealKey::new(cache_seal_key(&identity)));
        // Beside the netmap cache, with a suffix, so an operator configuring
        // one state directory gets both. Unsealed, because the log carries no
        // secrets — see `crate::bedrock`.
        let bedrock_file = cache_file.as_ref().map(|p| {
            let mut name = p.clone().into_os_string();
            name.push(".bedrock");
            PathBuf::from(name)
        });

        Ok(Self {
            home_estavelle: Vec::new(),
            sessions: Vec::new(),
            anchor_rtt: Vec::new(),
            ephemeral_anchor_rtt: Vec::new(),
            route_observations: Vec::new(),
            resource_observation: None,
            candidates: Vec::new(),
            endpoint: section.server.clone(),
            pins,
            node_id: if registered {
                identity.handle().into_bytes()
            } else {
                Vec::new()
            },
            identity,
            enrollment_file,
            enrollment_binding,
            dns_name_file,
            setup_key: if registered {
                None
            } else {
                section.setup_key.clone()
            },
            cache_file,
            seal,
            conn: None,
            compliance_ingestion_schema: 0,
            last_compliance_attempt: None,
            compliance_reconnect: false,
            compliance_permit_schema: 0,
            permit_context: None,
            last_permit_attempt: None,
            permit_reconnect: false,
            pending_permit: PermitUpdate::Unchanged,
            traffic_audit: None,
            traffic_audit_accepted: false,
            traffic_audit_role: crate::traffic_audit::Role::Unknown,
            traffic_audit_scopes: Vec::new(),
            traffic_audit_recorded: Vec::new(),
            traffic_audit_recorded_routes: Vec::new(),
            traffic_audit_dns_scopes: Vec::new(),
            traffic_audit_dns_recorded: Vec::new(),
            pushed: Arc::new(tokio::sync::Notify::new()),
            push_telemetry: Arc::new(karst_control_client::transport::PushTelemetry::default()),
            sync_timeout: SYNC_TIMEOUT,
            kem_public: keys.kem_pk.to_bytes().clone(),
            netmap: Netmap::new(),
            bedrock: crate::bedrock::Log::new(),
            bedrock_file,
            bedrock_floor: section
                .bedrock_mode
                .as_deref()
                .and_then(BedrockMode::parse)
                .unwrap_or_default(),
        })
    }

    /// Reach the coordination server through a NAT64 prefix.
    ///
    /// A no-op unless the server is named by an **IPv4 literal** and this node
    /// has a prefix: a hostname is synthesized by DNS64 during resolution, and
    /// a node with IPv4 needs no help. See [`crate::nat64::rewrite_url`].
    pub fn reach_via_nat64(&mut self, prefix: Option<karst_transport::Nat64Prefix>) {
        let reachable = crate::nat64::rewrite_url(prefix, &self.endpoint);
        if reachable != self.endpoint {
            tracing::warn!(
                "karstd: reaching the coordination server at {reachable} — \
                 {} is IPv4 and this node has none",
                self.endpoint
            );
            self.endpoint = reachable;
        }
    }

    /// Whether the last synchronization retained an authenticated connection.
    pub(crate) fn has_live_connection(&self) -> bool {
        self.conn.is_some()
    }

    /// The checked `[traffic_audit]` section, if there is one.
    #[must_use]
    pub fn traffic_audit(&self) -> Option<&crate::traffic_audit::Settings> {
        self.traffic_audit.as_ref()
    }

    /// Whether this node is an Aven, as far as the server has said.
    #[must_use]
    pub fn traffic_audit_role(&self) -> &crate::traffic_audit::Role {
        &self.traffic_audit_role
    }

    /// The traffic whose destinations this node is to record as an Aven.
    #[must_use]
    pub fn traffic_audit_scopes(&self) -> &[pb::KarstTrafficAuditScope] {
        &self.traffic_audit_scopes
    }

    /// Networks where this node's own destinations may be recorded.
    #[must_use]
    pub fn traffic_audit_recorded(&self) -> &[String] {
        &self.traffic_audit_recorded
    }

    /// The IDs of the offered routes that lead to them.
    #[must_use]
    pub fn traffic_audit_recorded_routes(&self) -> &[String] {
        &self.traffic_audit_recorded_routes
    }

    /// The resolvers whose query names this node is to record as an Aven.
    #[must_use]
    pub fn traffic_audit_dns_scopes(&self) -> &[pb::KarstTrafficAuditScope] {
        &self.traffic_audit_dns_scopes
    }

    /// Resolvers to which this node's query names may be recorded.
    #[must_use]
    pub fn traffic_audit_dns_recorded(&self) -> &[String] {
        &self.traffic_audit_dns_recorded
    }

    /// Whether [`Self::upload_traffic_audit`] can be called now.
    #[must_use]
    pub fn accepts_traffic_audit(&self) -> bool {
        self.traffic_audit_accepted && self.conn.is_some()
    }

    /// Send one serialized `KarstTrafficAuditBatch` over the held connection
    /// and return the serialized acknowledgment.
    ///
    /// # Errors
    /// If there is no connection, or no answer in time. The connection is then
    /// dropped: a refusal closes the server's stream, and a late reply would
    /// be read as the answer to the next request.
    pub async fn upload_traffic_audit(&mut self, batch: &[u8]) -> Result<Vec<u8>, Error> {
        let Some(mut conn) = self.conn.take() else {
            return Err(Error::Server("not connected".to_owned()));
        };
        let request = self.request(&mut conn, karst_usage_report::KIND_TRAFFIC_AUDIT, batch);
        let reply = tokio::time::timeout(TRAFFIC_AUDIT_TIMEOUT, request)
            .await
            .map_err(|_| Error::Server("no answer to a traffic audit batch".to_owned()))??;
        self.conn = Some(conn);
        Ok(reply)
    }

    /// The netmap this client currently holds.
    #[must_use]
    pub fn netmap(&self) -> &Netmap {
        &self.netmap
    }

    /// Load a cached netmap, so the node can come up while the server is
    /// unreachable.
    ///
    /// A missing cache is **not an error**: it means a cold start, which is a
    /// normal state. A cache that exists but cannot be read, opened, or safely
    /// permission-checked is reported so an operator can distinguish it from a
    /// cold start.
    pub fn load_cache(&mut self) -> Option<Result<Outcome, Error>> {
        let path = self.cache_file.as_ref()?;
        let seal = self.seal.as_ref()?;
        let sealed = match std::fs::read(path) {
            Ok(sealed) => sealed,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return None,
            Err(source) => {
                return Some(Err(Error::Io {
                    path: path.clone(),
                    source,
                }));
            }
        };
        if let Err(err) = check_permissions(path) {
            return Some(Err(err));
        }

        let plain = match cache::open(seal, &sealed) {
            Ok(p) => p,
            Err(e) => return Some(Err(Error::Cache(e))),
        };
        Some(match Netmap::decode(&plain) {
            Ok(map) => {
                let peers = map.peers().len();
                self.node_id.clone_from(&map.node_id);
                self.netmap = map;
                Ok(Outcome::Replaced { peers })
            }
            Err(e) => Err(Error::Netmap(e)),
        })
    }

    /// Write the current netmap to the encrypted cache.
    ///
    /// The netmap carries a per-pair PSK for every peer, so a plaintext cache
    /// would hand an attacker with read access the assumption-diversity hedge
    /// for the whole aquifer (PLAN.md §2.6).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the file cannot be written, and [`Error::Cache`] if
    /// sealing fails.
    pub fn save_cache(&self) -> Result<(), Error> {
        let (Some(path), Some(seal)) = (self.cache_file.as_ref(), self.seal.as_ref()) else {
            return Ok(());
        };
        let sealed = cache::seal(seal, &nonce(), &self.netmap.encode()).map_err(Error::Cache)?;
        write_secret_bytes(path, &sealed)
    }

    /// Ensure a connection is held open, reconnecting if none is.
    ///
    /// Split out of `sync` so a caller that only wants to know whether the
    /// connection is alive — the refresh loop's reconnect-with-backoff — does
    /// not have to run a login/fetch round to find out. On a fresh
    /// registration this also runs [`login`](Self::login): `sync` used to
    /// gate that on the same `registering` flag this checks, and moving here
    /// keeps that gate in the one place that opens a connection at all now.
    ///
    /// # Errors
    ///
    /// [`Error::Server`] if the server refuses or cannot be reached.
    ///
    /// GitHub issue #170: one of the three client-side spans — the direct
    /// counterpart of `karst-control`'s own `karst.control.session_handshake`
    /// span (`docs/observability.md` §2), from this node's vantage point.
    /// Fires fast and does no I/O on the overwhelmingly common tick where a
    /// connection is already held open (`self.conn.is_some()` below); real
    /// duration only shows up on an actual (re)connect.
    #[tracing::instrument(skip_all, name = "karst.control.session_handshake")]
    async fn ensure_connected(&mut self) -> Result<(), Error> {
        if self.conn.is_some() {
            return Ok(());
        }
        self.traffic_audit_accepted = false;
        self.compliance_ingestion_schema = 0;
        if !self.compliance_reconnect {
            self.last_compliance_attempt = None;
        }
        self.compliance_permit_schema = 0;
        self.permit_context = None;
        if !self.permit_reconnect {
            self.last_permit_attempt = None;
        }
        // A reconnect means a new authenticated transaction; the previous
        // snapshot's binding was for the old one, and the trusted context it
        // would be refreshed against may itself have changed while
        // disconnected. Drop it now rather than let it ride on its own
        // expiry -- `crate::compliance::permit_context`'s own doc comment on
        // why dropping on reconnect is the caller's job, not this module's.
        self.pending_permit = PermitUpdate::Lost;
        let registering = self.node_id.is_empty();
        let mut conn = Connection::open(
            self.endpoint.clone(),
            &self.pins,
            self.node_id.clone(),
            &*self.identity,
            &ServerVerifier,
            // A node the server already knows must not present its key: that is
            // identity substitution, not re-registration.
            registering,
            &randomness(),
            karst_control_client::transport::KIND_PUSH,
            Arc::clone(&self.pushed),
            Arc::clone(&self.push_telemetry),
        )
        .await
        .map_err(|e| Error::Server(e.to_string()))?;

        if registering {
            // `conn` is still a plain local here, not yet `self.conn` — so
            // `self.login(&mut conn)` borrows `self` and `conn` independently,
            // with none of the aliasing `Option::take` exists to work around
            // elsewhere in this file.
            self.login(&mut conn).await?;
        }
        self.compliance_reconnect = false;
        self.permit_reconnect = false;
        self.conn = Some(conn);
        Ok(())
    }

    /// Let go of the held connection, so the next sync opens a new one.
    ///
    /// A connection's reader task lives on the tokio runtime that opened it.
    /// `load_config`'s first sync runs on a runtime that is dropped when it
    /// returns, taking that reader with it: the server sees the session end
    /// and the connection is dead before the refresh loop first uses it. The
    /// refresh loop calls this before its first sync so it connects on its
    /// own runtime at once, instead of finding out on a failed request
    /// seconds later, which left the node without a session, or pushes, for
    /// that long (#681).
    pub fn drop_connection(&mut self) {
        self.conn = None;
    }

    /// A signal that fires whenever this client's held connection has an
    /// unprompted push waiting — GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73). Stable across reconnects;
    /// see the `pushed` field.
    #[must_use]
    pub fn push_signal(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.pushed)
    }

    /// GitHub issue #155 diagnostics — see
    /// [`karst_control_client::transport::PushTelemetry`]'s own doc comment.
    /// Stable across reconnects, the same way `push_signal` is.
    #[must_use]
    pub fn push_telemetry(&self) -> Arc<karst_control_client::transport::PushTelemetry> {
        Arc::clone(&self.push_telemetry)
    }

    /// Authenticate and durably enroll without changing host networking.
    ///
    /// # Errors
    /// Returns server, credential, pin, or receipt persistence failures.
    pub async fn enroll(&mut self) -> Result<(), Error> {
        self.ensure_connected().await
    }

    /// Register with the server and fetch a netmap.
    ///
    /// Reuses the held connection ([`ensure_connected`](Self::ensure_connected))
    /// rather than opening and dropping one per call — the fix described by GitHub issues
    /// [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73): a connection that only exists for the duration of one
    /// sync gives the server nothing to push a deprovisioning notice to
    /// between polls.
    ///
    /// # Errors
    ///
    /// [`Error::Server`] if the server refuses or cannot be reached, or does
    /// not finish within [`SYNC_TIMEOUT`].
    pub async fn sync(&mut self) -> Result<Outcome, Error> {
        let limit = self.sync_timeout;
        if let Ok(result) = tokio::time::timeout(limit, self.sync_unbounded()).await {
            return result;
        }
        // Cancelling is safe at any await in `sync_unbounded`: each request is
        // its single await, with state only changed after it returns, and the
        // connection is out of `self.conn` while one is in flight, so the
        // dropped future took it with it. Clearing it again only makes that
        // explicit: a connection that stalled once is never reused.
        self.conn = None;
        Err(Error::Server(format!(
            "the control server did not answer within {}s; reconnecting",
            limit.as_secs()
        )))
    }

    #[cfg(test)]
    fn set_sync_timeout(&mut self, limit: Duration) {
        self.sync_timeout = limit;
    }

    async fn sync_unbounded(&mut self) -> Result<Outcome, Error> {
        self.ensure_connected().await?;
        // Taken out rather than borrowed in place: `fetch`/`fetch_bedrock`
        // take `&mut self` *and* `&mut Connection`, which `self.conn` cannot
        // supply simultaneously without this. Put back below once both calls
        // are done with it — and only if it is still good; a failed `fetch`
        // means the connection is presumed dead and `sync` is left with
        // nothing to put back, so the next call reconnects.
        let mut conn = self.conn.take().ok_or(Error::Server(
            "connected but the connection vanished before use".to_owned(),
        ))?;

        let outcome = match self.fetch(&mut conn).await {
            Ok(outcome) => outcome,
            Err(e) => return Err(e),
        };

        // After the netmap, because the netmap carries the head this fetch is
        // trying to reach. A failure here is reported but does not fail the
        // sync: the node keeps enforcing on what it last verified (§4), and
        // losing a netmap over an unreachable log would let a server disable
        // the whole network by withholding one. It also does not cost the
        // connection: unlike `fetch`, a bedrock decode/verify failure here
        // says nothing about whether the transport is still good.
        if let Err(e) = self.fetch_bedrock(&mut conn).await {
            tracing::warn!(error = %e, "bedrock fetch failed, enforcing on the last verified log");
        }
        if self.compliance_ingestion_schema == 1
            && crate::compliance::report_due(
                self.last_compliance_attempt,
                std::time::Instant::now(),
            )
        {
            self.last_compliance_attempt = Some(std::time::Instant::now());
            let result = tokio::time::timeout(
                crate::compliance::REPORT_TIMEOUT,
                self.report_compliance(&mut conn),
            )
            .await;
            if !matches!(result, Ok(Ok(()))) {
                // A timeout can leave a late reply queued, and a refusal closes
                // the server stream. Never reuse either connection. Keep the
                // valid netmap, but do not record evidence acceptance locally.
                self.compliance_reconnect = true;
                tracing::warn!("device compliance report failed; evidence was not confirmed, reconnecting on the next sync");
                return Ok(outcome);
            }
        }
        if self.compliance_permit_schema == 1
            && crate::compliance::permit_due(self.last_permit_attempt, std::time::Instant::now())
        {
            self.last_permit_attempt = Some(std::time::Instant::now());
            let result = tokio::time::timeout(
                crate::compliance::PERMIT_REQUEST_TIMEOUT,
                self.request_permit(&mut conn),
            )
            .await;
            if let Ok(Ok(snapshot)) = result {
                self.pending_permit = PermitUpdate::Fresh(snapshot);
            } else {
                // Same reasoning as the compliance-report failure above:
                // never reuse a connection a timed-out or refused request may
                // have left desynced. The held snapshot (if any) is
                // untouched -- its own expiry, not this failure, is what
                // bounds how long it keeps being honored.
                self.permit_reconnect = true;
                tracing::warn!("compliance permit request failed; reconnecting on the next sync");
                return Ok(outcome);
            }
        }
        self.conn = Some(conn);
        Ok(outcome)
    }

    /// Takes whatever permit update is pending, leaving `Unchanged` behind.
    /// Called once per `sync` by the caller that owns the engine
    /// (`run.rs`), the same way `bedrock_snapshot`/`to_config` are.
    pub fn take_permit_update(&mut self) -> PermitUpdate {
        std::mem::replace(&mut self.pending_permit, PermitUpdate::Unchanged)
    }

    /// Use a shorter poll when a live server advertises ingestion or permit
    /// support, whichever asks for the tighter interval.
    #[must_use]
    pub fn refresh_interval(&self) -> Duration {
        // Restore the push stream promptly after a failed report; the next
        // connection keeps the report retry interval to avoid a reconnect loop.
        if self.compliance_reconnect || self.permit_reconnect {
            return Duration::from_secs(1);
        }
        let mut interval = REFRESH;
        if self.compliance_ingestion_schema == 1 {
            interval = interval.min(crate::compliance::REPORT_INTERVAL);
        }
        if self.compliance_permit_schema == 1 {
            interval = interval.min(crate::compliance::PERMIT_REFRESH_INTERVAL);
        }
        interval
    }

    /// Request and validate a fresh permit snapshot over the held
    /// connection. `permit_context` must already be populated -- the caller
    /// only invokes this when `compliance_permit_schema == 1`, which is
    /// exactly when `fetch` populated it from the same live response.
    async fn request_permit(
        &self,
        conn: &mut Connection,
    ) -> Result<karst_control_client::compliance::PermitSnapshot, Error> {
        use karst_control_client::compliance::PendingPermitRequest;
        use prost::Message as _;
        let context = self
            .permit_context
            .clone()
            .ok_or_else(|| Error::Protocol("compliance permit context missing".into()))?;
        let started = crate::compliance::elapsed_now();
        let pending = PendingPermitRequest::new(context, crate::random_seed(), started)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        let raw = self
            .request(
                conn,
                KIND_COMPLIANCE_PERMIT,
                &pending.request().encode_to_vec(),
            )
            .await?;
        let reply = pb::KarstCompliancePermitSnapshot::decode(raw.as_slice())
            .map_err(|e| Error::Protocol(format!("permit response: {e}")))?;
        let now = crate::compliance::elapsed_now();
        pending
            .accept(&reply, now)
            .map_err(|e| Error::Protocol(e.to_string()))
    }

    async fn report_compliance(&self, conn: &mut Connection) -> Result<(), Error> {
        use pb::karst_compliance_request::Operation;
        use prost::Message as _;
        let started = std::time::Instant::now();
        let request = pb::KarstComplianceRequest {
            schema_version: 1,
            operation: Some(Operation::Challenge(true)),
        };
        let raw = self
            .request(conn, KIND_COMPLIANCE, &request.encode_to_vec())
            .await?;
        let challenge = pb::KarstComplianceResponse::decode(raw.as_slice())
            .map_err(|_| Error::Protocol("invalid compliance challenge response".into()))?;
        if challenge.schema_version != 1
            || challenge.challenge.len() != 32
            || challenge.accepted
            || !(1..=60).contains(&challenge.valid_for_seconds)
        {
            return Err(Error::Protocol("invalid compliance challenge".into()));
        }
        // Fresh local reads start only after the authenticated challenge.
        let report = crate::compliance::collect(challenge.challenge).await;
        if started.elapsed() >= Duration::from_secs(u64::from(challenge.valid_for_seconds)) {
            return Err(Error::Protocol(
                "compliance challenge expired during collection".into(),
            ));
        }
        let request = pb::KarstComplianceRequest {
            schema_version: 1,
            operation: Some(Operation::Report(report)),
        };
        let raw = self
            .request(conn, KIND_COMPLIANCE, &request.encode_to_vec())
            .await?;
        let response = pb::KarstComplianceResponse::decode(raw.as_slice())
            .map_err(|_| Error::Protocol("invalid compliance report response".into()))?;
        if response.schema_version != 1
            || !response.accepted
            || !response.challenge.is_empty()
            || response.valid_for_seconds != 0
        {
            return Err(Error::Protocol("compliance report was not accepted".into()));
        }
        Ok(())
    }

    /// Fetch and verify Bedrock entries this node has not yet seen.
    ///
    /// Asks from its own verified tip rather than accepting a push: a push
    /// would let the server choose where verification begins, and verification
    /// that does not begin at genesis proves nothing about what came before.
    ///
    /// # Errors
    ///
    /// [`Error::Server`] if the request fails, [`Error::Protocol`] if the
    /// response does not decode, and [`Error::Bedrock`] if the chain does not
    /// verify — in which case the previously verified state is retained.
    pub async fn fetch_bedrock(
        &mut self,
        conn: &mut Connection,
    ) -> Result<crate::bedrock::Outcome, Error> {
        use prost::Message as _;

        let req = pb::KarstBedrockRequest {
            since_seq: self.bedrock.verified_seq(),
        };
        let raw = self
            .request(conn, KIND_BEDROCK, &req.encode_to_vec())
            .await?;
        let resp = pb::KarstBedrockResponse::decode(raw.as_slice())
            .map_err(|e| Error::Protocol(format!("bedrock response: {e}")))?;

        let Some(head) = resp.head.as_ref() else {
            // No log on the server. Not an error, and not a reason to discard
            // one this node has already verified: a server that "forgets" its
            // log must not thereby disable enforcement everywhere.
            return Ok(crate::bedrock::Outcome::Absent);
        };

        let mut entries = Vec::with_capacity(resp.entries.len());
        for raw in &resp.entries {
            entries.push(
                karst_bedrock::Entry::decode(raw)
                    .map_err(|e| Error::Protocol(format!("bedrock entry: {e}")))?,
            );
        }

        let outcome = self.bedrock.extend(entries).map_err(Error::Bedrock)?;

        if !self.bedrock.matches_head(&head.hash, head.seq)
            && self.bedrock.verified_seq() < head.seq
        {
            // The server has more than it sent — a bounded reply, by design.
            // The caller polls again; saying so is better than looking stalled.
            tracing::info!(
                verified_seq = self.bedrock.verified_seq(),
                head_seq = head.seq,
                "bedrock: more entries to fetch"
            );
        }

        if let Err(e) = self.save_bedrock() {
            tracing::warn!(error = %e, "could not persist the verified bedrock log");
        }
        Ok(outcome)
    }

    /// A snapshot of the verified log, for the datapath to compare peer head
    /// claims against — `bedrock-v1.md` §5 layer 3.
    #[must_use]
    pub fn bedrock_snapshot(&self) -> std::sync::Arc<crate::bedrock::Log> {
        std::sync::Arc::new(self.bedrock.clone())
    }

    /// The verified Bedrock state, or `None` when nothing has verified.
    #[must_use]
    pub fn bedrock_state(&self) -> Option<&karst_bedrock::State> {
        self.bedrock.state()
    }

    /// The enforcement level actually in force — `bedrock-v1.md` §6.
    ///
    /// The **stronger** of this node's configured floor and what the server
    /// advertises, so a server can raise enforcement but never lower it. That
    /// is ADR-0006's rule for cipher suites, applied here for the same reason:
    /// Bedrock exists because the coordination server may be compromised, so a
    /// server able to select `off` would switch the mechanism off by saying so.
    ///
    /// A root-signed `disable` in the log does turn it off, and that is
    /// deliberate — it needs `k` offline root keys and is permanently visible
    /// in the log, which is the difference between a documented retirement and
    /// a bypass.
    #[must_use]
    pub fn bedrock_mode(&self) -> BedrockMode {
        if self.bedrock.state().is_some_and(|s| s.disabled) {
            return BedrockMode::Off;
        }
        self.bedrock_floor.max(self.netmap.bedrock_head.mode)
    }

    /// Peers that enforcement would exclude, at time `now`.
    ///
    /// Computed in both `advisory` and `enforcing`, because the whole point of
    /// advisory mode is to show an operator exactly this list before anybody is
    /// cut off.
    #[must_use]
    pub fn bedrock_exclusions(&self, now: i64) -> Vec<crate::bedrock::Exclusion> {
        if self.bedrock_mode() == BedrockMode::Off {
            return Vec::new();
        }
        let mut out = Vec::new();
        for peer in self.netmap.peers() {
            let handle = String::from_utf8_lossy(&peer.node_id).into_owned();
            let keys = karst_bedrock::PeerKeys {
                kem_public_key: &peer.kem_public_key,
            };
            if let Some(reason) = self.bedrock.classify(&handle, keys, now) {
                out.push(crate::bedrock::Exclusion { handle, reason });
            }
        }
        out
    }

    /// Whether this node's own key is covered at `now`.
    ///
    /// A node that cannot be verified by its peers should not be quietly
    /// running: under enforcement its own peers would refuse it, so it would
    /// come up, claim health, and reach nothing. Failing at the interface with
    /// a reason is the honest outcome.
    #[must_use]
    pub fn bedrock_covers_self(&self, now: i64) -> bool {
        let handle = String::from_utf8_lossy(&self.node_id).into_owned();
        self.bedrock
            .classify(
                &handle,
                karst_bedrock::PeerKeys {
                    kem_public_key: &self.kem_public,
                },
                now,
            )
            .is_none()
    }

    /// Load the verified log written by a previous run.
    ///
    /// A missing file is a cold start, not an error. A file that exists and
    /// does not verify is reported: it is the difference between a node that
    /// has never enforced and one whose stored policy has been edited.
    pub fn load_bedrock(&mut self) -> Option<Result<(), Error>> {
        let path = self.bedrock_file.as_ref()?;
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return None,
            Err(source) => {
                return Some(Err(Error::Io {
                    path: path.clone(),
                    source,
                }));
            }
        };
        Some(match crate::bedrock::Log::decode(&raw) {
            Ok(log) => {
                self.bedrock = log;
                Ok(())
            }
            Err(e) => Err(Error::Bedrock(e)),
        })
    }

    /// Write the verified log for the next run.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the file cannot be written.
    pub fn save_bedrock(&self) -> Result<(), Error> {
        let Some(path) = self.bedrock_file.as_ref() else {
            return Ok(());
        };
        if !self.bedrock.is_present() {
            return Ok(());
        }
        std::fs::write(path, self.bedrock.encode()).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })
    }

    async fn login(&mut self, conn: &mut Connection) -> Result<(), Error> {
        use prost::Message as _;
        use zeroize::Zeroize as _;

        let req = pb::KarstLoginRequest {
            setup_key: self.setup_key.clone().unwrap_or_default(),
            meta: Some(pb::PeerSystemMeta {
                hostname: hostname(),
                // This is user-facing inventory data, not an assertion about
                // the datapath.  Send the OS explicitly so the portal can
                // distinguish a Linux client from an unknown device.
                go_os: std::env::consts::OS.to_owned(),
                platform: std::env::consts::OS.to_owned(),
                ..pb::PeerSystemMeta::default()
            }),
            // Registered here because peers cannot handshake without them:
            // phreatic-v1.md requires every node to know its peers' S_pk and
            // D_pk, and the netmap is where they are distributed from.
            kem_public_key: self.kem_public.clone(),
            ..pb::KarstLoginRequest::default()
        };

        let raw = self.request(conn, KIND_LOGIN, &req.encode_to_vec()).await?;
        let resp = pb::KarstLoginResponse::decode(raw.as_slice())
            .map_err(|e| Error::Protocol(format!("login response: {e}")))?;

        if resp.node_id.is_empty() {
            return Err(Error::Protocol(
                "the server registered this node without giving it an identifier".to_owned(),
            ));
        }
        // Checked, not trusted. The handle is a function of the key this node
        // proved possession of, so a server returning a different one is either
        // broken or answering for someone else — and adopting it would make
        // every later request ask for another node's netmap.
        let expected = self.identity.handle();
        if resp.node_id != expected.as_bytes() {
            return Err(Error::Protocol(format!(
                "the server assigned handle {:?}, but this node's identity derives {expected:?}",
                String::from_utf8_lossy(&resp.node_id)
            )));
        }
        write_secret(&self.enrollment_file, &self.enrollment_binding)?;
        // Best-effort, deliberately: this is inventory data for a menu bar
        // to show, not load-bearing the way the enrollment receipt above
        // is. A write failure here (a full disk, say) should not fail an
        // otherwise-successful login over a value nothing but a UI
        // convenience reads back.
        if !resp.dns_name.is_empty() {
            let _ = write_secret(&self.dns_name_file, &resp.dns_name);
        }
        if let Some(mut key) = self.setup_key.take() {
            key.zeroize();
        }
        self.node_id.clone_from(&resp.node_id);
        // The held connection's own copy — see `Connection::set_node_id`. A
        // registering connection is now the persistent one (it is never
        // dropped and reopened just because login finished), so without this
        // every envelope it ever sends would keep the empty handle it was
        // opened with.
        conn.set_node_id(resp.node_id);
        Ok(())
    }

    /// Report which relay this node now holds — `ponor-v1.md` §9.1.
    ///
    /// Takes effect on the next netmap request rather than sending one: the
    /// node is already on a refresh cadence, and §9.2's hysteresis exists so
    /// that this changes rarely enough for that to be soon enough.
    pub fn set_home_estavelle(&mut self, estavelle_id: Option<[u8; 32]>) {
        self.home_estavelle = estavelle_id.map_or_default(|id| id.to_vec());
    }

    /// Replace the last locally measured session observations. They are sent
    /// with the next authenticated netmap request rather than through a second
    /// control path.
    pub fn set_session_observations(&mut self, sessions: Vec<pb::KarstSessionObservation>) {
        self.sessions = sessions;
    }

    /// Replace the last locally measured anchor RTTs — ADR-0045 §4b. Like
    /// [`set_session_observations`](Self::set_session_observations), sent
    /// with the next netmap request rather than through a second control
    /// path. An empty `Vec` (the default, and every node that has not
    /// enabled `[probe] anchor_probe`) reports nothing.
    pub fn set_anchor_rtt_observations(&mut self, reports: Vec<pb::KarstAnchorRtt>) {
        self.anchor_rtt = reports;
    }

    /// Replace the last locally measured ephemeral-anchor RTTs — ADR-0045
    /// §4d. Identical discipline to
    /// [`set_anchor_rtt_observations`](Self::set_anchor_rtt_observations):
    /// an empty `Vec` (the default, and every node that has not enabled
    /// `[probe] anchor_probe`, or whose server has no ephemeral anchor
    /// configured) reports nothing.
    pub fn set_ephemeral_anchor_rtt_observations(
        &mut self,
        reports: Vec<pb::KarstEphemeralAnchorRtt>,
    ) {
        self.ephemeral_anchor_rtt = reports;
    }

    /// Replace the last read-back per-route egress counters — issue #281.
    /// Like [`set_anchor_rtt_observations`](Self::set_anchor_rtt_observations),
    /// sent with the next netmap request rather than through a second
    /// control path. An empty `Vec` (the default, and every node that is not
    /// currently a gateway for anything) reports nothing.
    pub fn set_route_observations(&mut self, observations: Vec<pb::KarstRouteObservation>) {
        self.route_observations = observations;
    }

    /// Replace this node's own current process CPU/memory sample —
    /// ADR-0078. Set fresh from [`karst_procstat::Sampler::tick`] on every
    /// refresh tick, the same "current value, not a queued delta" posture
    /// `set_candidates` below takes, since a stale CPU figure is actively
    /// misleading in a way a stale byte-total is not.
    pub fn set_resource_observation(&mut self, observation: Option<pb::KarstResourceObservation>) {
        self.resource_observation = observation;
    }

    /// Replace this node's own current Resurgence candidate list — `karst_control.proto`'s
    /// `KarstNetmapRequest.candidates`. Set fresh from
    /// [`disco::Disco::candidates_wire`](crate::disco::Disco::candidates_wire)
    /// on every refresh tick, the same as `sessions` and unlike the queued
    /// `anchor_rtt`/`route_observations` above: the current list is what
    /// matters, never a delta to drain.
    pub fn set_candidates(&mut self, candidates: Vec<String>) {
        self.candidates = candidates;
    }

    /// GitHub issue #170: the second of the three client-side spans — the
    /// direct counterpart of `karst-control`'s own `karst.netmap.push` span,
    /// covering the round trip and this node's local
    /// [`Netmap::apply`](crate::netmap::Netmap::apply) in one span, the same
    /// way the server's span and its `netmap.push.duration.ms` histogram
    /// sample share one boundary so the two can never disagree about what
    /// "the push" means.
    #[tracing::instrument(skip_all, name = "karst.control.netmap_apply")]
    async fn fetch(&mut self, conn: &mut Connection) -> Result<Outcome, Error> {
        use prost::Message as _;

        let req = pb::KarstNetmapRequest {
            known_version: self.netmap.version,
            holds: self.netmap.holds(),
            // §9.1. Reported on the request this node is already sending
            // rather than through a call of its own: a second path to the same
            // fact is a second path that can disagree with this one.
            home_estavelle: self.home_estavelle.clone(),
            sessions: self.sessions.clone(),
            anchor_rtt: self.anchor_rtt.clone(),
            ephemeral_anchor_rtt: self.ephemeral_anchor_rtt.clone(),
            route_observations: self.route_observations.clone(),
            resource_observation: self.resource_observation,
            estavelle_lifecycle_schema: 1,
            aven_ingress_schema: 1,
            // This node understands `KarstRouteOffer`'s `dns_zone`/
            // `pinned_egress_ip` — ADR-0068, same declaration pattern as
            // `aven_ingress_schema` just above.
            dns_zone_affinity_schema: 1,
            // This node understands `KarstRouteOffer.aven_offline` — ADR-0074
            // (issue #629), same declaration pattern as
            // `dns_zone_affinity_schema` just above: a selected exit keeps
            // failing closed instead of going dormant when the offer is kept
            // but flagged offline rather than withdrawn.
            exit_availability_schema: 1,
            // This node understands `KarstEstavelle.retiring` and
            // `KarstRouteOffer.retiring` — ADR-0080 (#682): it moves its
            // home off a retiring Estavelle and ranks a retiring route
            // candidate last, using either only when there is nothing else.
            retiring_schema: 1,
            // This node understands `KarstRouteOffer.name` and hashes it
            // when set: control may label its route offers.
            route_name_schema: 1,
            software: Some(pb::KarstSoftwareIdentity {
                version: crate::VERSION.to_owned(),
                revision: crate::REVISION.to_owned(),
                artifact_id: crate::build_identity::artifact_id()
                    .unwrap_or_default()
                    .to_owned(),
            }),
            candidates: self.candidates.clone(),
            // This node both reports `candidates` above and adopts a
            // redistributed `KarstNetmapPeer.candidates` list — see
            // `disco.rs::reconcile`.
            candidate_distribution_schema: 1,
        };
        let raw = self
            .request(conn, KIND_NETMAP, &req.encode_to_vec())
            .await?;
        let resp = pb::KarstNetmapResponse::decode(raw.as_slice())
            .map_err(|e| Error::Protocol(format!("netmap response: {e}")))?;

        let compliance_schema = resp.compliance_ingestion_schema;
        // Live answers only, like the compliance schemas. Zero can also mean
        // that the server could not tell, which is not a change of role.
        let audit_role = (resp.traffic_audit_schema == 1).then(|| {
            if resp.traffic_audit_mapping.is_empty() {
                crate::traffic_audit::Role::NotAven
            } else {
                crate::traffic_audit::Role::Aven(resp.traffic_audit_mapping.clone())
            }
        });
        let audit_scopes = resp.traffic_audit_scopes.clone();
        let audit_recorded = resp.traffic_audit_recorded_cidrs.clone();
        let audit_recorded_routes = resp.traffic_audit_recorded_route_ids.clone();
        let audit_dns_scopes = resp.traffic_audit_dns_scopes.clone();
        let audit_dns_recorded = resp.traffic_audit_dns_recorded.clone();
        // Extracted before `resp` is consumed below, the same way
        // `compliance_schema` is -- `Netmap` never tracks live compliance
        // state itself; `to_wire_full`'s own hardcoded zeros are why ("never
        // trust caches as a capability advertisement").
        let permit_context = (resp.compliance_permit_schema == 1)
            .then(|| {
                crate::compliance::permit_context(
                    resp.compliance_tenant_id.clone(),
                    resp.compliance_device_id.clone(),
                    self.identity.handle(),
                    resp.compliance_policy_revision.clone(),
                )
            })
            .flatten();
        let permit_schema = u32::from(permit_context.is_some());
        match self.netmap.apply(resp) {
            Ok(outcome) => {
                self.traffic_audit_accepted = audit_role.is_some();
                if let Some(role) = audit_role {
                    self.traffic_audit_role = role;
                    self.traffic_audit_scopes = audit_scopes;
                    self.traffic_audit_dns_scopes = audit_dns_scopes;
                }
                self.traffic_audit_recorded = audit_recorded;
                self.traffic_audit_recorded_routes = audit_recorded_routes;
                self.traffic_audit_dns_recorded = audit_dns_recorded;
                self.compliance_ingestion_schema = compliance_schema;
                self.compliance_permit_schema = permit_schema;
                self.permit_context = permit_context;
                Ok(outcome)
            }
            Err(e @ crate::netmap::Error::VersionMismatch { .. }) => {
                // The node's view is not what the server believes it sent, so
                // every later request would carry a version describing a netmap
                // it does not hold — and the server would answer `unchanged`
                // for ever. Throw the view away rather than trying to repair
                // it: a repaired view is one whose relationship to the server's
                // is unknown.
                self.netmap.reset();
                Err(Error::Netmap(e))
            }
            Err(e) => Err(Error::Netmap(e)),
        }
    }

    async fn request(
        &self,
        conn: &mut Connection,
        kind: u8,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut payload = Vec::with_capacity(body.len() + 1);
        payload.push(kind);
        payload.extend_from_slice(body);
        conn.request(&payload).await.map_err(|e| {
            if kind == KIND_NETMAP {
                if let karst_control_client::transport::Error::Status(status) = &e {
                    if status
                        .message()
                        .starts_with("KARST_BEDROCK_APPROVAL_REQUIRED:")
                    {
                        return Error::Uncovered;
                    }
                }
            }
            Error::Server(e.to_string())
        })
    }

    /// Turn the held netmap into a datapath configuration.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if the netmap would leave the daemon unable to route.
    pub fn to_config(&self, local: LocalSettings) -> Result<Config, Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        self.to_config_at(local, now)
    }

    /// [`Client::to_config`] at an explicit time, so enforcement windows are
    /// testable without waiting for one.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if the netmap would leave the daemon unable to route,
    /// and [`Error::Uncovered`] if enforcement is on and this node's own key is
    /// not covered.
    pub fn to_config_at(&self, local: LocalSettings, now: i64) -> Result<Config, Error> {
        let mode = self.bedrock_mode();

        // The node's own coverage, first. Under enforcement an uncovered node
        // will be refused by every peer that is enforcing, so bringing the
        // interface up would produce a daemon that looks healthy and reaches
        // nothing.
        if mode == BedrockMode::Enforcing && !self.bedrock_covers_self(now) {
            return Err(Error::Uncovered);
        }

        let excluded: std::collections::BTreeMap<String, String> = match mode {
            // Advisory reports but never drops — that is what makes turning
            // this on survivable, and the reason the console can show an
            // operator the list before anyone is cut off.
            BedrockMode::Off | BedrockMode::Advisory => std::collections::BTreeMap::new(),
            BedrockMode::Enforcing => self
                .bedrock_exclusions(now)
                .into_iter()
                .map(|e| (e.handle, e.reason.to_string()))
                .collect(),
        };
        Config::from_netmap_enforced(local, &self.netmap, &excluded).map_err(Error::Config)
    }
}

// ── bringing a server-managed node up ───────────────────────────────────────

/// What a configuration file resolved to.
#[derive(Debug)]
pub enum Source {
    /// A static roster. No control server is involved.
    Roster,
    /// A netmap from the coordination server.
    Server {
        /// Where the netmap came from.
        origin: Origin,
        /// How many peers it carries.
        peers: usize,
    },
}

/// Whether a netmap arrived from the server or from the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Fetched from the coordination server.
    Server,
    /// Read from the encrypted on-disk cache, because the server could not be
    /// reached. The node comes up with what it last knew.
    Cache,
}

/// Build a datapath configuration from whichever source the file names.
///
/// A file with `[[peer]]` loads as a roster. A file with `[control]` registers
/// with the server, fetches a netmap and assembles the same [`Config`] from it.
///
/// # Coming up without the server
///
/// If the server cannot be reached but a cache can be opened, the node comes up
/// on the cached netmap and says so. That is the point of the cache: a
/// coordination server outage should not take every tunnel down with it, and a
/// netmap goes stale slowly — a peer that moved becomes unreachable, which is
/// no worse than the node being down.
///
/// If neither works, this fails. A node with no peers is not a degraded node,
/// it is a node that silently carries no traffic.
///
/// # Errors
///
/// [`Error`] for an unreachable server with no usable cache, a malformed key,
/// or a netmap that cannot configure a datapath.
pub fn load_config(path: &Path) -> Result<(Config, Source, Option<Client>), Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    let file: crate::config::File =
        toml::from_str(&text).map_err(|e| Error::Protocol(format!("parsing config: {e}")))?;

    // **Settled once, here, before anything opens a socket.** Every address
    // this node is about to be handed — the control server below, the relays in
    // its netmap, the endpoints in its peers — is a literal that a host with no
    // IPv4 cannot reach, and the prefix is what makes them reachable. Resolving
    // it any later would mean a control connection that had already failed.
    let nat64 = crate::nat64::resolve(file.node.nat64, file.node.listen);

    let dir = path.parent().unwrap_or(Path::new("."));
    let traffic_audit = file.traffic_audit(dir).map_err(Error::Config)?;

    let Some(section) = file.control.as_ref() else {
        let mut config = Config::load(path).map_err(Error::Config)?;
        config.nat64 = nat64;
        return Ok((config, Source::Roster, None));
    };

    if !file.peers.is_empty() {
        return Err(Error::Protocol(
            "this configuration names both [[peer]] and [control]; the peer set has \
             one source or the other, and which wins has no good answer"
                .to_owned(),
        ));
    }
    if !file.node.addresses.is_empty() {
        // A server-managed node is *assigned* its address. Honoring a local
        // one would give the interface an address the server does not know
        // about, and every packet it originated would be dropped by a peer's
        // cryptokey routing check.
        return Err(Error::Protocol(
            "node.addresses is set on a server-managed node; its addresses are \
             assigned by the coordination server"
                .to_owned(),
        ));
    }

    let keys = crate::config::load_keys(path).map_err(Error::Config)?;
    let mut client = Client::new(section, dir, &keys)?;
    client.traffic_audit = traffic_audit;
    client.reach_via_nat64(nat64);

    let aven_exit_state_path = file.aven_exit_state_path(dir).map_err(Error::Config)?;
    let local = LocalSettings {
        keys,
        listen: file.node.listen,
        port_mapping: file.node.port_mapping,
        interface: file.node.interface.clone(),
        network_mode: file.node.network_mode,
        dns: file.dns.into(),
        userspace_socks5_listen: file.node.userspace_socks5_listen,
        userspace_publish: file.node.userspace_publish.clone(),
        nat64,
        metrics_listen: file.metrics.listen,
        tracing_collector: file.tracing.collector,
        tracing_collector_server_name: file.tracing.collector_server_name.clone(),
        tracing_collector_pin_hex: file.tracing.collector_pin_hex.clone(),
        datapath_workers: file.node.datapath_workers,
        anchor_probe_enabled: file.probe.anchor_probe,
        // Resolved against the config directory like every other path here, so
        // a relative one means what an operator editing the file expects.
        estavelle_ca_file: section.estavelle_ca_file.as_ref().map(|p| resolve(p, dir)),
        prefer_quic_estavelle: section.prefer_quic_estavelle,
        selected_exit: None,
        exit_node_state_file: Some(aven_exit_state_path),
        aven_forwarding: file.aven.forwarding,
    };

    // A current-thread runtime, created and dropped here. The datapath is
    // threads and blocking syscalls; nothing below this call is async.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })?;

    // The cache first, so a node with a stale netmap still sends its digests
    // and gets a delta rather than the whole thing.
    let cached = client.load_cache();
    if let Some(Err(e)) = &cached {
        // A cache that exists and will not open is worth saying loudly: the
        // sealing key changed, and every subsequent start will do the same.
        tracing::warn!(error = %e, "netmap cache could not be opened; ignoring it");
    }
    let had_cache = matches!(cached, Some(Ok(_)));

    let origin = match runtime.block_on(client.sync()) {
        Ok(_) => {
            if let Err(e) = client.save_cache() {
                // Not fatal. The node has a netmap and can carry traffic; it
                // will simply have to refetch on the next start.
                tracing::warn!(error = %e, "could not write netmap cache");
            }
            Origin::Server
        }
        Err(e) if had_cache => {
            tracing::warn!(
                "karstd: the coordination server is unreachable ({e}); \
                 coming up on the cached netmap, which may be stale"
            );
            Origin::Cache
        }
        Err(e) => return Err(e),
    };

    let config = client.to_config(local)?;
    let peers = config.peers.len();
    Ok((config, Source::Server { origin, peers }, Some(client)))
}

// ── helpers ─────────────────────────────────────────────────────────────────

/// The key sealing the on-disk netmap cache.
///
/// Derived from the node's *secret* identity seed, so a cache copied to another
/// machine is unreadable there. The domain label separates this local-at-rest
/// use from the signing operation.
fn cache_seal_key(identity: &Identity) -> [u8; 32] {
    identity.cache_key
}

/// A fresh nonce for each cache write.
///
/// Random rather than a counter: a counter would have to survive a crash
/// between the write and the counter's own persistence, and repeating a nonce
/// under one key is a total loss of confidentiality for both messages.
fn nonce() -> [u8; 12] {
    let seed = crate::random_seed();
    let mut n = [0u8; 12];
    for (dst, src) in n.iter_mut().zip(seed.iter()) {
        *dst = *src;
    }
    n
}

fn randomness() -> EncapRandomness {
    EncapRandomness {
        statik: crate::random_seed(),
        ephemeral: crate::random_seed(),
    }
}

/// The name this node enrolls under.
///
/// The fallback is a last resort, not a default: every node that reached it
/// would appear in the console under the *same* name, which is worse than no
/// name at all for an administrator trying to revoke one device.
#[cfg(target_os = "linux")]
fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map_or_else(|_| "karst-node".to_owned(), |s| s.trim().to_owned())
}

/// As above, where there is no `/proc`.
///
/// `gethostname(3)` is the direct route and is `unsafe`; ADR-0003 confines
/// that to `karst-tun` and `karst-transport`, and adding a third exception —
/// plus a `libc` dependency to this crate — to read a string once at enrollment
/// is a poor trade. `hostname(1)` is POSIX, is in `/bin` on macOS, and this
/// runs once per daemon start.
#[cfg(not(target_os = "linux"))]
fn hostname() -> String {
    std::process::Command::new("/bin/hostname")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "karst-node".to_owned())
}

fn resolve(path: &Path, dir: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        dir.join(path)
    }
}

/// Write a file only its owner can read, creating it with those permissions
/// **before** anything is written to it, then atomically replacing the old
/// file.
///
/// The order matters. Creating the file and then tightening the mode leaves a
/// window in which the secret exists on disk and is world-readable, which is
/// exactly the window an attacker with local access is waiting for. Writing a
/// sibling temporary file also means a crash cannot truncate the previous
/// cache, and replacement repairs a pre-existing permissive mode.
fn write_secret(path: &Path, contents: &str) -> Result<(), Error> {
    write_secret_bytes(path, contents.as_bytes())
}

/// The temporary file [`write_secret_bytes`] writes through before renaming
/// into place — restricted to its owner the moment it exists, on both
/// platforms, so there is no window in which the secret sits on disk with a
/// looser default. `std::os::unix::fs::OpenOptionsExt::mode` on Unix;
/// [`karst_secure_storage::SecureFile`]'s explicit ACL (Administrators and
/// `LocalSystem` only) on Windows — the same split
/// `bins/karstd/src/exit_node.rs` draws for the identical reason.
#[cfg(unix)]
type TempFile = std::fs::File;
#[cfg(windows)]
type TempFile = karst_secure_storage::SecureFile;

#[cfg(unix)]
fn create_temp_file(path: &Path) -> std::io::Result<TempFile> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn create_temp_file(path: &Path) -> std::io::Result<TempFile> {
    karst_secure_storage::SecureFile::create_new(path)
}

pub(crate) fn write_secret_bytes(path: &Path, contents: &[u8]) -> Result<(), Error> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = path.file_name().ok_or_else(|| Error::Io {
        path: path.to_owned(),
        source: std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "secret path has no file name",
        ),
    })?;

    // `create_new` makes a guessed temporary name harmless. It is deliberately
    // in the destination directory: rename is atomic only within one
    // filesystem.
    let mut temp = None;
    for _ in 0..16 {
        let mut name = std::ffi::OsString::from(".");
        name.push(file_name);
        name.push(format!(".karst-tmp-{}-", std::process::id()));
        let mut random = String::with_capacity(24);
        for byte in nonce() {
            use std::fmt::Write as _;
            let _ = write!(random, "{byte:02x}");
        }
        name.push(random);
        let candidate = parent.join(name);
        match create_temp_file(&candidate) {
            Ok(file) => {
                temp = Some((candidate, file));
                break;
            }
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(Error::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    let Some((temp_path, mut file)) = temp else {
        return Err(Error::Io {
            path: path.to_owned(),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "could not allocate secret temporary file",
            ),
        });
    };

    let result = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(source) = result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(Error::Io {
            path: temp_path,
            source,
        });
    }
    if let Err(source) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(Error::Io {
            path: path.to_owned(),
            source,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::metadata(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Permissions {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

/// As above, on Windows — see `config::check_permissions`, which this
/// mirrors exactly.
#[cfg(windows)]
fn check_permissions(path: &Path) -> Result<(), Error> {
    let restricted = karst_secure_storage::is_restricted(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    if !restricted {
        return Err(Error::InsecureAcl {
            path: path.to_owned(),
        });
    }
    Ok(())
}

fn decode_hex(s: &str, expect: usize) -> Result<Vec<u8>, Error> {
    let bytes =
        crate::config::decode_hex_public(s, expect).map_err(|e| Error::Key(e.to_string()))?;
    Ok(bytes)
}

/// A pin of whatever length the field carries; the length check is the
/// caller's, so its error can name the algorithm.
fn decode_hex_any(s: &str, field: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return Err(Error::Key(format!(
            "{field} has an odd number of hex digits"
        )));
    }
    crate::config::decode_hex_public(s, s.len() / 2)
        .map_err(|e| Error::Key(format!("{field}: {e}")))
}

fn encode_hex(bytes: &[u8]) -> String {
    crate::config::encode_hex(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    use crate::scratch::Scratch;

    /// **The identity must survive a restart.** The node's handle is derived
    /// from it, so a new key on every start would enroll a new node each time —
    /// filling the account with orphans and losing every ACL written about the
    /// old one.
    #[test]
    fn an_identity_is_created_once_and_reused() {
        let dir = Scratch::new("identity");
        let path = dir.join("identity.key");
        let _ = std::fs::remove_file(&path);

        let first = Identity::load_or_create(&path).expect("create");
        let second = Identity::load_or_create(&path).expect("reload");
        assert_eq!(
            first.handle(),
            second.handle(),
            "the node's handle changed across a restart"
        );
    }

    /// `identity_handle`'s FFI wrapper (`crates/karst-ffi`) depends on this
    /// distinguishing "never enrolled" from every other failure by error
    /// kind rather than by message text.
    #[test]
    fn load_refuses_to_create_and_reports_not_found() {
        let dir = Scratch::new("load-missing");
        let path = dir.join("identity.key");
        let _ = std::fs::remove_file(&path);

        let error = Identity::load(&path).expect_err("must not create one");
        assert!(
            matches!(&error, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound),
            "{error:?}"
        );
        assert!(!path.exists(), "load must not have created a file");
    }

    /// The read-only counterpart to `an_identity_is_created_once_and_reused`
    /// — `load` must see exactly what `load_or_create` wrote, not a
    /// second, independently derived identity.
    #[test]
    fn load_sees_what_load_or_create_wrote() {
        let dir = Scratch::new("load-existing");
        let path = dir.join("identity.key");
        let _ = std::fs::remove_file(&path);

        let created = Identity::load_or_create(&path).expect("create");
        let loaded = Identity::load(&path).expect("load");
        assert_eq!(created.handle(), loaded.handle());
    }

    /// `device_name`'s "never logged in" case — the common one, since most
    /// enrolled devices in this test suite's fixtures never actually call
    /// `Client::login` against a real server.
    #[test]
    fn device_name_is_none_before_any_login() {
        let dir = Scratch::new("device-name-missing");
        let path = dir.join("identity.key");
        let _ = std::fs::remove_file(&path);
        assert_eq!(device_name(&path), None);
    }

    /// `device_name` reads exactly what was written beside the identity
    /// key, at the `.dns_name` sibling path `login` writes to — this is
    /// the read half; `login` itself needs a real server to test the
    /// write half against, so it is not exercised here.
    #[test]
    fn device_name_reads_what_was_written_beside_the_identity() {
        let dir = Scratch::new("device-name-present");
        let path = dir.join("identity.key");
        write_secret(&device_name_file(&path), "kestrel").expect("write");
        assert_eq!(device_name(&path).as_deref(), Some("kestrel"));
    }

    /// And it is created unreadable by anyone else, from the moment it exists.
    ///
    /// Unix only — Windows has no mode bitmask to inspect; see
    /// `a_created_identity_has_a_restricted_acl` for that platform's
    /// equivalent.
    #[cfg(unix)]
    #[test]
    fn a_created_identity_is_not_world_readable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = Scratch::new("mode");
        let path = dir.join("mode.key");
        let _ = std::fs::remove_file(&path);
        Identity::load_or_create(&path).expect("create");

        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "identity key is mode {mode:04o}");
    }

    /// As `a_created_identity_is_not_world_readable`, for Windows:
    /// `write_secret_bytes`'s `SecureFile` temp file carries its restricted
    /// ACL through the rename into the final identity key path.
    #[cfg(windows)]
    #[test]
    fn a_created_identity_has_a_restricted_acl() {
        let dir = Scratch::new("acl");
        let path = dir.join("acl.key");
        let _ = std::fs::remove_file(&path);
        Identity::load_or_create(&path).expect("create");

        assert!(
            karst_secure_storage::is_restricted(&path).expect("read ACL"),
            "a freshly created identity key must be restricted"
        );
    }

    #[test]
    fn cache_key_is_not_derivable_from_the_public_identity() {
        use sha2::{Digest as _, Sha256};

        let identity = Identity::from_seed(&[0x42; IDENTITY_SEED_LEN]);
        let mut public_only = Sha256::new();
        public_only.update(b"karst-netmap-cache-key-v1");
        public_only.update(&identity.public);
        let public_only: [u8; 32] = public_only.finalize().into();

        assert_ne!(cache_seal_key(&identity), public_only);
    }

    /// An existing key file others can read is refused, for the same reason the
    /// roster's is: a permissive mode is the difference between a secret and a
    /// published file.
    ///
    /// Unix only — see `a_created_identity_is_not_world_readable`.
    #[cfg(unix)]
    #[test]
    fn a_readable_identity_file_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = Scratch::new("readable");
        let path = dir.join("readable.key");
        std::fs::write(&path, encode_hex(&[0x11; IDENTITY_SEED_LEN])).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        assert!(matches!(
            Identity::load_or_create(&path),
            Err(Error::Permissions { .. })
        ));
    }

    /// As `a_readable_identity_file_is_refused`, for Windows.
    #[cfg(windows)]
    #[test]
    fn a_readable_identity_file_with_an_insecure_acl_is_refused() {
        let dir = Scratch::new("insecure");
        let path = dir.join("insecure.key");
        std::fs::write(&path, encode_hex(&[0x11; IDENTITY_SEED_LEN])).expect("write");
        grant_everyone_read(&path);

        assert!(matches!(
            Identity::load_or_create(&path),
            Err(Error::InsecureAcl { .. })
        ));
    }

    /// Replacing a cache must not inherit an insecure mode from an older file.
    /// The fresh sibling is created `0600`, then atomically renamed into place.
    #[cfg(unix)]
    #[test]
    fn overwriting_a_readable_secret_repairs_its_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = Scratch::new("cache-permissions");
        let path = dir.join("netmap.bin");
        std::fs::write(&path, b"old secret").expect("seed cache");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        write_secret_bytes(&path, b"new secret").expect("atomic replacement");

        assert_eq!(std::fs::read(&path).expect("read cache"), b"new secret");
        let mode = std::fs::metadata(&path)
            .expect("stat cache")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode & 0o077, 0, "cache mode is {mode:04o}");
    }

    /// As `overwriting_a_readable_secret_repairs_its_permissions`, for
    /// Windows: the fresh sibling is a [`karst_secure_storage::SecureFile`]
    /// with its own explicit ACL, so replacing an Everyone-readable cache
    /// repairs it the same way a fresh one is protected from creation.
    #[cfg(windows)]
    #[test]
    fn overwriting_an_insecure_cache_repairs_its_acl() {
        let dir = Scratch::new("cache-acl");
        let path = dir.join("netmap.bin");
        std::fs::write(&path, b"old secret").expect("seed cache");
        grant_everyone_read(&path);

        write_secret_bytes(&path, b"new secret").expect("atomic replacement");

        assert_eq!(std::fs::read(&path).expect("read cache"), b"new secret");
        assert!(
            karst_secure_storage::is_restricted(&path).expect("read ACL"),
            "the replaced cache must be restricted"
        );
    }

    /// A cache holding PSKs is subject to the same read-side permission check
    /// as the identity key; otherwise a pre-existing `0644` cache leaks until
    /// the next successful refresh happens to overwrite it.
    #[cfg(unix)]
    #[test]
    fn a_readable_cache_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = Scratch::new("readable-cache");
        let path = dir.join("netmap.bin");
        let _ = std::fs::remove_file(dir.join("id.key"));
        std::fs::write(&path, b"not important: permissions fail first").expect("seed cache");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let mut client = Client::new(
            &section(dir.path(), Some("netmap.bin")),
            dir.path(),
            &keys(),
        )
        .expect("client");

        assert!(matches!(
            client.load_cache(),
            Some(Err(Error::Permissions { .. }))
        ));
    }

    /// As `a_readable_cache_is_refused`, for Windows.
    #[cfg(windows)]
    #[test]
    fn a_cache_with_an_insecure_acl_is_refused() {
        let dir = Scratch::new("insecure-cache");
        let path = dir.join("netmap.bin");
        let _ = std::fs::remove_file(dir.join("id.key"));
        std::fs::write(&path, b"not important: the ACL check fails first").expect("seed cache");
        grant_everyone_read(&path);
        let mut client = Client::new(
            &section(dir.path(), Some("netmap.bin")),
            dir.path(),
            &keys(),
        )
        .expect("client");

        assert!(matches!(
            client.load_cache(),
            Some(Err(Error::InsecureAcl { .. }))
        ));
    }

    /// Build the insecure fixture Windows-only tests need — `icacls`, not
    /// this crate's own ACL machinery, so the test exercises real Windows
    /// behavior rather than this code agreeing with itself. As
    /// `bins/karstd/src/config.rs`'s helper of the same name.
    #[cfg(windows)]
    fn grant_everyone_read(path: &Path) {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg("Everyone:(R)")
            .output()
            .expect("run icacls");
        assert!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn a_handle_is_a_function_of_the_seed() {
        let a = Identity::from_seed(&[0x07; IDENTITY_SEED_LEN]);
        let b = Identity::from_seed(&[0x07; IDENTITY_SEED_LEN]);
        let c = Identity::from_seed(&[0x08; IDENTITY_SEED_LEN]);
        assert_eq!(a.handle(), b.handle());
        assert_ne!(a.handle(), c.handle());
        assert_eq!(a.handle().len(), 44, "a handle is a 44-character base64");
    }

    /// The identity signs the control channel and nothing else prints it.
    #[test]
    fn debug_output_carries_the_handle_and_no_key_material() {
        let id = Identity::from_seed(&[0x09; IDENTITY_SEED_LEN]);
        let rendered = format!("{id:?}");
        assert!(rendered.contains(&id.handle()));
        assert!(
            !rendered.contains("signing"),
            "the private half must not render: {rendered}"
        );
    }

    fn section(dir: &Path, cache: Option<&str>) -> ControlSection {
        ControlSection {
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            server: "http://127.0.0.1:1".to_owned(),
            server_kem_pin: encode_hex(&[0x01; 1184]),
            server_verify_pin: encode_hex(&[0x02; 2592]),
            identity_key_file: dir.join("id.key"),
            setup_key: Some("setup".to_owned()),
            bedrock_mode: None,
            control_minimum_version: None,
            cache_file: cache.map(|c| dir.join(c).to_string_lossy().into_owned().into()),
        }
    }

    fn keys() -> karst_noise::handshake::StaticKeys {
        karst_noise::handshake::StaticKeys::from_seed(&[0x21; 64])
    }

    /// GitHub issue #610: a server that accepts the connection and then never
    /// answers must not hold `sync` (and the refresh loop behind it) forever.
    /// Before the deadline, this sync never returned.
    #[test]
    fn a_silent_server_times_the_sync_out_instead_of_hanging_it() {
        let dir = Scratch::new("silent-server");
        let _ = std::fs::remove_file(dir.join("id.key"));

        // Accepts every connection, reads nothing and writes nothing.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming().flatten() {
                held.push(stream);
            }
        });

        let mut silent = section(dir.path(), None);
        silent.server = format!("http://{address}");
        let mut client = Client::new(&silent, dir.path(), &keys()).expect("client");
        client.set_sync_timeout(Duration::from_millis(300));

        // Run on its own thread, so a regression fails here instead of
        // hanging the test binary.
        let (done, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let result = runtime.block_on(client.sync());
            let _ = done.send((result.map(|_| ()), client.conn.is_none()));
        });
        let (result, dropped) = outcome
            .recv_timeout(Duration::from_secs(10))
            .expect("sync against a silent server never returned");
        match result {
            Err(Error::Server(m)) => assert!(m.contains("did not answer"), "{m}"),
            other => panic!("expected the sync to time out, got {other:?}"),
        }
        assert!(
            dropped,
            "a connection that stalled must not be kept for reuse"
        );
    }

    /// A mistyped pin must stop the daemon at startup with the field name in
    /// the message — not surface later as an authentication failure against a
    /// server that is behaving perfectly.
    #[test]
    fn a_pin_of_the_wrong_length_is_refused_at_startup() {
        let dir = Scratch::new("pins");
        let _ = std::fs::remove_file(dir.join("id.key"));

        let mut short = section(dir.path(), None);
        short.server_verify_pin = encode_hex(&[0x02; 32]);
        match Client::new(&short, dir.path(), &keys()) {
            Err(Error::Key(m)) => assert!(m.contains("server_verify_pin"), "{m}"),
            other => panic!("expected a key error, got {other:?}"),
        }

        let mut short = section(dir.path(), None);
        short.server_kem_pin = encode_hex(&[0x01; 32]);
        match Client::new(&short, dir.path(), &keys()) {
            Err(Error::Key(m)) => assert!(m.contains("server_kem_pin"), "{m}"),
            other => panic!("expected a key error, got {other:?}"),
        }
    }

    /// Regression: the enrollment receipt binds server, pins, and identity
    /// together, and a bad pin changes that binding too — so a naive ordering
    /// hits the receipt mismatch before it ever validates the pin's shape, and
    /// an operator who mistyped a pin sees "re-enrollment required" instead of
    /// which field they typo'd. The pin must be validated first regardless of
    /// what receipt, if any, is already on disk.
    #[test]
    fn a_bad_pin_is_named_even_with_a_receipt_on_disk() {
        use sha2::{Digest as _, Sha384};

        let dir = Scratch::new("bad-pin-with-receipt");
        let _ = std::fs::remove_file(dir.join("id.key"));
        let _ = std::fs::remove_file(dir.join("id.key.enrolled"));

        let good = section(dir.path(), None);
        let identity = Identity::load_or_create(&dir.join("id.key")).expect("identity");
        let binding = format!(
            "{}\n{}\n{}\n{}",
            good.server,
            good.server_kem_pin,
            good.server_verify_pin,
            identity.handle()
        );
        let enrollment_binding = encode_hex(&Sha384::digest(binding.as_bytes()));
        write_secret(&dir.join("id.key.enrolled"), &enrollment_binding).expect("seed receipt");

        let mut bad = section(dir.path(), None);
        bad.server_kem_pin = encode_hex(&[0x01; 32]);
        match Client::new(&bad, dir.path(), &keys()) {
            Err(Error::Key(m)) => assert!(m.contains("server_kem_pin"), "{m}"),
            other => panic!("expected a key error naming server_kem_pin, got {other:?}"),
        }
    }

    /// **The cache must be unreadable without the node's key**, because it
    /// carries a per-pair PSK for every peer (PLAN.md §2.6).
    #[test]
    fn the_cache_round_trips_and_is_not_plaintext() {
        use karst_control_client::transport::pb;

        let dir = Scratch::new("cache");
        let _ = std::fs::remove_file(dir.join("id.key"));
        let _ = std::fs::remove_file(dir.join("netmap.bin"));
        let mut client = Client::new(
            &section(dir.path(), Some("netmap.bin")),
            dir.path(),
            &keys(),
        )
        .expect("client");

        // A netmap with a recognizable PSK.
        let psk = vec![0xAB; 32];
        let mut resp = pb::KarstNetmapResponse {
            psk_epoch: 4,
            node_id: b"self".to_vec(),
            addresses: vec!["100.64.0.1/16".to_owned()],
            dns_name: "self".to_owned(),
            peers: vec![pb::KarstNetmapPeer {
                home_estavelle: Vec::new(),
                node_id: b"aaa".to_vec(),
                allowed_ips: vec!["100.64.0.2/32".to_owned()],
                dns_name: "alpha".to_owned(),
                endpoint: String::new(),
                kem_public_key: vec![0x11; 1568],
                psk: psk.clone(),
                psk_previous: Vec::new(),
                disco_key: vec![0xCD; 32],
                candidates: Vec::new(),
            }],
            ..pb::KarstNetmapResponse::default()
        };
        let mut projected = Netmap::new();
        projected.apply(resp.clone()).ok();
        resp.version = projected.content_version();
        client.netmap.apply(resp).expect("apply");

        client.save_cache().expect("save");

        let raw = std::fs::read(dir.join("netmap.bin")).expect("read back");
        assert!(
            !raw.windows(32).any(|w| w == psk.as_slice()),
            "the PSK is on disk in plaintext"
        );

        let mut reloaded = Client::new(
            &section(dir.path(), Some("netmap.bin")),
            dir.path(),
            &keys(),
        )
        .expect("client");
        let outcome = reloaded
            .load_cache()
            .expect("a cache exists")
            .expect("open");
        assert_eq!(outcome, Outcome::Replaced { peers: 1 });
        assert_eq!(reloaded.netmap().version, client.netmap().version);
        assert_eq!(
            reloaded
                .netmap()
                .peer(b"aaa")
                .expect("held")
                .psk
                .as_ref()
                .map(crate::netmap::Psk::as_bytes),
            Some(&[0xAB; 32]),
            "the PSK must survive, or every peer becomes lattice-only after a restart"
        );
    }

    /// A cache written under a different identity must not open. It is bound to
    /// the node's key, so copying one to another machine gains nothing.
    #[test]
    fn a_cache_from_another_node_does_not_open() {
        let dir = Scratch::new("foreign");
        let _ = std::fs::remove_file(dir.join("id.key"));
        let _ = std::fs::remove_file(dir.join("nm.bin"));
        let client =
            Client::new(&section(dir.path(), Some("nm.bin")), dir.path(), &keys()).expect("client");
        client.save_cache().expect("save");

        // A different node: new identity file, same cache.
        let other = Scratch::new("foreign-other");
        let _ = std::fs::remove_file(other.join("id.key"));
        let mut moved = section(other.path(), None);
        moved.cache_file = Some(dir.join("nm.bin"));
        let mut foreign = Client::new(&moved, other.path(), &keys()).expect("client");

        match foreign.load_cache() {
            Some(Err(Error::Cache(_))) => {}
            other => panic!("a foreign cache opened: {other:?}"),
        }
    }

    /// A missing cache is a cold start, which is normal — not an error to be
    /// reported as a failure.
    #[test]
    fn a_missing_cache_is_not_an_error() {
        let dir = Scratch::new("cold");
        let _ = std::fs::remove_file(dir.join("id.key"));
        let _ = std::fs::remove_file(dir.join("absent.bin"));
        let mut client = Client::new(
            &section(dir.path(), Some("absent.bin")),
            dir.path(),
            &keys(),
        )
        .expect("client");
        assert!(
            client.load_cache().is_none(),
            "a cold start is not a failure"
        );
    }

    /// Configured with no cache file, nothing is written — a node that opts out
    /// must not leave PSKs on disk anyway.
    #[test]
    fn no_cache_file_means_nothing_is_written() {
        let dir = Scratch::new("nocache");
        let _ = std::fs::remove_file(dir.join("id.key"));
        let mut client =
            Client::new(&section(dir.path(), None), dir.path(), &keys()).expect("client");
        client.save_cache().expect("a no-op save must succeed");
        assert!(client.load_cache().is_none());
    }

    /// The request kinds are on the wire and shared with the Go server's
    /// `bootstrap.KindLogin` and `KindNetmap`. Changing either breaks every
    /// deployed node.
    #[test]
    fn request_kinds_are_pinned() {
        assert_eq!(KIND_LOGIN, 1);
        assert_eq!(KIND_NETMAP, 2);
        assert_eq!(KIND_COMPLIANCE, 5);
        assert_eq!(KIND_COMPLIANCE_PERMIT, 6);
    }
}
