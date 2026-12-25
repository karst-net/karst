// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The peer roster, from either of its two sources.
//!
//! Phase 2 had no control server, so the roster was a hand-written TOML file.
//! Phase 3 adds the other source: [`Config::from_netmap`] builds the *same*
//! types out of what the coordination server sent. That was the promise this
//! module made in Phase 2 and it held — nothing downstream can tell where a
//! peer came from, and the datapath did not change to accommodate the second
//! source.
//!
//! The two are mutually exclusive. A file naming both `[[peer]]` and
//! `[control]` is refused rather than merged: two sources defining the peer set
//! makes "which one wins" an interesting question, and it has no good answer.
//!
//! # Secrets
//!
//! This file names two kinds of secret: the node's own private key and the
//! per-pair PSKs. Both are covered by THREAT-MODEL R5, so:
//!
//! - Files carrying secrets are refused if they are readable beyond their
//!   owner. A permissive mode is not a warning to be scrolled past — it is the
//!   difference between a secret and a published file.
//! - Every type here has a hand-written `Debug` that redacts key material. A
//!   derived `Debug` would print private keys into any log line or bug report
//!   that formatted a config.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use karst_crypto::kem::{KemKind, KemPublicKey};
use karst_noise::handshake::{PeerPublic, StaticKeys};

use crate::filter::{PacketFilter, SshFilter};
use crate::netmap::Netmap;
use crate::routing::{AllowedIps, InterfaceAddress, Prefix};

/// Bytes of seed material a node's private key file carries: 64 for ML-KEM-1024.
pub const PRIVATE_KEY_LEN: usize = 64;

/// Where `karstd` looks for its configuration unless told otherwise.
#[cfg(not(windows))]
pub const DEFAULT_CONFIG_PATH: &str = "/etc/karst/karstd.toml";
/// As above, for Windows: `%ProgramData%\Karst\karstd.toml` — the directory
/// `packaging/windows/Product.wxs` installs `karstd.toml.example` into
/// (`DATAFOLDER` there) and `karst_dns::host::Nrpt`'s own revert record
/// already lives under. The MSI's `ServiceInstall` still passes `--config`
/// explicitly rather than relying on this default, so the two cannot
/// quietly drift apart; this exists for a `karstd.exe` invoked by hand.
#[cfg(windows)]
pub const DEFAULT_CONFIG_PATH: &str = r"C:\ProgramData\Karst\karstd.toml";

/// Where `karstd` obtains and delivers bare IP packets.
///
/// TUN remains the default so existing services and host routing are unchanged.
/// Userspace mode is for an explicitly configured unprivileged sidecar.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    /// A Linux TUN device and host routes; requires `CAP_NET_ADMIN`.
    #[default]
    Tun,
    /// The pure-Rust IP stack; no host network configuration is attempted.
    Userspace,
}

/// Anything that stopped a configuration from loading.
#[derive(Debug)]
pub enum ConfigError {
    /// The file could not be read.
    Read {
        /// Which file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The file parsed as TOML but not as a Karst configuration.
    Parse {
        /// Which file.
        path: PathBuf,
        /// The parser's message.
        message: String,
    },
    /// A file holding secrets is readable by more than its owner.
    Permissions {
        /// Which file.
        path: PathBuf,
        /// The mode found, as octal.
        mode: u32,
    },
    /// Windows counterpart of [`Self::Permissions`]: the file's ACL grants
    /// access to a broad group such as Everyone, Authenticated Users, Users
    /// or Guests — see [`karst_secure_storage::is_restricted`]. A distinct
    /// variant rather than reusing `Permissions` because there is no `mode`
    /// to report and "chmod 600" is not an instruction a Windows operator
    /// can follow.
    #[cfg(windows)]
    InsecureAcl {
        /// Which file.
        path: PathBuf,
    },
    /// A hex field was not valid hex, or was the wrong length.
    Hex {
        /// Which field.
        field: String,
        /// What was wrong.
        reason: String,
    },
    /// A key was syntactically fine but not a valid encoding.
    InvalidKey {
        /// Which peer.
        peer: String,
        /// Which field.
        field: &'static str,
    },
    /// An `allowed_ips` entry was malformed.
    Prefix {
        /// Which peer.
        peer: String,
        /// The parse error.
        source: crate::routing::PrefixError,
    },
    /// Two peers claim the same address range.
    Conflict(crate::routing::Conflict),
    /// Two peers claim the same `dns_zone` — ADR-0068.
    ZoneConflict(crate::zone_route::ZoneConflict),
    /// Two peers share a name, so log lines and `karst status` could not tell
    /// them apart.
    DuplicatePeerName(String),
    /// The roster is empty or otherwise unusable.
    Unusable(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(f, "reading {}: {source}", path.display()),
            Self::Parse { path, message } => write!(f, "parsing {}: {message}", path.display()),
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
            Self::Hex { field, reason } => write!(f, "field {field}: {reason}"),
            Self::InvalidKey { peer, field } => {
                write!(f, "peer {peer:?}: {field} is not a valid key encoding")
            }
            Self::Prefix { peer, source } => write!(f, "peer {peer:?}: {source}"),
            Self::Conflict(c) => write!(f, "{c}"),
            Self::ZoneConflict(c) => write!(f, "{c}"),
            Self::DuplicatePeerName(n) => write!(f, "two peers are both named {n:?}"),
            Self::Unusable(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for ConfigError {}

// ── the on-disk shape ───────────────────────────────────────────────────────

/// The whole file.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    /// This node.
    pub node: NodeSection,
    /// Local policy shared by specific-prefix and default-route forwarding.
    #[serde(default)]
    pub aven: AvenSection,
    /// The roster. `#[serde(default)]` so a node with no peers still loads —
    /// that is a valid, if lonely, state and a clearer error comes later.
    #[serde(default, rename = "peer")]
    pub peers: Vec<PeerSection>,
    /// Where to fetch a netmap from, if this node is server-managed.
    ///
    /// Mutually exclusive with `[[peer]]`. Two sources both defining the peer
    /// set is two sources of truth, and the interesting question would become
    /// which one wins — a question with no good answer, so it is refused at
    /// load time instead.
    pub control: Option<ControlSection>,
    /// Local DNS listener and host-integration policy. Resolver records and
    /// routes still come from the authenticated netmap unless overridden.
    #[serde(default)]
    pub dns: DnsSection,
    /// The opt-in Prometheus scrape listener —
    /// plans/phase-6/08-observability.md §3.1/§5 W6 item 2.
    #[serde(default)]
    pub metrics: MetricsSection,
    /// The opt-in OTLP/HTTP trace-export destination — GitHub issue #170.
    #[serde(default)]
    pub tracing: TracingSection,
    /// The opt-in ADR-0045 §4b anchor-RTT prober.
    #[serde(default)]
    pub probe: ProbeSection,
    /// Opt-in reporting of which nodes use this Aven, and how much — ADR-0082.
    pub traffic_audit: Option<TrafficAuditSection>,
}

/// The `[traffic_audit]` TOML table: the same two keys an Estavelle takes.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficAuditSection {
    /// Private directory for reports the control plane has not stored yet.
    pub spool_dir: PathBuf,
    /// How much time one report covers. Shorter is more precise and makes
    /// the control plane store proportionally more rows.
    #[serde(default = "default_traffic_audit_window_secs")]
    pub window_secs: u64,
}

fn default_traffic_audit_window_secs() -> u64 {
    300
}

/// Local Gateway policy. Control offers cannot override this host's choice.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AvenSection {
    /// Permit forwarding for authenticated Gateway offers of either kind.
    /// Defaults to true to preserve existing deployments; this grants no routes.
    pub forwarding: bool,
    /// Durable client consent storage; independent of the forwarding switch.
    pub exit_state_file: Option<PathBuf>,
}

impl Default for AvenSection {
    fn default() -> Self {
        Self {
            forwarding: true,
            exit_state_file: None,
        }
    }
}

impl File {
    /// Check `[traffic_audit]`, resolving its directory against `dir`.
    ///
    /// # Errors
    /// If it is out of bounds, or there is no control plane to report to.
    pub fn traffic_audit(
        &self,
        dir: &Path,
    ) -> Result<Option<crate::traffic_audit::Settings>, ConfigError> {
        let Some(section) = &self.traffic_audit else {
            return Ok(None);
        };
        let refuse = |why: &str| Err(ConfigError::Unusable(format!("traffic_audit{why}")));
        if self.control.is_none() {
            return refuse(" requires [control]: reports go to the coordination server");
        }
        if section.spool_dir.as_os_str().is_empty() {
            return refuse(".spool_dir must not be empty");
        }
        if !(10..=3600).contains(&section.window_secs) {
            return refuse(".window_secs must be between 10 and 3600");
        }
        Ok(Some(crate::traffic_audit::Settings {
            // `join` keeps an absolute path as it is.
            spool_dir: dir.join(&section.spool_dir),
            window: std::time::Duration::from_secs(section.window_secs),
        }))
    }

    /// Resolve Gateway consent storage without moving existing state.
    ///
    /// # Errors
    /// Returns an error when both the Gateway table and a legacy node key
    /// configure consent storage, even if they name the same path.
    pub fn aven_exit_state_path(&self, dir: &Path) -> Result<PathBuf, ConfigError> {
        if self.aven.exit_state_file.is_some() && self.node.exit_node_state_file.is_some() {
            return Err(ConfigError::Unusable(
                "configure aven.exit_state_file or the legacy node exit-state setting, not both"
                    .into(),
            ));
        }
        Ok(self.aven.exit_state_file.as_ref().map_or_else(
            || self.node.aven_exit_state_path(dir),
            |path| {
                if path.is_absolute() {
                    path.clone()
                } else {
                    dir.join(path)
                }
            },
        ))
    }
}

/// The `[tracing]` TOML table.
///
/// Unset (the default) means the daemon originates no trace-export
/// connection at all — the same default-off posture [`MetricsSection`]
/// established for the metrics listener, for the same reason: a capability
/// that makes the node dial somewhere new needs an explicit, narrow opt-in,
/// not a default-on flip or an ambient environment variable. Unlike
/// `karst-control`'s own OTLP exporter (which does key off the `OTel` SDK's
/// standard `OTEL_EXPORTER_OTLP*` environment variables — see
/// `docs/observability.md` §2), this section is the *only* way to turn this
/// on: a stray environment variable in a process this daemon's operator does
/// not fully control must not silently start it exporting telemetry.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TracingSection {
    /// The collector to export spans to. Always TLS — there is no plaintext
    /// option, unlike `[dns] upstream` vs. `dot_upstream`'s pair, because
    /// there is no lower-sensitivity default this could fall back to.
    pub collector: Option<SocketAddr>,
    /// TLS server name presented for SNI and matched against the collector's
    /// certificate, validated against the system trust store —
    /// [`validate_tracing_collector`]'s own doc comment has the trust-model
    /// reasoning. Required whenever `collector` is set.
    pub collector_server_name: Option<String>,
    /// 64 hex characters (a 32-byte SHA-256 SPKI hash) pinning the
    /// collector's certificate instead of validating it against the system
    /// trust store — the same option and the same reason
    /// [`DotUpstreamSection::spki_pin_hex`] has one: a self-hosted collector
    /// with no public CA certificate is exactly the case pinning exists
    /// for. Omitted trusts the system CA store instead.
    pub collector_pin_hex: Option<String>,
}

/// The `[probe]` TOML table — ADR-0045 §4b.
///
/// Unset (the default) means what the ADR's own text requires: "a true
/// no-op in air-gapped deployments (ADR-0039): a node that never enables it
/// never resolves a single provider hostname." Same default-off posture as
/// [`TracingSection`] and `cloud_location.rs`'s `detect_location`, and for
/// the identical reason — a node silently gaining a new outbound target on
/// upgrade is the pattern this project avoids everywhere else.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeSection {
    /// Measure TCP-handshake RTT to each allowlisted region's provider
    /// anchor and report it on the netmap request — see
    /// [`crate::anchor_probe`]. Also gates ADR-0045 §4d's ephemeral-anchor
    /// probe pass (see [`crate::ephemeral_anchor_probe`]) — one flag for
    /// both, since both are the same outbound-probing risk this opt-in
    /// exists to gate. Off by default.
    pub anchor_probe: bool,
}

/// The `[metrics]` TOML table.
///
/// Unset (the default) means what §3.1 requires: no new network-facing
/// listener at all. `Command::Metrics` over the local control socket already
/// gives an operator the same text for a `karst metrics` textfile collector
/// or a cron job; this section exists only for one who wants a normal
/// Prometheus scrape target instead.
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsSection {
    /// A loopback-only HTTP listener serving `/metrics` as the identical
    /// text `Command::Metrics` returns. Enforced in code, not just
    /// documented — [`Config::load`] and [`Config::from_netmap_enforced`]
    /// both refuse a configured non-loopback address rather than silently
    /// binding it, the same posture §3.2 of
    /// `06-subnet-routers-and-exit-nodes.md` requires for default routes: a
    /// capability that changes what the node exposes needs an explicit,
    /// narrow opt-in.
    pub listen: Option<SocketAddr>,
}

/// How `KarstDNS` changes host resolver configuration.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostIntegration {
    #[default]
    Auto,
    Resolved,
    Resolvconf,
    Networkmanager,
    /// macOS's `/etc/resolver` directory. Selectable by name on any host so a
    /// configuration is portable and a mistake is diagnosable, and refused at
    /// startup off macOS, where the files it writes would change nothing.
    Macos,
    /// Windows's Name Resolution Policy Table. Same portability-by-name
    /// posture as `Macos` above, and refused at startup off Windows for the
    /// identical reason: the registry keys it writes would change nothing.
    Nrpt,
    /// macOS's `NetworkExtension` backend: `NEDNSSettings`, applied by the
    /// embedding `PacketTunnelProvider`'s `setTunnelNetworkSettings` call,
    /// not by this process writing `/etc/resolver` files —
    /// docs/adr/0026-macos-network-extension-backend.md item 4. Same
    /// portability-by-name posture as `Macos`/`Nrpt`, and refused at startup
    /// off macOS for the identical reason.
    NetworkExtension,
    None,
}

/// One `[[dns.dot_upstream]]` entry — a `DoT` upstream configured locally
/// rather than projected from the netmap, ADR-0034. Additive alongside
/// `DnsSection::upstream`: an existing `upstream = ["1.1.1.1:53"]` config
/// keeps working unmodified.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DotUpstreamSection {
    pub address: SocketAddr,
    pub tls_server_name: String,
    /// 64 hex characters (a 32-byte SHA-256 SPKI hash). Omitted trusts the
    /// system CA store instead — see ADR-0034's trust model.
    pub spki_pin_hex: Option<String>,
}

/// The `[dns]` TOML table.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsSection {
    pub enabled: bool,
    pub stub_address: Option<SocketAddr>,
    pub accept_netmap_config: bool,
    pub upstream: Vec<SocketAddr>,
    pub dot_upstream: Vec<DotUpstreamSection>,
    pub host_integration: HostIntegration,
}

impl Default for DnsSection {
    fn default() -> Self {
        Self {
            enabled: true,
            stub_address: None,
            accept_netmap_config: true,
            upstream: Vec::new(),
            dot_upstream: Vec::new(),
            host_integration: HostIntegration::Auto,
        }
    }
}

/// DNS settings after TOML parsing, shared by static and netmap configurations.
#[derive(Debug, Clone)]
pub struct DnsSettings {
    pub enabled: bool,
    pub stub_address: SocketAddr,
    pub accept_netmap_config: bool,
    pub upstream: Vec<SocketAddr>,
    pub dot_upstream: Vec<DotUpstreamSection>,
    pub host_integration: HostIntegration,
}

impl From<DnsSection> for DnsSettings {
    fn from(section: DnsSection) -> Self {
        Self {
            enabled: section.enabled,
            stub_address: section
                .stub_address
                .unwrap_or_else(karst_dns::default_stub_address),
            accept_netmap_config: section.accept_netmap_config,
            upstream: section.upstream,
            dot_upstream: section.dot_upstream,
            host_integration: section.host_integration,
        }
    }
}

impl Default for DnsSettings {
    fn default() -> Self {
        DnsSection::default().into()
    }
}

/// Userspace DNS lives exclusively inside the encrypted overlay. It cannot be
/// a host resolver, so reporting any host integration there would be both
/// misleading and unsafe.
fn dns_for_network_mode(mut dns: DnsSettings, mode: NetworkMode) -> DnsSettings {
    if mode == NetworkMode::Userspace {
        dns.host_integration = HostIntegration::None;
    }
    dns
}

/// The `[node]` table.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    /// UDP address to bind.
    pub listen: SocketAddr,
    /// Whether this node should ask its default gateway for an explicit port
    /// mapping on the datapath port.
    #[serde(default = "default_port_mapping")]
    pub port_mapping: bool,
    /// TUN interface name.
    #[serde(default = "default_interface")]
    pub interface: String,
    /// Packet attachment mode. Omitted keeps the privileged TUN default.
    #[serde(default)]
    pub network_mode: NetworkMode,
    /// Loopback SOCKS5 endpoint for userspace mode. Workloads use this to
    /// reach overlay TCP addresses without a TUN device.
    pub userspace_socks5_listen: Option<SocketAddr>,
    /// Overlay TCP ports this node answers on, and where each one goes.
    ///
    /// The inbound half of userspace mode's attachment; see [`crate::publish`].
    /// Empty is the default and means nothing on this node is reachable from
    /// the mesh.
    #[serde(default)]
    pub userspace_publish: Vec<PublishSection>,
    /// Addresses to assign to the interface.
    ///
    /// Required for a roster; ignored, and refused if present, for a
    /// server-managed node, whose addresses are assigned by the server.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// File holding the 64-byte hex private key seed.
    pub private_key_file: PathBuf,
    /// PSK epoch these PSKs belong to (§2.6).
    #[serde(default = "default_epoch")]
    pub psk_epoch: u32,
    /// How this node reaches IPv4 if it has no IPv4 of its own.
    ///
    /// `"auto"` — the default — discovers a NAT64 prefix by RFC 7050, and only
    /// on a node that both listens on IPv6 and holds no IPv4 address. `"off"`
    /// never synthesizes. A prefix such as `"64:ff9b::/96"` uses that one.
    /// See [`crate::nat64`] for what each gate is protecting against.
    #[serde(default)]
    pub nat64: crate::nat64::Mode,
    /// Where root-owned local exit-route consent is stored.
    ///
    /// Absent — the deployed default — means
    /// [`crate::exit_node::DEFAULT_STATE_FILE`], a fixed host path deliberately
    /// not meant to move under routine configuration. This exists for the one
    /// case that legitimately needs a different path: more than one `karstd`
    /// on the same host, such as an integration test running several nodes in
    /// separate network namespaces, which would otherwise all share one root's
    /// worth of exit-route state.
    /// Prefer `[aven].exit_state_file`. The historical node spellings
    /// `aven_exit_state_file` and `exit_node_state_file` read the same file.
    /// Serde rejects both
    /// spellings together, even with equal values, rather than choosing one.
    #[serde(
        default,
        rename = "aven_exit_state_file",
        alias = "exit_node_state_file"
    )]
    pub exit_node_state_file: Option<PathBuf>,
    /// How many TUN-queue/UDP-socket worker threads carry the datapath —
    /// karst-net/karst#118's sharded datapath.
    ///
    /// `1` — the default, and every behavior before this field existed —
    /// keeps the one TUN-reader thread and one UDP-reader thread this daemon
    /// always had. A value above `1` is otherwise silently reduced back to
    /// `1` wherever the platform or attachment mode cannot honor it: only
    /// Linux's kernel TUN path supports `IFF_MULTI_QUEUE` and
    /// `SO_REUSEPORT`, so this is a request the daemon is free to not fully
    /// grant rather than a promise it must keep, and a config file shared
    /// across a Linux server and a laptop of another kind is not an error on
    /// either.
    ///
    /// **Not the default even where it is fully supported.** More than one
    /// socket sharing this port means `SO_REUSEPORT` is set on it, and any
    /// other local process — not just another `karstd` — can then bind the
    /// same port and receive a share of this node's traffic. A single node
    /// with one flow to one peer cannot exceed roughly one core's throughput
    /// either way (PLAN.md §3.4/Phase 7): this only helps once there is more
    /// than one peer or flow to spread across cores, so it is an opt-in for
    /// the deployments that actually have that shape, not a default that
    /// would weaken every installation's "only this daemon holds this port"
    /// property for a benefit most of them cannot use.
    #[serde(default = "default_datapath_workers")]
    pub datapath_workers: usize,
}

impl NodeSection {
    /// Resolve local consent storage without moving or rewriting existing state.
    /// Relative paths remain relative to the configuration directory.
    #[must_use]
    pub fn aven_exit_state_path(&self, config_dir: &Path) -> PathBuf {
        self.exit_node_state_file.as_ref().map_or_else(
            || crate::exit_node::DEFAULT_STATE_FILE.into(),
            |path| {
                if path.is_absolute() {
                    path.clone()
                } else {
                    config_dir.join(path)
                }
            },
        )
    }
}

/// The `[control]` table: how to reach the coordination server.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlSection {
    /// Server URL, e.g. `https://karst.example.com:443`.
    pub server: String,
    /// The server's static ML-KEM-768 key, hex. Pinned at enrollment.
    pub server_kem_pin: String,
    /// The server's ML-DSA-87 verification key, hex.
    ///
    /// **Both pins are required.** The KEM key authenticates the server
    /// implicitly; the verification key is what makes the per-connection
    /// ephemeral trustworthy, and so what makes forward secrecy real. A node
    /// given only the first has a channel that authenticates and does not
    /// protect recorded traffic against later compromise of the server's
    /// static key — see `spec/karst-control-v1.md` §9.
    pub server_verify_pin: String,
    /// File holding the node's 32-byte ML-DSA-87 identity seed, hex.
    ///
    /// Distinct from `private_key_file`: that one holds the PHREATIC data-plane
    /// keys, and phreatic-v1.md §4 is explicit that the control identity is
    /// **not** used by PHREATIC. One file per role, so a leak of one does not
    /// hand over the other.
    pub identity_key_file: PathBuf,
    /// Pre-shared auth key, for the first registration.
    pub setup_key: Option<String>,
    /// The lowest control-channel protocol version this node will accept, and
    /// so the weakest cipher suite — ADR-0015 item 4. Absent means 1.
    ///
    /// A **floor**, like `bedrock_mode`: the server states its version and this
    /// node refuses anything below. That is what stops a compromised or
    /// downgraded server serving a weaker suite than the operator configured.
    /// Version 2 is the CNSA 2.0 profile and is not implemented, so setting it
    /// today refuses every server rather than quietly falling back — which is
    /// the correct behavior and the reason the version is reserved rather than
    /// omitted.
    pub control_minimum_version: Option<u32>,
    /// The lowest Bedrock enforcement level this node will accept: `off`,
    /// `advisory`, or `enforcing`. Absent means `off`.
    ///
    /// A **floor**, not a setting. The node enforces at the stronger of this
    /// and whatever the server advertises, so an operator who writes
    /// `enforcing` here cannot be talked down by a compromised coordination
    /// server — which is the whole reason Bedrock exists, and would be undone
    /// by a mode the server alone controlled. Leaving it unset lets the console
    /// drive enforcement, which is the expected deployment.
    pub bedrock_mode: Option<String>,
    /// Where to keep the encrypted netmap cache.
    ///
    /// Absent means no cache: the node fetches a full netmap on every start and
    /// cannot come up at all while the server is unreachable.
    pub cache_file: Option<PathBuf>,
    /// Extra PEM certificate authorities to trust for relay TLS, in addition to
    /// the operating system's.
    ///
    /// **`ponor-v1.md` §4.2 names three realiztic self-hosted deployments, and
    /// the system trust store covers only one of them.** An internal CA can be
    /// installed as a system root; a *self-signed* relay certificate cannot be,
    /// not without making that one host a trust anchor for every TLS connection
    /// the machine makes. This narrows that to the relay connection alone.
    ///
    /// It does not weaken relay authentication and cannot: §4.2 makes the
    /// certificate insufficient on its own, and the ML-DSA-87 identity pinned
    /// by the netmap is what actually names the relay. What this changes is
    /// only which certificates the *hop* will accept.
    ///
    /// Absent means the system roots alone, which is the right default for a
    /// relay with a public certificate.
    pub estavelle_ca_file: Option<PathBuf>,
    /// Try QUIC before TCP+TLS for relay connections — ADR-0020.
    ///
    /// **Off by default**, matching the relay side's own opt-in: a relay a
    /// node has not been told supports QUIC is not probed for it. When set,
    /// [`crate::run::relay_worker`] attempts QUIC first and falls back to
    /// TCP+TLS in the same attempt on failure, so a mixed fleet — some relays
    /// upgraded, some not — costs nothing more than the one failed dial.
    #[serde(default)]
    pub prefer_quic_estavelle: bool,
}

fn default_interface() -> String {
    karst_tun::DEFAULT_NAME.to_owned()
}

/// A `[[node.userspace_publish]]` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishSection {
    /// The overlay TCP port peers connect to.
    pub port: u16,
    /// Where connections to it are forwarded, on this host.
    pub to: SocketAddr,
}

fn validate_userspace(
    mode: NetworkMode,
    socks5_listen: Option<SocketAddr>,
    publish: &[PublishSection],
) -> Result<(), ConfigError> {
    if mode == NetworkMode::Tun {
        if socks5_listen.is_some() {
            return Err(ConfigError::Unusable(
                "node.userspace_socks5_listen requires network_mode = \"userspace\"".to_owned(),
            ));
        }
        if !publish.is_empty() {
            // TUN mode publishes nothing because it does not have to: the node
            // has a real interface, and a service bound to its overlay address
            // is reachable by the host's own listener.
            return Err(ConfigError::Unusable(
                "node.userspace_publish requires network_mode = \"userspace\"; in TUN mode a \
                 service reachable from the mesh is one bound to the interface address"
                    .to_owned(),
            ));
        }
        return Ok(());
    }
    // **Either attachment will do, but not neither.** A node with a userspace
    // stack and no way in or out of it carries packets nothing can read: it
    // establishes with its peers, reports healthy, and is useless. Requiring
    // the SOCKS listener specifically would be worse than requiring nothing —
    // an inbound-only sidecar would have to open an outbound surface it does
    // not want in order to start.
    if socks5_listen.is_none() && publish.is_empty() {
        return Err(ConfigError::Unusable(
            "network_mode = \"userspace\" requires node.userspace_socks5_listen or at least \
             one [[node.userspace_publish]] entry; without one the stack has no attachment"
                .to_owned(),
        ));
    }
    let mut ports = BTreeSet::new();
    for entry in publish {
        if entry.port == 0 {
            return Err(ConfigError::Unusable(
                "node.userspace_publish has an entry on port 0, which nothing can connect to"
                    .to_owned(),
            ));
        }
        if !ports.insert(entry.port) {
            // Two entries for one port is two answers to "where does this go",
            // and resolving it by file order would send a peer's traffic
            // somewhere nobody chose.
            return Err(ConfigError::Unusable(format!(
                "node.userspace_publish names overlay port {} twice",
                entry.port
            )));
        }
    }
    Ok(())
}

/// Refuse a configured `[metrics] listen` address that is not loopback —
/// §3.1 of plans/phase-6/08-observability.md requires this be enforced in
/// code, not just documented. `None` (unset) always passes: the daemon opens
/// no new listener by default.
fn validate_metrics_listen(listen: Option<SocketAddr>) -> Result<(), ConfigError> {
    match listen {
        Some(addr) if !addr.ip().is_loopback() => Err(ConfigError::Unusable(format!(
            "metrics.listen = {addr} is not a loopback address; the Prometheus listener may only \
             bind 127.0.0.0/8 or ::1, never a network-facing interface"
        ))),
        Some(_) | None => Ok(()),
    }
}

/// A validated `[tracing]` collector — GitHub issue #170.
///
/// TLS authenticates the collector by conventional `WebPKI` chain validation
/// against `server_name`, the same "ordinary HTTPS" posture Ponor's relay
/// TLS (`relay_tls.rs`) and the unpinned `[[dns.dot_upstream]]` path already
/// take for a third-party endpoint. Unlike the control channel
/// (`control::tls::AcceptAny`, authenticated independently by ADR-0011's
/// ML-KEM/ML-DSA pins), there is no second, protocol-level check behind this
/// one — the certificate *is* the trust boundary here — so an operator's
/// collector is trusted the way any other HTTPS endpoint would be, not
/// pinned. That is the deliberate answer to the open question GitHub issue
/// #170 left: plain TLS 1.3 to an operator-chosen collector, not the control
/// channel's pinned/PQ-hybrid posture, because this is telemetry to a
/// sidecar the operator chose, not a channel PHREATIC itself depends on.
#[derive(Debug, Clone)]
pub struct TracingCollector {
    /// Where to dial.
    pub address: SocketAddr,
    /// TLS SNI/certificate name.
    pub server_name: String,
    /// A SHA-256 SPKI pin, if configured — see
    /// [`TracingSection::collector_pin_hex`]. `None` means ordinary `WebPKI`
    /// chain validation against the system trust store.
    pub pin: Option<[u8; 32]>,
}

/// Validate `[tracing]`: `collector` and `collector_server_name` are set
/// together or not at all. `None` means what the module doc requires — the
/// daemon originates no trace-export connection.
///
/// Takes the two raw values rather than a [`TracingSection`] so
/// [`Config::from_netmap_enforced`] can call it against [`LocalSettings`]'s
/// own copies without constructing a throwaway section, the same way
/// [`validate_metrics_listen`] takes a bare `Option<SocketAddr>`.
fn validate_tracing_collector(
    collector: Option<SocketAddr>,
    server_name: Option<&str>,
    pin_hex: Option<&str>,
) -> Result<Option<TracingCollector>, ConfigError> {
    let collector = match (collector, server_name) {
        (None, None) => None,
        (Some(address), Some(server_name)) => Some((address, server_name)),
        (Some(_), None) => {
            return Err(ConfigError::Unusable(
                "tracing.collector is set but tracing.collector_server_name is not; TLS needs \
                 a name to validate the collector's certificate against"
                    .to_owned(),
            ))
        }
        (None, Some(_)) => {
            return Err(ConfigError::Unusable(
                "tracing.collector_server_name is set but tracing.collector is not, so there \
                 is nothing to export to"
                    .to_owned(),
            ))
        }
    };
    match (collector, pin_hex) {
        (None, Some(_)) => Err(ConfigError::Unusable(
            "tracing.collector_pin_hex is set but tracing.collector is not, so there is \
             nothing to pin"
                .to_owned(),
        )),
        (None, None) => Ok(None),
        (Some((address, server_name)), pin_hex) => {
            let pin = pin_hex
                .map(|hex| decode_hex_public(hex, 32))
                .transpose()?
                .map(|bytes| {
                    // `decode_hex_public(_, 32)` returns exactly 32 bytes on
                    // `Ok`, so this copy cannot see a length mismatch.
                    let mut pin = [0_u8; 32];
                    pin.copy_from_slice(&bytes);
                    pin
                });
            Ok(Some(TracingCollector {
                address,
                server_name: server_name.to_owned(),
                pin,
            }))
        }
    }
}
const fn default_port_mapping() -> bool {
    true
}
const fn default_epoch() -> u32 {
    1
}
const fn default_datapath_workers() -> usize {
    1
}

/// Above this, `datapath_workers` is almost certainly a typo — no host Karst
/// runs on has anywhere near this many cores to give the datapath, and each
/// one costs a queue and a socket whether or not anything ever reads it.
const MAX_DATAPATH_WORKERS: usize = 64;

fn validate_datapath_workers(workers: usize) -> Result<(), ConfigError> {
    if workers == 0 {
        return Err(ConfigError::Unusable(
            "node.datapath_workers = 0 would leave nothing reading the tunnel at all".to_owned(),
        ));
    }
    if workers > MAX_DATAPATH_WORKERS {
        return Err(ConfigError::Unusable(format!(
            "node.datapath_workers = {workers} exceeds the sanity bound of \
             {MAX_DATAPATH_WORKERS}"
        )));
    }
    Ok(())
}

/// A `[[peer]]` table.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSection {
    /// Name, for logs and `karst status`.
    pub name: String,
    /// Peer's ML-KEM-1024 encapsulation key, hex.
    pub kem_public_key: String,
    /// Per-pair PSK, hex. Absent selects the lattice-only fallback of §7.3,
    /// which is reported at startup rather than assumed.
    pub psk: Option<String>,
    /// The same pair's PSK at `psk_epoch - 1`, hex. §7.3 requires a responder
    /// to accept both the current epoch and its predecessor; a static roster
    /// has no coordination server rotating this automatically, but an
    /// operator rolling a manual rotation across a fleet gets the same grace
    /// window if they set it. Absent is the ordinary case — a roster whose
    /// epoch has never changed.
    pub psk_previous: Option<String>,
    /// Where to reach the peer. Absent means wait to be contacted.
    pub endpoint: Option<SocketAddr>,
    /// Address ranges this peer owns.
    pub allowed_ips: Vec<String>,
}

// A derived `Debug` would print the PSK. See the module note.
impl fmt::Debug for PeerSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerSection")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("psk", &self.psk.as_ref().map(|_| "<redacted>"))
            .field(
                "psk_previous",
                &self.psk_previous.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

// ── the validated shape ─────────────────────────────────────────────────────

/// A peer, ready to use.
pub struct Peer {
    /// Name, for logs.
    pub name: String,
    /// Server-assigned node handle, used to bind Resurgence tags to this peer.
    pub node_id: Vec<u8>,
    /// `node_id` decoded once as text rather than on every packet -- the
    /// same reasoning `engine.rs`'s own `estavelle_id` precomputation documents
    /// ("converted once here rather than on every packet"). The base64
    /// handle string a compliance permit's source list names, used by
    /// `Engine::permit`'s compliance gate check. Empty for a static-roster
    /// peer (`node_id` is empty there too): compliance is a netmap-only,
    /// server-coordinated feature, and an empty handle safely matches no
    /// real source rather than needing a separate case.
    pub handle: String,
    /// Cryptographic material.
    ///
    /// Shared rather than owned so a `Session` can hold it without borrowing
    /// the whole `Config` — which is what pinned the peer set to one owner for
    /// the life of the process and made a netmap change a restart.
    pub public: Arc<PeerPublic>,
    /// Where to reach it, if known.
    pub endpoint: Option<SocketAddr>,
    /// Ranges cryptokey-routed to it — this peer's own identity address(es)
    /// from the wire, **plus** the prefix of any route this peer is the
    /// effective gateway for (`Config::from_netmap` appends those after
    /// construction, for `AllowedIps::build` below). Despite the name, this
    /// is membership in the routing table, not a claim about identity — for
    /// that, see `identity_addresses`.
    pub allowed_ips: Vec<Prefix>,
    /// This peer's own address(es) as the netmap's wire entry gave them,
    /// fixed at construction and never touched by the route-gateway merge
    /// `allowed_ips` receives. The distinction matters once a peer is also a
    /// route's gateway: `allowed_ips` then legitimately contains a subnet
    /// this peer merely forwards, and using it to decide "is this packet
    /// actually addressed to this peer" would answer yes for that subnet too
    /// — exactly the ambiguity `PacketFilter::egress`'s `to_addresses`
    /// exists to resolve (GitHub issue #109). Use this field for that, never
    /// `allowed_ips`.
    pub identity_addresses: Vec<Prefix>,
    /// Whether the PSK is the all-zero fallback (§7.3).
    pub psk_is_fallback: bool,
    /// The pair's PSK at `psk_epoch - 1`, if this node holds one — §7.3's
    /// grace period. `karst_noise::handshake::PeerPublic` carries only the
    /// *current* PSK, so a responder answering a `HandshakeInit` at the
    /// previous epoch builds a fresh `PeerPublic` with this substituted in
    /// (`Engine`'s `lookup` closures); a session's own outbound handshakes
    /// only ever use `public.psk` — a session dials at its own current
    /// epoch, never a previous one.
    pub psk_previous: Option<[u8; 32]>,
    /// Resurgence key for this pair. Static TOML peers have none and stay direct-only.
    pub disco_key: Option<[u8; 32]>,
    /// The relay this peer published as its home — `ponor-v1.md` §9.1.
    ///
    /// `None` for a static TOML roster, which has no coordination server to
    /// publish through, and for a peer that has not chosen one. Only a
    /// registry id of the right width survives: a value of any other length
    /// names no relay in `relays` and could only be dialed by guessing.
    pub home_estavelle: Option<[u8; karst_estavelle_proto::consts::ID_LEN]>,
    /// This peer's own self-reported Resurgence candidate list, redistributed by
    /// the server — `karst_control.proto`'s `KarstNetmapPeer.candidates`,
    /// parsed and filtered to what actually parses as a socket address.
    /// Empty for a static TOML roster peer, which has no coordination
    /// server to report through — the same reason `home_estavelle` is `None`
    /// there. Not a live guarantee: this is a peer's last report as the
    /// server last relayed it, exactly as unconfirmed as a candidate learned
    /// from a relayed `CallMeMaybe`, and `disco.rs::reconcile` treats it the
    /// same way.
    pub candidates: Vec<SocketAddr>,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("psk_is_fallback", &self.psk_is_fallback)
            .field("candidates", &self.candidates)
            .finish_non_exhaustive()
    }
}

/// A loaded, validated configuration.
// These booleans are independent host policy switches, not lifecycle states.
#[allow(clippy::struct_excessive_bools)]
pub struct Config {
    /// This node's long-term keys.
    ///
    /// One copy, shared: cloning them per peer would put the same private key
    /// in N places to be zeroized, for no benefit.
    pub keys: Arc<StaticKeys>,
    /// Where to bind.
    pub listen: SocketAddr,
    /// Whether explicit NAT port mapping is enabled for this node.
    pub port_mapping: bool,
    /// TUN interface name.
    pub interface: String,
    /// Packet attachment mode.
    pub network_mode: NetworkMode,
    /// Local `KarstDNS` listener policy.
    pub dns: DnsSettings,
    /// Authenticated DNS policy from the currently assembled netmap. Empty for
    /// a static roster, which has no control-plane DNS source.
    pub netmap_dns: crate::netmap::DNSConfig,
    /// Optional userspace SOCKS5 endpoint.
    pub userspace_socks5_listen: Option<SocketAddr>,
    /// Overlay ports this node publishes to the mesh. See [`crate::publish`].
    pub userspace_publish: Vec<PublishSection>,
    /// The NAT64 prefix this node reaches IPv4 through, if it is on such a
    /// network. Resolved once at startup by [`crate::nat64::resolve`] — the
    /// mode an operator writes lives in [`NodeSection::nat64`], and by the time
    /// a datapath exists the question has been settled.
    pub nat64: Option<karst_transport::Nat64Prefix>,
    /// The opt-in loopback Prometheus listener — see [`MetricsSection`].
    /// Already validated loopback-only by the time it reaches here; see
    /// `validate_metrics_listen`.
    pub metrics_listen: Option<SocketAddr>,
    /// The opt-in OTLP trace-export destination — see [`TracingSection`].
    /// Already validated (collector and server name set together or not at
    /// all) by the time it reaches here; see [`validate_tracing_collector`].
    pub tracing_collector: Option<TracingCollector>,
    /// Interface addresses — host addresses, not networks. See
    /// [`InterfaceAddress`].
    pub addresses: Vec<InterfaceAddress>,
    /// PSK epoch.
    pub psk_epoch: u32,
    /// This node's server-assigned handle. Empty for a static TOML roster.
    pub node_id: Vec<u8>,
    /// Authenticated relay choices from the netmap.
    pub estavelles: Vec<crate::netmap::Estavelle>,
    /// Extra trust anchors for relay TLS, from `[control] estavelle_ca_file`.
    ///
    /// Local configuration rather than netmap content, deliberately: which
    /// certificates this host will accept is a property of this host, and a
    /// server that could add trust anchors to its nodes would be a server that
    /// could redirect the hop. The relay's *identity* comes from the netmap and
    /// is post-quantum; this is only the TLS layer beneath it.
    pub estavelle_ca_file: Option<PathBuf>,
    /// Try QUIC before TCP+TLS for relay connections — see
    /// [`ControlSection::prefer_quic_estavelle`]. `false` for a static TOML
    /// roster, which has no `[control]` section to set it from.
    pub prefer_quic_estavelle: bool,
    /// Authenticated route offers retained for local consent and diagnostics.
    pub route_offers: Vec<crate::route_offer::Offer>,
    /// Root-owned local state selecting one exit route. Static rosters have
    /// no server route offers; configuring storage does not grant consent.
    pub exit_node_state_file: Option<PathBuf>,
    /// Host permission shared by both Gateway forwarding behaviors.
    pub aven_forwarding: bool,

    /// The roster.
    pub peers: Vec<Peer>,
    /// Cryptokey routing table over the roster.
    pub routes: AllowedIps,
    /// DNS-zone-scoped Gateway affinity — ADR-0068. Built from the same
    /// effective route offers as `routes`, but from the `dns_zone`-bearing
    /// ones, which are never inserted into `routes` itself — see
    /// `zone_route`'s module doc. Empty for a static TOML roster, which has
    /// no server-assigned zone bindings.
    pub zone_routes: crate::zone_route::ZoneRoutes,
    /// Peers the netmap carried that this node could not use.
    ///
    /// Kept rather than discarded so `karst status` can show them: a peer that
    /// is simply absent looks like a server that has not been told about it,
    /// which is a completely different problem.
    pub skipped: Vec<SkippedPeer>,
    /// The compiled ACLs.
    ///
    /// A TOML roster has no notion of a policy, so this is
    /// [`PacketFilter::unrestricted`] on that path — *not* an empty rule set,
    /// which would be default deny and would break a working roster on
    /// upgrade. A netmap-sourced configuration compiles the real thing.
    pub filter: PacketFilter,
    /// The independent SSH admission gate for TCP/22
    /// (`plans/phase-6/07-acl-gated-ssh.md` §3.1), `AND`ed with `filter` at
    /// admission time, never merged into it. `SshFilter::absent()` on the
    /// same TOML-roster path that gives `filter` its unrestricted state —
    /// there is no ACL notion on that path, so there is no SSH gate either.
    pub ssh_filter: SshFilter,
    /// See [`NodeSection::datapath_workers`]. Validated to be at least `1` by
    /// the time it reaches here; [`crate::run`] is what further reduces it to
    /// what the platform and attachment mode actually support.
    pub datapath_workers: usize,
    /// See [`ProbeSection::anchor_probe`]. `false` for a static TOML roster,
    /// which has no `[control]`-sourced allowlist to probe against anyway.
    pub anchor_probe_enabled: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("port_mapping", &self.port_mapping)
            .field("interface", &self.interface)
            .field("network_mode", &self.network_mode)
            .field("userspace_socks5_listen", &self.userspace_socks5_listen)
            .field("userspace_publish", &self.userspace_publish)
            .field("nat64", &self.nat64)
            .field("metrics_listen", &self.metrics_listen)
            .field("tracing_collector", &self.tracing_collector)
            .field("addresses", &self.addresses)
            .field("psk_epoch", &self.psk_epoch)
            .field("skipped", &self.skipped)
            .field("filter", &self.filter)
            .field("peers", &self.peers)
            .field("datapath_workers", &self.datapath_workers)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Load and validate a configuration.
    ///
    /// # Errors
    /// [`ConfigError`] for anything that would leave the daemon in a state it
    /// could not route from.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let file: File = toml::from_str(&text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        // The roster carries PSKs, so the config is as sensitive as the key.
        let has_psk = file.peers.iter().any(|p| p.psk.is_some());
        if has_psk {
            check_permissions(path)?;
        }
        Self::from_file(file, path)
    }

    fn from_file(file: File, config_path: &Path) -> Result<Self, ConfigError> {
        if file.control.is_some() {
            return Err(ConfigError::Unusable(
                "this configuration names a [control] server, so its peers come from a \
                 netmap; load it with Config::from_netmap"
                    .to_owned(),
            ));
        }
        let exit_state_path =
            file.aven_exit_state_path(config_path.parent().unwrap_or(Path::new(".")))?;
        let key_path = resolve(&file.node.private_key_file, config_path);
        check_permissions(&key_path)?;
        let seed = std::fs::read_to_string(&key_path).map_err(|source| ConfigError::Read {
            path: key_path.clone(),
            source,
        })?;
        let seed = decode_hex(seed.trim(), PRIVATE_KEY_LEN, "private_key_file")?;
        let kem_seed = split_seed(&seed)?;
        let keys = Arc::new(StaticKeys::from_seed(&kem_seed));

        let addresses = file
            .node
            .addresses
            .iter()
            .map(|s| {
                s.parse::<InterfaceAddress>()
                    .map_err(|source| ConfigError::Prefix {
                        peer: "node".to_owned(),
                        source,
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if addresses.is_empty() {
            return Err(ConfigError::Unusable(
                "node.addresses is empty; the interface would have no address".to_owned(),
            ));
        }

        let mut names = BTreeSet::new();
        let mut peers = Vec::with_capacity(file.peers.len());
        let mut pairs = Vec::new();
        for (index, section) in file.peers.into_iter().enumerate() {
            if !names.insert(section.name.clone()) {
                return Err(ConfigError::DuplicatePeerName(section.name));
            }
            let peer = Peer::from_section(section, index, &mut pairs)?;
            peers.push(peer);
        }

        let routes = AllowedIps::build(pairs).map_err(ConfigError::Conflict)?;
        validate_userspace(
            file.node.network_mode,
            file.node.userspace_socks5_listen,
            &file.node.userspace_publish,
        )?;
        validate_metrics_listen(file.metrics.listen)?;
        let tracing_collector = validate_tracing_collector(
            file.tracing.collector,
            file.tracing.collector_server_name.as_deref(),
            file.tracing.collector_pin_hex.as_deref(),
        )?;
        validate_datapath_workers(file.node.datapath_workers)?;
        Ok(Self {
            keys,
            listen: file.node.listen,
            port_mapping: file.node.port_mapping,
            interface: file.node.interface,
            network_mode: file.node.network_mode,
            dns: dns_for_network_mode(file.dns.into(), file.node.network_mode),
            netmap_dns: crate::netmap::DNSConfig::default(),
            userspace_socks5_listen: file.node.userspace_socks5_listen,
            userspace_publish: file.node.userspace_publish,
            metrics_listen: file.metrics.listen,
            tracing_collector,
            // Left unresolved here on purpose: settling it means a DNS query,
            // and `Config::from_file` is called by tests and by `karst
            // showconf`, neither of which should touch the network. The daemon
            // resolves it in `control::load_config`, which is the one path a
            // datapath is ever built from.
            nat64: None,
            addresses,
            psk_epoch: file.node.psk_epoch,
            node_id: Vec::new(),
            estavelles: Vec::new(),
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            route_offers: Vec::new(),
            exit_node_state_file: Some(exit_state_path),
            aven_forwarding: file.aven.forwarding,
            peers,
            routes,
            // A static TOML roster has no control server to project a
            // `dns_zone`-bearing offer, so this is always empty — the same
            // reasoning `route_offers: Vec::new()` just above already uses.
            zone_routes: crate::zone_route::ZoneRoutes::default(),
            skipped: Vec::new(),
            filter: PacketFilter::unrestricted(),
            ssh_filter: SshFilter::absent(),
            datapath_workers: file.node.datapath_workers,
            anchor_probe_enabled: false,
        })
    }

    /// Index of the peer named `name`.
    #[must_use]
    pub fn peer_index(&self, name: &str) -> Option<usize> {
        self.peers.iter().position(|p| p.name == name)
    }

    /// Assemble a datapath configuration from a netmap.
    ///
    /// The other half of [`Config::load`]: same output type, different source.
    /// Nothing below this function can tell where a peer came from, which is
    /// what the roster's module note promised in Phase 2.
    ///
    /// `local` supplies what the server does not and should not know — where to
    /// bind, what to call the interface, and this node's private keys.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a netmap that would leave the daemon unable to
    /// route: no address of its own, a malformed key, or two peers claiming one
    /// range.
    pub fn from_netmap(local: LocalSettings, netmap: &Netmap) -> Result<Self, ConfigError> {
        Self::from_netmap_enforced(local, netmap, &std::collections::BTreeMap::new())
    }

    /// As [`Config::from_netmap`], with Bedrock exclusions applied.
    ///
    /// `excluded` maps a peer handle to the reason it is not covered. Excluded
    /// peers are dropped from the datapath configuration entirely and recorded
    /// as skipped, which is the same treatment an unparseable peer gets — and
    /// for a related reason. **A peer that is not in the configuration cannot
    /// be handshaked with**, so enforcement happens by construction rather than
    /// by a check somewhere in the session path that could be forgotten.
    ///
    /// # Errors
    ///
    /// The same as [`Config::from_netmap`].
    #[allow(clippy::too_many_lines)]
    pub fn from_netmap_enforced(
        local: LocalSettings,
        netmap: &Netmap,
        excluded: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self, ConfigError> {
        validate_userspace(
            local.network_mode,
            local.userspace_socks5_listen,
            &local.userspace_publish,
        )?;
        validate_metrics_listen(local.metrics_listen)?;
        let tracing_collector = validate_tracing_collector(
            local.tracing_collector,
            local.tracing_collector_server_name.as_deref(),
            local.tracing_collector_pin_hex.as_deref(),
        )?;
        validate_datapath_workers(local.datapath_workers)?;
        // The node's own addresses carry the *on-link* prefix, so peers are
        // reachable over the interface. A bare address parses as a /32 here,
        // which brings the interface up with nothing on-link — the server is
        // required to send the prefix for exactly this reason.
        let mut addresses = Vec::with_capacity(netmap.addresses.len());
        for s in &netmap.addresses {
            addresses.push(s.parse::<InterfaceAddress>().map_err(|source| {
                ConfigError::Prefix {
                    peer: "node".to_owned(),
                    source,
                }
            })?);
        }
        if addresses.is_empty() {
            return Err(ConfigError::Unusable(
                "the netmap assigned this node no address, so the interface would \
                 have none and every packet it originated would be unanswerable"
                    .to_owned(),
            ));
        }

        // **One unusable peer must not cost the whole netmap.** A peer entry
        // that cannot be parsed is skipped, not fatal — and the difference
        // matters more than it looks. Even though the server validates registered
        // ML-KEM-1024 keys, a malformed peer from a compromised server must
        // not cause refusal of the entire netmap and take down every node in the
        // account. Dropping the entry costs reachability to that one peer,
        // which is what it costs anyway — nobody can handshake with a key that
        // does not parse.
        //
        // A conflict over address ranges is still fatal, because it is a
        // statement about the *network* rather than about one peer, and
        // resolving it by arrival order would send traffic somewhere nobody
        // chose.
        let mut peers = Vec::with_capacity(netmap.peers().len());
        let mut handles = Vec::with_capacity(netmap.peers().len());
        let mut skipped = Vec::new();
        let mut pairs = Vec::new();
        for entry in netmap.peers() {
            let handle = String::from_utf8_lossy(&entry.node_id).into_owned();
            if let Some(reason) = excluded.get(&handle) {
                skipped.push(SkippedPeer {
                    handle,
                    dns_name: entry.dns_name.clone(),
                    reason: format!("bedrock: {reason}"),
                });
                continue;
            }
            let index = peers.len();
            match Peer::from_netmap(entry, index, &mut pairs) {
                Ok(peer) => {
                    peers.push(peer);
                    handles.push(entry.node_id.clone());
                }
                Err(reason) => skipped.push(SkippedPeer {
                    handle,
                    dns_name: entry.dns_name.clone(),
                    reason: reason.to_string(),
                }),
            }
        }
        // Every recipient offer grants the selected gateway ownership of the
        // advertised prefix in cryptokey routing. For an exit offer this only
        // makes the gateway a valid encrypted next hop; the kernel default route
        // remains dormant until the independent local consent store selects it.
        //
        // `select_effective`, not `netmap.routes` directly: a route advertised
        // through a gateway *group* carries one authenticated offer per member
        // (see `route_offer::parse_all`'s doc comment on why `netmap.routes`
        // itself must keep all of them), and `AllowedIps::build` below hard-
        // rejects two peers claiming the same prefix. Reducing to one
        // effective candidate per prefix here, after authentication, is what
        // makes a gateway-group route usable at all instead of a build-time
        // `Conflict`.
        let effective_routes = crate::route_offer::select_effective(&netmap.routes);
        // ADR-0068: a `dns_zone`-bearing offer's `prefix` never joins `pairs`
        // below — ordinary offers already hard-conflict on an identical
        // range in `AllowedIps::build`, which is exactly the ambiguity a
        // zone-scoped offer's overlapping `prefix` is allowed to have.
        // Collected separately and built into its own table after this loop.
        let mut zone_triples: Vec<(String, usize, Prefix)> = Vec::new();
        // #591: every distinct exit route stays in `route_offers`, so a node
        // can list and choose any of them, but only one gateway may own a
        // default prefix in cryptokey routing. That owner is the locally
        // selected exit when there is one, and otherwise the same
        // deterministic winner the HA reduction has always picked.
        let exit_owners =
            crate::route_offer::exit_owners(&effective_routes, local.selected_exit.as_deref());
        for offer in &effective_routes {
            if offer.role != crate::route_offer::Role::Recipient {
                continue;
            }
            if offer.kind == crate::route_offer::Kind::Exit
                && offer.dns_zone.is_none()
                && !exit_owners.contains(&offer.route_id)
            {
                continue;
            }
            let Some(index) = handles
                .iter()
                .position(|handle| handle.as_slice() == offer.aven_id.as_slice())
            else {
                return Err(ConfigError::Unusable(format!(
                    "route {:?} names a gateway absent from the usable peer roster",
                    offer.route_id
                )));
            };
            if let Some(zone) = &offer.dns_zone {
                zone_triples.push((zone.clone(), index, offer.prefix));
                continue;
            }
            let Some(peer) = peers.get_mut(index) else {
                return Err(ConfigError::Unusable(format!(
                    "route {:?} resolved outside the usable peer roster",
                    offer.route_id
                )));
            };
            peer.allowed_ips.push(offer.prefix);
            pairs.push((offer.prefix, index));
        }

        let routes = AllowedIps::build(pairs).map_err(ConfigError::Conflict)?;
        let zone_routes = crate::zone_route::ZoneRoutes::build(zone_triples)
            .map_err(ConfigError::ZoneConflict)?;
        // Compiled against the same peer order the datapath indexes by, since a
        // rule names peers by handle and the engine knows them by position.
        if netmap.packet_filter.iter().any(|r| !r.dst_cidrs.is_empty())
            && (!cfg!(target_os = "linux") || local.network_mode == NetworkMode::Userspace)
        {
            return Err(ConfigError::Unusable("destination-scoped Gateway ingress requires Linux TUN mode and its kernel INPUT guard".to_owned()));
        }
        let filter = PacketFilter::compile(&netmap.packet_filter, &netmap.egress_filter, &handles);
        // The independent SSH gate, compiled the same way and against the same
        // peer order, but never merged into `filter` (§3.1).
        let ssh_filter =
            SshFilter::compile(&netmap.ssh_filter, netmap.ssh_filter_present, &handles);

        Ok(Self {
            keys: local.keys,
            listen: local.listen,
            port_mapping: local.port_mapping,
            interface: local.interface,
            network_mode: local.network_mode,
            dns: dns_for_network_mode(local.dns, local.network_mode),
            netmap_dns: netmap.dns_config.clone(),
            userspace_socks5_listen: local.userspace_socks5_listen,
            userspace_publish: local.userspace_publish,
            nat64: local.nat64,
            metrics_listen: local.metrics_listen,
            tracing_collector,
            addresses,
            psk_epoch: netmap.psk_epoch,
            node_id: netmap.node_id.clone(),
            // **The relay is the one address a node cannot fix for itself.**
            // The control server comes from a file an operator can edit and a
            // peer's endpoint is a hint that discovery can replace, but the
            // relay arrives from the netmap as an IPv4 literal and is the
            // node's only way onto the mesh. Rewriting it here, once, means
            // every consumer — the first connection, §9.1's measurements,
            // §9.2's moves — dials an address this host can reach without any
            // of them knowing why.
            estavelles: netmap
                .estavelles
                .iter()
                .cloned()
                .map(|mut relay| {
                    relay.address = crate::nat64::rewrite_authority(local.nat64, &relay.address);
                    relay
                })
                .collect(),
            estavelle_ca_file: local.estavelle_ca_file,
            prefer_quic_estavelle: local.prefer_quic_estavelle,
            peers,
            // The effective (post-HA-selection) set, not `netmap.routes`
            // directly — `karst status` and `karst exit-node list` report one
            // row per route, not one per gateway-group candidate.
            route_offers: effective_routes,
            exit_node_state_file: local.exit_node_state_file,
            aven_forwarding: local.aven_forwarding,
            routes,
            zone_routes,
            skipped,
            filter,
            ssh_filter,
            datapath_workers: local.datapath_workers,
            anchor_probe_enabled: local.anchor_probe_enabled,
        })
    }
}

/// A peer the netmap carried that this node could not use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedPeer {
    /// The peer's handle, as a lossy string.
    pub handle: String,
    /// Its DNS label, if it had one.
    pub dns_name: String,
    /// Why it was unusable.
    pub reason: String,
}

impl fmt::Display for SkippedPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = if self.dns_name.is_empty() {
            &self.handle
        } else {
            &self.dns_name
        };
        write!(f, "{name}: {}", self.reason)
    }
}

/// What a server-managed node still configures locally.
///
/// Deliberately small. Everything here is something the coordination server has
/// no business deciding — a UDP port, an interface name, and private key
/// material that must never leave the node.
// Independent host policy switches must survive every control refresh.
#[allow(clippy::struct_excessive_bools)]
pub struct LocalSettings {
    /// This node's PHREATIC long-term keys.
    pub keys: Arc<StaticKeys>,
    /// Where to bind.
    pub listen: SocketAddr,
    /// Whether explicit NAT port mapping is enabled for this node.
    pub port_mapping: bool,
    /// TUN interface name.
    pub interface: String,
    /// Packet attachment mode.
    pub network_mode: NetworkMode,
    /// Local `KarstDNS` listener policy.
    pub dns: DnsSettings,
    /// Optional userspace SOCKS5 endpoint.
    pub userspace_socks5_listen: Option<SocketAddr>,
    /// Overlay ports this node publishes to the mesh. See [`crate::publish`].
    pub userspace_publish: Vec<PublishSection>,
    /// The NAT64 prefix this node reaches IPv4 through, if it is on such a
    /// network. Resolved once at startup by [`crate::nat64::resolve`] — the
    /// mode an operator writes lives in [`NodeSection::nat64`], and by the time
    /// a datapath exists the question has been settled.
    pub nat64: Option<karst_transport::Nat64Prefix>,
    /// The opt-in loopback Prometheus listener — see [`MetricsSection`].
    pub metrics_listen: Option<SocketAddr>,
    /// The opt-in OTLP trace-export destination — see [`TracingSection`].
    /// Raw and re-validated by [`Config::from_netmap_enforced`], the same
    /// division of labor `metrics_listen` has with `validate_metrics_listen`.
    pub tracing_collector: Option<SocketAddr>,
    /// TLS server name paired with `tracing_collector` — see
    /// [`TracingSection::collector_server_name`].
    pub tracing_collector_server_name: Option<String>,
    /// SPKI pin paired with `tracing_collector` — see
    /// [`TracingSection::collector_pin_hex`].
    pub tracing_collector_pin_hex: Option<String>,
    /// Extra trust anchors for relay TLS — see [`Config::estavelle_ca_file`].
    pub estavelle_ca_file: Option<PathBuf>,
    /// See [`ControlSection::prefer_quic_estavelle`].
    pub prefer_quic_estavelle: bool,
    /// Root-owned durable exit-route selection.
    pub exit_node_state_file: Option<PathBuf>,
    /// The exit route this node has locally consented to, if any (#591).
    /// Decides which exit gateway owns `0.0.0.0/0`/`::/0` in cryptokey
    /// routing when the netmap offers more than one exit. `None` keeps the
    /// deterministic owner (lowest metric, then smallest gateway id), which
    /// is what a single-exit account has always had.
    pub selected_exit: Option<String>,
    /// Host permission to forward both specific and default prefixes.
    pub aven_forwarding: bool,
    /// See [`NodeSection::datapath_workers`] — a local performance tuning
    /// knob, not something the coordination server has any business
    /// deciding.
    pub datapath_workers: usize,
    /// See [`ProbeSection::anchor_probe`] — a local opt-in, not something the
    /// coordination server has any business deciding, the same division of
    /// labor `prefer_quic_estavelle` already has.
    pub anchor_probe_enabled: bool,
}

impl fmt::Debug for LocalSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSettings")
            .field("listen", &self.listen)
            .field("port_mapping", &self.port_mapping)
            .field("interface", &self.interface)
            .field("network_mode", &self.network_mode)
            .field("dns_enabled", &self.dns.enabled)
            .field("userspace_socks5_listen", &self.userspace_socks5_listen)
            .field("userspace_publish", &self.userspace_publish)
            .field("nat64", &self.nat64)
            .field("metrics_listen", &self.metrics_listen)
            .field("tracing_collector", &self.tracing_collector)
            .field("datapath_workers", &self.datapath_workers)
            .field("prefer_quic_estavelle", &self.prefer_quic_estavelle)
            .field("anchor_probe_enabled", &self.anchor_probe_enabled)
            .field("selected_exit", &self.selected_exit)
            .finish_non_exhaustive()
    }
}

/// Read only the interface name and `[dns]` table, ignoring everything else.
///
/// `karst dns revert` runs after the daemon — and the interface and control
/// session it validated its full configuration against — may already be gone
/// (`ExecStopPost=` fires once the main process has exited). Routing it
/// through [`Config::load`] would refuse a server-managed node's own file
/// (which names `[control]`, not `[[peer]]`) and would fail entirely if the
/// private key file is unreadable for any reason. Revert needs neither the
/// roster nor the keys, only the two settings that named the host change.
///
/// # Errors
/// [`ConfigError`] if the file cannot be read or parsed as TOML.
pub fn load_dns_settings(path: &Path) -> Result<(DnsSettings, String), ConfigError> {
    #[derive(serde::Deserialize)]
    struct Partial {
        node: PartialNode,
        #[serde(default)]
        dns: DnsSection,
    }
    #[derive(serde::Deserialize)]
    struct PartialNode {
        #[serde(default = "default_interface")]
        interface: String,
        #[serde(default)]
        network_mode: NetworkMode,
    }

    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    let parsed: Partial = toml::from_str(&text).map_err(|e| ConfigError::Parse {
        path: path.to_owned(),
        message: e.to_string(),
    })?;
    Ok((
        dns_for_network_mode(parsed.dns.into(), parsed.node.network_mode),
        parsed.node.interface,
    ))
}

/// Load only this node's keys, ignoring the roster.
///
/// A node that has just been created has no peers: its operator needs to read
/// its public key in order to *put it somewhere else*. Requiring a valid roster
/// first would make that impossible without writing a placeholder peer, so
/// `karstd pubkey` uses this path.
///
/// # Errors
/// [`ConfigError`] if the file cannot be read, parsed, or the key is unusable.
pub fn load_keys(path: &Path) -> Result<Arc<StaticKeys>, ConfigError> {
    /// Just enough of the file to find the key. Unknown fields are allowed
    /// here, precisely because this deliberately ignores most of the document.
    #[derive(serde::Deserialize)]
    struct KeyOnly {
        node: NodeKey,
    }
    #[derive(serde::Deserialize)]
    struct NodeKey {
        private_key_file: PathBuf,
    }

    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    let parsed: KeyOnly = toml::from_str(&text).map_err(|e| ConfigError::Parse {
        path: path.to_owned(),
        message: e.to_string(),
    })?;

    let key_path = resolve(&parsed.node.private_key_file, path);
    check_permissions(&key_path)?;
    let seed = std::fs::read_to_string(&key_path).map_err(|source| ConfigError::Read {
        path: key_path,
        source,
    })?;
    let seed = decode_hex(seed.trim(), PRIVATE_KEY_LEN, "private_key_file")?;
    let kem_seed = split_seed(&seed)?;
    Ok(Arc::new(StaticKeys::from_seed(&kem_seed)))
}

impl Peer {
    /// Build a roster entry from a netmap peer.
    ///
    /// The name is the peer's DNS label rather than its handle: a 44-character
    /// base64 string in every log line and every row of `karst status` is
    /// unreadable, and the label is what an operator recognizes. A peer with no
    /// label falls back to a short prefix of the handle, which is ugly but
    /// unambiguous — inventing a name like "peer-3" would make two different
    /// peers look the same across restarts.
    fn from_netmap(
        entry: &crate::netmap::Peer,
        index: usize,
        pairs: &mut Vec<(Prefix, usize)>,
    ) -> Result<Self, ConfigError> {
        let name = if entry.dns_name.is_empty() {
            let id = String::from_utf8_lossy(&entry.node_id);
            format!("node-{}", id.chars().take(8).collect::<String>())
        } else {
            entry.dns_name.clone()
        };

        // Length decides the parameter set — see `from_section`.
        let kem_pk =
            KemPublicKey::from_bytes_by_length(&entry.kem_public_key).ok_or_else(|| {
                ConfigError::InvalidKey {
                    peer: name.clone(),
                    field: "kem_public_key",
                }
            })?;
        // §7.3: an absent PSK is the lattice-only fallback, and the netmap
        // models it as `None` rather than as zeros precisely so that reaching
        // the zero key requires naming the case.
        let psk_is_fallback = entry.psk.is_none();
        let psk = entry
            .psk
            .as_ref()
            .map_or([0u8; 32], |k| *crate::netmap::Psk::as_bytes(k));
        let psk_previous = entry
            .psk_previous
            .as_ref()
            .map(|k| *crate::netmap::Psk::as_bytes(k));

        if entry.allowed_ips.is_empty() {
            return Err(ConfigError::Unusable(format!(
                "the netmap gave peer {name:?} no allowed_ips, so no traffic could reach it"
            )));
        }
        let mut allowed_ips = Vec::with_capacity(entry.allowed_ips.len());
        for s in &entry.allowed_ips {
            let prefix = s.parse::<Prefix>().map_err(|source| ConfigError::Prefix {
                peer: name.clone(),
                source,
            })?;
            allowed_ips.push(prefix);
            pairs.push((prefix, index));
        }
        // A snapshot, not a reference to `allowed_ips`: the caller appends
        // gateway route prefixes to that field after this returns, and this
        // one must not follow — see its own doc comment on `Peer`.
        let identity_addresses = allowed_ips.clone();

        // An endpoint the server does not know is not an error: a peer behind
        // NAT is expected to contact us rather than be dialed.
        let endpoint = if entry.endpoint.is_empty() {
            None
        } else {
            entry.endpoint.parse().ok()
        };

        // One bad entry must not cost every other candidate for this peer —
        // the same per-entry tolerance `home_estavelle`'s own comment describes
        // for a wrong-width relay id. A node reporting one is itself not
        // this node's fault to enforce; skip it and keep going.
        let candidates = entry
            .candidates
            .iter()
            .filter_map(|candidate| {
                if let Ok(addr) = candidate.parse() {
                    return Some(addr);
                }
                tracing::warn!(
                    "karstd: peer {name:?} reported an unparseable candidate {candidate:?}; skipped"
                );
                None
            })
            .collect();

        Ok(Self {
            name,
            node_id: entry.node_id.clone(),
            handle: String::from_utf8_lossy(&entry.node_id).into_owned(),
            public: Arc::new(PeerPublic { kem_pk, psk }),
            endpoint,
            allowed_ips,
            identity_addresses,
            psk_is_fallback,
            psk_previous,
            disco_key: entry.disco_key.as_ref().map(|key| *key.as_bytes()),
            // §9.1. Empty is the ordinary case — a peer that holds no relay —
            // and any other wrong width is a server this node cannot follow.
            // Both become `None`, which costs the on-demand path and leaves the
            // peer reachable by every other route, rather than failing the
            // whole netmap over one unusable field.
            home_estavelle: entry
                .home_estavelle
                .as_slice()
                .first_chunk::<{ karst_estavelle_proto::consts::ID_LEN }>()
                .filter(|_| entry.home_estavelle.len() == karst_estavelle_proto::consts::ID_LEN)
                .copied(),
            candidates,
        })
    }

    fn from_section(
        section: PeerSection,
        index: usize,
        pairs: &mut Vec<(Prefix, usize)>,
    ) -> Result<Self, ConfigError> {
        let name = section.name;
        let kem_bytes = decode_hex(
            &section.kem_public_key,
            KemKind::MlKem1024.public_key_len(),
            "kem_public_key",
        )?;
        let kem_pk = KemPublicKey::from_bytes_by_length(&kem_bytes).ok_or_else(|| {
            ConfigError::InvalidKey {
                peer: name.clone(),
                field: "kem_public_key",
            }
        })?;

        let psk_is_fallback = section.psk.is_none();
        let mut psk = [0u8; 32];
        if let Some(hex) = &section.psk {
            let bytes = decode_hex(hex, 32, "psk")?;
            psk.copy_from_slice(bytes.get(..32).ok_or_else(|| ConfigError::InvalidKey {
                peer: name.clone(),
                field: "psk",
            })?);
        }
        let psk_previous = section
            .psk_previous
            .as_ref()
            .map(|hex| {
                let bytes = decode_hex(hex, 32, "psk_previous")?;
                let mut k = [0u8; 32];
                k.copy_from_slice(bytes.get(..32).ok_or_else(|| ConfigError::InvalidKey {
                    peer: name.clone(),
                    field: "psk_previous",
                })?);
                Ok::<_, ConfigError>(k)
            })
            .transpose()?;

        if section.allowed_ips.is_empty() {
            return Err(ConfigError::Unusable(format!(
                "peer {name:?} has no allowed_ips, so no traffic could ever reach it"
            )));
        }
        let mut allowed_ips = Vec::with_capacity(section.allowed_ips.len());
        for s in &section.allowed_ips {
            let prefix = s.parse::<Prefix>().map_err(|source| ConfigError::Prefix {
                peer: name.clone(),
                source,
            })?;
            allowed_ips.push(prefix);
            pairs.push((prefix, index));
        }

        Ok(Self {
            name,
            node_id: Vec::new(),
            handle: String::new(),
            public: Arc::new(PeerPublic { kem_pk, psk }),
            endpoint: section.endpoint,
            // A static roster has no route-offer/gateway-merge step at all —
            // the two fields are identical here, always.
            identity_addresses: allowed_ips.clone(),
            allowed_ips,
            psk_is_fallback,
            psk_previous,
            disco_key: None,
            // A static roster has no coordination server, so no peer publishes
            // anything — the same reason `node_id` and `disco_key` are empty.
            home_estavelle: None,
            candidates: Vec::new(),
        })
    }
}

/// Resolve a path relative to the config file's directory, so a roster can be
/// moved without rewriting absolute paths.
fn resolve(path: &Path, config_path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_owned();
    }
    config_path
        .parent()
        .map_or_else(|| path.to_owned(), |dir| dir.join(path))
}

/// Refuse a secret-bearing file that anyone but its owner can read.
#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.to_owned(),
        source,
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(ConfigError::Permissions {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

/// As above, on Windows: refuse a secret-bearing file whose ACL grants
/// access to a broad group such as Everyone, Authenticated Users, Users or
/// Guests — see [`karst_secure_storage::is_restricted`] for what
/// "restricted" means there and why a read-time check is still needed even
/// though nothing under this module ever creates `private_key_file` itself.
#[cfg(windows)]
fn check_permissions(path: &Path) -> Result<(), ConfigError> {
    let restricted =
        karst_secure_storage::is_restricted(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
    if !restricted {
        return Err(ConfigError::InsecureAcl {
            path: path.to_owned(),
        });
    }
    Ok(())
}

/// Decode a hex string of an exact expected length.
///
/// Written here rather than pulled in as a dependency: it is fifteen lines, it
/// sits on the path that parses key material, and the dependency policy in
/// LICENSING.md asks that additions earn their place.
pub(crate) fn decode_hex_public(s: &str, expect_len: usize) -> Result<Vec<u8>, ConfigError> {
    decode_hex(s, expect_len, "key")
}

fn decode_hex(s: &str, expect_len: usize, field: &str) -> Result<Vec<u8>, ConfigError> {
    let s = s.trim();
    let bad = |reason: String| ConfigError::Hex {
        field: field.to_owned(),
        reason,
    };
    if s.len() != expect_len * 2 {
        return Err(bad(format!(
            "expected {} hex characters ({expect_len} bytes), found {}",
            expect_len * 2,
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(expect_len);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        let (hi, lo) = (nibble(hi), nibble(lo));
        match (hi, lo) {
            (Some(h), Some(l)) => out.push((h << 4) | l),
            _ => return Err(bad("contains a non-hexadecimal character".to_owned())),
        }
    }
    Ok(out)
}

const fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn split_seed(seed: &[u8]) -> Result<[u8; 64], ConfigError> {
    seed.try_into().map_err(|_| ConfigError::Hex {
        field: "private_key_file".to_owned(),
        reason: format!("expected {PRIVATE_KEY_LEN} bytes of seed"),
    })
}

/// Render bytes as lower-case hex — for generating a key file or printing a
/// public key.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Writing to a String is infallible.
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    /// `mode` is applied on Unix only — Windows has no mode bitmask. The
    /// Windows tests that need a file actually *rejected* for being too
    /// permissive build that with `grant_everyone_read` (`icacls`) instead,
    /// on top of a plain write here, so an ordinary call on Windows is
    /// never mistaken for asserting anything about permissions.
    pub(super) fn write(dir: &Path, name: &str, contents: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, contents).expect("write test file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("set test mode");
        }
        #[cfg(not(unix))]
        let _ = mode;
        path
    }

    pub(super) use crate::scratch::Scratch;

    fn keys_hex() -> String {
        encode_hex(&[0x11u8; PRIVATE_KEY_LEN])
    }

    fn peer_keys() -> String {
        let (_, pk) = karst_crypto::kem::keypair_from_seed(KemKind::MlKem1024, &[0x22; 64]);
        encode_hex(&pk.to_bytes())
    }

    fn roster(dir: &Path, extra_peer: &str) -> PathBuf {
        let kem = peer_keys();
        write(dir, "node.key", &keys_hex(), 0o600);
        let toml = format!(
            r#"
[node]
listen = "0.0.0.0:51820"
interface = "karst0"
addresses = ["10.99.0.1/24", "fd7a:5ea5::1/64"]
private_key_file = "node.key"
psk_epoch = 7

[[peer]]
name = "bob"
kem_public_key = "{kem}"
endpoint = "192.0.2.20:51820"
allowed_ips = ["10.99.0.2/32"]
{extra_peer}
"#
        );
        write(dir, "karstd.toml", &toml, 0o600)
    }

    fn traffic_audit_of(text: &str) -> Result<Option<crate::traffic_audit::Settings>, String> {
        let control = "[control]\nserver = \"http://c\"\nserver_kem_pin = \"\"\n\
             server_verify_pin = \"\"\nidentity_key_file = \"i\"\n";
        let node = "[node]\nlisten = \"0.0.0.0:1\"\ninterface = \"k\"\n\
             private_key_file = \"k\"\n";
        toml::from_str::<File>(&text.replace("CONTROL", control).replace("NODE", node))
            .map_err(|e| e.to_string())?
            .traffic_audit(Path::new("/etc/karst"))
            .map_err(|e| e.to_string())
    }

    #[test]
    fn traffic_audit_is_off_unless_configured() {
        assert_eq!(traffic_audit_of("NODE CONTROL"), Ok(None));
    }

    #[test]
    fn traffic_audit_resolves_its_directory_and_defaults_its_window() {
        let got = traffic_audit_of("NODE CONTROL\n[traffic_audit]\nspool_dir = \"audit\"");
        let settings = got.unwrap().unwrap();
        assert_eq!(settings.spool_dir, Path::new("/etc/karst/audit"));
        assert_eq!(settings.window, std::time::Duration::from_secs(300));
        let got = traffic_audit_of(
            "NODE CONTROL\n[traffic_audit]\nspool_dir = \"/var/a\"\nwindow_secs = 10",
        );
        assert_eq!(got.unwrap().unwrap().spool_dir, Path::new("/var/a"));
    }

    #[test]
    fn unusable_traffic_audit_settings_are_refused() {
        for (text, why) in [
            ("NODE\n[traffic_audit]\nspool_dir = \"a\"", "[control]"),
            ("NODE CONTROL\n[traffic_audit]\nspool_dir = \"\"", "empty"),
            (
                "NODE CONTROL\n[traffic_audit]\nspool_dir = \"a\"\nwindow_secs = 9",
                "between",
            ),
            (
                "NODE CONTROL\n[traffic_audit]\nspool_dir = \"a\"\nwindow_secs = 3601",
                "between",
            ),
            (
                "NODE CONTROL\n[traffic_audit]\nwindow_secs = 60",
                "spool_dir",
            ),
            (
                "NODE CONTROL\n[traffic_audit]\nspool_dir = \"a\"\nretain = 1",
                "retain",
            ),
        ] {
            let error = traffic_audit_of(text).expect_err(text);
            assert!(error.contains(why), "{text}: {error}");
        }
    }

    #[test]
    fn load_keys_matches_the_configured_static_key() {
        let dir = Scratch::new("cfg-pubkey");
        let path = roster(dir.path(), "");
        let keys = load_keys(&path).expect("load keys");
        let config = Config::load(&path).expect("load config");
        assert_eq!(keys.kem_kind(), KemKind::MlKem1024);
        assert_eq!(keys.kem_pk, config.keys.kem_pk);
    }

    /// A peer key of neither length is refused with an error naming both, so an
    /// operator who has truncated a paste can see what the two legal answers
    /// were.
    #[test]
    fn a_peer_key_of_neither_length_is_refused_naming_both() {
        let dir = Scratch::new("cfg-badlen");
        let path = roster(dir.path(), "");
        let text = std::fs::read_to_string(&path).expect("read");
        let broken = text.replace(
            &format!("kem_public_key = \"{}\"", peer_keys()),
            "kem_public_key = \"aabbcc\"",
        );
        write(dir.path(), "karstd.toml", &broken, 0o600);
        let err = Config::load(&path).expect_err("a 3-byte KEM key is not a key");
        let text = err.to_string();
        assert!(text.contains("1568"), "{text}");
    }

    #[test]
    fn loads_a_valid_roster() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        let cfg = Config::load(&path).expect("valid roster must load");

        assert_eq!(cfg.listen.port(), 51820);
        assert_eq!(cfg.interface, "karst0");
        assert_eq!(cfg.network_mode, NetworkMode::Tun);
        assert_eq!(cfg.psk_epoch, 7);
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peer_index("bob"), Some(0));
        assert_eq!(
            cfg.routes.route("10.99.0.2".parse().unwrap()),
            Some(0),
            "the peer's address must route to it"
        );
    }

    #[test]
    fn parses_explicit_dns_listener_policy() {
        let dir = Scratch::new("cfg-dns");
        let path = roster(dir.path(), "");
        let source = std::fs::read_to_string(&path).expect("read roster");
        std::fs::write(
            &path,
            format!(
                "{source}\n[dns]\nenabled = true\nstub_address = \"127.0.0.2:5353\"\naccept_netmap_config = false\nupstream = [\"1.1.1.1:53\"]\nhost_integration = \"none\"\n"
            ),
        )
        .expect("write roster");
        let cfg = Config::load(&path).expect("DNS settings load");
        assert!(cfg.dns.enabled);
        assert_eq!(
            cfg.dns.stub_address,
            "127.0.0.2:5353".parse().expect("address")
        );
        assert!(!cfg.dns.accept_netmap_config);
        assert_eq!(
            cfg.dns.upstream,
            vec!["1.1.1.1:53".parse().expect("upstream")]
        );
        assert_eq!(cfg.dns.host_integration, HostIntegration::None);
    }

    /// ADR-0034: additive alongside `upstream`, and an omitted `spki_pin_hex`
    /// must parse to `None` rather than requiring the key be present.
    #[test]
    fn parses_dot_upstream_entries() {
        let dir = Scratch::new("cfg-dot-upstream");
        let path = roster(dir.path(), "");
        let source = std::fs::read_to_string(&path).expect("read roster");
        std::fs::write(
            &path,
            format!(
                "{source}\n[dns]\nupstream = [\"9.9.9.9:53\"]\n\n[[dns.dot_upstream]]\naddress = \"1.1.1.1:853\"\ntls_server_name = \"cloudflare-dns.com\"\nspki_pin_hex = \"{}\"\n\n[[dns.dot_upstream]]\naddress = \"9.9.9.9:853\"\ntls_server_name = \"dns.quad9.net\"\n",
                "ab".repeat(32)
            ),
        )
        .expect("write roster");
        let cfg = Config::load(&path).expect("DNS settings load");
        assert_eq!(
            cfg.dns.upstream,
            vec!["9.9.9.9:53".parse().expect("plain upstream")]
        );
        assert_eq!(cfg.dns.dot_upstream.len(), 2);
        let pinned = cfg.dns.dot_upstream.first().expect("first entry");
        assert_eq!(pinned.address, "1.1.1.1:853".parse().expect("address"));
        assert_eq!(pinned.tls_server_name, "cloudflare-dns.com");
        assert_eq!(
            pinned.spki_pin_hex.as_deref(),
            Some("ab".repeat(32)).as_deref()
        );
        let unpinned = cfg.dns.dot_upstream.get(1).expect("second entry");
        assert_eq!(unpinned.spki_pin_hex, None);
    }

    /// `karst dns revert` reads this instead of [`Config::load`] specifically
    /// so it still works on a server-managed node's file, which names
    /// `[control]` and has no `[[peer]]` — and even one whose private key
    /// file has since been removed.
    #[test]
    fn dns_settings_load_from_a_file_load_would_refuse() {
        let dir = Scratch::new("cfg-dns-only");
        let path = dir.join("karstd.toml");
        std::fs::write(
            &path,
            r#"
[node]
listen = "0.0.0.0:51820"
interface = "karst7"
private_key_file = "missing.key"

[control]
server = "https://karst.example.com:443"
server_kem_pin = "aa"
server_verify_pin = "bb"
identity_key_file = "missing-identity.key"

[dns]
host_integration = "resolvconf"
"#,
        )
        .expect("write config");

        let (dns, interface) = load_dns_settings(&path).expect("dns-only load");
        assert_eq!(interface, "karst7");
        assert_eq!(dns.host_integration, HostIntegration::Resolvconf);
    }

    #[test]
    fn gateway_table_resolves_paths_and_refuses_ambiguous_migration() {
        let parse = |settings: &str| {
            toml::from_str::<File>(&format!(
                "[node]\nlisten = \"0.0.0.0:51820\"\nprivate_key_file = \"key\"\n{settings}"
            ))
        };
        let dir = Path::new("/tmp/karst-config");
        let config =
            parse("[aven]\nforwarding = false\nexit_state_file = \"state/consent\"").unwrap();
        assert!(!config.aven.forwarding);
        assert_eq!(
            config.aven_exit_state_path(dir).unwrap(),
            dir.join("state/consent")
        );
        let config = parse("[aven]\nexit_state_file = \"/tmp/consent\"").unwrap();
        assert_eq!(
            config.aven_exit_state_path(dir).unwrap(),
            Path::new("/tmp/consent")
        );
        for key in ["aven_exit_state_file", "exit_node_state_file"] {
            let config = parse(&format!(
                "{key} = \"same\"\n[aven]\nexit_state_file = \"same\""
            ))
            .unwrap();
            assert!(config.aven_exit_state_path(dir).is_err());
        }
        let config = parse("").unwrap();
        assert!(config.aven.forwarding);
        assert_eq!(
            config.aven_exit_state_path(dir).unwrap(),
            Path::new(crate::exit_node::DEFAULT_STATE_FILE)
        );
        assert!(parse("[aven]\nforwarding = \"false\"").is_err());
        assert!(parse("[aven]\nunknown = true").is_err());
    }

    fn gateway_node(settings: &str) -> Result<NodeSection, toml::de::Error> {
        toml::from_str(&format!(
            "listen = \"0.0.0.0:51820\"\nprivate_key_file = \"missing.key\"\n{settings}"
        ))
    }

    #[test]
    fn gateway_consent_config_preserves_defaults_and_path_resolution() {
        let dir = Scratch::new("gateway-config");
        let node = gateway_node("").expect("default node");
        assert_eq!(
            node.aven_exit_state_path(dir.path()),
            PathBuf::from(crate::exit_node::DEFAULT_STATE_FILE)
        );
        for key in ["aven_exit_state_file", "exit_node_state_file"] {
            let node = gateway_node(&format!("{key} = \"state/selected\"")).expect("alias");
            assert_eq!(
                node.aven_exit_state_path(dir.path()),
                dir.join("state/selected")
            );
            let absolute = dir.join("absolute");
            let value = toml::Value::String(absolute.to_string_lossy().into_owned());
            let node = gateway_node(&format!("{key} = {value}")).expect("absolute path");
            assert_eq!(node.aven_exit_state_path(dir.path()), absolute);
        }
    }

    #[test]
    fn gateway_consent_config_rejects_ambiguous_aliases_and_unknown_settings() {
        for second in ["old", "new"] {
            for settings in [
                format!("exit_node_state_file = \"old\"\naven_exit_state_file = \"{second}\""),
                format!("aven_exit_state_file = \"{second}\"\nexit_node_state_file = \"old\""),
            ] {
                let error = gateway_node(&settings).expect_err("duplicate setting");
                assert!(error.to_string().contains("duplicate field"));
                assert!(error.to_string().contains("aven_exit_state_file"));
            }
        }
        assert!(gateway_node("gateway_enabled = true").is_err());
        assert!(gateway_node("aven_exit_state_file = true").is_err());
    }

    #[test]
    fn gateway_consent_config_migration_and_rollback_preserve_selection() {
        let dir = Scratch::new("gateway-migration");
        let legacy = gateway_node("exit_node_state_file = \"state/selected\"").expect("legacy");
        let modern: File = toml::from_str(
            "[node]\nlisten = \"0.0.0.0:51820\"\nprivate_key_file = \"key\"\n[aven]\nexit_state_file = \"state/selected\"",
        ).expect("Gateway table");
        let old_path = legacy.aven_exit_state_path(dir.path());
        let new_path = modern
            .aven_exit_state_path(dir.path())
            .expect("unambiguous path");
        let mut selection = crate::exit_node::Selection::load(&old_path).expect("load");
        assert_eq!(selection.active(), None);
        selection.select("internet").expect("consent");
        let before = std::fs::read(&old_path).expect("persisted consent");
        let mut migrated = crate::exit_node::Selection::load(&new_path).expect("upgrade");
        assert_eq!(migrated.active(), Some("internet"));
        assert_eq!(std::fs::read(&new_path).expect("same file"), before);
        migrated.disable().expect("withdraw consent");
        let rolled_back = crate::exit_node::Selection::load(&old_path).expect("rollback");
        assert_eq!(rolled_back.active(), None);
    }

    /// ADR-0020: QUIC is opt-in, matching the relay side's own default.
    #[test]
    fn prefer_quic_relay_defaults_to_off() {
        let text = r#"
[node]
listen = "0.0.0.0:51820"
interface = "karst7"
private_key_file = "missing.key"

[control]
server = "https://karst.example.com:443"
server_kem_pin = "aa"
server_verify_pin = "bb"
identity_key_file = "identity.key"
"#;
        let file: File = toml::from_str(text).expect("parses");
        let control = file.control.expect("control section present");
        assert!(!control.prefer_quic_estavelle);
    }

    #[test]
    fn prefer_quic_relay_can_be_enabled() {
        let text = r#"
[node]
listen = "0.0.0.0:51820"
interface = "karst7"
private_key_file = "missing.key"

[control]
server = "https://karst.example.com:443"
server_kem_pin = "aa"
server_verify_pin = "bb"
identity_key_file = "identity.key"
prefer_quic_estavelle = true
"#;
        let file: File = toml::from_str(text).expect("parses");
        let control = file.control.expect("control section present");
        assert!(control.prefer_quic_estavelle);
    }

    #[test]
    fn dns_settings_default_when_the_table_is_absent() {
        let dir = Scratch::new("cfg-dns-default");
        let path = roster(dir.path(), "");
        let (dns, interface) = load_dns_settings(&path).expect("dns-only load");
        assert_eq!(interface, "karst0");
        assert_eq!(dns.host_integration, HostIntegration::Auto);
    }

    #[test]
    fn userspace_mode_is_an_explicit_configuration_choice() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        let source = std::fs::read_to_string(&path).expect("read roster");
        std::fs::write(
            &path,
            source.replace(
                "interface = \"karst0\"",
                "interface = \"karst0\"\nnetwork_mode = \"userspace\"\nuserspace_socks5_listen = \"127.0.0.1:1080\"",
            ),
        )
        .expect("write roster");

        let cfg = Config::load(&path).expect("load userspace roster");
        assert_eq!(cfg.network_mode, NetworkMode::Userspace);
        assert_eq!(cfg.dns.host_integration, HostIntegration::None);
        assert_eq!(
            cfg.userspace_socks5_listen.expect("SOCKS listener").port(),
            1080
        );
        assert!(
            cfg.userspace_publish.is_empty(),
            "nothing is published unless it is asked for"
        );
    }

    /// Load a roster with `[node]` extended by `keys` and `tables` appended to
    /// the document.
    ///
    /// Two arguments rather than one because TOML says so: an array of tables
    /// ends the table it is written inside, so `[[node.userspace_publish]]` has
    /// to follow every plain key of `[node]`.
    fn node_with(dir: &Path, keys: &str, tables: &str) -> Result<Config, ConfigError> {
        let path = roster(dir, "");
        let source = std::fs::read_to_string(&path).expect("read roster");
        let text = format!(
            "{}\n{tables}\n",
            source.replace(
                "interface = \"karst0\"",
                &format!("interface = \"karst0\"\n{keys}")
            )
        );
        std::fs::write(&path, text).expect("write roster");
        Config::load(&path)
    }

    /// The inbound half of ADR-0012 §9's sidecar: an overlay port and where it
    /// goes, both named by the operator and neither inferred.
    #[test]
    fn a_published_port_names_one_overlay_port_and_one_destination() {
        let dir = Scratch::new("cfg");
        let cfg = node_with(
            dir.path(),
            "network_mode = \"userspace\"\nuserspace_socks5_listen = \"127.0.0.1:1080\"\n",
            "[[node.userspace_publish]]\nport = 8080\nto = \"127.0.0.1:80\"\n\
             [[node.userspace_publish]]\nport = 5432\nto = \"127.0.0.1:5432\"\n",
        )
        .expect("load");
        let ports: Vec<u16> = cfg.userspace_publish.iter().map(|p| p.port).collect();
        assert_eq!(ports, vec![8080, 5432]);
        assert_eq!(
            cfg.userspace_publish.first().expect("first").to,
            "127.0.0.1:80".parse::<SocketAddr>().expect("address")
        );
    }

    /// **An inbound-only sidecar is a real deployment**, and requiring it to
    /// open a SOCKS listener it does not want in order to start would be
    /// requiring it to widen its own surface.
    #[test]
    fn publishing_alone_is_enough_to_attach_a_userspace_node() {
        let dir = Scratch::new("cfg");
        let cfg = node_with(
            dir.path(),
            "network_mode = \"userspace\"\n",
            "[[node.userspace_publish]]\nport = 8080\nto = \"127.0.0.1:80\"\n",
        )
        .expect("load");
        assert_eq!(cfg.userspace_socks5_listen, None);
        assert_eq!(cfg.userspace_publish.len(), 1);
    }

    /// A userspace stack nothing can reach and nothing can leave carries
    /// packets no process will ever read: it establishes, reports healthy, and
    /// is useless. Refused at load time rather than discovered in production.
    #[test]
    fn a_userspace_node_with_no_attachment_at_all_is_refused() {
        let dir = Scratch::new("cfg");
        let err = node_with(dir.path(), "network_mode = \"userspace\"\n", "")
            .expect_err("an unattached userspace node must be refused");
        let message = err.to_string();
        assert!(
            message.contains("userspace_socks5_listen") && message.contains("userspace_publish"),
            "the refusal does not say what would fix it: {message}"
        );
    }

    #[test]
    fn publishing_is_refused_for_the_configurations_that_cannot_honor_it() {
        for (label, keys, tables, expect) in [
            (
                "TUN mode has an interface and does not need this",
                "",
                "[[node.userspace_publish]]\nport = 8080\nto = \"127.0.0.1:80\"\n",
                "requires network_mode",
            ),
            (
                "port 0 is not a port anything connects to",
                "network_mode = \"userspace\"\n",
                "[[node.userspace_publish]]\nport = 0\nto = \"127.0.0.1:80\"\n",
                "port 0",
            ),
            (
                "one port, two destinations",
                "network_mode = \"userspace\"\n",
                "[[node.userspace_publish]]\nport = 8080\nto = \"127.0.0.1:80\"\n\
                 [[node.userspace_publish]]\nport = 8080\nto = \"127.0.0.1:81\"\n",
                "twice",
            ),
        ] {
            let dir = Scratch::new("cfg");
            let message = match node_with(dir.path(), keys, tables) {
                Ok(_) => panic!("{label}: accepted"),
                Err(e) => e.to_string(),
            };
            assert!(
                message.contains(expect),
                "{label}: the refusal does not mention {expect:?}: {message}"
            );
        }
    }

    /// An absent PSK is the §7.3 fallback. It must be recorded, not silently
    /// treated as a configured all-zero key — an operator needs to know the
    /// classical half of the handshake is carrying no shared secret.
    #[test]
    fn an_absent_psk_is_reported_as_the_fallback() {
        let dir = Scratch::new("cfg");
        let cfg = Config::load(&roster(dir.path(), "")).expect("load");
        assert!(cfg.peers.first().expect("one peer").psk_is_fallback);
        assert_eq!(cfg.peers.first().expect("one peer").public.psk, [0u8; 32]);
    }

    /// A world-readable key file is refused. This is the check that stops a
    /// `chmod 644` from quietly publishing the node's identity.
    ///
    /// Unix only — `mode` (the fixture's own permissions, not what is being
    /// asserted about the load) has no meaning on Windows; see
    /// `refuses_a_key_file_with_an_insecure_acl` for that platform's
    /// equivalent, which builds its fixture with `icacls` instead.
    #[cfg(unix)]
    #[test]
    fn refuses_a_key_file_others_can_read() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        write(dir.path(), "node.key", &keys_hex(), 0o644);
        match Config::load(&path) {
            Err(ConfigError::Permissions { mode, .. }) => assert_eq!(mode, 0o644),
            other => panic!("expected a permissions error, got {other:?}"),
        }
    }

    /// As `refuses_a_key_file_others_can_read`, for Windows: a key file
    /// `icacls` has explicitly opened to Everyone must be refused with
    /// [`ConfigError::InsecureAcl`], the same way an operator hand-placing
    /// `karstd genkey`'s output without thinking about its ACL would be.
    #[cfg(windows)]
    #[test]
    fn refuses_a_key_file_with_an_insecure_acl() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        let key_path = write(dir.path(), "node.key", &keys_hex(), 0);
        grant_everyone_read(&key_path);
        match Config::load(&path) {
            Err(ConfigError::InsecureAcl { .. }) => {}
            other => panic!("expected an ACL error, got {other:?}"),
        }
    }

    /// A config carrying PSKs is as sensitive as the key file itself.
    ///
    /// Unix only — see `refuses_a_key_file_others_can_read`.
    #[cfg(unix)]
    #[test]
    fn refuses_a_readable_config_when_it_carries_psks() {
        let dir = Scratch::new("cfg");
        let psk = encode_hex(&[0x44u8; 32]);
        let path = roster(dir.path(), &format!("psk = \"{psk}\""));
        write(
            dir.path(),
            "karstd.toml",
            &std::fs::read_to_string(&path).expect("read back"),
            0o640,
        );
        assert!(
            matches!(Config::load(&path), Err(ConfigError::Permissions { .. })),
            "a group-readable config holding PSKs must be refused"
        );
    }

    /// As `refuses_a_readable_config_when_it_carries_psks`, for Windows.
    #[cfg(windows)]
    #[test]
    fn refuses_a_readable_config_with_an_insecure_acl_when_it_carries_psks() {
        let dir = Scratch::new("cfg");
        let psk = encode_hex(&[0x44u8; 32]);
        let path = roster(dir.path(), &format!("psk = \"{psk}\""));
        let contents = std::fs::read_to_string(&path).expect("read back");
        let config_path = write(dir.path(), "karstd.toml", &contents, 0);
        grant_everyone_read(&config_path);
        assert!(
            matches!(Config::load(&path), Err(ConfigError::InsecureAcl { .. })),
            "an Everyone-readable config holding PSKs must be refused"
        );
    }

    /// Build the insecure fixture Windows-only tests need: `icacls`, not
    /// this crate's own ACL machinery, so the test exercises real Windows
    /// behavior rather than this code agreeing with itself — the same
    /// reasoning `karst-secure-storage/tests/storage.rs`'s equivalent
    /// fixture uses.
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
    fn rejects_unknown_fields_rather_than_ignoring_them() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        let text = std::fs::read_to_string(&path).expect("read");
        let path = write(
            dir.path(),
            "typo.toml",
            &text.replace("psk_epoch", "psk_epock"),
            0o600,
        );
        assert!(
            matches!(Config::load(&path), Err(ConfigError::Parse { .. })),
            "a mistyped key must fail loudly, not fall back to a default"
        );
    }

    #[test]
    fn rejects_a_peer_with_no_allowed_ips() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        let text = std::fs::read_to_string(&path).expect("read");
        let path = write(
            dir.path(),
            "empty.toml",
            &text.replace(r#"allowed_ips = ["10.99.0.2/32"]"#, "allowed_ips = []"),
            0o600,
        );
        assert!(matches!(Config::load(&path), Err(ConfigError::Unusable(_))));
    }

    #[test]
    fn rejects_two_peers_claiming_one_range() {
        let dir = Scratch::new("cfg");
        let kem = peer_keys();
        let path = roster(
            dir.path(),
            &format!(
                r#"
[[peer]]
name = "carol"
kem_public_key = "{kem}"
allowed_ips = ["10.99.0.2/32"]
"#
            ),
        );
        assert!(matches!(Config::load(&path), Err(ConfigError::Conflict(_))));
    }

    #[test]
    fn rejects_duplicate_peer_names() {
        let dir = Scratch::new("cfg");
        let kem = peer_keys();
        let path = roster(
            dir.path(),
            &format!(
                r#"
[[peer]]
name = "bob"
kem_public_key = "{kem}"
allowed_ips = ["10.99.0.3/32"]
"#
            ),
        );
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::DuplicatePeerName(_))
        ));
    }

    #[test]
    fn rejects_a_key_of_the_wrong_length() {
        let dir = Scratch::new("cfg");
        let path = roster(dir.path(), "");
        write(dir.path(), "node.key", "aabbcc", 0o600);
        assert!(matches!(Config::load(&path), Err(ConfigError::Hex { .. })));
    }

    #[test]
    fn hex_decoding_is_strict() {
        assert!(decode_hex("00ff", 2, "f").is_ok());
        assert!(decode_hex("00FF", 2, "f").is_ok(), "upper case is accepted");
        assert!(decode_hex("00f", 2, "f").is_err(), "wrong length");
        assert!(decode_hex("00gg", 2, "f").is_err(), "non-hex");
        assert!(decode_hex("00 f", 2, "f").is_err(), "embedded space");
        assert_eq!(decode_hex("0aff", 2, "f").expect("valid"), vec![0x0a, 0xff]);
    }

    #[test]
    fn hex_round_trips() {
        let bytes: Vec<u8> = (0..=255u8).collect();
        let hex = encode_hex(&bytes);
        assert_eq!(decode_hex(&hex, 256, "f").expect("round trip"), bytes);
    }

    /// A `Debug` that printed the PSK would leak it into every log line and bug
    /// report that formatted a config — THREAT-MODEL R5.
    #[test]
    fn debug_output_never_contains_key_material() {
        let dir = Scratch::new("cfg");
        let psk = encode_hex(&[0x44u8; 32]);
        let path = roster(dir.path(), &format!("psk = \"{psk}\""));
        let cfg = Config::load(&path).expect("load");
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains(&psk), "PSK leaked into Debug output");
        assert!(
            !rendered.contains(&keys_hex()),
            "private key leaked into Debug output"
        );
        assert!(rendered.contains("karst0"), "but it must still be useful");
    }

    /// §3.1 of plans/phase-6/08-observability.md: loopback is the only
    /// address the `[metrics]` listener may bind, enforced at load time.
    #[test]
    fn a_loopback_metrics_listen_address_is_accepted() {
        let dir = Scratch::new("cfg");
        for addr in ["127.0.0.1:9090", "[::1]:9090"] {
            let cfg = node_with(dir.path(), "", &format!("[metrics]\nlisten = \"{addr}\"\n"))
                .unwrap_or_else(|e| panic!("{addr} should be accepted: {e}"));
            assert_eq!(
                cfg.metrics_listen,
                Some(addr.parse().expect("address")),
                "for {addr}"
            );
        }
    }

    /// The startup rejection §3.1 requires — a misconfigured `[metrics]
    /// listen` must fail closed, not silently bind a network-facing
    /// interface.
    #[test]
    fn a_non_loopback_metrics_listen_address_is_refused() {
        let dir = Scratch::new("cfg");
        for addr in ["0.0.0.0:9090", "192.0.2.10:9090", "[::]:9090"] {
            let err = node_with(dir.path(), "", &format!("[metrics]\nlisten = \"{addr}\"\n"))
                .err()
                .unwrap_or_else(|| panic!("{addr} must be refused, not silently bound"));
            let message = err.to_string();
            assert!(
                message.contains("loopback"),
                "the refusal for {addr} does not say why: {message}"
            );
        }
    }

    /// Unset is the default and opens no listener at all.
    #[test]
    fn metrics_listen_is_unset_by_default() {
        let dir = Scratch::new("cfg");
        let cfg = Config::load(&roster(dir.path(), "")).expect("load");
        assert_eq!(cfg.metrics_listen, None);
    }

    /// **The one-thread datapath every version before karst-net/karst#118
    /// had must stay the default.** Sharding is an opt-in precisely because
    /// enabling it means `SO_REUSEPORT` on the datapath socket, which lets
    /// any other local process share this node's port — see
    /// [`NodeSection::datapath_workers`]'s own doc comment for the full
    /// argument.
    #[test]
    fn datapath_workers_is_one_by_default() {
        let dir = Scratch::new("cfg");
        let cfg = Config::load(&roster(dir.path(), "")).expect("load");
        assert_eq!(cfg.datapath_workers, 1);
    }

    /// An operator who does ask for more must get exactly what they asked
    /// for.
    #[test]
    fn a_configured_datapath_workers_value_is_honored() {
        let dir = Scratch::new("cfg");
        let cfg = node_with(dir.path(), "datapath_workers = 4\n", "")
            .expect("4 workers must be accepted");
        assert_eq!(cfg.datapath_workers, 4);
    }

    /// Zero workers would leave nothing reading the tunnel at all — refused
    /// at load time rather than left to fail silently the moment the daemon
    /// tries to spawn a worker pool of size zero.
    #[test]
    fn zero_datapath_workers_is_refused() {
        let dir = Scratch::new("cfg");
        let err = node_with(dir.path(), "datapath_workers = 0\n", "").expect_err("must be refused");
        assert!(
            err.to_string().contains("nothing reading"),
            "the refusal does not say why: {err}"
        );
    }

    /// A value nothing this host could have that many cores to justify is
    /// almost certainly a typo, and refusing it names the bound rather than
    /// letting the daemon start a worker pool nobody meant to ask for.
    #[test]
    fn an_absurd_datapath_workers_value_is_refused() {
        let dir = Scratch::new("cfg");
        let err =
            node_with(dir.path(), "datapath_workers = 100000\n", "").expect_err("must be refused");
        assert!(
            err.to_string().contains("exceeds"),
            "the refusal does not say why: {err}"
        );
    }
}

#[cfg(test)]
mod netmap_tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::*;
    use karst_control_client::transport::pb;

    pub(super) fn wire_peer(id: &str, dns: &str, ip: &str) -> pb::KarstNetmapPeer {
        let (_, kem_pk) = karst_crypto::kem::keypair_from_seed(KemKind::MlKem1024, &[0x22; 64]);
        pb::KarstNetmapPeer {
            home_estavelle: Vec::new(),
            node_id: id.as_bytes().to_vec(),
            allowed_ips: vec![format!("{ip}/32")],
            dns_name: dns.to_owned(),
            endpoint: String::new(),
            kem_public_key: kem_pk.to_bytes().clone(),
            psk: vec![0x44; 32],
            psk_previous: vec![0x45; 32],
            disco_key: vec![0x46; 32],
            candidates: Vec::new(),
        }
    }

    /// A netmap with `version` already set to what its content hashes to, as a
    /// correct server would send.
    pub(super) fn netmap(
        addresses: Vec<String>,
        peers: Vec<pb::KarstNetmapPeer>,
        filter: Vec<pb::KarstFilterRule>,
    ) -> Netmap {
        let mut map = Netmap::new();
        let mut resp = pb::KarstNetmapResponse {
            psk_epoch: 5,
            node_id: b"self".to_vec(),
            addresses,
            dns_name: "self".to_owned(),
            peers,
            packet_filter: filter,
            ..pb::KarstNetmapResponse::default()
        };
        let mut projected = Netmap::new();
        projected
            .apply(pb::KarstNetmapResponse {
                version: 0,
                ..resp.clone()
            })
            .ok();
        resp.version = projected.content_version();
        map.apply(resp).expect("the fixture netmap must apply");
        map
    }

    pub(super) fn local() -> LocalSettings {
        LocalSettings {
            estavelle_ca_file: None,
            prefer_quic_estavelle: false,
            metrics_listen: None,
            tracing_collector: None,
            tracing_collector_server_name: None,
            tracing_collector_pin_hex: None,
            selected_exit: None,
            exit_node_state_file: None,
            aven_forwarding: true,
            keys: Arc::new(StaticKeys::from_seed(&[0x11; 64])),
            listen: "0.0.0.0:51820".parse().expect("addr"),
            port_mapping: true,
            interface: "karst0".to_owned(),
            network_mode: NetworkMode::Tun,
            dns: DnsSettings::default(),
            userspace_socks5_listen: None,
            userspace_publish: Vec::new(),
            nat64: None,
            datapath_workers: 1,
            anchor_probe_enabled: false,
        }
    }

    /// §9.1's published relay reaches the datapath, which is the point of
    /// carrying it: the netmap decoded it before this and the roster dropped
    /// it, so every peer looked like a peer that had published nothing and the
    /// second rule could never fire.
    #[test]
    fn a_peers_published_home_relay_reaches_the_roster() {
        let mut peer = wire_peer("aaa", "alpha", "100.64.0.2");
        peer.home_estavelle = vec![0x7C; 32];
        let map = netmap(vec!["100.64.0.1/16".to_owned()], vec![peer], vec![]);
        let cfg = Config::from_netmap(local(), &map).expect("load");
        assert_eq!(cfg.peers[0].home_estavelle, Some([0x7C; 32]));
    }

    /// A peer holding no relay is the ordinary case and must not look like one
    /// holding a relay named by zero bytes.
    #[test]
    fn a_peer_that_published_no_relay_has_none() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");
        assert_eq!(cfg.peers[0].home_estavelle, None);
    }

    /// A relay id of the wrong width names nothing in the registry. The peer
    /// keeps every other route rather than the netmap being refused over one
    /// unusable field — but it must not be truncated or padded into an id that
    /// happens to match something.
    #[test]
    fn a_home_relay_of_the_wrong_width_is_dropped() {
        for width in [1_usize, 31, 33, 64] {
            let mut peer = wire_peer("aaa", "alpha", "100.64.0.2");
            peer.home_estavelle = vec![0x7C; width];
            let map = netmap(vec!["100.64.0.1/16".to_owned()], vec![peer], vec![]);
            let cfg = Config::from_netmap(local(), &map).expect("load");
            assert_eq!(
                cfg.peers[0].home_estavelle, None,
                "a {width}-byte relay id was accepted"
            );
        }
    }

    #[test]
    fn a_netmap_becomes_a_routable_configuration() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("a netmap must configure a datapath");

        assert_eq!(cfg.psk_epoch, 5, "the epoch comes from the netmap");
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peer_index("alpha"), Some(0), "named by its DNS label");
        assert_eq!(
            cfg.routes.route("100.64.0.2".parse().unwrap()),
            Some(0),
            "the peer's address must route to it"
        );
        assert!(
            cfg.routes.permits(0, "100.64.0.2".parse().unwrap()),
            "and it must be entitled to source from it"
        );
        assert!(!cfg.peers[0].psk_is_fallback);
    }

    /// **The bug a bare address would cause.** An address with the on-link
    /// prefix puts peers on the interface's network; a `/32` leaves the node
    /// with an address and no route to anyone, which looks like a handshake
    /// failure and is not one. The server is required to send the prefix, and
    /// this is what consumes it.
    #[test]
    fn the_interface_address_keeps_the_prefix_the_server_sent() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.9.9")],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");

        let addr = cfg.addresses.first().expect("one address");
        assert_eq!(addr.prefix_len, 16, "the on-link prefix must survive");
        assert_eq!(
            addr.addr,
            "100.64.0.1".parse::<std::net::IpAddr>().unwrap(),
            "and the host bits must not be masked off"
        );
        assert!(
            addr.network().contains("100.64.9.9".parse().unwrap()),
            "a peer must be on-link, or nothing routes"
        );
    }

    /// A netmap with no address is refused rather than accepted as a node with
    /// an unnumbered interface, which cannot originate a packet anyone will
    /// answer.
    #[test]
    fn a_netmap_with_no_address_is_refused() {
        let map = netmap(
            vec![],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        assert!(matches!(
            Config::from_netmap(local(), &map),
            Err(ConfigError::Unusable(_))
        ));
    }

    /// §7.3. A peer the server shipped without a PSK is lattice-only, and that
    /// has to be visible: `karstd` reports it at startup, and a session whose
    /// confidentiality rests on ML-KEM alone must never pass unremarked.
    #[test]
    fn a_peer_without_a_psk_is_flagged_as_lattice_only() {
        let mut wire = wire_peer("aaa", "alpha", "100.64.0.2");
        wire.psk = Vec::new();
        wire.psk_previous = Vec::new();
        let map = netmap(vec!["100.64.0.1/16".to_owned()], vec![wire], vec![]);
        let cfg = Config::from_netmap(local(), &map).expect("load");

        assert!(cfg.peers[0].psk_is_fallback);
        assert_eq!(cfg.peers[0].public.psk, [0u8; 32]);
    }

    /// The filter is compiled against the peer order the datapath indexes by. A
    /// rule names peers by handle; the engine knows them by position, and a
    /// mismatch would enforce the right policy against the wrong peer.
    #[test]
    fn the_filter_is_compiled_against_the_peer_order() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![
                wire_peer("aaa", "alpha", "100.64.0.2"),
                wire_peer("bbb", "beta", "100.64.0.3"),
            ],
            vec![pb::KarstFilterRule {
                dst_cidrs: Vec::new(),
                srcs: vec!["bbb".to_owned()],
                ports: vec![pb::KarstPortRange {
                    first: 22,
                    last: 22,
                }],
            }],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");

        // Peers are ordered by handle, so "bbb" is index 1.
        assert_eq!(cfg.peer_index("beta"), Some(1));

        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&24u16.to_be_bytes());
        packet[9] = 6;
        packet[22..24].copy_from_slice(&22u16.to_be_bytes());

        assert!(
            cfg.filter.ingress(1, &packet).permitted(),
            "the rule names beta, which is peer 1"
        );
        assert!(
            !cfg.filter.ingress(0, &packet).permitted(),
            "and must not apply to alpha, which is peer 0"
        );
    }

    /// A netmap that ships no rules is a policy granting nothing — the opposite
    /// of a roster, which has no policy at all. Both configurations are valid
    /// and they must not behave alike.
    #[test]
    fn a_netmap_always_enforces_even_with_no_rules() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");
        assert!(
            cfg.filter.is_enforcing(),
            "a server-managed node always enforces; an empty rule set is deny-all"
        );
    }

    /// A peer with no label still gets a stable name. Numbering them would make
    /// two different peers look like the same one across restarts.
    #[test]
    fn a_peer_without_a_dns_label_is_named_from_its_handle() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("handle-xyz", "", "100.64.0.2")],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");
        assert_eq!(cfg.peers[0].name, "node-handle-x");
    }

    /// Two peers claiming one range is a server bug, and it must be refused
    /// rather than resolved by whichever happened to come first.
    #[test]
    fn two_peers_claiming_one_range_is_refused() {
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![
                wire_peer("aaa", "alpha", "100.64.0.2"),
                wire_peer("bbb", "beta", "100.64.0.2"),
            ],
            vec![],
        );
        assert!(matches!(
            Config::from_netmap(local(), &map),
            Err(ConfigError::Conflict(_))
        ));
    }

    /// A configuration naming a control server has no roster of its own, and
    /// loading it as one would produce a node with no peers that looks fine.
    #[test]
    fn a_control_configuration_is_not_loadable_as_a_roster() {
        let dir = tests::Scratch::new("cfg");
        tests::write(
            dir.path(),
            "node.key",
            &encode_hex(&[0x11u8; PRIVATE_KEY_LEN]),
            0o600,
        );
        let toml = r#"
[node]
listen = "0.0.0.0:51820"
private_key_file = "node.key"

[control]
server = "https://karst.example.com"
server_kem_pin = "aabb"
server_verify_pin = "ccdd"
identity_key_file = "identity.key"
"#;
        let path = tests::write(dir.path(), "control.toml", toml, 0o600);
        match Config::load(&path) {
            Err(ConfigError::Unusable(m)) => assert!(m.contains("from_netmap"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod skip_tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use karst_control_client::transport::pb;

    use super::netmap_tests::{local, netmap, wire_peer};
    use super::*;

    /// **One bad peer must not cost the whole netmap.**
    ///
    /// The server validates a registered node's data-plane keys, but a node
    /// enrolled before that check — or through any other path — leaves an entry
    /// nobody can parse. Refusing the netmap over it would let a single bad
    /// registration take every node in the account off the network. Dropping
    /// the entry costs reachability to that one peer, which is what it costs
    /// anyway: nobody can handshake with a key that does not parse.
    #[test]
    fn an_unusable_peer_is_skipped_rather_than_taking_the_netmap_down() {
        let mut broken = wire_peer("bbb", "broken", "100.64.0.3");
        broken.kem_public_key = vec![0xFF; 1568]; // right length, not a key

        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2"), broken],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("one bad peer must not be fatal");

        assert_eq!(cfg.peers.len(), 1, "the usable peer must survive");
        assert_eq!(cfg.peers[0].name, "alpha");
        assert_eq!(cfg.skipped.len(), 1);
        assert_eq!(cfg.skipped[0].dns_name, "broken");
        assert!(cfg.skipped[0].reason.contains("kem_public_key"));

        assert_eq!(
            cfg.routes.route("100.64.0.2".parse().unwrap()),
            Some(0),
            "and the surviving peer must still route"
        );
        assert_eq!(
            cfg.routes.route("100.64.0.3".parse().unwrap()),
            None,
            "while the skipped peer claims nothing"
        );
    }

    /// Skipping must not shift the indices the filter was compiled against. A
    /// rule about a peer that is still present must still apply to it, and one
    /// about a peer that was dropped must apply to nobody.
    #[test]
    fn skipping_a_peer_does_not_misalign_the_filter() {
        let mut broken = wire_peer("aaa", "broken", "100.64.0.2");
        broken.kem_public_key = vec![0x01; 8]; // too short

        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            // "aaa" sorts first, so the broken peer is the one that would have
            // been index 0 — the case where a naive skip shifts everything.
            vec![broken, wire_peer("bbb", "beta", "100.64.0.3")],
            vec![
                pb::KarstFilterRule {
                    dst_cidrs: Vec::new(),
                    srcs: vec!["bbb".to_owned()],
                    ports: vec![pb::KarstPortRange {
                        first: 22,
                        last: 22,
                    }],
                },
                pb::KarstFilterRule {
                    dst_cidrs: Vec::new(),
                    srcs: vec!["aaa".to_owned()],
                    ports: vec![pb::KarstPortRange {
                        first: 80,
                        last: 80,
                    }],
                },
            ],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");

        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peer_index("beta"), Some(0), "beta moved up to index 0");

        let tcp = |port: u16| {
            let mut p = vec![0u8; 24];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&24u16.to_be_bytes());
            p[9] = 6;
            p[22..24].copy_from_slice(&port.to_be_bytes());
            p
        };

        assert!(
            cfg.filter.ingress(0, &tcp(22)).permitted(),
            "the rule naming beta must follow it to its new index"
        );
        assert!(
            !cfg.filter.ingress(0, &tcp(80)).permitted(),
            "and the rule naming the dropped peer must not apply to beta"
        );
    }

    /// The netmap itself keeps the entry even though the datapath skips it, so
    /// the node still reports holding it and the server does not resend it on
    /// every poll.
    #[test]
    fn a_skipped_peer_is_still_reported_as_held() {
        let mut broken = wire_peer("bbb", "broken", "100.64.0.3");
        broken.kem_public_key = vec![0xFF; 1568];
        let map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2"), broken],
            vec![],
        );
        let cfg = Config::from_netmap(local(), &map).expect("load");

        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(
            map.holds().len(),
            2,
            "the node holds the entry even though it cannot use it; \
             claiming otherwise would make the server resend it for ever"
        );
    }
    fn route_offer(
        route_id: &str,
        prefix: &str,
        gateway: &str,
        kind: pb::KarstRouteKind,
    ) -> crate::route_offer::Offer {
        crate::route_offer::Offer::from_wire(
            pb::KarstRouteOffer {
                route_id: route_id.to_owned(),
                prefix: prefix.to_owned(),
                aven_id: gateway.as_bytes().to_vec(),
                metric: 100,
                kind: kind as i32,
                masquerade: true,
                keep_route: false,
                role: pb::KarstRouteRole::Recipient as i32,
                ..Default::default()
            },
            b"self",
        )
        .expect("valid route offer")
    }

    #[test]
    fn an_advertised_subnet_routes_to_and_is_owned_by_its_gateway() {
        let mut map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        map.routes.push(route_offer(
            "corp",
            "10.20.0.0/16",
            "aaa",
            pb::KarstRouteKind::Subnet,
        ));
        let cfg = Config::from_netmap(local(), &map).expect("load");

        let destination = "10.20.4.5".parse().unwrap();
        assert_eq!(cfg.routes.route(destination), Some(0));
        assert!(cfg.routes.permits(0, destination));
        assert!(cfg.peers[0]
            .allowed_ips
            .iter()
            .any(|prefix| prefix.contains(destination)));
    }

    /// A route advertised through a gateway *group* (the console's own
    /// "select the gateway group" configuration) arrives as one authenticated
    /// offer per member — this reproduces that shape directly against a real
    /// `Config::from_netmap` build, not just `route_offer`'s own unit tests.
    /// It must not fail to build (the netmap-wide rejection this fixed,
    /// GitHub issue #109), and exactly one gateway — the lower metric — must
    /// end up owning the prefix in `AllowedIps`, never both: a second peer
    /// claiming the same prefix is `AllowedIps::build`'s own hard `Conflict`.
    #[test]
    fn a_gateway_groups_ha_candidates_resolve_to_one_owner() {
        let mut map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![
                wire_peer("aaa", "primary", "100.64.0.2"),
                wire_peer("bbb", "standby", "100.64.0.3"),
            ],
            vec![],
        );
        let mut via_standby = route_offer(
            "corp:bbb",
            "10.20.0.0/16",
            "bbb",
            pb::KarstRouteKind::Subnet,
        );
        via_standby.metric = 200;
        let mut via_primary = route_offer(
            "corp:aaa",
            "10.20.0.0/16",
            "aaa",
            pb::KarstRouteKind::Subnet,
        );
        via_primary.metric = 100;
        map.routes.push(via_standby);
        map.routes.push(via_primary);

        let cfg = Config::from_netmap(local(), &map).expect("a gateway-group route must build");

        let destination = "10.20.4.5".parse().unwrap();
        assert_eq!(
            cfg.routes.route(destination),
            Some(0),
            "the lower-metric gateway (peer index 0, \"primary\") must own the prefix"
        );
        assert!(cfg.peers[0]
            .allowed_ips
            .iter()
            .any(|prefix| prefix.contains(destination)));
        assert!(
            !cfg.peers[1]
                .allowed_ips
                .iter()
                .any(|prefix| prefix.contains(destination)),
            "the standby must not also claim the prefix"
        );
        assert_eq!(
            cfg.route_offers.len(),
            1,
            "status must report one route, not one per candidate"
        );
    }

    #[test]
    fn an_exit_offer_has_a_cryptokey_next_hop_before_kernel_consent() {
        let mut map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        map.routes.push(route_offer(
            "exit",
            "0.0.0.0/0",
            "aaa",
            pb::KarstRouteKind::Exit,
        ));
        let cfg = Config::from_netmap(local(), &map).expect("load");

        assert_eq!(cfg.routes.route("203.0.113.9".parse().unwrap()), Some(0));
        assert_eq!(cfg.route_offers[0].route_id, "exit");
    }

    fn two_exits() -> crate::netmap::Netmap {
        let mut map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![
                wire_peer("aaa", "denver", "100.64.0.2"),
                wire_peer("bbb", "oregon", "100.64.0.3"),
            ],
            vec![],
        );
        map.routes.push(route_offer(
            "exit-denver",
            "0.0.0.0/0",
            "aaa",
            pb::KarstRouteKind::Exit,
        ));
        map.routes.push(route_offer(
            "exit-oregon",
            "0.0.0.0/0",
            "bbb",
            pb::KarstRouteKind::Exit,
        ));
        map
    }

    /// #591: two exit routes are two choices, not one HA family. Both stay
    /// listed; with no selection the default prefix keeps the same
    /// deterministic owner as before (lowest metric, then smallest gateway).
    #[test]
    fn distinct_exit_routes_are_all_offered_and_one_owns_the_default_prefix() {
        let cfg = Config::from_netmap(local(), &two_exits()).expect("load");
        let ids: Vec<&str> = cfg
            .route_offers
            .iter()
            .map(|o| o.route_id.as_str())
            .collect();
        assert_eq!(ids, ["exit-denver", "exit-oregon"]);
        assert_eq!(cfg.routes.route("203.0.113.9".parse().unwrap()), Some(0));
        assert!(!cfg.peers[1].allowed_ips.iter().any(|p| p.len() == 0));
    }

    #[test]
    fn the_selected_exit_owns_the_default_prefix() {
        let mut settings = local();
        settings.selected_exit = Some("exit-oregon".to_owned());
        let cfg = Config::from_netmap(settings, &two_exits()).expect("load");
        assert_eq!(cfg.routes.route("203.0.113.9".parse().unwrap()), Some(1));
        assert!(cfg.routes.permits(1, "203.0.113.9".parse().unwrap()));
        assert!(!cfg.routes.permits(0, "203.0.113.9".parse().unwrap()));
        assert_eq!(cfg.route_offers.len(), 2, "the other exit is still listed");
    }

    #[test]
    fn a_selection_naming_no_offered_exit_keeps_the_default_owner() {
        let mut settings = local();
        settings.selected_exit = Some("exit-gone".to_owned());
        let cfg = Config::from_netmap(settings, &two_exits()).expect("load");
        assert_eq!(cfg.routes.route("203.0.113.9".parse().unwrap()), Some(0));
    }

    #[test]
    fn a_subnet_offer_with_no_usable_gateway_fails_closed() {
        let mut map = netmap(
            vec!["100.64.0.1/16".to_owned()],
            vec![wire_peer("aaa", "alpha", "100.64.0.2")],
            vec![],
        );
        map.routes.push(route_offer(
            "corp",
            "10.20.0.0/16",
            "missing",
            pb::KarstRouteKind::Subnet,
        ));

        assert!(matches!(
            Config::from_netmap(local(), &map),
            Err(ConfigError::Unusable(message)) if message.contains("absent from the usable peer roster")
        ));
    }
}
