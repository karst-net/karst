// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

#![forbid(unsafe_code)]
//! `karst-estavelle` — the Ponor relay server.
//!
//! See `spec/ponor-v1.md`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64ct::{Base64, Encoding as _};
use karst_estavelle::cloud_location;
use karst_estavelle::config::Config;
use karst_estavelle::roster::FileRoster;
use karst_estavelle::sign::Identity;

const DEFAULT_CONFIG: &str = "/etc/karst/relay.toml";

const USAGE: &str = "\
karst-estavelle — the Ponor relay server

USAGE:
    karst-estavelle [--config PATH]                  run the relay
    karst-estavelle check [--config PATH]             validate the configuration and exit
    karst-estavelle pubkey [--config PATH]            print this relay's registry entry
    karst-estavelle enroll [--config PATH] --bundle PATH
                                                   complete roster admission using a
                                                   relay-enroll token (ADR-0045 §7
                                                   Phase 2), then exit

OPTIONS:
    -c, --config PATH   configuration file (default: /etc/karst/relay.toml)
    --bundle PATH       enroll's own token/address bundle (see its own docs)
    -h, --help          this text

A relay admits only nodes present in its roster (spec/ponor-v1.md §5.3); it
cannot verify a node it has not been told about. Use `check` after every roster
change.

A container image with no cloud-init/systemd step to run `enroll --bundle`
separately (ADR-0067's kubernetesdriver, and any Fargate/ECS driver built the
same way) may instead set KARST_CONTROL_API_BASE, KARST_ENROLL_TOKEN, and
KARST_TLS_SERVER_NAME: `[--config PATH]` enrolls itself the same way `enroll
--bundle` does, once, before it starts serving. If PATH does not exist yet,
it is written for you first (a self-signed certificate and an empty
roster) -- the same thing an AMI's cloud-init step or a Nomad job template
would otherwise have provisioned. KARST_CONTROL_API_CA_PEM is optional
alongside those three: PEM text for an additional trust anchor, for a
control_api_base not already covered by the OS's own certificate store.
KARST_ADDRESS is optional too: the `host:port` to register, for a platform
whose instance metadata cannot report this relay's public address (an Azure
VM behind a Standard public IP); without it, cloud metadata is asked.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();

    match refs.split_first() {
        None => command_run(&[]),
        Some((&"-h" | &"--help", _)) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some((&"check", rest)) => command_check(rest),
        Some((&"pubkey", rest)) => command_pubkey(rest),
        Some((&"enroll", rest)) => command_enroll(rest),
        Some((first, _)) if first.starts_with('-') => command_run(&refs),
        Some((other, _)) => {
            eprintln!("karst-estavelle: unknown command {other:?}\n\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

/// Extract `--config PATH`, rejecting anything unrecognized.
///
/// An unknown option is an error rather than something to skip: a mistyped
/// flag that is silently ignored is a relay running with settings its operator
/// believes it is not running with.
fn config_path(args: &[&str]) -> Result<PathBuf, String> {
    let mut path = PathBuf::from(DEFAULT_CONFIG);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match *arg {
            "-c" | "--config" => {
                let value = it
                    .next()
                    .ok_or_else(|| "--config needs a path".to_owned())?;
                path = PathBuf::from(value);
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(path)
}

fn load(args: &[&str]) -> Result<(PathBuf, Config), String> {
    let path = config_path(args)?;
    let cfg = Config::load(&path).map_err(|e| e.to_string())?;
    Ok((path, cfg))
}

fn command_check(args: &[&str]) -> ExitCode {
    let (path, cfg) = match load(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = cfg.validate() {
        eprintln!("karst-estavelle: {e}");
        return ExitCode::FAILURE;
    }

    // The roster is parsed, not merely stat-ed. It is the whole of admission
    // control, and a syntax error in it is the difference between a relay that
    // works and one that admits nobody — which is exactly the failure an
    // operator wants to hear about now rather than at 3am.
    let roster = match FileRoster::load(&cfg.roster) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("{}: ok", path.display());
    println!("  listen        {}", cfg.listen);
    println!(
        "  roster        {} nodes, {} mesh peers",
        roster.client_count(),
        roster.mesh_count()
    );
    if roster.client_count() == 0 {
        // Not an error — an empty roster is a legitimate starting state — but
        // it means nobody can connect, and saying so beats an operator
        // debugging TLS for an hour.
        println!("                (no nodes admitted; every connection will be rejected)");
    }
    println!("  queue depth   {}", cfg.limits.queue_depth);
    ExitCode::SUCCESS
}

fn command_pubkey(args: &[&str]) -> ExitCode {
    let (_, cfg) = match load(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };
    match Identity::load_or_create(&cfg.identity_key) {
        Ok(identity) => {
            // What the coordination server needs to publish in the relay
            // registry. Clients pin the key from there, never from the
            // connection — §4.2.
            println!("estavelle_id     {}", hex(&identity.estavelle_id()));
            println!(
                "identity_pk  {}",
                Base64::encode_string(identity.public_key())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            ExitCode::FAILURE
        }
    }
}

/// What a scaled-up relay's `enroll --bundle` file carries — everything
/// `enroll` needs that is not already in its own `relay.toml` (`region`
/// is; see ADR-0045 §7 Phase 2 PR 4's own notes on why it is not
/// duplicated here). The scaler's own drivers (`karst-scaler-k8s`,
/// `karst-scaler-aws`) write this exact shape.
///
/// `address` is absent when the driver that wrote this bundle could not
/// know it in advance — `karst-scaler-aws`'s own crate doc explains why
/// an EC2 instance's address is one such case. `command_enroll` resolves
/// a missing `address` itself, via cloud instance metadata, rather than
/// treating an absent address as a configuration error.
#[derive(Debug, serde::Deserialize)]
struct EnrollBundle {
    control_api_base: String,
    token: String,
    address: Option<String>,
    tls_server_name: String,
}

/// The same registry-entry shape `pubkey` prints, but as the JSON
/// `estavellereg.Entry` the control server's `POST /karst/v1/estavelles/enroll`
/// expects — see `server/management/internals/karst/estavellereg/estavellereg.go`.
#[derive(Debug, serde::Serialize)]
struct RegistryEntry<'a> {
    address: &'a str,
    tls_server_name: &'a str,
    identity_key: String,
    region: &'a str,
}

/// Extract `--config PATH` and `--bundle PATH` — `enroll`'s own two
/// options; unlike every other subcommand, `--bundle` is mandatory (there
/// is no reasonable default path for a one-off credential).
fn enroll_args(args: &[&str]) -> Result<(PathBuf, PathBuf), String> {
    let mut config = PathBuf::from(DEFAULT_CONFIG);
    let mut bundle = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match *arg {
            "-c" | "--config" => {
                let value = it
                    .next()
                    .ok_or_else(|| "--config needs a path".to_owned())?;
                config = PathBuf::from(value);
            }
            "--bundle" => {
                let value = it
                    .next()
                    .ok_or_else(|| "--bundle needs a path".to_owned())?;
                bundle = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    let bundle = bundle.ok_or_else(|| "enroll needs --bundle PATH".to_owned())?;
    Ok((config, bundle))
}

/// Resolves `address` (`host:port`, where `host` may already be a
/// literal IP or may be a DNS name) to one concrete `ip:port` --
/// `estavellereg.go`'s own `compile()` requires a literal
/// `netip.ParseAddrPort`, matching `bins/karstd/src/netmap.rs::Relay::
/// from_wire`'s own `SocketAddr`-only parse. `karst-scaler-k8s`'s own
/// bundle writes a pod's stable DNS name here (chosen for its stability
/// across pod restarts, which a raw pod IP does not have); an address
/// that is already a literal socket address — including the one
/// `command_enroll` resolves itself via cloud instance metadata when a
/// bundle has none at all — resolves to itself. A blocking lookup, not
/// async: `command_enroll` is otherwise a synchronous, one-shot CLI path
/// (like its own `enroll()` below, which blocks on `ureq` the same way).
///
/// # Errors
/// If `address` cannot be parsed/resolved at all, or resolves to no
/// address.
fn resolve_address(address: &str) -> Result<String, String> {
    use std::net::ToSocketAddrs as _;
    address
        .to_socket_addrs()
        .map_err(|e| format!("resolving: {e}"))?
        .next()
        .map(|addr| addr.to_string())
        .ok_or_else(|| "resolved to no address".to_owned())
}

fn command_enroll(args: &[&str]) -> ExitCode {
    let (config_path_arg, bundle_path) = match enroll_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cfg = match Config::load(&config_path_arg) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };
    let bundle_text = match std::fs::read_to_string(&bundle_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("karst-estavelle: reading {}: {e}", bundle_path.display());
            return ExitCode::FAILURE;
        }
    };
    let bundle: EnrollBundle = match toml::from_str(&bundle_text) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("karst-estavelle: parsing {}: {e}", bundle_path.display());
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("karst-estavelle: building the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(enroll_bundle(&cfg, &bundle)) {
        Ok((identity_key, _, _)) => {
            println!("karst-estavelle: enrolled (identity_pk {identity_key})");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("karst-estavelle: {}: {e}", bundle_path.display());
            ExitCode::FAILURE
        }
    }
}

/// The shared half of `enroll --bundle` and `command_run`'s own
/// env-var-driven self-enroll: resolve `bundle`'s address (explicit, or via
/// cloud instance metadata when absent -- see `EnrollBundle::address`'s own
/// doc comment for why a bundle can omit it), build the registry entry, and
/// POST it. Returns the enrolled identity's own public key (base64), for
/// each caller's own success message, and the address it enrolled with,
/// which `command_run` uses to advertise the reflector (#590). Async only because cloud-metadata
/// resolution is; callers `block_on` it from whichever runtime they already
/// hold rather than each building their own.
async fn enroll_bundle(
    cfg: &Config,
    bundle: &EnrollBundle,
) -> Result<(String, std::net::SocketAddr, Option<ControlPins>), String> {
    // Same identity every other subcommand uses -- created on first run if
    // this is a genuinely new instance, loaded unchanged if enrollment ever
    // runs again against the same `identity_key` path.
    let identity = Identity::load_or_create(&cfg.identity_key).map_err(|e| e.to_string())?;
    let address = if let Some(address) = &bundle.address {
        address.clone()
    } else if let Some(ip) = cloud_location::self_address().await {
        // Cloud metadata (either source `cloud_location::self_address`
        // tries) only ever answers with a bare IP, never a port -- the
        // port a mesh peer or node must actually dial is this relay's own
        // listener, not something the cloud platform could know.
        format!("{ip}:{}", cfg.listen.port())
    } else {
        return Err(
            "no address, and this instance's own cloud metadata did not yield one".to_owned(),
        );
    };
    let address = resolve_address(&address).map_err(|e| format!("address {address:?}: {e}"))?;
    let entry = RegistryEntry {
        address: &address,
        tls_server_name: &bundle.tls_server_name,
        identity_key: Base64::encode_string(identity.public_key()),
        region: &cfg.region,
    };
    let pins = enroll(&bundle.control_api_base, &bundle.token, &entry)?;
    let enrolled = address
        .parse()
        .map_err(|e| format!("enrolled address {address:?}: {e}"))?;
    Ok((entry.identity_key, enrolled, pins))
}

/// The Resurgence reflector's UDP port on a self-enrolled relay. Every
/// infrastructure driver publishes it (the `CloudFormation` port mapping and
/// launch-defaults security group, the Nomad job and Kubernetes pod specs).
const REFLECT_PORT: u16 = 3478;

const ENV_CONTROL_API_BASE: &str = "KARST_CONTROL_API_BASE";
const ENV_ENROLL_TOKEN: &str = "KARST_ENROLL_TOKEN";
const ENV_TLS_SERVER_NAME: &str = "KARST_TLS_SERVER_NAME";
/// Optional, additional trust anchor for `enroll`'s own outbound HTTPS call
/// -- unlike the mesh-peer CAs `tls::client_config` loads from a file, a
/// container has no volume to put one on, so this carries the PEM text
/// itself (a CA certificate is not a secret; nothing here is `NoEcho`-shaped).
/// Needed when `control_api_base` is a deployment that is not behind a
/// publicly-issued certificate, e.g. a demo console's own internal CA --
/// `rustls-native-certs`' OS trust store alone cannot validate that.
const ENV_CONTROL_API_CA_PEM: &str = "KARST_CONTROL_API_CA_PEM";
/// Optional `host:port` to register instead of asking cloud metadata -- set
/// by a driver that already knows the public address it gave the instance
/// (the Azure driver: Azure's metadata service does not report a Standard
/// SKU public IP). Not one of the three that must be set together.
const ENV_ADDRESS: &str = "KARST_ADDRESS";

/// `None` when none of the three env vars are set at all -- an
/// already-enrolled relay (the EC2/AMI path's `enroll --bundle` already ran
/// once at boot; an operator running this directly with a pre-populated
/// roster) must not be forced through enrollment again just because
/// `command_run` now checks for these. `Some(Err(..))` when some but not
/// all three are set, since that is almost certainly a missing env var, not
/// "don't enroll" -- the same "an unknown flag is an error, not something
/// to skip" posture `config_path` already takes for exactly this reason.
/// The resulting bundle carries an address only when `ENV_ADDRESS` is set;
/// otherwise `enroll_bundle` resolves it via cloud instance metadata.
fn env_enroll_bundle() -> Option<Result<EnrollBundle, String>> {
    env_enroll_bundle_from(|key| std::env::var(key).ok())
}

/// `env_enroll_bundle`'s own logic, taking a lookup function rather than
/// reading `std::env::var` directly -- `std::env::set_var` is `unsafe` as of
/// Rust 1.82 (this crate forbids unsafe code outright), so a real env var
/// cannot be set from a test; a plain closure over a local map can.
fn env_enroll_bundle_from(
    get: impl Fn(&str) -> Option<String>,
) -> Option<Result<EnrollBundle, String>> {
    let base = get(ENV_CONTROL_API_BASE);
    let token = get(ENV_ENROLL_TOKEN);
    let tls_server_name = get(ENV_TLS_SERVER_NAME);
    if base.is_none() && token.is_none() && tls_server_name.is_none() {
        return None;
    }
    Some(match (base, token, tls_server_name) {
        (Some(control_api_base), Some(token), Some(tls_server_name)) => Ok(EnrollBundle {
            control_api_base,
            token,
            address: get(ENV_ADDRESS).filter(|address| !address.is_empty()),
            tls_server_name,
        }),
        _ => Err(format!(
            "{ENV_CONTROL_API_BASE}/{ENV_ENROLL_TOKEN}/{ENV_TLS_SERVER_NAME} must be set \
             together or not at all"
        )),
    })
}

/// Parses `pem`'s own certificates, for `ENV_CONTROL_API_CA_PEM` -- split out
/// from `enroll` so the parsing itself is testable without touching the real
/// environment (`std::env::set_var` is unsafe; see `env_enroll_bundle_from`'s
/// own doc comment for the same reasoning).
/// `control_api_base`'s own enroll endpoint -- split out so a stale path
/// here (as this one was, `/karst/v1/relays/enroll` surviving ADR-0069's
/// Relay→Estavelle rename on the server side) is a one-line unit test
/// failure, not a 404 nobody notices until a real enroll call against a
/// real server, which is how this one was actually found.
fn enroll_url(control_api_base: &str) -> String {
    format!(
        "{}/karst/v1/estavelles/enroll",
        control_api_base.trim_end_matches('/')
    )
}

/// POSTs `entry` to `control_api_base`'s own enroll endpoint, bearing
/// `token` — the one outbound HTTP call this crate makes; see
/// `Cargo.toml`'s own comment on the `ureq` dependency this needs.
fn enroll(
    control_api_base: &str,
    token: &str,
    entry: &RegistryEntry<'_>,
) -> Result<Option<ControlPins>, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        return Err("the host has no usable certificate authority roots".to_owned());
    }
    let mut certs = loaded.certs;
    // Empty, not just unset, means "no override": a Fargate/ECS driver
    // always sets this CloudFormation parameter (empty string is its own
    // default), unlike the three enroll-bundle vars above, which are either
    // all set or all absent.
    if let Ok(extra_pem) = std::env::var(ENV_CONTROL_API_CA_PEM) {
        if !extra_pem.is_empty() {
            certs.extend(
                karst_estavelle::tls::extra_ca_certs(&extra_pem).map_err(|e| e.to_string())?,
            );
        }
    }
    let roots: ureq::tls::RootCerts = certs
        .into_iter()
        .map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned())
        .collect::<Vec<_>>()
        .into();
    let tls_config = ureq::tls::TlsConfig::builder().root_certs(roots).build();
    let config = ureq::Agent::config_builder().tls_config(tls_config).build();
    let agent = ureq::Agent::new_with_config(config);

    let url = enroll_url(control_api_base);
    let mut response = agent
        .post(&url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(entry)
        .map_err(|e| format!("POST {url}: {e}"))?;
    // ADR-0078. A server that predates the pins (or has none configured)
    // omits them, and so does an unreadable body: enrollment itself already
    // succeeded, so this only means "no channel telemetry", never a failure.
    Ok(response
        .body_mut()
        .read_json::<EnrollResponse>()
        .ok()
        .and_then(EnrollResponse::into_pins))
}

/// The control server's public pins, hex, as the enroll response carries
/// them (ADR-0078).
#[derive(Debug, PartialEq, Eq)]
struct ControlPins {
    kem: String,
    verify: String,
}

/// The slice of the enroll response this crate reads — everything else in it
/// (the registered estavelle itself) is ignored.
#[derive(serde::Deserialize)]
struct EnrollResponse {
    control_kem_pin: Option<String>,
    control_verify_pin: Option<String>,
}

impl EnrollResponse {
    fn into_pins(self) -> Option<ControlPins> {
        match (self.control_kem_pin, self.control_verify_pin) {
            (Some(kem), Some(verify)) if !kem.is_empty() && !verify.is_empty() => {
                Some(ControlPins { kem, verify })
            }
            _ => None,
        }
    }
}

/// Writes a minimal, self-signed config at `path`, for a container-based
/// driver's very first boot (ADR-0067's Fargate/Kubernetes self-enroll
/// convention) -- `command_run` only ever calls this when `path` does not
/// already exist *and* all three self-enroll env vars are set, so a
/// genuinely misconfigured non-container deployment (a missing config file
/// is almost certainly an operator mistake there) still fails loudly
/// instead of silently starting with a config nobody wrote. Idempotent in
/// spirit with `Identity::load_or_create`: a restart that finds `path`
/// already written (by this same container's own previous boot, or a
/// persistent volume) never reaches this function at all.
///
/// The certificate is self-signed because there is no real one to
/// provision at boot and no operator present to hand one over --
/// `tls_server_name`'s own point (ADR-0067's correlation label, not DNS)
/// is that a client never validates this cert against that name anyway;
/// see `TLSServerNameFor`'s own doc comment. The roster starts empty:
/// spec/ponor-v1.md §5.3 admission is exactly who the roster names, and a
/// container nobody has told about any client correctly admits none until
/// something populates it -- a separate, not-yet-built concern from
/// enrollment itself.
fn bootstrap_config(
    path: &Path,
    control_api_base: Option<&str>,
    ca_pem: Option<&str>,
) -> Result<(), String> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;

    let tls_cert = dir.join("tls.crt");
    let tls_key = dir.join("tls.key");
    if !tls_cert.exists() || !tls_key.exists() {
        let cert = rcgen::generate_simple_self_signed(vec!["karst-estavelle".to_owned()])
            .map_err(|e| format!("self-signed certificate: {e}"))?;
        std::fs::write(&tls_cert, cert.cert.pem())
            .map_err(|e| format!("{}: {e}", tls_cert.display()))?;
        std::fs::write(&tls_key, cert.signing_key.serialize_pem())
            .map_err(|e| format!("{}: {e}", tls_key.display()))?;
    }

    let roster = dir.join("roster.toml");
    if !roster.exists() {
        std::fs::write(&roster, "").map_err(|e| format!("{}: {e}", roster.display()))?;
    }

    // identity_key has its own default (Config's own doc comment), but
    // that default is a fixed /etc/karst path -- wrong when `dir` is
    // anywhere else, and Identity::load_or_create's own write would fail
    // outright if that fixed path is not writable (as it is not for an
    // unprivileged test run, unlike the real container image's own
    // `mkdir -p /etc/karst` under root). Setting it explicitly keeps
    // every file this boot creates together, wherever `dir` is. roster,
    // tls_cert, and tls_key are the only fields with no default at all.
    let identity_key = dir.join("identity.key");
    let mut text = format!(
        "identity_key = \"{}\"\nroster = \"{}\"\ntls_cert = \"{}\"\ntls_key = \"{}\"\n",
        identity_key.display(),
        roster.display(),
        tls_cert.display(),
        tls_key.display(),
    );
    // Without this, AccessManaged admission can never work for this
    // container: grantStep (drive_loop.go) always asks for it, which
    // requires a live admission lease, which requires *something* to keep
    // this exact roster file fresh -- and a self-enrolling container has
    // no co-located writer the way an operator-configured one might.
    // control_api_base is the same base the enroll bundle above already
    // used; the extra CA pin, if the operator set one for enrollment, is
    // the identical trust anchor this periodic pull also needs.
    if let Some(base) = control_api_base {
        use std::fmt::Write as _;
        // The Resurgence reflector, on by default for a console-allocated
        // relay (#590). No `advertise`: command_run fills it from the public
        // IP enrollment learns, and every driver publishes UDP REFLECT_PORT.
        let _ = write!(text, "\n[reflect]\nlisten = \"0.0.0.0:{REFLECT_PORT}\"\n");
        let _ = write!(text, "\n[roster_pull]\ncontrol_url = \"{base}\"\n");
        if let Some(pem) = ca_pem {
            if !pem.is_empty() {
                let _ = write!(text, "ca_pem = '''\n{pem}'''\n");
            }
        }
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes `advertise` into the config's `[reflect]` table when it has none, so
/// a restart does not have to learn the public address again. A file whose
/// `[reflect]` already sets `advertise`, or that has no `[reflect]`, is left
/// alone.
fn persist_reflect_advertise(path: &Path, advertise: &str) -> Result<(), String> {
    use std::fmt::Write as _;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = String::with_capacity(text.len() + 40);
    let (mut in_reflect, mut has_reflect, mut has_advertise) = (false, false, false);
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_reflect = t == "[reflect]";
            has_reflect |= in_reflect;
        } else if in_reflect && t.starts_with("advertise") {
            has_advertise = true;
        }
    }
    if !has_reflect || has_advertise {
        return Ok(());
    }
    for line in text.lines() {
        out.push_str(line);
        out.push('\n');
        if line.trim() == "[reflect]" {
            let _ = writeln!(out, "advertise = \"{advertise}\"");
        }
    }
    std::fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))
}

/// Appends `t` to the config file as a `[telemetry]` table so a restart keeps
/// reporting over the control channel. Leaves a file that already has a
/// `[telemetry]` table alone: a second one would not parse, and an operator's
/// own section is theirs to edit.
fn persist_telemetry(path: &Path, t: &karst_estavelle::config::Telemetry) -> Result<(), String> {
    use std::fmt::Write as _;
    let existing = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if existing.lines().any(|l| l.trim() == "[telemetry]") {
        return Ok(());
    }
    let (Some(kem), Some(verify)) = (&t.control_kem_pin, &t.control_verify_pin) else {
        return Ok(());
    };
    let mut text = existing;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let _ = write!(
        text,
        "\n[telemetry]\ncontrol_url = \"{}\"\ncontrol_kem_pin = \"{kem}\"\ncontrol_verify_pin = \"{verify}\"\n",
        t.control_url
    );
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

#[allow(clippy::too_many_lines)]
fn command_run(args: &[&str]) -> ExitCode {
    let path = match config_path(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Resolved once, up front: both the bootstrap decision below and the
    // enroll step further down need to know whether this is a
    // self-enrolling container before `cfg` exists to ask.
    // A relay on a persistent volume enrolls once: its single-use token is
    // spent by then, so enrolling again on a restart would fail and crash-loop.
    // The marker is written after a successful enroll, below.
    let enrolled_marker = path.with_file_name("enrolled");
    let bundle = if enrolled_marker.exists() {
        None
    } else {
        env_enroll_bundle()
    };
    if !path.exists() {
        if let Some(Ok(b)) = &bundle {
            let ca_pem = std::env::var(ENV_CONTROL_API_CA_PEM).ok();
            if let Err(e) = bootstrap_config(&path, Some(&b.control_api_base), ca_pem.as_deref()) {
                eprintln!("karst-estavelle: bootstrap: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let mut cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };
    // A self-enrolling relay's reflector is written as `listen =
    // "0.0.0.0:3478"` with no `advertise`, because its public IP is only
    // learned below (#590). Validate everything else now, so a broken
    // config still fails before enrolling, and the reflector once its
    // address is known.
    let reflector_awaits_address = cfg
        .reflect
        .is_some_and(|r| r.advertise.is_none() && r.listen.ip().is_unspecified());
    let mut early = cfg.clone();
    if reflector_awaits_address {
        early.reflect = None;
    }
    if let Err(e) = early.validate() {
        eprintln!("karst-estavelle: {e}");
        return ExitCode::FAILURE;
    }

    // A multi-threaded runtime: connections are independent and a relay's
    // whole job is to carry many of them. The datapath in `karstd` is
    // deliberately synchronous; this is not that.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    };

    // See USAGE's own paragraph on this: a container image with no
    // cloud-init/systemd step of its own to run `enroll --bundle`
    // separately sets these instead. Enrolling before `server::run` means a
    // misconfigured container fails fast at startup -- surfaced by whatever
    // orchestrator launched it -- rather than serving traffic no client was
    // ever told to admit through.
    let mut enrolled = None;
    match bundle {
        Some(Ok(bundle)) => match runtime.block_on(enroll_bundle(&cfg, &bundle)) {
            Ok((identity_key, address, pins)) => {
                println!("karst-estavelle: enrolled via {ENV_CONTROL_API_BASE} (identity_pk {identity_key})");
                enrolled = Some(address.ip());
                // ADR-0078: report telemetry over the control channel,
                // pointed back at the server that just enrolled this relay.
                if let Some(pins) = pins {
                    cfg.adopt_control_pins(&bundle.control_api_base, &pins.kem, &pins.verify);
                    println!("karst-estavelle: telemetry reports over the control channel");
                    // Persist it: after a restart there is no bundle (and so no
                    // enroll response) to learn the pins from again.
                    if let Some(t) = &cfg.telemetry {
                        if let Err(e) = persist_telemetry(&path, t) {
                            eprintln!("karst-estavelle: persisting [telemetry]: {e}");
                        }
                    }
                }
                if let Err(e) = std::fs::write(&enrolled_marker, "") {
                    eprintln!(
                        "karst-estavelle: writing {}: {e}",
                        enrolled_marker.display()
                    );
                }
            }
            Err(e) => {
                eprintln!("karst-estavelle: enroll: {e}");
                return ExitCode::FAILURE;
            }
        },
        Some(Err(e)) => {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
        None => {}
    }

    if reflector_awaits_address {
        // A relay enrolled out of band (`karst-estavelle enroll` from an
        // instance's boot script) has no bundle at run time; the same cloud
        // metadata enrollment used answers the same question.
        let public = enrolled.or_else(|| {
            runtime
                .block_on(cloud_location::self_address())
                .and_then(|ip| ip.parse().ok())
        });
        if let (Some(ip), Some(reflect)) = (public, cfg.reflect.as_mut()) {
            reflect.advertise_from_enrollment(std::net::SocketAddr::new(ip, 0));
            println!(
                "karst-estavelle: reflector advertised at {}",
                reflect.advertised()
            );
            // Persist it: a restart has no enrollment to learn it from again,
            // and off-cloud there is no instance metadata to ask.
            if let Err(e) = persist_reflect_advertise(&path, &reflect.advertised().to_string()) {
                eprintln!("karst-estavelle: persisting reflect.advertise: {e}");
            }
        }
        // Still unaddressed means no address could be learned: refuse rather
        // than advertise 0.0.0.0 and send every client's Reflect nowhere.
        if let Err(e) = cfg.validate() {
            eprintln!("karst-estavelle: {e}");
            return ExitCode::FAILURE;
        }
    }

    match runtime.block_on(karst_estavelle::server::run(&cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("karst-estavelle: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_default_config_path_is_used_when_none_is_given() {
        assert_eq!(config_path(&[]).expect("ok"), PathBuf::from(DEFAULT_CONFIG));
    }

    #[test]
    fn a_config_path_can_be_given_either_way() {
        assert_eq!(
            config_path(&["-c", "/tmp/a.toml"]).expect("ok"),
            PathBuf::from("/tmp/a.toml")
        );
        assert_eq!(
            config_path(&["--config", "/tmp/b.toml"]).expect("ok"),
            PathBuf::from("/tmp/b.toml")
        );
    }

    #[test]
    fn an_unknown_option_is_refused() {
        // Silently ignoring it means a relay running with settings its
        // operator believes it is not running with.
        assert!(config_path(&["--verbose"]).is_err());
        assert!(config_path(&["-c"]).is_err());
    }

    #[test]
    fn the_enroll_response_yields_pins_only_when_both_are_present() {
        let parse = |json: &str| {
            serde_json::from_str::<EnrollResponse>(json)
                .expect("json")
                .into_pins()
        };
        assert_eq!(
            parse(r#"{"id":"x","control_kem_pin":"aa","control_verify_pin":"bb"}"#),
            Some(ControlPins {
                kem: "aa".into(),
                verify: "bb".into()
            })
        );
        assert_eq!(parse(r#"{"id":"x"}"#), None, "an older server sends none");
        assert_eq!(
            parse(r#"{"control_kem_pin":"aa"}"#),
            None,
            "half a pair is none"
        );
        assert_eq!(
            parse(r#"{"control_kem_pin":"","control_verify_pin":"bb"}"#),
            None
        );
    }

    #[test]
    fn a_persisted_telemetry_section_round_trips_and_is_not_duplicated() {
        let dir = std::env::temp_dir().join(format!("karst-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("estavelle.toml");
        let base = "identity_key = \"/x\"\nroster = \"/r\"\ntls_cert = \"/c\"\ntls_key = \"/k\"\n";
        std::fs::write(&path, base).expect("write");
        let mut cfg = Config::parse(base).expect("parses");
        cfg.adopt_control_pins("https://control.example:33073/api", "aa", "bb");
        let t = cfg.telemetry.expect("telemetry");

        persist_telemetry(&path, &t).expect("persist");
        let reread = Config::load(&path).expect("the persisted file must still parse");
        let got = reread.telemetry.expect("telemetry survives");
        assert_eq!(got.control_url, "https://control.example:33073");
        assert_eq!(got.control_kem_pin.as_deref(), Some("aa"));

        persist_telemetry(&path, &t).expect("second persist is a no-op");
        assert_eq!(
            std::fs::read_to_string(&path)
                .expect("read")
                .matches("[telemetry]")
                .count(),
            1
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_learned_reflect_address_is_persisted_once_and_the_file_still_parses() {
        let dir = std::env::temp_dir().join(format!("karst-adv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("estavelle.toml");
        let base = "identity_key = \"/x\"\nroster = \"/r\"\ntls_cert = \"/c\"\ntls_key = \"/k\"\n\n[reflect]\nlisten = \"0.0.0.0:3478\"\n\n[roster_pull]\ncontrol_url = \"https://c.example/api\"\n";
        std::fs::write(&path, base).expect("write");

        persist_reflect_advertise(&path, "203.0.113.7:3478").expect("persist");
        let cfg = Config::load(&path).expect("still parses");
        assert_eq!(
            cfg.reflect.expect("reflect").advertised().to_string(),
            "203.0.113.7:3478"
        );
        assert!(cfg.roster_pull.is_some(), "later tables survive");

        persist_reflect_advertise(&path, "198.51.100.9:3478").expect("second call");
        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(
            text.matches("advertise").count(),
            1,
            "never overwritten or duplicated"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enroll_url_matches_the_servers_own_route() {
        // server/management/internals/karst/api/nodes.go registers
        // POST /karst/v1/estavelles/enroll -- not /relays/enroll, the
        // pre-ADR-0069 path this once silently regressed to.
        assert_eq!(
            enroll_url("https://control.example.test/api"),
            "https://control.example.test/api/karst/v1/estavelles/enroll"
        );
        // A trailing slash on control_api_base must not double it.
        assert_eq!(
            enroll_url("https://control.example.test/api/"),
            "https://control.example.test/api/karst/v1/estavelles/enroll"
        );
    }

    #[test]
    fn bootstrap_config_writes_a_config_that_loads_and_validates() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-bootstrap-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("estavelle.toml");

        bootstrap_config(&path, None, None).expect("bootstrap");
        let cfg = Config::load(&path).expect("load");
        cfg.validate().expect("validate");
        assert!(
            cfg.roster_pull.is_none(),
            "no control_api_base means no roster_pull section"
        );

        // Idempotent, the same way `Identity::load_or_create` is: a second
        // call against files a first call already wrote must not fail or
        // regenerate them (a restart must keep the same certificate, not
        // hand every client a new one on every boot).
        let cert_before = std::fs::read(dir.join("tls.crt")).expect("read cert");
        bootstrap_config(&path, None, None).expect("bootstrap again");
        let cert_after = std::fs::read(dir.join("tls.crt")).expect("read cert again");
        assert_eq!(cert_before, cert_after);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What `command_run` does once enrollment has resolved the public IP.
    fn enrolled_at(cfg: &mut Config, address: &str) {
        if let Some(r) = cfg.reflect.as_mut() {
            r.advertise_from_enrollment(address.parse().expect("address"));
        }
    }

    /// #590: a console-allocated relay runs the reflector by default, on
    /// `REFLECT_PORT`, advertised at the IP enrollment learns. Until then its
    /// config must not validate: advertising 0.0.0.0 would send every
    /// client's Reflect nowhere.
    #[test]
    fn a_self_enrolling_relay_runs_the_reflector_once_its_address_is_known() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-bootstrap-reflect-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("estavelle.toml");

        bootstrap_config(&path, Some("https://control.example.test/api"), None).expect("bootstrap");
        let mut cfg = Config::load(&path).expect("load");
        let reflect = cfg.reflect.expect("the reflector is configured");
        assert_eq!(
            reflect.listen,
            format!("0.0.0.0:{REFLECT_PORT}").parse().unwrap()
        );
        assert!(reflect.advertise.is_none());
        assert!(
            cfg.validate().is_err(),
            "an unaddressed reflector must not validate"
        );

        enrolled_at(&mut cfg, "198.51.100.4:443");
        cfg.validate().expect("validate once addressed");
        assert_eq!(
            cfg.reflect.expect("reflect").advertised(),
            format!("198.51.100.4:{REFLECT_PORT}").parse().unwrap()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_operator_bootstrapped_relay_gets_no_reflector_it_did_not_ask_for() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-bootstrap-noreflect-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("estavelle.toml");
        bootstrap_config(&path, None, None).expect("bootstrap");
        assert!(Config::load(&path).expect("load").reflect.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootstrap_config_enables_roster_pull_for_a_self_enrolling_container() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-bootstrap-roster-pull-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("estavelle.toml");

        bootstrap_config(&path, Some("https://control.example.test/api"), None).expect("bootstrap");
        let mut cfg = Config::load(&path).expect("load");
        enrolled_at(&mut cfg, "198.51.100.4:443");
        cfg.validate().expect("validate");
        let rp = cfg.roster_pull.expect("roster_pull is configured");
        assert_eq!(rp.control_url, "https://control.example.test/api");
        assert!(
            rp.ca_pem.is_none(),
            "no KARST_CONTROL_API_CA_PEM means no ca_pem field"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootstrap_config_carries_an_extra_ca_pem_into_roster_pull() {
        let dir = std::env::temp_dir().join(format!(
            "karst-estavelle-bootstrap-roster-pull-ca-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("estavelle.toml");
        let cert = rcgen::generate_simple_self_signed(vec!["ca.test".to_owned()])
            .expect("self-signed certificate");

        bootstrap_config(
            &path,
            Some("https://control.example.test/api"),
            Some(&cert.cert.pem()),
        )
        .expect("bootstrap");
        let mut cfg = Config::load(&path).expect("load");
        enrolled_at(&mut cfg, "198.51.100.4:443");
        cfg.validate().expect("validate");
        let rp = cfg.roster_pull.expect("roster_pull is configured");
        assert_eq!(rp.ca_pem.as_deref(), Some(cert.cert.pem().as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enroll_requires_a_bundle_path() {
        assert!(enroll_args(&[]).is_err());
        assert!(enroll_args(&["-c", "/tmp/a.toml"]).is_err());
    }

    #[test]
    fn enroll_accepts_config_and_bundle_together() {
        let (config, bundle) =
            enroll_args(&["--bundle", "/tmp/e.toml", "-c", "/tmp/a.toml"]).expect("ok");
        assert_eq!(config, PathBuf::from("/tmp/a.toml"));
        assert_eq!(bundle, PathBuf::from("/tmp/e.toml"));
    }

    #[test]
    fn enroll_defaults_the_config_path_when_only_bundle_is_given() {
        let (config, bundle) = enroll_args(&["--bundle", "/tmp/e.toml"]).expect("ok");
        assert_eq!(config, PathBuf::from(DEFAULT_CONFIG));
        assert_eq!(bundle, PathBuf::from("/tmp/e.toml"));
    }

    #[test]
    fn resolve_address_passes_a_literal_socket_address_through() {
        assert_eq!(
            resolve_address("203.0.113.5:443").expect("ok"),
            "203.0.113.5:443"
        );
    }

    #[test]
    fn resolve_address_resolves_a_dns_name_to_a_literal_address() {
        // `localhost` is resolved via /etc/hosts or the system resolver's
        // own built-in loopback entry, not a real network lookup -- this
        // is the same shape of fix `karst-scaler-k8s`'s own pod FQDN
        // needs, exercised without a real DNS server.
        let resolved = resolve_address("localhost:443").expect("ok");
        assert!(
            resolved == "127.0.0.1:443" || resolved == "[::1]:443",
            "resolved to {resolved}"
        );
    }

    #[test]
    fn resolve_address_rejects_a_name_with_no_port() {
        assert!(resolve_address("localhost").is_err());
    }

    fn lookup(vars: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |key| {
            vars.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn env_enroll_bundle_is_none_when_nothing_is_set() {
        assert!(env_enroll_bundle_from(lookup(&[])).is_none());
    }

    #[test]
    fn env_enroll_bundle_is_some_ok_when_all_three_are_set() {
        let bundle = env_enroll_bundle_from(lookup(&[
            (ENV_CONTROL_API_BASE, "https://control.example.test/api"),
            (ENV_ENROLL_TOKEN, "tok"),
            (ENV_TLS_SERVER_NAME, "relay.example.test"),
        ]))
        .expect("some")
        .expect("ok");
        assert_eq!(bundle.control_api_base, "https://control.example.test/api");
        assert_eq!(bundle.token, "tok");
        assert_eq!(bundle.tls_server_name, "relay.example.test");
        // A container's own address is exactly what `enroll_bundle` resolves
        // via cloud instance metadata -- never carried in this bundle.
        assert!(bundle.address.is_none());
    }

    #[test]
    fn env_enroll_bundle_carries_an_explicit_address() {
        let bundle = env_enroll_bundle_from(lookup(&[
            (ENV_CONTROL_API_BASE, "https://control.example.test/api"),
            (ENV_ENROLL_TOKEN, "tok"),
            (ENV_TLS_SERVER_NAME, "relay.example.test"),
            (ENV_ADDRESS, "203.0.113.5:443"),
        ]))
        .expect("some")
        .expect("ok");
        assert_eq!(bundle.address.as_deref(), Some("203.0.113.5:443"));
    }

    #[test]
    fn env_enroll_bundle_ignores_an_address_alone() {
        // KARST_ADDRESS by itself does not ask for enrollment.
        assert!(env_enroll_bundle_from(lookup(&[(ENV_ADDRESS, "203.0.113.5:443")])).is_none());
    }

    #[test]
    fn env_enroll_bundle_is_some_err_when_only_some_are_set() {
        // A missing env var is a misconfiguration to surface, not a silent
        // "don't enroll" -- the same reasoning `an_unknown_option_is_refused`
        // above already established for `config_path`.
        assert!(
            env_enroll_bundle_from(lookup(&[(ENV_CONTROL_API_BASE, "https://x.test/api")]))
                .expect("some")
                .is_err()
        );
        assert!(env_enroll_bundle_from(lookup(&[
            (ENV_CONTROL_API_BASE, "https://x.test/api"),
            (ENV_ENROLL_TOKEN, "tok"),
        ]))
        .expect("some")
        .is_err());
    }
}
