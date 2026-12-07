// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

#![cfg(unix)]

//! First-run provisioning from a trusted enrollment bundle. Keys stay local;
//! the daemon configuration is published only after server authentication.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde::Deserialize;

use crate::config::{encode_hex, ControlSection, PRIVATE_KEY_LEN};
use crate::control::Client;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    server: String,
    server_kem_pin: String,
    server_verify_pin: String,
    setup_key: String,
    #[serde(default = "minimum_version")]
    control_minimum_version: u32,
    /// PEM trust anchors for relay TLS, for a deployment whose relay has a
    /// self-signed or internal-CA certificate. Enrollment writes them to
    /// [`RELAY_CA_FILE`] and names that as `[control] estavelle_ca_file`, so the
    /// node trusts them for the relay hop only, never system-wide. Carried
    /// here rather than in the netmap for `Config::estavelle_ca_file`'s reason:
    /// the administrator's invitation already is this host's trust anchor
    /// for the control plane, and the control plane itself must not be able
    /// to add TLS roots. The relay's identity is still its pinned ML-DSA key.
    #[serde(default)]
    relay_ca: Option<String>,
}

/// Where enrollment keeps an invitation's relay trust anchors, inside the
/// state directory.
const RELAY_CA_FILE: &str = "relay-ca.pem";
/// Generous for a chain of a few certificates, small next to the invitation.
const MAX_RELAY_CA_BYTES: usize = 32768;

/// Pasted invitations use a versioned, URL-safe envelope. The payload includes
/// the trust anchors; no unauthenticated discovery is needed before enrollment.
const INVITATION_PREFIX: &str = "karst-invite-v1:";
const MAX_INVITATION_BYTES: usize = 65536;

fn parse_invitation(invitation: &str) -> Result<Bundle, String> {
    let invitation = invitation.trim();
    if invitation.len() > MAX_INVITATION_BYTES {
        return Err("enrollment invitation is too large".to_owned());
    }
    let encoded = invitation.strip_prefix(INVITATION_PREFIX).ok_or(
        "unsupported enrollment invitation; request a new invitation from your administrator",
    )?;
    let decoded = zeroize::Zeroizing::new(
        Base64UrlUnpadded::decode_vec(encoded)
            .map_err(|_| "invalid enrollment invitation".to_owned())?,
    );
    // Never return JSON parser diagnostics: they may echo the credential.
    let bundle: Bundle =
        serde_json::from_slice(&decoded).map_err(|_| "invalid enrollment invitation".to_owned())?;
    validate_bundle(&bundle)?;
    Ok(bundle)
}

fn hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("invalid server pin".to_owned());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid server pin".to_owned()))
        .collect()
}

fn minimum_version() -> u32 {
    1
}

#[cfg(unix)]
fn load_bundle(bundle_path: &Path) -> Result<Bundle, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = fs::symlink_metadata(bundle_path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err(
            "enrollment bundle must be a regular file with mode 600; run chmod 600 on it"
                .to_owned(),
        );
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    fs::File::open(bundle_path)
        .map_err(|e| e.to_string())?
        .take(65537)
        .read_to_string(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() > 65536 {
        return Err("enrollment bundle is too large".to_owned());
    }
    // Parser errors can contain source lines with the bearer credential.
    let bundle: Bundle =
        toml::from_str(&raw).map_err(|_| "invalid enrollment bundle".to_owned())?;
    validate_bundle(&bundle)?;
    Ok(bundle)
}

fn validate_bundle(bundle: &Bundle) -> Result<(), String> {
    if !(bundle.server.starts_with("https://") || bundle.server.starts_with("http://"))
        || bundle.setup_key.is_empty()
    {
        return Err("bundle needs a control URL and an enrollment key".to_owned());
    }
    let suite = karst_control_client::suite::suite_for(bundle.control_minimum_version)
        .map_err(|e| e.to_string())?;
    suite
        .check_pins(
            &hex(&bundle.server_kem_pin)?,
            &hex(&bundle.server_verify_pin)?,
        )
        .map_err(|e| e.to_string())?;
    if let Some(pem) = &bundle.relay_ca {
        validate_relay_ca(pem)?;
    }
    Ok(())
}

/// At least one certificate, and nothing rustls would skip: a bundle that
/// parses to nothing is refused here, at enrollment, rather than as
/// `relay_tls::Error::NoUsableCa` on every relay dial afterwards.
fn validate_relay_ca(pem: &str) -> Result<(), String> {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer};
    const INVALID: &str = "invitation's relay certificate is not a PEM certificate";
    if pem.len() > MAX_RELAY_CA_BYTES {
        return Err("invitation's relay certificate is too large".to_owned());
    }
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| INVALID.to_owned())?;
    let mut roots = rustls::RootCertStore::empty();
    let (added, invalid) = roots.add_parsable_certificates(certs);
    if added == 0 || invalid != 0 {
        return Err(INVALID.to_owned());
    }
    Ok(())
}

/// Replaced, never merged: a new invitation without anchors removes a
/// previous deployment's, which nothing references any more.
fn store_relay_ca(path: &Path, pem: Option<&str>) -> Result<(), String> {
    match pem {
        Some(pem) => {
            crate::control::write_secret_bytes(path, pem.as_bytes()).map_err(|e| e.to_string())
        }
        None => match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
    }
}

#[cfg(unix)]
fn create_data_key(key_path: &Path) -> Result<(), String> {
    if fs::symlink_metadata(key_path).is_ok() {
        return Ok(());
    }
    let mut seed = zeroize::Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
    getrandom::fill(seed.as_mut()).map_err(|_| "OS randomness unavailable")?;
    let encoded = zeroize::Zeroizing::new(encode_hex(seed.as_ref()));
    publish_config(key_path, &encoded)
}

#[cfg(unix)]
fn publish_config(config_path: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    // hard_link publishes the complete file atomically and refuses an existing
    // destination, including a symlink created while enrollment was in flight.
    let sibling = config_path.with_file_name(format!(
        ".karst-enrollment-{}.tmp",
        encode_hex(&crate::random_seed())
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&sibling)
        .map_err(|e| e.to_string())?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::hard_link(&sibling, config_path))
        .map_err(|e| e.to_string());
    let _ = fs::remove_file(&sibling);
    result?;
    fs::File::open(config_path.parent().ok_or("configuration parent missing")?)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(unix)]
fn lock_state(state_dir: &Path) -> Result<fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(
            i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits())
                .map_err(|_| "invalid no-follow flag")?,
        )
        .open(state_dir.join("enrollment.lock"))
        .map_err(|e| e.to_string())?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "another enrollment is running for this state directory".to_owned())?;
    Ok(lock)
}

/// Enroll from a bundle obtained through the authenticated HTTPS portal or
/// delivered by the deployment administrator. Never overwrites a configured node.
///
/// # Errors
/// Returns invalid bundle, filesystem, credential and server-authentication errors.
#[cfg(unix)]
pub fn enroll(bundle_path: &Path, config_path: &Path, state_dir: &Path) -> Result<(), String> {
    enroll_bundle(load_bundle(bundle_path)?, config_path, state_dir)
}

/// Provision directly from a pasted administrator invitation without writing
/// its credential to a bundle file. Service startup is handled by setup.
///
/// # Errors
/// Returns invitation, filesystem, credential and server-authentication errors.
pub fn enroll_invitation(
    invitation: &str,
    config_path: &Path,
    state_dir: &Path,
) -> Result<(), String> {
    enroll_bundle(parse_invitation(invitation)?, config_path, state_dir)
}

/// As [`enroll_invitation`], but explicitly replaces an existing
/// `config_path` instead of refusing — the "explicitly remove it" half of
/// [`enroll_bundle`]'s own guard, for a caller (a UI's "Re-enroll…" action)
/// that means to do exactly that, not a script that might be running by
/// accident against a device someone forgot was already set up.
///
/// The invitation is validated *before* anything on disk is touched, and
/// everything replaced is moved aside rather than deleted outright: if
/// `enroll_bundle` fails past that point (control plane unreachable, wrong
/// pins, revoked setup key), the previous config and identity are restored
/// rather than left destroyed by a re-enrollment attempt that didn't pan out.
///
/// Re-enrollment registers this device afresh under the new invitation, so
/// it also sets aside the device identity — [`IDENTITY_FILES`]: the data key
/// the control plane matches the peer by, the control identity, its
/// enrollment receipt, the name assigned to it, and the netmap cache sealed
/// with it — and enrolls with freshly generated keys. Keeping the old
/// identity made re-enrollment depend on the control plane's opinion of a
/// peer the user cannot manage:
///
/// - An existing peer key is a *login*, never a registration: the server
///   ignores the invitation's setup key, so its name, groups and domain
///   were never applied.
/// - A peer whose login had expired (or whose owner was blocked) refused
///   that login outright — "peer login has expired, please log in once
///   more" — and only an administrator deleting the peer could fix it.
///   Found re-enrolling a macOS VM.
/// - With only the receipt kept, the client never presented the setup key
///   at all, so an administrator-deleted device stayed "node is not
///   registered" forever.
///
/// The previous registration is left on the control plane as an offline
/// peer for an administrator to remove; nothing on this device can.
///
/// # Errors
/// As [`enroll_invitation`], plus filesystem errors moving the existing
/// config and identity aside or restoring them.
pub fn re_enroll_invitation(
    invitation: &str,
    config_path: &Path,
    state_dir: &Path,
) -> Result<(), String> {
    re_enroll_bundle_as(
        parse_invitation(invitation)?,
        config_path,
        state_dir,
        Role::Device,
    )
}

/// [`re_enroll_invitation`] for either role: the config and
/// [`IDENTITY_FILES`] are set aside, and put back if enrollment fails.
fn re_enroll_bundle_as(
    bundle: Bundle,
    config_path: &Path,
    state_dir: &Path,
    role: Role,
) -> Result<(), String> {
    let mut replaced = vec![config_path.to_path_buf()];
    replaced.extend(IDENTITY_FILES.iter().map(|name| state_dir.join(name)));
    let aside = SetAside::new(&replaced)?;
    match enroll_bundle_as(bundle, config_path, state_dir, role) {
        Ok(()) => {
            aside.discard();
            Ok(())
        }
        Err(error) => {
            aside.restore();
            Err(error)
        }
    }
}

/// The state-directory files bound to this device's identity, which
/// [`re_enroll_invitation`] replaces. Names match what [`enroll_bundle`]
/// configures and what `control::Client` derives from `identity.key`.
const IDENTITY_FILES: [&str; 5] = [
    "node.key",
    "identity.key",
    "identity.key.enrolled",
    "identity.key.dns_name",
    "netmap.cache",
];

/// Files renamed to `<name>.re-enroll-bak`, to be put back or dropped.
struct SetAside(Vec<(PathBuf, PathBuf)>);

impl SetAside {
    /// Moves aside each path that exists. On a failure, restores those
    /// already moved before returning the error.
    fn new(paths: &[PathBuf]) -> Result<Self, String> {
        let mut moved = Self(Vec::new());
        for path in paths {
            if path.symlink_metadata().is_err() {
                continue;
            }
            let mut backup = path.clone().into_os_string();
            backup.push(".re-enroll-bak");
            let backup = PathBuf::from(backup);
            if let Err(error) = fs::rename(path, &backup) {
                moved.restore();
                return Err(error.to_string());
            }
            moved.0.push((path.clone(), backup));
        }
        Ok(moved)
    }

    /// Puts every file back, replacing whatever a failed attempt created.
    fn restore(self) {
        for (path, backup) in self.0.into_iter().rev() {
            let _ = fs::rename(backup, path);
        }
    }

    fn discard(self) {
        for (_, backup) in self.0 {
            let _ = fs::remove_file(backup);
        }
    }
}

fn enroll_bundle(bundle: Bundle, config_path: &Path, state_dir: &Path) -> Result<(), String> {
    enroll_bundle_as(bundle, config_path, state_dir, Role::Device)
}

/// What the node being enrolled is for, which decides the few configuration
/// defaults that differ between a person's device and unattended
/// infrastructure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// A desktop, laptop or server someone uses: mesh DNS on, wired into the
    /// host resolver, as before this distinction existed.
    Device,
    /// An aven container launched by an aven allocation (#592). Nothing on
    /// it resolves mesh names, and a container has no host resolver to wire
    /// into, so mesh DNS stays off rather than failing to integrate. It
    /// listens on both families (#624): an exit or subnet node must reach
    /// IPv6 peers too, and on Linux `[::]` carries IPv4 as well, falling back
    /// to IPv4 alone on a kernel without IPv6.
    Headless,
}

impl Role {
    /// Adds the configuration sections this role differs in.
    fn apply(self, config: &mut toml::Table) {
        if self == Self::Headless {
            if let Some(toml::Value::Table(node)) = config.get_mut("node") {
                node.insert("listen".into(), "[::]:51820".into());
            }
            let mut dns = toml::Table::new();
            dns.insert("enabled".into(), false.into());
            config.insert("dns".into(), dns.into());
        }
    }
}

/// The environment variable carrying a `karst-invite-v1:` invitation for an
/// unattended first boot -- how a container aven launched from the admin
/// console enrolls itself (#592), the karstd counterpart of
/// `karst-estavelle`'s `KARST_ENROLL_TOKEN`.
pub const INVITATION_ENV: &str = "KARST_INVITATION";
/// Overrides [`DEFAULT_STATE_DIR`] for [`enroll_from_env`].
pub const STATE_DIR_ENV: &str = "KARST_STATE_DIR";
/// Where [`enroll_from_env`] keeps keys and caches unless told otherwise --
/// the same directory the Linux packages and `karst setup` use.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/karst";

/// What [`enroll_from_env`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum EnvEnrollment {
    /// [`INVITATION_ENV`] is unset: an ordinary start.
    NotRequested,
    /// The configuration already exists and came from this same invitation
    /// -- a restarted container whose state survived. The invitation is
    /// single-use and already spent, so it is ignored rather than presented
    /// again.
    AlreadyEnrolled,
    /// This start enrolled the node and wrote its configuration.
    Enrolled,
    /// The configuration came from a different invitation: control re-keyed
    /// this aven (ADR-0073), so the old identity was replaced by one
    /// enrolled from the new invitation.
    Reenrolled,
}

/// Where [`enroll_from_env`] records the SHA-256 of the invitation the node
/// enrolled from, so a later start can tell a restart (same invitation)
/// from a re-key (a new one; ADR-0073). Not secret: the digest of a spent,
/// single-use credential.
const INVITATION_RECORD: &str = "invitation.sha256";

fn invitation_digest(invitation: &str) -> String {
    use sha2::{Digest as _, Sha256};
    encode_hex(&Sha256::digest(invitation.trim().as_bytes()))
}

/// Best effort: the node is enrolled either way. A missing record is
/// treated as "enrolled from the current invitation" on the next start.
fn record_invitation(state_dir: &Path, digest: &str) {
    let _ =
        crate::control::write_secret_bytes(&state_dir.join(INVITATION_RECORD), digest.as_bytes());
}

/// Enroll from [`INVITATION_ENV`] before the daemon loads `config_path`, so a
/// container image needs no setup script of its own. Does nothing when the
/// variable is unset or the node is already enrolled from that invitation.
///
/// A node enrolled from a *different* invitation re-enrolls (ADR-0073):
/// control re-keyed it after deleting its old peer, which can never log in
/// again. The old configuration and identity are put back if the new
/// enrollment fails. A node enrolled before the record existed is assumed
/// to be enrolled from the current invitation.
///
/// # Errors
/// As [`enroll_invitation`], or when the variable is not UTF-8.
pub fn enroll_from_env(config_path: &Path) -> Result<EnvEnrollment, String> {
    enroll_from(
        std::env::var_os(INVITATION_ENV),
        std::env::var_os(STATE_DIR_ENV),
        config_path,
    )
}

fn enroll_from(
    invitation: Option<std::ffi::OsString>,
    state_dir: Option<std::ffi::OsString>,
    config_path: &Path,
) -> Result<EnvEnrollment, String> {
    let Some(invitation) = invitation else {
        return Ok(EnvEnrollment::NotRequested);
    };
    let invitation = zeroize::Zeroizing::new(
        invitation
            .into_string()
            .map_err(|_| format!("{INVITATION_ENV} is not valid UTF-8"))?,
    );
    let state_dir = state_dir
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_STATE_DIR), PathBuf::from);
    let digest = invitation_digest(&invitation);
    if config_path.symlink_metadata().is_ok() {
        match fs::read_to_string(state_dir.join(INVITATION_RECORD)) {
            Ok(recorded) if recorded.trim() == digest => {
                return Ok(EnvEnrollment::AlreadyEnrolled);
            }
            Ok(_) => {
                re_enroll_bundle_as(
                    parse_invitation(&invitation)?,
                    config_path,
                    &state_dir,
                    Role::Headless,
                )?;
                record_invitation(&state_dir, &digest);
                return Ok(EnvEnrollment::Reenrolled);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                record_invitation(&state_dir, &digest);
                return Ok(EnvEnrollment::AlreadyEnrolled);
            }
            Err(e) => return Err(format!("cannot read {INVITATION_RECORD}: {e}")),
        }
    }
    enroll_bundle_as(
        parse_invitation(&invitation)?,
        config_path,
        &state_dir,
        Role::Headless,
    )?;
    record_invitation(&state_dir, &digest);
    Ok(EnvEnrollment::Enrolled)
}

fn enroll_bundle_as(
    bundle: Bundle,
    config_path: &Path,
    state_dir: &Path,
    role: Role,
) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    if !config_path.is_absolute() || !state_dir.is_absolute() {
        return Err("configuration and state paths must be absolute".to_owned());
    }
    if config_path.symlink_metadata().is_ok() {
        return Err("configuration already exists; use the existing daemon or explicitly remove it before re-enrollment".to_owned());
    }
    for dir in [
        state_dir,
        config_path
            .parent()
            .ok_or("configuration needs a parent directory")?,
    ] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() && meta.permissions().mode() & 0o022 == 0 => {},
            Ok(_) => return Err("configuration and state directories must be real directories, writable only by their owner".to_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(dir).map_err(|e| e.to_string())?;
            },
            Err(e) => return Err(e.to_string()),
        }
    }
    // An OS lock survives neither a crash nor process exit. Keep its inode:
    // unlinking the lock file would let a concurrent process lock a new inode.
    let _lock = lock_state(state_dir)?;
    let key_path = state_dir.join("node.key");
    create_data_key(&key_path)?;
    let mut node = toml::Table::new();
    node.insert("listen".into(), "0.0.0.0:51820".into());
    node.insert(
        "interface".into(),
        if cfg!(target_os = "macos") {
            "utun"
        } else {
            "karst0"
        }
        .into(),
    );
    node.insert(
        "private_key_file".into(),
        key_path.to_string_lossy().as_ref().into(),
    );
    let mut control = toml::Table::new();
    control.insert("server".into(), bundle.server.into());
    control.insert("server_kem_pin".into(), bundle.server_kem_pin.into());
    control.insert("server_verify_pin".into(), bundle.server_verify_pin.into());
    control.insert(
        "control_minimum_version".into(),
        i64::from(bundle.control_minimum_version).into(),
    );
    control.insert(
        "identity_key_file".into(),
        state_dir
            .join("identity.key")
            .to_string_lossy()
            .as_ref()
            .into(),
    );
    control.insert(
        "cache_file".into(),
        state_dir
            .join("netmap.cache")
            .to_string_lossy()
            .as_ref()
            .into(),
    );
    let relay_ca_path = state_dir.join(RELAY_CA_FILE);
    if bundle.relay_ca.is_some() {
        control.insert(
            "estavelle_ca_file".into(),
            relay_ca_path.to_string_lossy().as_ref().into(),
        );
    }
    let mut config = toml::Table::new();
    config.insert("node".into(), node.into());
    config.insert("control".into(), control.clone().into());
    role.apply(&mut config);
    let text = toml::to_string(&config).map_err(|_| "cannot serialize configuration")?;
    // A non-secret staging file allows use of the normal key/config validator.
    // It is never the service's config, so a failed attempt cannot start a tunnel.
    let staged = state_dir.join("enrollment.toml");
    crate::control::write_secret_bytes(&staged, text.as_bytes()).map_err(|e| e.to_string())?;
    let keys = crate::config::load_keys(&staged).map_err(|e| e.to_string())?;
    control.insert("setup_key".into(), bundle.setup_key.into());
    let section: ControlSection = toml::Value::Table(control)
        .try_into()
        .map_err(|_| "invalid control configuration")?;
    let mut client = Client::new(&section, state_dir, &keys).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(30), client.enroll())
            .await
            .map_err(|_| "enrollment timed out; retry with the same state directory".to_owned())?
            .map_err(|e| e.to_string())
    })?;
    // Only once the control plane accepted the device, so a failed
    // re-enrollment leaves the previous configuration's anchors in place.
    store_relay_ca(&relay_ca_path, bundle.relay_ca.as_deref())?;
    publish_config(config_path, &text)?;
    let _ = fs::remove_file(staged);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::scratch::Scratch;
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    #[test]
    fn environment_enrollment_only_runs_for_a_fresh_node() {
        let scratch = Scratch::new("env-enroll");
        let config = scratch.path().join("karstd.toml");
        let state = scratch.path().join("state");
        fs::create_dir_all(&state).unwrap();
        assert_eq!(
            enroll_from(None, Some(state.clone().into()), &config).unwrap(),
            EnvEnrollment::NotRequested
        );
        fs::write(&config, "").unwrap();
        // Enrolled before the record existed: assumed to be this invitation,
        // which is never parsed, and recorded from now on.
        assert_eq!(
            enroll_from(
                Some("not an invitation".into()),
                Some(state.clone().into()),
                &config
            )
            .unwrap(),
            EnvEnrollment::AlreadyEnrolled
        );
        assert_eq!(
            fs::read_to_string(state.join(INVITATION_RECORD)).unwrap(),
            invitation_digest("not an invitation")
        );
        // A restart with the same invitation is still an ordinary restart.
        assert_eq!(
            enroll_from(
                Some("not an invitation\n".into()),
                Some(state.into()),
                &config
            )
            .unwrap(),
            EnvEnrollment::AlreadyEnrolled
        );
    }

    /// ADR-0073: a node enrolled from one invitation and started with
    /// another re-enrolls, and a failed attempt leaves its previous
    /// configuration, identity and record exactly as they were, so the next
    /// start tries again.
    #[test]
    fn environment_enrollment_re_enrolls_from_a_new_invitation() {
        let scratch = Scratch::new("env-rekey");
        let config = scratch.path().join("karstd.toml");
        let state = scratch.path().join("state");
        fs::create_dir_all(&state).unwrap();
        publish_config(&config, "existing = true").unwrap();
        for name in IDENTITY_FILES {
            publish_config(&state.join(name), name).unwrap();
        }
        record_invitation(&state, &invitation_digest("the first invitation"));

        let error = enroll_from(
            Some(unreachable_server_invitation().into()),
            Some(state.clone().into()),
            &config,
        )
        .unwrap_err();
        assert!(!error.is_empty());
        assert_eq!(fs::read_to_string(&config).unwrap(), "existing = true");
        for name in IDENTITY_FILES {
            assert_eq!(fs::read_to_string(state.join(name)).unwrap(), name);
        }
        assert_eq!(
            fs::read_to_string(state.join(INVITATION_RECORD)).unwrap(),
            invitation_digest("the first invitation"),
            "the record changes only once the new enrollment succeeds"
        );
    }

    /// A new invitation that does not parse is refused without touching the
    /// enrolled node.
    #[test]
    fn environment_enrollment_keeps_the_node_on_an_invalid_new_invitation() {
        let scratch = Scratch::new("env-rekey-bad");
        let config = scratch.path().join("karstd.toml");
        let state = scratch.path().join("state");
        fs::create_dir_all(&state).unwrap();
        publish_config(&config, "existing = true").unwrap();
        record_invitation(&state, &invitation_digest("the first invitation"));
        assert!(enroll_from(
            Some("karst-invite-v2:e30".into()),
            Some(state.into()),
            &config
        )
        .is_err());
        assert_eq!(fs::read_to_string(&config).unwrap(), "existing = true");
    }

    #[test]
    fn a_headless_node_listens_on_both_families() {
        let node_with = |role: Role| {
            let mut node = toml::Table::new();
            node.insert("listen".into(), "0.0.0.0:51820".into());
            let mut config = toml::Table::new();
            config.insert("node".into(), node.into());
            role.apply(&mut config);
            config
                .get("node")
                .and_then(|node| node.get("listen"))
                .and_then(toml::Value::as_str)
                .unwrap()
                .to_owned()
        };
        assert_eq!(node_with(Role::Device), "0.0.0.0:51820");
        assert_eq!(node_with(Role::Headless), "[::]:51820");
    }

    #[test]
    fn a_headless_node_runs_without_mesh_dns() {
        let mut device = toml::Table::new();
        Role::Device.apply(&mut device);
        assert!(
            device.get("dns").is_none(),
            "a device keeps the DNS defaults"
        );
        let mut headless = toml::Table::new();
        Role::Headless.apply(&mut headless);
        let config: crate::config::DnsSection =
            headless.get("dns").cloned().unwrap().try_into().unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn environment_enrollment_never_echoes_the_invitation() {
        let scratch = Scratch::new("env-enroll-bad");
        let config = scratch.path().join("karstd.toml");
        let secret = "SECRET-DO-NOT-ECHO";
        let error = enroll_from(
            Some(format!("karst-invite-v2:{secret}").into()),
            Some(scratch.path().join("state").into()),
            &config,
        )
        .unwrap_err();
        assert!(!error.contains(secret), "{error}");
        assert!(!config.exists());
    }

    #[test]
    fn invitation_validation_never_echoes_credentials() {
        let secret = "SECRET-DO-NOT-ECHO";
        for raw in [
            format!("{{\"setup_key\":\"{secret}\" broken"),
            format!("{{\"setup_key\":\"{secret}\",\"server\":\"http://localhost\"}}"),
        ] {
            let invitation = format!(
                "{INVITATION_PREFIX}{}",
                Base64UrlUnpadded::encode_string(raw.as_bytes())
            );
            let error = parse_invitation(&invitation).err().unwrap();
            assert!(!error.contains(secret));
        }
        assert!(parse_invitation("karst-invite-v2:e30").is_err());
        assert!(parse_invitation(&"x".repeat(MAX_INVITATION_BYTES + 1)).is_err());
    }

    #[test]
    fn invitation_preserves_trust_and_requires_valid_pins() {
        let mut payload = serde_json::json!({
            "server": "https://control.example.test",
            "server_kem_pin": "01".repeat(1184),
            "server_verify_pin": "02".repeat(2592),
            "setup_key": "fixture",
            "control_minimum_version": 1
        });
        let encode = |value: &serde_json::Value| {
            format!(
                "{INVITATION_PREFIX}{}",
                Base64UrlUnpadded::encode_string(value.to_string().as_bytes())
            )
        };
        let parsed = parse_invitation(&format!("  {}\n", encode(&payload))).unwrap();
        assert_eq!(parsed.server, "https://control.example.test");
        assert_eq!(parsed.setup_key, "fixture");
        *payload.get_mut("server_kem_pin").unwrap() = "01".into();
        assert!(parse_invitation(&encode(&payload)).is_err());
    }

    #[test]
    fn invitation_relay_ca_must_be_a_usable_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()])
            .unwrap()
            .cert
            .pem();
        let with = |relay_ca: serde_json::Value| {
            let payload = serde_json::json!({
                "server": "https://control.example.test",
                "server_kem_pin": "01".repeat(1184),
                "server_verify_pin": "02".repeat(2592),
                "setup_key": "fixture",
                "relay_ca": relay_ca,
            });
            parse_invitation(&format!(
                "{INVITATION_PREFIX}{}",
                Base64UrlUnpadded::encode_string(payload.to_string().as_bytes())
            ))
        };
        assert_eq!(
            with(cert.clone().into()).unwrap().relay_ca,
            Some(cert.clone())
        );
        assert!(with(serde_json::Value::Null).unwrap().relay_ca.is_none());
        for bad in [
            String::new(),
            "not a certificate".to_owned(),
            "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n".to_owned(),
            format!("{cert}{}", "#".repeat(MAX_RELAY_CA_BYTES)),
        ] {
            assert!(with(bad.clone().into()).is_err(), "accepted {bad:?}");
        }
    }

    /// The anchors are written only after the control plane accepts the
    /// device, so a failed re-enrollment keeps the ones the restored config
    /// still names.
    #[test]
    fn failed_re_enroll_keeps_the_previous_relay_ca() {
        let dir = Scratch::new("re-enroll-relay-ca");
        let config_path = dir.join("config.toml");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        publish_config(&config_path, "existing = true").unwrap();
        let anchors = state_dir.join(RELAY_CA_FILE);
        publish_config(&anchors, "previous").unwrap();

        re_enroll_invitation(&unreachable_server_invitation(), &config_path, &state_dir)
            .unwrap_err();
        assert_eq!(fs::read_to_string(&anchors).unwrap(), "previous");
    }

    #[test]
    fn lock_excludes_concurrent_enrollment_and_is_released_on_exit() {
        let dir = Scratch::new("enrollment-lock");
        let first = lock_state(dir.path()).unwrap();
        assert!(lock_state(dir.path()).is_err());
        drop(first);
        assert!(lock_state(dir.path()).is_ok());
    }

    #[test]
    fn publishing_never_overwrites_a_file_or_follows_a_symlink() {
        let dir = Scratch::new("enrollment-publish");
        let path = dir.join("config");
        publish_config(&path, "original").unwrap();
        assert!(publish_config(&path, "replacement").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "original");
        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        assert!(publish_config(&link, "replacement").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn malformed_bundle_errors_do_not_disclose_credentials() {
        let dir = Scratch::new("enrollment-parser");
        let path = dir.join("bundle");
        publish_config(&path, "setup_key = \"SECRET\" broken").unwrap();
        let error = load_bundle(&path).err().unwrap();
        assert!(!error.contains("SECRET"));
    }

    /// A fresh `config_path` never existed to move aside, so `re_enroll_invitation`
    /// must behave exactly like `enroll_invitation` rather than looking for a
    /// backup that was never made.
    #[test]
    fn re_enroll_behaves_like_enroll_when_nothing_exists_yet() {
        let dir = Scratch::new("re-enroll-fresh");
        let config_path = dir.join("config.toml");
        let state_dir = dir.join("state");

        let invitation = unreachable_server_invitation();
        let error = re_enroll_invitation(&invitation, &config_path, &state_dir).unwrap_err();
        assert!(!error.contains("already exists"), "{error}");
        assert!(!config_path.exists());
        assert!(!dir.join("config.toml.re-enroll-bak").exists());
    }

    /// The receipt is set aside so a re-enrollment really re-registers, but
    /// a failed attempt must put it back: the device keeps working as the
    /// registered node it was.
    #[test]
    fn re_enroll_restores_the_enrollment_receipt_when_enrollment_fails() {
        let dir = Scratch::new("re-enroll-receipt");
        let config_path = dir.join("config.toml");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        publish_config(&config_path, "existing = true").unwrap();
        let receipt = state_dir.join("identity.key.enrolled");
        publish_config(&receipt, "receipt").unwrap();

        let invitation = unreachable_server_invitation();
        re_enroll_invitation(&invitation, &config_path, &state_dir).unwrap_err();
        assert_eq!(fs::read_to_string(&receipt).unwrap(), "receipt");
        assert!(!state_dir
            .join("identity.key.enrolled.re-enroll-bak")
            .exists());
    }

    /// Re-enrollment sets the device identity aside to register afresh, but
    /// a failed attempt must put back exactly the keys the restored config
    /// and the control plane still know this device by — not the fresh ones
    /// the attempt generated.
    #[test]
    fn re_enroll_restores_the_device_identity_when_enrollment_fails() {
        let dir = Scratch::new("re-enroll-identity");
        let config_path = dir.join("config.toml");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        publish_config(&config_path, "existing = true").unwrap();
        for name in IDENTITY_FILES {
            publish_config(&state_dir.join(name), name).unwrap();
        }

        re_enroll_invitation(&unreachable_server_invitation(), &config_path, &state_dir)
            .unwrap_err();
        for name in IDENTITY_FILES {
            assert_eq!(fs::read_to_string(state_dir.join(name)).unwrap(), name);
            assert!(!state_dir.join(format!("{name}.re-enroll-bak")).exists());
        }
    }

    /// The actual point of `re_enroll_invitation` over deleting and calling
    /// `enroll_invitation`: a re-enrollment attempt that fails past invitation
    /// parsing (here, an unreachable control plane) must not leave the device
    /// worse off than before the attempt — the working config a real device
    /// was actually running under comes back, not a hole where it used to be.
    #[test]
    fn re_enroll_restores_the_existing_config_when_enrollment_fails() {
        let dir = Scratch::new("re-enroll-restore");
        let config_path = dir.join("config.toml");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        publish_config(&config_path, "existing = true").unwrap();

        let invitation = unreachable_server_invitation();
        let error = re_enroll_invitation(&invitation, &config_path, &state_dir).unwrap_err();
        assert!(!error.is_empty());
        assert_eq!(
            fs::read_to_string(&config_path).unwrap(),
            "existing = true",
            "a failed re-enroll must restore the previous config"
        );
        assert!(
            !dir.join("config.toml.re-enroll-bak").exists(),
            "the backup must not be left behind once restored"
        );
    }

    /// A syntactically valid invitation naming a control-plane address
    /// nothing listens on, so `enroll_bundle`'s network round trip fails
    /// fast and deterministically without needing real network access.
    fn unreachable_server_invitation() -> String {
        let payload = serde_json::json!({
            "server": "https://127.0.0.1:1",
            "server_kem_pin": "01".repeat(1184),
            "server_verify_pin": "02".repeat(2592),
            "setup_key": "fixture",
            "control_minimum_version": 1,
        });
        format!(
            "{INVITATION_PREFIX}{}",
            Base64UrlUnpadded::encode_string(payload.to_string().as_bytes())
        )
    }
}
