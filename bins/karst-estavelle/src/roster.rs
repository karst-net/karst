// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The set of peers this relay will speak to — `spec/ponor-v1.md` §5.3.
//!
//! This file is the whole of admission control, and §5.3's claim rests on one
//! property of it: **`ClientAuth` carries no public key**, so the relay
//! verifies against a key it finds here or it does not verify at all. There is
//! deliberately no constructor, no flag and no fallback that admits a peer this
//! file has not been told about.
//!
//! # The format derives, it does not repeat
//!
//! An entry names an ML-DSA-87 public key and nothing else. The node id and
//! relay id are **computed** from it (§5.1, §5.2) rather than stored beside it,
//! so an entry whose id disagrees with its key is not a thing that can be
//! written. The alternative — carrying both — makes a silent mismatch a
//! two-character typo away, and the failure mode is a node that cannot connect
//! for reasons no log line explains.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use base64ct::{Base64, Encoding as _};
use karst_estavelle_proto::consts::{IDENTITY_PK_LEN, ID_LEN};
use karst_estavelle_proto::{AquiferId, EstavelleEntry, Roster, RosterEntry};
use serde::Deserialize;

use crate::hub::Id;
use crate::sign::{estavelle_id, node_id, Identity, SEED_LEN};

/// Errors loading a roster.
#[derive(Debug)]
pub enum Error {
    /// The file could not be read.
    Io(std::io::Error),
    /// The file is not valid TOML.
    Syntax(String),
    /// An entry's key is not a 2592-byte ML-DSA-87 public key.
    BadKey(String),
    /// Two entries derive the same identifier.
    Duplicate(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "roster: {e}"),
            Self::Syntax(m) | Self::BadKey(m) | Self::Duplicate(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Deserialize)]
struct File {
    #[serde(default)]
    client: Vec<ClientRow>,
    #[serde(default)]
    mesh: Vec<MeshRow>,
}

#[derive(Debug, Deserialize)]
struct ClientRow {
    /// Standard base64 of the 2592-byte ML-DSA-87 identity key.
    identity_pk: String,
    /// The aquifer this node belongs to. Forwarding is scoped by it (§5.4).
    aquifer: String,
    // Malformed billing metadata must not prevent admission. It is retained
    // only when both fields pass validation; otherwise usage is unresolved.
    usage_deployment: Option<toml::Value>,
    usage_mapping: Option<toml::Value>,
    /// Which account this node's audited usage belongs to (ADR-0082). As
    /// with billing metadata, a malformed one must not prevent admission.
    audit_mapping: Option<toml::Value>,
}

/// Immutable reference to control-plane attribution evidence (ADR-0050).
/// This is not authorization to upload managed usage.
#[derive(Clone, PartialEq, Eq)]
pub struct UsageMapping {
    pub deployment: String,
    pub version: String,
    pub aquifer: String,
}

impl std::fmt::Debug for UsageMapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageMapping").finish_non_exhaustive()
    }
}

impl UsageMapping {
    fn from_row(row: &ClientRow) -> Option<Self> {
        let deployment = row.usage_deployment.as_ref()?.as_str()?;
        let version = row.usage_mapping.as_ref()?.as_str()?;
        if deployment.is_empty()
            || deployment.len() > 128
            || deployment.trim() != deployment
            || deployment.chars().any(char::is_control)
            || !is_mapping_version(version)
        {
            return None;
        }
        Some(Self {
            deployment: deployment.to_owned(),
            version: version.to_owned(),
            aquifer: row.aquifer.clone(),
        })
    }
}

fn is_mapping_version(version: &str) -> bool {
    version.len() == 64
        && version
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Deserialize)]
struct MeshRow {
    identity_pk: String,
    /// Where to reach this relay, if this relay should dial it.
    ///
    /// **Configure the whole mesh list on every relay, addresses included.**
    /// `mesh::Dialer` decides which side dials — the lower id — so a symmetric
    /// file works everywhere and an asymmetric one is a configuration puzzle
    /// with a silent failure mode: the pair simply never meshes.
    ///
    /// Optional, because a relay behind a load balancer may be dial-in only.
    /// A peer with no address is still admitted when it dials in; it is only
    /// never dialed.
    #[serde(default)]
    dial: Option<String>,
    /// The name its certificate is issued for, when that differs from `dial`.
    #[serde(default)]
    name: Option<String>,
    /// Which region this peer serves — §8. Must match this relay's own.
    #[serde(default = "default_region")]
    region: String,
    /// Dial this peer over QUIC rather than TCP+TLS — ADR-0020. Off by
    /// default: a mesh peer not yet running a QUIC listener must not be
    /// dialed as though it were.
    #[serde(default)]
    quic: bool,
}

fn default_region() -> String {
    "default".to_owned()
}

/// A roster loaded from a file.
///
/// The decoy key is generated when the roster is built and is never written
/// anywhere. See [`Roster::decoy_key`] and §10.1: without it, an unknown id is
/// rejected by a map lookup while a known one with a bad signature costs a full
/// ML-DSA verification, and the difference is a membership oracle any
/// unauthenticated caller can read at one connection per guess.
pub struct FileRoster {
    clients: HashMap<Id, RosterEntry>,
    usage: HashMap<Id, UsageMapping>,
    audit: HashMap<Id, String>,
    mesh: HashMap<Id, EstavelleEntry>,
    /// Which region each mesh peer serves — §8.
    ///
    /// Separate from `dial` because a dial-in-only peer has no address and
    /// still has a region: the boundary has to hold on the side that *accepts*
    /// a connection as well as the side that opens one, or an operator who put
    /// a foreign relay in the list simply gets meshed by it instead.
    region: HashMap<Id, String>,
    /// Mesh peers with an address, for `mesh::Dialer`.
    ///
    /// Held here rather than on `EstavelleEntry`, which is a `karst-estavelle-proto`
    /// type describing *admission*. Where to dial a relay is a deployment fact
    /// and has no place in the protocol crate — a second implementation of
    /// Ponor needs the identity key and nothing about our topology.
    dial: Vec<crate::mesh::Peer>,
    decoy: Vec<u8>,
}

/// A roster file watched by the relay's reload loop.
///
/// The source intentionally treats an atomically replaced file with identical
/// content as a refresh. Revocation safety depends on the distribution agent
/// proving that it is still alive, not merely on whether membership changed.
#[derive(Debug)]
pub struct Source {
    path: PathBuf,
    fingerprint: Fingerprint,
    last_valid: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Fingerprint {
    contents: Vec<u8>,
    modified: Option<SystemTime>,
}

/// A roster must be renewed within this interval or the relay fails closed.
pub const MAX_AGE: Duration = Duration::from_secs(90);

impl Source {
    /// Load the first roster and start its freshness lease.
    ///
    /// # Errors
    ///
    /// Returns an error when the roster cannot be read, is not UTF-8, or does
    /// not satisfy the roster format and validation rules.
    pub fn open(path: &Path) -> Result<(Self, FileRoster), Error> {
        let (roster, fingerprint) = load_with_fingerprint(path)?;
        Ok((
            Self {
                path: path.to_owned(),
                fingerprint,
                last_valid: Instant::now(),
            },
            roster,
        ))
    }

    /// Parse a replacement only when the file changed.
    ///
    /// A syntax or I/O failure leaves the last valid roster and its lease
    /// untouched. The caller therefore continues safely for at most
    /// [`MAX_AGE`], then replaces admission with an empty roster.
    ///
    /// # Errors
    ///
    /// Returns an error when the current roster file cannot be read, is not
    /// UTF-8, or does not satisfy the roster format and validation rules.
    pub fn reload(&mut self) -> Result<Option<FileRoster>, Error> {
        // Compare before parsing. Parsing is not cheap: every parse mints a
        // fresh ML-DSA-87 decoy key (`fresh_decoy`), and this runs on every
        // poll. An unchanged file is the common case, and its fingerprint
        // already matched a successful parse, so parsing it again could only
        // produce the same roster (#737).
        let fingerprint = read_fingerprint(&self.path)?;
        if fingerprint == self.fingerprint {
            return Ok(None);
        }
        let roster = parse_fingerprinted(&fingerprint)?;
        self.fingerprint = fingerprint;
        self.last_valid = Instant::now();
        Ok(Some(roster))
    }

    /// Whether the last successfully parsed roster is too old to trust.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.expired_after(MAX_AGE)
    }

    /// Internal timing seam for the reload loop's real-socket regression.
    pub(crate) fn expired_after(&self, max_age: Duration) -> bool {
        self.last_valid.elapsed() >= max_age
    }
}

impl std::fmt::Debug for FileRoster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Counts, not contents: a roster is a membership list and dumping it
        // into a log is the disclosure §5.3 exists to control.
        f.debug_struct("FileRoster")
            .field("clients", &self.clients.len())
            .field("mesh_peers", &self.mesh.len())
            .finish_non_exhaustive()
    }
}

impl FileRoster {
    /// The mesh peers this roster gives an address for.
    ///
    /// Every relay in a region should carry the whole list; `mesh::Dialer`
    /// decides which side actually dials, so the same file works everywhere.
    #[must_use]
    pub fn mesh_dial_list(&self) -> Vec<crate::mesh::Peer> {
        self.dial.clone()
    }

    /// The region a mesh peer serves, if it is in the roster at all.
    #[must_use]
    pub fn mesh_region(&self, id: &Id) -> Option<&str> {
        self.region.get(id).map(String::as_str)
    }

    /// An empty roster, which admits nobody.
    ///
    /// Stated as a test rather than a convenience: an absent configuration
    /// must never read as permissive, and this is the shape that says so.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            clients: HashMap::new(),
            usage: HashMap::new(),
            audit: HashMap::new(),
            mesh: HashMap::new(),
            dial: Vec::new(),
            region: HashMap::new(),
            decoy: fresh_decoy(),
        }
    }

    /// Parse a roster from TOML.
    ///
    /// # Errors
    /// [`Error::Syntax`] for malformed TOML, [`Error::BadKey`] for a key that
    /// is not a 2592-byte ML-DSA-87 public key, [`Error::Duplicate`] for two
    /// entries deriving the same identifier.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let file: File = toml::from_str(text).map_err(|e| Error::Syntax(format!("roster: {e}")))?;

        let mut clients = HashMap::new();
        let mut usage = HashMap::new();
        let mut audit = HashMap::new();
        for (n, row) in file.client.iter().enumerate() {
            let pk = decode_key(&row.identity_pk, "client", n)?;
            let id = node_id(&pk);
            if let Some(mapping) = UsageMapping::from_row(row) {
                usage.insert(id, mapping);
            }
            if let Some(version) = row.audit_mapping.as_ref().and_then(toml::Value::as_str) {
                if is_mapping_version(version) {
                    audit.insert(id, version.to_owned());
                }
            }
            if clients
                .insert(
                    id,
                    RosterEntry {
                        identity_pk: pk,
                        aquifer: AquiferId(row.aquifer.clone()),
                    },
                )
                .is_some()
            {
                return Err(Error::Duplicate(format!(
                    "roster: client #{n} repeats an identity already listed"
                )));
            }
        }

        let mut mesh = HashMap::new();
        let mut dial = Vec::new();
        let mut region = HashMap::new();
        for (n, row) in file.mesh.iter().enumerate() {
            let pk = decode_key(&row.identity_pk, "mesh", n)?;
            let id = estavelle_id(&pk);
            if let Some(addr) = &row.dial {
                dial.push(crate::mesh::Peer {
                    id,
                    addr: addr.clone(),
                    name: row.name.clone(),
                    region: row.region.clone(),
                    quic: row.quic,
                });
            }
            region.insert(id, row.region.clone());
            if mesh
                .insert(id, EstavelleEntry { identity_pk: pk })
                .is_some()
            {
                return Err(Error::Duplicate(format!(
                    "roster: mesh peer #{n} repeats an identity already listed"
                )));
            }
        }

        Ok(Self {
            usage,
            audit,
            clients,
            mesh,
            dial,
            region,
            decoy: fresh_decoy(),
        })
    }

    /// Load a roster from disk.
    ///
    /// # Errors
    /// [`Error::Io`] if the file cannot be read, plus everything
    /// [`Self::parse`] returns.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(Error::Io)?;
        Self::parse(&text)
    }

    /// Admitted nodes.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Capture before queueing; a later roster reload must not reattribute a
    /// delivery. None means unresolved attribution, never zero billable bytes.
    #[must_use]
    pub fn usage_mapping(&self, id: &Id) -> Option<UsageMapping> {
        self.usage.get(id).cloned()
    }

    /// The account reference to report this node's usage under, provided it
    /// is still in `aquifer`: a node that moved must not have usage from
    /// before the move reported as its new account's.
    #[must_use]
    pub fn audit_mapping(&self, id: &Id, aquifer: &AquiferId) -> Option<&str> {
        self.clients
            .get(id)
            .filter(|entry| entry.aquifer == *aquifer)?;
        self.audit.get(id).map(String::as_str)
    }

    /// Configured mesh peers.
    #[must_use]
    pub fn mesh_count(&self) -> usize {
        self.mesh.len()
    }

    /// The distinct aquifers this roster admits, sorted.
    ///
    /// For checking a roster against the implementation that wrote it —
    /// `tests/roster_vector.rs` — where the aquifer is the field whose loss is
    /// silent: §5.4 scopes forwarding by it, so an empty one turns a relay into
    /// a message bus between any two keys it has heard of. Counts and names
    /// only; the identity keys stay where they are.
    #[must_use]
    pub fn aquifers(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .clients
            .values()
            .map(|entry| entry.aquifer.0.clone())
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

fn load_with_fingerprint(path: &Path) -> Result<(FileRoster, Fingerprint), Error> {
    let fingerprint = read_fingerprint(path)?;
    let roster = parse_fingerprinted(&fingerprint)?;
    Ok((roster, fingerprint))
}

fn read_fingerprint(path: &Path) -> Result<Fingerprint, Error> {
    let contents = std::fs::read(path).map_err(Error::Io)?;
    let modified = std::fs::metadata(path).ok().and_then(|m| m.modified().ok());
    Ok(Fingerprint { contents, modified })
}

fn parse_fingerprinted(fingerprint: &Fingerprint) -> Result<FileRoster, Error> {
    let text = std::str::from_utf8(&fingerprint.contents)
        .map_err(|e| Error::Syntax(format!("roster: file is not UTF-8: {e}")))?;
    FileRoster::parse(text)
}

impl Roster for FileRoster {
    fn client(&self, id: &[u8; ID_LEN]) -> Option<RosterEntry> {
        self.clients.get(id).cloned()
    }

    fn mesh_peer(&self, id: &[u8; ID_LEN]) -> Option<EstavelleEntry> {
        self.mesh.get(id).cloned()
    }

    fn decoy_key(&self) -> &[u8] {
        &self.decoy
    }
}

/// A syntactically valid ML-DSA-87 public key whose private half is discarded
/// the moment it is generated.
fn fresh_decoy() -> Vec<u8> {
    let mut seed = [0u8; SEED_LEN];
    // A failure here would leave a *constant* decoy, which still costs the
    // right amount of work — the decoy is a timing counterweight, not a
    // secret — so this does not need to be fallible to the caller.
    let _ = getrandom::fill(&mut seed);
    Identity::from_seed(&seed).public_key().to_vec()
}

fn decode_key(text: &str, kind: &str, n: usize) -> Result<Vec<u8>, Error> {
    let raw = Base64::decode_vec(text.trim())
        .map_err(|_| Error::BadKey(format!("roster: {kind} #{n}: identity_pk is not base64")))?;
    if raw.len() != IDENTITY_PK_LEN {
        return Err(Error::BadKey(format!(
            "roster: {kind} #{n}: identity_pk is {} bytes, expected {IDENTITY_PK_LEN}",
            raw.len()
        )));
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {

    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    fn key(seed: u8) -> String {
        Base64::encode_string(Identity::from_seed(&[seed; SEED_LEN]).public_key())
    }

    fn pk(seed: u8) -> Vec<u8> {
        Identity::from_seed(&[seed; SEED_LEN]).public_key().to_vec()
    }

    /// A mesh row's address is optional, and a row without one is still
    /// admitted — it is only never dialed.
    ///
    /// Deliberate: a relay behind a load balancer may be dial-in only, and
    /// refusing to admit one nobody can dial would make the common cloud
    /// deployment unconfigurable.
    #[test]
    fn a_mesh_row_may_omit_its_address_and_is_still_admitted() {
        let r = FileRoster::parse(&format!(
            "[[mesh]]\nidentity_pk = \"{}\"\n\n\
             [[mesh]]\nidentity_pk = \"{}\"\ndial = \"r2.test:8443\"\n",
            key(1),
            key(2)
        ))
        .expect("parses");

        assert_eq!(r.mesh_count(), 2, "both are admissible");
        let dial = r.mesh_dial_list();
        assert_eq!(dial.len(), 1, "only the row with an address is dialed");
        let first = dial.first().expect("one dialable peer");
        assert_eq!(first.addr, "r2.test:8443");
        assert_eq!(first.id, estavelle_id(&pk(2)));
    }

    #[test]
    fn a_mesh_peer_dials_over_tcp_unless_quic_is_set() {
        let r = FileRoster::parse(&format!(
            "[[mesh]]\nidentity_pk = \"{}\"\ndial = \"r1.test:8443\"\n\n\
             [[mesh]]\nidentity_pk = \"{}\"\ndial = \"r2.test:8443\"\nquic = true\n",
            key(1),
            key(2)
        ))
        .expect("parses");
        let dial = r.mesh_dial_list();
        let tcp = dial.iter().find(|p| p.addr == "r1.test:8443").expect("r1");
        let quic = dial.iter().find(|p| p.addr == "r2.test:8443").expect("r2");
        assert!(!tcp.quic, "quic defaults to off");
        assert!(quic.quic);
    }

    #[test]
    fn an_empty_roster_admits_nobody() {
        let r = FileRoster::empty();
        assert!(r.client(&node_id(&pk(1))).is_none());
        assert!(r.mesh_peer(&estavelle_id(&pk(1))).is_none());
        // And it still has a decoy, so a miss costs the same as a hit.
        assert_eq!(r.decoy_key().len(), IDENTITY_PK_LEN);
    }

    #[test]
    fn usage_references_are_optional_and_captured_independently_of_reload() {
        let base = format!(
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"acme\"\n",
            key(1)
        );
        let version = "a".repeat(64);
        let roster = FileRoster::parse(&format!(
            "{base}usage_deployment = \"deployment\"\nusage_mapping = \"{version}\"\n"
        ))
        .expect("valid metadata");
        let captured = roster.usage_mapping(&node_id(&pk(1))).expect("mapping");
        let replacement = FileRoster::parse(&base).expect("unconfigured roster");
        assert!(replacement.usage_mapping(&node_id(&pk(1))).is_none());
        assert_eq!(captured.version, version);
        assert_eq!(captured.deployment, "deployment");
        assert_eq!(captured.aquifer, "acme");
    }

    #[test]
    fn malformed_usage_metadata_preserves_admission_but_not_attribution() {
        for fields in [
            "usage_deployment = 42\nusage_mapping = false\n".to_owned(),
            "usage_deployment = \"deployment\"\n".to_owned(),
            "usage_deployment = \"deployment\"\nusage_mapping = \"bad\"\n".to_owned(),
            format!(
                "usage_deployment = \" \"\nusage_mapping = \"{}\"\n",
                "a".repeat(64)
            ),
        ] {
            let roster = FileRoster::parse(&format!(
                "[[client]]\nidentity_pk = \"{}\"\naquifer = \"acme\"\n{fields}",
                key(1)
            ))
            .expect("billing metadata must not reject admission");
            assert!(roster.client(&node_id(&pk(1))).is_some());
            assert!(roster.usage_mapping(&node_id(&pk(1))).is_none());
        }
    }

    #[test]
    fn an_absent_file_section_admits_nobody() {
        // The empty-means-permissive trap, in its most likely form: a roster
        // with a mesh section and no clients.
        let r = FileRoster::parse(&format!("[[mesh]]\nidentity_pk = \"{}\"\n", key(9)))
            .expect("parses");
        assert_eq!(r.client_count(), 0);
        assert_eq!(r.mesh_count(), 1);
        assert!(r.client(&node_id(&pk(1))).is_none());
    }

    #[test]
    fn a_listed_client_is_found_by_its_derived_id() {
        let r = FileRoster::parse(&format!(
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"acme\"\n",
            key(1)
        ))
        .expect("parses");

        let entry = r.client(&node_id(&pk(1))).expect("admitted");
        assert_eq!(entry.identity_pk, pk(1));
        assert_eq!(entry.aquifer, AquiferId("acme".to_owned()));
    }

    #[test]
    fn a_client_is_not_a_mesh_peer() {
        // §8's role separation. The ids are hashed under different labels, so
        // a client's id is not findable in the mesh directory even when the
        // same key appears in both sections.
        let r = FileRoster::parse(&format!(
            "[[client]]\nidentity_pk = \"{k}\"\naquifer = \"acme\"\n\n[[mesh]]\nidentity_pk = \"{k}\"\n",
            k = key(1)
        ))
        .expect("parses");

        assert!(r.client(&node_id(&pk(1))).is_some());
        assert!(r.mesh_peer(&node_id(&pk(1))).is_none());
        assert!(r.mesh_peer(&estavelle_id(&pk(1))).is_some());
        assert!(r.client(&estavelle_id(&pk(1))).is_none());
    }

    #[test]
    fn aquifers_are_carried_through() {
        let r = FileRoster::parse(&format!(
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"a\"\n\n[[client]]\nidentity_pk = \"{}\"\naquifer = \"b\"\n",
            key(1),
            key(2)
        ))
        .expect("parses");
        assert_eq!(
            r.client(&node_id(&pk(1))).expect("a").aquifer,
            AquiferId("a".to_owned())
        );
        assert_eq!(
            r.client(&node_id(&pk(2))).expect("b").aquifer,
            AquiferId("b".to_owned())
        );
    }

    #[test]
    fn a_repeated_identity_is_an_error() {
        // Silently keeping the last would make an aquifer reassignment depend
        // on file order.
        let err = FileRoster::parse(&format!(
            "[[client]]\nidentity_pk = \"{k}\"\naquifer = \"a\"\n\n[[client]]\nidentity_pk = \"{k}\"\naquifer = \"b\"\n",
            k = key(1)
        ))
        .expect_err("duplicate");
        assert!(matches!(err, Error::Duplicate(_)), "{err:?}");
    }

    #[test]
    fn a_key_of_the_wrong_length_is_refused_at_load() {
        // Better here than as a verification failure per connection, which
        // looks identical to a wrong key and is untraceable to the file.
        let err = FileRoster::parse(&format!(
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"a\"\n",
            Base64::encode_string(&[0u8; 100])
        ))
        .expect_err("short key");
        assert!(matches!(err, Error::BadKey(_)), "{err:?}");
    }

    #[test]
    fn a_key_that_is_not_base64_is_refused_at_load() {
        let err = FileRoster::parse(
            "[[client]]\nidentity_pk = \"not base64 at all!!\"\naquifer = \"a\"\n",
        )
        .expect_err("bad base64");
        assert!(matches!(err, Error::BadKey(_)), "{err:?}");
    }

    #[test]
    fn malformed_toml_is_an_error_not_an_empty_roster() {
        // The dangerous failure would be the opposite of the usual one: a
        // roster that parses to nothing admits nobody and looks like an
        // outage, which is survivable. A roster that *silently* parses to
        // nothing is the same outage with no explanation.
        let err = FileRoster::parse("[[client]\nnope").expect_err("syntax");
        assert!(matches!(err, Error::Syntax(_)), "{err:?}");
    }

    #[test]
    fn two_rosters_have_different_decoys() {
        // Generated per load and never written. A constant would still cost
        // the right work, but a per-process value costs nothing extra and
        // leaves nothing to recognize across relays.
        let a = FileRoster::empty();
        let b = FileRoster::empty();
        assert_ne!(a.decoy_key(), b.decoy_key());
    }

    #[test]
    fn the_decoy_is_a_well_formed_key_that_verifies_nothing() {
        // It has to be well-formed or the verification it exists to force
        // would fail early and give the timing back.
        use karst_estavelle_proto::Verifier as _;
        let r = FileRoster::empty();
        assert_eq!(r.decoy_key().len(), IDENTITY_PK_LEN);

        let real = Identity::from_seed(&[5; SEED_LEN]);
        let msg = [1u8; 64];
        let sig = karst_estavelle_proto::Signer::sign(&real, &msg).expect("signing");
        assert!(!crate::sign::PonorVerifier.verify(r.decoy_key(), &msg, &sig));
    }

    #[test]
    fn a_roster_does_not_print_its_contents() {
        let r = FileRoster::parse(&format!(
            "[[client]]\nidentity_pk = \"{}\"\naquifer = \"secret-aquifer\"\n",
            key(1)
        ))
        .expect("parses");
        let rendered = format!("{r:?}");
        assert!(!rendered.contains("secret-aquifer"), "{rendered}");
        assert!(!rendered.contains(&key(1)[..32]), "{rendered}");
        assert!(rendered.contains("clients: 1"), "{rendered}");
    }

    #[test]
    fn a_changed_roster_reloads_without_restarting_the_relay() {
        let dir = std::env::temp_dir().join(format!("karst-roster-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("roster.toml");
        std::fs::write(
            &path,
            format!(
                "[[client]]\nidentity_pk = \"{}\"\naquifer = \"a\"\n",
                key(1)
            ),
        )
        .expect("write first roster");
        let (mut source, first) = Source::open(&path).expect("open");
        assert_eq!(first.client_count(), 1);

        std::fs::write(
            &path,
            format!(
                "[[client]]\nidentity_pk = \"{}\"\naquifer = \"a\"\n\n[[client]]\nidentity_pk = \"{}\"\naquifer = \"a\"\n",
                key(1),
                key(2)
            ),
        )
        .expect("replace roster");
        let second = source.reload().expect("reload").expect("changed");
        assert_eq!(second.client_count(), 2);
        assert!(source.reload().expect("unchanged").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_malformed_audit_mapping_is_ignored_and_never_refuses_the_node() {
        for (value, valid) in [
            (format!("\"{}\"", "a0".repeat(32)), true),
            (format!("\"{}\"", "A0".repeat(32)), false),
            ("\"short\"".to_owned(), false),
            ("7".to_owned(), false),
        ] {
            let pk = vec![1u8; IDENTITY_PK_LEN];
            let text = format!(
                "[[client]]\nidentity_pk = \"{}\"\naquifer = \"t\"\naudit_mapping = {value}\n",
                Base64::encode_string(&pk)
            );
            let roster = FileRoster::parse(&text).expect("still admits");
            let id = node_id(&pk);
            assert!(roster.client(&id).is_some());
            let found = roster.audit_mapping(&id, &AquiferId("t".to_owned()));
            assert_eq!(found.is_some(), valid, "{value}");
            assert_eq!(roster.audit_mapping(&id, &AquiferId("u".to_owned())), None);
        }
    }
}
