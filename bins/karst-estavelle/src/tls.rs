// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! TLS for the relay listener — `spec/ponor-v1.md` §4.1.
//!
//! Two things this module is responsible for, and one it deliberately is not.
//!
//! It **enforces the post-quantum key exchange**. §4.1 makes
//! `X25519MLKEM768` a MUST-offer because a relay is where a whole network's
//! metadata converges, which makes recording that hop the cheapest possible
//! harvest-now-decrypt-later target. [`provider`] checks the negotiated
//! provider actually offers it and refuses to start otherwise, so a
//! feature-flag change cannot quietly turn a post-quantum relay into a
//! classical one.
//!
//! It **loads the certificate**, which is required and validated because it is
//! what makes the connection behave like HTTPS.
//!
//! It does **not** establish the relay's identity. §4.2: that is an ML-DSA-87
//! signature over a key from the relay registry, and a client MUST NOT treat
//! certificate validation as authentication of the relay. The certificate here
//! could be self-signed and the protocol would be no weaker.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// The key exchange §4.1 requires.
const REQUIRED_GROUP: rustls::NamedGroup = rustls::NamedGroup::X25519MLKEM768;

/// Errors setting up TLS.
#[derive(Debug)]
pub enum Error {
    /// A certificate or key file could not be read.
    Io(std::io::Error),
    /// A PEM file held no certificate, or no private key.
    Pem(String),
    /// The build does not offer the post-quantum key exchange.
    NoPostQuantum,
    /// `rustls` refused the certificate and key.
    Rustls(rustls::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "tls: {e}"),
            Self::Pem(m) => f.write_str(m),
            Self::NoPostQuantum => f.write_str(
                "tls: this build does not offer X25519MLKEM768, which \
                 spec/ponor-v1.md §4.1 requires. Rebuild with the aws-lc-rs \
                 provider and the prefer-post-quantum feature.",
            ),
            Self::Rustls(e) => write!(f, "tls: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// The crypto provider, checked to offer the hybrid group.
///
/// # Errors
/// [`Error::NoPostQuantum`] if `X25519MLKEM768` is absent. This is a startup
/// assertion rather than a comment: the group is supplied by a Cargo feature,
/// and a feature is exactly the kind of thing that gets changed by somebody
/// solving an unrelated build problem.
pub fn provider() -> Result<Arc<CryptoProvider>, Error> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == REQUIRED_GROUP)
    {
        return Err(Error::NoPostQuantum);
    }
    Ok(Arc::new(provider))
}

/// Whether the hybrid group is *preferred* rather than merely available.
///
/// Offered-but-last is a real configuration and a weak one: the client picks,
/// and a client that prefers speed gets a classical exchange from a relay that
/// believed it was post-quantum. Reported at startup rather than enforced,
/// because ordering is rustls's to choose and a future release reordering it
/// should be visible rather than fatal.
#[must_use]
pub fn post_quantum_is_preferred(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .first()
        .is_some_and(|g| g.name() == REQUIRED_GROUP)
}

/// Build the listener's TLS configuration.
///
/// # Errors
/// [`Error::Io`] if a file cannot be read, [`Error::Pem`] if it holds no
/// certificate or key, [`Error::Rustls`] if the pair is not usable.
pub fn server_config(cert: &Path, key: &Path) -> Result<Arc<ServerConfig>, Error> {
    let provider = provider()?;

    // A file that does not exist and a file with no certificate in it are
    // different problems with different fixes, so they get different errors —
    // `pem_file_iter` collapses both into one variant, hence the explicit
    // existence check first.
    if !cert.exists() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{} not found", cert.display()),
        )));
    }
    if !key.exists() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{} not found", key.display()),
        )));
    }

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| Error::Pem(format!("tls: {}: {e}", cert.display())))?
        .collect::<Result<_, _>>()
        .map_err(|e| Error::Pem(format!("tls: {}: {e}", cert.display())))?;
    if chain.is_empty() {
        return Err(Error::Pem(format!(
            "tls: {} contains no certificate",
            cert.display()
        )));
    }

    let private = PrivateKeyDer::from_pem_file(key).map_err(|e| {
        Error::Pem(format!(
            "tls: {} contains no private key: {e}",
            key.display()
        ))
    })?;

    let config = ServerConfig::builder_with_provider(provider)
        // TLS 1.3 only. §4.1 is about the key exchange, and 1.2 cannot express
        // the hybrid group at all — leaving it enabled would be leaving the
        // requirement negotiable.
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Rustls)?
        // The relay does not authenticate clients with certificates. It
        // authenticates them with §5.3's roster, after the upgrade, which is
        // the only mechanism that can express "this node, in this aquifer".
        .with_no_client_auth()
        .with_single_cert(chain, private)
        .map_err(Error::Rustls)?;

    Ok(Arc::new(config))
}

/// A client configuration for dialing a mesh peer — §8.
///
/// **The certificate is not what authenticates the peer, and §4.2 says why.** A
/// relay proves itself with an ML-DSA-87 signature over its registry key;
/// `WebPKI` is classical, a certificate is no evidence of identity behind a
/// shared load balancer, and the realiztic self-hoster has an internal CA or a
/// self-signed certificate. The same argument holds relay-to-relay: the mesh
/// handshake verifies `sig_relay` against the roster's `identity_pk`, and that
/// is the security property. TLS here is confidentiality and integrity for the
/// hop.
///
/// **The trust anchor is therefore required and explicit, and there are no
/// system roots.** Not pulling in a `WebPKI` bundle is deliberate twice over: it
/// is a dependency this crate does not otherwise need, and a mesh that fell
/// back to public roots would quietly accept any certificate a public CA had
/// issued for that name — which is precisely the trust §4.2 declines to place
/// in certificates. An operator running a self-signed relay points `ca` at that
/// certificate.
///
/// **The hybrid group is the only one offered**, through
/// `hybrid_required_provider`. §4.1 says a client MUST refuse a connection
/// that negotiates a classical-only group, and this is the client end of the
/// mesh dial: a peer that answers only with a classical group is refused at
/// the handshake rather than carried on a weaker exchange. The QUIC dial
/// clones this configuration, so it inherits the same group list.
///
/// # Errors
/// [`Error::Io`] if the file is missing, [`Error::Pem`] if it holds no
/// certificate, [`Error::Rustls`] if the configuration is not usable.
pub fn client_config(ca: &Path) -> Result<Arc<ClientConfig>, Error> {
    let provider = hybrid_required_provider()?;
    if !ca.exists() {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{} not found", ca.display()),
        )));
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca)
        .map_err(|e| Error::Pem(format!("tls: {}: {e}", ca.display())))?
        .collect::<Result<_, _>>()
        .map_err(|e| Error::Pem(format!("tls: {}: {e}", ca.display())))?;
    if certs.is_empty() {
        return Err(Error::Pem(format!(
            "tls: {} contains no certificate",
            ca.display()
        )));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| Error::Pem(format!("tls: {}: {e}", ca.display())))?;
    }

    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Rustls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Like [`provider`], but with every key-exchange group removed except the
/// one §4.1 requires — issue #662.
///
/// [`provider`] alone only checks the hybrid group is *offered*; that is
/// the right bar for the relay's own listener (`server_config`), where the
/// far end's preference order is out of this relay's control either way.
/// It is not the right bar for any configuration that dials out, because
/// §4.1 makes refusing a classical-only negotiation the client's MUST. For
/// the HTTPS client configs below, TLS is also the *whole* authentication
/// for the hop (`webpki_client_config`'s own doc comment); for the mesh
/// dial ([`client_config`]) it is not, but the hop's confidentiality is
/// exactly what §4.1 protects. Either way a server that only offers a
/// classical group — compromised, misconfigured, or sitting behind an
/// older TLS-terminating proxy — must be refused outright rather than
/// silently accepted on a weaker exchange.
///
/// # Errors
/// [`Error::NoPostQuantum`] if [`provider`] already would.
fn hybrid_required_provider() -> Result<Arc<CryptoProvider>, Error> {
    let mut required = (*provider()?).clone();
    required.kx_groups.retain(|g| g.name() == REQUIRED_GROUP);
    Ok(Arc::new(required))
}

/// A client configuration trusting the operating system's certificate
/// authorities — ADR-0021's telemetry POST, the one outbound connection this
/// crate makes to something that is not itself a Ponor peer.
///
/// **System roots are the right trust anchor here, unlike [`client_config`]
/// above.** A mesh peer is authenticated by its ML-DSA-87 signature, never by
/// its certificate, so [`client_config`] refuses public roots on principle —
/// but the control plane has no such second check downstream of this
/// connection. TLS *is* the whole authentication for this hop, and the
/// control plane is expected to present an ordinary, publicly-issued
/// certificate, so this needs exactly what an ordinary HTTPS client needs.
///
/// # Errors
/// [`Error::NoPostQuantum`] if this build cannot offer the required hybrid
/// key exchange; [`Error::Rustls`] if the host supplies no usable trust
/// roots at all.
pub fn webpki_client_config() -> Result<Arc<ClientConfig>, Error> {
    webpki_client_config_with_extra_pem(None)
}

/// Like [`webpki_client_config`], but also trusts the certificates in
/// `extra_pem` when it is `Some` and non-empty — for a deployment behind a
/// certificate the OS trust store does not already recognize, the same
/// reason this crate's own enroll call supports `KARST_CONTROL_API_CA_PEM`
/// (main.rs's own `ENV_CONTROL_API_CA_PEM`).
///
/// # Errors
/// Same as [`webpki_client_config`], plus [`Error::Pem`] if `extra_pem` is
/// set but holds no certificate.
pub fn webpki_client_config_with_extra_pem(
    extra_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, Error> {
    let provider = hybrid_required_provider()?;
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    let (added, _invalid) = roots.add_parsable_certificates(loaded.certs);
    if added == 0 {
        return Err(Error::Rustls(rustls::Error::General(
            "the host has no usable certificate authority roots".to_owned(),
        )));
    }
    if let Some(pem) = extra_pem {
        if !pem.is_empty() {
            let extra = extra_ca_certs(pem)?;
            roots.add_parsable_certificates(extra);
        }
    }
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Rustls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Parses a PEM bundle of one or more CA certificates — moved here from
/// main.rs's own `enroll()` so this crate's recurring background loops
/// (`roster_pull`, in addition to the one-time enroll call) can pin the
/// same extra trust anchor.
///
/// # Errors
/// [`Error::Pem`] if `pem` is not valid PEM, or holds no certificate.
pub fn extra_ca_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| Error::Pem(format!("extra CA certificate: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Pem(
            "extra CA certificate PEM contains no certificate".to_owned(),
        ));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_provider_offers_the_post_quantum_group() {
        // §4.1's MUST, checked against the build rather than assumed from the
        // Cargo.toml comment next to the feature flag.
        let p = provider().expect("the build offers X25519MLKEM768");
        assert!(p.kx_groups.iter().any(|g| g.name() == REQUIRED_GROUP));
    }

    #[test]
    fn the_post_quantum_group_is_preferred() {
        // Offered-but-last would let a client that prefers speed get a
        // classical exchange from a relay that believed it was post-quantum.
        let p = provider().expect("provider");
        assert!(
            post_quantum_is_preferred(&p),
            "kx groups are {:?}",
            p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_missing_certificate_is_named() {
        let err = server_config(Path::new("/nonexistent.crt"), Path::new("/nonexistent.key"))
            .expect_err("no such file");
        assert!(matches!(err, Error::Io(_)), "{err:?}");
    }

    #[test]
    fn a_pem_file_with_no_certificate_is_refused() {
        let dir = std::env::temp_dir().join(format!("karst-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cert = dir.join("empty.crt");
        let key = dir.join("empty.key");
        std::fs::write(&cert, "# nothing here\n").expect("write");
        std::fs::write(&key, "# nothing here\n").expect("write");

        let err = server_config(&cert, &key).expect_err("empty pem");
        assert!(matches!(err, Error::Pem(_)), "{err:?}");
        assert!(format!("{err}").contains("no certificate"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_system_roots_alone_are_a_valid_telemetry_configuration() {
        // The default, and the right one: the control plane presents an
        // ordinary certificate, unlike a mesh peer.
        assert!(webpki_client_config().is_ok());
    }

    #[test]
    fn extra_ca_certs_parses_a_real_pem_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["ca.test".to_owned()])
            .expect("self-signed certificate");
        let certs = extra_ca_certs(&cert.cert.pem()).expect("ok");
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn extra_ca_certs_rejects_pem_with_no_certificate() {
        assert!(extra_ca_certs("not a pem file").is_err());
    }

    #[test]
    fn no_extra_pem_behaves_like_the_plain_config() {
        assert!(webpki_client_config_with_extra_pem(None).is_ok());
        assert!(webpki_client_config_with_extra_pem(Some("")).is_ok());
    }

    #[test]
    fn a_real_extra_pem_is_accepted() {
        let cert = rcgen::generate_simple_self_signed(vec!["ca.test".to_owned()])
            .expect("self-signed certificate");
        assert!(webpki_client_config_with_extra_pem(Some(&cert.cert.pem())).is_ok());
    }

    #[test]
    fn a_malformed_extra_pem_is_refused() {
        let err = webpki_client_config_with_extra_pem(Some("not a pem file"))
            .expect_err("malformed extra pem");
        assert!(matches!(err, Error::Pem(_)), "{err:?}");
    }

    /// A TLS 1.3 listener on loopback whose provider has every group *except*
    /// the hybrid one, and its certificate. The accept task tolerates a failed
    /// handshake, because a failed handshake is what every caller expects.
    async fn classical_only_server() -> (
        u16,
        rcgen::CertifiedKey<rcgen::KeyPair>,
        tokio::task::JoinHandle<()>,
    ) {
        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical.kx_groups.retain(|g| g.name() != REQUIRED_GROUP);
        assert!(
            !classical.kx_groups.is_empty(),
            "fixture bug: the default provider offers nothing but the hybrid group"
        );

        let cert =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).expect("certificate");
        let server_tls = ServerConfig::builder_with_provider(Arc::new(classical))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes())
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
            // The handshake is expected to fail here too -- refused by the
            // client's hybrid-only group list -- so an error on this side
            // is the success case, not a bug in the fixture.
            let _ = acceptor.accept(tcp).await;
        });
        (port, cert, server)
    }

    /// Dial `port` with `client_tls` and return whether the handshake failed.
    async fn handshake_is_refused(port: u16, client_tls: Arc<ClientConfig>) -> bool {
        let connector = tokio_rustls::TlsConnector::from(client_tls);
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let server_name =
            rustls::pki_types::ServerName::try_from("127.0.0.1").expect("server name");
        connector.connect(server_name, tcp).await.is_err()
    }

    /// Issue #662's own acceptance criterion, proven against a real
    /// handshake rather than by inspecting a group list: a control plane
    /// that only offers a classical key exchange must be refused outright.
    #[tokio::test]
    async fn a_classical_only_server_is_refused() {
        let (port, cert, server) = classical_only_server().await;
        let client_tls =
            webpki_client_config_with_extra_pem(Some(&cert.cert.pem())).expect("client TLS config");
        assert!(
            handshake_is_refused(port, client_tls).await,
            "a classical-only server must be refused, not silently accepted"
        );
        server.await.expect("server task");
    }

    /// §4.1's client MUST, for the mesh dial: a peer relay that negotiates
    /// only a classical group is refused, even though its certificate chains
    /// to the configured mesh CA.
    #[tokio::test]
    async fn a_classical_only_mesh_peer_is_refused() {
        let (port, cert, server) = classical_only_server().await;
        let dir = std::env::temp_dir().join(format!("karst-tls-mesh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ca = dir.join("mesh-ca.pem");
        std::fs::write(&ca, cert.cert.pem()).expect("write");

        let client_tls = client_config(&ca).expect("client TLS config");
        assert_eq!(
            client_tls
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect::<Vec<_>>(),
            vec![REQUIRED_GROUP],
            "the mesh dial offers only the hybrid group"
        );
        assert!(
            handshake_is_refused(port, client_tls).await,
            "a classical-only mesh peer must be refused, not silently accepted"
        );
        server.await.expect("server task");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
