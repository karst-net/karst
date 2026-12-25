// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! TLS configuration for node-to-relay Ponor connections.
//!
//! TLS authenticates the HTTPS endpoint and protects the hop. It does **not**
//! authenticate the relay: that remains [`crate::relay::Session`]'s pinned
//! ML-DSA-87 Ponor handshake. Keeping the two checks separate is §4.2's
//! central rule, especially for self-hosted relays behind shared TLS
//! termination.

use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};

use crate::netmap::Estavelle;

/// The hybrid key exchange required by Ponor §4.1.
const REQUIRED_GROUP: rustls::NamedGroup = rustls::NamedGroup::X25519MLKEM768;

/// TLS setup error for a relay connection.
#[derive(Debug)]
pub enum Error {
    /// The build was changed so it no longer offers the required hybrid group.
    NoPostQuantum,
    /// The host supplied no usable certificate authority roots.
    NoTrustRoots,
    /// The configured CA bundle could not be read.
    CaFile {
        /// Which file.
        path: std::path::PathBuf,
        /// Why not.
        source: std::io::Error,
    },
    /// The configured CA bundle held no certificate rustls would accept.
    ///
    /// Distinguished from a read failure because the two have different fixes,
    /// and because a bundle that parses to nothing would otherwise leave a node
    /// silently trusting only the system roots it was configured to supplement.
    NoUsableCa(std::path::PathBuf),
    /// The registry TLS name cannot be passed to rustls as SNI.
    ServerName(String),
    /// rustls rejected the narrow TLS 1.3-only configuration.
    Rustls(rustls::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPostQuantum => f.write_str(
                "relay TLS: this build does not offer X25519MLKEM768; refusing a classical fallback",
            ),
            Self::NoTrustRoots => {
                f.write_str("relay TLS: the host has no usable certificate authority roots")
            }
            Self::CaFile { path, source } => {
                write!(f, "relay TLS: cannot read {}: {source}", path.display())
            }
            Self::NoUsableCa(path) => write!(
                f,
                "relay TLS: {} contains no usable certificate authority",
                path.display()
            ),
            Self::ServerName(name) => write!(f, "relay TLS: invalid server name {name:?}"),
            Self::Rustls(error) => write!(f, "relay TLS: {error}"),
        }
    }
}

impl std::error::Error for Error {}

/// The crypto provider with every key-exchange group removed except the
/// hybrid one.
///
/// Checking that the group is *offered* is not enough: rustls lets the server
/// pick from what the client offers, so a relay (or a TLS-terminating proxy in
/// front of one) that supports only classical groups would complete the
/// handshake on one of them. §4.1 says a client MUST refuse that, so the client
/// offers nothing else and such a server fails the handshake.
///
/// # Errors
/// [`Error::NoPostQuantum`] when this build does not offer the hybrid group.
fn hybrid_only_provider() -> Result<rustls::crypto::CryptoProvider, Error> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == REQUIRED_GROUP);
    if provider.kx_groups.is_empty() {
        return Err(Error::NoPostQuantum);
    }
    Ok(provider)
}

/// Build the TLS 1.3 configuration shared by relay connections.
///
/// The only key exchange offered is `X25519MLKEM768`
/// (`hybrid_only_provider`), so a relay that negotiates a classical-only
/// group is refused at the handshake. The QUIC dial clones this configuration
/// ([`quic_client_config`]) and inherits the same restriction.
///
/// `extra_ca` names a PEM bundle whose certificate authorities are trusted
/// **in addition to** the operating system's, for the self-signed and
/// internal-CA deployments `ponor-v1.md` §4.2 names. The Ponor identity pin
/// remains required after TLS succeeds and cannot be replaced by any of them —
/// what a CA here decides is which certificates the hop will accept, not who
/// the relay is.
///
/// # Errors
/// [`Error::NoPostQuantum`] when this binary cannot offer the required hybrid
/// KX; [`Error::NoTrustRoots`] when the operating system supplies no usable
/// roots; [`Error::CaFile`] or [`Error::NoUsableCa`] for a configured bundle
/// that cannot be read or holds nothing usable.
pub fn client_config(extra_ca: Option<&std::path::Path>) -> Result<Arc<ClientConfig>, Error> {
    use rustls::pki_types::pem::PemObject as _;

    let provider = hybrid_only_provider()?;

    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (native, _invalid) = roots.add_parsable_certificates(loaded.certs);

    let mut configured = 0;
    if let Some(path) = extra_ca {
        // Every certificate in the bundle, not just the first: a chain to an
        // intermediate is the ordinary shape of an internal PKI, and taking one
        // would fail later as an unexplained verification error.
        let certs = rustls::pki_types::CertificateDer::pem_file_iter(path)
            .map_err(|source| Error::CaFile {
                path: path.to_owned(),
                source: std::io::Error::other(source.to_string()),
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| Error::CaFile {
                path: path.to_owned(),
                source: std::io::Error::other(source.to_string()),
            })?;
        let (added, _invalid) = roots.add_parsable_certificates(certs);
        // **A bundle that parses to nothing is an error, not a no-op.** The
        // alternative is a node that was configured to trust a relay's CA,
        // silently does not, and fails every connection with a verification
        // error that names the wrong problem.
        if added == 0 {
            return Err(Error::NoUsableCa(path.to_owned()));
        }
        configured = added;
    }

    // Native roots are optional *only* when a bundle supplied some: a container
    // with no ca-certificates package is a normal place to run a node against a
    // self-hosted relay, and refusing there would make the configuration
    // useless exactly where it is most needed.
    if native == 0 && configured == 0 {
        return Err(Error::NoTrustRoots);
    }

    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(Error::Rustls)
        .map(|builder| builder.with_root_certificates(roots).with_no_client_auth())
        .map(Arc::new)
}

/// Adapt [`client_config`]'s TLS configuration for a QUIC dial — ADR-0020.
///
/// A separate `rustls::ClientConfig` from the TCP+TLS one — cloned rather
/// than shared — because ALPN is QUIC's protocol-selection point where the
/// TCP path uses the HTTP upgrade instead, and setting it on the shared
/// config would make the TCP dial negotiate `ponor/1` too, which nothing
/// there expects.
///
/// # Errors
/// [`Error::Rustls`] if the configuration cannot derive QUIC's initial keys —
/// [`client_config`] always negotiates TLS 1.3, so this is defensive.
pub fn quic_client_config(tls: &Arc<ClientConfig>) -> Result<quinn::ClientConfig, Error> {
    let mut tls = (**tls).clone();
    tls.alpn_protocols = vec![karst_estavelle_proto::consts::QUIC_ALPN.to_vec()];
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| Error::Rustls(rustls::Error::General("no TLS 1.3 initial keys".to_owned())))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_tls)))
}

/// The SNI and certificate-validation name for a pinned relay.
///
/// This is intentionally not derived from [`Estavelle::address`], which names a
/// reachable socket and may be an IP or load-balancer target.
///
/// # Errors
/// Returns [`Error::ServerName`] for a malformed registry value.
pub fn server_name(relay: &Estavelle) -> Result<ServerName<'static>, Error> {
    ServerName::try_from(relay.tls_server_name.clone())
        .map_err(|_| Error::ServerName(relay.tls_server_name.clone()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn the_build_offers_the_required_hybrid_group() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert!(provider
            .kx_groups
            .iter()
            .any(|group| group.name() == REQUIRED_GROUP));
    }

    #[test]
    fn the_client_offers_only_the_hybrid_group() {
        let config = client_config(None).expect("client config");
        let groups: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, vec![REQUIRED_GROUP]);
    }

    /// §4.1's client MUST, proven against a real handshake rather than by
    /// inspecting a group list: a relay whose TLS offers only classical
    /// groups is refused, even though its certificate is trusted.
    #[test]
    fn a_classical_only_server_is_refused() {
        use rustls::pki_types::pem::PemObject as _;

        let mut classical = rustls::crypto::aws_lc_rs::default_provider();
        classical
            .kx_groups
            .retain(|group| group.name() != REQUIRED_GROUP);
        assert!(
            !classical.kx_groups.is_empty(),
            "fixture bug: the default provider offers nothing but the hybrid group"
        );

        let cert =
            rcgen::generate_simple_self_signed(vec!["relay.test".to_owned()]).expect("certificate");
        let server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(classical))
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

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept");
            let mut conn = rustls::ServerConnection::new(Arc::new(server_tls)).expect("server");
            // The handshake is expected to fail on this side too, so an error
            // here is the success case, not a bug in the fixture.
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    break;
                }
            }
        });

        let dir = Scratch::new("classical");
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, cert.cert.pem()).expect("write");
        let client_tls = client_config(Some(&ca)).expect("client config");
        let name = ServerName::try_from("relay.test").expect("server name");
        let mut conn = rustls::ClientConnection::new(client_tls, name).expect("client");
        let mut tcp = std::net::TcpStream::connect(addr).expect("tcp connect");
        tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("timeout");
        let mut refused = false;
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                refused = true;
                break;
            }
        }
        assert!(
            refused,
            "a classical-only relay must be refused, not silently accepted"
        );
        drop(tcp);
        server.join().expect("server thread");
    }

    use crate::scratch::Scratch;

    #[test]
    fn the_system_roots_alone_are_a_valid_configuration() {
        // The default, and the right one for a relay with a public certificate.
        assert!(client_config(None).is_ok());
    }

    #[test]
    fn an_unreadable_ca_file_is_named_rather_than_ignored() {
        let dir = Scratch::new("missing");
        let path = dir.join("does-not-exist.pem");
        assert!(matches!(
            client_config(Some(&path)),
            Err(Error::CaFile { .. })
        ));
    }

    /// **A bundle that parses to nothing must fail loudly.** The alternative is
    /// a node that was configured to trust a relay's CA, silently does not, and
    /// reports every subsequent connection as a certificate verification
    /// failure — an error that names the wrong problem entirely.
    #[test]
    fn a_ca_file_with_no_usable_certificate_is_refused() {
        let dir = Scratch::new("empty");
        let path = dir.join("ca.pem");
        std::fs::write(&path, b"# a comment and nothing else\n").expect("write");
        assert!(matches!(
            client_config(Some(&path)),
            Err(Error::NoUsableCa(_))
        ));

        std::fs::write(&path, b"-----BEGIN CERTIFICATE-----\nnot base64\n").expect("write");
        assert!(client_config(Some(&path)).is_err());
    }

    /// Every certificate in the bundle is added, not just the first: a chain to
    /// an intermediate is the ordinary shape of an internal PKI, and taking one
    /// would surface later as an unexplained verification error.
    #[test]
    fn a_bundle_of_several_certificates_is_read_whole() {
        let Some(pem) = self_signed_pem(2) else {
            eprintln!("skipping: no certificate generator in this build");
            return;
        };
        let dir = Scratch::new("bundle");
        let path = dir.join("ca.pem");
        std::fs::write(&path, pem).expect("write");
        assert!(client_config(Some(&path)).is_ok());
    }

    /// Two self-signed certificates concatenated, or `None` if this build has
    /// no generator to make them with.
    fn self_signed_pem(count: usize) -> Option<String> {
        let mut out = String::new();
        for n in 0..count {
            let cert = rcgen::generate_simple_self_signed(vec![format!("relay{n}.test")]).ok()?;
            out.push_str(&cert.cert.pem());
        }
        Some(out)
    }
}
