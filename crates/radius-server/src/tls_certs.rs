//! Shared PEM loading for the TLS listeners (RadSec and the management API), so
//! certificate/key/CA loading lives in one place rather than being duplicated per
//! listener.

pub use radius_proto::pem::PemError;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

/// Load a certificate chain (leaf first) from a PEM file. A private key in the
/// same file is skipped, and wiped.
///
/// # Errors
/// [`PemError`], which quotes nothing of the file, if it is missing or
/// malformed.
pub fn load_cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>, PemError> {
    radius_proto::pem::load_certificates(path)
}

/// Load a private key from a PEM file: the first private-key section, as
/// `PrivateKeyDer::from_pem_file` does.
///
/// The key and the buffer the file is read into are wiped on drop. The PEM
/// decoder's own copies are not (see [`radius_proto::pem`]). Hand rustls a
/// [`PrivateKeyDer::clone_key`]; it wipes that copy after parsing it.
///
/// # Errors
/// [`PemError`], which quotes nothing of the file, if it is missing or
/// malformed.
pub fn load_private_key(path: &str) -> Result<Zeroizing<PrivateKeyDer<'static>>, PemError> {
    radius_proto::pem::load_private_key(path)
}

/// Build a [`RootCertStore`] from a PEM CA bundle, used as a trust anchor for
/// verifying peer certificates.
///
/// # Errors
/// [`RootStoreError`] if the bundle can't be read or a certificate is rejected.
pub fn load_root_store(path: &str) -> Result<RootCertStore, RootStoreError> {
    let mut roots = RootCertStore::empty();
    for c in load_cert_chain(path)? {
        roots.add(c)?;
    }
    Ok(roots)
}

/// Error building a [`RootCertStore`] from a PEM CA bundle.
#[derive(Debug, thiserror::Error)]
pub enum RootStoreError {
    #[error("CA bundle PEM error: {0}")]
    Pem(#[from] PemError),
    #[error("CA certificate rejected: {0}")]
    Cert(#[from] rustls::Error),
}

/// Turn off TLS session resumption on a listener: no session store (TLS 1.2
/// session IDs, TLS 1.3 stateful tickets) and no NewSessionTicket, neither by
/// default nor when the client asks for some (RFC 9149). `config` must come
/// from the rustls builder, whose ticketer issues no stateless tickets.
///
/// rustls calls no client certificate verifier on a resumed session, so a
/// certificate that expired or was revoked since the full handshake would
/// still be accepted.
// RFC 6614 §2.3 item 3: certificate validation MUST include the verification
// rules of RFC 5280. RFC 8446 §4.6.1: it is RECOMMENDED that resumption is
// limited by the lifetime and the likely revocation of the peer certificate.
pub(crate) fn disable_resumption(config: &mut rustls::ServerConfig) {
    config.session_storage = std::sync::Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_tls13_tickets = 0;
}

/// Build the CNSA 2.0 TLS client configuration shared by the outbound backend
/// connections (LDAP, PostgreSQL): the usg-fips-tls aws-lc-rs provider
/// (`TLS13_AES_256_GCM_SHA384` and ML-KEM-1024 only), TLS 1.3 only, webpki
/// server verification anchored at the `ca_path` bundle alone (no OS or web
/// PKI roots; SAN match on the server name, no CN fallback, RFC 9525), no
/// client certificate and no resumption, so every connection re-verifies the
/// certificate. rustls aborts a handshake in which the server selects a
/// parameter that was not offered (RFC 8446 §4.1.3, §4.2.8), so nothing weaker
/// can be negotiated. Callers that own the TLS stream also run
/// `usg_fips_tls::params::enforce_fips_parameters` after the handshake.
///
/// # Errors
/// [`CnsaClientConfigError`] if the CA bundle cannot be read, is empty or holds
/// a rejected certificate, or if rustls refuses the protocol set.
pub fn cnsa_client_config(ca_path: &str) -> Result<rustls::ClientConfig, CnsaClientConfigError> {
    use rustls::client::{Resumption, WebPkiServerVerifier};
    use rustls::version::TLS13;
    use std::sync::Arc;

    let provider = usg_fips_tls::provider::fips_provider_arc();
    let roots = load_root_store(ca_path)?;
    // `build()` fails on an empty root store, so an empty bundle is caught here.
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(CnsaClientConfigError::Tls)?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// Error building the CNSA client configuration ([`cnsa_client_config`]).
#[derive(Debug, thiserror::Error)]
pub enum CnsaClientConfigError {
    /// The CA bundle could not be loaded.
    #[error("{0}")]
    RootStore(#[from] RootStoreError),
    /// The verifier refused the trust anchors (for example, none were loaded).
    #[error("{0}")]
    Verifier(#[from] rustls::client::VerifierBuilderError),
    /// rustls refused the protocol versions for the provider.
    #[error("{0}")]
    Tls(rustls::Error),
}

impl CnsaClientConfigError {
    /// Whether the error is about the CA bundle (as opposed to the TLS stack).
    pub fn is_ca_error(&self) -> bool {
        !matches!(self, CnsaClientConfigError::Tls(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::{
        gen_chain, key_files_without_line_breaks, pem_section, printed, quotes_file,
        unusable_key_files,
    };
    use rustls::pki_types::pem::PemObject;

    /// The same key, of the same kind, as `PrivateKeyDer::from_pem_file`
    /// reads (an oracle outside this crate), for each PEM label and for a
    /// bundle with the certificate first; and the same from the EAP loader.
    #[test]
    fn private_key_loaders_match_the_upstream_reader() {
        fn zod<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let chain = gen_chain();
        // The decoder does not look inside the DER, so random octets do for
        // the encodings rcgen cannot write.
        let random: Vec<u8> = (0..1200).map(|_| rand::random()).collect();
        let dir = tempfile::tempdir().unwrap();
        for (name, contents) in [
            ("pkcs8", chain.server_key_pem.clone()),
            (
                "bundle",
                [chain.server_cert_pem.as_str(), &chain.server_key_pem].concat(),
            ),
            ("pkcs1", pem_section("RSA PRIVATE KEY", &random)),
            ("sec1", pem_section("EC PRIVATE KEY", &random)),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, contents).unwrap();
            let path = path.to_str().unwrap();

            let expected = PrivateKeyDer::from_pem_file(path).unwrap();
            let key = load_private_key(path).unwrap();
            zod(&key);
            assert!(*key == expected, "{name}: a different key was loaded");

            let der = radius_proto::eap::eap_tls::load_private_key_from_pem(path).unwrap();
            zod(&der);
            assert!(
                der.as_slice() == expected.secret_der(),
                "{name}: the EAP loader read a different key"
            );
        }
    }

    /// Both RadSec directions still refuse a key that is not the
    /// certificate's.
    #[test]
    fn radsec_configs_refuse_a_mismatched_key() {
        let paths = gen_chain().write_to_tempdir();
        let listener = |key_path: &str| {
            crate::radsec::build_server_config(&crate::config::RadSecConfig {
                listen_address: "127.0.0.1".to_string(),
                listen_port: 0,
                cert_path: paths.server_cert.clone(),
                key_path: key_path.to_string(),
                client_ca_path: paths.ca.clone(),
                revocation: None,
            })
        };
        assert!(listener(&paths.server_key).is_ok());
        assert!(listener(&paths.client_key).is_err());
        let link = |key_path: &str| {
            crate::proxy::radsec_client::build_client_config(
                &crate::proxy::home_server::HomeServerTlsConfig {
                    ca_path: paths.ca.clone(),
                    cert_path: paths.client_cert.clone(),
                    key_path: key_path.to_string(),
                    server_name: "localhost".to_string(),
                    revocation: None,
                },
            )
        };
        assert!(link(&paths.client_key).is_ok());
        assert!(link(&paths.server_key).is_err());
    }

    #[test]
    fn private_key_loader_errors_are_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.pem");
        assert!(matches!(
            load_private_key(missing.to_str().unwrap()),
            Err(PemError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound
        ));
        let cert_only = dir.path().join("cert.pem");
        std::fs::write(&cert_only, gen_chain().server_cert_pem).unwrap();
        let cert_only = cert_only.to_str().unwrap();
        assert!(matches!(
            load_private_key(cert_only),
            Err(PemError::NoItemsFound)
        ));
        let eap = radius_proto::eap::eap_tls::load_private_key_from_pem(cert_only);
        assert!(eap.is_err_and(|e| e.to_string().contains("No private key found")));
    }

    /// What the two loaders make of a file, with errors as text.
    fn outcome<K: AsRef<[u8]>, E: std::fmt::Display>(r: Result<K, E>) -> Result<Vec<u8>, String> {
        r.map(|k| k.as_ref().to_vec()).map_err(|e| e.to_string())
    }

    /// The loaders used to stream the file through a `BufReader` and now parse
    /// it from memory. Whatever the layout of the file, well formed or not,
    /// the outcome is the one of the upstream streaming reader, less the file
    /// content that its errors quote.
    #[test]
    fn key_loaders_agree_with_the_streaming_reader_on_any_layout() {
        let chain = gen_chain();
        let (key, other) = (&chain.server_key_pem, &chain.client_key_pem);
        let mut files: Vec<(&str, Vec<u8>)> = vec![
            ("CRLF", key.replace('\n', "\r\n").into_bytes()),
            ("lone CR", key.replace('\n', "\r").into_bytes()),
            ("no final newline", key.trim_end().as_bytes().to_vec()),
            (
                "text around",
                format!("Bag Attributes\n  x: y\n\n{key}\ntail").into_bytes(),
            ),
            ("two keys", [key.as_str(), other].concat().into_bytes()),
            ("indented", key.replace('\n', "\n  ").into_bytes()),
            ("trailing spaces", key.replace('\n', " \n").into_bytes()),
            ("byte order mark", format!("\u{feff}{key}").into_bytes()),
            (
                "not UTF-8 before the key",
                [b"\xff\xfe caf\xe9\n".as_slice(), key.as_bytes()].concat(),
            ),
            (
                // Longer than a BufReader's 8 KiB buffer.
                "long preamble",
                ["# comment\n".repeat(2000).as_str(), key]
                    .concat()
                    .into_bytes(),
            ),
        ];
        let usable = files.len();
        files.extend(unusable_key_files());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        for (i, (name, contents)) in files.iter().enumerate() {
            std::fs::write(&path, contents).unwrap();
            let path = path.to_str().unwrap();
            let upstream = outcome(
                PrivateKeyDer::from_pem_file(path)
                    .map(|k| k.secret_der().to_vec())
                    .map_err(PemError::from),
            );
            let ours = outcome(load_private_key(path).map(|k| k.secret_der().to_vec()));
            assert!(
                ours == upstream,
                "{name}: differs from the streaming reader"
            );
            let eap = radius_proto::eap::eap_tls::load_private_key_from_pem(path);
            assert!(
                eap.as_ref().map(|k| k.as_slice()).ok() == upstream.as_deref().ok(),
                "{name}: the EAP loader differs from the streaming reader"
            );
            // The usual layouts must load, so that agreement is not both
            // readers refusing everything.
            if i < usable
                && matches!(
                    *name,
                    "CRLF" | "no final newline" | "text around" | "two keys" | "long preamble"
                )
            {
                assert!(
                    upstream.is_ok_and(|k| k
                        == PrivateKeyDer::from_pem_slice(key.as_bytes())
                            .unwrap()
                            .secret_der()),
                    "{name}: the key was not read"
                );
            }
        }
    }

    fn listener_config(cert: &str, key: &str, ca: &str) -> crate::config::RadSecConfig {
        crate::config::RadSecConfig {
            listen_address: "127.0.0.1".to_string(),
            listen_port: 0,
            cert_path: cert.to_string(),
            key_path: key.to_string(),
            client_ca_path: ca.to_string(),
            revocation: None,
        }
    }

    fn link_config(
        cert: &str,
        key: &str,
        ca: &str,
    ) -> crate::proxy::home_server::HomeServerTlsConfig {
        crate::proxy::home_server::HomeServerTlsConfig {
            ca_path: ca.to_string(),
            cert_path: cert.to_string(),
            key_path: key.to_string(),
            server_name: "localhost".to_string(),
            revocation: None,
        }
    }

    /// Each TLS configuration that reads a private key, as `(name, error)`.
    fn build_all(cert: &str, key: &str, ca: &str) -> [(&'static str, Option<String>); 3] {
        use radius_proto::eap::eap_tls;
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        // With a CA, so that all three also load the CA bundle.
        let eap = eap_tls::TlsCertificateConfig::new(
            cert.to_string(),
            key.to_string(),
            Some(ca.to_string()),
            true,
        );
        [
            (
                "RadSec listener",
                crate::radsec::build_server_config(&listener_config(cert, key, ca))
                    .err()
                    .map(|e| printed(&e)),
            ),
            (
                "RadSec client",
                crate::proxy::radsec_client::build_client_config(&link_config(cert, key, ca))
                    .err()
                    .map(|e| printed(&e)),
            ),
            (
                "EAP",
                eap_tls::build_server_config(&eap)
                    .err()
                    .map(|e| printed(&e)),
            ),
        ]
    }

    /// A real key in PKCS#8, SEC1 and PKCS#1 is accepted by every
    /// configuration, and matched against its certificate.
    #[test]
    fn every_key_encoding_builds_every_tls_configuration() {
        let paths = gen_chain().write_to_tempdir();
        let dir = tempfile::tempdir().unwrap();
        for (encoding, cert_pem, key_pem) in crate::test_pki::identities_in_every_key_encoding() {
            let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
            std::fs::write(&cert, cert_pem).unwrap();
            std::fs::write(&key, key_pem).unwrap();
            let (cert, key) = (cert.to_str().unwrap(), key.to_str().unwrap());
            for (what, error) in build_all(cert, key, &paths.ca) {
                assert!(error.is_none(), "{what} refused a key in {encoding}");
            }
            for (what, error) in build_all(&paths.server_cert, key, &paths.ca) {
                assert!(
                    error.is_some(),
                    "{what}: {encoding} key of another certificate"
                );
            }
        }
    }

    /// Without a usable key no configuration is built, and the error does not
    /// quote the file.
    #[test]
    fn unusable_key_files_build_no_tls_configuration() {
        let paths = gen_chain().write_to_tempdir();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key.pem");
        for (name, contents) in unusable_key_files() {
            std::fs::write(&file, &contents).unwrap();
            for (what, error) in build_all(&paths.server_cert, file.to_str().unwrap(), &paths.ca) {
                let error = error.unwrap_or_default();
                assert!(!error.is_empty(), "{what} accepted a key file: {name}");
                assert!(
                    !quotes_file(&error, &contents),
                    "{what} quotes the key file: {name}"
                );
            }
        }
        // A directory, and a file that does not exist.
        for path in [dir.path().to_path_buf(), dir.path().join("absent.pem")] {
            for (what, error) in build_all(&paths.server_cert, path.to_str().unwrap(), &paths.ca) {
                assert!(error.is_some(), "{what} built without a readable key");
            }
        }
    }

    /// A key file configured as the certificate or as the CA bundle is refused
    /// everywhere, and no error quotes it.
    #[test]
    fn a_key_file_as_certificate_or_ca_is_refused_and_not_quoted() {
        let paths = gen_chain().write_to_tempdir();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key.pem");
        let file = file.to_str().unwrap();
        for (name, contents) in unusable_key_files() {
            if name == "certificate only" {
                continue;
            }
            std::fs::write(file, &contents).unwrap();
            let as_cert = build_all(file, &paths.server_key, &paths.ca);
            let as_ca = build_all(&paths.server_cert, &paths.server_key, file);
            // LDAP and PostgreSQL connections.
            let backend = (
                "backend client",
                cnsa_client_config(file).err().map(|e| printed(&e)),
            );
            for (what, error) in as_cert.into_iter().chain(as_ca).chain([backend]) {
                let error = error.unwrap_or_default();
                assert!(!error.is_empty(), "{what} accepted a file: {name}");
                assert!(
                    !quotes_file(&error, &contents),
                    "{what} quotes the file: {name}"
                );
            }
        }
    }

    /// Each loader on its own, on the layouts whose upstream error prints the
    /// key. The check is first shown to find the key in that error.
    #[test]
    fn no_loader_quotes_a_key_file_without_line_breaks() {
        use radius_proto::eap::eap_tls;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key.pem");
        let path = file.to_str().unwrap();
        for (name, contents) in key_files_without_line_breaks() {
            std::fs::write(&file, &contents).unwrap();
            let upstream = PrivateKeyDer::from_pem_file(path).unwrap_err();
            assert!(
                quotes_file(&printed(&upstream), &contents),
                "{name}: the upstream error no longer quotes the file"
            );
            for (what, error) in [
                (
                    "certificate chain",
                    load_cert_chain(path).err().map(|e| printed(&e)),
                ),
                (
                    "private key",
                    load_private_key(path).err().map(|e| printed(&e)),
                ),
                (
                    "root store",
                    load_root_store(path).err().map(|e| printed(&e)),
                ),
                (
                    "EAP certificates",
                    eap_tls::load_certificates_from_pem(path)
                        .err()
                        .map(|e| printed(&e)),
                ),
                (
                    "EAP private key",
                    eap_tls::load_private_key_from_pem(path)
                        .err()
                        .map(|e| printed(&e)),
                ),
                (
                    "EAP root store",
                    eap_tls::load_root_store(path).err().map(|e| printed(&e)),
                ),
            ] {
                let error = error.unwrap_or_default();
                assert!(!error.is_empty(), "{what} loader accepted: {name}");
                assert!(
                    !quotes_file(&error, &contents),
                    "{what} loader quotes the file: {name}"
                );
            }
        }
    }

    /// The certificate loaders accept the files the upstream streaming reader
    /// accepts, and give the same certificates, whatever else is in them.
    #[test]
    fn certificate_loaders_agree_with_the_streaming_reader() {
        let chain = gen_chain();
        let (cert, key) = (&chain.server_cert_pem, &chain.server_key_pem);
        let mut files: Vec<(&str, Vec<u8>)> = vec![
            ("bundle", [cert.as_str(), key].concat().into_bytes()),
            ("key first", [key.as_str(), cert].concat().into_bytes()),
            (
                "chain around a key",
                [cert.as_str(), key, &chain.ca_pem].concat().into_bytes(),
            ),
            (
                "unknown section",
                [&pem_section("X", b"x"), cert.as_str()]
                    .concat()
                    .into_bytes(),
            ),
            ("CRLF", cert.replace('\n', "\r\n").into_bytes()),
            (
                "malformed key after the certificate",
                [cert.as_str(), &key.replacen("KEY-----\n", "KEY-----\n!", 1)]
                    .concat()
                    .into_bytes(),
            ),
        ];
        files.extend(unusable_key_files());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cert.pem");
        let path = file.to_str().unwrap();
        for (i, (name, contents)) in files.iter().enumerate() {
            std::fs::write(&file, contents).unwrap();
            let upstream: Option<Vec<CertificateDer<'static>>> =
                CertificateDer::pem_file_iter(path)
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .ok();
            assert!(
                i >= 5 || upstream.as_ref().is_some_and(|c| !c.is_empty()),
                "{name}: the certificate was not read"
            );
            assert!(
                load_cert_chain(path).ok() == upstream,
                "{name}: differs from the streaming reader"
            );
            // The EAP loader also refuses a file without certificates.
            let eap = radius_proto::eap::eap_tls::load_certificates_from_pem(path).ok();
            let upstream: Option<Vec<Vec<u8>>> = upstream
                .filter(|c| !c.is_empty())
                .map(|c| c.iter().map(|c| c.to_vec()).collect());
            assert!(
                eap == upstream,
                "{name}: the EAP loader differs from the streaming reader"
            );
        }
    }
}
