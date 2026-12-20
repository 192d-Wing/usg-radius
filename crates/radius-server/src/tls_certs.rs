//! Shared PEM loading for the TLS listeners (RadSec and the management API), so
//! certificate/key/CA loading lives in one place rather than being duplicated per
//! listener.

use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Load a certificate chain (leaf first) from a PEM file.
///
/// # Errors
/// Returns the underlying PEM parse error if the file is missing or malformed.
pub fn load_cert_chain(
    path: &str,
) -> Result<Vec<CertificateDer<'static>>, rustls::pki_types::pem::Error> {
    CertificateDer::pem_file_iter(path)?.collect()
}

/// Load a private key from a PEM file.
///
/// # Errors
/// Returns the underlying PEM parse error if the file is missing or malformed.
pub fn load_private_key(
    path: &str,
) -> Result<PrivateKeyDer<'static>, rustls::pki_types::pem::Error> {
    PrivateKeyDer::from_pem_file(path)
}

/// Build a [`RootCertStore`] from a PEM CA bundle, used as a trust anchor for
/// verifying peer certificates.
///
/// # Errors
/// [`RootStoreError`] if the bundle can't be read or a certificate is rejected.
pub fn load_root_store(path: &str) -> Result<RootCertStore, RootStoreError> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(path)? {
        roots.add(c?)?;
    }
    Ok(roots)
}

/// Error building a [`RootCertStore`] from a PEM CA bundle.
#[derive(Debug, thiserror::Error)]
pub enum RootStoreError {
    #[error("CA bundle PEM error: {0}")]
    Pem(#[from] rustls::pki_types::pem::Error),
    #[error("CA certificate rejected: {0}")]
    Cert(#[from] rustls::Error),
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
