//! Custom certificate verifier with CRL / OCSP revocation checking
//!
//! This module provides `RevocationCheckingVerifier`, a rustls
//! [`ClientCertVerifier`] that wraps the standard `WebPkiClientVerifier` and
//! adds certificate revocation checking.
//!
//! # Overview
//!
//! The verifier integrates into the rustls TLS handshake to check whether the
//! client (supplicant or NAS) certificate has been revoked. The flow is:
//!
//! 1. **Standard validation**: the wrapped WebPKI verifier checks the chain,
//!    expiry and signatures against the configured trust anchors.
//! 2. **Static CRLs**: CRL files preloaded from
//!    [`CrlConfig::static_crl_paths`](super::CrlConfig::static_crl_paths) are
//!    consulted first, matched to the certificate by issuer name.
//! 3. **CRL Distribution Points**: when no current static CRL covers the
//!    issuer and HTTP fetching is enabled, the CRL is fetched from the URLs in
//!    the certificate's CRL Distribution Points extension (with caching).
//! 4. **OCSP**: when the check mode asks for it, an OCSP request for the
//!    certificate is built against its issuer (taken from the handshake's
//!    intermediates or the configured issuer certificates) and sent to the
//!    responder named in the Authority Information Access extension.
//! 5. **Fail-open / fail-closed**: fetch, parse and freshness errors are
//!    handled per [`FallbackBehavior`]. A positive "revoked" answer always
//!    rejects, regardless of the fallback policy.
//!
//! # Example
//!
//! ```no_run
//! use radius_proto::revocation::{RevocationConfig, RevocationCheckingVerifier};
//! use rustls::ServerConfig;
//! use std::sync::Arc;
//!
//! # fn example(webpki: Arc<dyn rustls::server::danger::ClientCertVerifier>,
//! #            server_cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
//! #            server_key: rustls::pki_types::PrivateKeyDer<'static>)
//! #     -> Result<(), Box<dyn std::error::Error>> {
//! let revocation_config = RevocationConfig::default();
//!
//! // Wrap the WebPKI verifier built from the deployment's trust anchors.
//! let verifier = RevocationCheckingVerifier::with_webpki_verifier(revocation_config, webpki)?;
//!
//! let tls_config = ServerConfig::builder()
//!     .with_client_cert_verifier(Arc::new(verifier))
//!     .with_single_cert(server_cert_chain, server_key)?;
//! # Ok(())
//! # }
//! ```

use super::{
    cache::CrlCache,
    config::{FallbackBehavior, RevocationCheckMode, RevocationConfig},
    crl::{CrlInfo, check_crl_sign, crl_der_from_bytes},
    error::RevocationError,
    fetch::{CrlFetcher, extract_crl_distribution_points},
    ocsp::{CertId, OcspClient, OcspRequestBuilder, OcspResponse, ResponderAuthorization},
    ocsp_cache::OcspCache,
    shared::{Flights, Joined, Network, Verdict},
    signature::{default_algorithms, is_ca, split_signed, verify_signed_data},
};
use dashmap::DashMap;
use pki_types::{CertificateDer, UnixTime};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::server::{
    WebPkiClientVerifier,
    danger::{ClientCertVerified, ClientCertVerifier},
};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as RustlsError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use x509_parser::num_bigint::BigUint;

/// Length of the OCSP request nonce. RFC 9654 §2.1 (was RFC 8954) requires
/// clients to send at least 32 octets.
const OCSP_NONCE_LEN: usize = 32;

/// Longest chain (end entity, intermediates, trust anchor) the verifier will
/// link; matches the depth limits of common path builders.
const MAX_CHAIN_LEN: usize = 8;

/// Most complete certification paths checked for one handshake.
// TODO(gap): configured certificates count toward the path and extension
// budgets, so a `ca_path` bundle with many same-key renewals or bridge
// cross-certificates can exceed them (rejected regardless of the fail
// policy). See RFC-COMPLIANCE.md, Certificate Revocation.
const MAX_PATHS: usize = 8;

/// Most path extensions (dead ends included) explored for one handshake.
const MAX_PATH_NODES: usize = 32;

/// Most certificate signature verifications spent linking one handshake's
/// chain. An honest chain needs one per link; WebPKI itself budgets 100.
const MAX_SIGNATURE_CHECKS: usize = 64;

/// What a check needs a place in the [`NetworkGate`] for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPurpose {
    /// It sends a CRL or OCSP request.
    Request,
    /// It waits for the same request, which another check has sent.
    Wait,
}

/// Bounds how many checks use or wait for the network at once, and runs what
/// blocks, for the embedding server, which can thereby keep it off its async
/// workers.
///
/// See [`RevocationCheckingVerifier::with_network_gate`].
pub trait NetworkGate: std::fmt::Debug + Send + Sync {
    /// A place for `purpose`, given back when it is dropped, or `None` to
    /// refuse. A refusal rejects the certificate
    /// ([`RevocationError::CheckLimitReached`]), whatever the fail policy.
    ///
    /// Must neither block nor call the verifier: it is called with a lock
    /// held. `certificate` stands for the end-entity certificate the peer
    /// presented, also for the requests that its intermediates and OCSP
    /// responders need, since the peer chooses those. It is opaque: compare
    /// it, never log it.
    fn admit(&self, certificate: &[u8], purpose: NetworkPurpose) -> Option<Box<dyn Send>>;

    /// Run `wait`, which blocks until one CRL or OCSP request is answered or
    /// times out, before returning. Called with a place held. Returning
    /// without having run it refuses, as [`NetworkGate::admit`] does.
    fn block(&self, wait: &mut dyn FnMut());
}

/// What stays the same through the check of one peer's chain.
#[derive(Clone, Copy)]
struct Check<'a> {
    /// The end-entity certificate, as [`NetworkGate::admit`] gets it.
    certificate: &'a [u8],
    now: UnixTime,
}

/// What a CRL request is for. It holds everything the shared work depends on:
/// where the CRL comes from, and the Name and key it is verified with.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CrlKey {
    url: String,
    issuer_name: Vec<u8>,
    issuer_spki: Vec<u8>,
}

/// A downloaded CRL, verified for the key of its request.
#[derive(Debug, Clone)]
struct SharedCrl {
    crl: Arc<CrlInfo>,
    /// It was current and not stale when it arrived, for the check that
    /// downloaded it.
    accepted: bool,
}

/// What an OCSP request is for. The CertID has a hash of the issuer's key
/// but not its algorithm, which the signature check also uses; hence the SPKI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OcspKey {
    url: String,
    issuer_spki: Vec<u8>,
    cert_id: Vec<u8>,
}

/// A verified OCSP response, before the checks each participant makes itself.
#[derive(Debug)]
struct OcspAnswer {
    response: OcspResponse,
    authorization: ResponderAuthorization,
    /// It may answer later checks too.
    cacheable: bool,
}

impl OcspAnswer {
    /// The responder certificate whose own status decides whether the answer
    /// counts. RFC 6960 §4.2.2.2.1: id-pkix-ocsp-nocheck exempts it (and only
    /// it) from revocation checking.
    fn responder_to_check(&self) -> Option<&[u8]> {
        match &self.authorization {
            ResponderAuthorization::Delegated {
                certificate,
                nocheck: false,
            } => Some(certificate),
            _ => None,
        }
    }
}

/// A CRL file preloaded from `CrlConfig::static_crl_paths`.
#[derive(Debug)]
struct StaticCrl {
    /// File the CRL was read from (for messages)
    path: String,
    /// DER of the CRL, kept to verify its signature once the issuer is known
    der: Vec<u8>,
    /// Parsed CRL (unverified until `verified_with` is set)
    info: CrlInfo,
    /// SubjectPublicKeyInfo the signature was verified with
    verified_with: Mutex<Option<Vec<u8>>>,
}

/// Custom certificate verifier with CRL and OCSP revocation checking
///
/// This verifier wraps a `WebPkiClientVerifier` and adds CRL and/or OCSP
/// checking. It implements rustls's `ClientCertVerifier` trait to integrate
/// into the TLS handshake.
///
/// # What is trusted
///
/// After the wrapped verifier accepts the chain, this verifier rebuilds it
/// from the end-entity certificate through the peer's intermediates to one of
/// the issuer certificates given to [`Self::with_issuer_certificates`] (the
/// trust anchors), linking each step by name *and* signature. Every
/// certificate in that chain except the anchor is then checked, each against
/// its own issuer:
///
/// - a CRL is used only if its signature verifies with the issuer's key, its
///   issuer Name matches, the issuer's keyUsage (if present) permits cRLSign,
///   it is current, and its crlNumber is not lower than one already accepted
///   for that issuer (RFC 5280 §5.2.3, §6.3.3);
/// - an OCSP response is used only if it answers the requested CertID and is
///   signed by the issuer or by a delegated responder certificate the issuer
///   issued with id-kp-OCSPSigning (RFC 6960 §3.2, §4.2.2.2).
///
/// A CRL or response that fails these checks is not evidence of anything: it
/// is treated like an unreachable source and handled by the fail policy.
///
/// # Behavior Modes
///
/// - **Fail-Open**: If a CRL/OCSP fetch, parse, signature or freshness check
///   fails, allow the authentication (a warning is printed)
/// - **Fail-Closed**: If a CRL/OCSP check cannot be completed, reject the
///   authentication (secure default)
///
/// A certificate that a verified CRL or OCSP response reports as revoked is
/// always rejected, and so is one whose check a [`NetworkGate`] refused or
/// waited for a request that did not end.
///
/// # Caching
///
/// Fetched CRLs and OCSP responses are cached, after verification, with
/// configurable TTL to avoid repeated HTTP fetches. Caches are thread-safe and
/// shared across all TLS connections. Static CRL files are parsed once, when
/// the verifier is built, and their signatures verified on first use.
///
/// Checks that need the same CRL or OCSP response at the same time share one
/// request, and its failure. Each then applies the rules above itself.
#[derive(Debug)]
pub struct RevocationCheckingVerifier {
    /// Underlying WebPki verifier for standard validation
    webpki_verifier: Arc<dyn ClientCertVerifier>,

    /// Revocation checking configuration
    config: RevocationConfig,

    /// CRLs preloaded from `CrlConfig::static_crl_paths`, highest crlNumber
    /// first
    static_crls: Vec<StaticCrl>,

    /// DER certificates trusted to issue the client certificates (the trust
    /// anchors). Chains are linked to these, and CRL/OCSP signatures are only
    /// trusted when they chain to one of them.
    issuer_certs: Vec<Vec<u8>>,

    /// Signature algorithms for CRL, OCSP and certificate-link signatures
    algorithms: WebPkiSupportedAlgorithms,

    /// Highest crlNumber accepted per CRL issuer: its DER Name and the
    /// SubjectPublicKeyInfo that verified the CRL (a CA rekeyed under the
    /// same Name may number each key's CRLs separately)
    crl_numbers: DashMap<(Vec<u8>, Vec<u8>), BigUint>,

    /// CRL cache (thread-safe)
    crl_cache: Arc<CrlCache>,

    /// HTTP fetcher for CRLs
    crl_fetcher: Option<CrlFetcher>,

    /// OCSP response cache (thread-safe)
    ocsp_cache: Option<Arc<OcspCache>>,

    /// OCSP client for querying responders
    ocsp_client: Option<OcspClient>,

    /// CRL downloads that are running
    crl_flights: Flights<CrlKey, SharedCrl>,

    /// OCSP requests that are running
    ocsp_flights: Flights<OcspKey, Arc<OcspAnswer>>,

    /// Bounds and runs the network requests; `None` runs them on the calling
    /// thread, without a bound
    gate: Option<Arc<dyn NetworkGate>>,
}

impl RevocationCheckingVerifier {
    /// Create a new revocation-checking verifier over an **empty** trust store.
    ///
    /// This exists for API symmetry; because rustls refuses to build a client
    /// verifier without trust anchors, it always fails. Build the WebPKI
    /// verifier from your CA bundle and use [`Self::with_webpki_verifier`].
    pub fn new(config: RevocationConfig) -> Result<Self, RevocationError> {
        let webpki_verifier =
            WebPkiClientVerifier::builder(Arc::new(rustls::RootCertStore::empty()))
                .build()
                .map_err(|e| {
                    RevocationError::ConfigError(format!("Failed to create WebPki verifier: {}", e))
                })?;
        Self::with_webpki_verifier(config, webpki_verifier)
    }

    /// Create a verifier that wraps an existing WebPKI client verifier.
    ///
    /// Static CRL files named in `config.crl_config.static_crl_paths` are read
    /// and parsed here (PEM or DER); a missing or malformed file is an error so
    /// that a misconfigured deployment fails at startup rather than silently
    /// skipping revocation checks. Their signatures are verified on first use,
    /// against the issuer found in the chain being checked.
    ///
    /// Revocation checking also needs the trust anchors: call
    /// [`Self::with_issuer_certificates`]. Without them no chain can be linked
    /// and every check is inconclusive (rejected under fail-closed).
    pub fn with_webpki_verifier(
        config: RevocationConfig,
        webpki_verifier: Arc<dyn ClientCertVerifier>,
    ) -> Result<Self, RevocationError> {
        let uses_crl = mode_uses_crl(config.check_mode);
        let uses_ocsp = matches!(
            config.check_mode,
            RevocationCheckMode::OcspOnly
                | RevocationCheckMode::PreferOcsp
                | RevocationCheckMode::Both
        );

        let mut static_crls = if uses_crl {
            config
                .crl_config
                .static_crl_paths
                .iter()
                .map(|path| load_static_crl(path))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        // Consult the newest CRL of an issuer first.
        static_crls.sort_by(|a, b| b.info.crl_number.cmp(&a.info.crl_number));

        let crl_cache = CrlCache::new(config.crl_config.max_cache_entries.max(1));

        let crl_fetcher = if uses_crl && config.crl_config.enable_http_fetch {
            Some(CrlFetcher::with_max_size(
                config.crl_config.http_timeout_secs,
                config.crl_config.max_crl_size_bytes,
            )?)
        } else {
            None
        };

        let (ocsp_cache, ocsp_client) = if uses_ocsp {
            (
                Some(OcspCache::with_max_ttl(
                    config.ocsp_config.max_cache_entries.max(1),
                    Duration::from_secs(config.ocsp_config.cache_ttl_secs),
                )),
                Some(OcspClient::new(config.ocsp_config.http_timeout_secs)?),
            )
        } else {
            (None, None)
        };

        let crl_flights = Flights::new(Duration::from_secs(config.crl_config.http_timeout_secs));
        let ocsp_flights = Flights::new(Duration::from_secs(config.ocsp_config.http_timeout_secs));

        Ok(Self {
            webpki_verifier,
            config,
            static_crls,
            issuer_certs: Vec::new(),
            algorithms: default_algorithms(),
            crl_numbers: DashMap::new(),
            crl_cache,
            crl_fetcher,
            ocsp_cache,
            ocsp_client,
            crl_flights,
            ocsp_flights,
            gate: None,
        })
    }

    /// Provide the DER certificates trusted to issue the client certificates
    /// (normally the trust anchors the WebPKI verifier was built from).
    ///
    /// They anchor the chain the revocation checks walk: a CRL or OCSP
    /// response is trusted only if its signature chains to one of these
    /// (RFC 5280 §6.3.3, RFC 6960 §3.2). OCSP requests also identify the
    /// certificate by hashes of its issuer's name and key (RFC 6960 §4.1.1),
    /// and EAP supplicants and NAS devices usually present only their
    /// end-entity certificate, so the issuer generally has to come from here.
    pub fn with_issuer_certificates(mut self, certs: Vec<Vec<u8>>) -> Self {
        self.issuer_certs = certs;
        self
    }

    /// Verify CRL, OCSP and certificate-link signatures with these
    /// algorithms instead of rustls's aws-lc-rs defaults (for example the
    /// `signature_verification_algorithms` of the deployment's FIPS
    /// `CryptoProvider`).
    pub fn with_signature_verification_algorithms(
        mut self,
        algorithms: WebPkiSupportedAlgorithms,
    ) -> Self {
        self.algorithms = algorithms;
        self
    }

    /// Bound and run every CRL and OCSP network request, and every wait for
    /// one that another check has sent, with `gate`. Checks that a static CRL
    /// or a cached answer decides do not reach it.
    pub fn with_network_gate(mut self, gate: Arc<dyn NetworkGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Number of static CRLs loaded at construction.
    pub fn static_crl_count(&self) -> usize {
        self.static_crls.len()
    }

    /// The revocation configuration this verifier enforces.
    pub fn config(&self) -> &RevocationConfig {
        &self.config
    }

    /// Check every certificate of the peer's chain except the trust anchor.
    ///
    /// This is the transport-agnostic entry point: the [`ClientCertVerifier`]
    /// impl below calls it for peer (supplicant / NAS) certificates, and
    /// radius-server's outbound RadSec `ServerCertVerifier` calls it for the
    /// home server's certificate after WebPKI chain and name validation.
    /// Nothing in here depends on which end of the handshake the certificate
    /// came from.
    ///
    /// When more than one path links the end entity to a configured issuer
    /// (a CA renewed under the same Name and key, cross-certificates), every
    /// path is checked and any revoked link rejects: the handshake may have
    /// been validated over any of them.
    ///
    /// # Returns
    ///
    /// * `Ok(())` - Nothing is revoked (or a check failed under fail-open)
    /// * `Err(RevocationError)` - A certificate is revoked OR a check failed
    ///   under fail-closed
    pub fn check_chain(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        now: UnixTime,
    ) -> Result<(), RevocationError> {
        if self.config.check_mode == RevocationCheckMode::Disabled {
            return Ok(());
        }
        let paths = match self.build_paths(end_entity, intermediates, now) {
            Ok(paths) => paths,
            // More candidate paths than the bound: the peer controls the
            // intermediates, so this must not turn into "allowed" under
            // fail-open.
            Err(e @ RevocationError::PathBudgetExceeded(_)) => return Err(e),
            Err(e) => return self.handle_error(e),
        };
        // Issuer Name and serial number name the certificate. Its encoding
        // would not do: an ECDSA signature has a second valid form, so one
        // certificate would count as two. A DER Name ends where its length
        // says, so the two parts cannot be confused.
        let (mut certificate, serial) = extract_issuer_and_serial(end_entity)?;
        certificate.extend_from_slice(&serial);
        let check = Check {
            certificate: &certificate,
            now,
        };
        let mut checked: Vec<(&[u8], &[u8])> = Vec::new();
        for path in &paths {
            for link in path.windows(2) {
                let pair = (link[0], link[1]);
                if !checked.contains(&pair) {
                    self.check_revocation(pair.0, pair.1, check)?;
                    checked.push(pair);
                }
            }
        }
        Ok(())
    }

    /// Every path that links `end_entity` to a configured issuer
    /// certificate, each `[end_entity, ..., anchor]`; every element but the
    /// anchor is then checked for revocation.
    ///
    /// - Each step requires the issuer's subject to equal the certificate's
    ///   issuer Name *and* the certificate's signature to verify with the
    ///   issuer's key, so a certificate the peer made up cannot stand in for
    ///   the real issuer.
    /// - Anchors are the self-issued certificates of
    ///   [`Self::with_issuer_certificates`]. Other configured certificates (an
    ///   issuing CA placed in the bundle next to its root) are linked further
    ///   like intermediates, so they are checked too; a path that cannot be
    ///   extended to an anchor ends at the furthest configured certificate on
    ///   it, which is then the anchor (a peer that appends its root to a chain
    ///   anchored at a configured issuing CA does not make it unlinkable).
    ///   Configured certificates are trusted as configured, like WebPKI
    ///   trusts its anchors, whatever their validity period.
    /// - A peer intermediate counts only if it is a CA (basicConstraints cA)
    ///   within its validity period at `now`, the criteria WebPKI applies to
    ///   the intermediates of the path it validated.
    /// - The peer controls the intermediates, so the work is bounded: each
    ///   certificate is parsed once, each (certificate, issuer) signature is
    ///   verified at most once, and more than [`MAX_SIGNATURE_CHECKS`]
    ///   signature verifications, [`MAX_PATH_NODES`] path extensions or
    ///   [`MAX_PATHS`] complete paths is [`RevocationError::PathBudgetExceeded`],
    ///   which rejects regardless of the fail policy.
    fn build_paths<'a>(
        &'a self,
        end_entity: &'a [u8],
        intermediates: &[&'a [u8]],
        now: UnixTime,
    ) -> Result<Vec<Vec<&'a [u8]>>, RevocationError> {
        let ee = PathCert::parse(end_entity, false).ok_or_else(|| {
            RevocationError::CertificateError("Failed to parse certificate".to_string())
        })?;
        // Arena: [end entity, configured certificates..., peer intermediates...]
        let mut certs = vec![ee];
        for der in self.issuer_certs.iter().map(Vec::as_slice) {
            if !certs.iter().any(|c| c.der == der)
                && let Some(cert) = PathCert::parse(der, true)
            {
                certs.push(cert);
            }
        }
        for &der in intermediates {
            if !certs.iter().any(|c| c.der == der)
                && let Some(cert) = PathCert::parse(der, false)
                && cert.usable_intermediate_at(now)
            {
                certs.push(cert);
            }
        }

        let mut links = LinkCache::new(&self.algorithms, &certs);
        let mut paths: Vec<Vec<usize>> = Vec::new();
        let mut pending: Vec<Vec<usize>> = vec![vec![0]];
        let mut expansions = 0usize;
        while let Some(path) = pending.pop() {
            expansions += 1;
            if expansions > MAX_PATH_NODES {
                return Err(RevocationError::PathBudgetExceeded(format!(
                    "more than {MAX_PATH_NODES} path extensions"
                )));
            }
            let current = path[path.len() - 1];

            // TODO(gap): a node that links to a self-issued anchor is not
            // extended through its other issuers, so a cross-certificate the
            // peer sent next to such an anchor (WebPKI may validate through
            // it, e.g. after a name-constraint failure on the anchor) is not
            // checked. See RFC-COMPLIANCE.md, Certificate Revocation.
            let mut anchor = None;
            for (index, cert) in certs.iter().enumerate() {
                if cert.anchor && links.issued_by(current, index)? {
                    anchor = Some(index);
                    break;
                }
            }
            let complete = if let Some(anchor) = anchor {
                let mut path = path.clone();
                path.push(anchor);
                Some(path)
            } else {
                let mut next = Vec::new();
                if path.len() < MAX_CHAIN_LEN {
                    for (index, cert) in certs.iter().enumerate() {
                        if index != 0
                            && !cert.anchor
                            && !path.contains(&index)
                            && links.issued_by(current, index)?
                        {
                            next.push(index);
                        }
                    }
                }
                if next.is_empty() {
                    // Dead end: end at the furthest configured certificate.
                    path.iter()
                        .rposition(|&index| certs[index].configured)
                        .filter(|&at| at > 0)
                        .map(|at| path[..=at].to_vec())
                } else {
                    for index in next {
                        let mut extended = path.clone();
                        extended.push(index);
                        pending.push(extended);
                    }
                    None
                }
            };
            if let Some(complete) = complete
                && !paths.contains(&complete)
            {
                paths.push(complete);
                if paths.len() > MAX_PATHS {
                    return Err(RevocationError::PathBudgetExceeded(format!(
                        "more than {MAX_PATHS} certification paths"
                    )));
                }
            }
        }
        if paths.is_empty() {
            return Err(RevocationError::CertificateError(
                "cannot link the certificate to a configured issuer certificate, so its \
                 revocation status cannot be verified"
                    .to_string(),
            ));
        }
        Ok(paths
            .into_iter()
            .map(|path| path.into_iter().map(|index| certs[index].der).collect())
            .collect())
    }

    /// Check one certificate, issued by `issuer`, per the configured mode:
    /// - OcspOnly: Check OCSP only
    /// - CrlOnly: Check CRL only
    /// - PreferOcsp: Try OCSP first, fall back to CRL when OCSP cannot answer
    /// - Both: Check both OCSP and CRL (fail if either indicates revoked)
    fn check_revocation(
        &self,
        cert_der: &[u8],
        issuer_der: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        match self.config.check_mode {
            RevocationCheckMode::Disabled => Ok(()),

            RevocationCheckMode::OcspOnly => {
                // OCSP only: an inconclusive answer falls to the fail policy.
                match self.ocsp_status(cert_der, issuer_der, check) {
                    Ok(()) => Ok(()),
                    Err(e) if is_final(&e) => Err(e),
                    Err(e) => self.handle_error(e),
                }
            }

            RevocationCheckMode::CrlOnly => self.check_crl(cert_der, issuer_der, check),

            RevocationCheckMode::PreferOcsp => {
                // Try OCSP first; anything but a definite answer falls back to CRL.
                match self.ocsp_status(cert_der, issuer_der, check) {
                    Ok(()) => Ok(()),
                    Err(e) if is_final(&e) => Err(e),
                    Err(_) => {
                        // The reason is not logged: it can carry certificate
                        // identifiers; the CRL outcome decides.
                        eprintln!("OCSP check inconclusive, trying CRL");
                        self.check_crl(cert_der, issuer_der, check)
                    }
                }
            }

            RevocationCheckMode::Both => {
                // Check both OCSP and CRL. `check_crl` already applies the fail
                // policy to its own errors; OCSP errors are handled here.
                let ocsp_result = self.ocsp_status(cert_der, issuer_der, check);
                if let Err(e) = &ocsp_result
                    && is_final(e)
                {
                    return ocsp_result;
                }
                let crl_result = self.check_crl(cert_der, issuer_der, check);

                match (ocsp_result, crl_result) {
                    (_, Err(RevocationError::CertificateRevoked(_))) => {
                        Err(RevocationError::CertificateRevoked(
                            "Certificate revoked (CRL)".to_string(),
                        ))
                    }
                    (Ok(()), Ok(())) => Ok(()),
                    // CRL failed under fail-closed: reject.
                    (_, Err(e)) => Err(e),
                    // OCSP inconclusive but CRL answered: the CRL answer stands.
                    (Err(_), Ok(())) => {
                        eprintln!("OCSP check inconclusive, CRL check passed");
                        Ok(())
                    }
                }
            }
        }
    }

    /// CRL check with the fail policy applied to inconclusive outcomes.
    fn check_crl(
        &self,
        cert_der: &[u8],
        issuer_der: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        match self.crl_status(cert_der, issuer_der, check) {
            Ok(()) => Ok(()),
            Err(e) if is_final(&e) => Err(e),
            Err(e) => self.handle_error(e),
        }
    }

    /// Raw CRL outcome for `cert_der`, issued by `issuer_der`.
    ///
    /// Static CRLs for the certificate's issuer are consulted first. When
    /// none is usable, the CRL Distribution Points are fetched (if HTTP
    /// fetching is enabled). A CRL is usable only when its signature verifies
    /// with the issuer's key, it is current, and its crlNumber is not stale.
    fn crl_status(
        &self,
        cert_der: &[u8],
        issuer_der: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        let (issuer_name, serial) = extract_issuer_and_serial(cert_der)?;
        // Before anything that was verified for another check is used. Two CA
        // certificates can have the same Name and key but not the same
        // keyUsage, and the peer chooses which of them it sends.
        let issuer_spki = crl_signer_key(issuer_der)?;

        // 1. Static CRLs for this issuer.
        let mut last_error: Option<RevocationError> = None;
        for crl in self
            .static_crls
            .iter()
            .filter(|c| c.info.issuer_raw == issuer_name)
        {
            match self.accept_static_crl(crl, issuer_der, &issuer_spki, check.now) {
                Ok(()) => return lookup(&crl.info, &serial),
                Err(e) => last_error = Some(e),
            }
        }

        // 2. CRL Distribution Points (HTTP fetch, cached).
        if self.crl_fetcher.is_some() {
            let distribution_points = match extract_crl_distribution_points(cert_der) {
                Ok(points) => points,
                // No distribution points: an unusable static CRL (if any) is
                // the more useful error to report.
                Err(e) => return Err(last_error.unwrap_or(e)),
            };

            for url in &distribution_points {
                match self.check_crl_from_url(
                    url,
                    &issuer_name,
                    &serial,
                    issuer_der,
                    &issuer_spki,
                    check,
                ) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_final(&e) => return Err(e),
                    Err(e) => last_error = Some(e),
                }
            }

            return Err(last_error.unwrap_or_else(|| {
                RevocationError::DistributionPointError("No valid CRL found".to_string())
            }));
        }

        // 3. Static files only, none usable for this issuer.
        Err(last_error.unwrap_or_else(|| {
            RevocationError::ConfigError(format!(
                "no static CRL configured for issuer {} and HTTP fetching is disabled",
                display_subject(issuer_der)
            ))
        }))
    }

    /// Verify a static CRL against `issuer_der` (once per issuer key) and
    /// accept it.
    fn accept_static_crl(
        &self,
        crl: &StaticCrl,
        issuer_der: &[u8],
        issuer_spki: &[u8],
        now: UnixTime,
    ) -> Result<(), RevocationError> {
        {
            let mut verified = crl
                .verified_with
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if verified.as_deref() != Some(issuer_spki) {
                crl.info
                    .check_signature(&crl.der, issuer_der, &self.algorithms)
                    .map_err(|e| match e {
                        RevocationError::InvalidSignature(why) => {
                            RevocationError::InvalidSignature(format!(
                                "static CRL file {}: {why}",
                                crl.path
                            ))
                        }
                        other => other,
                    })?;
                *verified = Some(issuer_spki.to_vec());
            }
        }
        self.accept_crl(&crl.info, issuer_spki, now)
    }

    /// Freshness and crlNumber checks for a CRL whose signature has been
    /// verified.
    fn accept_crl(
        &self,
        crl: &CrlInfo,
        issuer_spki: &[u8],
        now: UnixTime,
    ) -> Result<(), RevocationError> {
        crl.validate_current(to_chrono(now))?;
        self.record_crl_number(crl, issuer_spki)
    }

    /// RFC 5280 §5.2.3: CRL numbers increase monotonically per issuer. Refuse
    /// a CRL older than the newest one already accepted for its issuer, so a
    /// replayed (still unexpired) CRL cannot hide a later revocation.
    fn record_crl_number(&self, crl: &CrlInfo, issuer_spki: &[u8]) -> Result<(), RevocationError> {
        use dashmap::mapref::entry::Entry;

        match (
            self.crl_numbers
                .entry((crl.issuer_raw.clone(), issuer_spki.to_vec())),
            &crl.crl_number,
        ) {
            (Entry::Occupied(mut seen), Some(number)) => {
                if number < seen.get() {
                    return Err(RevocationError::StaleCrl(format!(
                        "crlNumber {number} from {} is lower than the accepted {}",
                        crl.issuer,
                        seen.get()
                    )));
                }
                if number > seen.get() {
                    *seen.get_mut() = number.clone();
                }
                Ok(())
            }
            (Entry::Occupied(seen), None) => Err(RevocationError::StaleCrl(format!(
                "CRL from {} has no crlNumber after crlNumber {} was accepted",
                crl.issuer,
                seen.get()
            ))),
            (Entry::Vacant(slot), Some(number)) => {
                slot.insert(number.clone());
                Ok(())
            }
            (Entry::Vacant(_), None) => Ok(()),
        }
    }

    /// The verdict of a cached CRL, if there is one that can be used.
    ///
    /// It was verified when it was fetched; reuse it only for the same issuer
    /// key, and only while it is current and not stale.
    fn cached_crl_verdict(
        &self,
        url: &str,
        issuer_name: &[u8],
        issuer_spki: &[u8],
        serial: &[u8],
        now: UnixTime,
    ) -> Option<Verdict> {
        let crl = self.crl_cache.get(url)?;
        let usable = crl.is_verified_by(issuer_spki)
            && crl.issuer_raw == issuer_name
            && self.accept_crl(&crl, issuer_spki, now).is_ok();
        usable.then(|| lookup(&crl, serial))
    }

    /// Check a certificate serial against the CRL at `url` (cache first).
    fn check_crl_from_url(
        &self,
        url: &str,
        issuer_name: &[u8],
        serial: &[u8],
        issuer_der: &[u8],
        issuer_spki: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        let cached = || self.cached_crl_verdict(url, issuer_name, issuer_spki, serial, check.now);
        if let Some(verdict) = cached() {
            return verdict;
        }

        let fetcher = self
            .crl_fetcher
            .as_ref()
            .ok_or_else(|| RevocationError::FetchError("HTTP fetching is disabled".to_string()))?;
        let key = CrlKey {
            url: url.to_string(),
            issuer_name: issuer_name.to_vec(),
            issuer_spki: issuer_spki.to_vec(),
        };
        let fetch = || {
            let crl_der = crl_der_from_bytes(&fetcher.fetch_crl(url)?)?;
            let crl = CrlInfo::parse_and_verify(&crl_der, issuer_der, &self.algorithms)?;
            let crl = Arc::new(crl);
            let accepted = self.accept_crl(&crl, issuer_spki, check.now).is_ok();
            if accepted {
                self.crl_cache.insert(
                    url.to_string(),
                    Arc::clone(&crl),
                    Duration::from_secs(self.config.crl_config.cache_ttl_secs),
                );
            }
            Ok(SharedCrl { crl, accepted })
        };
        match self
            .crl_flights
            .join(key, self.network(check), cached, fetch)?
        {
            Joined::Cached(verdict) => verdict,
            Joined::Answer(shared) => {
                self.shared_crl_verdict(&shared, issuer_spki, serial, check.now)
            }
        }
    }

    /// The verdict of a CRL that was downloaded for this check or for another
    /// one at the same time. Each check decides at its own time whether the
    /// CRL is current and not stale, and only then does it pass a certificate.
    ///
    /// A revocation needs less: that the CRL was accepted when it arrived. A
    /// newer CRL of the issuer, accepted since, must not turn "revoked" into
    /// an inconclusive answer, which fail-open would allow.
    fn shared_crl_verdict(
        &self,
        shared: &SharedCrl,
        issuer_spki: &[u8],
        serial: &[u8],
        now: UnixTime,
    ) -> Verdict {
        match self.accept_crl(&shared.crl, issuer_spki, now) {
            Err(_) if shared.accepted && shared.crl.is_revoked(serial) => Err(revoked(serial)),
            Err(e) => Err(e),
            Ok(()) => lookup(&shared.crl, serial),
        }
    }

    /// The network, as `check` may use it.
    fn network<'a>(&'a self, check: Check<'a>) -> Network<'a> {
        Network {
            gate: self.gate.as_deref(),
            certificate: check.certificate,
        }
    }

    /// Raw OCSP outcome for `cert_der`, issued by `issuer_der`. Callers
    /// decide how an inconclusive result (no responder URL, HTTP failure,
    /// malformed, unverifiable or unauthorized response) is handled.
    fn ocsp_status(
        &self,
        cert_der: &[u8],
        issuer_der: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        let ocsp_client = self.ocsp_client.as_ref().ok_or_else(|| {
            RevocationError::ConfigError("OCSP client not initialized".to_string())
        })?;
        let ocsp_cache = self.ocsp_cache.as_ref().ok_or_else(|| {
            RevocationError::ConfigError("OCSP cache not initialized".to_string())
        })?;

        let request_builder = OcspRequestBuilder::new(cert_der, issuer_der)?;
        let cert_id = request_builder.cert_id();
        // Keyed by the whole CertID (issuer key and name hashes plus serial):
        // a serial number alone is only unique per issuer.
        let cache_key = cert_id.cache_key();

        // Cached (already verified) response first.
        let cached = || {
            let response = ocsp_cache.get(&cache_key)?;
            self.check_ocsp_response_current(&response, check.now)
                .is_ok()
                .then(|| self.check_ocsp_response_status(&response))
        };
        if let Some(verdict) = cached() {
            return verdict;
        }

        let ocsp_url = OcspClient::extract_ocsp_url(cert_der)?;
        let key = OcspKey {
            url: ocsp_url.clone(),
            issuer_spki: subject_public_key_info(issuer_der)?,
            cert_id: cache_key.clone(),
        };
        // RFC 9654 §2.1 (was RFC 8954): the nonce ties a response to the
        // request it answers, so each request that is sent has one of its
        // own, and the check that sent it compares it. What is shared
        // afterwards is the verified statement about the same CertID, not the
        // exchange. It is as recent as the request, which was sent at most
        // one flight limit (fetch timeout plus margin) before a check joined
        // it. A response without a nonce is one that a request of its own
        // would have accepted too, by thisUpdate and nextUpdate; it is shared
        // with those who wait, but never cached.
        let ask = || {
            let mut request_builder = request_builder;
            let nonce = self.config.ocsp_config.enable_nonce.then(|| {
                use rand::RngExt;
                rand::rng().random::<[u8; OCSP_NONCE_LEN]>().to_vec()
            });
            if let Some(nonce) = &nonce {
                request_builder = request_builder.with_nonce(nonce.clone());
            }
            let response_der = ocsp_client.query(
                &ocsp_url,
                &request_builder.build()?,
                self.config.ocsp_config.max_response_size_bytes,
            )?;
            let answer = self.verify_ocsp_response(
                &response_der,
                &cert_id,
                issuer_der,
                nonce.as_deref(),
                check.now,
            )?;
            // An answer that still depends on the responder's own status is
            // cached by the checks that establish it, below.
            if answer.cacheable && answer.responder_to_check().is_none() {
                ocsp_cache.insert(cache_key.clone(), answer.response.clone());
            }
            Ok(Arc::new(answer))
        };
        match self
            .ocsp_flights
            .join(key, self.network(check), cached, ask)?
        {
            Joined::Cached(verdict) => verdict,
            Joined::Answer(answer) => {
                self.accept_ocsp_answer(&answer, issuer_der, check)?;
                if answer.cacheable && answer.responder_to_check().is_some() {
                    ocsp_cache.insert(cache_key.clone(), answer.response.clone());
                }
                self.check_ocsp_response_status(&answer.response)
            }
        }
    }

    /// Verify an OCSP response for `cert_id` (RFC 6960 §3.2) and its nonce
    /// (RFC 9654 §2.1, was RFC 8954): the part of its evaluation that is the
    /// same for every check that asked. [`Self::accept_ocsp_answer`] is the
    /// rest.
    fn verify_ocsp_response(
        &self,
        response_der: &[u8],
        cert_id: &CertId,
        issuer_der: &[u8],
        nonce: Option<&[u8]>,
        now: UnixTime,
    ) -> Result<OcspAnswer, RevocationError> {
        let (response, authorization) = OcspResponse::parse_verified(
            response_der,
            cert_id,
            issuer_der,
            &self.algorithms,
            to_system_time(now),
            self.ocsp_max_age(),
        )?;

        // RFC 9654 §2.1 (was RFC 8954): a response that carries a nonce must
        // echo ours. A responder that omits the nonce (pre-produced responses)
        // is tolerated, but the response is then not cached beyond this
        // request.
        let cacheable = match (nonce, &response.nonce) {
            (Some(sent), Some(got)) if sent != got.as_slice() => {
                return Err(RevocationError::OcspError(
                    "OCSP response nonce mismatch".to_string(),
                ));
            }
            (Some(_), None) => false,
            _ => true,
        };
        Ok(OcspAnswer {
            response,
            authorization,
            cacheable,
        })
    }

    /// Whether a verified answer counts for `check`: its responder is not
    /// revoked, and it is current. Each check establishes this itself, with
    /// its own places in the gate and its own time.
    ///
    /// "Revoked" need not be current any more: it was when the response was
    /// verified for the request ([`Self::verify_ocsp_response`]). That its
    /// time has run out since, while this check waited, must not turn it into
    /// an inconclusive answer, which fail-open would allow.
    fn accept_ocsp_answer(
        &self,
        answer: &OcspAnswer,
        issuer_der: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        if let Some(responder) = answer.responder_to_check() {
            // First: the answer of a revoked responder revokes nobody.
            self.check_responder_certificate(responder, issuer_der, check)?;
        }
        if answer.response.is_revoked() {
            return Ok(());
        }
        self.check_ocsp_response_current(&answer.response, check.now)
    }

    /// Is a verified response current at `now` (RFC 6960 §3.2 items 5 and 6)?
    fn check_ocsp_response_current(
        &self,
        response: &OcspResponse,
        now: UnixTime,
    ) -> Result<(), RevocationError> {
        let now = to_system_time(now);
        if response.is_fresh_at(now) && response.is_within_max_age(now, self.ocsp_max_age()) {
            Ok(())
        } else {
            Err(RevocationError::OcspError(
                "OCSP response is not current (thisUpdate/nextUpdate)".to_string(),
            ))
        }
    }

    /// Longest age of an OCSP response that has no nextUpdate.
    fn ocsp_max_age(&self) -> Duration {
        Duration::from_secs(self.config.ocsp_config.cache_ttl_secs)
    }

    /// Revocation status of a delegated OCSP responder certificate that lacks
    /// id-pkix-ocsp-nocheck, from the issuer's CRL. Any outcome but "not
    /// revoked" makes the response unusable (never "subject revoked").
    fn check_responder_certificate(
        &self,
        responder_der: &[u8],
        issuer_der: &[u8],
        check: Check<'_>,
    ) -> Result<(), RevocationError> {
        if !mode_uses_crl(self.config.check_mode) {
            return Err(RevocationError::OcspError(
                "delegated OCSP responder certificate lacks id-pkix-ocsp-nocheck and no CRL \
                 source is configured to check it"
                    .to_string(),
            ));
        }
        match self.crl_status(responder_der, issuer_der, check) {
            Ok(()) => Ok(()),
            // First: a revoked responder does not mean a revoked subject.
            Err(RevocationError::CertificateRevoked(_)) => Err(RevocationError::OcspError(
                "OCSP responder certificate is revoked".to_string(),
            )),
            Err(e) if is_final(&e) => Err(e),
            Err(e) => Err(RevocationError::OcspError(format!(
                "revocation status of the OCSP responder certificate is unknown: {e}"
            ))),
        }
    }

    /// Check OCSP response status
    fn check_ocsp_response_status(&self, response: &OcspResponse) -> Result<(), RevocationError> {
        use super::ocsp::{CertificateStatus, OcspResponseStatus};

        if response.status != OcspResponseStatus::Successful {
            return Err(RevocationError::OcspError(format!(
                "OCSP responder returned error status: {:?}",
                response.status
            )));
        }

        match &response.cert_status {
            Some(CertificateStatus::Good) => Ok(()),
            Some(CertificateStatus::Revoked { .. }) => Err(RevocationError::CertificateRevoked(
                "Certificate revoked (OCSP)".to_string(),
            )),
            Some(CertificateStatus::Unknown) => Err(RevocationError::OcspError(
                "OCSP responder returned 'unknown' status".to_string(),
            )),
            None => Err(RevocationError::OcspError(
                "OCSP response missing certificate status".to_string(),
            )),
        }
    }

    /// Handle an inconclusive check according to the fail-open/closed policy
    fn handle_error(&self, error: RevocationError) -> Result<(), RevocationError> {
        match self.config.fallback_behavior {
            FallbackBehavior::FailOpen => {
                // Allow authentication; keep the log line generic.
                eprintln!("WARNING: revocation check failed (fail-open mode)");
                Ok(())
            }
            FallbackBehavior::FailClosed => Err(error),
        }
    }
}

/// Outcomes that decide the check whatever the mode and the fail policy, and
/// that no other source is asked about: a verified "revoked", a refused
/// network request, and a shared one that did not end. Peers can use up the
/// gate and slow a request down, so an "allowed" that followed from either
/// would let them skip the check.
pub(super) fn is_final(error: &RevocationError) -> bool {
    matches!(
        error,
        RevocationError::CertificateRevoked(_)
            | RevocationError::CheckLimitReached
            | RevocationError::SharedRequestAbandoned
    )
}

/// Does the mode consult CRLs?
fn mode_uses_crl(mode: RevocationCheckMode) -> bool {
    matches!(
        mode,
        RevocationCheckMode::CrlOnly | RevocationCheckMode::PreferOcsp | RevocationCheckMode::Both
    )
}

/// Revoked or not, per a CRL that has been accepted.
fn lookup(crl: &CrlInfo, serial: &[u8]) -> Result<(), RevocationError> {
    if crl.is_revoked(serial) {
        Err(revoked(serial))
    } else {
        Ok(())
    }
}

/// `CertificateRevoked` error for a serial.
fn revoked(serial: &[u8]) -> RevocationError {
    RevocationError::CertificateRevoked(format!("Certificate serial {:02x?} is revoked", serial))
}

/// Issuer Name (DER, the form `CrlInfo::issuer_raw` uses) and big-endian
/// serial number of a DER certificate.
fn extract_issuer_and_serial(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), RevocationError> {
    use x509_parser::prelude::*;

    let (_, cert) = parse_x509_certificate(cert_der).map_err(|e| {
        RevocationError::CertificateError(format!("Failed to parse certificate: {}", e))
    })?;
    Ok((
        cert.issuer().as_raw().to_vec(),
        cert.serial.to_bytes_be().to_vec(),
    ))
}

/// DER SubjectPublicKeyInfo of a certificate.
fn subject_public_key_info(cert_der: &[u8]) -> Result<Vec<u8>, RevocationError> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|e| {
        RevocationError::CertificateError(format!("Failed to parse issuer certificate: {}", e))
    })?;
    Ok(cert.public_key().raw.to_vec())
}

/// DER SubjectPublicKeyInfo of a certificate that may sign CRLs (RFC 5280
/// §4.2.1.3).
fn crl_signer_key(issuer_der: &[u8]) -> Result<Vec<u8>, RevocationError> {
    let (_, issuer) = x509_parser::parse_x509_certificate(issuer_der).map_err(|e| {
        RevocationError::CertificateError(format!("Failed to parse issuer certificate: {}", e))
    })?;
    check_crl_sign(&issuer)?;
    Ok(issuer.public_key().raw.to_vec())
}

/// Subject of a certificate, for messages.
fn display_subject(cert_der: &[u8]) -> String {
    x509_parser::parse_x509_certificate(cert_der)
        .map(|(_, cert)| cert.subject().to_string())
        .unwrap_or_else(|_| "<unparseable certificate>".to_string())
}

/// A certificate in the path-building arena, parsed once.
struct PathCert<'a> {
    der: &'a [u8],
    subject: Vec<u8>,
    issuer: Vec<u8>,
    spki: Vec<u8>,
    is_ca: bool,
    not_before: i64,
    not_after: i64,
    /// From [`RevocationCheckingVerifier::with_issuer_certificates`]
    configured: bool,
    /// Configured and self-issued
    anchor: bool,
}

impl<'a> PathCert<'a> {
    fn parse(der: &'a [u8], configured: bool) -> Option<Self> {
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        let subject = cert.subject().as_raw().to_vec();
        let issuer = cert.issuer().as_raw().to_vec();
        Some(Self {
            der,
            anchor: configured && subject == issuer,
            subject,
            issuer,
            spki: cert.public_key().raw.to_vec(),
            is_ca: is_ca(&cert),
            not_before: cert.validity().not_before.timestamp(),
            not_after: cert.validity().not_after.timestamp(),
            configured,
        })
    }

    /// WebPKI's criteria for a peer intermediate: a CA (basicConstraints
    /// cA) within its validity period. (WebPKI does not require keyCertSign,
    /// so neither does this; being stricter would make validated chains
    /// unlinkable.)
    fn usable_intermediate_at(&self, now: UnixTime) -> bool {
        let now = now.as_secs() as i64;
        self.is_ca && self.not_before <= now && now <= self.not_after
    }
}

/// Memoized "is `certs[child]` issued by `certs[parent]`" over the arena,
/// with a hard budget on signature verifications.
struct LinkCache<'c, 'a> {
    algorithms: &'c WebPkiSupportedAlgorithms,
    certs: &'c [PathCert<'a>],
    known: std::collections::HashMap<(usize, usize), bool>,
    verifications: usize,
}

impl<'c, 'a> LinkCache<'c, 'a> {
    fn new(algorithms: &'c WebPkiSupportedAlgorithms, certs: &'c [PathCert<'a>]) -> Self {
        Self {
            algorithms,
            certs,
            known: std::collections::HashMap::new(),
            verifications: 0,
        }
    }

    fn issued_by(&mut self, child: usize, parent: usize) -> Result<bool, RevocationError> {
        let (c, p) = (&self.certs[child], &self.certs[parent]);
        if c.issuer != p.subject {
            return Ok(false);
        }
        if let Some(&known) = self.known.get(&(child, parent)) {
            return Ok(known);
        }
        self.verifications += 1;
        if self.verifications > MAX_SIGNATURE_CHECKS {
            return Err(RevocationError::PathBudgetExceeded(format!(
                "more than {MAX_SIGNATURE_CHECKS} signature verifications"
            )));
        }
        let linked = split_signed(c.der)
            .and_then(|signed| verify_signed_data(self.algorithms, &p.spki, &signed))
            .is_ok();
        self.known.insert((child, parent), linked);
        Ok(linked)
    }
}

fn to_system_time(now: UnixTime) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(now.as_secs())
}

fn to_chrono(now: UnixTime) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(now.as_secs() as i64, 0).unwrap_or_default()
}

/// Read and parse a static CRL file.
fn load_static_crl(path: &str) -> Result<StaticCrl, RevocationError> {
    let bytes = std::fs::read(path).map_err(|e| {
        RevocationError::ConfigError(format!("cannot read static CRL file {path}: {e}"))
    })?;
    let der = crl_der_from_bytes(&bytes)
        .map_err(|e| RevocationError::ConfigError(format!("static CRL file {path}: {e}")))?;
    let info = CrlInfo::parse_der(&der)
        .map_err(|e| RevocationError::ConfigError(format!("static CRL file {path}: {e}")))?;
    Ok(StaticCrl {
        path: path.to_string(),
        der,
        info,
        verified_with: Mutex::new(None),
    })
}

impl ClientCertVerifier for RevocationCheckingVerifier {
    fn offer_client_auth(&self) -> bool {
        self.webpki_verifier.offer_client_auth()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.webpki_verifier.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        // Standard WebPKI validation first (chain, expiry, signatures).
        self.webpki_verifier
            .verify_client_cert(end_entity, intermediates, now)?;

        let intermediates: Vec<&[u8]> = intermediates.iter().map(|c| c.as_ref()).collect();
        match self.check_chain(end_entity.as_ref(), &intermediates, now) {
            Ok(()) => Ok(ClientCertVerified::assertion()),
            Err(RevocationError::CertificateRevoked(_)) => Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::Revoked,
            )),
            // Inconclusive under fail-closed: surface the reason to the log,
            // not a misleading "revoked".
            Err(e) => Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(e))),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        self.webpki_verifier
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
        self.webpki_verifier
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.webpki_verifier.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::CrlConfig;

    /// A `ClientCertVerifier` that accepts everything; the tests here exercise
    /// the revocation layer, not WebPKI.
    #[derive(Debug)]
    struct AcceptAll;

    impl ClientCertVerifier for AcceptAll {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _now: UnixTime,
        ) -> Result<ClientCertVerified, RustlsError> {
            Ok(ClientCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, RustlsError> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    fn accept_all() -> Arc<dyn ClientCertVerifier> {
        Arc::new(AcceptAll)
    }

    #[test]
    fn test_new_fails_without_trust_anchors() {
        // rustls refuses a client verifier over an empty root store.
        assert!(RevocationCheckingVerifier::new(RevocationConfig::default()).is_err());
    }

    #[test]
    fn test_verifier_disabled_mode() {
        let config = RevocationConfig {
            check_mode: RevocationCheckMode::Disabled,
            ..Default::default()
        };
        let verifier = RevocationCheckingVerifier::with_webpki_verifier(config, accept_all())
            .expect("disabled verifier builds without network or files");

        // Garbage input is fine: nothing is inspected when disabled.
        assert!(
            verifier
                .check_chain(&[0x00, 0x01, 0x02], &[], UnixTime::now())
                .is_ok()
        );
        assert_eq!(verifier.static_crl_count(), 0);
    }

    #[test]
    fn test_handle_error_fail_open() {
        let config = RevocationConfig {
            fallback_behavior: FallbackBehavior::FailOpen,
            ..Default::default()
        };
        let verifier =
            RevocationCheckingVerifier::with_webpki_verifier(config, accept_all()).unwrap();
        let error = RevocationError::FetchError("Test error".to_string());
        assert!(verifier.handle_error(error).is_ok());
    }

    #[test]
    fn test_handle_error_fail_closed() {
        let config = RevocationConfig {
            fallback_behavior: FallbackBehavior::FailClosed,
            ..Default::default()
        };
        let verifier =
            RevocationCheckingVerifier::with_webpki_verifier(config, accept_all()).unwrap();
        let error = RevocationError::FetchError("Test error".to_string());
        assert!(verifier.handle_error(error).is_err());
    }

    #[test]
    fn test_extract_issuer_and_serial_invalid_cert() {
        let result = extract_issuer_and_serial(&[0x00, 0x01, 0x02]);
        assert!(matches!(result, Err(RevocationError::CertificateError(_))));
    }

    #[test]
    fn test_missing_static_crl_file_is_a_config_error() {
        let config = RevocationConfig::static_files(
            vec!["/nonexistent/interop/ca.crl".to_string()],
            FallbackBehavior::FailClosed,
        );
        let err = RevocationCheckingVerifier::with_webpki_verifier(config, accept_all())
            .expect_err("missing CRL file must fail at construction");
        assert!(
            matches!(err, RevocationError::ConfigError(_)),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn test_static_crl_paths_ignored_when_mode_does_not_use_crl() {
        // OCSP-only never reads CRL files, so a bogus path is not an error.
        let config = RevocationConfig {
            check_mode: RevocationCheckMode::OcspOnly,
            fallback_behavior: FallbackBehavior::FailClosed,
            crl_config: CrlConfig::static_files(vec!["/nonexistent/ca.crl".to_string()]),
            ocsp_config: crate::revocation::OcspConfig::http_fetch(1, 60, 10),
        };
        let verifier =
            RevocationCheckingVerifier::with_webpki_verifier(config, accept_all()).unwrap();
        assert_eq!(verifier.static_crl_count(), 0);
    }

    #[test]
    fn test_crl_bytes_reject_garbage_in_both_encodings() {
        assert!(matches!(
            crl_der_from_bytes(b"-----BEGIN X509 CRL-----\nnot base64\n-----END X509 CRL-----\n"),
            Err(RevocationError::ParseError(_))
        ));
        assert!(matches!(
            CrlInfo::parse_der(&[0x30, 0x03, 0x02, 0x01]),
            Err(RevocationError::ParseError(_))
        ));
    }

    // ---------------------------------------------------------------------
    // Signed CRLs, OCSP responder authorization and chain checks, against
    // rcgen-generated PKIs.
    // ---------------------------------------------------------------------

    use crate::revocation::OcspConfig;
    use crate::revocation::ocsp::{CertificateStatus, OcspRequestBuilder};
    use crate::revocation::test_pki::{Ca, OcspAnswer, OcspResponseSpec, subject_of};
    use rcgen::{KeyPair, KeyUsagePurpose};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A temporary file removed on drop.
    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(bytes: &[u8]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "usg-radius-revocation-{}-{}.crl",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, bytes).unwrap();
            Self(path)
        }

        fn path(&self) -> String {
            self.0.to_str().unwrap().to_string()
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Verifier in `mode` over static CRL files, anchored at `anchors`.
    fn verifier_with(
        mode: RevocationCheckMode,
        fallback_behavior: FallbackBehavior,
        crls: &[&[u8]],
        anchors: &[&Ca],
    ) -> (RevocationCheckingVerifier, Vec<TempFile>) {
        let files: Vec<TempFile> = crls.iter().map(|crl| TempFile::new(crl)).collect();
        let config = RevocationConfig {
            check_mode: mode,
            fallback_behavior,
            crl_config: CrlConfig::static_files(files.iter().map(TempFile::path).collect()),
            ocsp_config: OcspConfig::http_fetch(1, 60, 10),
        };
        let verifier = RevocationCheckingVerifier::with_webpki_verifier(config, accept_all())
            .unwrap()
            .with_issuer_certificates(anchors.iter().map(|ca| ca.der.clone()).collect());
        (verifier, files)
    }

    fn crl_verifier(
        crls: &[&[u8]],
        anchors: &[&Ca],
    ) -> (RevocationCheckingVerifier, Vec<TempFile>) {
        verifier_with(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailClosed,
            crls,
            anchors,
        )
    }

    fn check(
        verifier: &RevocationCheckingVerifier,
        leaf: &[u8],
        intermediates: &[&[u8]],
    ) -> Result<(), RevocationError> {
        verifier.check_chain(leaf, intermediates, UnixTime::now())
    }

    #[test]
    fn signed_crl_is_accepted() {
        let ca = Ca::root("USG Test CA");
        let good = ca.leaf("good@usg.test", &[0x10, 0x01]);
        // Top bit set: DER pads the serial with 0x00.
        let bad = ca.leaf("revoked@usg.test", &[0xA5, 0x01]);
        let crl = ca.crl(1, &[&bad]);
        let (verifier, _files) = crl_verifier(&[&crl], &[&ca]);

        check(&verifier, &good, &[]).expect("unrevoked certificate under a valid CRL");
        assert!(matches!(
            check(&verifier, &bad, &[]),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn crl_signed_by_the_wrong_key_is_rejected() {
        let ca = Ca::root("USG Test CA");
        let impostor = Ca::impostor_of(&ca);
        let leaf = ca.leaf("good@usg.test", &[0x10, 0x02]);
        // An empty CRL ("nothing is revoked") naming the real CA as issuer.
        let forged = impostor.crl(1, &[]);

        let (verifier, _files) = crl_verifier(&[&forged], &[&ca]);
        let err = check(&verifier, &leaf, &[]).expect_err("forged CRL must not vouch for anyone");
        assert!(
            matches!(err, RevocationError::InvalidSignature(_)),
            "{}",
            err.kind()
        );

        // Fail-open lets the handshake through, as for any unusable CRL; it
        // never treats the forged CRL as a positive answer either way.
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailOpen,
            &[&forged],
            &[&ca],
        );
        check(&verifier, &leaf, &[]).unwrap();
    }

    #[test]
    fn tampered_crl_is_rejected() {
        let ca = Ca::root("USG Test CA");
        let leaf = ca.leaf("good@usg.test", &[0x10, 0x03]);
        let mut crl = ca.crl(1, &[]);
        let last = crl.len() - 1;
        crl[last] ^= 0x01;
        let (verifier, _files) = crl_verifier(&[&crl], &[&ca]);
        assert!(matches!(
            check(&verifier, &leaf, &[]),
            Err(RevocationError::InvalidSignature(_))
        ));
    }

    #[test]
    fn crl_issuer_without_crl_sign_is_rejected() {
        // keyUsage present without cRLSign (RFC 5280 §4.2.1.3).
        let ca = Ca::root_with_usages(
            "USG No-CRL-Sign CA",
            vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::DigitalSignature,
            ],
        );
        let leaf = ca.leaf("good@usg.test", &[0x10, 0x04]);
        let crl = ca.crl(1, &[]);
        let (verifier, _files) = crl_verifier(&[&crl], &[&ca]);
        let err = check(&verifier, &leaf, &[]).unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("cRLSign")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn stale_crl_number_is_rejected() {
        let ca = Ca::root("USG Test CA");
        let algorithms = default_algorithms();
        let (verifier, _files) = crl_verifier(&[], &[&ca]);
        let verified =
            |number| CrlInfo::parse_and_verify(&ca.crl(number, &[]), &ca.der, &algorithms).unwrap();
        let now = UnixTime::now();
        let spki = subject_public_key_info(&ca.der).unwrap();

        verifier.accept_crl(&verified(5), &spki, now).unwrap();
        // The same CRL again, and a newer one, are fine.
        verifier.accept_crl(&verified(5), &spki, now).unwrap();
        verifier.accept_crl(&verified(6), &spki, now).unwrap();
        // An older (still unexpired, correctly signed) CRL is a replay.
        let err = verifier.accept_crl(&verified(5), &spki, now).unwrap_err();
        assert!(
            matches!(err, RevocationError::StaleCrl(_)),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn newest_static_crl_wins_and_older_one_is_then_stale() {
        let ca = Ca::root("USG Test CA");
        let leaf = ca.leaf("later-revoked@usg.test", &[0x10, 0x05]);
        let old = ca.crl(1, &[]);
        let new = ca.crl(2, &[&leaf]);
        // Listed oldest first; the verifier still consults #2 first.
        let (verifier, _files) = crl_verifier(&[&old, &new], &[&ca]);
        assert!(matches!(
            check(&verifier, &leaf, &[]),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn revoked_intermediate_is_rejected() {
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x20, 0x01]);
        let intermediate_crl = intermediate.crl(1, &[]);

        // The leaf itself is fine; its issuer is revoked by the root.
        let root_crl = root.crl(1, &[&intermediate.der]);
        let (verifier, _files) = crl_verifier(&[&root_crl, &intermediate_crl], &[&root]);
        assert!(matches!(
            check(&verifier, &leaf, &[&intermediate.der]),
            Err(RevocationError::CertificateRevoked(_))
        ));

        // Same chain, root CRL revokes nothing.
        let root_crl = root.crl(1, &[]);
        let (verifier, _files) = crl_verifier(&[&root_crl, &intermediate_crl], &[&root]);
        check(&verifier, &leaf, &[&intermediate.der]).unwrap();

        // Without a CRL for the intermediate's issuer the chain cannot be
        // fully checked: fail-closed rejects.
        let (verifier, _files) = crl_verifier(&[&intermediate_crl], &[&root]);
        assert!(matches!(
            check(&verifier, &leaf, &[&intermediate.der]),
            Err(RevocationError::ConfigError(_))
        ));
    }

    #[test]
    fn made_up_intermediate_cannot_stand_in_for_the_issuer() {
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x20, 0x02]);
        // Same Name as the real intermediate, attacker's key, plus a CRL it
        // signed. The leaf's signature does not verify with that key, so no
        // chain forms and nothing it signed is trusted.
        let fake = Ca::impostor_of(&intermediate);
        let fake_crl = fake.crl(1, &[]);
        let root_crl = root.crl(1, &[]);
        let (verifier, _files) = crl_verifier(&[&root_crl, &fake_crl], &[&root]);
        assert!(matches!(
            check(&verifier, &leaf, &[&fake.der]),
            Err(RevocationError::CertificateError(_))
        ));
    }

    #[test]
    fn without_issuer_certificates_checks_fail_closed() {
        let ca = Ca::root("USG Test CA");
        let leaf = ca.leaf("good@usg.test", &[0x10, 0x06]);
        let crl = ca.crl(1, &[]);
        let (verifier, _files) = crl_verifier(&[&crl], &[]);
        assert!(matches!(
            check(&verifier, &leaf, &[]),
            Err(RevocationError::CertificateError(_))
        ));
    }

    // --- OCSP ----------------------------------------------------------------

    fn ocsp_verifier(ca: &Ca) -> RevocationCheckingVerifier {
        verifier_with(
            RevocationCheckMode::OcspOnly,
            FallbackBehavior::FailClosed,
            &[],
            &[ca],
        )
        .0
    }

    fn evaluate(
        verifier: &RevocationCheckingVerifier,
        response: &[u8],
        leaf: &[u8],
        ca: &Ca,
        nonce: Option<&[u8]>,
    ) -> Result<(crate::revocation::ocsp::OcspResponse, bool), RevocationError> {
        let cert_id = OcspRequestBuilder::new(leaf, &ca.der).unwrap().cert_id();
        let check = Check {
            certificate: b"the peer",
            now: UnixTime::now(),
        };
        let answer =
            verifier.verify_ocsp_response(response, &cert_id, &ca.der, nonce, check.now)?;
        verifier.accept_ocsp_answer(&answer, &ca.der, check)?;
        Ok((answer.response, answer.cacheable))
    }

    #[test]
    fn ocsp_response_signed_by_the_ca_is_accepted() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x01]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let verifier = ocsp_verifier(&ca);

        let response = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key).build();
        let (parsed, cacheable) = evaluate(&verifier, &response, &leaf, &ca, None).unwrap();
        assert_eq!(parsed.cert_status, Some(CertificateStatus::Good));
        assert!(cacheable);
        verifier.check_ocsp_response_status(&parsed).unwrap();

        let mut revoked = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
        revoked.answer = OcspAnswer::Revoked;
        let (parsed, _) = evaluate(&verifier, &revoked.build(), &leaf, &ca, None).unwrap();
        assert!(matches!(
            verifier.check_ocsp_response_status(&parsed),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn ocsp_unknown_status_is_inconclusive() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x0A]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
        spec.answer = OcspAnswer::Unknown;
        let verifier = ocsp_verifier(&ca);
        let (parsed, _) = evaluate(&verifier, &spec.build(), &leaf, &ca, None).unwrap();
        assert!(matches!(
            verifier.check_ocsp_response_status(&parsed),
            Err(RevocationError::OcspError(_))
        ));
    }

    #[test]
    fn ocsp_delegated_responder_with_eku_is_accepted() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x02]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let (responder_key, responder) = ca.responder("USG OCSP Responder", true, true);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &responder_key);
        spec.certs = vec![responder.clone()];

        let verifier = ocsp_verifier(&ca);
        let (parsed, _) = evaluate(&verifier, &spec.build(), &leaf, &ca, None).unwrap();
        assert_eq!(parsed.cert_status, Some(CertificateStatus::Good));
    }

    #[test]
    fn ocsp_delegated_responder_without_eku_is_rejected() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x03]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        // Issued by the CA, but for client auth, not OCSP signing.
        let (responder_key, responder) = ca.responder("USG Not A Responder", false, true);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &responder_key);
        spec.certs = vec![responder];

        let verifier = ocsp_verifier(&ca);
        let err = evaluate(&verifier, &spec.build(), &leaf, &ca, None).unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("OCSPSigning")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn ocsp_response_signed_by_an_unrelated_key_is_rejected() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x04]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let verifier = ocsp_verifier(&ca);

        // A bare key claiming to be the CA.
        let stranger = KeyPair::generate().unwrap();
        let response = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &stranger).build();
        assert!(matches!(
            evaluate(&verifier, &response, &leaf, &ca, None),
            Err(RevocationError::InvalidSignature(_))
        ));

        // A responder certificate with the right EKU, from a CA with the same
        // Name but another key: not issued by the certificate's CA.
        let impostor = Ca::impostor_of(&ca);
        let (key, responder) = impostor.responder("USG OCSP Responder", true, true);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &key);
        spec.certs = vec![responder];
        let err = evaluate(&verifier, &spec.build(), &leaf, &ca, None).unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("not issued")),
            "{}",
            err.kind()
        );

        // A responder from an unrelated CA.
        let other = Ca::root("Somebody Else CA");
        let (key, responder) = other.responder("Other Responder", true, true);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &key);
        spec.certs = vec![responder];
        assert!(matches!(
            evaluate(&verifier, &spec.build(), &leaf, &ca, None),
            Err(RevocationError::InvalidSignature(_))
        ));
    }

    #[test]
    fn ocsp_responder_without_nocheck_needs_its_own_status() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x05]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let (responder_key, responder) = ca.responder("USG OCSP Responder", true, false);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &responder_key);
        spec.certs = vec![responder.clone()];
        let response = spec.build();

        // OCSP only: nothing can vouch for the responder.
        let verifier = ocsp_verifier(&ca);
        assert!(matches!(
            evaluate(&verifier, &response, &leaf, &ca, None),
            Err(RevocationError::OcspError(_))
        ));

        // With the CA's CRL available the responder is checked against it.
        let clean = ca.crl(1, &[]);
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::Both,
            FallbackBehavior::FailClosed,
            &[&clean],
            &[&ca],
        );
        evaluate(&verifier, &response, &leaf, &ca, None).unwrap();

        let responder_revoked = ca.crl(1, &[&responder]);
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::Both,
            FallbackBehavior::FailClosed,
            &[&responder_revoked],
            &[&ca],
        );
        // The responder is revoked; that is not a statement about the leaf.
        let err = evaluate(&verifier, &response, &leaf, &ca, None).unwrap_err();
        assert!(
            matches!(&err, RevocationError::OcspError(why) if why.contains("revoked")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn ocsp_response_for_another_certificate_is_rejected() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x06]);
        let other = ca.leaf("other@usg.test", &[0x30, 0x07]);
        let other_id = OcspRequestBuilder::new(&other, &ca.der).unwrap().cert_id();
        let response = OcspResponseSpec::good(&other_id, subject_of(&ca.der), &ca.key).build();
        let err = evaluate(&ocsp_verifier(&ca), &response, &leaf, &ca, None).unwrap_err();
        assert!(
            matches!(&err, RevocationError::OcspError(why) if why.contains("CertID")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn ocsp_nonce_is_checked() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x08]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let verifier = ocsp_verifier(&ca);
        let sent = [0x42u8; 16];

        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
        spec.nonce = Some(sent.to_vec());
        let (_, cacheable) = evaluate(&verifier, &spec.build(), &leaf, &ca, Some(&sent)).unwrap();
        assert!(cacheable);

        spec.nonce = Some(vec![0x24; 16]);
        assert!(matches!(
            evaluate(&verifier, &spec.build(), &leaf, &ca, Some(&sent)),
            Err(RevocationError::OcspError(why)) if why.contains("nonce")
        ));

        // No nonce echoed: usable now, not cached.
        spec.nonce = None;
        let (_, cacheable) = evaluate(&verifier, &spec.build(), &leaf, &ca, Some(&sent)).unwrap();
        assert!(!cacheable);
    }

    #[test]
    fn expired_ocsp_response_is_rejected() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x09]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
        spec.this_update = chrono::Utc::now() - chrono::Duration::days(2);
        spec.next_update = Some(chrono::Utc::now() - chrono::Duration::days(1));
        assert!(matches!(
            evaluate(&ocsp_verifier(&ca), &spec.build(), &leaf, &ca, None),
            Err(RevocationError::OcspError(_))
        ));
    }

    // --- Round 1 review: CRL profile, path, OCSP edge cases -------------------

    use crate::revocation::test_pki::extension;

    const OID_CRL_NUMBER: &[u8] = &[0x55, 0x1D, 0x14];
    const OID_DELTA_CRL_INDICATOR: &[u8] = &[0x55, 0x1D, 0x1B];
    const OID_ISSUING_DISTRIBUTION_POINT: &[u8] = &[0x55, 0x1D, 0x1C];
    /// 1.2.3.4, an extension nobody understands
    const OID_UNKNOWN: &[u8] = &[0x2A, 0x03, 0x04];
    const ECDSA_SHA384_ALG_ID: &[u8] =
        &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];

    fn crl_number_ext(n: u8) -> Vec<u8> {
        extension(OID_CRL_NUMBER, false, &[0x02, 0x01, n])
    }

    fn parse_err_contains(crl: &[u8], needle: &str) {
        match CrlInfo::parse_der(crl) {
            Err(RevocationError::ParseError(why)) => assert!(why.contains(needle), "{why}"),
            Err(other) => panic!(
                "expected ParseError containing {needle:?}, got {}",
                other.kind()
            ),
            Ok(_) => panic!("expected ParseError containing {needle:?}, got a parsed CRL"),
        }
    }

    #[test]
    fn hand_built_crl_is_accepted_as_a_control() {
        // The helper below must produce a CRL the verifier accepts, or the
        // rejections that follow prove nothing.
        let ca = Ca::root("USG Test CA");
        let leaf = ca.leaf("revoked@usg.test", &[0x40, 0x01]);
        let crl = ca.crl_with(&[crl_number_ext(1)], Some(&[0x40, 0x01]), &[], None);
        let (verifier, _files) = crl_verifier(&[&crl], &[&ca]);
        assert!(matches!(
            check(&verifier, &leaf, &[]),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn delta_crl_is_rejected() {
        let ca = Ca::root("USG Test CA");
        let delta = extension(OID_DELTA_CRL_INDICATOR, true, &[0x02, 0x01, 0x01]);
        parse_err_contains(
            &ca.crl_with(&[crl_number_ext(2), delta], None, &[], None),
            "delta",
        );
    }

    #[test]
    fn issuing_distribution_point_crl_is_rejected() {
        let ca = Ca::root("USG Test CA");
        // IssuingDistributionPoint { distributionPoint fullName URI }
        let idp = extension(
            OID_ISSUING_DISTRIBUTION_POINT,
            true,
            &[
                0x30, 0x0C, 0xA0, 0x0A, 0xA0, 0x08, 0x86, 0x06, b'h', b't', b't', b'p', b':', b'x',
            ],
        );
        parse_err_contains(
            &ca.crl_with(&[crl_number_ext(1), idp], None, &[], None),
            "Issuing Distribution Point",
        );
    }

    #[test]
    fn unrecognized_critical_crl_extensions_are_rejected() {
        let ca = Ca::root("USG Test CA");
        let critical = extension(OID_UNKNOWN, true, &[0x05, 0x00]);
        parse_err_contains(
            &ca.crl_with(&[crl_number_ext(1), critical.clone()], None, &[], None),
            "critical CRL extension",
        );
        parse_err_contains(
            &ca.crl_with(&[crl_number_ext(1)], Some(&[0x40, 0x02]), &[critical], None),
            "critical CRL entry extension",
        );
        // Not critical: ignored.
        let benign = extension(OID_UNKNOWN, false, &[0x05, 0x00]);
        CrlInfo::parse_der(&ca.crl_with(&[crl_number_ext(1), benign], None, &[], None)).unwrap();
    }

    #[test]
    fn crl_signature_algorithm_mismatch_is_rejected() {
        let ca = Ca::root("USG Test CA");
        let crl = ca.crl_with(&[crl_number_ext(1)], None, &[], Some(ECDSA_SHA384_ALG_ID));
        parse_err_contains(&crl, "signatureAlgorithm");
    }

    #[test]
    fn unnumbered_crl_after_a_numbered_one_is_stale() {
        let ca = Ca::root("USG Test CA");
        let algorithms = default_algorithms();
        let spki = subject_public_key_info(&ca.der).unwrap();
        let (verifier, _files) = crl_verifier(&[], &[&ca]);
        let now = UnixTime::now();
        let numbered = CrlInfo::parse_and_verify(&ca.crl(3, &[]), &ca.der, &algorithms).unwrap();
        let unnumbered =
            CrlInfo::parse_and_verify(&ca.crl_with(&[], None, &[], None), &ca.der, &algorithms)
                .unwrap();
        verifier.accept_crl(&numbered, &spki, now).unwrap();
        assert!(matches!(
            verifier.accept_crl(&unnumbered, &spki, now),
            Err(RevocationError::StaleCrl(_))
        ));
    }

    #[test]
    fn crls_from_other_signature_algorithms_verify() {
        for alg in [&rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519] {
            let ca = Ca::root_with_algorithm("USG Alg CA", alg);
            let good = ca.leaf("good@usg.test", &[0x41, 0x01]);
            let bad = ca.leaf("revoked@usg.test", &[0x41, 0x02]);
            let crl = ca.crl(1, &[&bad]);
            let (verifier, _files) = crl_verifier(&[&crl], &[&ca]);
            check(&verifier, &good, &[]).unwrap_or_else(|e| panic!("{alg:?}: {}", e.kind()));
            assert!(matches!(
                check(&verifier, &bad, &[]),
                Err(RevocationError::CertificateRevoked(_))
            ));
        }
    }

    #[test]
    fn expired_same_key_intermediate_cannot_hide_a_revoked_one() {
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x42, 0x01]);
        // Same Name and key: an expired earlier certificate the root no longer
        // lists, and the current one, which the root has revoked.
        let expired = intermediate.reissue(&root, 2000, 2001);
        let root_crl = root.crl(1, &[&intermediate.der]);
        let intermediate_crl = intermediate.crl(1, &[]);
        let (verifier, _files) = crl_verifier(&[&root_crl, &intermediate_crl], &[&root]);
        assert!(matches!(
            check(&verifier, &leaf, &[&expired, &intermediate.der]),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn every_path_through_same_key_intermediates_is_checked() {
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x42, 0x02]);
        let renewed = intermediate.reissue(&root, 2020, 2090);
        let intermediate_crl = intermediate.crl(1, &[]);

        // Root revokes one of the two current twins: rejected whichever the
        // peer lists first, and under fail-open too (it is a definite answer).
        let root_crl = root.crl(1, &[&intermediate.der]);
        for fallback in [FallbackBehavior::FailClosed, FallbackBehavior::FailOpen] {
            let (verifier, _files) = verifier_with(
                RevocationCheckMode::CrlOnly,
                fallback,
                &[&root_crl, &intermediate_crl],
                &[&root],
            );
            for order in [
                [renewed.as_slice(), intermediate.der.as_slice()],
                [intermediate.der.as_slice(), renewed.as_slice()],
            ] {
                assert!(matches!(
                    check(&verifier, &leaf, &order),
                    Err(RevocationError::CertificateRevoked(_))
                ));
            }
        }

        // Neither revoked: both paths check out.
        let root_crl = root.crl(1, &[]);
        let (verifier, _files) = crl_verifier(&[&root_crl, &intermediate_crl], &[&root]);
        check(&verifier, &leaf, &[&renewed, &intermediate.der]).unwrap();
    }

    #[test]
    fn padding_the_chain_with_alternatives_is_rejected_even_fail_open() {
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x42, 0x04]);
        let twins: Vec<Vec<u8>> = (0..MAX_PATHS + 1)
            .map(|_| intermediate.reissue(&root, 2020, 2090))
            .collect();
        let refs: Vec<&[u8]> = twins.iter().map(Vec::as_slice).collect();
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailOpen,
            &[],
            &[&root],
        );
        assert!(matches!(
            check(&verifier, &leaf, &refs),
            Err(RevocationError::PathBudgetExceeded(_))
        ));
    }

    #[test]
    fn peer_sent_root_beyond_a_configured_issuing_ca_is_ignored() {
        // ca_path = issuing CA only; the peer sends leaf, issuing CA, root.
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("revoked@usg.test", &[0x42, 0x05]);
        let intermediate_crl = intermediate.crl(1, &[&leaf]);
        for fallback in [FallbackBehavior::FailClosed, FallbackBehavior::FailOpen] {
            let (verifier, _files) = verifier_with(
                RevocationCheckMode::CrlOnly,
                fallback,
                &[&intermediate_crl],
                &[&intermediate],
            );
            assert!(matches!(
                check(&verifier, &leaf, &[&intermediate.der, &root.der]),
                Err(RevocationError::CertificateRevoked(_))
            ));
        }
    }

    #[test]
    fn issuing_ca_in_the_bundle_is_checked_against_its_root() {
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x42, 0x03]);
        let intermediate_crl = intermediate.crl(1, &[]);

        // Bundle = root + issuing CA, peer sends only its leaf: the issuing CA
        // is linked to the root and checked, not trusted as an anchor.
        let root_crl = root.crl(1, &[&intermediate.der]);
        let (verifier, _files) =
            crl_verifier(&[&root_crl, &intermediate_crl], &[&root, &intermediate]);
        assert!(matches!(
            check(&verifier, &leaf, &[]),
            Err(RevocationError::CertificateRevoked(_))
        ));

        // Bundle = issuing CA only: it is the anchor, only the leaf is checked.
        let (verifier, _files) = crl_verifier(&[&intermediate_crl], &[&intermediate]);
        check(&verifier, &leaf, &[]).unwrap();
    }

    #[test]
    fn ocsp_nonce_is_32_octets() {
        assert_eq!(OCSP_NONCE_LEN, 32);
    }

    fn evaluate_spec(
        ca: &Ca,
        leaf: &[u8],
        adjust: impl FnOnce(&mut OcspResponseSpec<'_>),
    ) -> Result<(), RevocationError> {
        let cert_id = OcspRequestBuilder::new(leaf, &ca.der).unwrap().cert_id();
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
        adjust(&mut spec);
        let response = spec.build();
        evaluate(&ocsp_verifier(ca), &response, leaf, ca, None).map(|_| ())
    }

    #[test]
    fn ocsp_response_without_next_update_has_a_maximum_age() {
        // The test verifier's ocsp.cache_ttl_secs is 60.
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x01]);
        evaluate_spec(&ca, &leaf, |spec| {
            spec.next_update = None;
            spec.this_update = chrono::Utc::now() - chrono::Duration::seconds(10);
        })
        .unwrap();
        let err = evaluate_spec(&ca, &leaf, |spec| {
            spec.next_update = None;
            spec.this_update = chrono::Utc::now() - chrono::Duration::hours(2);
        })
        .unwrap_err();
        assert!(
            matches!(&err, RevocationError::OcspError(why) if why.contains("nextUpdate")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn ocsp_this_update_in_the_future_is_rejected() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x02]);
        // Within the 5-minute leeway: fine. Beyond it: not current.
        evaluate_spec(&ca, &leaf, |spec| {
            spec.this_update = chrono::Utc::now() + chrono::Duration::minutes(2);
        })
        .unwrap();
        assert!(matches!(
            evaluate_spec(&ca, &leaf, |spec| {
                spec.this_update = chrono::Utc::now() + chrono::Duration::minutes(30);
            }),
            Err(RevocationError::OcspError(_))
        ));
    }

    #[test]
    fn ocsp_responder_id_must_name_the_signer() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x03]);
        let other = Ca::root("Somebody Else");
        assert!(matches!(
            evaluate_spec(&ca, &leaf, |spec| spec.responder_name =
                subject_of(&other.der)),
            Err(RevocationError::InvalidSignature(_))
        ));
    }

    #[test]
    fn ocsp_unrecognized_critical_extension_is_rejected() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x04]);
        assert!(matches!(
            evaluate_spec(&ca, &leaf, |spec| {
                spec.extra_extensions = vec![extension(OID_UNKNOWN, true, &[0x05, 0x00])];
            }),
            Err(RevocationError::ParseError(why)) if why.contains("critical")
        ));
        // A BER (non-0xFF) TRUE is malformed, not "not critical".
        assert!(matches!(
            evaluate_spec(&ca, &leaf, |spec| {
                spec.extra_extensions = vec![crate::revocation::test_pki::seq(&[
                    &[0x06, 0x03, 0x2A, 0x03, 0x04],
                    &[0x01, 0x01, 0x01],
                    &[0x04, 0x02, 0x05, 0x00],
                ])];
            }),
            Err(RevocationError::ParseError(_))
        ));
        // Not critical: ignored.
        evaluate_spec(&ca, &leaf, |spec| {
            spec.extra_extensions = vec![extension(OID_UNKNOWN, false, &[0x05, 0x00])];
        })
        .unwrap();
    }

    fn evaluate_delegated(
        ca: &Ca,
        leaf: &[u8],
        adjust: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Result<(), RevocationError> {
        let cert_id = OcspRequestBuilder::new(leaf, &ca.der).unwrap().cert_id();
        let (key, responder) = ca.responder_with("USG OCSP Responder", true, true, adjust);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &key);
        spec.certs = vec![responder];
        evaluate(&ocsp_verifier(ca), &spec.build(), leaf, ca, None).map(|_| ())
    }

    #[test]
    fn ocsp_delegated_responder_key_usage_validity_and_critical_extensions() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x05]);
        evaluate_delegated(&ca, &leaf, |_| {}).unwrap();

        let err = evaluate_delegated(&ca, &leaf, |p| {
            p.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
        })
        .unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("keyUsage")),
            "{}",
            err.kind()
        );

        let err = evaluate_delegated(&ca, &leaf, |p| {
            p.not_before = rcgen::date_time_ymd(2000, 1, 1);
            p.not_after = rcgen::date_time_ymd(2001, 1, 1);
        })
        .unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("validity")),
            "{}",
            err.kind()
        );

        let err = evaluate_delegated(&ca, &leaf, |p| {
            let mut ext = rcgen::CustomExtension::from_oid_content(&[1, 2, 3, 4], vec![0x05, 0x00]);
            ext.set_criticality(true);
            p.custom_extensions.push(ext);
        })
        .unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("critical")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn expired_copy_of_the_responder_certificate_does_not_mask_the_valid_one() {
        // `certs` is unsigned: an expired renewal-predecessor (same key) listed
        // first must not make the response unusable.
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x06]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let key = KeyPair::generate().unwrap();
        let expired = ca.responder_cert_for(&key, "USG OCSP Responder", |p| {
            p.not_before = rcgen::date_time_ymd(2000, 1, 1);
            p.not_after = rcgen::date_time_ymd(2001, 1, 1);
        });
        let current = ca.responder_cert_for(&key, "USG OCSP Responder", |_| {});
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&current), &key);
        spec.certs = vec![expired.clone(), current];
        evaluate(&ocsp_verifier(&ca), &spec.build(), &leaf, &ca, None).unwrap();

        // Only the expired one: rejected, and the reason is reported.
        spec.certs = vec![expired];
        let err = evaluate(&ocsp_verifier(&ca), &spec.build(), &leaf, &ca, None).unwrap_err();
        assert!(
            matches!(&err, RevocationError::InvalidSignature(why) if why.contains("validity")),
            "{}",
            err.kind()
        );
    }

    #[test]
    fn ocsp_max_age_is_overflow_safe() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x43, 0x07]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
        spec.next_update = None;
        let (response, _) = OcspResponse::parse_verified(
            &spec.build(),
            &cert_id,
            &ca.der,
            &default_algorithms(),
            std::time::SystemTime::now(),
            Duration::MAX,
        )
        .unwrap();
        assert!(response.is_within_max_age(std::time::SystemTime::now(), Duration::MAX));
        assert!(!response.is_within_max_age(std::time::SystemTime::now(), Duration::ZERO));
    }

    #[test]
    fn dead_end_padding_exhausts_the_budget_and_is_rejected_even_fail_open() {
        // Many CA certificates carrying the issuing CA's Name but other keys:
        // each costs a signature verification at the leaf and leads nowhere.
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let leaf = intermediate.leaf("eaptls@usg.test", &[0x44, 0x01]);
        let junk: Vec<Vec<u8>> = (0..MAX_SIGNATURE_CHECKS + 1)
            .map(|_| Ca::impostor_of(&intermediate).der)
            .collect();
        let mut sent: Vec<&[u8]> = junk.iter().map(Vec::as_slice).collect();
        sent.push(&intermediate.der);
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailOpen,
            &[],
            &[&root],
        );
        assert!(matches!(
            check(&verifier, &leaf, &sent),
            Err(RevocationError::PathBudgetExceeded(_))
        ));
    }

    #[test]
    fn peer_intermediate_without_key_cert_sign_is_linked_like_webpki_does() {
        // WebPKI does not require keyCertSign on intermediates; refusing to
        // link one would leave a validated chain unchecked under fail-open.
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate_with_usages(
            "USG Issuing CA",
            &root,
            // cRLSign so its CRL is usable; no keyCertSign.
            vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::CrlSign],
        );
        let leaf = intermediate.leaf("revoked@usg.test", &[0x44, 0x02]);
        let root_crl = root.crl(1, &[]);
        let intermediate_crl = intermediate.crl(1, &[&leaf]);
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailOpen,
            &[&root_crl, &intermediate_crl],
            &[&root],
        );
        assert!(matches!(
            check(&verifier, &leaf, &[&intermediate.der]),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn expired_configured_issuing_ca_still_anchors_the_chain() {
        // ca_path holds only an issuing CA whose certificate has expired
        // (WebPKI does not check anchor validity): its leaves are still
        // checked against its CRL.
        let root = Ca::root("USG Root CA");
        let intermediate = Ca::intermediate("USG Issuing CA", &root);
        let expired = intermediate.reissue(&root, 2000, 2001);
        let anchor = Ca {
            key: KeyPair::try_from(intermediate.key.serialize_der()).unwrap(),
            params: intermediate.params.clone(),
            der: expired,
        };
        let leaf = intermediate.leaf("revoked@usg.test", &[0x44, 0x03]);
        let intermediate_crl = intermediate.crl(1, &[&leaf]);
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailOpen,
            &[&intermediate_crl],
            &[&anchor],
        );
        assert!(matches!(
            check(&verifier, &leaf, &[]),
            Err(RevocationError::CertificateRevoked(_))
        ));
    }

    #[test]
    fn ocsp_explicit_critical_false_is_tolerated() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x44, 0x04]);
        evaluate_spec(&ca, &leaf, |spec| {
            spec.extra_extensions = vec![crate::revocation::test_pki::seq(&[
                &[0x06, 0x03, 0x2A, 0x03, 0x04],
                &[0x01, 0x01, 0x00],
                &[0x04, 0x02, 0x05, 0x00],
            ])];
        })
        .unwrap();
    }

    // --- Network gate ----------------------------------------------------------

    /// A gate that refuses every request and counts them.
    #[derive(Debug, Default)]
    struct Refusing(AtomicUsize);

    impl NetworkGate for Refusing {
        fn admit(&self, _: &[u8], _: NetworkPurpose) -> Option<Box<dyn Send>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }

        fn block(&self, _: &mut dyn FnMut()) {
            panic!("nothing was admitted");
        }
    }

    impl Refusing {
        fn requests(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    const NETWORK_MODES: [RevocationCheckMode; 4] = [
        RevocationCheckMode::CrlOnly,
        RevocationCheckMode::OcspOnly,
        RevocationCheckMode::PreferOcsp,
        RevocationCheckMode::Both,
    ];

    /// A CRL URL of [`networked_leaf`]. Nothing listens there.
    const CRL_URL: &str = "http://127.0.0.1:9/a.crl";

    fn crl_points() -> Vec<rcgen::CrlDistributionPoint> {
        [CRL_URL, "http://127.0.0.1:9/b.crl"]
            .map(|url| rcgen::CrlDistributionPoint {
                uris: vec![url.to_string()],
            })
            .into()
    }

    /// AuthorityInfoAccessSyntax with id-ad-ocsp (RFC 5280 §4.2.2.1).
    fn ocsp_access(url: &str) -> rcgen::CustomExtension {
        use crate::revocation::test_pki::{seq, tlv};

        let id_ad_ocsp = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
        let access = seq(&[&seq(&[&tlv(0x06, &id_ad_ocsp), &tlv(0x86, url.as_bytes())])]);
        rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], access)
    }

    /// The URL of the OCSP responder of [`networked_leaf`]. Nothing listens
    /// there.
    const OCSP_URL: &str = "http://127.0.0.1:9/ocsp";

    /// A certificate that names an OCSP responder and two CRLs.
    fn networked_leaf(ca: &Ca) -> Vec<u8> {
        ca.leaf_with("good@usg.test", &[0x40, 0x01], |params| {
            params.crl_distribution_points = crl_points();
            params.custom_extensions = vec![ocsp_access(OCSP_URL)];
        })
    }

    /// A verifier that may use the network, through a [`Refusing`] gate, and
    /// `static_crls`.
    fn refused_verifier(
        check_mode: RevocationCheckMode,
        fallback_behavior: FallbackBehavior,
        static_crls: &[&TempFile],
        ca: &Ca,
    ) -> (RevocationCheckingVerifier, Arc<Refusing>) {
        let gate = Arc::new(Refusing::default());
        let config = RevocationConfig {
            check_mode,
            fallback_behavior,
            crl_config: CrlConfig {
                static_crl_paths: static_crls.iter().map(|file| file.path()).collect(),
                ..CrlConfig::http_fetch(1, 60, 10)
            },
            ocsp_config: OcspConfig::http_fetch(1, 60, 10),
        };
        let verifier = RevocationCheckingVerifier::with_webpki_verifier(config, accept_all())
            .unwrap()
            .with_issuer_certificates(vec![ca.der.clone()])
            .with_network_gate(gate.clone());
        (verifier, gate)
    }

    /// A refused network request rejects the certificate in every mode, also
    /// with the fail-open policy, and no other source is asked instead: not
    /// the second CRL, and not the CRL after OCSP.
    #[test]
    fn refused_network_request_rejects_in_every_mode() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        for mode in NETWORK_MODES {
            for policy in [FallbackBehavior::FailClosed, FallbackBehavior::FailOpen] {
                let (verifier, gate) = refused_verifier(mode, policy, &[], &ca);
                assert!(
                    matches!(
                        check(&verifier, &leaf, &[]),
                        Err(RevocationError::CheckLimitReached)
                    ),
                    "{mode:?}, {policy:?}"
                );
                assert_eq!(gate.requests(), 1, "{mode:?}, {policy:?}");
                // The same through the interface rustls calls.
                let verdict = verifier.verify_client_cert(
                    &CertificateDer::from(leaf.clone()),
                    &[],
                    UnixTime::now(),
                );
                assert!(verdict.is_err(), "{mode:?}, {policy:?}");
            }
        }
    }

    /// OCSP that is refused does not fall back to a CRL that could answer.
    #[test]
    fn refused_ocsp_request_is_not_answered_from_a_crl() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        let crl = TempFile::new(&ca.crl(1, &[]));
        for mode in [RevocationCheckMode::PreferOcsp, RevocationCheckMode::Both] {
            let (verifier, _) = refused_verifier(mode, FallbackBehavior::FailOpen, &[&crl], &ca);
            assert!(
                matches!(
                    check(&verifier, &leaf, &[]),
                    Err(RevocationError::CheckLimitReached)
                ),
                "{mode:?}"
            );
        }
    }

    /// The CRL that decides about a delegated OCSP responder goes through the
    /// gate too, and its refusal is not taken for an inconclusive answer.
    #[test]
    fn refused_crl_of_the_ocsp_responder_is_final() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let (key, responder) = ca.responder_with("USG OCSP Responder", true, false, |params| {
            params.crl_distribution_points = crl_points();
        });
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &key);
        spec.certs = vec![responder.clone()];
        let (verifier, gate) = refused_verifier(
            RevocationCheckMode::PreferOcsp,
            FallbackBehavior::FailOpen,
            &[],
            &ca,
        );
        assert!(matches!(
            evaluate(&verifier, &spec.build(), &leaf, &ca, None),
            Err(RevocationError::CheckLimitReached)
        ));
        assert_eq!(gate.requests(), 1);
    }

    /// A check that a static CRL or a cached answer decides does not reach
    /// the gate, so it works while the gate refuses.
    #[test]
    fn local_answers_do_not_use_the_gate() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        let closed = FallbackBehavior::FailClosed;

        let (good, revoked) = (ca.crl(1, &[]), ca.crl(1, &[&leaf]));
        let file = TempFile::new(&good);
        let (verifier, gate) =
            refused_verifier(RevocationCheckMode::CrlOnly, closed, &[&file], &ca);
        check(&verifier, &leaf, &[]).unwrap();
        assert_eq!(gate.requests(), 0, "static CRL");

        for (crl, accepted) in [(&good, true), (&revoked, false)] {
            let (verifier, gate) = refused_verifier(RevocationCheckMode::CrlOnly, closed, &[], &ca);
            let info = CrlInfo::parse_and_verify(crl, &ca.der, &verifier.algorithms).unwrap();
            let ttl = Duration::from_secs(60);
            verifier
                .crl_cache
                .insert(CRL_URL.to_string(), Arc::new(info), ttl);
            match check(&verifier, &leaf, &[]) {
                Ok(()) => assert!(accepted),
                Err(e) => assert!(
                    !accepted && matches!(e, RevocationError::CertificateRevoked(_)),
                    "{}",
                    e.kind()
                ),
            }
            assert_eq!(gate.requests(), 0, "cached CRL");
        }

        let (verifier, gate) = refused_verifier(RevocationCheckMode::OcspOnly, closed, &[], &ca);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let response = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key).build();
        let (response, _) = evaluate(&verifier, &response, &leaf, &ca, None).unwrap();
        let cache = verifier.ocsp_cache.as_ref().unwrap();
        cache.insert(cert_id.cache_key(), response);
        check(&verifier, &leaf, &[]).unwrap();
        assert_eq!(gate.requests(), 0, "cached OCSP response");
    }

    // --- Shared requests -------------------------------------------------------

    use crate::revocation::test_pki::{AnswerServer, Asked, PROMPT, RecordingGate, join_promptly};
    use std::thread::JoinHandle;

    /// How many checks need the same answer at once in these tests.
    const CHECKS: usize = 12;

    const POLICIES: [FallbackBehavior; 2] =
        [FallbackBehavior::FailClosed, FallbackBehavior::FailOpen];

    fn crl_point(url: String) -> Vec<rcgen::CrlDistributionPoint> {
        vec![rcgen::CrlDistributionPoint { uris: vec![url] }]
    }

    /// A certificate whose CRL is at `url`.
    fn leaf_with_crl(ca: &Ca, serial: u8, url: String) -> Vec<u8> {
        ca.leaf_with("peer@usg.test", &[0x50, serial], |params| {
            params.crl_distribution_points = crl_point(url);
        })
    }

    /// A certificate whose OCSP responder is at `url`.
    fn leaf_with_ocsp(ca: &Ca, serial: u8, url: &str) -> Vec<u8> {
        ca.leaf_with("peer@usg.test", &[0x51, serial], |params| {
            params.custom_extensions = vec![ocsp_access(url)];
        })
    }

    /// A time after the nextUpdate of [`Ca::crl`].
    fn after_next_update() -> UnixTime {
        let later = chrono::DateTime::parse_from_rfc3339("2100-01-01T00:00:00Z").unwrap();
        UnixTime::since_unix_epoch(Duration::from_secs(later.timestamp() as u64))
    }

    /// A verifier that may use the network through `gate`, with time limits
    /// no test reaches.
    fn shared_verifier(
        check_mode: RevocationCheckMode,
        fallback_behavior: FallbackBehavior,
        static_crls: &[&TempFile],
        anchors: &[&Ca],
        gate: Arc<dyn NetworkGate>,
    ) -> Arc<RevocationCheckingVerifier> {
        let config = RevocationConfig {
            check_mode,
            fallback_behavior,
            crl_config: CrlConfig {
                static_crl_paths: static_crls.iter().map(|file| file.path()).collect(),
                ..CrlConfig::http_fetch(120, 3600, 10)
            },
            ocsp_config: OcspConfig::http_fetch(120, 3600, 10),
        };
        Arc::new(
            RevocationCheckingVerifier::with_webpki_verifier(config, accept_all())
                .unwrap()
                .with_issuer_certificates(anchors.iter().map(|ca| ca.der.clone()).collect())
                .with_network_gate(gate),
        )
    }

    type Checking = JoinHandle<Result<(), RevocationError>>;

    /// Check `leaf` on a thread of its own.
    fn start_check(
        verifier: &Arc<RevocationCheckingVerifier>,
        leaf: &[u8],
        intermediates: &[&[u8]],
        now: UnixTime,
    ) -> Checking {
        let (verifier, leaf) = (Arc::clone(verifier), leaf.to_vec());
        let intermediates: Vec<_> = intermediates.iter().map(|der| der.to_vec()).collect();
        std::thread::spawn(move || {
            let intermediates: Vec<_> = intermediates.iter().map(Vec::as_slice).collect();
            verifier.check_chain(&leaf, &intermediates, now)
        })
    }

    /// Start the checks of `leaves` at the same time; all have a place when
    /// this returns. The first one is the one that sends the request.
    fn start_checks(
        verifier: &Arc<RevocationCheckingVerifier>,
        gate: &RecordingGate,
        leaves: &[Vec<u8>],
    ) -> Vec<Checking> {
        let before = gate.admitted().len();
        let mut checks = Vec::new();
        for leaf in leaves {
            checks.push(start_check(verifier, leaf, &[], UnixTime::now()));
            gate.wait_admitted(before + 1);
        }
        gate.wait_admitted(before + leaves.len());
        checks
    }

    fn verdicts(checks: Vec<Checking>) -> Vec<Result<(), RevocationError>> {
        checks
            .into_iter()
            .map(|check| join_promptly(check).expect("a check does not panic"))
            .collect()
    }

    fn kind(verdict: &Result<(), RevocationError>) -> &'static str {
        verdict.as_ref().err().map_or("Ok", RevocationError::kind)
    }

    fn assert_no_flights(verifier: &RevocationCheckingVerifier) {
        assert_eq!(verifier.crl_flights.running(), 0);
        assert_eq!(verifier.ocsp_flights.running(), 0);
    }

    fn purposes(gate: &RecordingGate) -> (usize, usize) {
        let admitted = gate.admitted();
        let requests = admitted
            .iter()
            .filter(|(_, purpose)| *purpose == NetworkPurpose::Request)
            .count();
        (requests, admitted.len() - requests)
    }

    /// Checks that need one CRL at the same time download it once. Each looks
    /// up its own certificate: the revoked one is rejected, the others pass.
    #[test]
    fn one_download_answers_all_who_need_the_crl() {
        for policy in POLICIES {
            let ca = Arc::new(Ca::root("USG Shared CA"));
            let revoked = Arc::new(Mutex::new(Vec::new()));
            let (signer, listed) = (Arc::clone(&ca), Arc::clone(&revoked));
            let server = AnswerServer::start(move |_| {
                let listed: Vec<u8> = listed.lock().unwrap().clone();
                Some(signer.crl(1, &[&listed]))
            });
            let leaves: Vec<_> = (0..CHECKS)
                .map(|n| leaf_with_crl(&ca, n as u8, server.url("/ca.crl")))
                .collect();
            *revoked.lock().unwrap() = leaves[CHECKS / 2].clone();
            let gate = Arc::<RecordingGate>::default();
            let mode = RevocationCheckMode::CrlOnly;
            let verifier = shared_verifier(mode, policy, &[], &[&ca], gate.clone());

            server.hold();
            let checks = start_checks(&verifier, &gate, &leaves);
            assert_eq!(purposes(&gate), (1, CHECKS - 1));
            server.release();
            for (n, verdict) in verdicts(checks).iter().enumerate() {
                let expected = if n == CHECKS / 2 {
                    "CertificateRevoked"
                } else {
                    "Ok"
                };
                assert_eq!(kind(verdict), expected, "check {n}, {policy:?}");
            }
            assert_eq!(server.requests(), 1);
            assert_no_flights(&verifier);
            assert_eq!(gate.places(), 0);

            // From the cache from now on.
            check(&verifier, &leaves[0], &[]).unwrap();
            assert_eq!(server.requests(), 1);
            assert_eq!(gate.admitted().len(), CHECKS);
        }
    }

    /// A CRL that gets into the cache after a check has looked there, and
    /// before it asks for a place, decides that check: it needs no place.
    #[test]
    fn crl_cached_since_the_first_look_needs_no_place() {
        let ca = Ca::root("USG Shared CA");
        let url = "http://127.0.0.1:9/ca.crl";
        let leaf = leaf_with_crl(&ca, 1, url.to_string());
        let gate = Arc::new(Refusing::default());
        let verifier = shared_verifier(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailOpen,
            &[],
            &[&ca],
            gate.clone(),
        );
        let verified = |number| {
            let crl = ca.crl(number, &[]);
            Arc::new(CrlInfo::parse_and_verify(&crl, &ca.der, &verifier.algorithms).unwrap())
        };
        let insert = |crl: &Arc<CrlInfo>| {
            let ttl = Duration::from_secs(3600);
            verifier
                .crl_cache
                .insert(url.to_string(), Arc::clone(crl), ttl);
        };
        // The first look finds a CRL that is stale, but learns that only when
        // it can read the accepted number, which the test holds until the
        // newer CRL is in the cache.
        let (stale, newer) = (verified(1), verified(2));
        let spki = subject_public_key_info(&ca.der).unwrap();
        verifier.accept_crl(&newer, &spki, UnixTime::now()).unwrap();
        insert(&stale);
        let issuer = (stale.issuer_raw.clone(), spki);
        let accepted_number = verifier.crl_numbers.get_mut(&issuer).unwrap();
        let unused = Arc::strong_count(&stale);
        let checking = start_check(&verifier, &leaf, &[], UnixTime::now());
        let start = std::time::Instant::now();
        while Arc::strong_count(&stale) == unused {
            assert!(start.elapsed() < PROMPT, "the check looks into the cache");
            std::thread::yield_now();
        }
        insert(&newer);
        drop(accepted_number);

        assert_eq!(kind(&verdicts(vec![checking])[0]), "Ok");
        assert_eq!(gate.requests(), 0);
        assert_no_flights(&verifier);
    }

    /// A CRL server that takes the request and does not answer: the fetch
    /// timeout ends every check that waits. The next one asks again.
    #[test]
    fn hanging_download_ends_at_its_timeout() {
        let ca = Arc::new(Ca::root("USG Shared CA"));
        let signer = Arc::clone(&ca);
        let server = AnswerServer::start(move |_| Some(signer.crl(1, &[])));
        let leaf = leaf_with_crl(&ca, 1, server.url("/ca.crl"));
        let gate = Arc::<RecordingGate>::default();
        let config = RevocationConfig {
            check_mode: RevocationCheckMode::CrlOnly,
            fallback_behavior: FallbackBehavior::FailClosed,
            crl_config: CrlConfig::http_fetch(2, 3600, 10),
            ocsp_config: OcspConfig::default(),
        };
        let verifier = Arc::new(
            RevocationCheckingVerifier::with_webpki_verifier(config, accept_all())
                .unwrap()
                .with_issuer_certificates(vec![ca.der.clone()])
                .with_network_gate(gate.clone()),
        );

        server.hold();
        let checks = start_checks(&verifier, &gate, &vec![leaf.clone(); CHECKS]);
        for verdict in verdicts(checks) {
            // On a busy machine a check may come after the timeout and send a
            // request of its own, which ends the same way.
            let kind = kind(&verdict);
            assert!(
                ["HttpTimeout", "SharedRequestFailed"].contains(&kind),
                "{kind}"
            );
        }
        assert_no_flights(&verifier);
        assert_eq!(gate.places(), 0);

        // More than one attempt: on a busy machine even an answer that is sent
        // at once can miss the short timeout.
        server.release();
        let released = std::time::Instant::now();
        while check(&verifier, &leaf, &[]).is_err() {
            assert!(released.elapsed() < PROMPT, "later checks never succeed");
        }
    }

    /// A failed download fails all who wait for it, as the fail policy says;
    /// the next check downloads again.
    #[test]
    fn failed_download_is_shared_once() {
        for policy in POLICIES {
            let ca = Arc::new(Ca::root("USG Shared CA"));
            let signer = Arc::clone(&ca);
            let server =
                AnswerServer::start(move |asked| (asked.number > 1).then(|| signer.crl(1, &[])));
            let leaves: Vec<_> = (0..CHECKS)
                .map(|n| leaf_with_crl(&ca, n as u8, server.url("/ca.crl")))
                .collect();
            let gate = Arc::<RecordingGate>::default();
            let mode = RevocationCheckMode::CrlOnly;
            let verifier = shared_verifier(mode, policy, &[], &[&ca], gate.clone());

            server.hold();
            let checks = start_checks(&verifier, &gate, &leaves);
            server.release();
            let verdicts = verdicts(checks);
            let kinds = |expected| {
                verdicts
                    .iter()
                    .filter(|verdict| kind(verdict) == expected)
                    .count()
            };
            match policy {
                FallbackBehavior::FailOpen => assert_eq!(kinds("Ok"), CHECKS),
                FallbackBehavior::FailClosed => {
                    assert_eq!(kinds("HttpError"), 1);
                    assert_eq!(kinds("SharedRequestFailed"), CHECKS - 1);
                }
            }
            assert_eq!(server.requests(), 1, "{policy:?}");
            assert_no_flights(&verifier);

            for _ in 0..2 {
                check(&verifier, &leaves[0], &[]).unwrap();
                assert_eq!(server.requests(), 2, "{policy:?}: downloaded, then cached");
            }
        }
    }

    /// Two CAs of the same Name with one CRL URL: each check needs a CRL that
    /// its own issuer's key signed, so they share neither the download nor
    /// the CRL.
    #[test]
    fn download_is_not_shared_between_issuer_keys() {
        let ca = Arc::new(Ca::root("USG Shared CA"));
        let other = Ca::impostor_of(&ca);
        let signer = Arc::clone(&ca);
        let server = AnswerServer::start(move |_| Some(signer.crl(1, &[])));
        let url = server.url("/ca.crl");
        let (own, foreign) = (
            leaf_with_crl(&ca, 1, url.clone()),
            leaf_with_crl(&other, 2, url),
        );
        let gate = Arc::<RecordingGate>::default();
        let verifier = shared_verifier(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailClosed,
            &[],
            &[&ca, &other],
            gate.clone(),
        );

        server.hold();
        let checks = start_checks(&verifier, &gate, &[own, foreign.clone()]);
        server.wait_requests(2);
        assert_eq!(purposes(&gate), (2, 0));
        server.release();
        let verdicts = verdicts(checks);
        assert_eq!(kind(&verdicts[0]), "Ok");
        assert_eq!(kind(&verdicts[1]), "InvalidSignature");
        // Nor from the cache, which now has the CRL of the first.
        let verdict = check(&verifier, &foreign, &[]);
        assert_eq!(kind(&verdict), "InvalidSignature");
        assert_eq!(server.requests(), 3);
    }

    #[test]
    fn verifiers_share_nothing() {
        let ca = Arc::new(Ca::root("USG Shared CA"));
        let signer = Arc::clone(&ca);
        let server = AnswerServer::start(move |_| Some(signer.crl(1, &[])));
        let leaf = leaf_with_crl(&ca, 1, server.url("/ca.crl"));
        server.hold();
        let checks: Vec<_> = (0..2)
            .map(|_| {
                let verifier = shared_verifier(
                    RevocationCheckMode::CrlOnly,
                    FallbackBehavior::FailClosed,
                    &[],
                    &[&ca],
                    Arc::<RecordingGate>::default(),
                );
                start_check(&verifier, &leaf, &[], UnixTime::now())
            })
            .collect();
        server.wait_requests(2);
        server.release();
        assert!(verdicts(checks).iter().all(Result::is_ok));
        assert_eq!(server.requests(), 2);
    }

    /// Whether a shared CRL is current, each check decides at its own time,
    /// whichever of them downloaded it. It is cached only if it is current
    /// for the one that did.
    #[test]
    fn shared_crl_is_judged_at_each_checks_own_time() {
        let ca = Arc::new(Ca::root("USG Shared CA"));
        let signer = Arc::clone(&ca);
        let server = AnswerServer::start(move |_| Some(signer.crl(1, &[])));
        let leaf = leaf_with_crl(&ca, 1, server.url("/ca.crl"));
        for late_one_leads in [false, true] {
            let gate = Arc::<RecordingGate>::default();
            let verifier = shared_verifier(
                RevocationCheckMode::CrlOnly,
                FallbackBehavior::FailClosed,
                &[],
                &[&ca],
                gate.clone(),
            );
            let before = server.requests();
            server.hold();
            let start = |late: bool| {
                let now = if late {
                    after_next_update()
                } else {
                    UnixTime::now()
                };
                start_check(&verifier, &leaf, &[], now)
            };
            let leader = start(late_one_leads);
            gate.wait_admitted(1);
            let waiter = start(!late_one_leads);
            gate.wait_admitted(2);
            server.release();

            let mut verdicts = verdicts(vec![leader, waiter]);
            if late_one_leads {
                verdicts.reverse();
            }
            assert_eq!(kind(&verdicts[0]), "Ok", "late leads: {late_one_leads}");
            assert_eq!(kind(&verdicts[1]), "CrlExpired");
            assert_eq!(server.requests(), before + 1);
            assert_eq!(verifier.crl_cache.is_empty(), late_one_leads);
        }
    }

    /// A newer CRL of the issuer is accepted between the arrival of a shared
    /// one and a check's decision. If the shared one was accepted when it
    /// arrived, a revocation it lists still rejects, which is final; it no
    /// longer passes a certificate it does not list. If it was not accepted,
    /// it says nothing at all.
    #[test]
    fn revocation_in_a_shared_crl_outlives_a_newer_crl() {
        let ca = Ca::root("USG Shared CA");
        let (listed, unlisted) = (
            ca.leaf("peer@usg.test", &[0x53, 0x01]),
            ca.leaf("peer@usg.test", &[0x53, 0x02]),
        );
        let (verifier, _files) = crl_verifier(&[], &[&ca]);
        let spki = subject_public_key_info(&ca.der).unwrap();
        let now = UnixTime::now();
        let verified = |number, revoked: &[&[u8]]| {
            CrlInfo::parse_and_verify(&ca.crl(number, revoked), &ca.der, &verifier.algorithms)
                .unwrap()
        };
        let mut shared = SharedCrl {
            crl: Arc::new(verified(1, &[&listed])),
            accepted: true,
        };
        let verdict = |shared: &SharedCrl, leaf: &[u8]| {
            let verdict = verifier.shared_crl_verdict(shared, &spki, &Ca::serial_of(leaf), now);
            kind(&verdict)
        };
        assert_eq!(verdict(&shared, &listed), "CertificateRevoked");
        assert_eq!(verdict(&shared, &unlisted), "Ok");

        verifier.accept_crl(&verified(2, &[]), &spki, now).unwrap();
        assert_eq!(verdict(&shared, &listed), "CertificateRevoked");
        assert_eq!(verdict(&shared, &unlisted), "StaleCrl");
        shared.accepted = false;
        assert_eq!(verdict(&shared, &listed), "StaleCrl");
        assert_eq!(verdict(&shared, &unlisted), "StaleCrl");
    }

    /// RFC 5280 §5.2.3: a shared CRL with a lower crlNumber than one already
    /// accepted is refused for all, and not cached.
    #[test]
    fn stale_shared_crl_is_refused_for_all() {
        let ca = Arc::new(Ca::root("USG Shared CA"));
        let signer = Arc::clone(&ca);
        let server = AnswerServer::start(move |_| Some(signer.crl(3, &[])));
        let leaves: Vec<_> = (0..3)
            .map(|n| leaf_with_crl(&ca, n, server.url("/ca.crl")))
            .collect();
        let gate = Arc::<RecordingGate>::default();
        let verifier = shared_verifier(
            RevocationCheckMode::CrlOnly,
            FallbackBehavior::FailClosed,
            &[],
            &[&ca],
            gate.clone(),
        );
        let newer =
            CrlInfo::parse_and_verify(&ca.crl(5, &[]), &ca.der, &verifier.algorithms).unwrap();
        let spki = subject_public_key_info(&ca.der).unwrap();
        verifier.accept_crl(&newer, &spki, UnixTime::now()).unwrap();

        server.hold();
        let checks = start_checks(&verifier, &gate, &leaves);
        server.release();
        for verdict in verdicts(checks) {
            assert_eq!(kind(&verdict), "StaleCrl");
        }
        assert_eq!(server.requests(), 1);
        assert!(verifier.crl_cache.is_empty());
    }

    /// The requests [`networked_leaf`] needs first, held on threads of their
    /// own, as if other checks had sent them. Ending them abandons them.
    struct Occupied {
        end: Vec<std::sync::mpsc::Sender<()>>,
        leaders: Vec<JoinHandle<()>>,
    }

    impl Occupied {
        fn start(verifier: &Arc<RevocationCheckingVerifier>, leaf: &[u8], ca: &Ca) -> Self {
            let cert_id = OcspRequestBuilder::new(leaf, &ca.der).unwrap().cert_id();
            let issuer_spki = subject_public_key_info(&ca.der).unwrap();
            let ocsp = OcspKey {
                url: OCSP_URL.to_string(),
                issuer_spki: issuer_spki.clone(),
                cert_id: cert_id.cache_key(),
            };
            let crl = CrlKey {
                url: CRL_URL.to_string(),
                issuer_name: subject_of(&ca.der),
                issuer_spki,
            };
            let mut occupied = Self {
                end: Vec::new(),
                leaders: Vec::new(),
            };
            occupied.hold(verifier, |v| &v.ocsp_flights, ocsp);
            occupied.hold(verifier, |v| &v.crl_flights, crl);
            occupied
        }

        fn hold<K, T>(
            &mut self,
            verifier: &Arc<RevocationCheckingVerifier>,
            flights: fn(&RevocationCheckingVerifier) -> &Flights<K, T>,
            key: K,
        ) where
            K: Eq + std::hash::Hash + Clone + Send + 'static,
            T: Clone + 'static,
        {
            let verifier = Arc::clone(verifier);
            let (started, has_started) = std::sync::mpsc::channel();
            let (end, ended) = std::sync::mpsc::channel::<()>();
            self.end.push(end);
            self.leaders.push(std::thread::spawn(move || {
                let network = Network {
                    gate: None,
                    certificate: b"another peer",
                };
                let _ = flights(&verifier).join(
                    key,
                    network,
                    || None,
                    || {
                        started.send(()).unwrap();
                        let _ = ended.recv();
                        panic!("the test asked this request to panic");
                    },
                );
            }));
            has_started
                .recv_timeout(PROMPT)
                .expect("the request is made");
        }

        fn abandon(self) {
            drop(self.end);
            for leader in self.leaders {
                assert!(leader.join().is_err());
            }
        }
    }

    /// `crl` as the static CRL of a verifier whose mode asks OCSP first.
    fn crl_for_after_ocsp(mode: RevocationCheckMode, crl: &TempFile) -> Vec<&TempFile> {
        if mode == RevocationCheckMode::CrlOnly {
            Vec::new()
        } else {
            vec![crl]
        }
    }

    /// A check that may not wait for a request another one has sent is
    /// rejected in every mode, also with the fail-open policy, although a CRL
    /// is there that could answer after OCSP.
    #[test]
    fn refused_wait_rejects_in_every_mode() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        let crl = TempFile::new(&ca.crl(1, &[]));
        for mode in NETWORK_MODES {
            for policy in POLICIES {
                let gate = Arc::new(RecordingGate::refusing(NetworkPurpose::Wait));
                let files = crl_for_after_ocsp(mode, &crl);
                let verifier = shared_verifier(mode, policy, &files, &[&ca], gate.clone());
                let occupied = Occupied::start(&verifier, &leaf, &ca);
                let verdict = check(&verifier, &leaf, &[]);
                assert_eq!(kind(&verdict), "CheckLimitReached", "{mode:?}, {policy:?}");
                assert!(gate.admitted().is_empty(), "{mode:?}, {policy:?}");
                occupied.abandon();
                assert_no_flights(&verifier);
            }
        }
    }

    /// The same for a check whose shared request did not end: that is not an
    /// inconclusive answer, and no other source is asked.
    #[test]
    fn abandoned_request_rejects_in_every_mode() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        let crl = TempFile::new(&ca.crl(1, &[]));
        for mode in NETWORK_MODES {
            for policy in POLICIES {
                let gate = Arc::<RecordingGate>::default();
                let files = crl_for_after_ocsp(mode, &crl);
                let verifier = shared_verifier(mode, policy, &files, &[&ca], gate.clone());
                let occupied = Occupied::start(&verifier, &leaf, &ca);
                let waiting = start_checks(&verifier, &gate, std::slice::from_ref(&leaf));
                occupied.abandon();
                let verdict = &verdicts(waiting)[0];
                let case = format!("{mode:?}, {policy:?}");
                assert_eq!(kind(verdict), "SharedRequestAbandoned", "{case}");
                assert_eq!(purposes(&gate), (0, 1), "{case}");
            }
        }
    }

    /// And for the CRL of a delegated OCSP responder, in both roles.
    #[test]
    fn unfinished_crl_of_the_ocsp_responder_is_final() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let (key, responder) = ca.responder_with("USG OCSP Responder", true, false, |params| {
            params.crl_distribution_points = crl_points();
        });
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &key);
        spec.certs = vec![responder];
        let response = spec.build();
        for (gate, expected) in [
            (
                RecordingGate::refusing(NetworkPurpose::Wait),
                "CheckLimitReached",
            ),
            (RecordingGate::default(), "SharedRequestAbandoned"),
        ] {
            let gate = Arc::new(gate);
            let verifier = shared_verifier(
                RevocationCheckMode::PreferOcsp,
                FallbackBehavior::FailOpen,
                &[],
                &[&ca],
                gate.clone(),
            );
            let occupied = Occupied::start(&verifier, &leaf, &ca);
            let error = std::thread::scope(|scope| {
                let evaluated =
                    scope.spawn(|| evaluate(&verifier, &response, &leaf, &ca, None).unwrap_err());
                if expected == "SharedRequestAbandoned" {
                    gate.wait_admitted(1);
                    occupied.abandon();
                }
                evaluated.join().unwrap()
            });
            assert_eq!(error.kind(), expected);
            assert!(is_final(&error));
        }
    }

    /// What a [`BrokenGate`] does with what it should run.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Broken {
        Skips,
        Panics,
    }

    /// Admits everything and then does not run it.
    #[derive(Debug)]
    struct BrokenGate(Broken);

    impl NetworkGate for BrokenGate {
        fn admit(&self, _: &[u8], _: NetworkPurpose) -> Option<Box<dyn Send>> {
            Some(Box::new(()))
        }

        fn block(&self, _: &mut dyn FnMut()) {
            if self.0 == Broken::Panics {
                panic!("the test asked this gate to panic");
            }
        }
    }

    /// A gate that does not run the request it admitted has refused it, and
    /// nothing is left that later checks would wait for.
    #[test]
    fn gate_that_does_not_run_the_request_rejects() {
        let ca = Ca::root("USG Gate CA");
        let leaf = networked_leaf(&ca);
        for mode in NETWORK_MODES {
            for broken in [Broken::Skips, Broken::Panics] {
                let case = format!("{mode:?}, {broken:?}");
                let verifier = shared_verifier(
                    mode,
                    FallbackBehavior::FailOpen,
                    &[],
                    &[&ca],
                    Arc::new(BrokenGate(broken)),
                );
                let result = start_check(&verifier, &leaf, &[], UnixTime::now()).join();
                match broken {
                    Broken::Skips => {
                        assert_eq!(kind(&result.unwrap()), "CheckLimitReached", "{case}");
                    }
                    Broken::Panics => assert!(result.is_err(), "{case}"),
                }
                assert_no_flights(&verifier);
            }
        }
    }

    /// Two certificates of one issuing CA, with the same Name and key; only
    /// the first may sign CRLs.
    fn issuing_ca_and_its_twin(root: &Ca) -> (Ca, Ca) {
        let ca = Ca::intermediate("USG Issuing CA", root);
        let mut params = ca.params.clone();
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let der = params
            .signed_by(&ca.key, &root.issuer())
            .unwrap()
            .der()
            .to_vec();
        let key = KeyPair::try_from(ca.key.serialize_der()).unwrap();
        (ca, Ca { key, params, der })
    }

    /// RFC 5280 §4.2.1.3: a CA certificate without cRLSign gives no CRL
    /// verdict, although a CRL was verified for another certificate of the
    /// same Name and key: a static, a cached or a shared one. The certificate
    /// with cRLSign is not affected.
    #[test]
    fn crl_sign_is_checked_on_each_checks_own_issuer() {
        let root = Ca::root("USG Root CA");
        let (ca, twin) = issuing_ca_and_its_twin(&root);
        let root_crl = TempFile::new(&root.crl(1, &[]));
        let ca_crl = ca.crl(1, &[]);
        let ca_file = TempFile::new(&ca_crl);
        let server = AnswerServer::start(move |_| Some(ca_crl.clone()));
        let leaf = leaf_with_crl(&ca, 1, server.url("/ca.crl"));
        let refused = |verdict: Result<(), RevocationError>, case: &str| match verdict {
            Err(RevocationError::InvalidSignature(why)) => assert!(why.contains("cRLSign")),
            other => panic!("{case}: {}", kind(&other)),
        };
        let new_verifier = |files: &[&TempFile]| {
            let gate = Arc::<RecordingGate>::default();
            let verifier = shared_verifier(
                RevocationCheckMode::CrlOnly,
                FallbackBehavior::FailClosed,
                files,
                &[&root],
                gate.clone(),
            );
            (verifier, gate)
        };

        for twin_first in [false, true] {
            for (case, files) in [
                ("static", vec![&root_crl, &ca_file]),
                ("cached", vec![&root_crl]),
            ] {
                let (verifier, _) = new_verifier(&files);
                if twin_first {
                    refused(check(&verifier, &leaf, &[&twin.der]), case);
                }
                check(&verifier, &leaf, &[&ca.der]).unwrap();
                refused(check(&verifier, &leaf, &[&twin.der]), case);
                check(&verifier, &leaf, &[&ca.der]).unwrap();
            }
        }
        assert_eq!(server.requests(), 2, "one for each verifier with a cache");

        // Shared: refused at once, while the download runs.
        let (verifier, gate) = new_verifier(&[&root_crl]);
        server.hold();
        let leader = start_check(&verifier, &leaf, &[&ca.der], UnixTime::now());
        gate.wait_admitted(1);
        refused(check(&verifier, &leaf, &[&twin.der]), "shared");
        assert_eq!(gate.admitted().len(), 1);
        let waiter = start_check(&verifier, &leaf, &[&ca.der], UnixTime::now());
        gate.wait_admitted(2);
        server.release();
        assert!(verdicts(vec![leader, waiter]).iter().all(Result::is_ok));
    }

    /// An OCSP responder at `/ocsp` that answers for the certificates of
    /// `ca` in `leaves`, and says for each what `adjust` makes of a "good"
    /// response with the right nonce.
    fn ocsp_responder(
        ca: &Arc<Ca>,
        serials: &'static [u8],
        adjust: impl Fn(&mut OcspResponseSpec<'_>) + Send + Sync + 'static,
    ) -> AnswerServer {
        let ca = Arc::clone(ca);
        AnswerServer::start(move |asked: &Asked| {
            // The request holds the serial number of the certificate as an
            // INTEGER of two octets.
            let serial = serials
                .iter()
                .copied()
                .find(|&n| asked.body.windows(4).any(|w| w == [0x02, 0x02, 0x51, n]))?;
            let leaf = leaf_with_ocsp(&ca, serial, "http://unused/");
            let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
            let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&ca.der), &ca.key);
            spec.nonce = Some(asked.nonce());
            adjust(&mut spec);
            Some(spec.build())
        })
    }

    /// `n` checks of one certificate share one OCSP request, as seen by
    /// `server`; their verdicts.
    fn shared_ocsp_checks(
        server: &AnswerServer,
        verifier: &Arc<RevocationCheckingVerifier>,
        gate: &RecordingGate,
        leaf: &[u8],
    ) -> Vec<Result<(), RevocationError>> {
        let before = server.requests();
        server.hold();
        let checks = start_checks(verifier, gate, &vec![leaf.to_vec(); CHECKS]);
        server.release();
        let verdicts = verdicts(checks);
        assert_eq!(server.requests(), before + 1);
        assert_no_flights(verifier);
        verdicts
    }

    /// Checks of the same certificate at the same time send one OCSP request;
    /// that of another certificate is separate. A shared "revoked" rejects
    /// all, also with the fail-open policy.
    #[test]
    fn one_ocsp_request_answers_all_checks_of_the_certificate() {
        let ca = Arc::new(Ca::root("USG OCSP CA"));
        for (status, expected) in [
            (OcspAnswer::Good, "Ok"),
            (OcspAnswer::Revoked, "CertificateRevoked"),
        ] {
            let server = ocsp_responder(&ca, &[1, 2], move |spec| spec.answer = status);
            let url = server.url("/ocsp");
            let (leaf, other) = (leaf_with_ocsp(&ca, 1, &url), leaf_with_ocsp(&ca, 2, &url));
            let gate = Arc::<RecordingGate>::default();
            let verifier = shared_verifier(
                RevocationCheckMode::OcspOnly,
                FallbackBehavior::FailOpen,
                &[],
                &[&ca],
                gate.clone(),
            );

            server.hold();
            let mut checks = start_checks(&verifier, &gate, &vec![leaf.clone(); CHECKS]);
            checks.extend(start_checks(&verifier, &gate, &[other]));
            server.wait_requests(2);
            assert_eq!(purposes(&gate), (2, CHECKS - 1));
            server.release();
            for verdict in verdicts(checks) {
                assert_eq!(kind(&verdict), expected);
            }
            assert_eq!(server.requests(), 2);
            // From the cache from now on.
            assert_eq!(kind(&check(&verifier, &leaf, &[])), expected);
            assert_eq!(server.requests(), 2);
        }
    }

    /// Two issuer keys can have the same bits and so the same CertID, but not
    /// the same algorithm. A response is verified with both, so the checks do
    /// not share it.
    #[test]
    fn ocsp_request_is_not_shared_between_key_algorithms() {
        // namedCurve secp256r1, and the same with another last arc.
        const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        let ca = Arc::new(Ca::root("USG OCSP CA"));
        let at = ca.der.windows(P256.len()).position(|w| w == P256).unwrap();
        let mut other_issuer = ca.der.clone();
        other_issuer[at + P256.len() - 1] = 0x06;

        let server = ocsp_responder(&ca, &[1], |_| {});
        let leaf = leaf_with_ocsp(&ca, 1, &server.url("/ocsp"));
        let cert_id = |issuer: &[u8]| OcspRequestBuilder::new(&leaf, issuer).unwrap().cert_id();
        assert!(cert_id(&ca.der) == cert_id(&other_issuer));
        let gate = Arc::<RecordingGate>::default();
        let verifier = shared_verifier(
            RevocationCheckMode::OcspOnly,
            FallbackBehavior::FailClosed,
            &[],
            &[&ca],
            gate.clone(),
        );

        server.hold();
        let checks = [ca.der.clone(), other_issuer]
            .into_iter()
            .enumerate()
            .map(|(n, issuer)| {
                let (verifier, leaf) = (Arc::clone(&verifier), leaf.clone());
                let checking = std::thread::spawn(move || {
                    let check = Check {
                        certificate: b"the peer",
                        now: UnixTime::now(),
                    };
                    verifier.ocsp_status(&leaf, &issuer, check)
                });
                gate.wait_admitted(n + 1);
                checking
            })
            .collect();
        assert_eq!(purposes(&gate), (2, 0));
        server.release();
        let verdicts = verdicts(checks);
        assert_eq!(kind(&verdicts[0]), "Ok");
        assert_eq!(kind(&verdicts[1]), "InvalidSignature");
    }

    /// RFC 9654 §2.1 (was RFC 8954): a response with another nonce answers none
    /// of the checks. One without a nonce answers all who wait, and no later
    /// one.
    #[test]
    fn nonce_of_a_shared_ocsp_request() {
        let ca = Arc::new(Ca::root("USG OCSP CA"));
        let start = |adjust: fn(&mut OcspResponseSpec<'_>)| {
            let server = ocsp_responder(&ca, &[1], adjust);
            let leaf = leaf_with_ocsp(&ca, 1, &server.url("/ocsp"));
            let gate = Arc::<RecordingGate>::default();
            let verifier = shared_verifier(
                RevocationCheckMode::OcspOnly,
                FallbackBehavior::FailClosed,
                &[],
                &[&ca],
                gate.clone(),
            );
            (server, leaf, gate, verifier)
        };

        let (server, leaf, gate, verifier) = start(|spec| spec.nonce = Some(vec![0x24; 32]));
        let verdicts = shared_ocsp_checks(&server, &verifier, &gate, &leaf);
        assert_eq!(
            verdicts.iter().filter(|v| kind(v) == "OcspError").count(),
            1
        );
        let shared = |verdict: &&Result<(), RevocationError>| {
            matches!(
                verdict,
                Err(RevocationError::SharedRequestFailed("OcspError"))
            )
        };
        assert_eq!(verdicts.iter().filter(shared).count(), CHECKS - 1);

        let (server, leaf, gate, verifier) = start(|spec| spec.nonce = None);
        for _ in 0..2 {
            // Twice, with a request each time: nothing was cached.
            let verdicts = shared_ocsp_checks(&server, &verifier, &gate, &leaf);
            assert!(verdicts.iter().all(Result::is_ok));
        }
        assert_eq!(server.requests(), 2);
    }

    /// RFC 9654 §2.1 (was RFC 8954): every request that is sent has a nonce of
    /// its own, so that a recorded response does not answer a later one.
    #[test]
    fn every_ocsp_request_has_its_own_nonce() {
        let ca = Arc::new(Ca::root("USG OCSP CA"));
        let nonces = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&nonces);
        let server = ocsp_responder(&ca, &[1, 2], move |spec| {
            seen.lock().unwrap().extend(spec.nonce.take());
        });
        let verifier = shared_verifier(
            RevocationCheckMode::OcspOnly,
            FallbackBehavior::FailClosed,
            &[],
            &[&ca],
            Arc::<RecordingGate>::default(),
        );
        // The same certificate twice, which is not cached without a nonce in
        // the response, and another one.
        for serial in [1, 1, 2] {
            let leaf = leaf_with_ocsp(&ca, serial, &server.url("/ocsp"));
            check(&verifier, &leaf, &[]).unwrap();
        }
        let nonces = nonces.lock().unwrap();
        assert_eq!(nonces.len(), 3);
        assert!(nonces.iter().all(|nonce| nonce.len() == 32));
        assert!(nonces[0] != nonces[1] && nonces[0] != nonces[2] && nonces[1] != nonces[2]);
    }

    /// The validity of a shared answer ends between the time of the check that
    /// asked and that of one that waits: by nextUpdate, or without one by the
    /// maximum age. "Revoked" still rejects both, also with the fail-open
    /// policy and although a CRL says otherwise. "Good" passes only the first.
    #[test]
    fn shared_ocsp_revocation_outlives_its_validity() {
        use FallbackBehavior::{FailClosed, FailOpen};
        use RevocationCheckMode::{Both, OcspOnly, PreferOcsp};

        let ca = Arc::new(Ca::root("USG OCSP CA"));
        let clean = TempFile::new(&ca.crl(1, &[]));
        let sooner = UnixTime::now();
        // After the responder's nextUpdate, which is in one day, and before
        // that of the CRL.
        let later =
            UnixTime::since_unix_epoch(Duration::from_secs(sooner.as_secs() + 2 * 24 * 3600));
        // What a check gets that finds a "good" answer out of date.
        for (mode, policy, outdated_good) in [
            (OcspOnly, FailClosed, "OcspError"),
            (OcspOnly, FailOpen, "Ok"),
            (PreferOcsp, FailOpen, "Ok"),
            (Both, FailOpen, "Ok"),
        ] {
            for (status, first, second) in [
                (OcspAnswer::Good, "Ok", outdated_good),
                (
                    OcspAnswer::Revoked,
                    "CertificateRevoked",
                    "CertificateRevoked",
                ),
            ] {
                for has_next_update in [true, false] {
                    let server = ocsp_responder(&ca, &[1], move |spec| {
                        spec.answer = status;
                        spec.this_update = chrono::Utc::now();
                        if !has_next_update {
                            spec.next_update = None;
                        }
                    });
                    let leaf = leaf_with_ocsp(&ca, 1, &server.url("/ocsp"));
                    let gate = Arc::<RecordingGate>::default();
                    let verifier = shared_verifier(mode, policy, &[&clean], &[&ca], gate.clone());

                    server.hold();
                    let asking = start_check(&verifier, &leaf, &[], sooner);
                    gate.wait_admitted(1);
                    let waiting = start_check(&verifier, &leaf, &[], later);
                    gate.wait_admitted(2);
                    server.release();
                    let verdicts = verdicts(vec![asking, waiting]);
                    let case =
                        format!("{mode:?}, {policy:?}, {status:?}, nextUpdate: {has_next_update}");
                    assert_eq!(kind(&verdicts[0]), first, "{case}");
                    assert_eq!(kind(&verdicts[1]), second, "{case}");
                    assert_eq!(server.requests(), 1, "{case}");
                }
            }
        }
    }

    /// The answer of a revoked responder says nothing, not even "revoked",
    /// whether it is still current or not.
    #[test]
    fn revoked_responder_revokes_nobody() {
        let ca = Ca::root("USG OCSP CA");
        let leaf = ca.leaf("good@usg.test", &[0x30, 0x0B]);
        let cert_id = OcspRequestBuilder::new(&leaf, &ca.der).unwrap().cert_id();
        let (key, responder) = ca.responder("USG OCSP Responder", true, false);
        let mut spec = OcspResponseSpec::good(&cert_id, subject_of(&responder), &key);
        spec.answer = OcspAnswer::Revoked;
        spec.certs = vec![responder.clone()];
        let crl = ca.crl(1, &[&responder]);
        let (verifier, _files) = verifier_with(
            RevocationCheckMode::Both,
            FallbackBehavior::FailClosed,
            &[&crl],
            &[&ca],
        );
        let now = UnixTime::now();
        let answer = verifier
            .verify_ocsp_response(&spec.build(), &cert_id, &ca.der, None, now)
            .unwrap();
        let later = UnixTime::since_unix_epoch(Duration::from_secs(now.as_secs() + 2 * 24 * 3600));
        for now in [now, later] {
            let check = Check {
                certificate: b"the peer",
                now,
            };
            let error = verifier
                .accept_ocsp_answer(&answer, &ca.der, check)
                .unwrap_err();
            assert_eq!(error.kind(), "OcspError");
        }
    }

    /// RFC 6960 §4.2.2.2.1: a delegated responder without
    /// id-pkix-ocsp-nocheck is checked by each participant for itself. For
    /// one of them the responder's CRL has expired, so the shared answer does
    /// not count for it. A revoked responder makes the answer worthless for
    /// all, and never means that the certificate itself is revoked.
    #[test]
    fn responder_of_a_shared_answer_is_checked_by_each() {
        for responder_revoked in [false, true] {
            let ca = Arc::new(Ca::root("USG OCSP CA"));
            let made = Arc::new(Mutex::new(None::<(KeyPair, Vec<u8>, Vec<u8>)>));
            let (signer, material) = (Arc::clone(&ca), Arc::clone(&made));
            let server = AnswerServer::start(move |asked| {
                let material = material.lock().unwrap();
                let (key, responder, leaf) = material.as_ref()?;
                if asked.path == "/ca.crl" {
                    let revoked: &[&[u8]] = &[responder];
                    return Some(signer.crl(1, if responder_revoked { revoked } else { &[] }));
                }
                let cert_id = OcspRequestBuilder::new(leaf, &signer.der)
                    .unwrap()
                    .cert_id();
                let mut spec = OcspResponseSpec::good(&cert_id, subject_of(responder), key);
                spec.certs = vec![responder.clone()];
                spec.nonce = Some(asked.nonce());
                // Later than the CRL's nextUpdate.
                spec.next_update = Some(chrono::Utc::now() + chrono::Duration::days(365 * 200));
                Some(spec.build())
            });
            let leaf = leaf_with_ocsp(&ca, 1, &server.url("/ocsp"));
            let (key, responder) = ca.responder_with("USG OCSP Responder", true, false, |params| {
                params.crl_distribution_points = crl_point(server.url("/ca.crl"));
            });
            *made.lock().unwrap() = Some((key, responder, leaf.clone()));
            let gate = Arc::<RecordingGate>::default();
            // `prefer_ocsp`, so that the responder can be checked by CRL. The
            // certificate itself names no CRL: only OCSP can pass it.
            let verifier = shared_verifier(
                RevocationCheckMode::PreferOcsp,
                FallbackBehavior::FailClosed,
                &[],
                &[&ca],
                gate.clone(),
            );

            server.hold();
            let mut checks = start_checks(&verifier, &gate, &vec![leaf.clone(); 3]);
            checks.push(start_check(&verifier, &leaf, &[], after_next_update()));
            gate.wait_admitted(4);
            assert_eq!(purposes(&gate), (1, 3));
            server.release();
            let verdicts = verdicts(checks);
            let (late, others) = verdicts.split_last().unwrap();
            for verdict in others {
                let expected = if responder_revoked {
                    "DistributionPointError"
                } else {
                    "Ok"
                };
                assert_eq!(kind(verdict), expected);
            }
            assert_eq!(kind(late), "DistributionPointError");
            assert_no_flights(&verifier);
        }
    }

    /// `cert_der` with the other valid form of its ECDSA P-256 signature:
    /// (r, n - s) instead of (r, s).
    fn with_other_signature_form(cert_der: &[u8]) -> Vec<u8> {
        use crate::revocation::test_pki::{seq, tlv};
        use x509_parser::der_parser::asn1_rs::{FromDer, Integer};

        /// The order n of P-256 (FIPS 186-5 / SP 800-186 §3.2.1.3).
        const ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
        let signed = split_signed(cert_der).unwrap();
        // SEQUENCE { INTEGER r, INTEGER s }, short lengths
        let (rest, r) = Integer::from_der(&signed.signature[2..]).unwrap();
        let (_, s) = Integer::from_der(rest).unwrap();
        let integer = |value: &BigUint| {
            let mut octets = value.to_bytes_be();
            if octets[0] & 0x80 != 0 {
                octets.insert(0, 0);
            }
            tlv(0x02, &octets)
        };
        let number = |integer: &Integer<'_>| BigUint::from_bytes_be(integer.as_ref());
        let order = BigUint::parse_bytes(ORDER.as_bytes(), 16).unwrap();
        let signature = seq(&[&integer(&number(&r)), &integer(&(order - number(&s)))]);
        seq(&[
            signed.tbs,
            &seq(&[signed.algorithm]),
            &tlv(0x03, &[&[0], signature.as_slice()].concat()),
        ])
    }

    /// Every request of a check takes its place for the end-entity
    /// certificate, also those for an intermediate and for an OCSP responder,
    /// which the peer and the responder choose. The certificate counts as the
    /// same one in both encodings of its signature, and another one does not.
    #[test]
    fn places_count_against_the_end_entity_certificate() {
        let root = Arc::new(Ca::root("USG Root CA"));
        let ca = Arc::new(Ca::intermediate("USG Issuing CA", &root));
        let made = Arc::new(Mutex::new(None::<(KeyPair, Vec<u8>)>));
        let (root_signer, signer, material) =
            (Arc::clone(&root), Arc::clone(&ca), Arc::clone(&made));
        let server = AnswerServer::start(move |asked| match asked.path.as_str() {
            "/root.crl" => Some(root_signer.crl(1, &[])),
            "/ca.crl" => Some(signer.crl(1, &[])),
            _ => {
                let material = material.lock().unwrap();
                let (key, responder) = material.as_ref()?;
                let leaf = signer.leaf("peer@usg.test", &[0x52, 0x01]);
                let cert_id = OcspRequestBuilder::new(&leaf, &signer.der)
                    .unwrap()
                    .cert_id();
                let mut spec = OcspResponseSpec::good(&cert_id, subject_of(responder), key);
                spec.certs = vec![responder.clone()];
                spec.nonce = Some(asked.nonce());
                Some(spec.build())
            }
        });
        *made.lock().unwrap() = Some(ca.responder_with(
            "USG OCSP Responder",
            true,
            false,
            |params| params.crl_distribution_points = crl_point(server.url("/ca.crl")),
        ));
        // The intermediate names a CRL but no responder; the leaf only a
        // responder, whose certificate names a CRL.
        let mut params = ca.params.clone();
        params.crl_distribution_points = crl_point(server.url("/root.crl"));
        let intermediate = params
            .signed_by(&ca.key, &root.issuer())
            .unwrap()
            .der()
            .to_vec();
        let leaf = |serial: u8| {
            ca.leaf_with("peer@usg.test", &[0x52, serial], |params| {
                params.custom_extensions = vec![ocsp_access(&server.url("/ocsp"))];
            })
        };
        let first = leaf(1);
        let second_form = with_other_signature_form(&first);
        assert_ne!(first, second_form);

        // The certificates whose places the check of `leaf` used.
        let used = |leaf: &[u8]| {
            let gate = Arc::<RecordingGate>::default();
            let verifier = shared_verifier(
                RevocationCheckMode::PreferOcsp,
                FallbackBehavior::FailClosed,
                &[],
                &[&root],
                gate.clone(),
            );
            let verdict = check(&verifier, leaf, &[&intermediate]);
            let ids: Vec<_> = gate.admitted().into_iter().map(|(id, _)| id).collect();
            (kind(&verdict), ids)
        };
        let (verdict, ids) = used(&first);
        assert_eq!(verdict, "Ok");
        assert_eq!(ids.len(), 3, "OCSP, the responder's CRL, the root's CRL");
        assert!(ids.iter().all(|id| *id == ids[0]));
        assert!(used(&second_form) == ("Ok", ids.clone()));
        let (_, other) = used(&leaf(2));
        assert!(!other.is_empty() && !other.contains(&ids[0]));
    }
}
