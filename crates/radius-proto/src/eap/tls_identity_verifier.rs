//! EAP-TLS identity binding inside the TLS handshake.
//!
//! [`TlsIdentityRule`] is the single decision "does this end-entity
//! certificate identify the outer identity (RADIUS User-Name) the
//! conversation authenticates as?". It classifies the outer identity once and
//! then calls only the [`super::peer_identity`] matchers
//! ([`match_peer_identity`], [`match_anonymous_peer_identity`]), so the
//! in-handshake check and the post-handshake binding in
//! `EapTlsServer::bind_peer_identity` cannot drift apart.
//!
//! [`TlsIdentityBindingVerifier`] wraps the configured chain/revocation
//! verifier for one conversation. After the inner verifier accepts the chain
//! it applies the rule; a mismatch is returned to rustls as
//! `CertificateError::ApplicationVerificationFailure`, for which rustls
//! itself queues a fatal `access_denied` alert (RFC 8446 §6.2: "A valid
//! certificate or PSK was received, but when access control was applied, the
//! sender decided not to proceed with negotiation."). That is the alert
//! RFC 5216 §2.1.3 (TLS 1.2) and RFC 9190 §2.1.4 (TLS 1.3) ask the server to
//! send before EAP-Failure. One description serves every reason, so the peer
//! learns no more than from the Access-Reject; the reason code stays in the
//! server log.
//!
//! The verifier runs on the client's Certificate message, before
//! CertificateVerify proves possession of the private key, so a recorded
//! identity reject does not by itself prove the certificate holder took part.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, ProtocolVersion,
    SignatureScheme,
};

use super::peer_identity::{
    AnonymousPeerIdentity, AuthenticatedPeerId, MatchedBy, NoMatchReason, OuterIdentity,
    PeerIdentity, PeerIdentityError, classify_outer_identity, match_anonymous_peer_identity,
    match_peer_identity,
};

/// Outcome of [`TlsIdentityRule::check`]. Only `Matched` may lead to an
/// accept. `Debug` redacts the Peer-Id (see [`AuthenticatedPeerId`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIdentityCheck {
    /// The certificate identifies the outer identity. `peer_id` is the
    /// certificate Peer-Id to authorize on the anonymous path (RFC 9190
    /// §2.2), `None` on the named path.
    Matched {
        /// Which certificate field matched.
        by: MatchedBy,
        /// The Peer-Id bound on the anonymous path.
        peer_id: Option<AuthenticatedPeerId>,
    },
    /// The certificate does not identify the outer identity.
    NoMatch(NoMatchReason),
}

impl PeerIdentityCheck {
    /// The outcome without the Peer-Id.
    pub fn outcome(&self) -> PeerIdentity {
        match self {
            Self::Matched { by, .. } => PeerIdentity::Matched(*by),
            Self::NoMatch(reason) => PeerIdentity::NoMatch(*reason),
        }
    }
}

/// How an EAP-TLS conversation binds the peer certificate to its outer
/// identity, fixed from the User-Name and the anonymous-identity option when
/// the conversation starts.
///
/// `Debug` prints the variant and, for `Refused`, the static reason code;
/// never the identity or realm.
#[derive(Clone, PartialEq, Eq)]
pub enum TlsIdentityRule {
    /// RFC 5216 §5.2: the certificate must name `identity`.
    /// `outer_anonymous` records that the identity is an anonymous NAI taken
    /// down the named path because the anonymous option is off; any no-match
    /// is then reported as `anonymous_identity_disabled`.
    Named {
        /// The outer identity, compared literally.
        identity: String,
        /// The identity is an anonymous NAI (option off).
        outer_anonymous: bool,
    },
    /// RFC 9190 §2.1.8: an anonymous NAI (`@realm`, `anonymous@realm`); the
    /// certificate's single mailbox in `realm` becomes the Peer-Id.
    Anonymous {
        /// The realm of the anonymous NAI.
        realm: String,
    },
    /// An anonymous-looking identity the anonymous path cannot use (realm
    /// missing or invalid). Every check fails with this reason.
    Refused(NoMatchReason),
}

impl std::fmt::Debug for TlsIdentityRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Named { .. } => f.write_str("Named { .. }"),
            Self::Anonymous { .. } => f.write_str("Anonymous { .. }"),
            Self::Refused(reason) => write!(f, "Refused({})", reason.as_str()),
        }
    }
}

impl TlsIdentityRule {
    /// The rule for outer identity `outer`, with anonymous NAIs accepted
    /// (RFC 9190 §2.1.8) or not.
    ///
    /// With the option on, `@realm` / `anonymous@realm` take the anonymous
    /// path; a missing or invalid realm is refused. With the option off,
    /// every identity takes the named path.
    pub fn for_outer(outer: &str, allow_anonymous: bool) -> Self {
        let classified = classify_outer_identity(outer);
        if !allow_anonymous || classified == OuterIdentity::Named {
            return Self::Named {
                identity: outer.to_owned(),
                outer_anonymous: classified != OuterIdentity::Named,
            };
        }
        match classified {
            OuterIdentity::Anonymous { realm } => Self::Anonymous {
                realm: realm.to_owned(),
            },
            OuterIdentity::AnonymousWithoutRealm => {
                Self::Refused(NoMatchReason::AnonymousRealmMissing)
            }
            // AnonymousRealmInvalid, and any future classification: fail
            // closed.
            _ => Self::Refused(NoMatchReason::AnonymousRealmInvalid),
        }
    }

    /// The anonymous path (RFC 9190 §2.1.8), including a refused anonymous
    /// identity.
    pub fn is_anonymous(&self) -> bool {
        !matches!(self, Self::Named { .. })
    }

    /// The rule needs a client certificate whatever the configuration
    /// says: the anonymous path takes the Peer-Id from the certificate.
    pub fn requires_certificate(&self) -> bool {
        self.is_anonymous()
    }

    /// Whether the binding applies to a completed handshake: always on the
    /// anonymous path; on the named path when the configuration requires a
    /// certificate or the peer presented one. Otherwise the conversation is
    /// server-authenticated only, as configured.
    pub fn applies(&self, client_cert_required: bool, has_certificate: bool) -> bool {
        self.requires_certificate() || client_cert_required || has_certificate
    }

    /// Check the end-entity certificate `end_entity_der`. `tls13` is whether
    /// TLS 1.3 was negotiated; the anonymous path requires it (RFC 9190
    /// §2.1.8: in TLS 1.2 the Certificate travels in clear, so anonymity buys
    /// nothing).
    ///
    /// # Errors
    ///
    /// The certificate is unusable for identity (see [`PeerIdentityError`]).
    pub fn check(
        &self,
        end_entity_der: &[u8],
        tls13: bool,
    ) -> Result<PeerIdentityCheck, PeerIdentityError> {
        match self {
            Self::Named {
                identity,
                outer_anonymous,
            } => Ok(named_check(
                match_peer_identity(end_entity_der, identity)?,
                *outer_anonymous,
            )),
            Self::Anonymous { realm } => {
                if !tls13 {
                    return Ok(PeerIdentityCheck::NoMatch(
                        NoMatchReason::AnonymousRequiresTls13,
                    ));
                }
                Ok(anonymous_check(match_anonymous_peer_identity(
                    end_entity_der,
                    realm,
                )?))
            }
            Self::Refused(reason) => Ok(PeerIdentityCheck::NoMatch(*reason)),
        }
    }

    /// The outcome when the peer presented no certificate (only reached when
    /// [`Self::applies`] holds).
    pub fn check_without_certificate(&self) -> PeerIdentityCheck {
        let reason = match self {
            Self::Named {
                outer_anonymous: true,
                ..
            } => NoMatchReason::AnonymousIdentityDisabled,
            Self::Refused(reason) => *reason,
            Self::Named { .. } | Self::Anonymous { .. } => NoMatchReason::NoPeerCertificate,
        };
        PeerIdentityCheck::NoMatch(reason)
    }
}

/// Named path: an anonymous NAI taken here because the option is off never
/// matches, and reports why.
fn named_check(outcome: PeerIdentity, outer_anonymous: bool) -> PeerIdentityCheck {
    match outcome {
        PeerIdentity::Matched(by) => PeerIdentityCheck::Matched { by, peer_id: None },
        PeerIdentity::NoMatch(_) if outer_anonymous => {
            PeerIdentityCheck::NoMatch(NoMatchReason::AnonymousIdentityDisabled)
        }
        PeerIdentity::NoMatch(reason) => PeerIdentityCheck::NoMatch(reason),
    }
}

fn anonymous_check(outcome: AnonymousPeerIdentity) -> PeerIdentityCheck {
    match outcome {
        AnonymousPeerIdentity::Matched(peer_id) => PeerIdentityCheck::Matched {
            by: peer_id.matched_by(),
            peer_id: Some(peer_id),
        },
        AnonymousPeerIdentity::NoMatch(reason) => PeerIdentityCheck::NoMatch(reason),
    }
}

/// Per-conversation client-certificate verifier: the configured verifier
/// first, then the conversation's [`TlsIdentityRule`].
///
/// Built by `EapTlsServer::with_identity_binding`; one instance per EAP-TLS
/// conversation. It logs nothing (it has no session context): the caller
/// reads [`Self::rejection_reason`] and logs it with the session.
pub struct TlsIdentityBindingVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    rule: TlsIdentityRule,
    client_cert_required: bool,
    /// The negotiated version, set by the conversation before each
    /// `process_new_packets`; `verify_client_cert` gets no version itself.
    version: OnceLock<ProtocolVersion>,
    /// Static reason code of an identity reject, set at most once.
    rejection: OnceLock<&'static str>,
}

impl std::fmt::Debug for TlsIdentityBindingVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // No identity, realm or certificate data.
        f.write_str("TlsIdentityBindingVerifier { .. }")
    }
}

impl TlsIdentityBindingVerifier {
    /// Wrap `inner` with `rule`. `client_cert_required` makes a client
    /// certificate mandatory in the handshake whatever `inner` says.
    pub fn new(
        inner: Arc<dyn ClientCertVerifier>,
        rule: TlsIdentityRule,
        client_cert_required: bool,
    ) -> Self {
        Self {
            inner,
            rule,
            client_cert_required,
            version: OnceLock::new(),
            rejection: OnceLock::new(),
        }
    }

    /// Record the negotiated protocol version once rustls knows it. Later
    /// calls (and `None`) are ignored: the version never changes.
    pub fn note_version(&self, version: Option<ProtocolVersion>) {
        if let Some(version) = version {
            let _ = self.version.set(version);
        }
    }

    /// The static reason code of the identity reject, if the rule refused
    /// the certificate. `None` when the inner verifier refused it, or no
    /// certificate was checked.
    pub fn rejection_reason(&self) -> Option<&'static str> {
        self.rejection.get().copied()
    }

    /// The rule this verifier applies.
    pub fn rule(&self) -> &TlsIdentityRule {
        &self.rule
    }

    /// Record `reason` and return the error that makes rustls send a fatal
    /// `access_denied` alert (RFC 8446 §6.2; rustls maps
    /// `ApplicationVerificationFailure` to `AccessDenied`).
    fn reject(&self, reason: &'static str) -> Error {
        let _ = self.rejection.set(reason);
        Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
    }
}

impl ClientCertVerifier for TlsIdentityBindingVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth() || self.client_auth_mandatory()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
            || self.client_cert_required
            || self.rule.requires_certificate()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        // Chain, expiry and revocation first: an untrusted certificate is
        // refused with the inner verifier's own error and never reaches the
        // identity matcher.
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        // RFC 9190 §2.1.8: the anonymous path needs TLS 1.3. An unknown
        // version counts as "not TLS 1.3" (fail closed).
        let tls13 = self.version.get() == Some(&ProtocolVersion::TLSv1_3);
        // RFC 5216 §2.1.3 / RFC 9190 §2.1.4: a certificate that does not
        // identify the outer identity ends the handshake with a fatal alert.
        match self.rule.check(end_entity.as_ref(), tls13) {
            Ok(PeerIdentityCheck::Matched { .. }) => Ok(verified),
            Ok(PeerIdentityCheck::NoMatch(reason)) => Err(self.reject(reason.as_str())),
            Err(e) => Err(self.reject(e.as_str())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::eap::EapError;
    use crate::eap::eap_tls::{EapTlsConfigTemplate, EapTlsPacket, EapTlsServer, TlsFlags};
    use crate::eap::peer_identity::UPN_OID;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, OtherNameValue, SanType,
    };
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{AlertDescription, ClientConfig, ClientConnection, RootCertStore};

    const SERVER_NAME: &str = "radius.test";
    /// A second name of the same server certificate.
    const OTHER_SERVER_NAME: &str = "radius-2.test";
    const REALM: &str = "usg.test";

    /// RFC 5246 §6.2.1: ContentType alert(21).
    const CONTENT_TYPE_ALERT: u8 = 21;
    /// RFC 5246 §6.2.1 / RFC 8446 §5.1: ContentType application_data(23),
    /// the outer type of every protected TLS 1.3 record.
    const CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
    /// ProtocolVersion {3, 3} (TLS 1.2; also the TLS 1.3 legacy_record_version).
    const LEGACY_RECORD_VERSION: [u8; 2] = [3, 3];
    /// RFC 5246 §7.2 / RFC 8446 §6: AlertLevel fatal(2).
    const ALERT_LEVEL_FATAL: u8 = 2;
    /// RFC 5246 §7.2 / RFC 8446 §6: AlertDescription access_denied(49).
    const ALERT_ACCESS_DENIED: u8 = 49;
    /// RFC 8446 §5.2: TLSInnerPlaintext (2-octet alert + 1-octet content
    /// type) plus the 16-octet AEAD tag of every TLS 1.3 suite.
    const TLS13_ALERT_CIPHERTEXT_LEN: usize = 2 + 1 + 16;

    pub(in crate::eap) struct Pki {
        ca_der: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
        server_der: CertificateDer<'static>,
        server_key: Vec<u8>,
    }

    pub(in crate::eap) fn pki() -> Pki {
        pki_named("USG verifier test CA")
    }

    fn pki_named(ca_cn: &str) -> Pki {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let server_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let names = [SERVER_NAME, OTHER_SERVER_NAME].map(str::to_string);
        let server = CertificateParams::new(names.to_vec())
            .unwrap()
            .signed_by(&server_key, &issuer)
            .unwrap();
        Pki {
            ca_der: ca.der().clone(),
            issuer,
            server_der: server.der().clone(),
            server_key: server_key.serialize_der(),
        }
    }

    /// A P-384 client certificate (CN `cn`, SANs `sans`) signed by `pki`'s
    /// CA, and its key.
    pub(in crate::eap) fn client_cert(
        pki: &Pki,
        cn: &str,
        sans: Vec<SanType>,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.subject_alt_names = sans;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cert = params.signed_by(&key, &pki.issuer).unwrap();
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    pub(in crate::eap) fn mailbox(local: &str) -> String {
        format!("{local}@{REALM}")
    }

    pub(in crate::eap) fn email_san(mailbox: &str) -> SanType {
        SanType::Rfc822Name(mailbox.try_into().unwrap())
    }

    fn roots(pki: &Pki) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        Arc::new(roots)
    }

    pub(in crate::eap) fn webpki(pki: &Pki) -> Arc<dyn ClientCertVerifier> {
        WebPkiClientVerifier::builder(roots(pki)).build().unwrap()
    }

    pub(in crate::eap) fn template(pki: &Pki) -> EapTlsConfigTemplate {
        EapTlsConfigTemplate::from_single_cert(
            vec![pki.server_der.clone()],
            PrivateKeyDer::Pkcs8(pki.server_key.clone().into()),
            Some(webpki(pki)),
        )
        .unwrap()
    }

    /// [`template`] with another client verifier.
    fn template_with(pki: &Pki, verifier: Arc<dyn ClientCertVerifier>) -> EapTlsConfigTemplate {
        EapTlsConfigTemplate::from_single_cert(
            vec![pki.server_der.clone()],
            PrivateKeyDer::Pkcs8(pki.server_key.clone().into()),
            Some(verifier),
        )
        .unwrap()
    }

    /// A client limited to `versions` and `suites`, presenting `auth`.
    pub(in crate::eap) fn client_config(
        pki: &Pki,
        auth: (CertificateDer<'static>, PrivateKeyDer<'static>),
        versions: &[&'static rustls::SupportedProtocolVersion],
        suites: &[rustls::CipherSuite],
    ) -> Arc<ClientConfig> {
        let base = rustls::crypto::aws_lc_rs::default_provider();
        let provider = rustls::crypto::CryptoProvider {
            cipher_suites: base
                .cipher_suites
                .iter()
                .copied()
                .filter(|s| suites.is_empty() || suites.contains(&s.suite()))
                .collect(),
            ..base
        };
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots(pki))
                .with_client_auth_cert(vec![auth.0], auth.1)
                .unwrap(),
        )
    }

    pub(in crate::eap) fn client(config: Arc<ClientConfig>) -> ClientConnection {
        ClientConnection::new(config, ServerName::try_from(SERVER_NAME).unwrap()).unwrap()
    }

    /// Run the handshake byte for byte between `client` and `server`,
    /// returning the server's error if it fails.
    pub(in crate::eap) fn handshake(
        server: &mut EapTlsServer,
        client: &mut ClientConnection,
    ) -> Result<(), EapError> {
        server.initialize_connection()?;
        for _ in 0..8 {
            let mut flight = Vec::new();
            client.write_tls(&mut flight).unwrap();
            if flight.is_empty() {
                return Ok(());
            }
            let len = u32::try_from(flight.len()).unwrap();
            let packet = EapTlsPacket::new(TlsFlags::new(true, false, false), Some(len), flight);
            if let Some(reply) = server.process_client_message(&packet)? {
                client.read_tls(&mut &reply[..]).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        panic!("handshake did not converge");
    }

    pub(in crate::eap) fn named(local: &str) -> TlsIdentityRule {
        TlsIdentityRule::for_outer(&mailbox(local), false)
    }

    fn anonymous() -> TlsIdentityRule {
        TlsIdentityRule::for_outer(&format!("@{REALM}"), true)
    }

    fn is_access_denied_error(e: &Error) -> bool {
        matches!(
            e,
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        )
    }

    // ---- the rule: parity with the pre-change binding ----

    /// The binding `bind_tls_peer_identity` / `bind_anonymous_peer` applied
    /// before the rule existed, written out from that code, as the reference.
    fn reference_binding(
        outer: &str,
        allow: bool,
        cert: Option<&[u8]>,
        tls13: bool,
        required: bool,
    ) -> Option<Result<PeerIdentity, PeerIdentityError>> {
        let classified = classify_outer_identity(outer);
        if allow && classified != OuterIdentity::Named {
            return Some(match classified {
                OuterIdentity::Anonymous { realm } => match cert {
                    None => Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate)),
                    Some(_) if !tls13 => {
                        Ok(PeerIdentity::NoMatch(NoMatchReason::AnonymousRequiresTls13))
                    }
                    Some(der) => match match_anonymous_peer_identity(der, realm) {
                        Ok(AnonymousPeerIdentity::Matched(id)) => {
                            Ok(PeerIdentity::Matched(id.matched_by()))
                        }
                        Ok(AnonymousPeerIdentity::NoMatch(r)) => Ok(PeerIdentity::NoMatch(r)),
                        Err(e) => Err(e),
                    },
                },
                OuterIdentity::AnonymousWithoutRealm => {
                    Ok(PeerIdentity::NoMatch(NoMatchReason::AnonymousRealmMissing))
                }
                _ => Ok(PeerIdentity::NoMatch(NoMatchReason::AnonymousRealmInvalid)),
            });
        }
        if !required && cert.is_none() {
            return None;
        }
        let outcome = match cert {
            None => Ok(PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate)),
            Some(der) => match_peer_identity(der, outer),
        };
        Some(match outcome {
            Ok(PeerIdentity::NoMatch(_)) if classified != OuterIdentity::Named => Ok(
                PeerIdentity::NoMatch(NoMatchReason::AnonymousIdentityDisabled),
            ),
            other => other,
        })
    }

    fn rule_binding(
        outer: &str,
        allow: bool,
        cert: Option<&[u8]>,
        tls13: bool,
        required: bool,
    ) -> Option<Result<PeerIdentity, PeerIdentityError>> {
        let rule = TlsIdentityRule::for_outer(outer, allow);
        if !rule.applies(required, cert.is_some()) {
            return None;
        }
        Some(match cert {
            Some(der) => rule.check(der, tls13).map(|c| c.outcome()),
            None => Ok(rule.check_without_certificate().outcome()),
        })
    }

    /// #112 parity: for every outer-identity form, option, version,
    /// certificate requirement and certificate shape, the rule gives the
    /// same outcome and reason code as the binding it replaced.
    #[test]
    fn rule_matches_existing_bind_semantics() {
        let pki = pki();
        let user = mailbox("ruleuser");
        let certs: Vec<Option<Vec<u8>>> = vec![
            None,
            Some(
                client_cert(&pki, "device", vec![email_san(&user)])
                    .0
                    .to_vec(),
            ),
            Some(client_cert(&pki, &user, Vec::new()).0.to_vec()),
            Some(
                client_cert(
                    &pki,
                    "device",
                    vec![SanType::OtherName((
                        UPN_OID.to_vec(),
                        OtherNameValue::Utf8String(user.clone()),
                    ))],
                )
                .0
                .to_vec(),
            ),
            Some(
                client_cert(&pki, "device", vec![email_san(&mailbox("other"))])
                    .0
                    .to_vec(),
            ),
            Some(
                client_cert(
                    &pki,
                    "device",
                    vec![email_san(&user), email_san(&mailbox("second"))],
                )
                .0
                .to_vec(),
            ),
            Some(vec![0x30, 0x03, 0x02, 0x01, 0x00]),
        ];
        let outers = [
            user.clone(),
            mailbox("other"),
            format!("@{REALM}"),
            format!("anonymous@{REALM}"),
            "anonymous".to_string(),
            "@".to_string(),
            "@bad realm".to_string(),
            "@other.test".to_string(),
            "host.usg.test".to_string(),
            String::new(),
        ];
        let mut cases = 0;
        for outer in &outers {
            for cert in &certs {
                for (allow, tls13, required) in (0..8).map(|b| (b & 1 != 0, b & 2 != 0, b & 4 != 0))
                {
                    let cert = cert.as_deref();
                    assert_eq!(
                        rule_binding(outer, allow, cert, tls13, required),
                        reference_binding(outer, allow, cert, tls13, required),
                        "case {cases}"
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, outers.len() * certs.len() * 8);
    }

    #[test]
    fn rule_debug_hides_identity_and_realm() {
        let named = format!("{:?}", named("debuguser"));
        let anon = format!("{:?}", TlsIdentityRule::for_outer("@secret.example", true));
        assert!(!named.contains("debuguser"));
        assert!(!anon.contains("secret.example"));
        assert_eq!(
            format!("{:?}", TlsIdentityRule::for_outer("@", true)),
            "Refused(anonymous_realm_missing)"
        );
    }

    // ---- the verifier, called directly ----

    /// rustls maps ApplicationVerificationFailure to access_denied
    /// (rustls error.rs, RFC 8446 §6.2); pinned against a rustls upgrade.
    #[test]
    fn verifier_rejects_mismatch_with_application_verification_failure() {
        assert_eq!(
            AlertDescription::from(CertificateError::ApplicationVerificationFailure),
            AlertDescription::AccessDenied
        );
        let pki = pki();
        let (cert, _) = client_cert(&pki, "device", vec![email_san(&mailbox("someone"))]);
        let verifier = TlsIdentityBindingVerifier::new(webpki(&pki), named("verifyuser"), true);
        verifier.note_version(Some(ProtocolVersion::TLSv1_3));

        let err = verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .unwrap_err();
        assert!(is_access_denied_error(&err));
        assert_eq!(verifier.rejection_reason(), Some("san_mismatch"));
    }

    #[test]
    fn verifier_accepts_matching_certificate() {
        let pki = pki();
        let user = mailbox("verifyok");
        let (cert, _) = client_cert(&pki, "device", vec![email_san(&user)]);
        let verifier = TlsIdentityBindingVerifier::new(
            webpki(&pki),
            TlsIdentityRule::for_outer(&user, false),
            true,
        );
        assert!(
            verifier
                .verify_client_cert(&cert, &[], UnixTime::now())
                .is_ok()
        );
        assert_eq!(verifier.rejection_reason(), None);
    }

    /// An untrusted certificate is refused by the inner verifier with its
    /// own error; the identity rule never runs and records nothing.
    #[test]
    fn verifier_runs_inner_first() {
        let pki = pki();
        let rogue = self::pki();
        let user = mailbox("rogueuser");
        let (cert, _) = client_cert(&rogue, "device", vec![email_san(&user)]);
        let verifier = TlsIdentityBindingVerifier::new(
            webpki(&pki),
            TlsIdentityRule::for_outer(&user, false),
            true,
        );
        let err = verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .unwrap_err();
        assert!(!is_access_denied_error(&err));
        assert_eq!(verifier.rejection_reason(), None);
    }

    /// Without a recorded version the anonymous path fails closed as for
    /// TLS 1.2 (RFC 9190 §2.1.8).
    #[test]
    fn verifier_without_version_refuses_anonymous() {
        let pki = pki();
        let (cert, _) = client_cert(&pki, "device", vec![email_san(&mailbox("anonuser"))]);
        let verifier = TlsIdentityBindingVerifier::new(webpki(&pki), anonymous(), true);
        let err = verifier
            .verify_client_cert(&cert, &[], UnixTime::now())
            .unwrap_err();
        assert!(is_access_denied_error(&err));
        assert_eq!(
            verifier.rejection_reason(),
            Some("anonymous_requires_tls13")
        );
    }

    #[test]
    fn verifier_mandatory_for_anonymous_and_required() {
        let pki = pki();
        let optional: Arc<dyn ClientCertVerifier> = WebPkiClientVerifier::builder(roots(&pki))
            .allow_unauthenticated()
            .build()
            .unwrap();
        let named_optional =
            TlsIdentityBindingVerifier::new(Arc::clone(&optional), named("x"), false);
        assert!(named_optional.offer_client_auth());
        assert!(!named_optional.client_auth_mandatory());
        let named_required =
            TlsIdentityBindingVerifier::new(Arc::clone(&optional), named("x"), true);
        assert!(named_required.client_auth_mandatory());
        let anon = TlsIdentityBindingVerifier::new(optional, anonymous(), false);
        assert!(anon.client_auth_mandatory());
        let refused = TlsIdentityBindingVerifier::new(
            webpki(&pki),
            TlsIdentityRule::for_outer("@", true),
            false,
        );
        assert!(refused.client_auth_mandatory());
    }

    #[test]
    fn verifier_debug_hides_identity() {
        let pki = pki();
        let verifier = TlsIdentityBindingVerifier::new(webpki(&pki), named("hiddenuser"), true);
        let debug = format!("{verifier:?}");
        assert_eq!(debug, "TlsIdentityBindingVerifier { .. }");
        let template = format!("{:?}", template(&pki));
        // CodeQL rust/cleartext-logging: the template carries the server
        // private key, so its Debug text never goes into the message.
        assert!(
            !template.contains("key"),
            "template Debug must not mention the key"
        );
    }

    // ---- the per-conversation configuration ----

    /// Everything but the client verifier of the per-conversation
    /// configuration is the template's: same CryptoProvider (no second
    /// provider), same versions and suites (no widening), shared resolver,
    /// and secret extraction and resumption off.
    #[test]
    fn session_config_copies_template_fields() {
        let pki = pki();
        let inner = webpki(&pki);
        let template = EapTlsConfigTemplate::from_single_cert(
            vec![pki.server_der.clone()],
            PrivateKeyDer::Pkcs8(pki.server_key.clone().into()),
            Some(Arc::clone(&inner)),
        )
        .unwrap();
        let base = Arc::clone(template.base());
        let verifier = Arc::new(TlsIdentityBindingVerifier::new(
            webpki(&pki),
            named("x"),
            true,
        ));
        let session = template.session_config(verifier).unwrap();

        assert!(Arc::ptr_eq(
            base.crypto_provider(),
            session.crypto_provider()
        ));
        assert_eq!(base.fips(), session.fips());
        assert!(Arc::ptr_eq(&base.cert_resolver, &session.cert_resolver));
        for config in [&base, &session] {
            assert!(!config.session_storage.can_cache(), "no session store");
            assert!(!config.ticketer.enabled(), "no ticketer");
            assert_eq!(config.send_tls13_tickets, 0);
            assert_eq!(config.max_tls13_tickets, 0);
        }
        assert!(Arc::ptr_eq(&base.key_log, &session.key_log));
        assert!(Arc::ptr_eq(&base.time_provider, &session.time_provider));
        assert!(Arc::ptr_eq(
            &base.cert_compression_cache,
            &session.cert_compression_cache
        ));
        assert_eq!(base.ignore_client_order, session.ignore_client_order);
        assert_eq!(base.max_fragment_size, session.max_fragment_size);
        assert_eq!(base.alpn_protocols, session.alpn_protocols);
        assert!(!base.enable_secret_extraction);
        assert!(!session.enable_secret_extraction);
        assert_eq!(base.max_early_data_size, session.max_early_data_size);
        assert_eq!(base.send_half_rtt_data, session.send_half_rtt_data);
        assert_eq!(base.require_ems, session.require_ems);
        assert_eq!(base.cert_compressors.len(), session.cert_compressors.len());
        assert_eq!(
            base.cert_decompressors.len(),
            session.cert_decompressors.len()
        );

        // Every field rustls prints, private ones (provider, versions)
        // included, is identical once each config's own verifier is masked.
        // The verifiers are masked by their own `Debug` text, not by field
        // position, so a rustls upgrade that reorders fields still compares
        // field for field, and one that adds a field `session_config` does
        // not copy shows up here.
        let mask = |config: &rustls::ServerConfig, verifier_debug: &str| {
            let debug = format!("{config:?}");
            assert_eq!(
                debug.matches(verifier_debug).count(),
                1,
                "verifier must appear exactly once in the ServerConfig Debug"
            );
            debug.replacen(verifier_debug, "<verifier>", 1)
        };
        let base_debug = mask(&base, &format!("{inner:?}"));
        let session_debug = mask(&session, "TlsIdentityBindingVerifier { .. }");
        assert_eq!(base_debug, session_debug);
        assert!(
            session_debug.contains("versions: [TLSv1_2, TLSv1_3]"),
            "TLS 1.2 and 1.3 enabled, nothing else"
        );
    }

    /// One raw rustls handshake, outside EAP, returning the kind the client
    /// saw. The client reads any NewSessionTicket the server sends.
    pub(in crate::eap) fn raw_handshake(
        server: &Arc<rustls::ServerConfig>,
        config: &Arc<ClientConfig>,
    ) -> Option<rustls::HandshakeKind> {
        let mut server = rustls::ServerConnection::new(Arc::clone(server)).unwrap();
        let mut client = client(Arc::clone(config));
        for _ in 0..4 {
            let (mut up, mut down) = (Vec::new(), Vec::new());
            while client.wants_write() {
                client.write_tls(&mut up).unwrap();
            }
            if !up.is_empty() {
                assert_eq!(server.read_tls(&mut &up[..]).unwrap(), up.len());
            }
            server.process_new_packets().unwrap();
            while server.wants_write() {
                server.write_tls(&mut down).unwrap();
            }
            if !down.is_empty() {
                assert_eq!(client.read_tls(&mut &down[..]).unwrap(), down.len());
            }
            client.process_new_packets().unwrap();
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        client.handshake_kind()
    }

    /// A caller's `ServerConfig` with every form of resumption on does not
    /// turn it on for EAP: a client holding a session that this very
    /// configuration does resume outside EAP gets a full handshake and no
    /// NewSessionTicket. TLS 1.3 and 1.2, session store and ticketer.
    #[test]
    fn caller_config_cannot_enable_resumption() {
        let pki = pki();
        let user = mailbox("resumeuser");
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            for stateless in [false, true] {
                let case = format!("{:?} stateless={stateless}", version.version);
                let mut config = (**template(&pki).base()).clone();
                config.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
                if stateless {
                    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().unwrap();
                }
                config.send_tls13_tickets = 4;
                config.max_tls13_tickets = 4;
                let config = Arc::new(config);
                let mut peer_config = client_config(
                    &pki,
                    client_cert(&pki, "device", vec![email_san(&user)]),
                    &[version],
                    &[],
                );
                // RFC 9149: the TLS 1.3 peer also asks for tickets.
                Arc::make_mut(&mut peer_config).send_ticket_request =
                    Some(rustls::client::TicketRequest {
                        new_session_count: 2,
                        resumption_count: 2,
                    });
                // Control: outside EAP this pair resumes.
                for kind in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
                    assert_eq!(raw_handshake(&config, &peer_config), Some(kind), "{case}");
                }

                let mut server = EapTlsServer::new(Arc::clone(&config));
                let mut peer = client(Arc::clone(&peer_config));
                handshake(&mut server, &mut peer).unwrap();
                assert!(server.is_handshake_complete(), "{case}");
                assert_eq!(
                    peer.handshake_kind(),
                    Some(rustls::HandshakeKind::Full),
                    "{case}"
                );
                assert_eq!(peer.tls13_tickets_received(), 0, "{case}");
                // The caller's own configuration is left as it was.
                assert!(config.session_storage.can_cache(), "{case}");
                assert_eq!(config.send_tls13_tickets, 4, "{case}");
            }
        }
    }

    // ---- resumption re-checks the certificate (RFC 9190 §5.7) ----

    use crate::eap::tls_sessions::tests::TestClock;
    use rustls::HandshakeKind;
    use rustls::client::{ClientSessionMemoryCache, ClientSessionStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const BOTH_VERSIONS: [&rustls::SupportedProtocolVersion; 2] =
        [&rustls::version::TLS13, &rustls::version::TLS12];
    const HOUR: u64 = 3600;

    /// WebPKI, except for the listed calls of `verify_client_cert` (counted
    /// from 1), which are inconclusive as a fail-closed revocation check is.
    #[derive(Debug)]
    struct Inconclusive {
        inner: Arc<dyn ClientCertVerifier>,
        calls: AtomicUsize,
        failing: &'static [usize],
    }

    impl ClientCertVerifier for Inconclusive {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            self.inner.root_hint_subjects()
        }
        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            now: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if self.failing.contains(&call) {
                let cause = std::io::Error::other("responder unreachable");
                let other = rustls::OtherError(Arc::new(cause));
                return Err(CertificateError::Other(other).into());
            }
            self.inner
                .verify_client_cert(end_entity, intermediates, now)
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// A client session store that offers a session whatever the server
    /// name, and forgets which key exchange group the server chose.
    #[derive(Debug)]
    struct EagerStore(ClientSessionMemoryCache);

    impl EagerStore {
        fn key() -> ServerName<'static> {
            ServerName::try_from(SERVER_NAME).unwrap()
        }
    }

    impl ClientSessionStore for EagerStore {
        fn set_kx_hint(&self, _: ServerName<'static>, _: rustls::NamedGroup) {}
        fn kx_hint(&self, _: &ServerName<'_>) -> Option<rustls::NamedGroup> {
            None
        }
        fn set_tls12_session(
            &self,
            _: ServerName<'static>,
            value: rustls::client::Tls12ClientSessionValue,
        ) {
            self.0.set_tls12_session(Self::key(), value);
        }
        fn tls12_session(
            &self,
            _: &ServerName<'_>,
        ) -> Option<rustls::client::Tls12ClientSessionValue> {
            self.0.tls12_session(&Self::key())
        }
        fn remove_tls12_session(&self, _: &ServerName<'static>) {
            self.0.remove_tls12_session(&Self::key());
        }
        fn insert_tls13_ticket(
            &self,
            _: ServerName<'static>,
            value: rustls::client::Tls13ClientSessionValue,
        ) {
            self.0.insert_tls13_ticket(Self::key(), value);
        }
        fn take_tls13_ticket(
            &self,
            _: &ServerName<'static>,
        ) -> Option<rustls::client::Tls13ClientSessionValue> {
            self.0.take_tls13_ticket(&Self::key())
        }
    }

    fn eager(mut config: Arc<ClientConfig>) -> Arc<ClientConfig> {
        let store = Arc::new(EagerStore(ClientSessionMemoryCache::new(8)));
        Arc::make_mut(&mut config).resumption = rustls::client::Resumption::store(store);
        config
    }

    /// A peer for `local` with its own certificate and session store.
    fn peer_for(
        pki: &Pki,
        local: &str,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> Arc<ClientConfig> {
        let cert = client_cert(pki, "device", vec![email_san(&mailbox(local))]);
        client_config(pki, cert, &[version], &[])
    }

    /// Run one EAP-TLS handshake, not yet committed.
    fn converse(
        template: &EapTlsConfigTemplate,
        local: &str,
        peer: &Arc<ClientConfig>,
    ) -> (EapTlsServer, ClientConnection) {
        let mut server = EapTlsServer::with_identity_binding(template, named(local), true).unwrap();
        let mut client = client(Arc::clone(peer));
        handshake(&mut server, &mut client).unwrap();
        assert!(server.is_handshake_complete());
        let resumed = client.handshake_kind() == Some(HandshakeKind::Resumed);
        assert_eq!(server.is_resumed(), resumed, "both sides agree");
        (server, client)
    }

    /// Run one accepted conversation; whether it was resumed.
    fn log_in(template: &EapTlsConfigTemplate, local: &str, peer: &Arc<ClientConfig>) -> bool {
        let (server, _) = converse(template, local, peer);
        server.commit_resumption();
        server.is_resumed()
    }

    /// The age counts from the full handshake: resuming at 3 h and 6 h does
    /// not carry the session past 8 h.
    #[test]
    fn repeated_resumption_does_not_extend_age() {
        for version in BOTH_VERSIONS {
            let pki = pki();
            let clock = TestClock::new();
            let mut template = template(&pki);
            template.set_time_provider(clock.clone());
            let peer = peer_for(&pki, "aging", version);
            let case = format!("{:?}", version.version);

            assert!(!log_in(&template, "aging", &peer), "{case}");
            for _ in 0..2 {
                clock.advance(3 * HOUR);
                assert!(log_in(&template, "aging", &peer), "{case}");
            }
            clock.advance(2 * HOUR + 1);
            let (server, _) = converse(&template, "aging", &peer);
            assert!(!server.is_resumed(), "8 h + 1 s: {case}");
            assert_eq!(server.resumption_refusal(), Some("session_expired"));
            assert_eq!(server.resumption_refusal(), None, "reported once");
        }
    }

    /// A HelloRetryRequest does not look the session up twice, which would
    /// find it gone.
    #[test]
    fn hello_retry_request_resumes_once() {
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};

        let pki = pki();
        let template = template(&pki);
        let provider = rustls::crypto::CryptoProvider {
            // The server supports the second only.
            kx_groups: vec![kx_group::MLKEM1024, kx_group::X25519],
            ..default_provider()
        };
        let (cert, key) = client_cert(&pki, "device", vec![email_san(&mailbox("retry"))]);
        let peer = eager(Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots(&pki))
                .with_client_auth_cert(vec![cert], key)
                .unwrap(),
        ));
        assert!(!log_in(&template, "retry", &peer));

        let mut server =
            EapTlsServer::with_identity_binding(&template, named("retry"), true).unwrap();
        server.initialize_connection().unwrap();
        let mut client = client(Arc::clone(&peer));
        let mut kinds = Vec::new();
        loop {
            let mut flight = Vec::new();
            client.write_tls(&mut flight).unwrap();
            if flight.is_empty() {
                break;
            }
            let len = u32::try_from(flight.len()).unwrap();
            let packet = EapTlsPacket::new(TlsFlags::new(true, false, false), Some(len), flight);
            let reply = server.process_client_message(&packet).unwrap();
            kinds.push(server.get_connection_mut().unwrap().handshake_kind());
            if let Some(reply) = reply {
                client.read_tls(&mut &reply[..]).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        assert_eq!(kinds[0], Some(HandshakeKind::FullWithHelloRetryRequest));
        assert!(server.is_resumed());
        assert_eq!(server.resumption_refusal(), None);
    }

    /// Nothing can be resumed that the caller did not commit, although a TLS
    /// 1.3 peer already holds a ticket; and a refused handshake commits
    /// nothing.
    #[test]
    fn uncommitted_session_is_not_resumed() {
        for version in BOTH_VERSIONS {
            let pki = pki();
            let template = template(&pki);
            let peer = peer_for(&pki, "pending", version);
            for _ in 0..2 {
                let (server, client) = converse(&template, "pending", &peer);
                assert!(!server.is_resumed());
                let tickets = usize::from(server.is_tls13());
                assert_eq!(client.tls13_tickets_received() as usize, tickets);
                assert_eq!(template.session_counts(), (0, 0));
            }
            let mut server =
                EapTlsServer::with_identity_binding(&template, named("else"), true).unwrap();
            handshake(&mut server, &mut client(Arc::clone(&peer))).unwrap_err();
            server.commit_resumption();
            assert_eq!(template.session_counts(), (0, 0));
        }
    }

    /// The exporter covers the new handshake, so a resumed conversation has
    /// an MSK of its own; the peer's exporter agrees. One ticket is sent,
    /// whatever the peer asks for (RFC 9149).
    #[test]
    fn resumed_msk_differs_from_original_and_matches_peer() {
        for version in BOTH_VERSIONS {
            let pki = pki();
            let template = template(&pki);
            let mut peer = peer_for(&pki, "keys", version);
            Arc::make_mut(&mut peer).send_ticket_request = Some(rustls::client::TicketRequest {
                new_session_count: 3,
                resumption_count: 3,
            });
            let msks = [false, true].map(|resumed| {
                let (mut server, client) = converse(&template, "keys", &peer);
                assert_eq!(server.is_resumed(), resumed);
                assert_eq!(
                    client.tls13_tickets_received() as usize,
                    usize::from(server.is_tls13())
                );
                server.extract_keys().unwrap();
                let (label, context): (&[u8], Option<&[u8]>) = if server.is_tls13() {
                    (b"EXPORTER_EAP_TLS_Key_Material", Some(&[13]))
                } else {
                    (b"client EAP encryption", None)
                };
                let mut exported = vec![0u8; 128];
                client
                    .export_keying_material(exported.as_mut_slice(), label, context)
                    .unwrap();
                let msk = *server.get_msk().unwrap();
                assert!(msk[..] == exported[..64], "peer and server agree");
                server.commit_resumption();
                msk
            });
            assert!(msks[0] != msks[1], "fresh keys on resumption");
        }
    }

    /// An EAP-TLS session without a client certificate is never stored, and
    /// gets no ticket (RFC 9427 §3: no ticket that would be ignored).
    #[test]
    fn eap_tls_without_client_cert_is_not_stored() {
        for version in BOTH_VERSIONS {
            let pki = pki();
            let optional = WebPkiClientVerifier::builder(roots(&pki))
                .allow_unauthenticated()
                .build()
                .unwrap();
            let template = template_with(&pki, optional);
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let peer = Arc::new(
                ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(roots(&pki))
                    .with_no_client_auth(),
            );
            for _ in 0..2 {
                let mut server =
                    EapTlsServer::with_identity_binding(&template, named("nobody"), false).unwrap();
                let mut client = client(Arc::clone(&peer));
                handshake(&mut server, &mut client).unwrap();
                server.commit_resumption();
                assert!(server.is_handshake_complete() && !server.is_resumed());
                assert_eq!(client.tls13_tickets_received(), 0);
                assert_eq!(template.session_counts(), (0, 0));
            }
        }
    }

    /// Any verifier error refuses the resumption, not only "revoked" and
    /// "expired". The full handshake then decides: it succeeds if the
    /// verifier is conclusive again, and fails if not.
    #[test]
    fn inconclusive_recheck_refuses() {
        for version in BOTH_VERSIONS {
            for (failing, accepted) in [(&[2usize][..], true), (&[2, 3], false)] {
                let pki = pki();
                let verifier = Arc::new(Inconclusive {
                    inner: webpki(&pki),
                    calls: AtomicUsize::new(0),
                    failing,
                });
                let template = template_with(&pki, verifier.clone());
                let peer = peer_for(&pki, "unsure", version);
                assert!(!log_in(&template, "unsure", &peer));

                let mut server =
                    EapTlsServer::with_identity_binding(&template, named("unsure"), true).unwrap();
                let mut client = client(Arc::clone(&peer));
                let result = handshake(&mut server, &mut client);
                assert_eq!(result.is_ok(), accepted);
                assert_eq!(server.is_handshake_complete(), accepted);
                assert!(!server.is_resumed());
                assert_eq!(server.take_fatal_alert().is_some(), !accepted);
                assert_eq!(server.resumption_refusal(), Some("certificate_refused"));
                assert_eq!(verifier.calls.load(Ordering::SeqCst), 3);
                assert_eq!(template.session_counts(), (0, 0), "checked out");
            }
        }
    }

    /// A session can pass the re-check and rustls still runs a full handshake
    /// (here: another server name). That one starts a new age, and the
    /// checked-out session does not come back.
    #[test]
    fn lookup_passed_but_full_handshake_gets_new_origin() {
        for version in BOTH_VERSIONS {
            let pki = pki();
            let clock = TestClock::new();
            let mut template = template(&pki);
            template.set_time_provider(clock.clone());
            let peer = eager(peer_for(&pki, "renamed", version));
            let connect = |name: &'static str| {
                let mut server =
                    EapTlsServer::with_identity_binding(&template, named("renamed"), true).unwrap();
                let name = ServerName::try_from(name).unwrap();
                let mut client = ClientConnection::new(Arc::clone(&peer), name).unwrap();
                handshake(&mut server, &mut client).unwrap();
                assert_eq!(server.resumption_refusal(), None, "the re-check passed");
                server.commit_resumption();
                server.is_resumed()
            };
            assert!(!connect(SERVER_NAME));
            clock.advance(5 * HOUR);
            assert!(!connect(OTHER_SERVER_NAME));
            assert_eq!(template.session_counts(), (1, 0), "only the new session");
            // 9 h after the first handshake, 4 h after the second.
            clock.advance(4 * HOUR);
            assert!(connect(OTHER_SERVER_NAME));
        }
    }

    /// rustls reports the certificate of a resumed TLS 1.2 session from the
    /// ClientHello on, when whoever replays the session ID has proved
    /// nothing. The identity methods report none until the client Finished.
    #[test]
    fn cached_certificate_is_not_reported_before_completion() {
        let pki = pki();
        let template = template(&pki);
        let user = mailbox("early");
        let peer = peer_for(&pki, "early", &rustls::version::TLS12);
        assert!(!log_in(&template, "early", &peer));

        let mut server =
            EapTlsServer::with_identity_binding(&template, named("early"), true).unwrap();
        server.initialize_connection().unwrap();
        let mut client = client(Arc::clone(&peer));
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let len = u32::try_from(hello.len()).unwrap();
        let packet = EapTlsPacket::new(TlsFlags::new(true, false, false), Some(len), hello);
        let reply = server.process_client_message(&packet).unwrap().unwrap();

        let no_certificate = PeerIdentity::NoMatch(NoMatchReason::NoPeerCertificate);
        let conn = server.get_connection_mut().unwrap();
        assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Resumed));
        assert!(conn.peer_certificates().is_some(), "the premise");
        assert!(!server.is_resumed(), "not complete");
        assert_eq!(server.get_peer_certificates(), None);
        assert!(!server.verify_peer_identity(&user).unwrap());
        assert_eq!(server.peer_identity(&user), Ok(no_certificate));
        assert_eq!(
            server.bind_peer_identity(&named("early")),
            Some(Ok(no_certificate))
        );

        client.read_tls(&mut &reply[..]).unwrap();
        client.process_new_packets().unwrap();
        let mut finished = Vec::new();
        client.write_tls(&mut finished).unwrap();
        let len = u32::try_from(finished.len()).unwrap();
        let packet = EapTlsPacket::new(TlsFlags::new(true, false, false), Some(len), finished);
        assert_eq!(server.process_client_message(&packet).unwrap(), None);
        assert!(server.is_resumed());
        assert!(server.get_peer_certificates().is_some());
        assert!(server.verify_peer_identity(&user).unwrap());
    }

    // ---- the alert on the wire ----

    /// Run a handshake that the identity binding refuses and return the
    /// server, the peer and the alert record.
    fn refused_handshake(
        rule: TlsIdentityRule,
        sans: Vec<SanType>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        suite: rustls::CipherSuite,
    ) -> (EapTlsServer, ClientConnection, Vec<u8>) {
        let pki = pki();
        let template = template(&pki);
        let config = client_config(&pki, client_cert(&pki, "device", sans), versions, &[suite]);
        let mut server = EapTlsServer::with_identity_binding(&template, rule, true).unwrap();
        let mut peer = client(config);
        let err = handshake(&mut server, &mut peer).unwrap_err();
        assert!(matches!(err, EapError::TlsError(_)));
        assert!(server.is_aborted());
        let alert = server.take_fatal_alert().expect("alert record");
        assert_eq!(
            peer.negotiated_cipher_suite().map(|s| s.suite()),
            Some(suite)
        );
        (server, peer, alert)
    }

    fn peer_reads_alert(peer: &mut ClientConnection, alert: &[u8]) {
        peer.read_tls(&mut &alert[..]).unwrap();
        assert_eq!(
            peer.process_new_packets().unwrap_err(),
            Error::AlertReceived(AlertDescription::AccessDenied)
        );
    }

    /// RFC 9190 §2.1.4 / RFC 8446 §6.2: TLS 1.3 sends the fatal
    /// access_denied alert as one protected record, for each suite.
    #[test]
    fn tls13_identity_reject_sends_encrypted_access_denied() {
        for suite in [
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let sans = vec![email_san(&mailbox("someone-else"))];
            let (server, mut peer, alert) =
                refused_handshake(named("tls13user"), sans, &[&rustls::version::TLS13], suite);
            assert_eq!(alert[0], CONTENT_TYPE_APPLICATION_DATA, "{suite:?}");
            assert_eq!(alert[1..3], LEGACY_RECORD_VERSION, "{suite:?}");
            let len = usize::from(u16::from_be_bytes([alert[3], alert[4]]));
            assert_eq!(len, alert.len() - 5, "{suite:?}");
            assert_eq!(len, TLS13_ALERT_CIPHERTEXT_LEN, "{suite:?}");
            assert_eq!(server.identity_reject_reason(), Some("san_mismatch"));
            peer_reads_alert(&mut peer, &alert);
        }
    }

    /// Known-answer vector, written from RFC 5246 §6.2.1 / §7.2 and
    /// RFC 8446 §6, independent of rustls: TLS 1.2 rejects before the
    /// server's ChangeCipherSpec, so the alert is the plaintext record
    /// alert(21) {3,3} length 2, fatal(2) access_denied(49).
    #[test]
    fn tls12_alert_record_matches_rfc_layout() {
        let expected = [
            CONTENT_TYPE_ALERT,
            LEGACY_RECORD_VERSION[0],
            LEGACY_RECORD_VERSION[1],
            0,
            2,
            ALERT_LEVEL_FATAL,
            ALERT_ACCESS_DENIED,
        ];
        assert_eq!(expected, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31]);
        for suite in [
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            let sans = vec![email_san(&mailbox("someone-else"))];
            let (server, mut peer, alert) =
                refused_handshake(named("tls12user"), sans, &[&rustls::version::TLS12], suite);
            assert_eq!(alert, expected, "{suite:?}");
            assert_eq!(server.identity_reject_reason(), Some("san_mismatch"));
            peer_reads_alert(&mut peer, &alert);
            assert!(peer.is_handshaking(), "{suite:?}");
        }
    }

    /// RFC 9190 §2.1.8: the anonymous path over TLS 1.2 is refused inside
    /// the handshake (version recorded by the conversation).
    #[test]
    fn anonymous_over_tls12_rejected_in_handshake() {
        let sans = vec![email_san(&mailbox("anonuser"))];
        let (server, mut peer, alert) = refused_handshake(
            anonymous(),
            sans,
            &[&rustls::version::TLS12],
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        );
        assert_eq!(alert[0], CONTENT_TYPE_ALERT);
        assert_eq!(
            server.identity_reject_reason(),
            Some("anonymous_requires_tls13")
        );
        peer_reads_alert(&mut peer, &alert);
    }

    /// RFC 9190 §2.5: after the alert nothing yields keys, a commitment, a
    /// Session-Id or a Peer-Id, and the conversation cannot continue.
    #[test]
    fn abort_disables_keys_and_commitment() {
        let sans = vec![email_san(&mailbox("someone-else"))];
        let (mut server, _, _) = refused_handshake(
            named("abortuser"),
            sans,
            &[&rustls::version::TLS13],
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        );
        assert!(!server.is_handshake_complete());
        assert!(server.extract_keys().is_err());
        assert!(server.write_commitment_record().is_err());
        assert!(
            server
                .export_keying_material(b"EXPORTER_EAP_TLS_Key_Material", None, 64)
                .is_err()
        );
        assert!(server.get_msk().is_none());
        assert!(server.get_emsk().is_none());
        assert_eq!(server.session_id(), None);
        assert_eq!(server.authorized_identity(), None);
        assert_eq!(server.take_fatal_alert(), None, "taken once");
        let ack = EapTlsPacket::new(TlsFlags::new(false, false, false), None, Vec::new());
        assert!(matches!(
            server.process_client_message(&ack),
            Err(EapError::InvalidState)
        ));
        assert!(matches!(
            server.bind_peer_identity(&named("abortuser")),
            Some(Ok(PeerIdentity::NoMatch(_)))
        ));
    }

    /// A failure other than the identity binding (here an untrusted
    /// certificate) hands out the alert rustls chose, unknown_ca(48), with
    /// no identity reason. TLS 1.2 octets from RFC 5246 §7.2.
    #[test]
    fn non_identity_tls_error_yields_its_own_alert() {
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let pki = pki();
            // Another name: under the same one the signature would fail first.
            let rogue = pki_named("USG rogue CA");
            let user = mailbox("rogueuser");
            let auth = client_cert(&rogue, "device", vec![email_san(&user)]);
            let config = client_config(&pki, auth, &[version], &[]);
            let rule = TlsIdentityRule::for_outer(&user, false);
            let mut server =
                EapTlsServer::with_identity_binding(&template(&pki), rule, true).unwrap();
            let mut peer = client(config);
            assert!(handshake(&mut server, &mut peer).is_err());
            assert!(server.is_aborted());
            assert_eq!(server.identity_reject_reason(), None);
            let alert = server.take_fatal_alert().expect("alert record");
            if version.version == ProtocolVersion::TLSv1_2 {
                assert_eq!(alert, [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x30]);
            }
            peer.read_tls(&mut &alert[..]).unwrap();
            assert_eq!(
                peer.process_new_packets().unwrap_err(),
                Error::AlertReceived(AlertDescription::UnknownCA)
            );
            assert_eq!(server.take_fatal_alert(), None, "taken once");
            assert!(server.extract_keys().is_err());
            assert!(server.get_msk().is_none());
            assert_eq!(server.session_id(), None);
        }
    }

    /// The peer's own fatal alert ends the handshake without one from the
    /// server, also when it follows a ClientHello whose answer rustls has
    /// already queued: that flight must not go out in an alert's place.
    #[test]
    fn peer_alert_yields_no_server_alert() {
        // fatal(2) handshake_failure(40), RFC 5246 §7.2.
        const PEER_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let pki = pki();
        for pipelined in [false, true] {
            let auth = client_cert(&pki, "device", vec![email_san(&mailbox("peer"))]);
            let mut peer = client(client_config(&pki, auth, &[&rustls::version::TLS12], &[]));
            let mut server =
                EapTlsServer::with_identity_binding(&template(&pki), named("peer"), true).unwrap();
            server.initialize_connection().unwrap();
            let mut hello = Vec::new();
            peer.write_tls(&mut hello).unwrap();
            let packet = |data| EapTlsPacket::new(TlsFlags::new(false, false, false), None, data);
            let last = if pipelined {
                [hello.as_slice(), &PEER_ALERT].concat()
            } else {
                assert!(
                    server
                        .process_client_message(&packet(hello))
                        .unwrap()
                        .is_some()
                );
                PEER_ALERT.to_vec()
            };
            assert!(server.process_client_message(&packet(last)).is_err());
            assert!(server.is_aborted(), "pipelined: {pipelined}");
            assert_eq!(server.take_fatal_alert(), None, "pipelined: {pipelined}");
        }
    }

    /// A plaintext alert record (RFC 5246 §7.2, RFC 8446 §6).
    fn alert(level: u8, description: u8) -> Vec<u8> {
        let [major, minor] = LEGACY_RECORD_VERSION;
        vec![CONTENT_TYPE_ALERT, major, minor, 0, 2, level, description]
    }

    /// A server that has sent its first flight, and the flight with which
    /// the peer would complete the handshake.
    fn server_awaiting_finished(
        pki: &Pki,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> (EapTlsServer, Vec<u8>) {
        let auth = client_cert(pki, "device", vec![email_san(&mailbox("alerts"))]);
        let mut peer = client(client_config(pki, auth, &[version], &[]));
        let mut server =
            EapTlsServer::with_identity_binding(&template(pki), named("alerts"), true).unwrap();
        server.initialize_connection().unwrap();
        let mut hello = Vec::new();
        peer.write_tls(&mut hello).unwrap();
        let reply = server.process_client_message(&message(hello)).unwrap();
        peer.read_tls(&mut &reply.unwrap()[..]).unwrap();
        peer.process_new_packets().unwrap();
        let mut last = Vec::new();
        peer.write_tls(&mut last).unwrap();
        (server, last)
    }

    fn message(data: Vec<u8>) -> EapTlsPacket {
        EapTlsPacket::new(TlsFlags::new(false, false, false), None, data)
    }

    /// Which alerts of the peer rustls does not report during the handshake.
    /// A change here changes which logins fail: see `read_tls_message`. For
    /// each one it does report the server has no alert of its own to send
    /// (RFC 9190 §2.5), whatever the level (RFC 8446 §6).
    #[test]
    fn rustls_hides_only_these_alerts() {
        const CLOSE_NOTIFY: u8 = 0;
        const HANDSHAKE_FAILURE: u8 = 40;
        const UNKNOWN_CA: u8 = 48;
        const USER_CANCELED: u8 = 90;
        let pki = pki();
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let tls13 = version.version == ProtocolVersion::TLSv1_3;
            for level in [1, ALERT_LEVEL_FATAL, 3] {
                for description in [CLOSE_NOTIFY, HANDSHAKE_FAILURE, UNKNOWN_CA, USER_CANCELED] {
                    let case = format!("{:?}, {level}, {description}", version.version);
                    let hidden = level == 1 && (!tls13 || description == USER_CANCELED);
                    let (mut server, last) = server_awaiting_finished(&pki, version);
                    let result = server.process_client_message(&message(alert(level, description)));
                    if !hidden {
                        assert!(result.is_err(), "{case}");
                        assert!(server.is_aborted(), "{case}");
                        assert_eq!(server.take_fatal_alert(), None, "{case}");
                        continue;
                    }
                    // Nothing to answer: the caller rejects.
                    assert_eq!(result, Ok(None), "{case}");
                    assert!(!server.is_handshake_complete(), "{case}");
                    // In front of handshake records it has no effect.
                    let flight = [alert(level, description), last].concat();
                    server.process_client_message(&message(flight)).unwrap();
                    assert!(server.is_handshake_complete(), "{case}");
                }
            }
            // The limit of rustls: the fifth is an error.
            let (mut server, last) = server_awaiting_finished(&pki, version);
            let mut flight = alert(1, USER_CANCELED).repeat(5);
            flight.extend(last);
            assert!(server.process_client_message(&message(flight)).is_err());
            assert!(server.is_aborted());
        }
        // Before the version is known the rule of TLS 1.2 applies.
        for (level, hidden) in [(1, true), (ALERT_LEVEL_FATAL, false)] {
            let mut server =
                EapTlsServer::with_identity_binding(&template(&pki), named("early"), true).unwrap();
            server.initialize_connection().unwrap();
            let result = server.process_client_message(&message(alert(level, UNKNOWN_CA)));
            assert_eq!(result.is_ok(), hidden, "level {level}");
        }
    }

    /// The in-handshake check and the post-handshake binding agree on a
    /// match, and the anonymous Peer-Id is bound after the handshake.
    #[test]
    fn anonymous_match_binds_peer_id_after_handshake() {
        let pki = pki();
        let template = template(&pki);
        let user = mailbox("anonok");
        let config = client_config(
            &pki,
            client_cert(&pki, "device", vec![email_san(&user)]),
            &[&rustls::version::TLS13],
            &[],
        );
        let rule = anonymous();
        let mut server =
            EapTlsServer::with_identity_binding(&template, rule.clone(), true).unwrap();
        let mut peer = client(config);
        handshake(&mut server, &mut peer).unwrap();
        assert!(matches!(
            server.bind_peer_identity(&rule),
            Some(Ok(PeerIdentity::Matched(MatchedBy::Rfc822Name)))
        ));
        assert_eq!(server.authorized_identity(), Some(user.as_str()));
    }
}
