//! EAP-TLS peer identity binding: does the peer's end-entity certificate
//! identify the EAP identity (RADIUS User-Name) it authenticated as?
//!
//! RFC 5216 §5.2: the Peer-Id is taken from the subjectAltName extension when
//! one is present, and from the subject name otherwise. This server requires
//! that the Peer-Id equal the identity it authorizes and accounts by, so a
//! valid certificate for one user cannot be used to log in as another.
//!
//! [`match_peer_identity`] is a pure function over the certificate DER. The
//! chain itself has already been verified by rustls/webpki during the
//! handshake; this module only decides identity.
//!
//! # Rules
//!
//! * **Identity.** 1–253 octets (the RADIUS User-Name limit, RFC 2865 §5.1;
//!   RFC 7542 §2.3 asks NAI implementations to support at least that much),
//!   no control characters. It is
//!   an opaque NAI: no realm stripping, no decoration removal (RFC 7542
//!   §3.3.1 decorated NAIs compare literally), no `host/` prefix handling.
//!   An identity with exactly one `@` and non-empty parts is compared against
//!   `rfc822Name` and UPN entries; one without `@` against `dNSName` entries.
//!   A non-ASCII identity never matches a SAN (no U-label/A-label conversion).
//! * **rfc822Name / UPN.** Local part exact and case-sensitive (RFC 5280
//!   §7.5); domain ASCII case-insensitive (RFC 5280 §7.5, RFC 4343). No
//!   wildcards. UPN is the Microsoft otherName 1.3.6.1.4.1.311.20.2.3 (a
//!   de-facto standard with no RFC) and must be `[0] EXPLICIT UTF8String`.
//! * **dNSName.** A valid LDH host name (A-labels for IDNs, RFC 5280 §7.2)
//!   compared whole-string, ASCII case-insensitive (RFC 6125 §6.4.1).
//!   Wildcards never match (RFC 6125 §6.4.3 taken to its strictest reading).
//! * **Subject CN fallback.** Only when the certificate has no `rfc822Name`,
//!   `dNSName` or UPN entry at all. This is local policy: RFC 5216 §5.2
//!   still counts the subject name as a Peer-Id when a SAN is present, and
//!   RFC 9190 §2.2 lets the server reject an identity that does not meet its
//!   policy. The rule is modelled on RFC 6125 §6.4.4 (RFC 9525 §6.3), which
//!   governs TLS server identity and does not apply here as such. Unlike
//!   that rule, URI, SRV, iPAddress, directoryName and non-UPN otherName
//!   entries deliberately do NOT block the fallback (Intune and similar
//!   device certificates carry a URI SAN next to the CN). The subject must
//!   hold exactly one CN, equal to the identity octet for octet.
//! * **Fail closed.** A certificate that does not parse, has duplicate or
//!   unrecognized critical extensions (RFC 5280 §4.2), a malformed SAN
//!   extension, or a malformed SAN entry returns `Err`. The caller rejects on
//!   `Err` and on every `NoMatch`.
//!
//!
//! # Anonymous NAI (RFC 9190 §2.1.8)
//!
//! [`classify_outer_identity`] recognizes an anonymous outer identity
//! (`@realm`, `anonymous@realm`; RFC 7542 §2.4). For those,
//! [`match_anonymous_peer_identity`] derives the Peer-Id from the single
//! rfc822Name/UPN mailbox in that realm (RFC 9190 §2.1.7), after the same
//! certificate validation as the named path. The caller then authorizes the
//! Peer-Id, never the outer identity (RFC 9190 §2.2).
//!
//! None of the types here carry certificate or identity data in their
//! `Debug` output (the Peer-Id in [`AuthenticatedPeerId`] is redacted), so
//! they are safe to log; certificate identities must never be logged by
//! callers.

use x509_parser::asn1_rs::{Any, Class, FromDer, Tag};
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension, SubjectAlternativeName};
use x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME;

/// OID of the Microsoft User Principal Name otherName
/// (1.3.6.1.4.1.311.20.2.3).
pub const UPN_OID: &[u64] = &[1, 3, 6, 1, 4, 1, 311, 20, 2, 3];

/// RFC 2865 §5.1: a User-Name value is at most 253 octets (RFC 7542 §2.3:
/// NAI implementations SHOULD support at least 253).
const MAX_IDENTITY_LEN: usize = 253;

/// RFC 1035 §2.3.4 / RFC 5890: label and host name length limits.
const MAX_LABEL_LEN: usize = 63;
const MAX_HOST_LEN: usize = 253;

/// Which certificate identifier matched the EAP identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MatchedBy {
    /// SubjectAltName rfc822Name.
    Rfc822Name,
    /// SubjectAltName dNSName.
    DnsName,
    /// SubjectAltName otherName UPN (1.3.6.1.4.1.311.20.2.3).
    Upn,
    /// Subject CN (certificate has no matchable SubjectAltName entry).
    SubjectCn,
}

impl MatchedBy {
    /// Stable snake_case code for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            MatchedBy::Rfc822Name => "rfc822_name",
            MatchedBy::DnsName => "dns_name",
            MatchedBy::Upn => "upn",
            MatchedBy::SubjectCn => "subject_cn",
        }
    }
}

/// Why a well-formed certificate does not identify the EAP identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoMatchReason {
    /// The peer presented no certificate (only from
    /// `EapTlsServer::peer_identity`).
    NoPeerCertificate,
    /// The identity is empty, longer than 253 octets, or holds control
    /// characters.
    IdentityInvalid,
    /// At least one matchable SAN entry is present and none matches.
    SanMismatch,
    /// No matchable SAN and the subject has no CN.
    CnAbsent,
    /// No matchable SAN and the subject has more than one CN.
    CnAmbiguous,
    /// No matchable SAN and the CN is not a usable string.
    CnInvalid,
    /// No matchable SAN and the CN differs from the identity.
    CnMismatch,
    /// The outer identity is an anonymous NAI but the server does not allow
    /// anonymous identities (set by the server, not by this module).
    AnonymousIdentityDisabled,
    /// An anonymous outer identity without a realm (`anonymous`, `@`,
    /// `anonymous@`).
    AnonymousRealmMissing,
    /// An anonymous outer identity whose realm is not an ASCII LDH domain
    /// with at least two labels.
    AnonymousRealmInvalid,
    /// An anonymous outer identity on a TLS 1.2 conversation (only from
    /// `EapTlsServer::bind_anonymous_peer`).
    AnonymousRequiresTls13,
    /// The certificate has no rfc822Name or UPN entry eligible as a Peer-Id.
    AnonymousNoPeerId,
    /// Eligible rfc822Name/UPN entries exist, none in the outer realm.
    AnonymousRealmMismatch,
    /// More than one distinct eligible mailbox in the outer realm.
    AnonymousPeerIdAmbiguous,
}

impl NoMatchReason {
    /// Stable snake_case code for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            NoMatchReason::NoPeerCertificate => "no_peer_certificate",
            NoMatchReason::IdentityInvalid => "identity_invalid",
            NoMatchReason::SanMismatch => "san_mismatch",
            NoMatchReason::CnAbsent => "cn_absent",
            NoMatchReason::CnAmbiguous => "cn_ambiguous",
            NoMatchReason::CnInvalid => "cn_invalid",
            NoMatchReason::CnMismatch => "cn_mismatch",
            NoMatchReason::AnonymousIdentityDisabled => "anonymous_identity_disabled",
            NoMatchReason::AnonymousRealmMissing => "anonymous_realm_missing",
            NoMatchReason::AnonymousRealmInvalid => "anonymous_realm_invalid",
            NoMatchReason::AnonymousRequiresTls13 => "anonymous_requires_tls13",
            NoMatchReason::AnonymousNoPeerId => "anonymous_no_peer_id",
            NoMatchReason::AnonymousRealmMismatch => "anonymous_realm_mismatch",
            NoMatchReason::AnonymousPeerIdAmbiguous => "anonymous_peer_id_ambiguous",
        }
    }
}

/// Outcome of matching a well-formed certificate against an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerIdentity {
    /// The certificate identifies the identity.
    Matched(MatchedBy),
    /// The certificate does not identify the identity.
    NoMatch(NoMatchReason),
}

impl PeerIdentity {
    /// Whether the identity matched.
    pub fn is_matched(self) -> bool {
        matches!(self, PeerIdentity::Matched(_))
    }
}

/// The certificate cannot be used for identity at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PeerIdentityError {
    /// The DER does not parse as one X.509 certificate.
    #[error("certificate_unparsable")]
    CertificateUnparsable,
    /// An extension appears more than once (RFC 5280 §4.2).
    #[error("duplicate_extension")]
    DuplicateExtension,
    /// A critical extension is not recognized (RFC 5280 §4.2).
    #[error("unknown_critical_extension")]
    UnknownCriticalExtension,
    /// The SubjectAltName extension does not parse or is empty.
    #[error("san_malformed")]
    SanMalformed,
    /// A SubjectAltName entry is invalid (bad encoding, non-ASCII or control
    /// octets in an IA5String name).
    #[error("san_entry_invalid")]
    SanEntryInvalid,
    /// A UPN otherName is not `[0] EXPLICIT UTF8String`.
    #[error("upn_malformed")]
    UpnMalformed,
}

impl PeerIdentityError {
    /// Stable snake_case code for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            PeerIdentityError::CertificateUnparsable => "certificate_unparsable",
            PeerIdentityError::DuplicateExtension => "duplicate_extension",
            PeerIdentityError::UnknownCriticalExtension => "unknown_critical_extension",
            PeerIdentityError::SanMalformed => "san_malformed",
            PeerIdentityError::SanEntryInvalid => "san_entry_invalid",
            PeerIdentityError::UpnMalformed => "upn_malformed",
        }
    }
}

/// RFC 7542 §2.4 classification of an outer identity (the RADIUS
/// User-Name, RFC 3579 §2.1).
///
/// An anonymous NAI is `@realm` (RFC 7542 §2.4 recommends omitting the
/// username) or `anonymous@realm` (the legacy form; `anonymous` is matched
/// ASCII case-insensitively). Classification never grants an identity: on
/// the anonymous path the Peer-Id always comes from the certificate.
/// `Debug` is hand-written and never prints the realm.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OuterIdentity<'a> {
    /// Not an anonymous NAI (includes decorated NAIs, RFC 7542 §3.3.1).
    Named,
    /// `@realm` / `anonymous@realm` with a valid realm, returned as sent.
    Anonymous {
        /// The realm part of the outer identity.
        realm: &'a str,
    },
    /// `anonymous`, `@` or `anonymous@`: nothing to bind the certificate to.
    AnonymousWithoutRealm,
    /// The realm is not ASCII LDH with at least two labels (RFC 7542 §2.2).
    AnonymousRealmInvalid,
}

impl std::fmt::Debug for OuterIdentity<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OuterIdentity::Named => f.write_str("Named"),
            OuterIdentity::Anonymous { .. } => f.write_str("Anonymous { realm: <redacted> }"),
            OuterIdentity::AnonymousWithoutRealm => f.write_str("AnonymousWithoutRealm"),
            OuterIdentity::AnonymousRealmInvalid => f.write_str("AnonymousRealmInvalid"),
        }
    }
}

/// The local part that marks the legacy anonymous NAI form.
const ANONYMOUS_LOCAL_PART: &str = "anonymous";

/// Classify an outer identity as named or anonymous (RFC 7542 §2.4).
///
/// Anonymous means the identity splits at its only `@` and its local part
/// is empty or `anonymous` (ASCII case-insensitive). Without `@`, only
/// `anonymous` itself is anonymous (realm-less). Everything else, including
/// decorated NAIs such as `example.net!@usg.test` (RFC 7542 §3.3.1) and
/// non-ASCII or control-bearing local parts, is [`OuterIdentity::Named`] and
/// takes the strict named path. Uses only `split_once` and byte checks; no
/// indexing.
pub fn classify_outer_identity(identity: &str) -> OuterIdentity<'_> {
    let Some((local, realm)) = identity.split_once('@') else {
        return if identity.eq_ignore_ascii_case(ANONYMOUS_LOCAL_PART) {
            OuterIdentity::AnonymousWithoutRealm
        } else {
            OuterIdentity::Named
        };
    };
    if realm.contains('@')
        || !(local.is_empty() || local.eq_ignore_ascii_case(ANONYMOUS_LOCAL_PART))
    {
        return OuterIdentity::Named;
    }
    if realm.is_empty() {
        return OuterIdentity::AnonymousWithoutRealm;
    }
    // RFC 7542 §2.2: realm = 1*( label "." ) label, i.e. at least two
    // labels; ASCII LDH only (no U-labels), no trailing dot. The whole
    // identity stays within the RFC 2865 §5.1 User-Name limit.
    if identity.len() <= MAX_IDENTITY_LEN && is_ldh_host(realm) && realm.contains('.') {
        OuterIdentity::Anonymous { realm }
    } else {
        OuterIdentity::AnonymousRealmInvalid
    }
}

/// The authenticated identity (Peer-Id, RFC 5216 §5.2) a certificate yields
/// for an anonymous NAI: `<local part as in the certificate>@<domain
/// lowercased>`. Constructed only by [`match_anonymous_peer_identity`].
///
/// The value is a public identifier, not a secret, but it is the permanent
/// identity the anonymous NAI hides, so `Debug` prints
/// `AuthenticatedPeerId(<redacted>)`.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticatedPeerId {
    peer_id: String,
    matched_by: MatchedBy,
}

impl AuthenticatedPeerId {
    /// The Peer-Id in canonical form.
    pub fn as_str(&self) -> &str {
        &self.peer_id
    }

    /// Which SAN type supplied the Peer-Id ([`MatchedBy::Rfc822Name`] or
    /// [`MatchedBy::Upn`]).
    pub fn matched_by(&self) -> MatchedBy {
        self.matched_by
    }
}

impl std::fmt::Debug for AuthenticatedPeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthenticatedPeerId(<redacted>)")
    }
}

/// Outcome of binding a well-formed certificate to an anonymous NAI's realm.
/// `Debug` redacts the Peer-Id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnonymousPeerIdentity {
    /// The certificate names exactly one mailbox in the realm.
    Matched(AuthenticatedPeerId),
    /// No usable Peer-Id; the caller rejects.
    NoMatch(NoMatchReason),
}

/// Derive the Peer-Id for an anonymous NAI (RFC 9190 §2.1.8) from the
/// end-entity certificate `cert_der`.
///
/// `realm` is the realm of [`OuterIdentity::Anonymous`]. The certificate is
/// validated exactly as by [`match_peer_identity`] (same `Err` cases). The
/// Peer-Id is the single distinct rfc822Name/UPN mailbox whose domain equals
/// `realm` (ASCII case-insensitive, no subdomains: RFC 9190 §2.1.7 derives
/// the anonymous realm from the certificate NAI). An entry is eligible when
/// it is ASCII, has exactly one `@`, a non-empty local part that is not
/// itself `anonymous`, no `*`, and is at most 253 octets. dNSName entries
/// and the Subject CN are never a Peer-Id. Entries naming the same mailbox
/// (local part exact, domain case-insensitive) count once; two distinct
/// in-realm mailboxes are ambiguous and rejected (RFC 9190 §2.2 policy).
pub fn match_anonymous_peer_identity(
    cert_der: &[u8],
    realm: &str,
) -> Result<AnonymousPeerIdentity, PeerIdentityError> {
    let (_cert, sans) = validated_sans(cert_der)?;

    // Library callers may pass any string; only a realm that classifies as
    // anonymous can select a Peer-Id.
    if !(is_ldh_host(realm) && realm.contains('.')) {
        return Ok(AnonymousPeerIdentity::NoMatch(
            NoMatchReason::AnonymousRealmInvalid,
        ));
    }

    let mut any_eligible = false;
    let mut candidate: Option<(&str, MatchedBy)> = None;
    for san in &sans {
        let (entry, by) = match san {
            SanId::Rfc822(entry) => (*entry, MatchedBy::Rfc822Name),
            SanId::Upn(entry) => (*entry, MatchedBy::Upn),
            // A host name is not an NAI with a realm.
            SanId::Dns(_) => continue,
        };
        let Some((local, domain)) = eligible_mailbox(entry) else {
            continue;
        };
        any_eligible = true;
        if !domain.eq_ignore_ascii_case(realm) {
            continue;
        }
        match candidate {
            None => candidate = Some((local, by)),
            // Same mailbox (domain already equal): keep the first.
            Some((first, _)) if first == local => {}
            Some(_) => {
                return Ok(AnonymousPeerIdentity::NoMatch(
                    NoMatchReason::AnonymousPeerIdAmbiguous,
                ));
            }
        }
    }

    match candidate {
        Some((local, matched_by)) => Ok(AnonymousPeerIdentity::Matched(AuthenticatedPeerId {
            peer_id: format!("{local}@{}", realm.to_ascii_lowercase()),
            matched_by,
        })),
        None if any_eligible => Ok(AnonymousPeerIdentity::NoMatch(
            NoMatchReason::AnonymousRealmMismatch,
        )),
        None => Ok(AnonymousPeerIdentity::NoMatch(
            NoMatchReason::AnonymousNoPeerId,
        )),
    }
}

/// An rfc822Name/UPN entry usable as an anonymous-path Peer-Id, split into
/// (local, domain); `None` when ineligible.
fn eligible_mailbox(entry: &str) -> Option<(&str, &str)> {
    if !entry.is_ascii() || entry.contains('*') || entry.len() > MAX_IDENTITY_LEN {
        return None;
    }
    let (local, domain) = entry.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || local.eq_ignore_ascii_case(ANONYMOUS_LOCAL_PART)
    {
        return None;
    }
    Some((local, domain))
}

/// The domain of an identity usable as an authorized NAI: `local@domain`
/// with exactly one `@`, a non-empty local part that is not `anonymous`
/// (ASCII case-insensitive), a non-empty domain, 1–253 octets and no control
/// characters. `None` otherwise.
///
/// Does not validate the domain's syntax: callers compare it with a realm
/// that [`classify_outer_identity`] already validated (ASCII
/// case-insensitive). Used where the authorized identity comes from an inner
/// method rather than a certificate (EAP-TEAP, RFC 9930 §3.7) and must lie
/// in the anonymous outer identity's realm (RFC 7542 §2.6).
pub fn mailbox_realm(identity: &str) -> Option<&str> {
    if !identity_is_valid(identity) {
        return None;
    }
    let (local, domain) = identity.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || local.eq_ignore_ascii_case(ANONYMOUS_LOCAL_PART)
    {
        return None;
    }
    Some(domain)
}

/// A matchable SubjectAltName entry, already validated.
enum SanId<'a> {
    Rfc822(&'a str),
    Dns(&'a str),
    Upn(&'a str),
}

/// What kind of SAN an identity can be compared with.
enum IdentityShape<'a> {
    /// `local@domain`, both non-empty, ASCII.
    Mailbox { local: &'a str, domain: &'a str },
    /// No `@`, ASCII.
    Host,
    /// Anything else: never matches a SAN.
    Unmatchable,
}

/// Match the end-entity certificate `cert_der` against the EAP identity.
///
/// `Ok(Matched(_))` is the only outcome that may lead to an accept.
/// `Ok(NoMatch(_))` means the certificate is well formed but names someone
/// else; `Err(_)` means it is unusable for identity. Callers reject on both.
pub fn match_peer_identity(
    cert_der: &[u8],
    identity: &str,
) -> Result<PeerIdentity, PeerIdentityError> {
    let (cert, sans) = validated_sans(cert_der)?;

    if !identity_is_valid(identity) {
        return Ok(PeerIdentity::NoMatch(NoMatchReason::IdentityInvalid));
    }

    if !sans.is_empty() {
        // RFC 5216 §5.2 / RFC 9190 §2.2 local policy, modelled on RFC 6125
        // §6.4.4 (RFC 9525 §6.3): once an rfc822Name, dNSName or UPN entry
        // is present the CN is not consulted, even if it equals the
        // identity. URI/SRV/IP and other SAN types are not collected, so
        // they do not block the fallback.
        let shape = identity_shape(identity);
        for san in &sans {
            let matched = match (san, &shape) {
                (SanId::Rfc822(entry), IdentityShape::Mailbox { local, domain }) => {
                    mailbox_matches(entry, local, domain).then_some(MatchedBy::Rfc822Name)
                }
                (SanId::Upn(entry), IdentityShape::Mailbox { local, domain }) => {
                    mailbox_matches(entry, local, domain).then_some(MatchedBy::Upn)
                }
                (SanId::Dns(entry), IdentityShape::Host) => {
                    dns_matches(entry, identity).then_some(MatchedBy::DnsName)
                }
                _ => None,
            };
            if let Some(by) = matched {
                return Ok(PeerIdentity::Matched(by));
            }
        }
        return Ok(PeerIdentity::NoMatch(NoMatchReason::SanMismatch));
    }

    // RFC 5216 §5.2: with no subjectAltName to take the Peer-Id from, the
    // subject name is the Peer-Id.
    let mut cns = cert.subject().iter_common_name();
    let Some(cn) = cns.next() else {
        return Ok(PeerIdentity::NoMatch(NoMatchReason::CnAbsent));
    };
    if cns.next().is_some() {
        return Ok(PeerIdentity::NoMatch(NoMatchReason::CnAmbiguous));
    }
    let Ok(cn) = cn.as_str() else {
        return Ok(PeerIdentity::NoMatch(NoMatchReason::CnInvalid));
    };
    if cn.chars().any(char::is_control) {
        return Ok(PeerIdentity::NoMatch(NoMatchReason::CnInvalid));
    }
    // Exact octet equality; a CN is a DirectoryString, so UTF-8 is allowed
    // here and no normalization is applied.
    if cn.as_bytes() == identity.as_bytes() {
        Ok(PeerIdentity::Matched(MatchedBy::SubjectCn))
    } else {
        Ok(PeerIdentity::NoMatch(NoMatchReason::CnMismatch))
    }
}

/// Certificate-level validation shared by [`match_peer_identity`] and
/// [`match_anonymous_peer_identity`]: the DER is exactly one certificate,
/// no extension is duplicated, no critical extension is unrecognized or
/// unparsable, and the SubjectAltName extension (if any) and every entry in
/// it are well formed. Returns the parsed certificate and its matchable SAN
/// entries.
fn validated_sans(
    cert_der: &[u8],
) -> Result<(X509Certificate<'_>, Vec<SanId<'_>>), PeerIdentityError> {
    let (rest, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| PeerIdentityError::CertificateUnparsable)?;
    if !rest.is_empty() {
        return Err(PeerIdentityError::CertificateUnparsable);
    }

    // RFC 5280 §4.2: a certificate MUST NOT include more than one instance
    // of a particular extension.
    cert.extensions_map()
        .map_err(|_| PeerIdentityError::DuplicateExtension)?;

    let mut san_value = None;
    for ext in cert.extensions() {
        if ext.oid == OID_X509_EXT_SUBJECT_ALT_NAME {
            san_value = Some(ext.value);
            continue;
        }
        // RFC 5280 §4.2: a certificate-using system MUST reject the
        // certificate if it encounters a critical extension it does not
        // recognize, or a critical extension it cannot process. webpki has
        // already enforced this for the handshake; this is defence in depth
        // for library callers.
        if ext.critical
            && matches!(
                ext.parsed_extension(),
                ParsedExtension::UnsupportedExtension { .. } | ParsedExtension::ParseError { .. }
            )
        {
            return Err(PeerIdentityError::UnknownCriticalExtension);
        }
    }

    let sans = match san_value {
        Some(value) => collect_sans(value)?,
        None => Vec::new(),
    };
    Ok((cert, sans))
}

/// Parse the SubjectAltName `extnValue` and validate every entry. Returns the
/// matchable entries (rfc822Name, dNSName, UPN); other GeneralName types are
/// ignored and do not block the CN fallback.
fn collect_sans(value: &[u8]) -> Result<Vec<SanId<'_>>, PeerIdentityError> {
    let (rest, san) =
        SubjectAlternativeName::from_der(value).map_err(|_| PeerIdentityError::SanMalformed)?;
    // RFC 5280 §4.2.1.6: GeneralNames ::= SEQUENCE SIZE (1..MAX), and the
    // extnValue holds exactly that SEQUENCE.
    if !rest.is_empty() || san.general_names.is_empty() {
        return Err(PeerIdentityError::SanMalformed);
    }

    let mut out = Vec::new();
    for name in &san.general_names {
        match name {
            GeneralName::RFC822Name(s) => out.push(SanId::Rfc822(ia5_entry(s)?)),
            GeneralName::DNSName(s) => out.push(SanId::Dns(ia5_entry(s)?)),
            GeneralName::OtherName(oid, inner) => {
                if oid
                    .iter()
                    .is_some_and(|arcs| arcs.eq(UPN_OID.iter().copied()))
                {
                    out.push(SanId::Upn(upn_value(inner)?));
                }
            }
            // x509-parser yields Invalid for an entry it could not decode
            // (for example a dNSName that is not UTF-8).
            GeneralName::Invalid(..) => return Err(PeerIdentityError::SanEntryInvalid),
            _ => {}
        }
    }
    Ok(out)
}

/// RFC 5280 §4.2.1.6: rfc822Name and dNSName are IA5String. x509-parser
/// accepts any UTF-8; anything outside ASCII, or any control octet
/// (including an embedded NUL), makes the entry invalid.
fn ia5_entry(s: &str) -> Result<&str, PeerIdentityError> {
    if s.is_ascii() && !s.bytes().any(|b| b.is_ascii_control()) {
        Ok(s)
    } else {
        Err(PeerIdentityError::SanEntryInvalid)
    }
}

/// Decode the UPN otherName value: exactly `[0] EXPLICIT UTF8String` with
/// nothing trailing. Non-ASCII values are returned and simply never match
/// (no Unicode UPN comparison); control characters are malformed.
fn upn_value(inner: &[u8]) -> Result<&str, PeerIdentityError> {
    let (rest, wrapper) = Any::from_der(inner).map_err(|_| PeerIdentityError::UpnMalformed)?;
    if !rest.is_empty()
        || wrapper.class() != Class::ContextSpecific
        || wrapper.tag() != Tag(0)
        || !wrapper.header.is_constructed()
    {
        return Err(PeerIdentityError::UpnMalformed);
    }
    let (rest, value) = Any::from_der(wrapper.data).map_err(|_| PeerIdentityError::UpnMalformed)?;
    if !rest.is_empty()
        || value.class() != Class::Universal
        || value.tag() != Tag::Utf8String
        || value.header.is_constructed()
    {
        return Err(PeerIdentityError::UpnMalformed);
    }
    let s = std::str::from_utf8(value.data).map_err(|_| PeerIdentityError::UpnMalformed)?;
    if s.chars().any(char::is_control) {
        return Err(PeerIdentityError::UpnMalformed);
    }
    Ok(s)
}

/// RFC 2865 §5.1 length limit; no C0, DEL or C1 control characters.
fn identity_is_valid(identity: &str) -> bool {
    (1..=MAX_IDENTITY_LEN).contains(&identity.len()) && !identity.chars().any(char::is_control)
}

fn identity_shape(identity: &str) -> IdentityShape<'_> {
    // Only ASCII/A-label comparison is supported: no IDNA conversion or
    // Unicode normalization (RFC 5280 §7.2, §7.5).
    if !identity.is_ascii() {
        return IdentityShape::Unmatchable;
    }
    match identity.split_once('@') {
        None => IdentityShape::Host,
        Some((local, domain))
            if !local.is_empty() && !domain.is_empty() && !domain.contains('@') =>
        {
            IdentityShape::Mailbox { local, domain }
        }
        Some(_) => IdentityShape::Unmatchable,
    }
}

/// rfc822Name / UPN comparison. RFC 5280 §7.5: the local part is compared
/// exactly (case-sensitive), the domain part case-insensitively (DNS names
/// are case-insensitive, RFC 4343). No wildcards; an entry without exactly one `@` (for
/// example a quoted local part) never matches.
fn mailbox_matches(entry: &str, local: &str, domain: &str) -> bool {
    if !entry.is_ascii() || entry.contains('*') {
        return false;
    }
    match entry.split_once('@') {
        Some((entry_local, entry_domain)) if !entry_domain.contains('@') => {
            entry_local == local && entry_domain.eq_ignore_ascii_case(domain)
        }
        _ => false,
    }
}

/// dNSName comparison. RFC 6125 §6.4.1: whole-string, ASCII
/// case-insensitive. The entry must be a valid LDH host name; wildcard,
/// underscore and trailing-dot entries never match (RFC 6125 §6.4.3).
fn dns_matches(entry: &str, identity: &str) -> bool {
    is_ldh_host(entry) && entry.eq_ignore_ascii_case(identity)
}

/// A host name of LDH labels: 1–63 octets each from `[A-Za-z0-9-]`, no
/// leading or trailing hyphen, at most 253 octets, no trailing dot.
fn is_ldh_host(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HOST_LEN {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, OtherNameValue,
        SanType,
    };

    const SAN_OID: &[u64] = &[2, 5, 29, 17];

    /// A self-signed P-384 certificate with the given subject CN and SANs,
    /// plus optional custom extensions. Chain validity does not matter to
    /// the pure matcher.
    fn cert(cn: Option<&str>, sans: Vec<SanType>, extra: Vec<CustomExtension>) -> Vec<u8> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        if let Some(cn) = cn {
            dn.push(DnType::CommonName, cn);
        }
        params.distinguished_name = dn;
        params.subject_alt_names = sans;
        params.custom_extensions = extra;
        params.self_signed(&key).unwrap().der().to_vec()
    }

    /// A certificate whose only SAN extension has the hand-written content
    /// `san_der`.
    fn cert_with_raw_san(cn: Option<&str>, san_der: Vec<u8>) -> Vec<u8> {
        cert(
            cn,
            Vec::new(),
            vec![CustomExtension::from_oid_content(SAN_OID, san_der)],
        )
    }

    /// DER TLV with a short- or long-form length.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend([0x81, len as u8]);
        } else {
            out.extend([0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(content);
        out
    }

    /// DER of the UPN OID 1.3.6.1.4.1.311.20.2.3.
    fn upn_oid_der() -> Vec<u8> {
        tlv(
            0x06,
            &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03],
        )
    }

    /// SAN content holding one otherName with the UPN OID and `value`
    /// (the encoded `[0]` part, hand-built).
    fn raw_upn_san(value: &[u8]) -> Vec<u8> {
        let mut other = upn_oid_der();
        other.extend_from_slice(value);
        tlv(0x30, &tlv(0xa0, &other))
    }

    fn email(s: &str) -> SanType {
        SanType::Rfc822Name(s.try_into().unwrap())
    }
    fn dns(s: &str) -> SanType {
        SanType::DnsName(s.try_into().unwrap())
    }
    fn upn(s: &str) -> SanType {
        SanType::OtherName((UPN_OID.to_vec(), OtherNameValue::Utf8String(s.to_string())))
    }

    fn matched(by: MatchedBy) -> Result<PeerIdentity, PeerIdentityError> {
        Ok(PeerIdentity::Matched(by))
    }
    fn no_match(r: NoMatchReason) -> Result<PeerIdentity, PeerIdentityError> {
        Ok(PeerIdentity::NoMatch(r))
    }

    // ---- positive ----

    #[test]
    fn rfc822_exact_match() {
        let der = cert(Some("unrelated"), vec![email("alice@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
    }

    #[test]
    fn rfc822_domain_case_insensitive() {
        let der = cert(None, vec![email("alice@Example.COM")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
    }

    #[test]
    fn dns_name_case_insensitive() {
        let der = cert(None, vec![dns("HOST1.example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "host1.Example.com"),
            matched(MatchedBy::DnsName)
        );
    }

    #[test]
    fn upn_match() {
        let der = cert(Some("device"), vec![upn("bob@corp.example")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "bob@corp.example"),
            matched(MatchedBy::Upn)
        );
    }

    #[test]
    fn upn_domain_case_insensitive() {
        let der = cert(None, vec![upn("bob@CORP.Example")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "bob@corp.example"),
            matched(MatchedBy::Upn)
        );
    }

    #[test]
    fn multi_san_any_entry_matches() {
        let mut sans = vec![
            dns("other.example.com"),
            email("carol@example.com"),
            SanType::IpAddress("192.0.2.1".parse().unwrap()),
            email("alice@example.com"),
        ];
        let der = cert(None, sans.clone(), vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
        sans.reverse();
        let der = cert(None, sans, vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
    }

    #[test]
    fn cn_fallback_no_san() {
        let der = cert(Some("alice@example.com"), vec![], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::SubjectCn)
        );
    }

    #[test]
    fn cn_fallback_with_only_nonmatchable_sans() {
        let sans = vec![
            SanType::IpAddress("192.0.2.7".parse().unwrap()),
            SanType::URI(
                "urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66"
                    .try_into()
                    .unwrap(),
            ),
            // An otherName with an OID other than UPN is ignored.
            SanType::OtherName((
                vec![1, 3, 6, 1, 5, 5, 7, 8, 9],
                OtherNameValue::Utf8String("someone@example.com".into()),
            )),
        ];
        let der = cert(Some("alice@example.com"), sans, vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::SubjectCn)
        );
    }

    #[test]
    fn cn_fallback_allows_utf8_exact() {
        let der = cert(Some("jürgen"), vec![], vec![]);
        assert_eq!(
            match_peer_identity(&der, "jürgen"),
            matched(MatchedBy::SubjectCn)
        );
    }

    #[test]
    fn a_label_dns_matches() {
        let der = cert(None, vec![dns("xn--bcher-kva.example")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "xn--bcher-kva.example"),
            matched(MatchedBy::DnsName)
        );
    }

    #[test]
    fn decorated_nai_literal_only() {
        let der = cert(None, vec![email("example.net!alice@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "example.net!alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
        let der = cert(None, vec![email("alice@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "example.net!alice@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn unknown_noncritical_extension_ignored() {
        let ext =
            CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55555, 1], vec![0x05, 0x00]);
        let der = cert(None, vec![email("alice@example.com")], vec![ext]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
    }

    // ---- negative / boundary ----

    #[test]
    fn rfc822_local_part_case_sensitive() {
        let der = cert(None, vec![email("Alice@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn upn_local_part_case_sensitive() {
        let der = cert(None, vec![upn("Bob@corp.example")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "bob@corp.example"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn cn_fallback_blocked_by_san() {
        let id = "alice@example.com";
        for blocking in [
            email("bob@example.com"),
            dns("host.example.com"),
            upn("bob@example.com"),
        ] {
            let der = cert(Some(id), vec![blocking], vec![]);
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::SanMismatch)
            );
        }
    }

    #[test]
    fn dns_wildcard_never_matches() {
        for entry in ["*.example.com", "host*.example.com"] {
            let der = cert(None, vec![dns(entry)], vec![]);
            assert_eq!(
                match_peer_identity(&der, "host1.example.com"),
                no_match(NoMatchReason::SanMismatch)
            );
        }
        // Not even literally.
        let der = cert(None, vec![dns("*.example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "*.example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn rfc822_wildcard_never_matches() {
        let der = cert(None, vec![email("*@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "*@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
        let der = cert(None, vec![upn("*@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "*@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn no_cross_type_match() {
        let der = cert(None, vec![dns("example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
        let der = cert(None, vec![email("alice@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn no_substring_or_prefix() {
        let der = cert(None, vec![email("alice@example.com")], vec![]);
        for id in [
            "alice@example.co",
            "lice@example.com",
            "alice@example.com.evil",
        ] {
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::SanMismatch)
            );
        }
        let der = cert(None, vec![dns("host1.example.com")], vec![]);
        for id in [
            "host1.example",
            "ost1.example.com",
            "host1.example.com.evil",
        ] {
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::SanMismatch)
            );
        }
    }

    #[test]
    fn trailing_dot_not_normalized() {
        let der = cert(None, vec![dns("host1.example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "host1.example.com."),
            no_match(NoMatchReason::SanMismatch)
        );
        let der = cert(None, vec![dns("host1.example.com.")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "host1.example.com."),
            no_match(NoMatchReason::SanMismatch)
        );
        let der = cert(None, vec![email("alice@example.com.")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn non_ldh_dns_never_matches() {
        for entry in [
            "under_score.example",
            "-lead.example",
            "trail-.example",
            "a..b",
        ] {
            let der = cert(None, vec![dns(entry)], vec![]);
            assert_eq!(
                match_peer_identity(&der, entry),
                no_match(NoMatchReason::SanMismatch)
            );
        }
    }

    #[test]
    fn cn_mismatch_case() {
        let der = cert(Some("Alice@example.com"), vec![], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::CnMismatch)
        );
    }

    #[test]
    fn cn_absent() {
        let der = cert(None, vec![], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::CnAbsent)
        );
    }

    #[test]
    fn two_cns_ambiguous() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "alice@example.com");
        // A second CN attribute (OID 2.5.4.3) under a distinct map key.
        dn.push(
            DnType::CustomDnType(vec![2, 5, 4, 3]),
            "mallory@example.com",
        );
        params.distinguished_name = dn;
        let der = params.self_signed(&key).unwrap().der().to_vec();
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::CnAmbiguous)
        );
    }

    #[test]
    fn cn_with_control_char_invalid() {
        let id = "alice\u{1b}x";
        let der = cert(Some(id), vec![], vec![]);
        // The identity itself is invalid, which is checked first.
        assert_eq!(
            match_peer_identity(&der, id),
            no_match(NoMatchReason::IdentityInvalid)
        );
        assert_eq!(
            match_peer_identity(&der, "alicex"),
            no_match(NoMatchReason::CnInvalid)
        );
    }

    #[test]
    fn identity_invalid() {
        let der = cert(Some("alice@example.com"), vec![], vec![]);
        let long = "a".repeat(254);
        for id in [
            "",
            long.as_str(),
            "alice\0@example.com",
            "alice\n@example.com",
            "alice\x7f@example.com",
            "alice\u{85}@example.com",
        ] {
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::IdentityInvalid)
            );
        }
        // 253 octets is the limit, not over it.
        let max = "a".repeat(253);
        let der = cert(Some(&max), vec![], vec![]);
        assert_eq!(
            match_peer_identity(&der, &max),
            matched(MatchedBy::SubjectCn)
        );
    }

    #[test]
    fn identity_shape() {
        let der = cert(None, vec![email("alice@example.com")], vec![]);
        for id in ["@example.com", "alice@", "a@b@example.com"] {
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::SanMismatch)
            );
        }
        // An entry with two `@` never matches either.
        let der = cert(None, vec![email("a@b@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "a@b@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn san_with_nul_rejected() {
        let der = cert(None, vec![email("alice@example.com\0.evil.test")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
        let der = cert(None, vec![dns("host1.example.com\0.evil.test")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "host1.example.com"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
        // One bad entry spoils the certificate even if another matches.
        let der = cert(
            None,
            vec![email("alice@example.com"), dns("x\0.example")],
            vec![],
        );
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
    }

    #[test]
    fn non_ascii_dns_san_rejected() {
        let san = tlv(0x30, &tlv(0x82, "bücher.example".as_bytes()));
        let der = cert_with_raw_san(None, san);
        assert_eq!(
            match_peer_identity(&der, "xn--bcher-kva.example"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
        let san = tlv(0x30, &tlv(0x81, "jürgen@example.com".as_bytes()));
        let der = cert_with_raw_san(None, san);
        assert_eq!(
            match_peer_identity(&der, "jurgen@example.com"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
    }

    #[test]
    fn invalid_utf8_san_rejected() {
        let der = cert_with_raw_san(None, vec![0x30, 0x04, 0x82, 0x02, 0xff, 0xfe]);
        assert_eq!(
            match_peer_identity(&der, "host1.example.com"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
    }

    #[test]
    fn non_ascii_identity_never_matches_san() {
        let der = cert(
            Some("bücher.example"),
            vec![dns("xn--bcher-kva.example")],
            vec![],
        );
        assert_eq!(
            match_peer_identity(&der, "bücher.example"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn non_ascii_upn_never_matches() {
        let der = cert(None, vec![upn("jürgen@example.com")], vec![]);
        assert_eq!(
            match_peer_identity(&der, "jürgen@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn upn_hand_built_matches() {
        // Positive control for the hand-built UPN encoding below.
        let der = cert_with_raw_san(
            None,
            raw_upn_san(&tlv(0xa0, &tlv(0x0c, b"bob@corp.example"))),
        );
        assert_eq!(
            match_peer_identity(&der, "bob@corp.example"),
            matched(MatchedBy::Upn)
        );
    }

    #[test]
    fn upn_malformed() {
        let cases: Vec<Vec<u8>> = vec![
            // [0] wraps an IA5String instead of a UTF8String.
            tlv(0xa0, &tlv(0x16, b"bob@corp.example")),
            // Trailing bytes inside [0] after the UTF8String.
            tlv(
                0xa0,
                &[tlv(0x0c, b"bob@corp.example"), vec![0x05, 0x00]].concat(),
            ),
            // Implicit (primitive) [0] instead of EXPLICIT.
            tlv(0x80, b"bob@corp.example"),
            // Trailing bytes after [0] inside the otherName.
            [tlv(0xa0, &tlv(0x0c, b"bob@corp.example")), vec![0x05, 0x00]].concat(),
            // Missing value.
            Vec::new(),
            // Control character in the value.
            tlv(0xa0, &tlv(0x0c, b"bob\n@corp.example")),
            // Invalid UTF-8.
            tlv(0xa0, &tlv(0x0c, &[0xff, 0xfe])),
        ];
        for value in cases {
            let der = cert_with_raw_san(None, raw_upn_san(&value));
            assert_eq!(
                match_peer_identity(&der, "bob@corp.example"),
                Err(PeerIdentityError::UpnMalformed)
            );
        }
    }

    #[test]
    fn san_malformed() {
        let cases: Vec<Vec<u8>> = vec![
            // Not a SEQUENCE (a SET).
            vec![0x31, 0x03, 0x82, 0x01, 0x61],
            // Truncated: claims 5 octets, holds 3.
            vec![0x30, 0x05, 0x82, 0x01, 0x61],
            // Empty SEQUENCE: RFC 5280 SIZE (1..MAX).
            vec![0x30, 0x00],
            // Trailing octets after the SEQUENCE.
            vec![0x30, 0x03, 0x82, 0x01, 0x61, 0x00],
            // Universal-class entry inside GeneralNames.
            vec![0x30, 0x03, 0x04, 0x01, 0x61],
        ];
        for san in cases {
            let der = cert_with_raw_san(Some("a"), san);
            assert_eq!(
                match_peer_identity(&der, "a"),
                Err(PeerIdentityError::SanMalformed)
            );
        }
        // An unknown context tag ([9]) is a well-delimited entry that
        // x509-parser reports as `GeneralName::Invalid`: still rejected.
        let der = cert_with_raw_san(Some("a"), vec![0x30, 0x03, 0x89, 0x01, 0x61]);
        assert_eq!(
            match_peer_identity(&der, "a"),
            Err(PeerIdentityError::SanEntryInvalid)
        );
    }

    #[test]
    fn duplicate_san_extension_rejected() {
        let raw = tlv(0x30, &tlv(0x81, b"alice@example.com"));
        let der = cert(
            None,
            vec![email("alice@example.com")],
            vec![CustomExtension::from_oid_content(SAN_OID, raw)],
        );
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            Err(PeerIdentityError::DuplicateExtension)
        );
    }

    #[test]
    fn unknown_critical_extension_rejected() {
        let mut ext =
            CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55555, 1], vec![0x05, 0x00]);
        ext.set_criticality(true);
        let der = cert(None, vec![email("alice@example.com")], vec![ext]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            Err(PeerIdentityError::UnknownCriticalExtension)
        );
    }

    /// RFC 5280 §4.2: a critical extension the system "cannot process" is
    /// rejected. A keyUsage (2.5.29.15) whose value is a NULL instead of a
    /// BIT STRING is recognized but does not parse, so critical it fails
    /// closed with `UnknownCriticalExtension`; the same malformed value
    /// marked non-critical is ignored and the SAN still decides.
    #[test]
    fn critical_extension_that_does_not_parse_rejected() {
        const KEY_USAGE_OID: &[u64] = &[2, 5, 29, 15];
        let malformed = vec![0x05, 0x00];

        let mut critical = CustomExtension::from_oid_content(KEY_USAGE_OID, malformed.clone());
        critical.set_criticality(true);
        let der = cert(None, vec![email("alice@example.com")], vec![critical]);
        // The branch under test: x509-parser recognizes the OID but reports
        // a parse error for the value.
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        let ku = parsed
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "2.5.29.15")
            .unwrap();
        assert!(ku.critical);
        assert!(matches!(
            ku.parsed_extension(),
            ParsedExtension::ParseError { .. }
        ));
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            Err(PeerIdentityError::UnknownCriticalExtension)
        );
        assert_eq!(
            PeerIdentityError::UnknownCriticalExtension.as_str(),
            "unknown_critical_extension"
        );

        let non_critical = CustomExtension::from_oid_content(KEY_USAGE_OID, malformed);
        let der = cert(None, vec![email("alice@example.com")], vec![non_critical]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            Ok(PeerIdentity::Matched(MatchedBy::Rfc822Name))
        );
    }

    #[test]
    fn certificate_unparsable() {
        let good = cert(Some("a"), vec![], vec![]);
        let mut trailing = good.clone();
        trailing.push(0x00);
        let truncated = &good[..good.len() - 1];
        for der in [
            &[][..],
            &[0x30, 0x03, 0x01, 0x01, 0xff][..],
            &trailing[..],
            truncated,
        ] {
            assert_eq!(
                match_peer_identity(der, "a"),
                Err(PeerIdentityError::CertificateUnparsable)
            );
        }
    }

    // ---- QA additions ----

    /// RFC 5280 §4.2.1.6: the legacy subject emailAddress attribute
    /// (PKCS#9, 1.2.840.113549.1.9.1) is not an identity source. Only a SAN
    /// or (SAN-less) the CN is.
    #[test]
    fn subject_email_attribute_is_not_an_identity() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "device");
        dn.push(
            DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
            "alice@example.com",
        );
        params.distinguished_name = dn;
        let der = params.self_signed(&key).unwrap().der().to_vec();
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::CnMismatch)
        );
    }

    /// A SAN extension marked critical (RFC 5280 §4.2.1.6, empty subject)
    /// is processed normally, and recognized critical extensions
    /// (keyUsage, basicConstraints) do not trip the unknown-critical rule.
    #[test]
    fn critical_known_extensions_are_processed() {
        let mut san =
            CustomExtension::from_oid_content(SAN_OID, tlv(0x30, &tlv(0x81, b"alice@example.com")));
        san.set_criticality(true);
        let der = cert(None, vec![], vec![san]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.subject_alt_names = vec![email("alice@example.com")];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        let der = params.self_signed(&key).unwrap().der().to_vec();
        // Positive control: the encoder really emitted critical extensions.
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        assert!(parsed.extensions().iter().any(|e| e.critical));
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            matched(MatchedBy::Rfc822Name)
        );
    }

    /// LDH boundaries: a 63-octet label and a 253-octet host name match;
    /// a 64-octet label never does.
    #[test]
    fn dns_label_and_length_boundaries() {
        let label63 = format!("{}.example", "a".repeat(63));
        let der = cert(None, vec![dns(&label63)], vec![]);
        assert_eq!(
            match_peer_identity(&der, &label63),
            matched(MatchedBy::DnsName)
        );

        let label64 = format!("{}.example", "a".repeat(64));
        let der = cert(None, vec![dns(&label64)], vec![]);
        assert_eq!(
            match_peer_identity(&der, &label64),
            no_match(NoMatchReason::SanMismatch)
        );

        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 octets.
        let host253 = format!("{a}.{a}.{a}.{b}", a = "a".repeat(63), b = "b".repeat(61));
        assert_eq!(host253.len(), 253);
        let der = cert(None, vec![dns(&host253)], vec![]);
        assert_eq!(
            match_peer_identity(&der, &host253),
            matched(MatchedBy::DnsName)
        );
        // One more octet: the identity itself is over the RFC 2865 §5.1 limit.
        let host254 = format!("{host253}b");
        let der = cert(None, vec![dns(&host254)], vec![]);
        assert_eq!(
            match_peer_identity(&der, &host254),
            no_match(NoMatchReason::IdentityInvalid)
        );
    }

    /// A host identity (no `@`) is compared with dNSName only: an
    /// rfc822Name or UPN with the same literal value never matches it.
    #[test]
    fn host_identity_never_matches_mailbox_types() {
        for san in [email("host1.example.com"), upn("host1.example.com")] {
            let der = cert(None, vec![san], vec![]);
            assert_eq!(
                match_peer_identity(&der, "host1.example.com"),
                no_match(NoMatchReason::SanMismatch)
            );
        }
        // And a mailbox identity never matches a dNSName of the same text.
        let der = cert_with_raw_san(None, tlv(0x30, &tlv(0x82, b"alice@example.com")));
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    /// Leading or trailing whitespace is not trimmed, for SANs or the CN.
    #[test]
    fn whitespace_is_not_trimmed() {
        let der = cert(None, vec![email("alice@example.com")], vec![]);
        for id in [
            " alice@example.com",
            "alice@example.com ",
            "alice @example.com",
        ] {
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::SanMismatch)
            );
        }
        let der = cert(Some("alice@example.com"), vec![], vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com "),
            no_match(NoMatchReason::CnMismatch)
        );
    }

    /// An empty rfc822Name or dNSName is a matchable SAN type: it matches
    /// nothing and still blocks the CN fallback (fail closed).
    #[test]
    fn empty_matchable_san_blocks_cn_fallback() {
        for tag in [0x81, 0x82] {
            let der = cert_with_raw_san(Some("alice@example.com"), tlv(0x30, &tlv(tag, b"")));
            assert_eq!(
                match_peer_identity(&der, "alice@example.com"),
                no_match(NoMatchReason::SanMismatch)
            );
        }
    }

    /// Only the exact UPN OID 1.3.6.1.4.1.311.20.2.3 is a UPN: a prefix or
    /// an extension of it is an ignored otherName, which neither matches
    /// nor blocks the CN fallback.
    #[test]
    fn upn_oid_must_match_exactly() {
        let id = "bob@corp.example";
        for oid in [
            vec![1, 3, 6, 1, 4, 1, 311, 20, 2],
            vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 3, 1],
            vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 4],
        ] {
            let san = SanType::OtherName((oid, OtherNameValue::Utf8String(id.to_string())));
            let der = cert(Some("device"), vec![san.clone()], vec![]);
            assert_eq!(
                match_peer_identity(&der, id),
                no_match(NoMatchReason::CnMismatch)
            );
            let der = cert(Some(id), vec![san], vec![]);
            assert_eq!(match_peer_identity(&der, id), matched(MatchedBy::SubjectCn));
        }
    }

    /// Certificate-level validation runs before the identity precondition:
    /// a malformed certificate is `Err` whatever the identity (both reject).
    #[test]
    fn malformed_certificate_is_err_even_for_invalid_identity() {
        let der = cert(None, vec![email("alice@example.com\0.evil.test")], vec![]);
        for id in ["", "alice\n@example.com"] {
            assert_eq!(
                match_peer_identity(&der, id),
                Err(PeerIdentityError::SanEntryInvalid)
            );
        }
        let der = cert_with_raw_san(None, vec![0x30, 0x00]);
        assert_eq!(
            match_peer_identity(&der, ""),
            Err(PeerIdentityError::SanMalformed)
        );
    }

    /// A matchable SAN plus non-matchable ones: the CN is still not used.
    #[test]
    fn mixed_san_with_matchable_entry_blocks_cn_fallback() {
        let sans = vec![
            SanType::IpAddress("192.0.2.7".parse().unwrap()),
            dns("host.example.com"),
        ];
        let der = cert(Some("alice@example.com"), sans, vec![]);
        assert_eq!(
            match_peer_identity(&der, "alice@example.com"),
            no_match(NoMatchReason::SanMismatch)
        );
    }

    #[test]
    fn reason_codes_are_static_and_contain_no_identity() {
        let codes: Vec<(&str, String)> = [
            MatchedBy::Rfc822Name,
            MatchedBy::DnsName,
            MatchedBy::Upn,
            MatchedBy::SubjectCn,
        ]
        .iter()
        .map(|v| (v.as_str(), format!("{v:?}")))
        .chain(
            [
                NoMatchReason::NoPeerCertificate,
                NoMatchReason::IdentityInvalid,
                NoMatchReason::SanMismatch,
                NoMatchReason::CnAbsent,
                NoMatchReason::CnAmbiguous,
                NoMatchReason::CnInvalid,
                NoMatchReason::CnMismatch,
                NoMatchReason::AnonymousIdentityDisabled,
                NoMatchReason::AnonymousRealmMissing,
                NoMatchReason::AnonymousRealmInvalid,
                NoMatchReason::AnonymousRequiresTls13,
                NoMatchReason::AnonymousNoPeerId,
                NoMatchReason::AnonymousRealmMismatch,
                NoMatchReason::AnonymousPeerIdAmbiguous,
            ]
            .iter()
            .map(|v| (v.as_str(), format!("{v:?}"))),
        )
        .chain(
            [
                PeerIdentityError::CertificateUnparsable,
                PeerIdentityError::DuplicateExtension,
                PeerIdentityError::UnknownCriticalExtension,
                PeerIdentityError::SanMalformed,
                PeerIdentityError::SanEntryInvalid,
                PeerIdentityError::UpnMalformed,
            ]
            .iter()
            .map(|v| {
                assert_eq!(v.to_string(), v.as_str());
                (v.as_str(), format!("{v:?}"))
            }),
        )
        .collect();
        for (code, debug) in codes {
            assert!(!code.is_empty());
            assert!(
                code.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            );
            for s in [code, debug.as_str()] {
                assert!(!s.contains('@'));
                assert!(!s.contains("alice"));
                assert!(!s.contains("example"));
            }
        }
    }

    // ---- anonymous NAI (RFC 9190 §2.1.8) ----

    fn anon_matched(der: &[u8], realm: &str) -> Option<(String, MatchedBy)> {
        match match_anonymous_peer_identity(der, realm) {
            Ok(AnonymousPeerIdentity::Matched(id)) => {
                Some((id.as_str().to_owned(), id.matched_by()))
            }
            _ => None,
        }
    }

    fn anon_no_match(r: NoMatchReason) -> Result<AnonymousPeerIdentity, PeerIdentityError> {
        Ok(AnonymousPeerIdentity::NoMatch(r))
    }

    #[test]
    fn classify_outer_identity_forms() {
        for id in ["@usg.test", "anonymous@usg.test"] {
            assert_eq!(
                classify_outer_identity(id),
                OuterIdentity::Anonymous { realm: "usg.test" }
            );
        }
        // Detection is case-insensitive; the realm is returned as sent.
        assert_eq!(
            classify_outer_identity("ANONYMOUS@Usg.Test"),
            OuterIdentity::Anonymous { realm: "Usg.Test" }
        );
        for id in ["anonymous", "Anonymous", "@", "anonymous@"] {
            assert_eq!(
                classify_outer_identity(id),
                OuterIdentity::AnonymousWithoutRealm
            );
        }
        // A valid 253-octet realm makes a 254-octet identity: over the
        // RFC 2865 §5.1 limit. One octet less is still anonymous.
        let realm253 = format!("{a}.{a}.{a}.{b}", a = "a".repeat(63), b = "b".repeat(61));
        assert!(is_ldh_host(&realm253));
        let too_long = format!("@{realm253}");
        let realm252 = format!("{a}.{a}.{a}.{b}", a = "a".repeat(63), b = "b".repeat(60));
        let max = format!("@{realm252}");
        assert_eq!(
            classify_outer_identity(&max),
            OuterIdentity::Anonymous { realm: &realm252 }
        );
        for id in [
            "@local",
            "@usg.test.",
            "@-bad.test",
            "@usg_test.example",
            "@bücher.example",
            "@usg.test\n",
            "anonymous@usg..test",
            too_long.as_str(),
        ] {
            assert_eq!(
                classify_outer_identity(id),
                OuterIdentity::AnonymousRealmInvalid
            );
        }
        for id in [
            "alice@usg.test",
            "example.net!@usg.test",
            "anon@usg.test",
            "anonymousx@usg.test",
            "a@@usg.test",
            "@@usg.test",
            "",
            "alice\n@usg.test",
            "anonymous\n@usg.test",
            "änonymous@usg.test",
            "host1.usg.test",
        ] {
            assert_eq!(classify_outer_identity(id), OuterIdentity::Named);
        }
        let debug = format!("{:?}", classify_outer_identity("@usg.test"));
        assert!(!debug.contains("usg"));
    }

    #[test]
    fn anon_matches_rfc822_in_realm() {
        let der = cert(Some("unrelated"), vec![email("alice@usg.test")], vec![]);
        assert_eq!(
            anon_matched(&der, "usg.test"),
            Some(("alice@usg.test".to_owned(), MatchedBy::Rfc822Name))
        );
    }

    #[test]
    fn anon_matches_upn_and_canonicalizes_domain() {
        let der = cert(None, vec![upn("alice@USG.Test")], vec![]);
        assert_eq!(
            anon_matched(&der, "usg.TEST"),
            Some(("alice@usg.test".to_owned(), MatchedBy::Upn))
        );
        // The local part keeps its case.
        let der = cert(None, vec![email("Alice@usg.test")], vec![]);
        assert_eq!(
            anon_matched(&der, "usg.test"),
            Some(("Alice@usg.test".to_owned(), MatchedBy::Rfc822Name))
        );
    }

    #[test]
    fn anon_dedups_same_mailbox() {
        let der = cert(
            None,
            vec![email("alice@usg.test"), upn("alice@USG.TEST")],
            vec![],
        );
        assert_eq!(
            anon_matched(&der, "usg.test"),
            Some(("alice@usg.test".to_owned(), MatchedBy::Rfc822Name))
        );
        let der = cert(
            None,
            vec![upn("alice@USG.TEST"), email("alice@usg.test")],
            vec![],
        );
        assert_eq!(
            anon_matched(&der, "usg.test"),
            Some(("alice@usg.test".to_owned(), MatchedBy::Upn))
        );
    }

    #[test]
    fn anon_other_realm_entries_ignored() {
        let der = cert(
            None,
            vec![email("bob@other.test"), email("alice@usg.test")],
            vec![],
        );
        assert_eq!(
            anon_matched(&der, "usg.test"),
            Some(("alice@usg.test".to_owned(), MatchedBy::Rfc822Name))
        );
    }

    #[test]
    fn anon_peer_id_ambiguous() {
        for sans in [
            vec![email("alice@usg.test"), email("bob@usg.test")],
            vec![email("alice@usg.test"), upn("bob@usg.test")],
            // Local parts are case-sensitive, so these are distinct.
            vec![email("alice@usg.test"), email("Alice@usg.test")],
        ] {
            let der = cert(None, sans, vec![]);
            assert_eq!(
                match_anonymous_peer_identity(&der, "usg.test"),
                anon_no_match(NoMatchReason::AnonymousPeerIdAmbiguous)
            );
        }
    }

    #[test]
    fn anon_realm_mismatch() {
        let der = cert(None, vec![email("alice@other.test")], vec![]);
        assert_eq!(
            match_anonymous_peer_identity(&der, "usg.test"),
            anon_no_match(NoMatchReason::AnonymousRealmMismatch)
        );
    }

    #[test]
    fn anon_subdomain_not_matched() {
        let der = cert(None, vec![email("alice@eng.usg.test")], vec![]);
        assert_eq!(
            match_anonymous_peer_identity(&der, "usg.test"),
            anon_no_match(NoMatchReason::AnonymousRealmMismatch)
        );
        let der = cert(None, vec![email("alice@usg.test")], vec![]);
        assert_eq!(
            match_anonymous_peer_identity(&der, "eng.usg.test"),
            anon_no_match(NoMatchReason::AnonymousRealmMismatch)
        );
    }

    #[test]
    fn anon_cn_never_peer_id() {
        let der = cert(Some("alice@usg.test"), vec![], vec![]);
        assert_eq!(
            match_anonymous_peer_identity(&der, "usg.test"),
            anon_no_match(NoMatchReason::AnonymousNoPeerId)
        );
    }

    #[test]
    fn anon_dns_never_peer_id() {
        let der = cert(
            Some("alice@usg.test"),
            vec![dns("usg.test"), dns("host.usg.test")],
            vec![],
        );
        assert_eq!(
            match_anonymous_peer_identity(&der, "usg.test"),
            anon_no_match(NoMatchReason::AnonymousNoPeerId)
        );
    }

    #[test]
    fn anon_ineligible_entries() {
        let long = format!("{}@usg.test", "a".repeat(245));
        assert_eq!(long.len(), 254);
        let ineligible = vec![
            email("*@usg.test"),
            email("anonymous@usg.test"),
            email("ANONYMOUS@usg.test"),
            upn("anonymous@usg.test"),
            // A quoted local part with two `@`.
            email("\"a@b\"@usg.test"),
            upn("jürgen@usg.test"),
            email(&long),
        ];
        for san in ineligible.clone() {
            let der = cert(None, vec![san], vec![]);
            assert_eq!(
                match_anonymous_peer_identity(&der, "usg.test"),
                anon_no_match(NoMatchReason::AnonymousNoPeerId)
            );
        }
        for san in ineligible {
            let der = cert(None, vec![san, email("alice@usg.test")], vec![]);
            assert_eq!(
                anon_matched(&der, "usg.test"),
                Some(("alice@usg.test".to_owned(), MatchedBy::Rfc822Name))
            );
        }
        // 253 octets is the limit, not over it.
        let max = format!("{}@usg.test", "a".repeat(244));
        let der = cert(None, vec![email(&max)], vec![]);
        assert_eq!(
            anon_matched(&der, "usg.test"),
            Some((max, MatchedBy::Rfc822Name))
        );
    }

    #[test]
    fn anon_invalid_realm_argument() {
        let der = cert(None, vec![email("alice@usg")], vec![]);
        for realm in ["usg", "", "usg.test.", "bücher.example"] {
            assert_eq!(
                match_anonymous_peer_identity(&der, realm),
                anon_no_match(NoMatchReason::AnonymousRealmInvalid)
            );
        }
    }

    #[test]
    fn anon_malformed_cert_is_err() {
        let good = email("alice@usg.test");
        let raw_ok = tlv(0x81, b"alice@usg.test");
        let cases: Vec<(Vec<u8>, PeerIdentityError)> = vec![
            (
                cert(
                    None,
                    vec![good.clone(), email("bob@usg.test\0.evil")],
                    vec![],
                ),
                PeerIdentityError::SanEntryInvalid,
            ),
            (
                cert(
                    None,
                    vec![good.clone()],
                    vec![CustomExtension::from_oid_content(
                        SAN_OID,
                        tlv(0x30, &raw_ok),
                    )],
                ),
                PeerIdentityError::DuplicateExtension,
            ),
            (
                {
                    let mut ext = CustomExtension::from_oid_content(
                        &[1, 3, 6, 1, 4, 1, 55555, 1],
                        vec![0x05, 0x00],
                    );
                    ext.set_criticality(true);
                    cert(None, vec![good.clone()], vec![ext])
                },
                PeerIdentityError::UnknownCriticalExtension,
            ),
            (
                cert_with_raw_san(
                    None,
                    [tlv(
                        0x30,
                        &[
                            raw_ok.clone(),
                            tlv(0xa0, &[upn_oid_der(), tlv(0x80, b"x")].concat()),
                        ]
                        .concat(),
                    )]
                    .concat(),
                ),
                PeerIdentityError::UpnMalformed,
            ),
            (
                cert_with_raw_san(None, vec![0x30, 0x00]),
                PeerIdentityError::SanMalformed,
            ),
            (
                vec![0x30, 0x03, 0x01, 0x01, 0xff],
                PeerIdentityError::CertificateUnparsable,
            ),
        ];
        for (der, err) in cases {
            assert_eq!(match_anonymous_peer_identity(&der, "usg.test"), Err(err));
            // The same verdict as the named matcher.
            assert_eq!(match_peer_identity(&der, "alice@usg.test"), Err(err));
        }
    }

    #[test]
    fn mailbox_realm_forms() {
        assert_eq!(mailbox_realm("alice@x.test"), Some("x.test"));
        // The domain is returned as sent; callers compare case-insensitively.
        assert_eq!(mailbox_realm("alice@X.Test"), Some("X.Test"));
        let too_long = format!("{}@x.test", "a".repeat(254 - "@x.test".len()));
        assert_eq!(too_long.len(), 254);
        let refused = [
            "alice",
            "@x.test",
            "anonymous@x.test",
            "ANONYMOUS@x.test",
            "a@b@x.test",
            "alice@",
            "",
            "al\nice@x.test",
            too_long.as_str(),
        ];
        for id in refused {
            assert_eq!(mailbox_realm(id), None);
        }
        // 253 octets is still a valid User-Name.
        let longest = format!("{}@x.test", "a".repeat(253 - "@x.test".len()));
        assert_eq!(mailbox_realm(&longest), Some("x.test"));
    }

    #[test]
    fn peer_id_debug_redacted() {
        let der = cert(None, vec![email("alice@usg.test")], vec![]);
        let outcome = match_anonymous_peer_identity(&der, "usg.test").unwrap();
        assert!(matches!(outcome, AnonymousPeerIdentity::Matched(_)));
        let debug = format!("{outcome:?}");
        assert!(!debug.contains('@'));
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("usg"));
    }
}
