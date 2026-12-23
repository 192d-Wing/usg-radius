//! What a statement of the management access policy can match: the condition
//! keys, the values each key can hold, and the routes of the management API.
//!
//! [`crate::access::AccessPolicy::validate`] refuses a statement that these
//! tables rule out. A condition with a value that cannot match makes a `Deny`
//! block nothing or an `Allow` apply to everyone (CWE-636; NIST SP 800-53
//! SI-10, SI-17); one on a key that no request has decides nothing.

use crate::access::{AccessContext, ConditionEntry, ConditionOp, Effect, Statement, glob_match};
use std::net::IpAddr;

/// What the management listener can tell the access policy about a caller.
/// The default, neither, refuses the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ContextSources {
    /// Client certificates are required and verified
    /// (`mgmt.tls.client_ca_path`).
    pub client_certificate: bool,
    /// `X-Auth-Request-*` headers are trusted without a client certificate
    /// (`mgmt.trust_forwarded_identity`).
    pub trust_forwarded_identity: bool,
}

impl ContextSources {
    /// Can a request have the condition key `key`?
    fn supplies(self, key: &str) -> bool {
        match key_kind(key) {
            None => false,
            Some(KeyKind::Route | KeyKind::SourceIp) => true,
            Some(KeyKind::Identity | KeyKind::Group) => {
                self.client_certificate || self.trust_forwarded_identity
            }
            Some(
                KeyKind::CertName | KeyKind::CertUnit | KeyKind::CertSan | KeyKind::Fingerprint,
            ) => self.client_certificate,
        }
    }
}

/// What the values of a condition key look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyKind {
    /// A Common Name. Some certificates have an IP address there.
    CertName,
    CertUnit,
    /// DNS names, email addresses, URIs and IP addresses.
    CertSan,
    /// 64 lowercase hex digits.
    Fingerprint,
    /// A forwarded header: visible ASCII, no spaces around it.
    Identity,
    /// As `Identity`, split at commas.
    Group,
    /// One of the values in [`ROUTES`].
    Route,
    /// An IP address in canonical text.
    SourceIp,
}

/// Context key for the caller's IP address, in canonical form: an IPv4 caller on
/// a dual-stack socket is `a.b.c.d`, not `::ffff:a.b.c.d`.
pub(crate) const SOURCE_IP: &str = "request:SourceIp";
const ACTION: &str = "request:Action";
const RESOURCE: &str = "request:Resource";
const METHOD: &str = "request:Method";

/// Every condition key the management API sets.
pub(crate) const KEYS: [(&str, KeyKind); 11] = [
    ("tls:ClientCN", KeyKind::CertName),
    ("tls:ClientOU", KeyKind::CertUnit),
    ("tls:ClientSAN", KeyKind::CertSan),
    ("tls:Fingerprint", KeyKind::Fingerprint),
    ("identity:User", KeyKind::Identity),
    ("identity:Email", KeyKind::Identity),
    ("identity:Group", KeyKind::Group),
    (ACTION, KeyKind::Route),
    (RESOURCE, KeyKind::Route),
    (METHOD, KeyKind::Route),
    (SOURCE_IP, KeyKind::SourceIp),
];

fn key_kind(key: &str) -> Option<KeyKind> {
    KEYS.iter().find(|(k, _)| *k == key).map(|(_, kind)| *kind)
}

/// A route of the management API and what it requires of the caller.
pub(crate) struct Route {
    pub method: &'static str,
    // Read only by `mgmt`, which needs the `observability` feature.
    #[cfg_attr(not(feature = "observability"), allow(dead_code))]
    pub path: &'static str,
    pub action: &'static str,
    pub resource: &'static str,
}

const fn route(
    method: &'static str,
    path: &'static str,
    action: &'static str,
    resource: &'static str,
) -> Route {
    Route {
        method,
        path,
        action,
        resource,
    }
}

const POLICY: &str = "arn:usgradius:mgmt:::policy";

/// Every route of the management API. A request for any other is refused.
#[rustfmt::skip]
pub(crate) const ROUTES: [Route; 9] = [
    route("GET", "/api/v1/status", "radius:GetStatus", "arn:usgradius:mgmt:::status"),
    route("GET", "/api/v1/clients", "radius:ListClients", "arn:usgradius:mgmt:::clients"),
    route("GET", "/api/v1/users", "radius:ListUsers", "arn:usgradius:mgmt:::users"),
    route("GET", "/api/v1/sessions", "radius:ListSessions", "arn:usgradius:mgmt:::sessions"),
    route("GET", "/api/v1/dictionary", "radius:GetDictionary", "arn:usgradius:mgmt:::dictionary"),
    route("GET", "/api/v1/policy", "radius:GetPolicy", POLICY),
    route("PUT", "/api/v1/policy", "radius:PutPolicy", POLICY),
    route("POST", "/api/v1/policy/dry-run", "radius:SimulatePolicy", POLICY),
    route("POST", "/api/v1/coa", "radius:SendCoA", "arn:usgradius:mgmt:::coa"),
];

impl Route {
    /// The value of a [`KeyKind::Route`] key for this route.
    fn value(&self, key: &str) -> &'static str {
        match key {
            ACTION => self.action,
            RESOURCE => self.resource,
            _ => self.method,
        }
    }

    fn context(&self) -> AccessContext {
        let mut ctx = AccessContext::new();
        for key in [ACTION, RESOURCE, METHOD] {
            ctx.set(key, Some(self.value(key)));
        }
        ctx
    }
}

/// `texts` without repetitions, for a message.
fn list(texts: impl Iterator<Item = &'static str>) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for text in texts {
        if !seen.contains(&text) {
            seen.push(text);
        }
    }
    seen.join(", ")
}

// --- Conditions ---

/// Refuse a condition that no request can satisfy, or fail to satisfy.
pub(crate) fn check_condition(c: &ConditionEntry) -> Result<(), String> {
    let Some(kind) = key_kind(&c.key) else {
        return Err(format!(
            "unknown condition key '{}'; keys are case-sensitive and must be one of {}",
            c.key,
            list(KEYS.iter().map(|(key, _)| *key))
        ));
    };
    if c.values.is_empty() {
        return Err(format!("condition on '{}' has no values", c.key));
    }
    check_operator(c, kind)?;
    c.values.iter().try_for_each(|v| check_value(c, kind, v))
}

fn check_operator(c: &ConditionEntry, kind: KeyKind) -> Result<(), String> {
    let strings = match c.operator {
        ConditionOp::Bool => {
            return Err(format!(
                "Bool on '{}' cannot be used: no condition key is true or false; use StringEquals",
                c.key
            ));
        }
        ConditionOp::IpAddress => "StringEquals or StringLike",
        ConditionOp::NotIpAddress => "StringNotEquals or StringNotLike",
        _ => return Ok(()),
    };
    if matches!(
        kind,
        KeyKind::SourceIp | KeyKind::CertSan | KeyKind::CertName
    ) {
        return Ok(());
    }
    Err(format!(
        "{:?} on '{}' cannot be used: the key holds no IP address; use {strings}, or the key \
         {SOURCE_IP}",
        c.operator, c.key
    ))
}

fn check_value(c: &ConditionEntry, kind: KeyKind, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!(
            "an empty value in the condition on '{}' never matches; remove it",
            c.key
        ));
    }
    if matches!(
        c.operator,
        ConditionOp::IpAddress | ConditionOp::NotIpAddress
    ) {
        return value
            .parse::<ipnetwork::IpNetwork>()
            .map(|_| ())
            .map_err(|e| format!("invalid CIDR '{value}' in condition on '{}': {e}", c.key));
    }
    match literal_wildcard(c, kind, value).or_else(|| text_problem(c, kind, value)) {
        Some(problem) => Err(format!(
            "'{value}' in the condition on '{}' {problem}",
            c.key
        )),
        None => Ok(()),
    }
}

/// `*` under an operator without wildcards. A leading `*.` is part of the
/// name in a wildcard certificate.
fn literal_wildcard(c: &ConditionEntry, kind: KeyKind, value: &str) -> Option<String> {
    let instead = match c.operator {
        ConditionOp::StringEquals => "StringLike",
        ConditionOp::StringNotEquals => "StringNotLike",
        _ => return None,
    };
    let rest = match kind {
        KeyKind::CertName | KeyKind::CertSan => value.strip_prefix("*.").unwrap_or(value),
        _ => value,
    };
    rest.contains('*').then(|| {
        format!(
            "has a '*', which {:?} compares literally; use {instead}",
            c.operator
        )
    })
}

/// Why a string operator cannot match `value` for a key of this kind.
fn text_problem(c: &ConditionEntry, kind: KeyKind, value: &str) -> Option<String> {
    let glob = matches!(
        c.operator,
        ConditionOp::StringLike | ConditionOp::StringNotLike
    ) && value.contains(['*', '?']);
    match kind {
        KeyKind::SourceIp if glob => address_pattern_problem(value),
        KeyKind::SourceIp => address_problem(value),
        KeyKind::Fingerprint => fingerprint_problem(glob, value),
        KeyKind::Identity | KeyKind::Group => identity_problem(c, kind, value),
        KeyKind::Route => route_value_problem(c, value),
        KeyKind::CertName | KeyKind::CertSan => range_problem(value),
        KeyKind::CertUnit => None,
    }
}

fn range_problem(value: &str) -> Option<String> {
    (value.contains('/') && value.parse::<ipnetwork::IpNetwork>().is_ok())
        .then(|| "never matches: it is compared as text; use IpAddress".to_string())
}

/// The caller's address is compared as Rust writes it.
fn address_problem(value: &str) -> Option<String> {
    if let Some(problem) = range_problem(value) {
        return Some(problem);
    }
    let Ok(ip) = value.parse::<IpAddr>() else {
        return Some("never matches: it is not an IP address".to_string());
    };
    let written = ip.to_canonical().to_string();
    (!written.eq_ignore_ascii_case(value)).then(|| {
        format!("never matches: the address is written '{written}'; use that form or IpAddress")
    })
}

fn address_pattern_problem(value: &str) -> Option<String> {
    let foreign = |c: char| !c.is_ascii_hexdigit() && !matches!(c, ':' | '.' | '*' | '?');
    // Only the IPv4-mapped form has both, and no caller is in that form.
    let mapped = value.contains(':') && value.contains('.')
        || value.to_ascii_lowercase().starts_with("::ffff:");
    let leading_zero = |group: &str| {
        let mut chars = group.chars();
        chars.next() == Some('0') && chars.next().is_some_and(|c| c.is_ascii_hexdigit())
    };
    (value.contains(foreign) || mapped || value.split([':', '.']).any(leading_zero)).then(|| {
        "never matches an address as the server writes it (no leading zeros, no range, IPv4 as \
         a.b.c.d); use IpAddress"
            .to_string()
    })
}

fn fingerprint_problem(glob: bool, value: &str) -> Option<String> {
    const DIGITS: usize = 64;
    let allowed = |c: char| c.is_ascii_hexdigit() || (glob && matches!(c, '*' | '?'));
    let fixed = value.chars().filter(|c| *c != '*').count();
    let fits = if value.contains('*') {
        fixed <= DIGITS
    } else {
        fixed == DIGITS
    };
    (!fits || !value.chars().all(allowed)).then(|| {
        "never matches: the value is the SHA-256 of the certificate as 64 hex digits without \
         colons"
            .to_string()
    })
}

fn identity_problem(c: &ConditionEntry, kind: KeyKind, value: &str) -> Option<String> {
    // Wildcard matching folds case beyond ASCII: U+212A matches `k`.
    let compared = match c.operator {
        ConditionOp::StringLike | ConditionOp::StringNotLike => value.to_lowercase(),
        _ => value.to_string(),
    };
    let problem = if !compared.chars().all(|c| matches!(c, ' '..='~' | '\t')) {
        "identity headers with non-ASCII or control characters are ignored"
    } else if value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']) {
        // RFC 9110 §5.5: whitespace around a field value is not part of it.
        "spaces around a header value are removed"
    } else if kind == KeyKind::Group && value.contains(',') {
        "the group list is split at commas; write each group as its own value"
    } else {
        return None;
    };
    Some(format!("never matches: {problem}"))
}

fn route_value_problem(c: &ConditionEntry, value: &str) -> Option<String> {
    let values = || ROUTES.iter().map(|r| r.value(&c.key));
    (!values().any(|actual| c.pair_matches(actual, value))).then(|| {
        format!(
            "never matches: the management API uses only {}",
            list(values())
        )
    })
}

// --- Actions and resources ---

/// Refuse an action or resource that no route has, alone or together with the
/// other patterns of the statement, and a statement that no route satisfies.
/// The text continues `statement 'x': `.
pub(crate) fn check_patterns(s: &Statement) -> Result<(), String> {
    let on_action = |r: &Route| s.action.iter().any(|a| glob_match(a, r.action));
    let on_resource = |r: &Route| s.resource.iter().any(|p| glob_match(p, r.resource));
    for a in &s.action {
        check_pattern("action", a, |r| r.action, on_resource)?;
    }
    for p in &s.resource {
        check_pattern("resource", p, |r| r.resource, on_action)?;
    }
    let applies = |r: &Route| {
        let ctx = r.context();
        let on_route = |c: &&ConditionEntry| key_kind(&c.key) == Some(KeyKind::Route);
        on_action(r)
            && on_resource(r)
            && s.condition.iter().filter(on_route).all(|c| c.matches(&ctx))
    };
    if ROUTES.iter().any(applies) {
        return Ok(());
    }
    Err("never applies: its actions, resources and request:* conditions exclude each other".into())
}

/// `field` reads the part of a route that `pattern` is for; `rest` tells
/// whether the statement covers the other part.
fn check_pattern(
    what: &str,
    pattern: &str,
    field: impl Fn(&Route) -> &'static str,
    rest: impl Fn(&Route) -> bool,
) -> Result<(), String> {
    let matching: Vec<&Route> = ROUTES
        .iter()
        .filter(|r| glob_match(pattern, field(r)))
        .collect();
    if matching.is_empty() {
        return Err(format!(
            "{what} '{pattern}' never matches: the management API has only {}",
            list(ROUTES.iter().map(field))
        ));
    }
    if matching.iter().any(|r| rest(r)) {
        return Ok(());
    }
    let pairs: Vec<String> = matching
        .iter()
        .map(|r| format!("{} on {}", r.action, r.resource))
        .collect();
    Err(format!(
        "{what} '{pattern}' never matches together with the statement's other patterns: the \
         management API has only {}",
        pairs.join(", ")
    ))
}

// --- Keys this listener never sets ---

/// Refuse a statement that cannot tell callers apart because `sources` never
/// supply a key it has a condition on. An absent key counts against the
/// caller, so a `Deny` for named callers (a positive condition) would block
/// everyone, and an `Allow` for everyone else (a negative one) would grant
/// nothing. Accepted, so that one policy serves listeners with and without
/// client certificates: an `Allow` for named callers, which is inactive here,
/// and a `Deny` for everyone else. The text continues `statement 'x' `.
pub(crate) fn check_available(s: &Statement, sources: ContextSources) -> Result<(), String> {
    let absent = |negative: bool| {
        s.condition
            .iter()
            .find(|c| c.is_negative() == negative && !sources.supplies(&c.key))
    };
    let (condition, effect) = match s.effect {
        Effect::Deny => (absent(false), "Deny cannot single out"),
        Effect::Allow if absent(false).is_some() => return Ok(()),
        Effect::Allow => (absent(true), "Allow cannot leave out"),
    };
    let Some(ConditionEntry { key, .. }) = condition else {
        return Ok(());
    };
    let (why, fix) = if key.starts_with("tls:") {
        (
            "mgmt.tls.client_ca_path is not set",
            "set mgmt.tls.client_ca_path, or change the statement",
        )
    } else {
        (
            "X-Auth-Request-* headers are ignored: mgmt.tls.client_ca_path is not set and \
             mgmt.trust_forwarded_identity is false",
            "set mgmt.tls.client_ca_path, or set mgmt.trust_forwarded_identity to true only if \
             something in front of the listener authenticates every caller, or change the \
             statement",
        )
    };
    Err(format!(
        "has a condition on {key}, but no request carries it ({why}), so its {effect} the \
         callers it names: {fix}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::AccessPolicy;
    use ConditionOp::*;

    const CERTIFICATE: ContextSources = ContextSources {
        client_certificate: true,
        trust_forwarded_identity: false,
    };
    const STRINGS: [ConditionOp; 4] = [StringEquals, StringNotEquals, StringLike, StringNotLike];
    const GLOBS: [ConditionOp; 2] = [StringLike, StringNotLike];

    fn cond(operator: ConditionOp, key: &str, value: &str) -> ConditionEntry {
        ConditionEntry {
            operator,
            key: key.into(),
            values: vec![value.into()],
        }
    }

    fn statement(effect: Effect, action: &[&str], resource: &[&str]) -> Statement {
        let owned = |texts: &[&str]| texts.iter().map(|t| t.to_string()).collect();
        Statement {
            sid: Some("s".into()),
            effect,
            action: owned(action),
            resource: owned(resource),
            condition: vec![],
        }
    }

    fn load(statement: Statement) -> Result<(), String> {
        AccessPolicy {
            version: None,
            statements: vec![statement],
        }
        .validate(CERTIFICATE)
    }

    /// The answer for a statement with this condition, the same for both
    /// effects.
    fn load_condition(operator: ConditionOp, key: &str, value: &str) -> Result<(), String> {
        let [allow, deny] = [Effect::Allow, Effect::Deny].map(|effect| {
            load(Statement {
                condition: vec![cond(operator, key, value)],
                ..statement(effect, &["*"], &["*"])
            })
        });
        assert_eq!(allow, deny);
        allow
    }

    fn assert_refused(operator: ConditionOp, key: &str, value: &str, expected: &str) {
        let err = load_condition(operator, key, value).expect_err(&format!(
            "loaded: {operator:?} on {key}, expected: {expected}"
        ));
        assert!(err.starts_with("statement 's': "), "{err}");
        assert!(err.contains(expected), "{operator:?}: {err}");
    }

    fn assert_loads(operator: ConditionOp, key: &str, value: &str) {
        assert_eq!(
            load_condition(operator, key, value),
            Ok(()),
            "{operator:?} on {key}"
        );
    }

    #[test]
    fn load_refuses_unknown_condition_keys() {
        for key in [
            "identity:group",
            "identity:Groups",
            "tls:ClientCn",
            "tls:ClientCN ",
            "request:SourceIP",
            "aws:SourceIp",
            "",
        ] {
            for operator in [
                StringEquals,
                StringNotEquals,
                StringLike,
                StringNotLike,
                IpAddress,
                NotIpAddress,
                Bool,
            ] {
                let expected = format!("unknown condition key '{key}'");
                assert_refused(operator, key, "x", &expected);
                for (known, _) in KEYS {
                    assert_refused(operator, key, "x", known);
                }
            }
        }
    }

    /// Values as the server writes them, and patterns for them, are accepted.
    #[test]
    fn load_accepts_every_key_with_a_real_value() {
        let fingerprint = "0123456789abcdef".repeat(4);
        let real = [
            ("tls:ClientCN", "Zo\u{eb} (ops), 1/2"),
            ("tls:ClientOU", "R&D"),
            ("tls:ClientSAN", "https://bff.example.mil/a?b"),
            ("tls:Fingerprint", &fingerprint),
            ("identity:User", "doe\tjohn \"x\", y"),
            ("identity:Email", "ops@example.mil"),
            ("identity:Group", "/ops/policy admins"),
            (ACTION, "radius:getpolicy"),
            (RESOURCE, POLICY),
            (METHOD, "PUT"),
            (SOURCE_IP, "fd00::1"),
        ];
        assert_eq!(real.map(|(key, _)| key), KEYS.map(|(key, _)| key));
        for (key, value) in real {
            for operator in STRINGS {
                assert_loads(operator, key, value);
            }
            for operator in GLOBS {
                // "Not any action" excludes every route.
                if operator == StringNotLike && key_kind(key) == Some(KeyKind::Route) {
                    continue;
                }
                for pattern in ["*", "?*"] {
                    assert_loads(operator, key, pattern);
                }
                assert_loads(operator, key, &format!("{}*", &value[..2]));
            }
        }
        for key in ["tls:ClientCN", "tls:ClientSAN", SOURCE_IP] {
            for value in ["10.0.0.0/8", "10.0.0.1", "::ffff:10.0.0.0/104", "::/0"] {
                assert_loads(IpAddress, key, value);
                assert_loads(NotIpAddress, key, value);
            }
        }
    }

    #[test]
    fn load_refuses_operators_that_cannot_match() {
        for (key, kind) in KEYS {
            assert_refused(Bool, key, "true", "no condition key is true or false");
            let holds_address = matches!(
                kind,
                KeyKind::CertName | KeyKind::CertSan | KeyKind::SourceIp
            );
            for operator in [IpAddress, NotIpAddress] {
                if holds_address {
                    assert_refused(operator, key, "10.0.0.0/33", "invalid CIDR '10.0.0.0/33'");
                } else {
                    let expected = format!("{operator:?} on '{key}' cannot be used");
                    assert_refused(operator, key, "10.0.0.0/8", &expected);
                }
            }
        }
    }

    /// Each refused value is checked against the address it stands for, as
    /// the server writes it.
    #[test]
    fn load_refuses_source_ip_text_that_never_matches() {
        let check = |operator, value: &str, caller: &str, expected: &str| {
            let mut ctx = AccessContext::new();
            ctx.set(SOURCE_IP, Some(caller));
            let c = cond(operator, SOURCE_IP, value);
            assert_eq!(c.matches(&ctx), c.is_negative(), "{value} matches");
            assert_refused(operator, SOURCE_IP, value, expected);
        };
        for operator in STRINGS {
            check(operator, "10.0.0.0/8", "10.1.2.3", "use IpAddress");
            check(operator, "10.0.0.1/32", "10.0.0.1", "use IpAddress");
            check(operator, "10.0.0", "10.0.0.1", "not an IP address");
            for (value, written) in [
                ("2001:0db8::1", "2001:db8::1"),
                ("2001:db8:0:0:0:0:0:1", "2001:db8::1"),
                ("::ffff:10.0.0.1", "10.0.0.1"),
                ("::FFFF:a00:1", "10.0.0.1"),
            ] {
                check(operator, value, written, &format!("written '{written}'"));
            }
            for value in ["10.0.0.1", "fd00::1", "2001:DB8::1"] {
                assert_loads(operator, SOURCE_IP, value);
            }
        }
        for operator in GLOBS {
            for (value, caller) in [
                ("2001:0db8:*", "2001:db8::1"),
                ("10.01.*", "10.1.2.3"),
                ("::FFFF:10.*", "10.0.0.1"),
                ("*:10.0.0.1", "10.0.0.1"),
                ("10.*/8", "10.1.2.3"),
                ("10.0.0.* ", "10.0.0.1"),
                ("fe80::1%*", "fe80::1"),
            ] {
                check(operator, value, caller, "as the server writes it");
            }
            for value in ["10.*", "fd00:*", "fd00::?", "2001:0:*", "*.0", "*:db8::1"] {
                assert_loads(operator, SOURCE_IP, value);
            }
        }
        for operator in [StringEquals, StringNotEquals] {
            check(operator, "10.*", "10.1.2.3", "compares literally");
        }
    }

    #[test]
    fn load_refuses_fingerprints_in_another_form() {
        let key = "tls:Fingerprint";
        let digits = "AB".repeat(32);
        let colons = ["AB"; 32].join(":");
        for operator in STRINGS {
            assert_loads(operator, key, &digits);
            for value in [
                colons.as_str(),
                &digits[..40],
                &digits[1..],
                &format!("{digits}a"),
                &format!("{}g", &digits[1..]),
            ] {
                assert_refused(operator, key, value, "64 hex digits without colons");
            }
        }
        for operator in GLOBS {
            for value in ["abcd*", "*01?f*", &format!("{digits}*"), &"?".repeat(64)] {
                assert_loads(operator, key, value);
            }
            for value in ["AB:CD*", "abcd?", &format!("{digits}?*")] {
                assert_refused(operator, key, value, "64 hex digits without colons");
            }
        }
    }

    #[test]
    fn load_refuses_identity_values_that_never_arrive() {
        for (key, _) in KEYS {
            for operator in STRINGS {
                assert_refused(operator, key, "", "an empty value");
            }
        }
        for key in ["identity:User", "identity:Email", "identity:Group"] {
            for operator in STRINGS {
                for value in ["caf\u{e9}", "a\nb", "\u{a0}ops"] {
                    assert_refused(operator, key, value, "non-ASCII or control characters");
                }
                for value in [" ops", "ops\t", " "] {
                    assert_refused(operator, key, value, "spaces around");
                }
            }
        }
        for operator in STRINGS {
            assert_refused(operator, "identity:Group", "a,b", "split at commas");
            assert_loads(operator, "identity:User", "doe, john");
        }
        // The Kelvin sign folds to `k` for the wildcard operators only.
        for operator in GLOBS {
            assert_loads(operator, "identity:Group", "\u{212a}iosk*");
        }
        assert_refused(StringEquals, "identity:Group", "\u{212a}iosk", "non-ASCII");
    }

    #[test]
    fn load_refuses_wildcards_under_string_equals() {
        for (key, _) in KEYS {
            assert_refused(StringEquals, key, "a*", "use StringLike");
            assert_refused(StringNotEquals, key, "a*", "use StringNotLike");
        }
        for key in ["tls:ClientCN", "tls:ClientSAN"] {
            assert_loads(StringEquals, key, "*.example.mil");
            assert_refused(StringEquals, key, "*.example.*", "use StringLike");
        }
        assert_refused(StringEquals, "tls:ClientOU", "*.example.mil", "StringLike");
    }

    #[test]
    fn load_refuses_an_address_range_as_certificate_text() {
        for key in ["tls:ClientCN", "tls:ClientSAN"] {
            for operator in STRINGS {
                assert_refused(operator, key, "10.0.0.0/8", "use IpAddress");
                // A name may hold an address in any form.
                for value in ["10.0.0.1", "::ffff:10.0.0.1", "2001:0db8::1"] {
                    assert_loads(operator, key, value);
                }
            }
        }
    }

    #[test]
    fn load_refuses_request_values_no_route_has() {
        for operator in STRINGS {
            assert_refused(operator, METHOD, "PATCH", "uses only GET, PUT, POST");
            assert_refused(operator, ACTION, "radius:Status", "radius:GetStatus");
            assert_refused(operator, RESOURCE, "policy", POLICY);
        }
        for operator in GLOBS {
            assert_loads(operator, METHOD, "P*");
            assert_refused(operator, ACTION, "radius:Delete*", "radius:SendCoA");
        }
    }

    #[test]
    fn load_refuses_dead_actions_and_resources() {
        let check = |action: &[&str], resource: &[&str], expected: &str| {
            for effect in [Effect::Allow, Effect::Deny] {
                let err = load(statement(effect, action, resource)).unwrap_err();
                assert!(err.starts_with("statement 's': "), "{err}");
                assert!(err.contains(expected), "{err}");
            }
        };
        for action in ["radius:GetStatuss", "GetStatus", "radius:Delete*", ""] {
            let expected = format!("action '{action}' never matches: the management API has only");
            check(&["*", action], &["*"], &expected);
        }
        for resource in ["arn:usgradius:mgmt::status", "status", ""] {
            let expected = format!("resource '{resource}' never matches: the management API has");
            check(&["*"], &["*", resource], &expected);
        }
        check(
            &["radius:GetPolicy", "radius:SendCoA"],
            &[POLICY],
            "action 'radius:SendCoA' never matches together with the statement's other patterns: \
             the management API has only radius:SendCoA on arn:usgradius:mgmt:::coa",
        );
        check(
            &["radius:SendCoA"],
            &["*", POLICY],
            "resource 'arn:usgradius:mgmt:::policy' never matches together",
        );
        for (action, resource) in [
            ("*", "*"),
            ("radius:Get*", "arn:usgradius:mgmt:::*"),
            ("RADIUS:?utPolicy", "*:policy"),
        ] {
            assert_eq!(
                load(statement(Effect::Deny, &[action], &[resource])),
                Ok(())
            );
        }
        for route in &ROUTES {
            let exact = statement(Effect::Allow, &[route.action], &[route.resource]);
            assert_eq!(load(exact), Ok(()), "{}", route.action);
        }
    }

    #[test]
    fn load_refuses_statements_that_exclude_every_route() {
        let with = |conditions: &[(ConditionOp, &str, &str)]| {
            load(Statement {
                condition: conditions
                    .iter()
                    .map(|(operator, key, value)| cond(*operator, key, value))
                    .collect(),
                ..statement(Effect::Deny, &["radius:Get*"], &["*"])
            })
        };
        for conditions in [
            &[(StringEquals, METHOD, "PUT")][..],
            &[(StringNotEquals, METHOD, "GET")],
            &[
                (StringEquals, ACTION, "radius:GetPolicy"),
                (StringEquals, RESOURCE, "arn:usgradius:mgmt:::status"),
            ],
        ] {
            let err = with(conditions).unwrap_err();
            assert!(err.starts_with("statement 's': never applies"), "{err}");
        }
        for conditions in [
            &[(StringEquals, METHOD, "GET")][..],
            // Keys that depend on the caller do not count.
            &[
                (StringNotEquals, METHOD, "PUT"),
                (StringEquals, SOURCE_IP, "10.0.0.1"),
                (StringEquals, "identity:Group", "ops"),
            ],
        ] {
            assert_eq!(with(conditions), Ok(()));
        }
    }

    #[test]
    fn errors_name_the_statement() {
        let good = || statement(Effect::Allow, &["*"], &["*"]);
        for (bad, text) in [
            (statement(Effect::Allow, &[], &["*"]), " has no actions"),
            (statement(Effect::Allow, &["*"], &[]), " has no resources"),
            (statement(Effect::Allow, &["x"], &["*"]), ": action 'x' "),
        ] {
            for (sid, name) in [(Some("s"), "'s'"), (None, "number 2")] {
                let bad = Statement {
                    sid: sid.map(str::to_string),
                    ..bad.clone()
                };
                let policy = AccessPolicy {
                    version: None,
                    statements: vec![good(), bad],
                };
                let err = policy.validate(CERTIFICATE).unwrap_err();
                assert!(err.starts_with(&format!("statement {name}{text}")), "{err}");
            }
        }
    }
}
