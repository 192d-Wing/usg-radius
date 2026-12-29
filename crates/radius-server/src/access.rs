//! AWS-IAM-style ABAC authorization for the management API.
//!
//! An [`AccessPolicy`] is an ordered list of [`Statement`]s, each granting or
//! denying a set of granular `Action`s on a set of `Resource`s, optionally gated
//! by attribute-based [`ConditionEntry`]s. Evaluation follows IAM semantics:
//!
//! * a statement *applies* iff one of its action globs matches the request action
//!   AND one of its resource globs matches the request resource AND **every**
//!   condition entry matches the request [`AccessContext`]. Unlike in IAM, a
//!   condition on a key that the request lacks counts against the caller: as
//!   met in a `Deny`, as not met in an `Allow`;
//! * an explicit [`Effect::Deny`] among applicable statements wins;
//! * otherwise any applicable [`Effect::Allow`] grants access;
//! * otherwise the request is **denied by default**.
//!
//! The module is pure (no I/O, no feature gate) so it is easy to unit-test and to
//! reuse from the management API's authorization middleware. ABAC means the
//! decision is driven by *attributes* of the principal (mTLS client certificate
//! and forwarded OIDC identity) and of the request (action, resource, source IP),
//! matched by conditions — not by fixed roles.

use crate::access_rules::{self, ContextSources};
use crate::strict_json::policy_message;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// Allow or deny — the terminal effect of a [`Statement`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum Effect {
    Allow,
    Deny,
}

/// Condition operators, modeled on the AWS IAM condition operators. String
/// operators compare case-insensitively (consistent with the RADIUS policy
/// engine); `StringLike`/`StringNotLike` additionally honor `*`/`?` wildcards.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum ConditionOp {
    StringEquals,
    StringNotEquals,
    StringLike,
    StringNotLike,
    IpAddress,
    NotIpAddress,
    /// Refused by [`AccessPolicy::validate`]: no key is true or false.
    Bool,
}

/// One condition entry: `<operator>(context[key], values)`.
///
/// When the context holds multiple values for `key` (e.g. several `identity:Group`
/// memberships), the positive operators use **ForAnyValue** semantics — the entry
/// matches if *any* context value satisfies *any* listed value. The negative
/// operators (`StringNotEquals`, `StringNotLike`, `NotIpAddress`) require that *no*
/// context value matches any listed value. A key that the request lacks is
/// decided by the effect of the statement, whatever the operator: see
/// [`AccessPolicy::evaluate`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConditionEntry {
    pub operator: ConditionOp,
    pub key: String,
    pub values: Vec<String>,
}

/// Does `net` contain `ip`? An IPv4 address and its IPv4-mapped IPv6 form are the
/// same address on both sides, so `10.0.0.0/8` and `::ffff:10.0.0.0/104` are the
/// same range, and `::/0` holds every address.
fn network_contains(net: ipnetwork::IpNetwork, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    net.contains(ip)
        || match ip {
            IpAddr::V4(v4) => net.contains(IpAddr::V6(v4.to_ipv6_mapped())),
            IpAddr::V6(_) => false,
        }
}

impl ConditionEntry {
    pub(crate) fn is_negative(&self) -> bool {
        matches!(
            self.operator,
            ConditionOp::StringNotEquals | ConditionOp::StringNotLike | ConditionOp::NotIpAddress
        )
    }

    /// Does a single (context_value, expected_value) pair satisfy this operator?
    pub(crate) fn pair_matches(&self, actual: &str, expected: &str) -> bool {
        match self.operator {
            ConditionOp::StringEquals | ConditionOp::StringNotEquals => {
                actual.eq_ignore_ascii_case(expected)
            }
            ConditionOp::StringLike | ConditionOp::StringNotLike => glob_match(expected, actual),
            ConditionOp::IpAddress | ConditionOp::NotIpAddress => {
                match (
                    actual.parse::<IpAddr>(),
                    expected.parse::<ipnetwork::IpNetwork>(),
                ) {
                    (Ok(ip), Ok(net)) => network_contains(net, ip),
                    _ => false,
                }
            }
            ConditionOp::Bool => actual.eq_ignore_ascii_case(expected),
        }
    }

    /// Evaluate this condition entry against a context that has its key. An
    /// absent key is decided by [`Statement::applies`].
    pub(crate) fn matches(&self, ctx: &AccessContext) -> bool {
        let actuals = ctx.get(&self.key);
        if self.is_negative() {
            // "not" conditions: satisfied unless some context value matches a listed
            // value.
            !actuals
                .iter()
                .any(|a| self.values.iter().any(|e| self.pair_matches(a, e)))
        } else {
            // Positive (ForAnyValue): some context value matches some listed value.
            actuals
                .iter()
                .any(|a| self.values.iter().any(|e| self.pair_matches(a, e)))
        }
    }
}

/// One IAM-style statement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Statement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    pub effect: Effect,
    /// Action globs, e.g. `radius:GetPolicy`, `radius:Get*`, `radius:*`, `*`.
    pub action: Vec<String>,
    /// Resource globs, e.g. `arn:usgradius:mgmt:::policy`, `arn:usgradius:mgmt:::*`, `*`.
    pub resource: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub condition: Vec<ConditionEntry>,
}

impl Statement {
    /// Does this statement apply to `(action, resource, ctx)`?
    ///
    /// If the context lacks the key of a condition, for example because the
    /// group list was lost on the way, the condition cannot be decided. It then
    /// counts against the caller: as met in a `Deny`, as not met in an `Allow`.
    fn applies(&self, action: &str, resource: &str, ctx: &AccessContext) -> bool {
        self.action.iter().any(|a| glob_match(a, action))
            && self.resource.iter().any(|r| glob_match(r, resource))
            && self.condition.iter().all(|c| match ctx.get(&c.key) {
                [] => self.effect == Effect::Deny,
                _ => c.matches(ctx),
            })
    }

    /// ` (the request has no x, y)` for the condition keys that `ctx` lacks,
    /// or nothing. Names keys only, never values.
    fn absent_keys(&self, ctx: &AccessContext) -> String {
        let mut absent: Vec<&str> = Vec::new();
        for c in &self.condition {
            if ctx.get(&c.key).is_empty() && !absent.contains(&c.key.as_str()) {
                absent.push(&c.key);
            }
        }
        if absent.is_empty() {
            return String::new();
        }
        format!(" (the request has no {})", absent.join(", "))
    }

    /// The error text continues `statement 'x'`.
    fn validate(&self, sources: ContextSources) -> Result<(), String> {
        if self.action.is_empty() {
            return Err(" has no actions".to_string());
        }
        if self.resource.is_empty() {
            return Err(" has no resources".to_string());
        }
        self.condition
            .iter()
            .try_for_each(access_rules::check_condition)
            .and_then(|()| access_rules::check_patterns(self))
            .map_err(|e| format!(": {e}"))?;
        access_rules::check_available(self, sources).map_err(|e| format!(" {e}"))
    }
}

/// A full IAM-style access policy for the management API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AccessPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub statements: Vec<Statement>,
}

/// The outcome of evaluating an [`AccessPolicy`], including the matched statement
/// id and a human-readable reason for the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDecision {
    pub allowed: bool,
    pub matched_sid: Option<String>,
    pub reason: String,
}

impl AccessPolicy {
    /// Parse and [`validate`](Self::validate) an access policy file. Unknown
    /// keys are refused (see [`crate::strict_json`]): a misspelled
    /// `condition` would otherwise leave an `Allow` unconditional.
    ///
    /// The error text is escaped for a log or a terminal.
    pub fn from_json(json: &str, sources: ContextSources) -> Result<Self, String> {
        let policy: Self = crate::strict_json::from_str(json).map_err(|e| e.policy_text())?;
        policy.validate(sources).map_err(|e| policy_message(&e))?;
        Ok(policy)
    }

    /// Refuse a policy with a statement that cannot do what it says on a
    /// management listener with these `sources`:
    ///
    /// * no action or no resource, or one that no route of the management API
    ///   has;
    /// * a condition on an unknown key, or with an operator or a value that
    ///   can never match its key;
    /// * a condition on a key that no request carries here, if the `Deny`
    ///   would then block every caller instead of the ones it names, or the
    ///   `Allow` ("everyone but") would grant nothing. An `Allow` for named
    ///   callers and a `Deny` for everyone else are accepted.
    ///
    /// Each statement is judged alone, so a `Deny` is refused even if no
    /// `Allow` could grant what it blocks. The error names the statement by
    /// `sid`, or by position when it has none, and quotes the policy without
    /// escaping it.
    ///
    /// This is for policies of the management API. A program that evaluates
    /// keys or actions of its own calls only [`evaluate`](Self::evaluate).
    pub fn validate(&self, sources: ContextSources) -> Result<(), String> {
        for (i, s) in self.statements.iter().enumerate() {
            s.validate(sources).map_err(|e| match &s.sid {
                Some(sid) => format!("statement '{sid}'{e}"),
                None => format!("statement number {}{e}", i + 1),
            })?;
        }
        Ok(())
    }

    /// Does any statement have a condition on the forwarded identity
    /// (`identity:User`, `identity:Email`, `identity:Group`)?
    pub fn uses_forwarded_identity(&self) -> bool {
        self.statements
            .iter()
            .flat_map(|s| &s.condition)
            .any(|c| c.key.starts_with("identity:"))
    }

    /// Evaluate `(action, resource)` against the context with IAM semantics:
    /// explicit Deny wins, else any Allow grants, else default Deny.
    ///
    /// A condition on a key that the context lacks cannot be decided, so it
    /// counts as met in a `Deny` and as not met in an `Allow` (CWE-636; NIST SP
    /// 800-53 SI-17). The reason of such a `Deny` names the absent keys.
    pub fn evaluate(&self, action: &str, resource: &str, ctx: &AccessContext) -> AccessDecision {
        let mut allow_sid: Option<Option<String>> = None;
        for s in &self.statements {
            if !s.applies(action, resource, ctx) {
                continue;
            }
            match s.effect {
                Effect::Deny => {
                    // Explicit deny short-circuits everything.
                    return AccessDecision {
                        allowed: false,
                        matched_sid: s.sid.clone(),
                        reason: format!(
                            "explicit Deny by statement '{}' for {action} on {resource}{}",
                            s.sid.as_deref().unwrap_or("<unnamed>"),
                            s.absent_keys(ctx)
                        ),
                    };
                }
                Effect::Allow => {
                    // Remember the first allow but keep scanning for a later deny.
                    if allow_sid.is_none() {
                        allow_sid = Some(s.sid.clone());
                    }
                }
            }
        }
        match allow_sid {
            Some(sid) => AccessDecision {
                allowed: true,
                matched_sid: sid.clone(),
                reason: format!(
                    "allowed by statement '{}' for {action} on {resource}",
                    sid.as_deref().unwrap_or("<unnamed>")
                ),
            },
            None => AccessDecision {
                allowed: false,
                matched_sid: None,
                reason: format!("implicit Deny (no statement allows {action} on {resource})"),
            },
        }
    }
}

/// Attributes of the principal and request that conditions evaluate against.
/// Multi-valued (a key may hold several values, e.g. group memberships or cert
/// SANs), mirroring IAM's multi-valued condition keys.
#[derive(Debug, Clone, Default)]
pub struct AccessContext {
    values: HashMap<String, Vec<String>>,
}

impl AccessContext {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set a single-valued key (replaces any existing values). No-op if `value`
    /// is `None` or empty, so absent attributes simply don't appear in the context.
    pub fn set(&mut self, key: &str, value: Option<impl Into<String>>) -> &mut Self {
        if let Some(v) = value {
            let v = v.into();
            if !v.is_empty() {
                self.values.insert(key.to_string(), vec![v]);
            }
        }
        self
    }

    /// Set a multi-valued key (empty entries are dropped).
    pub fn set_multi(&mut self, key: &str, values: impl IntoIterator<Item = String>) -> &mut Self {
        let vals: Vec<String> = values.into_iter().filter(|v| !v.is_empty()).collect();
        if !vals.is_empty() {
            self.values.insert(key.to_string(), vals);
        }
        self
    }

    /// The keys that have a value, sorted.
    #[cfg(all(test, feature = "observability"))]
    pub(crate) fn keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self.values.keys().map(String::as_str).collect();
        keys.sort_unstable();
        keys
    }

    fn get(&self, key: &str) -> &[String] {
        self.values.get(key).map(|v| v.as_slice()).unwrap_or(&[])
    }
}

/// Match `text` against a glob `pattern` supporting `*` (any run, incl. empty) and
/// `?` (exactly one char). Case-insensitive, anchored at both ends. Used for both
/// action/resource matching and `StringLike` conditions. Backtracking is bounded
/// by input length (the patterns are short, operator-authored strings).
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    // Letter by letter: `str::to_lowercase` depends on what follows a letter.
    let fold = |s: &str| -> Vec<char> { s.chars().flat_map(char::to_lowercase).collect() };
    let (p, t) = (fold(pattern), fold(text));
    // Iterative wildcard matcher with O(p*t) worst case and O(1) extra space.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut star_t): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        // `*` first: the text may have a `*` in the same place.
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_t = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_rules::SOURCE_IP;

    const NEITHER: ContextSources = ContextSources {
        client_certificate: false,
        trust_forwarded_identity: false,
    };
    const CERTIFICATE: ContextSources = ContextSources {
        client_certificate: true,
        ..NEITHER
    };
    const HEADERS: ContextSources = ContextSources {
        trust_forwarded_identity: true,
        ..NEITHER
    };

    fn allow(
        sid: &str,
        actions: &[&str],
        resources: &[&str],
        cond: Vec<ConditionEntry>,
    ) -> Statement {
        Statement {
            sid: Some(sid.into()),
            effect: Effect::Allow,
            action: actions.iter().map(|s| s.to_string()).collect(),
            resource: resources.iter().map(|s| s.to_string()).collect(),
            condition: cond,
        }
    }
    fn deny(
        sid: &str,
        actions: &[&str],
        resources: &[&str],
        cond: Vec<ConditionEntry>,
    ) -> Statement {
        Statement {
            effect: Effect::Deny,
            ..allow(sid, actions, resources, cond)
        }
    }
    fn cond(op: ConditionOp, key: &str, values: &[&str]) -> ConditionEntry {
        ConditionEntry {
            operator: op,
            key: key.into(),
            values: values.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn glob_matches() {
        assert!(glob_match("*", "radius:GetPolicy"));
        assert!(glob_match("radius:*", "radius:GetPolicy"));
        assert!(glob_match("radius:Get*", "radius:GetPolicy"));
        assert!(!glob_match("radius:Get*", "radius:PutPolicy"));
        assert!(glob_match("radius:?etPolicy", "radius:GetPolicy"));
        assert!(glob_match(
            "arn:usgradius:mgmt:::*",
            "arn:usgradius:mgmt:::policy"
        ));
        assert!(!glob_match("radius:GetPolicy", "radius:GetPolicyExtra"));
    }

    /// `*` stays a wildcard where the text has a `*` too, as in the name of a
    /// wildcard certificate.
    #[test]
    fn glob_star_matches_text_with_a_star() {
        for (pattern, text) in [
            ("*", "*.example.mil"),
            ("*.mil", "*.example.mil"),
            ("contractor*", "contractor*x"),
            ("*.guest.example.mil", "*.lab.guest.example.mil"),
        ] {
            assert!(glob_match(pattern, text), "{pattern} on {text}");
            let mut ctx = AccessContext::new();
            ctx.set("tls:ClientSAN", Some(text));
            let on_san = |op| vec![cond(op, "tls:ClientSAN", &[pattern])];
            let policy = deny_among_all(on_san(ConditionOp::StringLike));
            assert!(!policy.evaluate("a", "r", &ctx).allowed, "Deny {pattern}");
            let policy = allow_alone(on_san(ConditionOp::StringNotLike));
            assert!(!policy.evaluate("a", "r", &ctx).allowed, "Allow {pattern}");
        }
    }

    /// Letters are compared one by one, so what follows a letter does not
    /// change it: a capital sigma at the end of a word has its own lower case.
    #[test]
    fn glob_folds_case_letter_by_letter() {
        assert!(glob_match("\u{39f}\u{3a3}*", "\u{39f}\u{3a3}\u{391}"));
        assert!(glob_match("*\u{3a3}", "\u{39f}\u{3a3}"));
    }

    /// The matcher agrees with its definition for every pattern and text of up
    /// to four characters.
    #[test]
    fn glob_agrees_with_the_definition() {
        fn matches(pattern: &[u8], text: &[u8]) -> bool {
            match (pattern, text) {
                ([], _) => text.is_empty(),
                ([b'*', rest @ ..], _) => (0..=text.len()).any(|n| matches(rest, &text[n..])),
                ([_, ..], []) => false,
                ([p, rest @ ..], [t, tail @ ..]) => (*p == b'?' || p == t) && matches(rest, tail),
            }
        }
        let mut words = vec![String::new()];
        let mut start = 0;
        for _ in 0..4 {
            let end = words.len();
            for i in start..end {
                words.extend(["a", "b", "*", "?"].map(|c| words[i].clone() + c));
            }
            start = end;
        }
        assert_eq!(words.len(), 341);
        for pattern in &words {
            for text in &words {
                assert_eq!(
                    glob_match(pattern, text),
                    matches(pattern.as_bytes(), text.as_bytes()),
                    "{pattern} on {text}"
                );
            }
        }
    }

    #[test]
    fn default_deny_when_no_statement_matches() {
        let p = AccessPolicy {
            version: None,
            statements: vec![allow("s", &["radius:GetPolicy"], &["*"], vec![])],
        };
        let d = p.evaluate(
            "radius:PutPolicy",
            "arn:usgradius:mgmt:::policy",
            &AccessContext::new(),
        );
        assert!(!d.allowed);
        assert!(d.reason.contains("implicit Deny"));
    }

    #[test]
    fn allow_then_explicit_deny_wins() {
        let p = AccessPolicy {
            version: None,
            statements: vec![
                allow("broad", &["radius:*"], &["*"], vec![]),
                deny(
                    "guard",
                    &["radius:PutPolicy"],
                    &["*"],
                    vec![cond(
                        ConditionOp::NotIpAddress,
                        "request:SourceIp",
                        &["10.0.0.0/8"],
                    )],
                ),
            ],
        };
        // PutPolicy from outside the admin CIDR → guard's NotIpAddress matches → Deny.
        let mut outside = AccessContext::new();
        outside.set("request:SourceIp", Some("192.0.2.5"));
        let d = p.evaluate("radius:PutPolicy", "arn:usgradius:mgmt:::policy", &outside);
        assert!(!d.allowed, "{}", d.reason);
        assert_eq!(d.matched_sid.as_deref(), Some("guard"));

        // PutPolicy from inside the CIDR → guard does not apply → broad Allow wins.
        let mut inside = AccessContext::new();
        inside.set("request:SourceIp", Some("10.1.2.3"));
        let d = p.evaluate("radius:PutPolicy", "arn:usgradius:mgmt:::policy", &inside);
        assert!(d.allowed, "{}", d.reason);
        assert_eq!(d.matched_sid.as_deref(), Some("broad"));
    }

    #[test]
    fn group_membership_for_any_value() {
        let p = AccessPolicy {
            version: None,
            statements: vec![allow(
                "ops",
                &["radius:Get*", "radius:List*"],
                &["*"],
                vec![cond(
                    ConditionOp::StringEquals,
                    "identity:Group",
                    &["operators", "policy-admins"],
                )],
            )],
        };
        let mut ctx = AccessContext::new();
        ctx.set_multi("identity:Group", ["staff".into(), "operators".into()]);
        // A user in 'operators' (one of several groups) can GetStatus.
        assert!(
            p.evaluate("radius:GetStatus", "arn:usgradius:mgmt:::status", &ctx)
                .allowed
        );
        // But not PutPolicy (action not granted).
        assert!(
            !p.evaluate("radius:PutPolicy", "arn:usgradius:mgmt:::policy", &ctx)
                .allowed
        );
        // A user with no matching group is denied.
        let mut other = AccessContext::new();
        other.set_multi("identity:Group", ["interns".into()]);
        assert!(
            !p.evaluate("radius:GetStatus", "arn:usgradius:mgmt:::status", &other)
                .allowed
        );
    }

    #[test]
    fn string_like_on_cert_cn() {
        let p = AccessPolicy {
            version: None,
            statements: vec![allow(
                "bff",
                &["radius:*"],
                &["*"],
                vec![cond(
                    ConditionOp::StringLike,
                    "tls:ClientCN",
                    &["usg-radius-bff.*"],
                )],
            )],
        };
        let mut ctx = AccessContext::new();
        ctx.set("tls:ClientCN", Some("usg-radius-bff.radius.svc"));
        assert!(
            p.evaluate("radius:GetPolicy", "arn:usgradius:mgmt:::policy", &ctx)
                .allowed
        );
        let mut other = AccessContext::new();
        other.set("tls:ClientCN", Some("attacker.example"));
        assert!(
            !p.evaluate("radius:GetPolicy", "arn:usgradius:mgmt:::policy", &other)
                .allowed
        );
    }

    /// Every key with every operator that takes it, and a value that is
    /// `actual` or, for the IP operators, a range that holds it.
    fn conditions_on_every_key() -> Vec<(ConditionEntry, String)> {
        use ConditionOp::*;
        let fingerprint = "ab".repeat(32);
        let mut found = Vec::new();
        for (key, actual, range) in [
            ("tls:ClientCN", "10.0.0.1", Some("10.0.0.0/8")),
            ("tls:ClientOU", "legacy", None),
            ("tls:ClientSAN", "10.0.0.1", Some("10.0.0.0/8")),
            ("tls:Fingerprint", fingerprint.as_str(), None),
            ("identity:User", "x", None),
            ("identity:Email", "x@example.mil", None),
            ("identity:Group", "contractors", None),
            ("request:Action", "radius:GetStatus", None),
            ("request:Resource", "arn:usgradius:mgmt:::status", None),
            ("request:Method", "GET", None),
            ("request:SourceIp", "10.0.0.1", Some("10.0.0.0/8")),
        ] {
            for op in [StringEquals, StringNotEquals, StringLike, StringNotLike] {
                found.push((cond(op, key, &[actual]), actual.to_string()));
            }
            for op in [IpAddress, NotIpAddress] {
                found.extend(range.map(|net| (cond(op, key, &[net]), actual.to_string())));
            }
        }
        let keys: std::collections::BTreeSet<_> = found.iter().map(|(c, _)| &c.key).collect();
        assert_eq!(keys.len(), access_rules::KEYS.len());
        found
    }

    fn allow_alone(condition: Vec<ConditionEntry>) -> AccessPolicy {
        AccessPolicy {
            version: None,
            statements: vec![allow("a", &["*"], &["*"], condition)],
        }
    }

    /// An `Allow` for everyone, and a `Deny` with `condition`.
    fn deny_among_all(condition: Vec<ConditionEntry>) -> AccessPolicy {
        AccessPolicy {
            version: None,
            statements: vec![
                allow("a", &["*"], &["*"], vec![]),
                deny("d", &["*"], &["*"], condition),
            ],
        }
    }

    /// Without the key an `Allow` never applies and a `Deny` does, whatever
    /// the operator.
    #[test]
    fn absent_key_counts_against_the_caller() {
        let empty = AccessContext::new();
        for (c, _) in conditions_on_every_key() {
            let what = format!("{:?} on {}", c.operator, c.key);
            let policy = allow_alone(vec![c.clone()]);
            assert!(!policy.evaluate("a", "r", &empty).allowed, "Allow {what}");
            let policy = deny_among_all(vec![c.clone()]);
            assert!(!policy.evaluate("a", "r", &empty).allowed, "Deny {what}");

            // The conditions that can be decided still decide.
            let mut known = AccessContext::new();
            known.set("other", Some("1"));
            let narrower = vec![c, cond(ConditionOp::StringEquals, "other", &["2"])];
            let policy = deny_among_all(narrower);
            assert!(policy.evaluate("a", "r", &known).allowed, "narrower {what}");
        }
    }

    /// A condition on an absent key next to one that can be decided, in both
    /// orders and for every operator, `Bool` included (an embedder may
    /// evaluate a policy that `validate` refuses).
    #[test]
    fn mixed_conditions_follow_the_effect() {
        use ConditionOp::*;
        let mut ctx = AccessContext::new();
        ctx.set("request:Method", Some("GET"));
        for absent in [
            StringEquals,
            StringNotEquals,
            StringLike,
            StringNotLike,
            IpAddress,
            NotIpAddress,
            Bool,
        ] {
            for (present, value, met) in [
                (StringEquals, "GET", true),
                (StringEquals, "PUT", false),
                (StringNotEquals, "PUT", true),
                (StringNotLike, "G*", false),
            ] {
                let unknown = cond(absent, "tls:ClientCN", &["10.0.0.1"]);
                let known = cond(present, "request:Method", &[value]);
                for conditions in [
                    vec![unknown.clone(), known.clone()],
                    vec![known, unknown.clone()],
                ] {
                    let what = format!("{absent:?} with {present:?} {value}");
                    let alone = allow_alone(conditions.clone());
                    assert!(!alone.evaluate("a", "r", &ctx).allowed, "Allow {what}");
                    let decision = deny_among_all(conditions).evaluate("a", "r", &ctx);
                    assert_eq!(decision.allowed, !met, "Deny {what}");
                    let named = decision
                        .reason
                        .ends_with("(the request has no tls:ClientCN)");
                    assert_eq!(named, met, "{}", decision.reason);
                }
            }
        }
    }

    #[test]
    fn present_key_is_decided_by_its_value() {
        for (c, actual) in conditions_on_every_key() {
            let what = format!("{:?} on {}", c.operator, c.key);
            for (value, listed) in [(actual.as_str(), true), ("192.0.2.1", false)] {
                let mut ctx = AccessContext::new();
                ctx.set(&c.key, Some(value));
                let holds = listed != c.is_negative();
                let policy = allow_alone(vec![c.clone()]);
                assert_eq!(policy.evaluate("a", "r", &ctx).allowed, holds, "{what}");
                let policy = deny_among_all(vec![c.clone()]);
                let decision = policy.evaluate("a", "r", &ctx);
                assert_eq!(decision.allowed, !holds, "{what}");
                assert!(!decision.reason.contains("has no"), "{}", decision.reason);
            }
        }
    }

    /// The reason has each absent key once, and neither a key that is there nor
    /// a value of the policy.
    #[test]
    fn deny_reason_names_the_absent_key() {
        use ConditionOp::*;
        let mut ctx = AccessContext::new();
        ctx.set("request:Method", Some("GET"));
        let policy = deny_among_all(vec![
            cond(StringEquals, "identity:Group", &["contractors"]),
            cond(StringEquals, "request:Method", &["GET"]),
            cond(StringNotEquals, "identity:Group", &["staff"]),
            cond(StringNotLike, "tls:ClientCN", &["bff*"]),
        ]);
        assert_eq!(
            policy.evaluate("a", "r", &ctx).reason,
            "explicit Deny by statement 'd' for a on r (the request has no identity:Group, \
             tls:ClientCN)"
        );
        // Nothing is added when no condition lacks its key.
        assert_eq!(
            deny_among_all(vec![]).evaluate("a", "r", &ctx).reason,
            "explicit Deny by statement 'd' for a on r"
        );
    }

    /// An IPv4 address and its IPv4-mapped form are one address, in the context
    /// and in the policy.
    #[test]
    fn ipv4_mapped_addresses_and_ranges_match_their_ipv4_form() {
        for (ip, net, expected) in [
            ("10.1.2.3", "10.0.0.0/8", true),
            ("::ffff:10.1.2.3", "10.0.0.0/8", true),
            ("10.1.2.3", "::ffff:10.0.0.0/104", true),
            ("::ffff:10.1.2.3", "::ffff:10.0.0.0/104", true),
            ("11.1.2.3", "::ffff:10.0.0.0/104", false),
            ("::ffff:11.1.2.3", "10.0.0.0/8", false),
            ("10.1.2.3", "::/0", true),
            ("10.1.2.3", "fd00::/8", false),
            ("fd00::1", "fd00::/8", true),
            ("fd00::1", "0.0.0.0/0", false),
        ] {
            let mut ctx = AccessContext::new();
            ctx.set(SOURCE_IP, Some(ip));
            let matches = |op| cond(op, SOURCE_IP, &[net]).matches(&ctx);
            assert_eq!(matches(ConditionOp::IpAddress), expected, "{ip} in {net}");
            assert_eq!(matches(ConditionOp::NotIpAddress), !expected, "{ip} {net}");
        }
    }

    #[test]
    fn example_policy_parses_and_enforces() {
        // The shipped example must always parse, validate, and behave as documented.
        let raw = include_str!("../../../examples/configs/access-policy.example.json");
        let pol = AccessPolicy::from_json(raw, CERTIFICATE).expect("example policy loads");

        // An operator can read policy.
        let mut op = AccessContext::new();
        op.set_multi("identity:Group", ["operators".into()]);
        assert!(p_allows(&pol, "radius:GetPolicy", &op));

        // A policy-admin from the internal network can PUT.
        let mut admin_internal = AccessContext::new();
        admin_internal.set_multi("identity:Group", ["policy-admins".into()]);
        admin_internal.set("request:SourceIp", Some("10.4.5.6"));
        assert!(p_allows(&pol, "radius:PutPolicy", &admin_internal));

        // A policy-admin from OUTSIDE is explicitly denied (the Deny statement wins).
        let mut admin_external = AccessContext::new();
        admin_external.set_multi("identity:Group", ["policy-admins".into()]);
        admin_external.set("request:SourceIp", Some("203.0.113.7"));
        assert!(!p_allows(&pol, "radius:PutPolicy", &admin_external));

        // The trusted BFF cert identity can read but not PUT.
        let mut bff = AccessContext::new();
        bff.set("tls:ClientCN", Some("usg-radius-bff.radius.svc"));
        assert!(p_allows(&pol, "radius:GetStatus", &bff));
        assert!(!p_allows(&pol, "radius:PutPolicy", &bff));
    }

    fn p_allows(p: &AccessPolicy, action: &str, ctx: &AccessContext) -> bool {
        let resource = if action.ends_with("Policy") {
            "arn:usgradius:mgmt:::policy"
        } else {
            "arn:usgradius:mgmt:::status"
        };
        p.evaluate(action, resource, ctx).allowed
    }

    #[test]
    fn validate_rejects_bad_cidr_and_empty() {
        let p = AccessPolicy {
            version: None,
            statements: vec![allow(
                "bad",
                &["radius:*"],
                &["*"],
                vec![cond(
                    ConditionOp::IpAddress,
                    "request:SourceIp",
                    &["not-a-cidr"],
                )],
            )],
        };
        assert!(p.validate(CERTIFICATE).is_err());

        let empty_action = AccessPolicy {
            version: None,
            statements: vec![allow("noaction", &[], &["*"], vec![])],
        };
        assert!(empty_action.validate(CERTIFICATE).is_err());
    }

    /// A `Deny` for named callers and an `Allow` for everyone else are refused
    /// when no request can carry an identity: neither could tell callers apart,
    /// as `evaluate` shows. The opposite statements are accepted.
    #[test]
    fn policies_that_need_an_identity_are_refused_without_one() {
        use ConditionOp::*;
        let any = |effect, cond| Statement {
            effect,
            ..allow("s", &["*"], &["*"], cond)
        };
        let policy = |statements| AccessPolicy {
            version: None,
            statements,
        };
        let allowed = |p: &AccessPolicy, ctx: &AccessContext| p.evaluate("a", "r", ctx).allowed;
        let anonymous = AccessContext::new();
        let mut staff = AccessContext::new();
        staff.set_multi("identity:Group", ["staff".to_string()]);
        let mut contractor = AccessContext::new();
        contractor.set_multi("identity:Group", ["contractors".to_string()]);

        for op in [StringEquals, StringLike] {
            let c = || cond(op, "identity:Group", &["contractors"]);
            let p = policy(vec![
                any(Effect::Allow, vec![]),
                any(Effect::Deny, vec![c()]),
            ]);
            assert!(allowed(&p, &staff) && !allowed(&p, &contractor));
            assert!(!allowed(&p, &anonymous));
            let err = p.validate(NEITHER).unwrap_err();
            assert!(
                err.starts_with("statement 's' has a condition on identity:Group")
                    && err.contains("Deny cannot single out"),
                "{err}"
            );

            let p = policy(vec![any(Effect::Allow, vec![c()])]);
            assert!(!allowed(&p, &anonymous));
            assert_eq!(p.validate(NEITHER), Ok(()));
        }
        for op in [StringNotEquals, StringNotLike] {
            let c = || cond(op, "identity:Group", &["contractors"]);
            let mut p = policy(vec![any(Effect::Allow, vec![c()])]);
            assert!(allowed(&p, &staff) && !allowed(&p, &contractor));
            assert!(!allowed(&p, &anonymous));
            p.statements[0].sid = None;
            let err = p.validate(NEITHER).unwrap_err();
            assert!(
                err.starts_with("statement number 1 has a condition on identity:Group")
                    && err.contains("Allow cannot leave out"),
                "{err}"
            );

            // Also limited to callers it names, so it grants nothing by design.
            for key in ["identity:User", "tls:ClientCN"] {
                let p = policy(vec![any(
                    Effect::Allow,
                    vec![c(), cond(StringEquals, key, &["x"])],
                )]);
                assert!(!allowed(&p, &anonymous));
                assert_eq!(p.validate(NEITHER), Ok(()));
            }
            // A condition on the request names no callers.
            let p = policy(vec![any(
                Effect::Allow,
                vec![c(), cond(StringEquals, "request:Method", &["GET"])],
            )]);
            assert!(p.validate(NEITHER).is_err());

            let p = policy(vec![
                any(Effect::Allow, vec![]),
                any(Effect::Deny, vec![c()]),
            ]);
            assert!(!allowed(&p, &anonymous));
            assert_eq!(p.validate(NEITHER), Ok(()));
        }
        // No identity condition: nothing to refuse.
        let p = policy(vec![
            any(Effect::Allow, vec![]),
            any(
                Effect::Deny,
                vec![cond(NotIpAddress, "request:SourceIp", &["10.0.0.0/8"])],
            ),
        ]);
        assert_eq!(p.validate(NEITHER), Ok(()));
    }

    /// A `tls:*` condition needs client certificates; trusted headers do not
    /// supply it.
    #[test]
    fn load_refuses_tls_conditions_without_client_certificates() {
        use ConditionOp::*;
        for (key, value) in [
            ("tls:ClientCN", "legacy"),
            ("tls:ClientOU", "legacy"),
            ("tls:ClientSAN", "legacy.example.mil"),
            ("tls:Fingerprint", &"ab".repeat(32)),
        ] {
            let load = |effect, op, sources| {
                let statement = Statement {
                    effect,
                    ..allow("s", &["*"], &["*"], vec![cond(op, key, &[value])])
                };
                let policy = AccessPolicy {
                    version: None,
                    statements: vec![statement],
                };
                policy.validate(sources)
            };
            for sources in [NEITHER, HEADERS] {
                for (effect, op) in [
                    (Effect::Deny, StringEquals),
                    (Effect::Deny, StringLike),
                    (Effect::Allow, StringNotEquals),
                    (Effect::Allow, StringNotLike),
                ] {
                    let err = load(effect, op, sources).unwrap_err();
                    assert!(
                        err.starts_with(&format!("statement 's' has a condition on {key},"))
                            && err.contains("(mgmt.tls.client_ca_path is not set)"),
                        "{effect:?} {op:?}: {err}"
                    );
                    assert_eq!(load(effect, op, CERTIFICATE), Ok(()));
                }
                // An `Allow` for the callers it names and a `Deny` for the rest.
                assert_eq!(load(Effect::Allow, StringEquals, sources), Ok(()));
                assert_eq!(load(Effect::Deny, StringNotEquals, sources), Ok(()));
            }
        }
    }

    /// An `Allow` that also requires a key nobody has is for named callers, and
    /// only inactive on this listener.
    #[test]
    fn allow_that_also_names_its_callers_is_accepted() {
        let policy = |key: &str| AccessPolicy {
            version: None,
            statements: vec![allow(
                "s",
                &["*"],
                &["*"],
                vec![
                    cond(ConditionOp::StringNotEquals, "tls:ClientOU", &["x"]),
                    cond(ConditionOp::StringEquals, key, &["x"]),
                ],
            )],
        };
        assert_eq!(policy("tls:ClientCN").validate(HEADERS), Ok(()));
        assert_eq!(policy("identity:User").validate(NEITHER), Ok(()));
        // With trusted headers this one applies to everyone named x.
        assert!(policy("identity:User").validate(HEADERS).is_err());
    }

    /// A misspelled `condition` would leave the `Allow` unconditional.
    #[test]
    fn from_json_refuses_a_misspelled_condition() {
        let policy = |key: &str| {
            format!(
                r#"{{"statements":[{{"effect":"Allow","action":["*"],"resource":["*"],
                    "{key}":[{{"operator":"IpAddress","key":"request:SourceIp","values":["10.0.0.0/8"]}}]}}]}}"#
            )
        };
        let parsed = AccessPolicy::from_json(&policy("condition"), CERTIFICATE).unwrap();
        assert_eq!(parsed.statements[0].condition.len(), 1);
        let err = AccessPolicy::from_json(&policy("contition"), CERTIFICATE).unwrap_err();
        assert!(
            err.starts_with("unknown keys: statements[0].contition ("),
            "{err}"
        );
        // A comment by the documented rule, so the statement has no condition.
        let parsed = AccessPolicy::from_json(&policy("_condition"), CERTIFICATE).unwrap();
        assert!(parsed.statements[0].condition.is_empty());
    }

    /// `sid` is text from the file, in the errors of both validations.
    #[test]
    fn from_json_escapes_validation_errors() {
        let policy = |action: &str| {
            format!(
                r#"{{"statements":[{{"sid":"x\n\u001b[2Jforged","effect":"Deny","action":[{action}],"resource":["*"],
                    "condition":[{{"operator":"StringEquals","key":"identity:Group","values":["x"]}}]}}]}}"#
            )
        };
        let err = AccessPolicy::from_json(&policy(""), CERTIFICATE).unwrap_err();
        assert_eq!(err, r"statement 'x\n\u{1b}[2Jforged' has no actions");
        let err = AccessPolicy::from_json(&policy(r#""*""#), NEITHER).unwrap_err();
        assert!(
            err.starts_with(r"statement 'x\n\u{1b}[2Jforged' has a condition"),
            "{err}"
        );
        assert!(!err.contains(char::is_control));
    }

    #[test]
    fn from_json_validates_for_the_given_sources() {
        let err = AccessPolicy::from_json(
            r#"{"statements":[{"effect":"Allow","action":[],"resource":["*"]}]}"#,
            CERTIFICATE,
        )
        .unwrap_err();
        assert!(err.contains("has no actions"), "{err}");

        let deny = r#"{"statements":[{"effect":"Deny","action":["*"],"resource":["*"],
            "condition":[{"operator":"StringEquals","key":"identity:Group","values":["x"]}]}]}"#;
        assert!(AccessPolicy::from_json(deny, CERTIFICATE).is_err());
        assert!(AccessPolicy::from_json(deny, HEADERS).is_ok());
        let err = AccessPolicy::from_json(deny, NEITHER).unwrap_err();
        assert!(err.contains("cannot single out"), "{err}");
    }
}
