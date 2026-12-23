//! ISE-style authorization policy model and evaluation engine.
//!
//! A policy is an ordered list of **policy sets**; the first set whose `condition`
//! matches the request is selected, then its first matching **rule** wins and its
//! **authorization profile** (Accept/Reject + returned RADIUS attributes) becomes
//! the decision. If no set or no rule in the selected set matches, the
//! `default_profile` applies (implicit Reject otherwise).
//!
//! A condition on an attribute that the request lacks, repeats with differing
//! results or carries malformed cannot be decided. The user is then accepted
//! only if the reply is the same whatever the attribute was (RFC 2865 §2:
//! an Access-Accept is sent if all conditions are met).
//!
//! This module is pure (no I/O, no feature gate). [`crate::policy_enforce`]
//! applies it to live requests and to the management API's dry-run.

use crate::policy_enforce::{reply_attribute, reply_message};
use crate::strict_json::policy_message;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Longest reply value a validation message quotes.
const MAX_QUOTED_VALUE: usize = 64;

fn default_true() -> bool {
    true
}

/// A RADIUS attribute returned on Accept (e.g. `Tunnel-Private-Group-ID` = `42`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplyAttribute {
    pub name: String,
    pub value: String,
}

/// The terminal effect of an authorization profile.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Accept,
    Reject,
}

/// A reusable result: accept (with returned attributes) or reject.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthzProfile {
    pub id: String,
    pub name: String,
    pub effect: Effect,
    #[serde(default)]
    pub attributes: Vec<ReplyAttribute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_message: Option<String>,
}

/// Comparison operators for a single attribute condition.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Equals,
    NotEquals,
    Contains,
    StartsWith,
    EndsWith,
    MatchesRegex,
    InCidr,
}

impl Operator {
    /// The comparison with `expected`. Text and patterns ignore case. Loading a
    /// policy builds the same matcher, so one that loads can be evaluated.
    fn matcher(self, expected: &str) -> Result<Matcher, String> {
        match self {
            Operator::MatchesRegex => regex::RegexBuilder::new(expected)
                .case_insensitive(true)
                .build()
                .map(Matcher::Regex)
                .map_err(|e| e.to_string()),
            Operator::InCidr => expected
                .parse()
                .map(Matcher::Net)
                .map_err(|e: ipnetwork::IpNetworkError| e.to_string()),
            Operator::Equals
            | Operator::NotEquals
            | Operator::Contains
            | Operator::StartsWith
            | Operator::EndsWith => Ok(Matcher::Text(self, expected.to_lowercase())),
        }
    }
}

/// An [`Operator`] with its parsed operand.
enum Matcher {
    /// A text operator and the operand in lower case.
    Text(Operator, String),
    Regex(regex::Regex),
    Net(ipnetwork::IpNetwork),
}

impl Matcher {
    fn matches(&self, actual: &str) -> bool {
        match self {
            Matcher::Text(operator, expected) => {
                let actual = actual.to_lowercase();
                match operator {
                    Operator::NotEquals => actual != *expected,
                    Operator::Contains => actual.contains(expected),
                    Operator::StartsWith => actual.starts_with(expected),
                    Operator::EndsWith => actual.ends_with(expected),
                    _ => actual == *expected,
                }
            }
            Matcher::Regex(regex) => regex.is_match(actual),
            Matcher::Net(net) => actual.parse::<IpAddr>().is_ok_and(|ip| net.contains(ip)),
        }
    }
}

/// Why an attribute left a condition undecided.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// The request does not carry it.
    Missing,
    /// It is there more than once and the instances disagree.
    Repeated,
    /// An instance has a wrong length, no value, or text that is not UTF-8 or
    /// has control characters.
    Malformed,
    /// The pattern or range does not parse; [`PolicyConfig::validate`] refuses it.
    InvalidCondition,
}

impl Cause {
    fn as_str(self) -> &'static str {
        match self {
            Cause::Missing => "missing",
            Cause::Repeated => "repeated",
            Cause::Malformed => "malformed",
            Cause::InvalidCondition => "invalid condition",
        }
    }
}

/// An attribute that left a condition undecided. Never holds its value.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UndecidedAttribute {
    pub name: String,
    pub cause: Cause,
}

/// The result of a condition (Kleene's three-valued logic).
#[derive(Debug, PartialEq)]
enum Truth {
    Known(bool),
    Undecided(Vec<UndecidedAttribute>),
}

impl Truth {
    fn undecided(attribute: &str, cause: Cause) -> Truth {
        Truth::Undecided(vec![UndecidedAttribute {
            name: attribute.to_string(),
            cause,
        }])
    }
}

/// A condition tree evaluated against the request attributes.
///
/// Read through [`ConditionFields`], which refuses a field of another
/// condition type instead of dropping it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", try_from = "ConditionFields")]
pub enum Condition {
    /// Logical AND (empty = true).
    All { conditions: Vec<Condition> },
    /// Logical OR (empty = false).
    Any { conditions: Vec<Condition> },
    /// Logical NOT.
    Not { condition: Box<Condition> },
    /// Leaf: compare a request attribute.
    Attr {
        attribute: String,
        operator: Operator,
        value: String,
    },
    /// Leaf: the request carries the attribute, whatever its value. Always
    /// decidable; it guards a condition on an attribute that a NAS may omit.
    Present { attribute: String },
    /// Always matches (handy for catch-all rules / default policy set).
    Always,
}

/// The `type` values of [`Condition`].
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ConditionType {
    All,
    Any,
    Not,
    Attr,
    Present,
    Always,
}

impl ConditionType {
    fn as_str(self) -> &'static str {
        match self {
            ConditionType::All => "all",
            ConditionType::Any => "any",
            ConditionType::Not => "not",
            ConditionType::Attr => "attr",
            ConditionType::Present => "present",
            ConditionType::Always => "always",
        }
    }
}

/// The JSON form of a [`Condition`]: `type` and the fields of every type.
///
/// serde buffers the content of an internally tagged enum, which hides
/// unknown keys below it from [`crate::strict_json`], and it drops a field
/// that belongs to another variant. This flat struct does neither.
#[derive(Deserialize)]
struct ConditionFields {
    #[serde(rename = "type")]
    kind: ConditionType,
    #[serde(default, deserialize_with = "given")]
    conditions: Option<Vec<Condition>>,
    #[serde(default, deserialize_with = "given")]
    condition: Option<Box<Condition>>,
    #[serde(default, deserialize_with = "given")]
    attribute: Option<String>,
    #[serde(default, deserialize_with = "given")]
    operator: Option<Operator>,
    #[serde(default, deserialize_with = "given")]
    value: Option<String>,
}

/// A field that is there, `null` included: `null` is then a type error, not
/// an absent field.
fn given<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl TryFrom<ConditionFields> for Condition {
    type Error = String;

    fn try_from(mut fields: ConditionFields) -> Result<Self, String> {
        fn take<T>(field: &mut Option<T>, kind: &str, name: &str) -> Result<T, String> {
            field
                .take()
                .ok_or_else(|| format!("a condition of type `{kind}` needs `{name}`"))
        }

        let kind = fields.kind.as_str();
        let condition = match fields.kind {
            ConditionType::All => Condition::All {
                conditions: take(&mut fields.conditions, kind, "conditions")?,
            },
            ConditionType::Any => Condition::Any {
                conditions: take(&mut fields.conditions, kind, "conditions")?,
            },
            ConditionType::Not => Condition::Not {
                condition: take(&mut fields.condition, kind, "condition")?,
            },
            ConditionType::Attr => Condition::Attr {
                attribute: take(&mut fields.attribute, kind, "attribute")?,
                operator: take(&mut fields.operator, kind, "operator")?,
                value: take(&mut fields.value, kind, "value")?,
            },
            ConditionType::Present => Condition::Present {
                attribute: take(&mut fields.attribute, kind, "attribute")?,
            },
            ConditionType::Always => Condition::Always,
        };
        // Whatever is still set belongs to another type.
        let left_over = [
            ("conditions", fields.conditions.is_some()),
            ("condition", fields.condition.is_some()),
            ("attribute", fields.attribute.is_some()),
            ("operator", fields.operator.is_some()),
            ("value", fields.value.is_some()),
        ];
        match left_over.into_iter().find(|(_, set)| *set) {
            Some((name, _)) => Err(format!(
                "a condition of type `{kind}` does not take `{name}`"
            )),
            None => Ok(condition),
        }
    }
}

impl Condition {
    pub fn always() -> Condition {
        Condition::Always
    }

    /// Validate a condition tree: composite (`all`/`any`) conditions must be
    /// non-empty (an empty `all` is vacuously true — a silent fail-open — and an
    /// empty `any` vacuously false), every attribute must be one the server reads
    /// from a request (any other would count as missing in every request), and
    /// every `matches_regex` pattern and `in_cidr` range must parse.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Condition::All { conditions } | Condition::Any { conditions } => {
                if conditions.is_empty() {
                    return Err(
                        "an 'all'/'any' condition must have at least one sub-condition \
                         (use 'always' to match every request)"
                            .to_string(),
                    );
                }
                for c in conditions {
                    c.validate()?;
                }
                Ok(())
            }
            Condition::Not { condition } => condition.validate(),
            Condition::Attr {
                attribute,
                operator,
                value,
            } => {
                validate_attribute_name(attribute)?;
                validate_operand(attribute, *operator, value)
            }
            Condition::Present { attribute } => validate_attribute_name(attribute),
            Condition::Always => Ok(()),
        }
    }

    /// `all`, `any` and `not` give a known result only if it holds whatever the
    /// undecided parts were.
    fn evaluate(&self, ctx: &RequestContext) -> Truth {
        match self {
            Condition::All { conditions } => evaluate_group(conditions, ctx, false),
            Condition::Any { conditions } => evaluate_group(conditions, ctx, true),
            Condition::Not { condition } => match condition.evaluate(ctx) {
                Truth::Known(result) => Truth::Known(!result),
                undecided => undecided,
            },
            Condition::Always => Truth::Known(true),
            Condition::Present { attribute } => Truth::Known(!ctx.get(attribute).is_empty()),
            Condition::Attr {
                attribute,
                operator,
                value,
            } => evaluate_leaf(ctx, attribute, *operator, value),
        }
    }
}

/// `deciding` settles the group whatever the other members are: false for
/// `all`, true for `any`. An undecided member does not end the search for it.
fn evaluate_group(conditions: &[Condition], ctx: &RequestContext, deciding: bool) -> Truth {
    let mut open: Vec<UndecidedAttribute> = Vec::new();
    for condition in conditions {
        match condition.evaluate(ctx) {
            Truth::Known(result) if result == deciding => return Truth::Known(deciding),
            Truth::Known(_) => {}
            Truth::Undecided(attributes) => {
                for new in attributes {
                    let seen = |a: &UndecidedAttribute| {
                        a.cause == new.cause && a.name.eq_ignore_ascii_case(&new.name)
                    };
                    if !open.iter().any(seen) {
                        open.push(new);
                    }
                }
            }
        }
    }
    if open.is_empty() {
        Truth::Known(!deciding)
    } else {
        Truth::Undecided(open)
    }
}

fn evaluate_leaf(
    ctx: &RequestContext,
    attribute: &str,
    operator: Operator,
    expected: &str,
) -> Truth {
    let instances = ctx.get(attribute);
    if instances.is_empty() {
        // Without an EAP-Message the user did not log in by EAP. The server
        // knows that itself; the NAS did not leave anything out.
        if attribute.eq_ignore_ascii_case("EAP-Type") {
            return Truth::Known(operator == Operator::NotEquals);
        }
        return Truth::undecided(attribute, Cause::Missing);
    }
    let Ok(matcher) = operator.matcher(expected) else {
        return Truth::undecided(attribute, Cause::InvalidCondition);
    };
    let Some(values) = instances
        .iter()
        .map(Option::as_deref)
        .collect::<Option<Vec<&str>>>()
    else {
        return Truth::undecided(attribute, Cause::Malformed);
    };
    let first = matcher.matches(values[0]);
    if values[1..].iter().all(|v| matcher.matches(v) == first) {
        Truth::Known(first)
    } else {
        Truth::undecided(attribute, Cause::Repeated)
    }
}

/// Names ignore case, as in evaluation.
fn validate_attribute_name(attribute: &str) -> Result<(), String> {
    let known = |a: &DictionaryAttribute| a.name.eq_ignore_ascii_case(attribute);
    if REQUEST_ATTRIBUTES.iter().any(known) {
        return Ok(());
    }
    Err(format!(
        "unknown attribute '{attribute}' in a condition (supported: {})",
        REQUEST_ATTRIBUTES.map(|a| a.name).join(", ")
    ))
}

fn validate_operand(attribute: &str, operator: Operator, value: &str) -> Result<(), String> {
    match operator.matcher(value) {
        Ok(_) => Ok(()),
        Err(e) if operator == Operator::InCidr => Err(format!(
            "invalid CIDR '{value}' for attribute '{attribute}': {e}"
        )),
        Err(e) => Err(format!("invalid regex for attribute '{attribute}': {e}")),
    }
}

/// One authorization rule: when `condition` matches, apply `profile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub condition: Condition,
    /// id of an `AuthzProfile`.
    pub profile: String,
}

/// An ordered group of rules, gated by the set's own `condition`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicySet {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "Condition::always")]
    pub condition: Condition,
    pub rules: Vec<Rule>,
}

/// A full authorization policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PolicyConfig {
    #[serde(default)]
    pub policy_sets: Vec<PolicySet>,
    #[serde(default)]
    pub authz_profiles: Vec<AuthzProfile>,
    /// Profile id applied when no set matches, or the selected set matches no
    /// rule (else implicit Reject).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
}

/// Request attributes the engine evaluates against (e.g. `User-Name`,
/// `NAS-IP-Address`, `NAS-Port-Type`, `Calling-Station-Id`, `EAP-Type`, ...),
/// with every instance of each. A condition may use only the attributes that
/// [`dictionary`] lists.
///
/// In JSON an attribute is a string, or a list of strings if it is repeated.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RequestContext {
    /// By name in ASCII lower case; an instance that is there but cannot be
    /// read is `None`.
    #[serde(default, deserialize_with = "instances")]
    attributes: BTreeMap<String, Vec<Option<String>>>,
}

impl RequestContext {
    /// Add one instance of an attribute; `None` if its value cannot be read.
    /// An empty value and one with control characters count as unreadable: no
    /// comparison would mean what the policy's author meant.
    pub fn add(&mut self, name: &str, value: Option<&str>) {
        // RFC 2865 §5: a text attribute without a value MUST NOT be sent.
        let value = value
            .filter(|v| !v.is_empty() && !v.contains(char::is_control))
            .map(str::to_string);
        self.attributes
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value);
    }

    /// Every instance of an attribute; empty if it is missing.
    pub(crate) fn get(&self, name: &str) -> &[Option<String>] {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    pub(crate) fn names(&self) -> Vec<&str> {
        self.attributes.keys().map(String::as_str).collect()
    }
}

/// Names that differ only in case are one attribute.
fn instances<'de, D>(deserializer: D) -> Result<BTreeMap<String, Vec<Option<String>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }

    let mut ctx = RequestContext::default();
    for (name, values) in BTreeMap::<String, OneOrMany>::deserialize(deserializer)? {
        let values = match values {
            OneOrMany::One(value) => vec![value],
            OneOrMany::Many(values) => values,
        };
        for value in &values {
            ctx.add(&name, Some(value));
        }
    }
    Ok(ctx.attributes)
}

/// A condition that could not be decided. Names only, never a value.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Undecided {
    pub policy_set: String,
    /// `None`: the policy set's own condition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub attributes: Vec<UndecidedAttribute>,
}

/// Most entries [`describe`] lists; the rest are only counted.
const MAX_DESCRIBED: usize = 5;

fn describe(undecided: &[Undecided]) -> String {
    let entry = |u: &Undecided| {
        let rule = u.rule.as_ref().map(|r| format!(" rule '{r}'"));
        let attributes: Vec<String> = u
            .attributes
            .iter()
            .map(|a| format!("{} {}", a.name, a.cause.as_str()))
            .collect();
        format!(
            "set '{}'{} ({})",
            u.policy_set,
            rule.unwrap_or_default(),
            attributes.join(", ")
        )
    };
    let mut words: Vec<String> = undecided.iter().take(MAX_DESCRIBED).map(entry).collect();
    if undecided.len() > MAX_DESCRIBED {
        words.push(format!("and {} more", undecided.len() - MAX_DESCRIBED));
    }
    words.join(", ")
}

/// The outcome of evaluating a policy against a request.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Decision {
    pub effect: Effect,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_set: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default)]
    pub attributes: Vec<ReplyAttribute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_message: Option<String>,
    /// Human-readable trace of why this decision was reached.
    pub reason: String,
    /// The conditions that could not be decided, if the request was rejected.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub undecided: Vec<Undecided>,
}

/// What a walk through the policy could not decide.
#[derive(Default)]
struct Open {
    undecided: Vec<Undecided>,
    /// The Accepts that would apply if an undecided condition were true.
    accepts: Vec<Decision>,
}

impl Open {
    fn add(&mut self, set: &PolicySet, rule: Option<&Rule>, attributes: Vec<UndecidedAttribute>) {
        self.undecided.push(Undecided {
            policy_set: set.name.clone(),
            rule: rule.map(|r| r.name.clone()),
            attributes,
        });
    }

    /// The decision, given where the walk ended.
    fn conclude(self, mut decision: Decision) -> Decision {
        if self.undecided.is_empty() {
            return decision;
        }
        let words = describe(&self.undecided);
        if decision.effect == Effect::Reject {
            decision.reason += &format!("; could not be decided: {words}");
        } else if self.accepts.iter().all(|a| a.same_reply(&decision)) {
            return decision;
        } else {
            // RFC 2865 §2, §4.3: not every condition is known to be met.
            decision = Decision::reject(format!(
                "the reply depends on conditions that could not be decided: {words}"
            ));
        }
        decision.undecided = self.undecided;
        decision
    }
}

impl PolicyConfig {
    fn profile(&self, id: &str) -> Option<&AuthzProfile> {
        self.authz_profiles.iter().find(|p| p.id == id)
    }

    /// Parse and [`validate`](Self::validate) a policy file. Unknown keys are
    /// refused; see [`crate::strict_json`]. The error text is escaped for a
    /// log or a terminal.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let policy: Self = crate::strict_json::from_str(json).map_err(|e| e.policy_text())?;
        policy.validate().map_err(|e| policy_message(&e))?;
        Ok(policy)
    }

    /// Whether the policy decides about logins. Without a policy set and a
    /// default profile it does not, and every authenticated user is accepted.
    pub fn is_applied(&self) -> bool {
        !self.policy_sets.is_empty() || self.default_profile.is_some()
    }

    /// The warning for a policy that looks configured but is not applied.
    pub fn warning(&self) -> Option<&'static str> {
        (!self.is_applied() && !self.authz_profiles.is_empty()).then_some(
            "the authorization policy has profiles but neither a policy set nor a \
             default_profile, so it is not applied: every authenticated user is accepted",
        )
    }

    /// Validate the policy: every rule (and the optional default) must
    /// reference an existing authorization profile, ids must be unique, every
    /// condition must be usable and every reply value must encode.
    pub fn validate(&self) -> Result<(), String> {
        let mut profile_ids = std::collections::HashSet::new();
        for p in &self.authz_profiles {
            if !profile_ids.insert(p.id.as_str()) {
                return Err(format!("duplicate authorization profile id '{}'", p.id));
            }
            // An Accept whose attributes cannot all be sent becomes a reject
            // (`policy_enforce::enforce`), so say so when the policy is saved.
            for a in &p.attributes {
                if !KNOWN_REPLY_ATTRIBUTES.contains(&a.name.as_str()) {
                    return Err(format!(
                        "profile '{}' returns unsupported attribute '{}' (supported: {})",
                        p.id,
                        a.name,
                        KNOWN_REPLY_ATTRIBUTES.join(", ")
                    ));
                }
                reply_attribute(a).map_err(|expected| {
                    // A long value would only hide the message.
                    let value = if a.value.len() <= MAX_QUOTED_VALUE {
                        format!(" = '{}'", a.value)
                    } else {
                        String::new()
                    };
                    format!(
                        "profile '{}': attribute '{}'{value} is not {expected}",
                        p.id, a.name
                    )
                })?;
            }
            if let Some(text) = &p.reply_message {
                reply_message(text).map_err(|expected| {
                    format!("profile '{}': reply_message is not {expected}", p.id)
                })?;
            }
        }
        if let Some(def) = &self.default_profile
            && !profile_ids.contains(def.as_str())
        {
            return Err(format!("default_profile '{def}' is not a defined profile"));
        }
        let mut set_ids = std::collections::HashSet::new();
        for set in &self.policy_sets {
            if !set_ids.insert(set.id.as_str()) {
                return Err(format!("duplicate policy set id '{}'", set.id));
            }
            set.condition
                .validate()
                .map_err(|e| format!("policy set '{}': {e}", set.id))?;
            let mut rule_ids = std::collections::HashSet::new();
            for rule in &set.rules {
                if !rule_ids.insert(rule.id.as_str()) {
                    return Err(format!(
                        "duplicate rule id '{}' in set '{}'",
                        rule.id, set.id
                    ));
                }
                rule.condition
                    .validate()
                    .map_err(|e| format!("rule '{}' in set '{}': {e}", rule.id, set.id))?;
                if !profile_ids.contains(rule.profile.as_str()) {
                    return Err(format!(
                        "rule '{}' in set '{}' references unknown profile '{}'",
                        rule.id, set.id, rule.profile
                    ));
                }
            }
        }
        Ok(())
    }

    fn decision_from(&self, profile_id: &str, set: Option<&str>, rule: Option<&str>) -> Decision {
        match self.profile(profile_id) {
            Some(p) => Decision {
                effect: p.effect,
                policy_set: set.map(str::to_string),
                rule: rule.map(str::to_string),
                profile: Some(p.id.clone()),
                // An Access-Reject carries none of them.
                attributes: match p.effect {
                    Effect::Accept => p.attributes.clone(),
                    Effect::Reject => Vec::new(),
                },
                reply_message: p.reply_message.clone(),
                reason: match (set, rule) {
                    (Some(s), Some(r)) => format!("set '{s}' rule '{r}' -> profile '{}'", p.name),
                    _ => format!("default profile '{}'", p.name),
                },
                undecided: Vec::new(),
            },
            None => Decision::reject(format!("profile '{profile_id}' not found")),
        }
    }

    fn default_decision(&self, otherwise: String) -> Decision {
        match &self.default_profile {
            Some(id) => self.decision_from(id, None, None),
            None => Decision::reject(otherwise),
        }
    }

    /// Evaluate this policy against a request context.
    ///
    /// An Accept means that every value the undecided attributes could have
    /// had gives the same reply.
    pub fn evaluate(&self, ctx: &RequestContext) -> Decision {
        if !self.is_applied() {
            return Decision {
                effect: Effect::Accept,
                ..Decision::reject(
                    "policy not applied: no policy sets and no default profile".to_string(),
                )
            };
        }
        let mut open = Open::default();
        for set in self.policy_sets.iter().filter(|s| s.enabled) {
            let selected = match set.condition.evaluate(ctx) {
                Truth::Known(false) => continue,
                Truth::Known(true) => true,
                Truth::Undecided(attributes) => {
                    open.add(set, None, attributes);
                    false
                }
            };
            let decision = self.evaluate_rules(set, ctx, &mut open);
            if selected || decision.effect == Effect::Reject {
                return open.conclude(decision);
            }
            open.accepts.push(decision);
        }
        open.conclude(self.default_decision("no policy set matched".to_string()))
    }

    /// The decision of a set that is selected: its first matching rule, else
    /// the default. An undecided reject rule counts as matching.
    fn evaluate_rules(&self, set: &PolicySet, ctx: &RequestContext, open: &mut Open) -> Decision {
        for rule in set.rules.iter().filter(|r| r.enabled) {
            let truth = rule.condition.evaluate(ctx);
            if truth == Truth::Known(false) {
                continue;
            }
            let decision = self.decision_from(&rule.profile, Some(&set.name), Some(&rule.name));
            if let Truth::Undecided(attributes) = truth {
                open.add(set, Some(rule), attributes);
                if decision.effect == Effect::Accept {
                    open.accepts.push(decision);
                    continue;
                }
            }
            return decision;
        }
        self.default_decision(format!("set '{}' matched no rule", set.name))
    }
}

impl Decision {
    pub(crate) fn reject(reason: String) -> Decision {
        Decision {
            effect: Effect::Reject,
            policy_set: None,
            rule: None,
            profile: None,
            attributes: Vec::new(),
            reply_message: None,
            reason,
            undecided: Vec::new(),
        }
    }

    fn same_reply(&self, other: &Decision) -> bool {
        self.attributes == other.attributes && self.reply_message == other.reply_message
    }
}

/// A dictionary entry describing an attribute available for conditions (drives the
/// UI's Condition Studio).
#[derive(Debug, Clone, Serialize)]
pub struct DictionaryAttribute {
    pub name: &'static str,
    pub label: &'static str,
    pub description: &'static str,
}

/// Authorization-profile attributes the server knows how to put on the wire.
/// Kept in sync with `policy_enforce::reply_attribute`; `validate()` rejects any
/// profile attribute outside this set.
pub const KNOWN_REPLY_ATTRIBUTES: &[&str] = &[
    "Filter-Id",
    "Reply-Message",
    "Class",
    "Session-Timeout",
    "Idle-Timeout",
    "Termination-Action",
    "Tunnel-Type",
    "Tunnel-Medium-Type",
    "Tunnel-Private-Group-ID",
];

/// What the UI offers when authoring policy: condition attributes + operators, and
/// the reply attributes a profile may return.
#[derive(Debug, Clone, Serialize)]
pub struct Dictionary {
    pub attributes: Vec<DictionaryAttribute>,
    pub operators: Vec<&'static str>,
    pub reply_attributes: Vec<&'static str>,
}

const fn attr(
    name: &'static str,
    label: &'static str,
    description: &'static str,
) -> DictionaryAttribute {
    DictionaryAttribute {
        name,
        label,
        description,
    }
}

/// The attributes that `policy_enforce::request_context` reads from a request.
/// Any other name would count as missing in every request.
const REQUEST_ATTRIBUTES: [DictionaryAttribute; 11] = [
    attr("User-Name", "User name", "RADIUS User-Name"),
    attr(
        "NAS-IP-Address",
        "NAS IP",
        "Network Access Server source IP",
    ),
    attr("NAS-IPv6-Address", "NAS IPv6", "RADIUS NAS-IPv6-Address"),
    attr("NAS-Identifier", "NAS identifier", "RADIUS NAS-Identifier"),
    attr(
        "NAS-Port-Type",
        "NAS port type",
        "e.g. Ethernet, Wireless-802.11",
    ),
    attr(
        "Called-Station-Id",
        "Called-Station-Id",
        "Often the NAS MAC/SSID",
    ),
    attr("Calling-Station-Id", "Calling-Station-Id", "Client MAC"),
    attr("Service-Type", "Service-Type", "e.g. Framed, Login"),
    attr("Framed-Protocol", "Framed-Protocol", "e.g. PPP"),
    attr("EAP-Type", "EAP type", "e.g. EAP-TLS, PEAP, EAP-TEAP"),
    attr("Filter-Id", "Filter-Id", "RADIUS Filter-Id"),
];

/// Build the policy dictionary: the condition attributes that
/// [`Condition::validate`] accepts, the operators and the reply attributes.
pub fn dictionary() -> Dictionary {
    Dictionary {
        attributes: REQUEST_ATTRIBUTES.to_vec(),
        operators: vec![
            "equals",
            "not_equals",
            "contains",
            "starts_with",
            "ends_with",
            "matches_regex",
            "in_cidr",
        ],
        reply_attributes: KNOWN_REPLY_ATTRIBUTES.to_vec(),
    }
}

/// Test fixture: a policy whose one rule `User-Name == value` selects a
/// profile with `effect` that adds `Class = policy-matched`; every other
/// request falls through to an Accept profile without attributes.
#[cfg(test)]
pub(crate) fn user_name_equals_policy(value: &str, effect: Effect) -> PolicyConfig {
    PolicyConfig {
        policy_sets: vec![PolicySet {
            id: "set".into(),
            name: "set".into(),
            enabled: true,
            condition: Condition::Always,
            rules: vec![Rule {
                id: "rule".into(),
                name: "rule".into(),
                enabled: true,
                condition: Condition::Attr {
                    attribute: "User-Name".into(),
                    operator: Operator::Equals,
                    value: value.to_string(),
                },
                profile: "matched".into(),
            }],
        }],
        authz_profiles: vec![
            AuthzProfile {
                id: "matched".into(),
                name: "matched".into(),
                effect,
                attributes: vec![ReplyAttribute {
                    name: "Class".into(),
                    value: "policy-matched".into(),
                }],
                reply_message: None,
            },
            AuthzProfile {
                id: "fallback".into(),
                name: "fallback".into(),
                effect: Effect::Accept,
                attributes: Vec::new(),
                reply_message: None,
            },
        ],
        default_profile: Some("fallback".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(pairs: &[(&str, &str)]) -> RequestContext {
        let mut ctx = RequestContext::default();
        for (name, value) in pairs {
            ctx.add(name, Some(value));
        }
        ctx
    }

    fn leaf(attribute: &str, operator: Operator, value: &str) -> Condition {
        Condition::Attr {
            attribute: attribute.into(),
            operator,
            value: value.into(),
        }
    }

    fn equals(attribute: &str, value: &str) -> Condition {
        leaf(attribute, Operator::Equals, value)
    }

    fn present(attribute: &str) -> Condition {
        Condition::Present {
            attribute: attribute.into(),
        }
    }

    fn not(condition: Condition) -> Condition {
        Condition::Not {
            condition: Box::new(condition),
        }
    }

    fn all(conditions: Vec<Condition>) -> Condition {
        Condition::All { conditions }
    }

    fn any(conditions: Vec<Condition>) -> Condition {
        Condition::Any { conditions }
    }

    const TRUE: Truth = Truth::Known(true);
    const FALSE: Truth = Truth::Known(false);

    fn accept(id: &str) -> AuthzProfile {
        AuthzProfile {
            id: id.to_string(),
            name: id.to_string(),
            effect: Effect::Accept,
            attributes: vec![ReplyAttribute {
                name: "Tunnel-Private-Group-ID".into(),
                value: "42".into(),
            }],
            reply_message: None,
        }
    }

    #[test]
    fn operators_compare() {
        for (operator, actual, expected, result) in [
            (Operator::Equals, "Wireless-802.11", "wireless-802.11", true),
            (Operator::Equals, "a", "b", false),
            (Operator::NotEquals, "A", "a", false),
            (Operator::NotEquals, "a", "b", true),
            (Operator::Contains, "xAbx", "aB", true),
            (Operator::Contains, "ba", "ab", false),
            (Operator::StartsWith, "ABc", "ab", true),
            (Operator::StartsWith, "cab", "ab", false),
            (Operator::EndsWith, "cAB", "ab", true),
            (Operator::EndsWith, "abc", "ab", false),
            (Operator::MatchesRegex, "staff01", "^STAFF[0-9]+$", true),
            (Operator::MatchesRegex, "guest01", "^STAFF[0-9]+$", false),
            (Operator::InCidr, "10.0.1.5", "10.0.0.0/8", true),
            (Operator::InCidr, "192.168.1.5", "10.0.0.0/8", false),
            (Operator::InCidr, "not an address", "10.0.0.0/8", false),
        ] {
            assert_eq!(
                leaf("User-Name", operator, expected).evaluate(&ctx(&[("User-Name", actual)])),
                Truth::Known(result),
                "{actual} {operator:?} {expected}"
            );
        }
    }

    /// Every operator over the ways an attribute can arrive. `yes` meets the
    /// condition and `no` does not.
    #[test]
    fn leaf_reads_every_instance() {
        for (operator, expected, yes, no) in [
            (Operator::Equals, "a", "a", "b"),
            (Operator::NotEquals, "a", "b", "a"),
            (Operator::Contains, "a", "xax", "b"),
            (Operator::StartsWith, "a", "ax", "xa"),
            (Operator::EndsWith, "a", "xa", "ax"),
            (Operator::MatchesRegex, "^a", "ax", "xa"),
            (Operator::InCidr, "10.0.0.0/8", "10.0.0.1", "192.0.2.1"),
        ] {
            let name = "Called-Station-Id";
            let check = |instances: &[Option<&str>], result: Truth| {
                let mut ctx = RequestContext::default();
                for value in instances {
                    ctx.add(name, *value);
                }
                assert_eq!(
                    leaf(name, operator, expected).evaluate(&ctx),
                    result,
                    "{operator:?} {instances:?}"
                );
            };
            let undecided = |cause| Truth::undecided(name, cause);
            check(&[], undecided(Cause::Missing));
            check(&[Some(yes)], TRUE);
            check(&[Some(no)], FALSE);
            check(&[Some(yes), Some(yes)], TRUE);
            check(&[Some(no), Some(no), Some(no)], FALSE);
            check(&[Some(yes), Some(no)], undecided(Cause::Repeated));
            check(&[Some(no), Some(no), Some(yes)], undecided(Cause::Repeated));
            check(&[None], undecided(Cause::Malformed));
            check(&[Some("")], undecided(Cause::Malformed));
            check(&[Some(yes), None], undecided(Cause::Malformed));
            check(&[None, Some(no)], undecided(Cause::Malformed));
        }
    }

    /// A login without EAP has no EAP type: a known fact, not a gap.
    #[test]
    fn missing_eap_type_is_known() {
        for operator in [Operator::Equals, Operator::NotEquals, Operator::Contains] {
            assert_eq!(
                leaf("eap-type", operator, "EAP-TLS").evaluate(&ctx(&[])),
                Truth::Known(operator == Operator::NotEquals)
            );
        }
        let mut unreadable = RequestContext::default();
        unreadable.add("EAP-Type", None);
        assert_eq!(
            equals("EAP-Type", "EAP-TLS").evaluate(&unreadable),
            Truth::undecided("EAP-Type", Cause::Malformed)
        );
    }

    /// Only a policy that was never validated gets here.
    #[test]
    fn unparsable_operand_is_undecided() {
        for (operator, value) in [
            (Operator::MatchesRegex, "(staff"),
            (Operator::InCidr, "internal"),
        ] {
            assert_eq!(
                leaf("User-Name", operator, value).evaluate(&ctx(&[("User-Name", "10.0.0.1")])),
                Truth::undecided("User-Name", Cause::InvalidCondition)
            );
        }
    }

    #[test]
    fn present_is_always_known() {
        let condition = present("nas-port-type");
        assert_eq!(condition.evaluate(&ctx(&[])), FALSE);
        assert_eq!(
            condition.evaluate(&ctx(&[
                ("NAS-Port-Type", "Async"),
                ("NAS-Port-Type", "Sync")
            ])),
            TRUE
        );
        let mut malformed = RequestContext::default();
        malformed.add("NAS-Port-Type", None);
        assert_eq!(condition.evaluate(&malformed), TRUE);
    }

    /// The Kleene tables. The deciding member comes last too, so an undecided
    /// one before it must not end the evaluation.
    #[test]
    fn groups_decide_when_the_undecided_part_cannot_matter() {
        let ctx = ctx(&[("User-Name", "a")]);
        let yes = || Condition::Always;
        let no = || not(Condition::Always);
        let open = || equals("NAS-Identifier", "x");
        let undecided = || Truth::undecided("NAS-Identifier", Cause::Missing);
        for (left, right, and, or) in [
            (yes(), yes(), TRUE, TRUE),
            (yes(), no(), FALSE, TRUE),
            (no(), no(), FALSE, FALSE),
            (open(), yes(), undecided(), TRUE),
            (open(), no(), FALSE, undecided()),
            (open(), open(), undecided(), undecided()),
        ] {
            for pair in [vec![left.clone(), right.clone()], vec![right, left]] {
                assert_eq!(all(pair.clone()).evaluate(&ctx), and, "all {pair:?}");
                assert_eq!(any(pair.clone()).evaluate(&ctx), or, "any {pair:?}");
            }
        }
        assert_eq!(not(yes()).evaluate(&ctx), FALSE);
        assert_eq!(not(no()).evaluate(&ctx), TRUE);
        assert_eq!(not(open()).evaluate(&ctx), undecided());

        let Truth::Undecided(attributes) = all(vec![
            open(),
            equals("nas-identifier", "y"),
            equals("Filter-Id", "x"),
        ])
        .evaluate(&ctx) else {
            panic!("decided");
        };
        let names: Vec<&str> = attributes.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["NAS-Identifier", "Filter-Id"]);
    }

    #[test]
    fn and_or_not_combine() {
        let c = ctx(&[("User-Name", "alice"), ("NAS-Port-Type", "Wireless-802.11")]);
        let cond = Condition::All {
            conditions: vec![
                Condition::Attr {
                    attribute: "User-Name".into(),
                    operator: Operator::Equals,
                    value: "alice".into(),
                },
                Condition::Any {
                    conditions: vec![
                        Condition::Attr {
                            attribute: "NAS-Port-Type".into(),
                            operator: Operator::Equals,
                            value: "Ethernet".into(),
                        },
                        Condition::Attr {
                            attribute: "NAS-Port-Type".into(),
                            operator: Operator::Contains,
                            value: "wireless".into(),
                        },
                    ],
                },
            ],
        };
        assert_eq!(cond.evaluate(&c), TRUE);
    }

    #[test]
    fn evaluate_first_matching_set_then_rule() {
        let policy = PolicyConfig {
            authz_profiles: vec![
                accept("vlan-staff"),
                AuthzProfile {
                    id: "deny".into(),
                    name: "deny".into(),
                    effect: Effect::Reject,
                    attributes: vec![],
                    reply_message: Some("nope".into()),
                },
            ],
            default_profile: Some("deny".into()),
            policy_sets: vec![PolicySet {
                id: "wifi".into(),
                name: "Wireless".into(),
                enabled: true,
                condition: Condition::Attr {
                    attribute: "NAS-Port-Type".into(),
                    operator: Operator::Contains,
                    value: "wireless".into(),
                },
                rules: vec![Rule {
                    id: "staff".into(),
                    name: "Staff -> VLAN".into(),
                    enabled: true,
                    condition: Condition::Attr {
                        attribute: "NAS-Identifier".into(),
                        operator: Operator::Equals,
                        value: "staff".into(),
                    },
                    profile: "vlan-staff".into(),
                }],
            }],
        };

        let d = policy.evaluate(&ctx(&[
            ("NAS-Port-Type", "Wireless-802.11"),
            ("NAS-Identifier", "staff"),
        ]));
        assert_eq!(d.effect, Effect::Accept);
        assert_eq!(d.profile.as_deref(), Some("vlan-staff"));
        assert_eq!(d.attributes.len(), 1);

        // Set matches but rule doesn't -> default profile (reject).
        let d2 = policy.evaluate(&ctx(&[
            ("NAS-Port-Type", "Wireless-802.11"),
            ("NAS-Identifier", "guest"),
        ]));
        assert_eq!(d2.effect, Effect::Reject);

        // No set matches -> default profile (reject).
        let d3 = policy.evaluate(&ctx(&[("NAS-Port-Type", "Ethernet")]));
        assert_eq!(d3.effect, Effect::Reject);
    }

    #[test]
    fn validate_rejects_empty_composite_condition() {
        let policy = PolicyConfig {
            authz_profiles: vec![accept("p")],
            default_profile: None,
            policy_sets: vec![PolicySet {
                id: "s".into(),
                name: "s".into(),
                enabled: true,
                condition: Condition::All { conditions: vec![] },
                rules: vec![],
            }],
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn validate_rejects_invalid_regex() {
        let policy = PolicyConfig {
            authz_profiles: vec![accept("p")],
            default_profile: None,
            policy_sets: vec![PolicySet {
                id: "s".into(),
                name: "s".into(),
                enabled: true,
                condition: Condition::Always,
                rules: vec![Rule {
                    id: "r".into(),
                    name: "r".into(),
                    enabled: true,
                    condition: Condition::Attr {
                        attribute: "User-Name".into(),
                        operator: Operator::MatchesRegex,
                        value: "(staff".into(),
                    },
                    profile: "p".into(),
                }],
            }],
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn validate_accepts_well_formed_policy() {
        let policy = PolicyConfig {
            authz_profiles: vec![accept("p")],
            default_profile: Some("p".into()),
            policy_sets: vec![PolicySet {
                id: "s".into(),
                name: "s".into(),
                enabled: true,
                condition: Condition::Always,
                rules: vec![Rule {
                    id: "r".into(),
                    name: "r".into(),
                    enabled: true,
                    condition: Condition::All {
                        conditions: vec![Condition::Attr {
                            attribute: "NAS-Identifier".into(),
                            operator: Operator::Equals,
                            value: "staff".into(),
                        }],
                    },
                    profile: "p".into(),
                }],
            }],
        };
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn validate_rejects_unknown_reply_attribute() {
        let policy = PolicyConfig {
            authz_profiles: vec![AuthzProfile {
                id: "p".into(),
                name: "p".into(),
                effect: Effect::Accept,
                attributes: vec![ReplyAttribute {
                    name: "Made-Up-Attr".into(),
                    value: "x".into(),
                }],
                reply_message: None,
            }],
            default_profile: None,
            policy_sets: vec![],
        };
        let err = policy.validate().unwrap_err();
        assert!(err.contains("Made-Up-Attr"), "unexpected error: {err}");
    }

    #[test]
    fn matches_nested_group_with_not() {
        // ALL[ EAP-Type == EAP-TLS, NOT( ANY[ NAS-Port-Type == Async ] ) ] — the
        // shape the recursive UI editor now produces (nested group under a NOT).
        let cond = Condition::All {
            conditions: vec![
                Condition::Attr {
                    attribute: "EAP-Type".into(),
                    operator: Operator::Equals,
                    value: "EAP-TLS".into(),
                },
                Condition::Not {
                    condition: Box::new(Condition::Any {
                        conditions: vec![Condition::Attr {
                            attribute: "NAS-Port-Type".into(),
                            operator: Operator::Equals,
                            value: "Async".into(),
                        }],
                    }),
                },
            ],
        };
        // EAP-TLS over Ethernet → inner ANY is false, NOT(false)=true, ALL=true.
        let result = |eap: &str, port: &str| {
            cond.evaluate(&ctx(&[("EAP-Type", eap), ("NAS-Port-Type", port)]))
        };
        assert_eq!(result("EAP-TLS", "Ethernet"), TRUE);
        // EAP-TLS over Async → inner ANY is true, NOT(true)=false, ALL=false.
        assert_eq!(result("EAP-TLS", "Async"), FALSE);
        // Wrong EAP type → first leaf fails, ALL=false.
        assert_eq!(result("PEAP", "Ethernet"), FALSE);
        assert!(cond.validate().is_ok());
    }

    fn profile(id: &str, effect: Effect, filter: &str, message: Option<&str>) -> AuthzProfile {
        AuthzProfile {
            id: id.into(),
            name: id.into(),
            effect,
            attributes: vec![ReplyAttribute {
                name: "Filter-Id".into(),
                value: filter.into(),
            }],
            reply_message: message.map(Into::into),
        }
    }

    /// `deny` differs from `x` only in the effect. `x` and `x2` send the same
    /// reply; `y` differs from it in an attribute, `m` in the Reply-Message.
    fn profiles() -> Vec<AuthzProfile> {
        vec![
            profile("deny", Effect::Reject, "x", None),
            profile("x", Effect::Accept, "x", None),
            profile("x2", Effect::Accept, "x", None),
            profile("y", Effect::Accept, "y", None),
            profile("m", Effect::Accept, "x", Some("hello")),
        ]
    }

    /// Sets named `s0`, `s1`, ... with rules named `r0`, `r1`, ...
    fn policy(sets: &[(Condition, &[(Condition, &str)])], default: Option<&str>) -> PolicyConfig {
        let rule = |(i, (condition, profile)): (usize, &(Condition, &str))| Rule {
            id: format!("r{i}"),
            name: format!("r{i}"),
            enabled: true,
            condition: condition.clone(),
            profile: profile.to_string(),
        };
        PolicyConfig {
            policy_sets: sets
                .iter()
                .enumerate()
                .map(|(i, (condition, rules))| PolicySet {
                    id: format!("s{i}"),
                    name: format!("s{i}"),
                    enabled: true,
                    condition: condition.clone(),
                    rules: rules.iter().enumerate().map(rule).collect(),
                })
                .collect(),
            authz_profiles: profiles(),
            default_profile: default.map(Into::into),
        }
    }

    /// The outcomes for a request that lacks the attribute some conditions
    /// (`open`) test: the profile applied, or `None` for a reject.
    #[test]
    fn walk_accepts_only_if_the_reply_is_certain() {
        let open = || equals("NAS-Identifier", "x");
        let yes = || Condition::Always;
        let no = || not(Condition::Always);
        type Set = (Condition, Vec<(Condition, &'static str)>);
        // The case, its sets, the default profile and the profile applied.
        type Case = (
            &'static str,
            Vec<Set>,
            Option<&'static str>,
            Option<&'static str>,
        );
        let cases: Vec<Case> = vec![
            (
                "reject rule",
                vec![(yes(), vec![(open(), "deny"), (yes(), "x")])],
                None,
                None,
            ),
            (
                "then the same reply",
                vec![(yes(), vec![(open(), "x"), (yes(), "x2")])],
                None,
                Some("x2"),
            ),
            (
                "then other attributes",
                vec![(yes(), vec![(open(), "x"), (yes(), "y")])],
                None,
                None,
            ),
            (
                "then another message",
                vec![(yes(), vec![(open(), "x"), (yes(), "m")])],
                None,
                None,
            ),
            (
                "then a reject rule",
                vec![(yes(), vec![(open(), "x"), (yes(), "deny")])],
                None,
                None,
            ),
            (
                "then nothing",
                vec![(yes(), vec![(open(), "x")])],
                None,
                None,
            ),
            (
                "then the same default",
                vec![(yes(), vec![(open(), "x")])],
                Some("x"),
                Some("x"),
            ),
            (
                "then another default",
                vec![(yes(), vec![(open(), "x")])],
                Some("y"),
                None,
            ),
            (
                "set that rejects",
                vec![(open(), vec![(yes(), "deny")]), (yes(), vec![(yes(), "x")])],
                None,
                None,
            ),
            (
                "set that accepts alike",
                vec![(open(), vec![(yes(), "x")]), (yes(), vec![(yes(), "x2")])],
                None,
                Some("x2"),
            ),
            (
                "set that accepts",
                vec![(open(), vec![(yes(), "x")]), (yes(), vec![(yes(), "y")])],
                None,
                None,
            ),
            (
                "set without a match",
                vec![(open(), vec![(no(), "x")]), (yes(), vec![(yes(), "x")])],
                None,
                None,
            ),
            (
                "set with the default",
                vec![(open(), vec![(no(), "y")]), (yes(), vec![(yes(), "x")])],
                Some("x2"),
                Some("x"),
            ),
            (
                "last set",
                vec![(open(), vec![(yes(), "x")])],
                Some("x2"),
                Some("x2"),
            ),
            (
                "unknown profile",
                vec![(yes(), vec![(open(), "gone"), (yes(), "x")])],
                None,
                None,
            ),
        ];
        for (case, sets, default, expected) in cases {
            let sets: Vec<(Condition, &[(Condition, &str)])> = sets
                .iter()
                .map(|(c, r)| (c.clone(), r.as_slice()))
                .collect();
            let decision = policy(&sets, default).evaluate(&ctx(&[]));
            let accepted =
                (decision.effect == Effect::Accept).then_some(decision.profile.as_deref());
            assert_eq!(accepted, expected.map(Some), "{case}");
            assert_eq!(decision.undecided.is_empty(), expected.is_some(), "{case}");
            assert_eq!(
                decision.reason.contains("NAS-Identifier missing"),
                expected.is_none(),
                "{case}"
            );
        }
    }

    #[test]
    fn disabled_sets_and_rules_are_ignored() {
        let open = equals("NAS-Identifier", "x");
        let rules = [(open.clone(), "deny"), (Condition::Always, "x")];
        let mut policy = policy(
            &[
                (open, &[(Condition::Always, "deny")]),
                (Condition::Always, &rules),
            ],
            Some("y"),
        );
        policy.policy_sets[0].enabled = false;
        policy.policy_sets[1].rules[0].enabled = false;
        let decision = policy.evaluate(&ctx(&[]));
        assert_eq!(decision.profile.as_deref(), Some("x"));
        assert_eq!(decision.effect, Effect::Accept);

        policy.policy_sets[1].enabled = false;
        assert_eq!(policy.evaluate(&ctx(&[])).profile.as_deref(), Some("y"));
    }

    #[test]
    fn policy_without_sets_and_default_is_not_applied() {
        let mut policy = PolicyConfig::default();
        assert_eq!(policy.warning(), None);
        policy.authz_profiles = profiles();
        assert!(policy.warning().unwrap().contains("not applied"));
        let decision = policy.evaluate(&ctx(&[]));
        assert_eq!(decision.effect, Effect::Accept);
        assert!(decision.attributes.is_empty() && decision.reply_message.is_none());
        assert!(decision.reason.contains("not applied"));

        policy.default_profile = Some("deny".into());
        assert_eq!(policy.warning(), None);
        assert_eq!(policy.evaluate(&ctx(&[])).effect, Effect::Reject);
    }

    #[test]
    fn decision_names_what_was_undecided() {
        let mut request = ctx(&[("Called-Station-Id", "a"), ("Called-Station-Id", "b")]);
        request.add("NAS-Port-Type", None);
        let policy = policy(
            &[
                (equals("NAS-Port-Type", "x"), &[(Condition::Always, "x")]),
                (
                    Condition::Always,
                    &[
                        (equals("Called-Station-Id", "a"), "x"),
                        (equals("NAS-Identifier", "a"), "deny"),
                    ],
                ),
            ],
            None,
        );
        let decision = policy.evaluate(&request);
        assert_eq!(
            serde_json::to_value(&decision).unwrap(),
            serde_json::json!({
                "effect": "reject", "policy_set": "s1", "rule": "r1", "profile": "deny",
                "attributes": [],
                "reason": "set 's1' rule 'r1' -> profile 'deny'; could not be decided: \
                    set 's0' (NAS-Port-Type malformed), \
                    set 's1' rule 'r0' (Called-Station-Id repeated), \
                    set 's1' rule 'r1' (NAS-Identifier missing)",
                "undecided": [
                    {"policy_set": "s0", "attributes": [{"name": "NAS-Port-Type", "cause": "malformed"}]},
                    {"policy_set": "s1", "rule": "r0",
                     "attributes": [{"name": "Called-Station-Id", "cause": "repeated"}]},
                    {"policy_set": "s1", "rule": "r1",
                     "attributes": [{"name": "NAS-Identifier", "cause": "missing"}]},
                ],
            })
        );
        let decided = policy.evaluate(&ctx(&[("NAS-Port-Type", "y"), ("Called-Station-Id", "a")]));
        let json = serde_json::to_value(&decided).unwrap();
        assert_eq!(json["effect"], "accept");
        assert!(json.get("undecided").is_none());
    }

    #[test]
    fn reason_lists_at_most_five_conditions() {
        let open = (equals("NAS-Identifier", "x"), "x");
        let decision = policy(&[(Condition::Always, &vec![open; 8])], None).evaluate(&ctx(&[]));
        assert_eq!(decision.undecided.len(), 8);
        assert_eq!(decision.reason.matches("missing").count(), 5);
        assert!(decision.reason.ends_with(", and 3 more"));
    }

    #[test]
    fn reason_has_no_values() {
        use rand::RngExt;
        let [first, second, expected] =
            std::array::from_fn(|_| format!("v{}", rand::rng().random::<u64>()));
        let policy = policy(
            &[(
                Condition::Always,
                &[(equals("Called-Station-Id", &expected), "deny")],
            )],
            Some("x"),
        );
        let decision = policy.evaluate(&ctx(&[
            ("Called-Station-Id", &expected),
            ("Called-Station-Id", &first),
            ("Calling-Station-Id", &second),
        ]));
        assert_eq!(decision.effect, Effect::Reject);
        let json = serde_json::to_string(&decision).unwrap();
        for value in [first, second, expected] {
            assert!(!json.contains(&value), "the decision holds a value");
        }
    }

    #[test]
    fn request_context_json_takes_a_string_or_a_list() {
        let ctx: RequestContext = serde_json::from_str(
            r#"{"attributes":{"User-Name":"a","NAS-Identifier":["b",""],"nas-identifier":"c","Filter-Id":[]}}"#,
        )
        .unwrap();
        assert_eq!(ctx.get("user-name"), [Some("a".to_string())]);
        assert_eq!(
            ctx.get("NAS-Identifier"),
            [Some("b".to_string()), None, Some("c".to_string())]
        );
        assert!(ctx.get("Filter-Id").is_empty());
        for bad in ["null", "1", r#"["a",1]"#] {
            let json = format!(r#"{{"attributes":{{"User-Name":{bad}}}}}"#);
            assert!(serde_json::from_str::<RequestContext>(&json).is_err());
        }
    }

    #[test]
    fn validate_refuses_reply_values_that_cannot_be_encoded() {
        let load = |name: &str, value: &str| {
            PolicyConfig::from_json(
                &serde_json::json!({"authz_profiles": [{
                    "id": "p", "name": "n", "effect": "reject",
                    "attributes": [{"name": name, "value": value}],
                }]})
                .to_string(),
            )
        };
        assert_eq!(
            load("Session-Timeout", "1h").unwrap_err(),
            "profile 'p': attribute 'Session-Timeout' = '1h' is not a whole number from 0 to 4294967295"
        );
        assert_eq!(
            load("Tunnel-Private-Group-ID", &"4".repeat(253)).unwrap_err(),
            "profile 'p': attribute 'Tunnel-Private-Group-ID' is not text of 1 to 252 octets"
        );
        assert!(load("Session-Timeout", "3600").is_ok());

        for (message, ok) in [("", false), (&"m".repeat(254), false), ("m", true)] {
            let mut policy = policy(&[], None);
            policy.authz_profiles[0].reply_message = Some(message.into());
            let result = policy.validate();
            assert_eq!(result.is_ok(), ok);
            if let Err(e) = result {
                assert_eq!(
                    e,
                    "profile 'deny': reply_message is not text of 1 to 253 octets"
                );
            }
        }
    }

    /// Without case the program of a pattern is larger, and only that one is
    /// ever run. A pattern that is within the size limit only with case is
    /// refused at load, not found unusable at the first login.
    #[test]
    fn validate_builds_the_pattern_that_is_run() {
        let pattern = "k{120000}";
        assert!(regex::Regex::new(pattern).is_ok());
        let err = load_leaf("User-Name", "matches_regex", pattern).unwrap_err();
        assert!(
            err.contains("invalid regex for attribute 'User-Name'"),
            "{err}"
        );
        assert!(load_leaf("User-Name", "matches_regex", "k{1000}").is_ok());
    }

    // --- Every small policy against every kind of request ---

    /// The attributes the policies test: "A" and "B" below.
    const NAMES: [&str; 2] = ["Called-Station-Id", "Calling-Station-Id"];

    /// How an attribute arrives, and the values it could have had.
    #[rustfmt::skip]
    const ARRIVALS: [(&[Option<&str>], &[&str]); 6] = [
        (&[],                     &["a", "b"]),
        (&[None],                 &["a", "b"]),
        (&[Some("a")],            &["a"]),
        (&[Some("b")],            &["b"]),
        (&[Some("a"), Some("a")], &["a"]),
        (&[Some("a"), Some("b")], &["a", "b"]),
    ];

    /// One value per attribute. `present` stays as in the real request.
    struct Completion {
        values: [&'static str; 2],
        present: [bool; 2],
    }

    /// Two-valued logic, written without the code under test.
    fn holds(condition: &Condition, request: &Completion) -> bool {
        let index = |name: &str| NAMES.iter().position(|n| *n == name).unwrap();
        match condition {
            Condition::Always => true,
            Condition::Not { condition } => !holds(condition, request),
            Condition::All { conditions } => conditions.iter().all(|c| holds(c, request)),
            Condition::Any { conditions } => conditions.iter().any(|c| holds(c, request)),
            Condition::Present { attribute } => request.present[index(attribute)],
            Condition::Attr {
                attribute,
                operator,
                value,
            } => (request.values[index(attribute)] == value) == (*operator == Operator::Equals),
        }
    }

    /// Plain first match: the set, rule and profile applied.
    fn first_match<'a>(
        policy: &'a PolicyConfig,
        request: &Completion,
    ) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
        for set in &policy.policy_sets {
            if holds(&set.condition, request) {
                for rule in &set.rules {
                    if holds(&rule.condition, request) {
                        return (Some(&set.name), Some(&rule.name), Some(&rule.profile));
                    }
                }
                break;
            }
        }
        (None, None, policy.default_profile.as_deref())
    }

    /// What the profile sends; `None` is a reject.
    fn reply(profile: Option<&str>) -> Option<&'static str> {
        match profile {
            None | Some("deny") => None,
            Some("x" | "x2") => Some("x"),
            Some("y") => Some("y"),
            Some(_) => panic!("profile without a reply"),
        }
    }

    /// How many cases a property test saw, so it cannot pass on none.
    #[derive(Debug, Default)]
    struct Tally {
        accepts: usize,
        rejects: usize,
        /// Accepts of a request with more than one completion.
        open_accepts: usize,
        /// Rejects because of, or along with, an undecided condition.
        open_rejects: usize,
    }

    /// Calls `check` with every policy, the decision on every request and the
    /// completions of that request.
    fn for_every_case(
        wanted: impl Fn(&PolicyConfig) -> bool,
        requests: &[usize],
        check: impl Fn(&PolicyConfig, &Decision, &[Completion]),
    ) -> Tally {
        let [a, b] = NAMES;
        let short = [
            Condition::Always,
            equals(a, "a"),
            leaf(a, Operator::NotEquals, "a"),
            equals(b, "a"),
            all(vec![present(a), equals(a, "a")]),
        ];
        let mut conditions = short.to_vec();
        conditions.extend([
            not(equals(a, "a")),
            all(vec![equals(a, "a"), equals(b, "a")]),
            any(vec![equals(a, "a"), equals(b, "a")]),
            present(a),
            not(present(a)),
        ]);
        // `x` and `x2` meet as different profiles with the same reply.
        let rules = |conditions: &[Condition], profiles: [&'static str; 3]| {
            let rule = |c: &Condition| profiles.map(|p| (c.clone(), p));
            conditions.iter().flat_map(rule).collect::<Vec<_>>()
        };
        let mut policies = Vec::new();
        let first = rules(&conditions, ["deny", "x", "y"]);
        let last = rules(&conditions, ["deny", "x2", "y"]);
        for default in [None, Some("deny"), Some("x")] {
            for set in &short {
                policies.push(policy(&[(set.clone(), &[])], default));
                for rule in &last {
                    let rules = std::slice::from_ref(rule);
                    policies.push(policy(&[(set.clone(), rules)], default));
                    for first in &first {
                        let rules = [first.clone(), rule.clone()];
                        policies.push(policy(&[(set.clone(), &rules)], default));
                    }
                }
            }
        }
        let sets = |profiles| {
            let rules = rules(&short, profiles);
            let set = |s: &Condition| {
                rules
                    .iter()
                    .map(|r| (s.clone(), [r.clone()]))
                    .collect::<Vec<_>>()
            };
            short.iter().flat_map(set).collect::<Vec<_>>()
        };
        for (set, rules) in &sets(["deny", "x", "y"]) {
            for (set2, rules2) in &sets(["deny", "x2", "y"]) {
                let sets: [(Condition, &[_]); 2] = [(set.clone(), rules), (set2.clone(), rules2)];
                policies.extend([None, Some("x")].map(|default| policy(&sets, default)));
            }
        }
        policies.retain(wanted);
        assert!(policies.len() > 1000, "only {} policies", policies.len());
        let mut tally = Tally::default();

        for (i, j) in requests
            .iter()
            .flat_map(|i| requests.iter().map(move |j| (*i, *j)))
        {
            let arrivals = [ARRIVALS[i], ARRIVALS[j]];
            let mut ctx = RequestContext::default();
            for (name, (instances, _)) in NAMES.iter().zip(arrivals) {
                for value in instances {
                    ctx.add(name, *value);
                }
            }
            let present = arrivals.map(|(instances, _)| !instances.is_empty());
            let completions: Vec<Completion> = arrivals[0]
                .1
                .iter()
                .flat_map(|a| arrivals[1].1.iter().map(move |b| [*a, *b]))
                .map(|values| Completion { values, present })
                .collect();
            for policy in &policies {
                let decision = policy.evaluate(&ctx);
                if decision.effect == Effect::Accept {
                    tally.accepts += 1;
                    tally.open_accepts += usize::from(completions.len() > 1);
                } else {
                    tally.rejects += 1;
                    tally.open_rejects += usize::from(!decision.undecided.is_empty());
                }
                check(policy, &decision, &completions);
            }
        }
        tally
    }

    const EVERY_REQUEST: [usize; 6] = [0, 1, 2, 3, 4, 5];

    fn accepted_reply(decision: &Decision) -> Option<&str> {
        (decision.effect == Effect::Accept).then(|| decision.attributes[0].value.as_str())
    }

    /// An Accept is what every completion of the request gets.
    #[test]
    fn walk_is_sound() {
        let tally = for_every_case(
            |_| true,
            &EVERY_REQUEST,
            |policy, decision, completions| {
                let Some(sent) = accepted_reply(decision) else {
                    return;
                };
                for completion in completions {
                    let expected = reply(first_match(policy, completion).2);
                    assert_eq!(expected, Some(sent), "{policy:?} {:?}", completion.values);
                }
            },
        );
        assert!(
            tally.open_accepts > 10_000 && tally.open_rejects > 10_000,
            "{tally:?}"
        );
    }

    #[test]
    fn complete_requests_are_unchanged() {
        let tally = for_every_case(
            |_| true,
            &[2, 3, 4],
            |policy, decision, completions| {
                let [completion] = completions else {
                    panic!("not a complete request");
                };
                let (set, rule, profile) = first_match(policy, completion);
                assert_eq!(accepted_reply(decision), reply(profile), "{policy:?}");
                assert_eq!(decision.policy_set.as_deref(), set, "{policy:?}");
                assert_eq!(decision.rule.as_deref(), rule, "{policy:?}");
                assert_eq!(decision.profile.as_deref(), profile, "{policy:?}");
                assert!(decision.undecided.is_empty(), "{policy:?}");
            },
        );
        assert!(
            tally.accepts > 10_000 && tally.rejects > 10_000,
            "{tally:?}"
        );
    }

    /// Guards against rejecting too much. A policy that tests an attribute
    /// twice can reject where no completion does, because the conditions are
    /// not related to each other.
    #[test]
    fn walk_is_exact_when_no_attribute_is_tested_twice() {
        fn tests(condition: &Condition) -> [usize; 2] {
            match condition {
                Condition::Always => [0, 0],
                // Its value is not one a completion could change.
                Condition::Present { .. } => [2, 2],
                Condition::Not { condition } => tests(condition),
                Condition::Attr { attribute, .. } => NAMES.map(|n| usize::from(n == attribute)),
                Condition::All { conditions } | Condition::Any { conditions } => sum(conditions),
            }
        }
        fn sum<'a>(conditions: impl IntoIterator<Item = &'a Condition>) -> [usize; 2] {
            conditions
                .into_iter()
                .map(tests)
                .fold([0, 0], |[a, b], [c, d]| [a + c, b + d])
        }
        let tally = for_every_case(
            |policy| {
                let conditions = policy.policy_sets.iter().flat_map(|s| {
                    std::iter::once(&s.condition).chain(s.rules.iter().map(|r| &r.condition))
                });
                sum(conditions).iter().all(|n| *n <= 1)
            },
            &EVERY_REQUEST,
            |policy, decision, completions| {
                if accepted_reply(decision).is_some() {
                    return;
                }
                let replies: Vec<Option<&str>> = completions
                    .iter()
                    .map(|c| reply(first_match(policy, c).2))
                    .collect();
                assert!(
                    replies.contains(&None) || replies.iter().any(|r| *r != replies[0]),
                    "{policy:?}: {:?}",
                    decision.reason
                );
            },
        );
        assert!(
            tally.open_accepts > 1_000 && tally.open_rejects > 1_000,
            "{tally:?}"
        );
    }

    /// `(l op m) op n` with every choice of leaves, operators and negations: a
    /// known result is the two-valued result of every completion.
    #[test]
    fn nested_conditions_are_sound() {
        let [a, b] = NAMES;
        let leaves = [
            equals(a, "a"),
            leaf(a, Operator::NotEquals, "a"),
            equals(b, "a"),
            leaf(b, Operator::NotEquals, "a"),
            present(a),
            Condition::Always,
        ];
        let groups = |left: &Condition, right: &Condition| {
            let pair = vec![left.clone(), right.clone()];
            let (all, any) = (all(pair.clone()), any(pair));
            [not(all.clone()), not(any.clone()), all, any]
        };
        let mut conditions = Vec::new();
        for left in &leaves {
            for right in &leaves {
                for inner in groups(left, right) {
                    for last in &leaves {
                        conditions.extend(groups(&inner, last));
                        conditions.extend(groups(last, &inner));
                    }
                }
            }
        }
        let (mut known, mut undecided) = (0, 0);
        for (first, first_values) in ARRIVALS {
            for (second, second_values) in ARRIVALS {
                let mut ctx = RequestContext::default();
                for (name, instances) in NAMES.iter().zip([first, second]) {
                    for value in instances {
                        ctx.add(name, *value);
                    }
                }
                let present = [!first.is_empty(), !second.is_empty()];
                let completions: Vec<Completion> = first_values
                    .iter()
                    .flat_map(|a| second_values.iter().map(move |b| [*a, *b]))
                    .map(|values| Completion { values, present })
                    .collect();
                for condition in &conditions {
                    match condition.evaluate(&ctx) {
                        Truth::Known(result) => {
                            // An open request that is decided all the same.
                            known += usize::from(completions.len() > 1);
                            for completion in &completions {
                                assert_eq!(holds(condition, completion), result, "{condition:?}");
                            }
                        }
                        Truth::Undecided(_) => {
                            undecided += 1;
                            assert!(completions.len() > 1, "{condition:?}");
                        }
                    }
                }
            }
        }
        assert!(
            known > 1_000 && undecided > 1_000,
            "{known} known, {undecided} undecided"
        );
    }

    #[test]
    fn round_trips_through_json() {
        let policy = PolicyConfig {
            authz_profiles: vec![accept("p")],
            default_profile: None,
            policy_sets: vec![PolicySet {
                id: "s".into(),
                name: "s".into(),
                enabled: true,
                condition: Condition::Always,
                rules: vec![Rule {
                    id: "r".into(),
                    name: "r".into(),
                    enabled: true,
                    condition: Condition::Always,
                    profile: "p".into(),
                }],
            }],
        };
        let json = serde_json::to_string(&policy).unwrap();
        let back: PolicyConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, back);
    }

    /// The six condition types in their exact JSON form.
    fn condition_forms() -> [(&'static str, Condition, &'static str); 6] {
        let leaf = || Condition::Attr {
            attribute: "NAS-IP-Address".into(),
            operator: Operator::InCidr,
            value: "10.0.0.0/8".into(),
        };
        [
            (
                "all",
                Condition::All {
                    conditions: vec![leaf()],
                },
                r#"{"type":"all","conditions":[{"type":"attr","attribute":"NAS-IP-Address","operator":"in_cidr","value":"10.0.0.0/8"}]}"#,
            ),
            (
                "any",
                Condition::Any { conditions: vec![] },
                r#"{"type":"any","conditions":[]}"#,
            ),
            (
                "not",
                Condition::Not {
                    condition: Box::new(Condition::Always),
                },
                r#"{"type":"not","condition":{"type":"always"}}"#,
            ),
            (
                "attr",
                leaf(),
                r#"{"type":"attr","attribute":"NAS-IP-Address","operator":"in_cidr","value":"10.0.0.0/8"}"#,
            ),
            (
                "present",
                present("NAS-Port-Type"),
                r#"{"type":"present","attribute":"NAS-Port-Type"}"#,
            ),
            ("always", Condition::Always, r#"{"type":"always"}"#),
        ]
    }

    #[test]
    fn condition_json_is_exact_in_both_directions() {
        for (kind, condition, json) in condition_forms() {
            assert_eq!(serde_json::to_string(&condition).unwrap(), json, "{kind}");
            let back: Condition = serde_json::from_str(json).unwrap();
            assert_eq!(back, condition, "{kind}");
            // `type` may come last.
            let mut object: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(json).unwrap();
            object.remove("type");
            let mut body = serde_json::to_string(&object).unwrap();
            body.pop();
            let comma = if object.is_empty() { "" } else { "," };
            let last = format!(r#"{body}{comma}"type":"{kind}"}}"#);
            let back: Condition = serde_json::from_str(&last).unwrap();
            assert_eq!(back, condition, "{kind}, type last");
        }
    }

    #[test]
    fn condition_refuses_a_field_of_another_type() {
        let samples = [
            ("conditions", r#"[{"type":"always"}]"#),
            ("condition", r#"{"type":"always"}"#),
            ("attribute", r#""User-Name""#),
            ("operator", r#""equals""#),
            ("value", r#""x""#),
        ];
        for (kind, _, json) in condition_forms() {
            let own: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(json).unwrap();
            let body = json.strip_suffix('}').unwrap();
            for (name, sample) in samples {
                if own.contains_key(name) {
                    continue;
                }
                let with = |v: &str| format!(r#"{body},"{name}":{v}}}"#);
                let err = serde_json::from_str::<Condition>(&with(sample))
                    .unwrap_err()
                    .to_string();
                let expected = format!("a condition of type `{kind}` does not take `{name}`");
                assert!(err.contains(&expected), "{kind} + {name}: {err}");
                assert!(
                    serde_json::from_str::<Condition>(&with("null")).is_err(),
                    "{kind} + {name}: null"
                );
            }
        }
    }

    #[test]
    fn condition_needs_every_field_of_its_type() {
        for (kind, _, json) in condition_forms() {
            let full: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(json).unwrap();
            for name in full.keys() {
                let mut partial = full.clone();
                partial.remove(name);
                let err = serde_json::from_value::<Condition>(partial.into())
                    .unwrap_err()
                    .to_string();
                assert!(err.contains(&format!("`{name}`")), "{kind} - {name}: {err}");
            }
        }
        for bad in [
            r#"{"type":"nope"}"#,
            r#"{"type":"any","conditions":[],"type":"any"}"#,
            r#"{"type":"any","conditions":null}"#,
        ] {
            assert!(serde_json::from_str::<Condition>(bad).is_err(), "{bad}");
        }
    }

    fn policy_with_condition(condition: &str) -> String {
        format!(r#"{{"policy_sets":[{{"id":"s","name":"s","rules":[],"condition":{condition}}}]}}"#)
    }

    fn load_leaf(attribute: &str, operator: &str, value: &str) -> Result<PolicyConfig, String> {
        PolicyConfig::from_json(&policy_with_condition(&format!(
            r#"{{"type":"not","condition":{{"type":"attr","attribute":"{attribute}","operator":"{operator}","value":"{value}"}}}}"#
        )))
    }

    /// A misspelled name would be missing in every request.
    #[test]
    fn validate_refuses_unknown_request_attributes() {
        for name in ["NAS-Identifer", "identity-group", "User-Name ", ""] {
            for operator in dictionary().operators {
                let err = load_leaf(name, operator, "10.0.0.0/8").unwrap_err();
                assert!(
                    err.contains(&format!("unknown attribute '{name}'"))
                        && err.contains("NAS-IPv6-Address"),
                    "{err}"
                );
            }
        }
        for (name, known) in [("NAS-Port-Typ", false), ("nas-port-type", true)] {
            let json = format!(r#"{{"type":"present","attribute":"{name}"}}"#);
            let result = PolicyConfig::from_json(&policy_with_condition(&json));
            assert_eq!(result.is_ok(), known, "{result:?}");
        }
        for a in dictionary().attributes {
            for name in [a.name.to_string(), a.name.to_uppercase()] {
                assert!(load_leaf(&name, "equals", "x").is_ok(), "{name}");
            }
        }
    }

    #[test]
    fn validate_refuses_a_bad_cidr() {
        for value in ["10.0.0.0/33", "10.0.0.0/8 ", "10.0.0", "internal", ""] {
            let err = load_leaf("NAS-IP-Address", "in_cidr", value).unwrap_err();
            assert!(err.contains(&format!("invalid CIDR '{value}'")), "{err}");
            // Only `in_cidr` reads the value as a range.
            assert!(load_leaf("NAS-IP-Address", "equals", value).is_ok());
        }
        for value in ["10.0.0.0/8", "10.0.0.1", "2001:db8::/32"] {
            assert!(load_leaf("NAS-IP-Address", "in_cidr", value).is_ok());
        }
    }

    #[test]
    fn from_json_names_unknown_keys_by_path() {
        for (condition, path) in [
            (
                r#"{"type":"always","valu":1}"#,
                "policy_sets[0].condition.valu",
            ),
            (
                r#"{"type":"all","conditions":[{"type":"not","condition":{"type":"attr","attribut":"x","operator":"equals","value":"v"}}]}"#,
                "policy_sets[0].condition.conditions[0].condition.attribut",
            ),
            (r#"{"typ":"always"}"#, "policy_sets[0].condition.typ"),
        ] {
            let err = PolicyConfig::from_json(&policy_with_condition(condition)).unwrap_err();
            assert!(err.starts_with(&format!("unknown keys: {path} (")), "{err}");
        }
        // The set's default condition is `always`, so this typo would open it.
        let err = PolicyConfig::from_json(
            r#"{"policy_sets":[{"id":"s","name":"s","rules":[],"conditon":{"type":"always"}}]}"#,
        )
        .unwrap_err();
        assert!(err.contains("policy_sets[0].conditon"), "{err}");
    }

    #[test]
    fn from_json_reports_a_misplaced_field_with_its_position() {
        let err =
            PolicyConfig::from_json(&policy_with_condition(r#"{"type":"always","value":"x"}"#))
                .unwrap_err();
        assert!(
            err.contains("a condition of type `always` does not take `value` at line 1 column "),
            "{err}"
        );
    }

    #[test]
    fn from_json_allows_comments_and_validates() {
        assert!(
            PolicyConfig::from_json(&policy_with_condition(
                r#"{"_why":"catch-all","type":"always"}"#
            ))
            .is_ok()
        );
        let err =
            PolicyConfig::from_json(&policy_with_condition(r#"{"type":"any","conditions":[]}"#))
                .unwrap_err();
        assert!(err.contains("at least one sub-condition"), "{err}");
    }

    #[test]
    fn from_json_escapes_validation_errors() {
        let err =
            PolicyConfig::from_json(r#"{"default_profile":"x\n\u001b[2Jforged"}"#).unwrap_err();
        assert_eq!(
            err,
            r"default_profile 'x\n\u{1b}[2Jforged' is not a defined profile"
        );
    }
}
