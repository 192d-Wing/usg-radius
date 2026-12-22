//! Realm matching and routing
//!
//! This module implements realm-based routing for RADIUS proxy.
//! Realms are extracted from usernames and matched against configured patterns.

use crate::proxy::error::{ProxyError, ProxyResult};
use crate::proxy::pool::HomeServerPool;
use regex::{Regex, RegexBuilder};
use regex_syntax::ast::{self, Ast};
use regex_syntax::hir::Look;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::warn;

/// Realm match configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealmMatchConfig {
    /// Match type: "exact", "suffix", "regex"
    #[serde(rename = "type")]
    pub match_type: String,
    /// Pattern to match
    pub pattern: String,
}

/// Longest realm the matcher compares: a DNS name in text form is at most
/// 253 octets (RFC 1035 §2.3.4), and a User-Name value is at most 253 octets
/// (RFC 2865 §5 attribute Length octet; RFC 7542 §2.3), so nothing longer can
/// reach the router from the wire.
const MAX_REALM_LEN: usize = 253;

/// Whether `realm` may be compared with configured realm patterns at all.
///
/// RFC 7542 §3: lookup uses the realm without modification, and
/// case-insensitive matching MAY be used only where the realm is entirely
/// ASCII; RFC 4343 §3 fixes which octets fold (ASCII letters only). Realms
/// are FQDN-form (RFC 7542 §2.5). This server compares ASCII realms only: a realm
/// with any non-ASCII byte (a U-label), an ASCII control or a space is not
/// matchable and matches no configured realm, so Unicode text never reaches
/// a comparison and look-alikes such as U+212A KELVIN SIGN or U+017F LONG S
/// cannot fold onto an ASCII realm. IDN realms are matched as A-labels
/// (`xn--...`), which are ASCII. Same policy as the EAP-TLS/TEAP realm
/// checks in `radius_proto::eap::peer_identity`.
pub(crate) fn is_matchable_realm(realm: &str) -> bool {
    !realm.is_empty() && realm.len() <= MAX_REALM_LEN && realm.bytes().all(|b| b.is_ascii_graphic())
}

/// Suffix comparison on a label boundary, ASCII case-insensitive.
///
/// RFC 7542 §3 routes on the realm, an FQDN-form name (§2.5), so a suffix
/// pattern names a domain and its subdomains: `example.com` matches
/// `example.com` and `a.Example.COM` but not `evilexample.com`. A pattern
/// starting with `.` matches subdomains only. RFC 7542 §3 MAY (all-ASCII
/// realms), folding per RFC 4343 §3: ASCII letters compare case-insensitively.
fn suffix_matches(realm: &str, pattern: &str) -> bool {
    let Some(head_len) = realm.len().checked_sub(pattern.len()) else {
        return false;
    };
    let Some((head, tail)) = realm.split_at_checked(head_len) else {
        return false;
    };
    tail.eq_ignore_ascii_case(pattern)
        && (head.is_empty() || pattern.starts_with('.') || head.ends_with('.'))
}

/// Checks an `exact` or `suffix` pattern: non-empty, printable ASCII without
/// spaces (a pattern the gate in [`is_matchable_realm`] would make
/// unmatchable is refused), and no `@`, which a realm taken after the last
/// `@` of a User-Name can never contain. The message does not echo the
/// pattern; the caller names the realm entry.
fn validate_literal_pattern(match_type: &str, pattern: &str) -> ProxyResult<()> {
    if pattern.is_empty() {
        return Err(ProxyError::InvalidRealmPattern(format!(
            "{match_type} pattern is empty"
        )));
    }
    if !pattern.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ProxyError::InvalidRealmPattern(format!(
            "{match_type} pattern must be printable ASCII without spaces \
             (write IDN realms as A-labels, xn--...)"
        )));
    }
    if pattern.contains('@') {
        return Err(ProxyError::InvalidRealmPattern(format!(
            "{match_type} pattern contains '@'; the realm is the part after the last '@' \
             and never contains one"
        )));
    }
    Ok(())
}

/// Checks that a `suffix` pattern has at least two labels.
///
/// RFC 7542 §3 lets a AAA system route on part of the realm only if that part
/// is itself a valid realm, and names routing to "com" as forbidden: a realm
/// has at least two labels (§2.2). `exact` rules are not checked, because they
/// also serve the single-label `DOMAIN\\user` form.
fn validate_suffix_labels(pattern: &str) -> ProxyResult<()> {
    let domain = pattern.strip_prefix('.').unwrap_or(pattern);
    if domain.contains('.') && domain.split('.').all(|label| !label.is_empty()) {
        return Ok(());
    }
    Err(ProxyError::InvalidRealmPattern(
        "suffix pattern needs at least two non-empty labels, such as example.edu \
         (RFC 7542 section 3 forbids routing on a single label such as a top-level domain)"
            .to_string(),
    ))
}

/// Finds a code point above U+007F that a regex names, as an escape such as
/// `\x{212A}`, alone or as a member or range bound of a class. The pattern
/// text is ASCII, so an escape is the only way to write one.
struct NonAsciiLiteral;

impl ast::Visitor for NonAsciiLiteral {
    type Output = ();
    type Err = ();

    fn finish(self) -> Result<(), ()> {
        Ok(())
    }

    fn visit_pre(&mut self, ast: &Ast) -> Result<(), ()> {
        match ast {
            Ast::Literal(literal) if !literal.c.is_ascii() => Err(()),
            _ => Ok(()),
        }
    }

    fn visit_class_set_item_pre(&mut self, item: &ast::ClassSetItem) -> Result<(), ()> {
        match item {
            ast::ClassSetItem::Literal(literal) if !literal.c.is_ascii() => Err(()),
            ast::ClassSetItem::Range(range)
                if !range.start.c.is_ascii() || !range.end.c.is_ascii() =>
            {
                Err(())
            }
            _ => Ok(()),
        }
    }
}

/// Whether every match of the regex has to begin at the start of the realm and
/// stop at its end. A realm has no line breaks, so the multi-line forms of `^`
/// and `$` count too.
fn is_anchored(pattern: &str) -> bool {
    let Ok(hir) = regex_syntax::Parser::new().parse(pattern) else {
        return false;
    };
    let (prefix, suffix) = (
        hir.properties().look_set_prefix(),
        hir.properties().look_set_suffix(),
    );
    [Look::Start, Look::StartLF, Look::StartCRLF]
        .into_iter()
        .any(|look| prefix.contains(look))
        && [Look::End, Look::EndLF, Look::EndCRLF]
            .into_iter()
            .any(|look| suffix.contains(look))
}

/// Checks a `regex` pattern before it is compiled: non-empty, printable ASCII
/// (space allowed), and naming no code point above U+007F through an escape,
/// which could only match an ASCII realm by Unicode case folding (U+212A
/// folds onto `k`). The message does not echo the pattern.
fn validate_regex_pattern(pattern: &str) -> ProxyResult<()> {
    if pattern.is_empty() {
        return Err(ProxyError::InvalidRealmPattern(
            "regex pattern is empty".to_string(),
        ));
    }
    if !pattern.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Err(ProxyError::InvalidRealmPattern(
            "regex pattern must be printable ASCII (write IDN realms as A-labels, xn--...)"
                .to_string(),
        ));
    }
    // A pattern that does not parse is reported by the regex compiler.
    if let Ok(parsed) = ast::parse::Parser::new().parse(pattern)
        && ast::visit(&parsed, NonAsciiLiteral).is_err()
    {
        return Err(ProxyError::InvalidRealmPattern(
            "regex pattern names a character outside ASCII through an escape; realms are \
             compared in ASCII only (write IDN realms as A-labels, xn--...)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Realm matcher
///
/// Every variant compares ASCII case-insensitively (RFC 7542 §3 MAY for
/// all-ASCII realms, folding per RFC 4343 §3), and only realms that pass
/// [`is_matchable_realm`]:
/// a realm with non-ASCII bytes (a U-label), controls or spaces matches
/// nothing. Patterns are kept as configured.
#[derive(Debug, Clone)]
pub enum RealmMatcher {
    /// Exact match, ASCII case-insensitive.
    /// Example: `CORPORATE` matches the realm of `corporate\user` and of
    /// `user@Corporate`.
    Exact(String),

    /// Suffix match on a label boundary, ASCII case-insensitive.
    /// Example: `example.com` matches `user@example.com` and
    /// `user@Sub.Example.COM`, not `user@evilexample.com`; `.example.com`
    /// matches subdomains only.
    Suffix(String),

    /// Regular expression, compiled case-insensitive and matched against the
    /// realm alone (the part after the last `@`, or before the first `\`).
    /// Example: `^.*\.example\.com$` matches any subdomain. Escape classes
    /// keep their meaning (`\d` is not `\D`); a pattern may opt back into
    /// case-sensitive matching with `(?-i)`.
    Regex(Regex),
}

impl RealmMatcher {
    /// Create a matcher from configuration
    pub fn from_config(config: &RealmMatchConfig) -> ProxyResult<Self> {
        let pattern = config.pattern.as_str();
        match config.match_type.as_str() {
            "exact" => {
                validate_literal_pattern("exact", pattern)?;
                Ok(RealmMatcher::Exact(pattern.to_string()))
            }
            "suffix" => {
                validate_literal_pattern("suffix", pattern)?;
                validate_suffix_labels(pattern)?;
                Ok(RealmMatcher::Suffix(pattern.to_string()))
            }
            "regex" => {
                validate_regex_pattern(pattern)?;
                // The builder flag, not folding the text, makes the match
                // case-insensitive, so `\D`, `\W`, `\B`, `\P` keep their
                // meaning. Unicode mode stays on (`.` needs it for `&str`);
                // the input is ASCII by `is_matchable_realm`, so no Unicode
                // case folding (U+212A, U+017F) can apply.
                let regex = RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| {
                        ProxyError::InvalidRealmPattern(format!(
                            "Invalid regex pattern '{}': {}",
                            config.pattern, e
                        ))
                    })?;
                Ok(RealmMatcher::Regex(regex))
            }
            other => Err(ProxyError::Configuration(format!(
                "Invalid realm match type: '{}' (must be 'exact', 'suffix', or 'regex')",
                other
            ))),
        }
    }

    /// Check if a realm matches this matcher
    ///
    /// RFC 7542 §3 / RFC 4343 §3: ASCII case-insensitive; a realm that is
    /// not printable ASCII matches nothing (see [`is_matchable_realm`]).
    pub fn matches(&self, realm: &str) -> bool {
        if !is_matchable_realm(realm) {
            return false;
        }
        match self {
            RealmMatcher::Exact(pattern) => realm.eq_ignore_ascii_case(pattern),
            RealmMatcher::Suffix(pattern) => suffix_matches(realm, pattern),
            RealmMatcher::Regex(regex) => regex.is_match(realm),
        }
    }
}

/// Realm configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealmConfig {
    /// Realm name (for logging/display)
    pub name: String,

    /// Match configuration
    #[serde(rename = "match")]
    pub match_config: RealmMatchConfig,

    /// Target pool name
    pub pool: String,

    /// Strip realm from username before forwarding
    #[serde(default)]
    pub strip_realm: bool,
}

impl RealmConfig {
    /// Validate configuration
    pub fn validate(&self) -> ProxyResult<()> {
        if self.name.is_empty() {
            return Err(ProxyError::Configuration(
                "Realm name cannot be empty".to_string(),
            ));
        }

        if self.pool.is_empty() {
            return Err(ProxyError::Configuration(format!(
                "Realm '{}' has no pool configured",
                self.name
            )));
        }

        // Validate matcher can be created
        RealmMatcher::from_config(&self.match_config)?;

        Ok(())
    }
}

/// Realm
pub struct Realm {
    /// Realm name
    pub name: String,
    /// Realm matcher
    pub matcher: RealmMatcher,
    /// Target home server pool
    pub pool: Arc<HomeServerPool>,
    /// Strip realm from username before forwarding
    pub strip_realm: bool,
}

impl Realm {
    /// Create a new realm
    pub fn new(config: RealmConfig, pool: Arc<HomeServerPool>) -> ProxyResult<Self> {
        config.validate()?;

        let matcher = RealmMatcher::from_config(&config.match_config)?;
        if config.match_config.match_type == "regex" && !is_anchored(&config.match_config.pattern) {
            warn!(
                realm = %config.name,
                "Realm regex is not anchored at both ends (^...$), so it also matches realms \
                 that only contain a match, such as evilexample.com for example\\.com$"
            );
        }

        Ok(Realm {
            name: config.name,
            matcher,
            pool,
            strip_realm: config.strip_realm,
        })
    }

    /// Check if a realm matches this realm configuration
    pub fn matches(&self, realm: &str) -> bool {
        self.matcher.matches(realm)
    }
}

/// Split a User-Name into its realm and its user part.
///
/// 1. Suffix format: "user@example.com" → ("example.com", "user"), at the
///    last `@`
/// 2. Prefix format: "DOMAIN\\user" → ("DOMAIN", "user"), at the first `\\`
///
/// An empty realm is no realm, so "DOMAIN\\user@" is in prefix format with
/// the user part "user@". `None` when neither format gives a realm.
fn split_realm(username: &str) -> Option<(&str, &str)> {
    username
        .rsplit_once('@')
        .map(|(user, realm)| (realm, user))
        .filter(|(realm, _)| !realm.is_empty())
        .or_else(|| {
            username
                .split_once('\\')
                .filter(|(realm, _)| !realm.is_empty())
        })
}

/// Extract realm from username
///
/// Supports two common realm formats:
/// 1. Suffix format: "user@example.com" → "example.com"
/// 2. Prefix format: "DOMAIN\user" → "DOMAIN"
///
/// # Examples
///
/// ```
/// # use radius_server::proxy::realm::extract_realm;
/// assert_eq!(extract_realm("user@example.com"), Some("example.com".to_string()));
/// assert_eq!(extract_realm("CORPORATE\\john"), Some("CORPORATE".to_string()));
/// assert_eq!(extract_realm("plainuser"), None);
/// ```
pub fn extract_realm(username: &str) -> Option<String> {
    split_realm(username).map(|(realm, _)| realm.to_string())
}

/// Strip realm from username
///
/// Removes the realm that [`extract_realm`] finds, leaving just the user part.
/// A username without a realm is returned unchanged.
///
/// # Examples
///
/// ```
/// # use radius_server::proxy::realm::strip_realm;
/// assert_eq!(strip_realm("user@example.com"), "user");
/// assert_eq!(strip_realm("CORPORATE\\john"), "john");
/// assert_eq!(strip_realm("CORPORATE\\john@"), "john@");
/// assert_eq!(strip_realm("plainuser"), "plainuser");
/// ```
pub fn strip_realm(username: &str) -> String {
    split_realm(username)
        .map_or(username, |(_, user)| user)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_realm_suffix() {
        assert_eq!(
            extract_realm("user@example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            extract_realm("john.doe@corporate.local"),
            Some("corporate.local".to_string())
        );
        assert_eq!(extract_realm("admin@"), None); // Empty realm
    }

    #[test]
    fn test_extract_realm_prefix() {
        assert_eq!(
            extract_realm("CORPORATE\\john"),
            Some("CORPORATE".to_string())
        );
        assert_eq!(extract_realm("DOMAIN\\admin"), Some("DOMAIN".to_string()));
        assert_eq!(extract_realm("\\user"), None); // Empty realm
    }

    #[test]
    fn test_extract_realm_none() {
        assert_eq!(extract_realm("plainuser"), None);
        assert_eq!(extract_realm("user.name"), None);
        assert_eq!(extract_realm("123456"), None);
    }

    #[test]
    fn test_strip_realm_suffix() {
        assert_eq!(strip_realm("user@example.com"), "user");
        assert_eq!(strip_realm("john.doe@corporate.local"), "john.doe");
    }

    #[test]
    fn test_strip_realm_prefix() {
        assert_eq!(strip_realm("CORPORATE\\john"), "john");
        assert_eq!(strip_realm("DOMAIN\\admin"), "admin");
    }

    #[test]
    fn test_strip_realm_none() {
        assert_eq!(strip_realm("plainuser"), "plainuser");
        assert_eq!(strip_realm("user.name"), "user.name");
    }

    fn matcher(match_type: &str, pattern: &str) -> RealmMatcher {
        RealmMatcher::from_config(&RealmMatchConfig {
            match_type: match_type.to_string(),
            pattern: pattern.to_string(),
        })
        .unwrap()
    }

    fn refusal(match_type: &str, pattern: &str) -> String {
        match RealmMatcher::from_config(&RealmMatchConfig {
            match_type: match_type.to_string(),
            pattern: pattern.to_string(),
        }) {
            Ok(_) => panic!("{match_type}: pattern accepted"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn exact_matches_ascii_case_insensitively() {
        let m = matcher("exact", "CORPORATE");
        assert!(m.matches("CORPORATE"));
        assert!(m.matches("corporate"));
        assert!(m.matches("Corporate"));
        assert!(!m.matches("CORPORATE_LOCAL"));
        assert!(!m.matches("CORPORAT"));
    }

    #[test]
    fn suffix_matches_ascii_case_insensitively() {
        let m = matcher("suffix", "example.com");
        assert!(m.matches("EXAMPLE.COM"));
        assert!(m.matches("Sub.Example.Com"));
        assert!(!m.matches("example.org"));
        assert!(!m.matches("com"), "a realm shorter than the pattern");
    }

    #[test]
    fn suffix_respects_label_boundary() {
        let m = matcher("suffix", "example.com");
        assert!(!m.matches("evilexample.com"));
        assert!(!m.matches("EVILexample.COM"));
        assert!(m.matches("a.b.example.com"));

        let dotted = matcher("suffix", ".example.com");
        assert!(dotted.matches("a.example.com"));
        assert!(dotted.matches("A.EXAMPLE.COM"));
        assert!(!dotted.matches("example.com"));
        assert!(!dotted.matches("evilexample.com"));
    }

    #[test]
    fn non_ascii_realm_never_matches_exact() {
        // U+212A KELVIN SIGN folds to 'k' and U+017F LONG S to 's' under
        // Unicode case folding; neither may reach an ASCII realm.
        assert!(!matcher("exact", "kelvin.test").matches("\u{212A}elvin.test"));
        assert!(!matcher("exact", "s.test").matches("\u{17F}.test"));
    }

    #[test]
    fn non_ascii_realm_never_matches_suffix() {
        assert!(!matcher("suffix", "kelvin.test").matches("\u{212A}elvin.test"));
        assert!(!matcher("suffix", "s.test").matches("\u{17F}.test"));
        assert!(!matcher("suffix", "example.com").matches("\u{FC}.example.com"));
    }

    #[test]
    fn non_ascii_realm_never_matches_regex() {
        assert!(!matcher("regex", r"(?i)^kelvin\.test$").matches("\u{212A}elvin.test"));
        assert!(!matcher("regex", "^k").matches("\u{212A}elvin.test"));
        assert!(!matcher("regex", r"^s\.test$").matches("\u{17F}.test"));
        assert!(!matcher("regex", ".*").matches("\u{FC}.example.com"));
    }

    #[test]
    fn a_label_realm_matches_case_insensitively() {
        let m = matcher("exact", "xn--bcher-kva.example");
        assert!(m.matches("XN--BCHER-KVA.Example"));
        let m = matcher("suffix", "xn--bcher-kva.example");
        assert!(m.matches("Mail.XN--BCHER-KVA.example"));
    }

    #[test]
    fn control_or_space_realm_never_matches() {
        for m in [
            matcher("exact", "usg.test"),
            matcher("suffix", "usg.test"),
            matcher("regex", "usg"),
        ] {
            assert!(!m.matches("usg.test\n"));
            assert!(!m.matches("usg .test"));
            assert!(!m.matches("\x01usg.test"));
            assert!(!m.matches(""));
        }
        let too_long = format!("{}.test", "a".repeat(MAX_REALM_LEN));
        assert!(!matcher("suffix", "a.test").matches(&format!("{too_long}.a.test")));
    }

    #[test]
    fn is_matchable_realm_gate() {
        assert!(is_matchable_realm("usg.test"));
        assert!(is_matchable_realm("XN--BCHER-KVA.example"));
        assert!(is_matchable_realm(&"a".repeat(MAX_REALM_LEN)));
        assert!(!is_matchable_realm(&"a".repeat(MAX_REALM_LEN + 1)));
        assert!(!is_matchable_realm(""));
        assert!(!is_matchable_realm("b\u{FC}cher.example"));
        assert!(!is_matchable_realm("tab\there"));
        assert!(!is_matchable_realm("del\x7f"));
    }

    #[test]
    fn regex_is_case_insensitive_without_folding_escapes() {
        assert!(matcher("regex", r"^CORP\.EXAMPLE$").matches("corp.example"));
        assert!(matcher("regex", r"^.*\.example\.com$").matches("SUB.EXAMPLE.COM"));

        let digits = matcher("regex", r"^\d+\.test$");
        assert!(digits.matches("12.test"));
        assert!(!digits.matches("ab.test"));
        let non_digits = matcher("regex", r"^\D+\.test$");
        assert!(non_digits.matches("ab.test"));
        assert!(non_digits.matches("AB.TEST"));
        assert!(!non_digits.matches("12.test"));

        // An explicit `(?-i)` opts the pattern back into case-sensitivity.
        let sensitive = matcher("regex", r"(?-i)^corp\.example$");
        assert!(sensitive.matches("corp.example"));
        assert!(!sensitive.matches("CORP.example"));
    }

    #[test]
    fn pattern_validation_refuses_empty() {
        for match_type in ["exact", "suffix", "regex"] {
            assert!(refusal(match_type, "").contains("empty"), "{match_type}");
        }
    }

    #[test]
    fn pattern_validation_refuses_non_ascii_and_controls() {
        let cases = [
            ("exact", "\u{212A}elvin.test"),
            ("suffix", "b\u{FC}cher.example"),
            ("regex", "^\u{17F}\\.test$"),
            ("exact", "usg.test\n"),
            ("suffix", "usg\x01.test"),
            ("regex", "^usg\t\\.test$"),
            ("exact", "usg .test"),
            ("suffix", "usg .test"),
        ];
        for (match_type, pattern) in cases {
            let err = refusal(match_type, pattern);
            assert!(err.contains("ASCII"), "{match_type}: {err}");
            assert!(
                !err.contains(pattern),
                "{match_type}: error echoes the pattern"
            );
        }
        // A regex may contain a space (it compiles), but a realm with a
        // space never passes the gate.
        assert!(!matcher("regex", "^a b$").matches("a b"));
    }

    #[test]
    fn pattern_validation_refuses_at_sign_in_literal_patterns() {
        for match_type in ["exact", "suffix"] {
            let pattern = "@example.com";
            let err = refusal(match_type, pattern);
            assert!(err.contains("'@'"), "{match_type}: {err}");
            assert!(
                !err.contains(pattern),
                "{match_type}: error echoes the pattern"
            );
        }
    }

    #[test]
    fn extract_and_strip_realm_preserve_case() {
        let user = format!("{}@{}", "Alice", "USG.Test");
        assert_eq!(extract_realm(&user).as_deref(), Some("USG.Test"));
        assert_eq!(strip_realm(&user), "Alice");
        let user = format!("{}\\{}", "Dom", "Bob");
        assert_eq!(extract_realm(&user).as_deref(), Some("Dom"));
        assert_eq!(strip_realm(&user), "Bob");
    }

    #[test]
    fn test_realm_matcher_suffix() {
        let config = RealmMatchConfig {
            match_type: "suffix".to_string(),
            pattern: "example.com".to_string(),
        };
        let matcher = RealmMatcher::from_config(&config).unwrap();

        assert!(matcher.matches("example.com"));
        assert!(matcher.matches("test.example.com"));
        assert!(!matcher.matches("example.org"));
    }

    #[test]
    fn test_realm_matcher_regex() {
        let config = RealmMatchConfig {
            match_type: "regex".to_string(),
            pattern: r"^.*\.example\.com$".to_string(),
        };
        let matcher = RealmMatcher::from_config(&config).unwrap();

        assert!(matcher.matches("sub.example.com"));
        assert!(matcher.matches("test.example.com"));
        assert!(!matcher.matches("example.com")); // No subdomain
        assert!(!matcher.matches("example.org"));
    }

    #[test]
    fn test_realm_matcher_invalid_type() {
        let config = RealmMatchConfig {
            match_type: "invalid".to_string(),
            pattern: "test".to_string(),
        };
        assert!(RealmMatcher::from_config(&config).is_err());
    }

    #[test]
    fn test_realm_matcher_invalid_regex() {
        let config = RealmMatchConfig {
            match_type: "regex".to_string(),
            pattern: "[invalid".to_string(), // Unclosed bracket
        };
        assert!(RealmMatcher::from_config(&config).is_err());
    }

    #[test]
    fn test_realm_config_validation() {
        let valid_config = RealmConfig {
            name: "test_realm".to_string(),
            match_config: RealmMatchConfig {
                match_type: "exact".to_string(),
                pattern: "TEST".to_string(),
            },
            pool: "test_pool".to_string(),
            strip_realm: true,
        };
        assert!(valid_config.validate().is_ok());
    }

    #[test]
    fn test_realm_config_empty_name() {
        let config = RealmConfig {
            name: "".to_string(),
            match_config: RealmMatchConfig {
                match_type: "exact".to_string(),
                pattern: "TEST".to_string(),
            },
            pool: "test_pool".to_string(),
            strip_realm: false,
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_realm_config_empty_pool() {
        let config = RealmConfig {
            name: "test".to_string(),
            match_config: RealmMatchConfig {
                match_type: "exact".to_string(),
                pattern: "TEST".to_string(),
            },
            pool: "".to_string(),
            strip_realm: false,
        };
        assert!(config.validate().is_err());
    }

    /// `suffix_matches` on its own (without the ASCII gate) must not panic
    /// when the tail would start inside a multi-byte character; it answers
    /// "no match".
    #[test]
    fn suffix_matches_refuses_a_split_inside_a_character() {
        // "a\u{FC}" is 3 bytes; a 1-byte pattern puts the split at byte 2,
        // inside U+00FC.
        assert!(!suffix_matches("a\u{FC}", "b"));
        // The helper alone sees a label boundary here; the ASCII gate in
        // `matches` is what keeps a non-ASCII realm away from every rule.
        assert!(suffix_matches("\u{212A}.test", "test"));
        assert!(!matcher("suffix", "a.test").matches("\u{212A}.a.test"));
        assert!(!suffix_matches("", "test"));
        assert!(suffix_matches("Test", "test"), "equal under ASCII folding");
    }

    /// RFC 4343 §3 folds ASCII letters only: digits, `-`, `_` and `.` are
    /// compared as octets, so `-` never matches `_` and folding does not
    /// turn one realm into a different one.
    #[test]
    fn folding_is_ascii_letters_only() {
        let m = matcher("exact", "corp-1.test");
        assert!(m.matches("CORP-1.TEST"));
        assert!(!m.matches("corp_1.test"));
        assert!(!m.matches("corp-1,test"));
        // '@' (0x40) and '`' (0x60) differ from each other by the case bit
        // but are not letters; '[' (0x5B) and '{' (0x7B) likewise.
        assert!(!matcher("exact", "a[b").matches("a{b"));
        assert!(!matcher("suffix", "x.a[b").matches("x.a{b"));
    }

    /// The realm length gate at its boundary for every match type: 253
    /// octets compare, 254 octets match nothing.
    #[test]
    fn realm_length_boundary_for_every_match_type() {
        let at_limit = format!("{}.a.test", "a".repeat(MAX_REALM_LEN - 7));
        assert_eq!(at_limit.len(), MAX_REALM_LEN);
        let over = format!("a{at_limit}");
        for m in [
            matcher("exact", &at_limit.to_ascii_uppercase()),
            matcher("suffix", "A.TEST"),
            matcher("regex", r"\.test$"),
        ] {
            assert!(m.matches(&at_limit));
            assert!(!m.matches(&over));
        }
    }

    /// A U-label realm is never matched to the A-label pattern for the same
    /// name (no IDNA conversion), nor to an ASCII-folded look-alike.
    #[test]
    fn u_label_realm_matches_no_a_label_pattern() {
        for match_type in ["exact", "suffix"] {
            let m = matcher(match_type, "xn--bcher-kva.example");
            assert!(!m.matches("b\u{FC}cher.example"), "{match_type}");
            assert!(!m.matches("B\u{DC}CHER.example"), "{match_type}");
        }
        assert!(!matcher("regex", "^xn--").matches("b\u{FC}cher.example"));
        // Prefix-format realms take the same gate.
        let realm = extract_realm("\u{212A}ORP\\user").unwrap();
        assert!(!matcher("exact", "KORP").matches(&realm));
    }

    /// KELVIN SIGN and LONG S in a realm match no pattern, including a
    /// regex that consists only of classes the case-insensitive Unicode
    /// matcher would fold them into.
    #[test]
    fn unicode_fold_look_alikes_match_no_regex() {
        for pattern in [r"^[a-z.]+$", r"^\w+\.test$", r"(?i)^K", r"(?i)^S", r"^\S+$"] {
            let m = matcher("regex", pattern);
            assert!(!m.matches("\u{212A}elvin.test"), "{pattern}");
            assert!(!m.matches("\u{17F}.test"), "{pattern}");
        }
    }

    /// A code point above U+007F written as an ASCII escape is refused: the
    /// case-insensitive matcher would fold `\x{212A}` (KELVIN SIGN) onto
    /// ASCII `k`. Escapes of ASCII characters, classes and `.` stay valid.
    #[test]
    fn regex_naming_a_non_ascii_code_point_by_escape_is_refused() {
        for pattern in [
            r"^\x{212A}elvin\.test$",
            r"(?-i)^\x{212A}elvin\.test$",
            r"^\u017F\.test$",
            r"^\U0000212Aelvin\.test$",
            r"^\xE9\.test$",
            r"^[a\x{212A}]\.test$",
            r"^[a-\x{212A}]\.test$",
            r"^[^\x{212A}]\.test$",
            r"^(a|(b[c[\x{212A}]]))\.test$",
        ] {
            let err = refusal("regex", pattern);
            assert!(err.contains("outside ASCII"), "{err}");
            assert!(!err.contains(pattern), "error echoes the pattern");
        }
        for pattern in [r"^\x61\.test$", r"^[\x61-\x7A]+\.test$", r"^\w.\.test$"] {
            matcher("regex", pattern);
        }
    }

    /// RFC 7542 §3: no routing on a single label such as "com".
    #[test]
    fn single_label_suffix_patterns_are_refused() {
        for pattern in [
            "edu", ".edu", "edu.", ".edu.", ".", "..", "a..edu", "..a.edu",
        ] {
            let err = refusal("suffix", pattern);
            assert!(err.contains("two non-empty labels"), "{pattern}: {err}");
        }
        for pattern in ["example.edu", ".example.edu"] {
            assert!(matcher("suffix", pattern).matches("a.example.edu"));
        }
        // `exact` also serves the single-label `DOMAIN\user` form.
        assert!(matcher("exact", "CORP").matches("corp"));
    }

    #[test]
    fn anchoring_is_judged_over_every_alternative() {
        for pattern in [
            r"^example\.com$",
            r"^(a|b)\.example\.com$",
            r"^a\.test$|^b\.test$",
            r"\Aa\.test\z",
            r"(?i)^a\.test$",
        ] {
            assert!(is_anchored(pattern), "{pattern}");
        }
        for pattern in [
            r"example\.com$",
            r"^example\.com",
            r"example",
            r"^a\.test|b\.test$",
            r"^a\.test$|b\.test",
        ] {
            assert!(!is_anchored(pattern), "{pattern}");
        }
    }

    /// An unanchored regex keeps its meaning and is warned about, naming the
    /// realm entry and not the pattern.
    #[test]
    fn an_unanchored_regex_is_accepted_with_a_warning() {
        use crate::log_escape::test_support::capture_logs;
        use crate::proxy::home_server::HomeServerConfig;
        use crate::proxy::pool::HomeServerPoolConfig;

        let pool = Arc::new(
            HomeServerPool::new(HomeServerPoolConfig {
                name: "p".to_string(),
                strategy: Default::default(),
                servers: vec![HomeServerConfig::udp("10.0.0.1:1812", "home-secret")],
            })
            .unwrap(),
        );
        for (pattern, warned) in [(r"corp\.test$", true), (r"^corp\.test$", false)] {
            let config = RealmConfig {
                name: "entry-name".to_string(),
                match_config: RealmMatchConfig {
                    match_type: "regex".to_string(),
                    pattern: pattern.to_string(),
                },
                pool: "p".to_string(),
                strip_realm: false,
            };
            let (realm, log) = capture_logs(|| Realm::new(config, Arc::clone(&pool)).unwrap());
            assert_eq!(log.contains("not anchored"), warned);
            assert_eq!(log.contains("entry-name"), warned);
            assert!(!log.contains(pattern), "warning echoes the pattern");
            assert_eq!(realm.matches("evilcorp.test"), warned);
        }
    }

    /// Both functions take the same realm out of a User-Name.
    #[test]
    fn extract_and_strip_realm_agree() {
        for (case, (username, realm, user)) in [
            ("DOM\\user@", Some("DOM"), "user@"),
            ("DOM\\user@example.com", Some("example.com"), "DOM\\user"),
            ("user@", None, "user@"),
            ("\\user", None, "\\user"),
            ("\\user@", None, "\\user@"),
            ("@example.com", Some("example.com"), ""),
            ("DOM\\", Some("DOM"), ""),
            ("", None, ""),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                extract_realm(username).as_deref() == realm,
                "realm, case {case}"
            );
            assert!(strip_realm(username) == user, "user part, case {case}");
        }
    }

    /// Stripping keeps the local part byte-for-byte, including its case and
    /// an inner `@` (the realm is after the last `@`).
    #[test]
    fn strip_realm_keeps_local_part_bytes() {
        let user = format!("{}@{}", "MiXeD.Case+Tag", "Example.COM");
        assert_eq!(strip_realm(&user), "MiXeD.Case+Tag");
        let user = format!("{}@{}", "a@B", "Example.COM");
        assert_eq!(strip_realm(&user), "a@B");
        assert_eq!(extract_realm(&user).as_deref(), Some("Example.COM"));
        let user = format!("{}\\{}", "CORP", "MiXeD");
        assert_eq!(strip_realm(&user), "MiXeD");
    }

    /// `Realm::new` applies the same pattern refusals as `from_config`, so a
    /// realm cannot be built around a pattern that could never match.
    #[test]
    fn realm_config_validate_refuses_bad_patterns() {
        for (match_type, pattern) in [
            ("exact", ""),
            ("suffix", "\u{17F}.test"),
            ("exact", "a@b"),
            ("regex", "\u{212A}"),
        ] {
            let config = RealmConfig {
                name: "r".to_string(),
                match_config: RealmMatchConfig {
                    match_type: match_type.to_string(),
                    pattern: pattern.to_string(),
                },
                pool: "p".to_string(),
                strip_realm: false,
            };
            assert!(config.validate().is_err(), "{match_type}");
        }
    }
}
