//! JSON loader that refuses unknown keys.
//!
//! Plain serde ignores a key that no field reads, so a misspelled
//! `client_ca_path` or `condition` would drop the restriction it was meant to
//! set (CWE-1188; NIST SP 800-53 CM-6, SI-10, SI-17). [`from_str`] refuses
//! the document instead and names every such key by its path. It is used for
//! the server configuration, `POLICY_FILE` and the management access policy.
//!
//! Two kinds of unknown key are allowed: a key that starts with `_`, at any
//! depth, is a comment, and `$schema` is allowed at the document root. A map
//! with free keys (`users[].attributes`, `ldap.group_attribute_mapping`) has
//! no unknown keys: there a key that starts with `_` is an entry like any
//! other, not a comment.
//!
//! The document is parsed in one pass, straight into the target type: an
//! intermediate `serde_json::Value` would hold unwiped copies of the secrets
//! and would let the last of two duplicate keys win.

use crate::config::ParseErrorInfo;
use crate::log_escape::{LogEscaped, TRUNCATION_MARKER};
use serde::de::DeserializeOwned;
use serde_ignored::Path;
use std::fmt::{self, Write as _};

/// Most paths an [`UnknownKeys`] lists; the rest are only counted.
const MAX_LISTED: usize = 20;

/// Longest key written bare in a path.
const MAX_BARE_KEY: usize = 64;

/// The unknown keys of one document, by path (`clients[0].secrett`). Holds
/// key names only, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownKeys {
    paths: Vec<String>,
    total: usize,
    also: Option<ParseErrorInfo>,
}

impl UnknownKeys {
    /// The first paths found, in document order (at most 20), already
    /// escaped for a log or a terminal.
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// How many unknown keys were found, listed or not.
    pub fn total(&self) -> usize {
        self.total
    }
}

impl fmt::Display for UnknownKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.paths.join(", "))?;
        let unlisted = self.total.saturating_sub(self.paths.len());
        if unlisted > 0 {
            write!(f, " and {unlisted} more")?;
        }
        f.write_str(" (remove or correct them; a key that starts with _ is a comment)")?;
        if let Some(also) = &self.also {
            write!(f, "; also: {also}")?;
        }
        Ok(())
    }
}

/// Why [`from_str`] refused a document.
///
/// `Display` and `Debug` carry no value from the document. The
/// `serde_json::Error` inside [`StrictJsonError::Json`] does: its own text
/// can quote a secret (CRYPTO-009), so do not print it for a document that
/// holds one.
pub enum StrictJsonError {
    /// Keys that no field reads.
    UnknownKeys(UnknownKeys),
    /// The document does not parse as the target type.
    Json(serde_json::Error),
}

impl StrictJsonError {
    /// The error with serde's own text, escaped and bounded (CWE-117). The
    /// text can quote values, so this is only for documents without secrets:
    /// the policy files.
    pub(crate) fn policy_text(&self) -> String {
        match self {
            StrictJsonError::UnknownKeys(_) => self.to_string(),
            StrictJsonError::Json(e) => LogEscaped(&e.to_string()).to_string(),
        }
    }
}

/// Longest text [`policy_message`] returns, marker included.
const MAX_POLICY_MESSAGE: usize = 2048;

/// A policy validation message for a log or a terminal. It quotes ids and
/// values of the file, so control, format and bidi characters are escaped as
/// by [`LogEscaped`] (CWE-117, CWE-150). Quotes are kept, because the message
/// has its own, and the bound is higher, because one message lists every
/// supported attribute.
pub(crate) fn policy_message(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let start = out.len();
        match c {
            '\'' | '"' => out.push(c),
            _ => out.extend(c.escape_debug()),
        }
        if out.len() > MAX_POLICY_MESSAGE - TRUNCATION_MARKER.len() {
            out.truncate(start);
            out.push_str(TRUNCATION_MARKER);
            break;
        }
    }
    out
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrictJsonError::UnknownKeys(keys) => write!(f, "unknown keys: {keys}"),
            StrictJsonError::Json(e) => write!(f, "{}", ParseErrorInfo::from(e)),
        }
    }
}

impl fmt::Debug for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrictJsonError::UnknownKeys(keys) => f.debug_tuple("UnknownKeys").field(keys).finish(),
            StrictJsonError::Json(e) => f
                .debug_tuple("Json")
                .field(&ParseErrorInfo::from(e))
                .finish(),
        }
    }
}

// No `source()`: it would expose the serde_json text to an error reporter.
impl std::error::Error for StrictJsonError {}

/// Parse `json` as `T`, refusing unknown keys (see the module docs for the
/// two exceptions).
///
/// # Errors
/// [`StrictJsonError::UnknownKeys`] when the document is well-formed but has
/// unknown keys, even if a value is missing or has the wrong type as well (a
/// misspelled required key is both). [`StrictJsonError::Json`] otherwise. An
/// error stops the parse, so unknown keys after it are reported by the next
/// attempt.
pub fn from_str<T: DeserializeOwned>(json: &str) -> Result<T, StrictJsonError> {
    let mut paths = Vec::new();
    let mut total = 0usize;
    let mut de = serde_json::Deserializer::from_str(json);
    let parsed = serde_ignored::deserialize::<_, _, T>(&mut de, |path| {
        if !is_allowed(&path) {
            total += 1;
            if paths.len() < MAX_LISTED {
                let mut text = String::new();
                render(&path, &mut text);
                paths.push(text);
            }
        }
    })
    .and_then(|value| de.end().map(|()| value));

    let also = match parsed {
        Ok(value) if total == 0 => return Ok(value),
        Ok(_) => None,
        Err(e) if total == 0 || !e.is_data() => return Err(StrictJsonError::Json(e)),
        Err(e) => Some(ParseErrorInfo::from(&e)),
    };
    Err(StrictJsonError::UnknownKeys(UnknownKeys {
        paths,
        total,
        also,
    }))
}

/// Whether an ignored key is one of the two allowed kinds.
fn is_allowed(path: &Path<'_>) -> bool {
    match path {
        Path::Map { parent, key } => {
            key.starts_with('_') || (key == "$schema" && matches!(parent, Path::Root))
        }
        _ => false,
    }
}

/// Append `path` to `out` in the form of the other configuration messages
/// (`clients[0].secret`). `Path`'s own `Display` is not used: it writes
/// `clients.0.secret` and `mgmt.?tls`, and does not escape.
fn render(path: &Path<'_>, out: &mut String) {
    match path {
        Path::Root => {}
        Path::Seq { parent, index } => {
            render(parent, out);
            out.push_str(&format!("[{index}]"));
        }
        Path::Map { parent, key } => {
            render(parent, out);
            if is_bare(key) {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(key);
            } else {
                // Writing to a String cannot fail.
                let _ = write!(out, "[{:?}]", LogEscaped(key));
            }
        }
        Path::Some { parent }
        | Path::NewtypeStruct { parent }
        | Path::NewtypeVariant { parent } => render(parent, out),
    }
}

fn is_bare(key: &str) -> bool {
    (1..=MAX_BARE_KEY).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'$'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ConfigError};

    fn unknown<T: DeserializeOwned>(json: &str) -> UnknownKeys {
        match from_str::<T>(json) {
            Err(StrictJsonError::UnknownKeys(keys)) => keys,
            Err(e) => panic!("expected unknown keys, got: {e}"),
            Ok(_) => panic!("the document loaded"),
        }
    }

    fn json_error<T: DeserializeOwned>(json: &str) -> serde_json::Error {
        match from_str::<T>(json) {
            Err(StrictJsonError::Json(e)) => e,
            Err(e) => panic!("expected a parse error, got: {e}"),
            Ok(_) => panic!("the document loaded"),
        }
    }

    /// A runtime-built value, so no credential literal is in the source.
    fn sentinel() -> String {
        format!("sentinel-{}", std::process::id())
    }

    #[test]
    fn known_keys_load() {
        let config: Config = from_str(r#"{"listen_port": 1645}"#).unwrap();
        assert_eq!(config.listen_port, 1645);
    }

    #[test]
    fn every_unknown_key_is_named_by_path() {
        let keys = unknown::<Config>(
            r#"{
                "secrett": 1,
                "clients": [{"address": "::1", "secret": "", "x": {"y": 1}}],
                "mgmt": {"$schema": 1, "tls": {"cert_path": "", "key_path": "", "client_ca": ""}},
                "postgres": {"conection": {}},
                "ldap": {"base_dn": "", "group_attribute_mapping": {
                    "cn=a.b,dc=\u001b": [{"attr_type": 1, "attr_value": "", "zz": 1}]
                }}
            }"#,
        );
        assert_eq!(
            keys.paths(),
            [
                "secrett",
                "clients[0].x",
                "mgmt.$schema",
                "mgmt.tls.client_ca",
                "postgres.conection",
                r#"ldap.group_attribute_mapping["cn=a.b,dc=\u{1b}"][0].zz"#,
            ]
        );
        assert_eq!(keys.total(), 6);
        assert_eq!(
            ConfigError::from(StrictJsonError::UnknownKeys(keys)).to_string(),
            "Unknown configuration keys: secrett, clients[0].x, mgmt.$schema, \
             mgmt.tls.client_ca, postgres.conection, \
             ldap.group_attribute_mapping[\"cn=a.b,dc=\\u{1b}\"][0].zz \
             (remove or correct them; a key that starts with _ is a comment)"
        );
    }

    #[test]
    fn comments_load_at_any_depth_and_schema_only_at_the_root() {
        let doc = r#"{
            "$schema": "config.schema.json",
            "_comment": "text",
            "_": {"anything": [1, {"here": null}]},
            "clients": [{"_note": 1, "address": "::1", "secret": ""}],
            "mgmt": {"_note": [], "tls": {"_note": {}, "cert_path": "", "key_path": ""}}
        }"#;
        assert!(from_str::<Config>(doc).is_ok());
        assert_eq!(
            unknown::<Config>(r#"{"clients": [{"$schema": 1, "address": "", "secret": ""}]}"#)
                .paths(),
            ["clients[0].$schema"]
        );
    }

    /// A data error after an unknown key (a misspelled required key) reports
    /// the key, and the position of the data error with it.
    #[test]
    fn unknown_key_wins_over_a_later_data_error() {
        let keys = unknown::<Config>(r#"{"mgmt": {"tls": {"cert_pth": "", "key_path": ""}}}"#);
        assert_eq!(keys.paths(), ["mgmt.tls.cert_pth"]);
        let text = keys.to_string();
        assert!(
            text.contains("; also: a value has the wrong type or is not allowed for its key at line 1, column "),
            "{text}"
        );
        assert_eq!(
            unknown::<Config>(r#"{"a": 1, "listen_port": "x"}"#).paths(),
            ["a"]
        );
    }

    #[test]
    fn data_error_before_an_unknown_key_is_a_parse_error() {
        let e = json_error::<Config>(r#"{"listen_port": "x", "a": 1}"#);
        assert!(e.is_data());
        assert_eq!(e.line(), 1);
    }

    #[test]
    fn malformed_json_is_a_parse_error_even_after_an_unknown_key() {
        assert!(json_error::<Config>(r#"{"a": 1} x"#).is_syntax());
        assert!(json_error::<Config>(r#"{"a": 1, }"#).is_syntax());
        assert!(json_error::<Config>(r#"{"a": 1"#).is_eof());
        assert!(json_error::<Config>("").is_eof());
    }

    /// serde_json limits the nesting of what it parses and skips an ignored
    /// value without recursion, so neither can exhaust the stack.
    #[test]
    fn deep_nesting_is_refused_or_skipped() {
        use crate::policy::PolicyConfig;
        let nested = format!(
            r#"{}{{"type":"always"}}{}"#,
            r#"{"type":"not","condition":"#.repeat(200),
            "}".repeat(200)
        );
        let doc = format!(
            r#"{{"a": 1, "policy_sets":[{{"id":"","name":"","rules":[],"condition":{nested}}}]}}"#
        );
        assert!(json_error::<PolicyConfig>(&doc).is_syntax());

        let ignored = format!(r#"{{"a": {}{}}}"#, "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(unknown::<Config>(&ignored).paths(), ["a"]);
    }

    #[test]
    fn duplicate_known_key_is_refused() {
        assert!(json_error::<Config>(r#"{"listen_port": 1, "listen_port": 2}"#).is_data());
    }

    /// An untagged enum and a positional array do not hide a key.
    #[test]
    fn keys_below_an_untagged_enum_or_an_array_are_not_accepted() {
        json_error::<Config>(r#"{"accounting_port": {"port": 1}}"#);
        assert_eq!(
            unknown::<Config>(
                r#"["::", 1812, 1813, "", [{"address": "", "secret": "", "nme": 1}]]"#
            )
            .paths(),
            ["[4][0].nme"]
        );
    }

    #[test]
    fn long_lists_are_capped_and_counted() {
        let doc = |n: usize| {
            let body: Vec<String> = (0..n).map(|i| format!(r#""k{i}": 0"#)).collect();
            format!("{{{}}}", body.join(","))
        };
        let keys = unknown::<Config>(&doc(25));
        assert_eq!((keys.paths().len(), keys.total()), (20, 25));
        assert!(keys.to_string().contains("k19 and 5 more (remove"));
        assert!(!unknown::<Config>(&doc(20)).to_string().contains("more"));
    }

    #[test]
    fn key_text_is_escaped_and_bounded() {
        for (key, shown) in [
            (r"a\nb", r#"["a\nb"]"#),
            (r"a\u001b[31m", r#"["a\u{1b}[31m"]"#),
            (r"a\u202eb", r#"["a\u{202e}b"]"#),
            ("a b", r#"["a b"]"#),
            ("a.b", r#"["a.b"]"#),
            ("", r#"[""]"#),
        ] {
            assert_eq!(
                unknown::<Config>(&format!(r#"{{"{key}": 1}}"#)).paths(),
                [shown]
            );
        }
        let long = "k".repeat(100_000);
        let keys = unknown::<Config>(&format!(r#"{{"{long}": 1}}"#));
        assert!(keys.paths()[0].len() <= crate::log_escape::LOG_FIELD_MAX_BYTES + 2);
        let bare = "k".repeat(MAX_BARE_KEY);
        assert_eq!(
            unknown::<Config>(&format!(r#"{{"{bare}": 1}}"#)).paths(),
            [bare]
        );
    }

    /// CRYPTO-009: neither form of either error type carries a value.
    #[test]
    fn errors_carry_no_value() {
        let value = sentinel();
        for doc in [
            format!(r#"{{"secrett": "{value}"}}"#),
            format!(r#"{{"x": {{"y": ["{value}"]}}, "listen_port": "{value}"}}"#),
            format!(r#"{{"listen_port": "{value}"}}"#),
            format!(r#"{{"auth_backend": "{value}"}}"#),
        ] {
            let Err(e) = from_str::<Config>(&doc) else {
                panic!("the document loaded");
            };
            let mut shown = format!("{e} {e:?} {e:#?}");
            assert!(std::error::Error::source(&e).is_none());
            let e = ConfigError::from(e);
            shown.push_str(&format!("{e} {e:?} {e:#?}"));
            assert!(!shown.contains(&value), "an error quotes the value");
        }
    }

    #[test]
    fn policy_message_is_escaped_and_bounded() {
        assert_eq!(
            policy_message("set 'a\n\u{1b}[2J\u{202e}' \\ \"b\""),
            r#"set 'a\n\u{1b}[2J\u{202e}' \\ "b""#
        );
        let long = policy_message(&"\n".repeat(100_000));
        assert!(long.len() <= MAX_POLICY_MESSAGE);
        assert!(long.ends_with(TRUNCATION_MARKER));
    }

    /// The policy loaders keep serde's text, escaped.
    #[test]
    fn policy_text_keeps_the_serde_message_escaped() {
        let Err(e) = from_str::<Config>(r#"{"auth_backend": "a\u001bb"}"#) else {
            panic!("the document loaded");
        };
        let text = e.policy_text();
        assert!(text.contains(r"unknown variant `a\u{1b}b`"), "{text}");
        assert!(text.contains("at line 1 column "), "{text}");
    }
}
