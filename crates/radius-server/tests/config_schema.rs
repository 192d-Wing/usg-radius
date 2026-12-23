//! `config.schema.json` and the configuration structs describe the same
//! blocks.
//!
//! The structs are read, not listed: [`Probe`] is a `serde::Deserializer`
//! that answers whatever `Config`'s own `Deserialize` impl asks for and
//! records the question (field names, types, enum values). Leaving one field
//! out per run shows whether it is required and what its default is. The
//! result is compared with the schema both ways.

use radius_server::Config;
use radius_server::config::ConfigError;
use radius_server::strict_json;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IntoDeserializer, Visitor};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// Keys kept in the structs only so that an old file fails with a migration
/// message. They must not be in the schema.
const REMOVED: [&str; 3] = [
    ".accounting_database_url",
    ".accounting_retention_days",
    ".postgres.url",
];

/// Fields with a serde default that load-time validation refuses to do
/// without (proved by `validation_requires_the_two_listed_fields`).
const REQUIRED_BY_VALIDATION: [&str; 2] = [".postgres.connection", ".postgres.password_hash"];

/// `Option` fields whose default is applied where the value is used, not by
/// serde. `effective_defaults_match_the_server` checks the values it can
/// reach.
fn effective_defaults() -> BTreeMap<&'static str, Value> {
    BTreeMap::from([
        (".log_level", json!("info")),
        (".request_cache_ttl", json!(60)),
        (".request_cache_max_entries", json!(10_000)),
        (".rate_limit_per_client_rps", json!(100)),
        (".rate_limit_per_client_burst", json!(200)),
        (".rate_limit_global_rps", json!(1000)),
        (".rate_limit_global_burst", json!(2000)),
        (".max_concurrent_connections", json!(100)),
        (".rate_limit_max_tracked_sources", json!(65_536)),
        (".radsec_handshake_timeout_secs", json!(30)),
        (".radsec_idle_timeout_secs", json!(300)),
        (".radsec_max_connections", json!(4096)),
    ])
}

// ---------------------------------------------------------------------------
// The probe
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Bool,
    /// Unsigned integer with its type's maximum.
    Int(u64),
    Str,
    Enum(&'static [&'static str]),
    Struct(&'static [&'static str]),
    Seq,
    Map,
    /// `deserialize_any`: an untagged enum or a `serde_json::Value`, which
    /// the probe cannot see into.
    Any,
}

#[derive(Debug, Clone)]
struct Node {
    kind: Kind,
    nullable: bool,
}

type Nodes = BTreeMap<String, Node>;
type ProbeError = de::value::Error;

/// Paths are `.field`, `[]` for an element and `.*` for a map value.
struct Probe<'a> {
    path: String,
    nullable: bool,
    omit: Option<&'a str>,
    seen: &'a RefCell<Nodes>,
}

impl Probe<'_> {
    fn note(&self, kind: Kind) {
        let node = Node {
            kind,
            nullable: self.nullable,
        };
        self.seen.borrow_mut().insert(self.path.clone(), node);
    }

    fn child(&self, suffix: &str) -> Probe<'_> {
        Probe {
            path: format!("{}{suffix}", self.path),
            nullable: false,
            omit: self.omit,
            seen: self.seen,
        }
    }
}

macro_rules! unsigned {
    ($($method:ident $visit:ident $ty:ty;)*) => {$(
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
            self.note(Kind::Int(u64::from(<$ty>::MAX)));
            v.$visit(1)
        }
    )*};
}

/// A new kind of field fails the test, so that the probe is extended.
macro_rules! unsupported {
    ($($method:ident($($arg:ty),*);)*) => {$(
        fn $method<V: Visitor<'de>>(self, $(_: $arg,)* _: V) -> Result<V::Value, ProbeError> {
            Err(de::Error::custom(format!(
                "the probe does not support {} (at {})", stringify!($method), self.path
            )))
        }
    )*};
}

impl<'de> Deserializer<'de> for Probe<'_> {
    type Error = ProbeError;

    unsigned! {
        deserialize_u8 visit_u8 u8;
        deserialize_u16 visit_u16 u16;
        deserialize_u32 visit_u32 u32;
        deserialize_u64 visit_u64 u64;
    }

    unsupported! {
        deserialize_i8(); deserialize_i16(); deserialize_i32(); deserialize_i64();
        deserialize_i128(); deserialize_u128(); deserialize_f32(); deserialize_f64();
        deserialize_char(); deserialize_bytes(); deserialize_byte_buf(); deserialize_unit();
        deserialize_unit_struct(&'static str); deserialize_tuple(usize);
        deserialize_tuple_struct(&'static str, usize);
        deserialize_identifier(); deserialize_ignored_any();
    }

    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        self.note(Kind::Any);
        v.visit_u64(1)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        self.note(Kind::Bool);
        v.visit_bool(true)
    }

    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        self.note(Kind::Str);
        v.visit_str("probe")
    }

    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        self.deserialize_str(v)
    }

    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        v.visit_some(Probe {
            nullable: true,
            ..self
        })
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value, ProbeError> {
        v.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        self.note(Kind::Seq);
        v.visit_seq(OneElement(Some(self.child("[]"))))
    }

    fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ProbeError> {
        self.note(Kind::Map);
        v.visit_map(Entries {
            parent: self,
            names: vec!["*"],
            next: 0,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ProbeError> {
        self.note(Kind::Struct(fields));
        let names = fields
            .iter()
            .copied()
            .filter(|f| self.omit != Some(&format!("{}.{f}", self.path)))
            .collect();
        v.visit_map(Entries {
            parent: self,
            names,
            next: 0,
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ProbeError> {
        self.note(Kind::Enum(variants));
        v.visit_enum(variants[0].into_deserializer())
    }
}

struct OneElement<'a>(Option<Probe<'a>>);

impl<'de> de::SeqAccess<'de> for OneElement<'_> {
    type Error = ProbeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, ProbeError> {
        self.0.take().map(|p| seed.deserialize(p)).transpose()
    }
}

struct Entries<'a> {
    parent: Probe<'a>,
    names: Vec<&'static str>,
    next: usize,
}

impl<'de> de::MapAccess<'de> for Entries<'_> {
    type Error = ProbeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, ProbeError> {
        let name = self.names.get(self.next).copied();
        name.map(|n| seed.deserialize(IntoDeserializer::<ProbeError>::into_deserializer(n)))
            .transpose()
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, ProbeError> {
        let name = self.names[self.next];
        self.next += 1;
        seed.deserialize(self.parent.child(&format!(".{name}")))
    }
}

fn probe(omit: Option<&str>) -> (Result<Config, ProbeError>, Nodes) {
    let seen = RefCell::new(Nodes::new());
    let result = Config::deserialize(Probe {
        path: String::new(),
        nullable: false,
        omit,
        seen: &seen,
    });
    (result, seen.into_inner())
}

/// What the structs say.
struct Facts {
    nodes: Nodes,
    /// Fields serde does not load without.
    required: BTreeSet<String>,
    /// Default of every other field, as serialised; `None` for a field that
    /// serde leaves out of the output when it has its default.
    defaults: BTreeMap<String, Option<Value>>,
}

/// The value at a probe path in a serialised probe result.
fn value_at<'v>(mut value: &'v Value, path: &str) -> Option<&'v Value> {
    for part in path.split('.').skip(1) {
        let name = part.trim_end_matches("[]");
        value = value.get(name)?;
        for _ in 0..(part.len() - name.len()) / 2 {
            value = value.get(0)?;
        }
    }
    Some(value)
}

fn facts() -> Facts {
    let (result, nodes) = probe(None);
    if let Err(e) = result {
        panic!("the probe cannot build a Config: {e}");
    }
    let mut required = BTreeSet::new();
    let mut defaults = BTreeMap::new();
    let is_field = |p: &&String| !p.is_empty() && !p.ends_with("[]") && !p.ends_with(".*");
    for path in nodes.keys().filter(is_field) {
        match probe(Some(path)).0 {
            Err(_) => {
                required.insert(path.clone());
            }
            Ok(config) => {
                let out = serde_json::to_value(&config).expect("a Config serialises");
                defaults.insert(path.clone(), value_at(&out, path).cloned());
            }
        }
    }
    Facts {
        nodes,
        required,
        defaults,
    }
}

// ---------------------------------------------------------------------------
// The comparison
// ---------------------------------------------------------------------------

fn schema() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config.schema.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

struct Comparison<'a> {
    schema: &'a Value,
    facts: &'a Facts,
    effective: BTreeMap<&'static str, Value>,
    /// Effective defaults the schema stated.
    effective_seen: BTreeSet<&'static str>,
    problems: Vec<String>,
}

/// Every difference between `schema` and the structs, each starting with the
/// path it is at. Values are not printed.
fn differences(schema: &Value, facts: &Facts) -> Vec<String> {
    let mut c = Comparison {
        schema,
        facts,
        effective: effective_defaults(),
        effective_seen: BTreeSet::new(),
        problems: Vec::new(),
    };
    c.node(schema, "");
    for path in c.effective.keys() {
        if !c.effective_seen.contains(path) {
            c.problems.push(format!(
                "{path}: listed effective default not in the schema"
            ));
        }
    }
    c.problems
}

impl<'a> Comparison<'a> {
    fn check(&mut self, ok: bool, path: &str, what: &str) {
        if !ok {
            self.problems.push(format!("{path}: {what}"));
        }
    }

    /// Follow `$ref` and `anyOf: [X, null]`. The flag is whether `null` was
    /// one of the alternatives.
    fn resolve(&self, mut node: &'a Value) -> (&'a Value, bool) {
        let mut nullable = false;
        loop {
            if let Some(target) = node["$ref"].as_str() {
                node = target
                    .strip_prefix('#')
                    .and_then(|p| self.schema.pointer(p))
                    .unwrap_or_else(|| panic!("dangling $ref {target}"));
                continue;
            }
            let is_null = |v: &Value| v["type"] == "null";
            match node["anyOf"].as_array().map(Vec::as_slice) {
                Some([x, null]) if node.get("type").is_none() && is_null(null) => {
                    nullable = true;
                    node = x;
                }
                _ => return (node, nullable),
            }
        }
    }

    fn node(&mut self, outer: &'a Value, path: &str) {
        let facts = self.facts;
        let Some(fact) = facts.nodes.get(path) else {
            self.check(false, path, "not probed");
            return;
        };
        let (node, any_of_null) = self.resolve(outer);

        if fact.kind == Kind::Any {
            // Only `accounting_port`, checked by hand.
            let expected = json!([
                {"type": "integer", "minimum": 1, "maximum": 65535},
                {"type": "string", "enum": ["shared", "disabled"]},
            ]);
            self.check(
                path == ".accounting_port",
                path,
                "a type the probe cannot see into",
            );
            self.check(node["oneOf"] == expected, path, "oneOf differs");
            return;
        }

        let types: Vec<&str> = match &node["type"] {
            Value::String(t) => vec![t],
            Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let expected_type = match fact.kind {
            Kind::Bool => "boolean",
            Kind::Int(_) => "integer",
            Kind::Str | Kind::Enum(_) => "string",
            Kind::Seq => "array",
            Kind::Struct(_) | Kind::Map => "object",
            Kind::Any => unreachable!("returned above"),
        };
        let rest: Vec<&str> = types.iter().copied().filter(|t| *t != "null").collect();
        self.check(rest == [expected_type], path, "type differs");
        let nullable = any_of_null || types.contains(&"null");
        self.check(
            nullable == fact.nullable,
            path,
            "null must be allowed exactly for an Option",
        );
        self.enumeration(node, fact, path);

        match fact.kind {
            Kind::Int(max) => {
                let minimum = node["minimum"].as_u64();
                self.check(minimum.is_some(), path, "no minimum of 0 or more");
                let maximum = &node["maximum"];
                if max < u64::MAX || !maximum.is_null() {
                    let fits = maximum.as_u64().is_some_and(|m| m <= max);
                    self.check(fits, path, "no maximum, or one the type cannot hold");
                }
            }
            Kind::Struct(fields) => self.object(node, fields, path),
            Kind::Seq => self.node(&node["items"], &format!("{path}[]")),
            Kind::Map => {
                self.check(
                    node.get("patternProperties").is_none(),
                    path,
                    "a map has no comment keys",
                );
                self.node(&node["additionalProperties"], &format!("{path}.*"));
            }
            _ => {}
        }
    }

    /// Enum values, and `null` among them exactly for an `Option`.
    fn enumeration(&mut self, node: &Value, fact: &Node, path: &str) {
        let Some(values) = node["enum"].as_array() else {
            let is_enum = matches!(fact.kind, Kind::Enum(_));
            self.check(!is_enum, path, "no enum");
            return;
        };
        self.check(
            values.iter().any(Value::is_null) == fact.nullable,
            path,
            "null must be an enum value exactly for an Option",
        );
        let strings: BTreeSet<&str> = values.iter().filter_map(Value::as_str).collect();
        match fact.kind {
            Kind::Enum(variants) => {
                let variants: BTreeSet<&str> = variants.iter().copied().collect();
                self.check(strings == variants, path, "enum values differ");
            }
            // Validation accepts fewer strings than the type.
            Kind::Str => {}
            _ => self.check(false, path, "enum on a value that is not a string"),
        }
    }

    fn object(&mut self, node: &'a Value, fields: &[&str], path: &str) {
        self.check(
            node["additionalProperties"] == false,
            path,
            "additionalProperties is not false",
        );
        self.check(
            node["patternProperties"] == json!({"^_": {}}),
            path,
            "no ^_ pattern for comments",
        );

        let Some(properties) = node["properties"].as_object() else {
            self.check(false, path, "no properties");
            return;
        };
        let at = |name: &str| format!("{path}.{name}");
        let expected: BTreeSet<&str> = fields
            .iter()
            .copied()
            .filter(|f| !REMOVED.contains(&at(f).as_str()))
            .chain(path.is_empty().then_some("$schema"))
            .collect();
        for name in properties.keys() {
            let known = expected.contains(name.as_str());
            self.check(known, &at(name), "in the schema, not in the struct");
        }
        for name in &expected {
            let known = properties.contains_key(*name);
            self.check(known, &at(name), "in the struct, not in the schema");
        }

        let in_schema: BTreeSet<String> = node["required"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(at)
            .collect();
        let needed: BTreeSet<String> = fields
            .iter()
            .map(|f| at(f))
            .filter(|p| {
                self.facts.required.contains(p) || REQUIRED_BY_VALIDATION.contains(&p.as_str())
            })
            .collect();
        for p in in_schema.symmetric_difference(&needed) {
            self.check(false, p, "required differs");
        }

        for (name, property) in properties {
            if name != "$schema" && expected.contains(name.as_str()) {
                self.node(property, &at(name));
                self.default(property, &at(name));
            }
        }
    }

    fn default(&mut self, outer: &'a Value, path: &str) {
        let facts = self.facts;
        let stated = outer
            .get("default")
            .or_else(|| self.resolve(outer).0.get("default"));
        let serde_default = facts.defaults.get(path).and_then(Option::as_ref);

        let no_default = facts.required.contains(path) || REQUIRED_BY_VALIDATION.contains(&path);
        if no_default {
            self.check(stated.is_none(), path, "a required field has no default");
            return;
        }
        match serde_default {
            None => self.check(
                stated.is_none_or(Value::is_null),
                path,
                "states a default that is not one",
            ),
            Some(Value::Null) => {
                let Some(stated) = stated.filter(|v| !v.is_null()) else {
                    return;
                };
                let listed = self.effective.get_key_value(path);
                let matches = listed.is_some_and(|(_, v)| v == stated);
                if let Some((&key, _)) = listed {
                    self.effective_seen.insert(key);
                }
                self.check(matches, path, "default differs from the effective one");
            }
            Some(value) => match facts.nodes[path].kind {
                // The members state theirs; the block's own default must be
                // the same values.
                Kind::Struct(fields) => {
                    for f in fields {
                        let member = format!("{path}.{f}");
                        let same =
                            facts.defaults.get(&member).and_then(Option::as_ref) == value.get(f);
                        self.check(same, &member, "default depends on the block being present");
                    }
                }
                _ => self.check(stated == Some(value), path, "default differs"),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn schema_matches_the_structs() {
    let problems = differences(&schema(), &facts());
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

#[test]
fn removed_keys_are_probed_and_not_in_the_schema() {
    let facts = facts();
    let schema = schema();
    for path in REMOVED {
        assert!(facts.nodes.contains_key(path), "{path}: stale entry");
        let pointer = path.replace('.', "/properties/");
        assert!(
            schema.pointer(&pointer).is_none(),
            "{path} is in the schema"
        );
    }
    for path in REQUIRED_BY_VALIDATION {
        assert!(facts.defaults.contains_key(path), "{path}: stale entry");
    }
}

/// The comparison notices each kind of drift.
#[test]
fn comparison_reports_drift() {
    let facts = facts();
    let good = schema();
    let expect = |what: &str, path: &str, change: &dyn Fn(&mut Value)| {
        let mut changed = good.clone();
        change(&mut changed);
        assert!(changed != good, "{what}: the change did nothing");
        let problems = differences(&changed, &facts);
        assert!(
            problems.iter().any(|p| p.starts_with(&format!("{path}: "))),
            "{what}: not reported at {path}: {problems:?}"
        );
    };
    let object = |v: &mut Value, pointer: &str, f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        f(v.pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("no object at {pointer}")));
    };
    let mgmt_tls = "/properties/mgmt/properties/tls";

    expect("property removed", ".mgmt.tls.client_ca_path", &|v| {
        object(v, &format!("{mgmt_tls}/properties"), &|o| {
            o.remove("client_ca_path");
        })
    });
    expect("property added", ".ldap.bogus", &|v| {
        object(v, "/properties/ldap/properties", &|o| {
            o.insert("bogus".into(), json!({"type": "string"}));
        })
    });
    expect("removed key described", ".postgres.url", &|v| {
        object(v, "/properties/postgres/properties", &|o| {
            o.insert("url".into(), json!({"type": ["string", "null"]}));
        })
    });
    expect(
        "in a shared definition",
        ".eap.teap_tls.revocation.mode",
        &|v| {
            object(v, "/definitions/revocation/properties", &|o| {
                o.remove("mode");
            })
        },
    );
    expect("type", ".listen_port", &|v| {
        v["properties"]["listen_port"]["type"] = json!("string");
    });
    expect("null", ".log_level", &|v| {
        v["properties"]["log_level"]["type"] = json!("string");
    });
    expect("enum value", ".transport", &|v| {
        v["properties"]["transport"]["enum"] = json!(["radsec"]);
    });
    expect("serde default", ".listen_port", &|v| {
        v["properties"]["listen_port"]["default"] = json!(1645);
    });
    expect("effective default", ".request_cache_ttl", &|v| {
        v["properties"]["request_cache_ttl"]["default"] = json!(61);
    });
    expect("effective default gone", ".request_cache_ttl", &|v| {
        object(v, "/properties/request_cache_ttl", &|o| {
            o.remove("default");
        })
    });
    expect("maximum gone", ".listen_port", &|v| {
        object(v, "/properties/listen_port", &|o| {
            o.remove("maximum");
        })
    });
    expect("required", ".mgmt.tls.key_path", &|v| {
        v["properties"]["mgmt"]["properties"]["tls"]["required"] = json!(["cert_path"]);
    });
    expect("open object", ".mgmt.tls", &|v| {
        object(v, mgmt_tls, &|o| {
            o.remove("additionalProperties");
        })
    });
    expect("no comments", ".mgmt.tls", &|v| {
        object(v, mgmt_tls, &|o| {
            o.remove("patternProperties");
        })
    });
}

/// A runtime-built value, so no credential literal is in the source.
fn runtime_secret() -> String {
    format!("schema-test-{}", std::process::id())
}

#[test]
fn validation_requires_the_two_listed_fields() {
    let full = json!({
        "auth_backend": "postgres",
        "postgres": {
            "connection": {
                "host": "127.0.0.1", "database": "radius", "username": "radius",
                "password": runtime_secret(), "allow_cleartext": true,
            },
            "password_hash": "pbkdf2",
        },
    });
    if let Err(e) = Config::from_json(&full.to_string()) {
        panic!("the complete block: {e}");
    }
    for path in REQUIRED_BY_VALIDATION {
        let field = path.rsplit('.').next().unwrap();
        let mut partial = full.clone();
        partial["postgres"].as_object_mut().unwrap().remove(field);
        assert!(
            matches!(
                Config::from_json(&partial.to_string()),
                Err(ConfigError::Invalid(_))
            ),
            "{path}: loads without it"
        );
    }
}

#[test]
fn accounting_port_values_load_as_the_schema_says() {
    let load = |port: Value| {
        Config::from_json(&json!({"secret": runtime_secret(), "accounting_port": port}).to_string())
    };
    for port in [json!(1), json!(65535), json!("shared"), json!("disabled")] {
        assert!(load(port.clone()).is_ok(), "{port}");
    }
    for port in [json!(0), json!(65536), json!("other"), json!(null)] {
        assert!(load(port.clone()).is_err(), "{port}");
    }
}

/// The listed effective defaults that have a public constant are that
/// constant.
#[test]
fn effective_defaults_match_the_server() {
    let listed = effective_defaults();
    assert_eq!(
        listed[".rate_limit_max_tracked_sources"],
        json!(radius_server::ratelimit::DEFAULT_MAX_TRACKED_SOURCES)
    );
    #[cfg(feature = "tls")]
    {
        use radius_server::radsec::{
            RADSEC_HANDSHAKE_TIMEOUT, RADSEC_IDLE_TIMEOUT, RADSEC_MAX_CONNECTIONS,
        };
        for (path, value) in [
            (
                ".radsec_handshake_timeout_secs",
                json!(RADSEC_HANDSHAKE_TIMEOUT.as_secs()),
            ),
            (
                ".radsec_idle_timeout_secs",
                json!(RADSEC_IDLE_TIMEOUT.as_secs()),
            ),
            (".radsec_max_connections", json!(RADSEC_MAX_CONNECTIONS)),
        ] {
            assert_eq!(listed[path], value, "{path}");
        }
    }
}

// ---------------------------------------------------------------------------
// Unknown keys, in every block the probe finds
// ---------------------------------------------------------------------------

/// The key the generated document uses in a map.
const MAP_KEY: &str = "entry";

/// A document with every field of every block, built from the probe's
/// answers, so a new block or field is covered without a change here. Every
/// free string is `text`.
fn full_document(nodes: &Nodes, path: &str, text: &str) -> Value {
    match &nodes[path].kind {
        Kind::Bool => json!(true),
        Kind::Int(_) | Kind::Any => json!(1),
        Kind::Str => json!(text),
        Kind::Enum(variants) => json!(variants[0]),
        Kind::Seq => json!([full_document(nodes, &format!("{path}[]"), text)]),
        Kind::Map => json!({MAP_KEY: full_document(nodes, &format!("{path}.*"), text)}),
        Kind::Struct(fields) => fields
            .iter()
            .map(|f| {
                let value = full_document(nodes, &format!("{path}.{f}"), text);
                ((*f).to_string(), value)
            })
            .collect::<serde_json::Map<_, _>>()
            .into(),
    }
}

/// The blocks: probe path and field names.
fn blocks(nodes: &Nodes) -> Vec<(&str, &'static [&'static str])> {
    let found: Vec<_> = nodes
        .iter()
        .filter_map(|(path, node)| match node.kind {
            Kind::Struct(fields) => Some((path.as_str(), fields)),
            _ => None,
        })
        .collect();
    assert!(found.len() >= 25, "only {} blocks probed", found.len());
    found
}

/// The block at a probe path in a [`full_document`].
fn block_mut<'v>(document: &'v mut Value, path: &str) -> &'v mut serde_json::Map<String, Value> {
    let pointer = path
        .replace(".*", &format!("/{MAP_KEY}"))
        .replace("[]", "/0")
        .replace('.', "/");
    document
        .pointer_mut(&pointer)
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| panic!("no block at {path}"))
}

/// A key of a block as an error message writes it.
fn shown(path: &str, key: &str) -> String {
    let path = path
        .replace(".*", &format!(".{MAP_KEY}"))
        .replace("[]", "[0]");
    format!("{path}.{key}").trim_start_matches('.').to_string()
}

/// `Config::from_json` refuses `document` for the key `expected` alone, and
/// no form of the error has `text`.
fn assert_refused_for(document: &Value, expected: &str, text: &str) {
    match Config::from_json(&document.to_string()) {
        Err(ConfigError::UnknownKeys(keys)) => {
            assert_eq!(keys.paths(), [expected]);
            let e = ConfigError::UnknownKeys(keys);
            assert!(
                !format!("{e} {e:?} {e:#?}").contains(text),
                "{expected}: the error quotes a value"
            );
        }
        Err(_) => panic!("{expected}: refused, but not as an unknown key"),
        Ok(_) => panic!("{expected}: loaded"),
    }
}

/// An added key is refused in every block, whatever its value. `$schema` is
/// allowed only at the root.
#[test]
fn an_unknown_key_is_refused_in_every_block() {
    let nodes = facts().nodes;
    let text = runtime_secret();
    let full = full_document(&nodes, "", &text);
    assert!(
        strict_json::from_str::<Config>(&full.to_string()).is_ok(),
        "the document without unknown keys does not parse"
    );
    for (path, _) in blocks(&nodes) {
        for value in [
            json!(text),
            json!({"a": [text]}),
            json!([[text]]),
            json!(null),
        ] {
            let mut document = full.clone();
            block_mut(&mut document, path).insert("unknown".into(), value);
            assert_refused_for(&document, &shown(path, "unknown"), &text);
        }
        let mut document = full.clone();
        block_mut(&mut document, path).insert("$schema".into(), json!(text));
        if path.is_empty() {
            assert!(strict_json::from_str::<Config>(&document.to_string()).is_ok());
        } else {
            assert_refused_for(&document, &shown(path, "$schema"), &text);
        }
    }
}

/// Every key of every block, misspelled or in capitals, is refused by name:
/// a setting never falls back to its default, and a required key is not
/// reported as merely missing.
#[test]
fn every_misspelled_key_is_refused_by_path() {
    let nodes = facts().nodes;
    let text = runtime_secret();
    let full = full_document(&nodes, "", &text);
    let mut checked = 0;
    for (path, fields) in blocks(&nodes) {
        for field in fields {
            for wrong in [format!("{field}x"), field.to_uppercase()] {
                let mut document = full.clone();
                let block = block_mut(&mut document, path);
                let value = block.remove(*field).unwrap();
                assert!(block.insert(wrong.clone(), value).is_none());
                assert_refused_for(&document, &shown(path, &wrong), &text);
                checked += 1;
            }
        }
    }
    assert!(checked >= 300, "only {checked} keys checked");
}

/// A comment is accepted in every block, also under the name of a real key.
#[test]
fn a_comment_key_is_accepted_in_every_block() {
    let nodes = facts().nodes;
    let mut document = full_document(&nodes, "", "text");
    for (path, fields) in blocks(&nodes) {
        let block = block_mut(&mut document, path);
        block.insert("_comment".into(), json!({"any": ["thing", null]}));
        block.insert("_".into(), json!(1));
        for field in fields {
            block.insert(format!("_{field}"), json!(null));
        }
        if let Err(e) = strict_json::from_str::<Config>(&document.to_string()) {
            panic!("{path}: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Drift, at every place in the schema
// ---------------------------------------------------------------------------

/// Pointers of every object of the schema that has `properties`, except the
/// `if`/`then`/`else` rules, which describe no block.
fn schema_objects(node: &Value, pointer: &str, found: &mut Vec<String>) {
    let Some(object) = node.as_object() else {
        return;
    };
    if let Some(properties) = object.get("properties").and_then(Value::as_object) {
        found.push(pointer.to_string());
        for (name, value) in properties {
            schema_objects(value, &format!("{pointer}/properties/{name}"), found);
        }
    }
    for key in ["items", "additionalProperties"] {
        if let Some(value) = object.get(key) {
            schema_objects(value, &format!("{pointer}/{key}"), found);
        }
    }
    if let Some(definitions) = object.get("definitions").and_then(Value::as_object) {
        for (name, value) in definitions {
            schema_objects(value, &format!("{pointer}/definitions/{name}"), found);
        }
    }
}

/// [`comparison_reports_drift`] shows each kind of drift once; this shows
/// that no block or property of the schema is outside the comparison.
#[test]
fn drift_is_reported_at_every_block_and_property() {
    let facts = facts();
    let good = schema();
    let mut pointers = Vec::new();
    schema_objects(&good, "", &mut pointers);
    assert!(pointers.len() >= 20, "only {} objects", pointers.len());
    let reported = |pointer: &str, what: &str, change: &dyn Fn(&mut Value)| {
        let mut changed = good.clone();
        change(changed.pointer_mut(pointer).unwrap());
        assert!(
            !differences(&changed, &facts).is_empty(),
            "{pointer}: {what}: not reported"
        );
    };
    for pointer in &pointers {
        reported(pointer, "keys allowed", &|o| {
            o["additionalProperties"] = json!(true)
        });
        reported(pointer, "comments refused", &|o| {
            o["patternProperties"] = json!({})
        });
        reported(pointer, "property added", &|o| {
            o["properties"]["bogus"] = json!({"type": "string"});
        });
        let object = good.pointer(pointer).unwrap();
        for name in object["properties"].as_object().unwrap().keys() {
            reported(pointer, &format!("{name} removed"), &|o| {
                o["properties"].as_object_mut().unwrap().remove(name);
            });
            if name != "$schema" {
                reported(pointer, &format!("{name} retyped"), &|o| {
                    o["properties"][name] = json!({"type": "number"});
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Documents against the schema
// ---------------------------------------------------------------------------

/// Where `value` breaks the schema `node`, by path and without values. Only
/// the keywords `config.schema.json` uses; another one is a problem too, so
/// that it is not skipped unseen. `format` is not checked.
fn schema_problems(root: &Value, node: &Value, value: &Value, path: &str) -> Vec<String> {
    let Some(keywords) = node.as_object() else {
        // `false` allows nothing.
        return if node == false {
            vec![format!("{path}: not allowed")]
        } else {
            Vec::new()
        };
    };
    let mut problems = Vec::new();
    let mut below = Vec::new();
    for (keyword, rule) in keywords {
        if let Some(nested) = nested_problems(root, keywords, keyword, value, path) {
            below.extend(nested);
        } else if !keyword_holds(root, keyword, rule, value, path) {
            problems.push(format!("{path}: {keyword}"));
        }
    }
    problems.extend(below);
    problems
}

/// The problems below a keyword that applies other schemas to `value` or its
/// members; `None` for any other keyword.
fn nested_problems(
    root: &Value,
    keywords: &serde_json::Map<String, Value>,
    keyword: &str,
    value: &Value,
    path: &str,
) -> Option<Vec<String>> {
    let rule = &keywords[keyword];
    let members = || value.as_object().into_iter().flatten();
    let member_problems = |rule: &Value, name: &str, member: &Value| {
        schema_problems(root, rule, member, &format!("{path}.{name}"))
    };
    let problems = match keyword {
        "$ref" => {
            let target = rule.as_str().unwrap().strip_prefix('#').unwrap();
            schema_problems(root, root.pointer(target).unwrap(), value, path)
        }
        "if" => {
            let holds = schema_problems(root, rule, value, path).is_empty();
            keywords
                .get(if holds { "then" } else { "else" })
                .map(|branch| schema_problems(root, branch, value, path))
                .unwrap_or_default()
        }
        "items" => {
            let items = value.as_array().into_iter().flatten().enumerate();
            items
                .flat_map(|(i, item)| schema_problems(root, rule, item, &format!("{path}[{i}]")))
                .collect()
        }
        "properties" => members()
            .filter_map(|(name, member)| Some((rule.get(name)?, name, member)))
            .flat_map(|(rule, name, member)| member_problems(rule, name, member))
            .collect(),
        "additionalProperties" => {
            let comments = keywords.contains_key("patternProperties");
            let listed = |name: &str| {
                let properties = keywords.get("properties");
                properties.is_some_and(|p| p.get(name).is_some())
            };
            members()
                .filter(|(name, _)| !listed(name) && !(comments && name.starts_with('_')))
                .flat_map(|(name, member)| member_problems(rule, name, member))
                .collect()
        }
        _ => return None,
    };
    Some(problems)
}

/// Whether `value` satisfies a keyword that [`nested_problems`] leaves.
fn keyword_holds(root: &Value, keyword: &str, rule: &Value, value: &Value, path: &str) -> bool {
    let valid = |node: &Value| schema_problems(root, node, value, path).is_empty();
    match keyword {
        "type" => match rule {
            Value::Array(types) => types.iter().any(|t| has_type(value, t)),
            _ => has_type(value, rule),
        },
        "enum" => rule.as_array().unwrap().contains(value),
        "const" => rule == value,
        "anyOf" => rule.as_array().unwrap().iter().any(valid),
        "oneOf" => rule.as_array().unwrap().iter().filter(|n| valid(n)).count() == 1,
        "minimum" => value.as_u64().is_none_or(|n| n >= rule.as_u64().unwrap()),
        "maximum" => value.as_u64().is_none_or(|n| n <= rule.as_u64().unwrap()),
        "minLength" => value
            .as_str()
            .is_none_or(|s| s.chars().count() as u64 >= rule.as_u64().unwrap()),
        "required" => value.as_object().is_none_or(|o| {
            let names = rule.as_array().unwrap();
            names.iter().all(|n| o.contains_key(n.as_str().unwrap()))
        }),
        "patternProperties" => *rule == json!({"^_": {}}),
        "$schema" | "$id" | "title" | "description" | "default" | "examples" | "definitions"
        | "deprecated" | "format" | "then" | "else" => true,
        _ => false,
    }
}

fn has_type(value: &Value, name: &Value) -> bool {
    match name.as_str().unwrap() {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_u64() || value.is_i64(),
        "string" => value.is_string(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        _ => false,
    }
}

/// The example the binary writes for a missing file has every key the schema
/// lists for its blocks, in the schema's terms (the file has `null` for unset
/// options), and only keys the server knows. A key added to it is noticed.
#[test]
fn generated_example_is_valid_against_the_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .arg(&path)
        .env_remove("POLICY_FILE")
        .output()
        .expect("run usg-radius");
    assert_eq!(out.status.code(), Some(1));
    let written = std::fs::read_to_string(&path).unwrap();
    if let Err(e) = strict_json::from_str::<Config>(&written) {
        panic!("{e}");
    }

    let schema = schema();
    let mut example: Value = serde_json::from_str(&written).unwrap();
    let problems = schema_problems(&schema, &schema, &example, "");
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
    let listed = schema["properties"].as_object().unwrap();
    for key in listed.keys().filter(|k| *k != "$schema") {
        assert!(example.get(key).is_some(), "{key}: not in the example");
    }

    example["clients"][0]["unknown"] = json!(1);
    assert_eq!(
        schema_problems(&schema, &schema, &example, ""),
        [".clients[0].unknown: not allowed"]
    );
}

/// The shipped configurations are valid against the schema, not only loaded
/// by the server: an editor that uses the schema shows no error in them.
#[test]
fn shipped_configurations_are_valid_against_the_schema() {
    let schema = schema();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut paths = vec![root.join("config.example.json")];
    for dir in ["examples", "examples/configs", "tests/interop/usg-radius"] {
        let entries = std::fs::read_dir(root.join(dir)).unwrap();
        paths.extend(entries.map(|e| e.unwrap().path()).filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy();
            // Policy files have no schema; `shipped_configs.rs` loads them.
            name.ends_with(".json")
                && !name.starts_with("access-policy")
                && !name.starts_with("policy")
        }));
    }
    assert!(paths.len() >= 18, "only {} files found", paths.len());
    let mut problems = Vec::new();
    for path in paths {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        problems.extend(schema_problems(&schema, &schema, &value, &name));
    }
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}
