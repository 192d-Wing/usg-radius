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
