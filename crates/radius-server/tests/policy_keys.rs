//! An unknown key is refused in every object of the two policy files, and a
//! comment is accepted there. A misspelled `condition` or `enabled` would
//! otherwise widen access.

use radius_server::{AccessPolicy, ContextSources, PolicyConfig};
use serde::Serialize;
use serde_json::{Map, Value, json};

/// Every field of `PolicyConfig` and every condition type.
fn policy() -> Value {
    let attr =
        json!({"type": "attr", "attribute": "User-Name", "operator": "equals", "value": "v"});
    json!({
        "policy_sets": [{
            "id": "s", "name": "s", "enabled": true,
            "condition": {"type": "all", "conditions": [
                {"type": "any", "conditions": [attr]},
                {"type": "not", "condition": {"type": "always"}},
                {"type": "present", "attribute": "NAS-Port-Type"},
            ]},
            "rules": [{
                "id": "r", "name": "r", "enabled": true, "condition": attr, "profile": "p",
            }],
        }],
        "authz_profiles": [{
            "id": "p", "name": "p", "effect": "accept", "reply_message": "m",
            "attributes": [{"name": "Session-Timeout", "value": "60"}],
        }],
        "default_profile": "p",
    })
}

/// Every field of `AccessPolicy`.
fn access_policy() -> Value {
    json!({
        "version": "1",
        "statements": [{
            "sid": "a", "effect": "Allow", "action": ["radius:*"], "resource": ["*"],
            "condition": [
                {"operator": "IpAddress", "key": "request:SourceIp", "values": ["192.0.2.0/24"]},
            ],
        }],
    })
}

/// JSON pointer and message path of every object in `value`.
fn objects(value: &Value, pointer: String, path: String, found: &mut Vec<(String, String)>) {
    match value {
        Value::Object(object) => {
            for (key, member) in object {
                objects(member, format!("{pointer}/{key}"), join(&path, key), found);
            }
            found.push((pointer, path));
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                objects(
                    item,
                    format!("{pointer}/{i}"),
                    format!("{path}[{i}]"),
                    found,
                );
            }
        }
        _ => {}
    }
}

fn join(path: &str, key: &str) -> String {
    format!("{path}.{key}").trim_start_matches('.').to_string()
}

fn check<T: Serialize>(document: &Value, load: impl Fn(&str) -> Result<T, String>) {
    let changed = |pointer: &str, change: &dyn Fn(&mut Map<String, Value>)| {
        let mut copy = document.clone();
        change(copy.pointer_mut(pointer).unwrap().as_object_mut().unwrap());
        load(&copy.to_string())
    };
    let refused = |result: Result<T, String>, path: &str| match result {
        Err(e) => assert!(
            e.starts_with(&format!("unknown keys: {path} (")),
            "{path}: {e}"
        ),
        Ok(_) => panic!("{path}: loaded"),
    };

    // A field added to the structs shows up here, so the document stays full.
    let loaded = load(&document.to_string()).unwrap();
    assert_eq!(&serde_json::to_value(&loaded).unwrap(), document);

    let mut found = Vec::new();
    objects(document, String::new(), String::new(), &mut found);
    for (pointer, path) in found {
        let result = changed(&pointer, &|o| {
            o.insert("unknown".into(), json!({"a": [1]}));
        });
        refused(result, &join(&path, "unknown"));

        let result = changed(&pointer, &|o| {
            o.insert("_comment".into(), json!({"a": [1]}));
        });
        assert!(result.is_ok(), "{path}: comment refused");

        let object = document.pointer(&pointer).unwrap().as_object().unwrap();
        for key in object.keys() {
            let wrong = format!("{key}x");
            let result = changed(&pointer, &|o| {
                let value = o.remove(key).unwrap();
                o.insert(wrong.clone(), value);
            });
            refused(result, &join(&path, &wrong));
        }
    }
}

#[test]
fn policy_file_refuses_unknown_and_misspelled_keys_everywhere() {
    check(&policy(), PolicyConfig::from_json);
}

#[test]
fn access_policy_refuses_unknown_and_misspelled_keys_everywhere() {
    check(&access_policy(), |json| {
        AccessPolicy::from_json(json, ContextSources::default())
    });
}
