//! Every configuration and policy the repository ships, and the JSON in its
//! user documentation, has only keys the server knows. The access and
//! authorization policies among them also load as the server loads them.
//!
//! Of a configuration only the keys are checked: a document may lack required
//! fields, use `${VAR}` or hold placeholders. Assert messages about
//! configurations name the file and the keys, never a value.

use radius_server::strict_json::{self, StrictJsonError};
use radius_server::{AccessPolicy, Config, ContextSources, PolicyConfig};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The files with extension `ext` directly in `dir`.
fn files(dir: &str, ext: &str) -> Vec<PathBuf> {
    let dir = root().join(dir);
    let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == ext))
        .collect();
    found.sort();
    found
}

/// `Some(message)` if `json` has keys that `T` does not know.
fn unknown_keys<T: serde::de::DeserializeOwned>(json: &str) -> Option<String> {
    match strict_json::from_str::<T>(json) {
        Err(StrictJsonError::UnknownKeys(keys)) => Some(keys.to_string()),
        _ => None,
    }
}

/// Load an access policy for every kind of management listener.
fn load_access_policy(json: &str) -> Result<(), String> {
    for client_certificate in [false, true] {
        for trust_forwarded_identity in [false, true] {
            let sources = ContextSources {
                client_certificate,
                trust_forwarded_identity,
            };
            AccessPolicy::from_json(json, sources).map_err(|e| format!("{sources:?}: {e}"))?;
        }
    }
    Ok(())
}

fn assert_none(problems: &[String]) {
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

/// These files are complete, so each one must also parse.
#[test]
fn shipped_files_have_only_known_keys() {
    let mut paths = vec![root().join("config.example.json")];
    for dir in ["examples", "examples/configs", "tests/interop/usg-radius"] {
        paths.extend(files(dir, "json"));
    }
    assert!(paths.len() >= 20, "only {} files found", paths.len());

    let mut access_policies = 0;
    let mut authorization_policies = 0;
    let mut problems = Vec::new();
    for path in paths {
        let text = read(&path);
        let name = path.file_name().unwrap().to_string_lossy();
        let result = if name.starts_with("access-policy") {
            access_policies += 1;
            load_access_policy(&text)
        } else if name.starts_with("policy") {
            authorization_policies += 1;
            PolicyConfig::from_json(&text).map(|_| ())
        } else {
            strict_json::from_str::<Config>(&text)
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        if let Err(e) = result {
            problems.push(format!("{}: {e}", path.display()));
        }
    }
    assert_none(&problems);
    assert!(access_policies >= 1, "no access policy found");
    assert!(
        authorization_policies >= 2,
        "only {authorization_policies} authorization policies found"
    );
}

#[test]
fn kubernetes_secret_config_has_only_known_keys() {
    let yaml = read(&root().join("deploy/base/radius-config.secret.yaml"));
    let (_, block) = yaml
        .split_once("  config.json: |\n")
        .expect("the config.json block");
    let json: String = block
        .lines()
        .take_while(|l| l.trim().is_empty() || l.starts_with("    "))
        .flat_map(|l| [l, "\n"])
        .collect();
    if let Err(e) = strict_json::from_str::<Config>(&json) {
        panic!("{e}");
    }
}

/// Markdown files under `dir`. `development` holds plans and history.
fn markdown(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if !name.starts_with('.') && name != "node_modules" && name != "development" {
                markdown(&path, found);
            }
        } else if name.ends_with(".md") {
            found.push(path);
        }
    }
}

/// The ` ```json ` blocks of a page with their line numbers, without `//`
/// comments, and wrapped in `{}` when only members are shown.
fn json_blocks(text: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (index, line) in text.lines().enumerate() {
        match &mut open {
            None if line.trim() == "```json" => open = Some((index + 1, String::new())),
            None => {}
            Some((_, body)) if line.trim() != "```" => {
                body.push_str(line.split("  // ").next().unwrap_or(line));
                body.push('\n');
            }
            Some(_) => {
                let (start, body) = open.take().unwrap();
                let whole = body.trim_start().starts_with(['{', '[']);
                blocks.push((start, if whole { body } else { format!("{{{body}}}") }));
            }
        }
    }
    blocks
}

/// Every property name in the schema, whatever its block.
fn property_names(schema: &Value, names: &mut BTreeSet<String>) {
    match schema {
        Value::Object(object) => {
            for (key, value) in object {
                if key == "properties"
                    && let Some(properties) = value.as_object()
                {
                    names.extend(properties.keys().cloned());
                }
                property_names(value, names);
            }
        }
        Value::Array(values) => values.iter().for_each(|v| property_names(v, names)),
        _ => {}
    }
}

#[test]
fn documented_json_has_only_known_keys() {
    let schema: Value = serde_json::from_str(&read(&root().join("config.schema.json"))).unwrap();
    let config_keys = schema["properties"].as_object().unwrap();
    let mut all_names = BTreeSet::new();
    property_names(&schema, &mut all_names);

    let mut pages = vec![root().join("README.md")];
    markdown(&root().join("deploy"), &mut pages);
    markdown(&root().join("docs"), &mut pages);

    let mut checked = 0;
    let mut policies = 0;
    let mut problems = Vec::new();
    for page in pages {
        for (line, json) in json_blocks(&read(&page)) {
            // Excerpts with `...` or several documents do not parse.
            let Ok(Value::Object(object)) = serde_json::from_str(&json) else {
                continue;
            };
            let has = |key: &str| object.contains_key(key);
            let unknown = if has("statements") {
                policies += 1;
                load_access_policy(&json).err()
            } else if has("policy_sets") {
                policies += 1;
                PolicyConfig::from_json(&json).err()
            } else if object.keys().any(|k| config_keys.contains_key(k)) {
                unknown_keys::<Config>(&json)
            } else if has("event_type") {
                continue; // an audit log record
            } else {
                // The inside of some block: its first level only.
                let stray: Vec<&str> = object
                    .keys()
                    .filter(|k| !all_names.contains(*k) && !k.starts_with('_'))
                    .map(String::as_str)
                    .collect();
                (!stray.is_empty()).then(|| stray.join(", "))
            };
            checked += 1;
            if let Some(keys) = unknown {
                problems.push(format!("{}:{line}: {keys}", page.display()));
            }
        }
    }
    assert_none(&problems);
    assert!(checked >= 90, "only {checked} blocks checked");
    assert!(policies >= 1, "no policy found");
}
