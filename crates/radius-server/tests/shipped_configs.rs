//! Every configuration and policy the repository ships, and the JSON in its
//! user documentation, has only keys the server knows. The shipped server
//! configurations pass `usg-radius --validate`, the access and authorization
//! policies load as the server loads them, and the management API accepts the CoA
//! request bodies.
//!
//! Of a configuration in the documentation or in the Kubernetes Secret only the
//! keys are checked: it may lack required fields, use `${VAR}` or hold
//! placeholders. Assert messages about configurations name the file and the keys,
//! never a value.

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

/// Whether `object` is a body for `POST /api/v1/coa`. Both keys are required there
/// and neither is a configuration key, so a body with one of them misspelled is
/// still taken for one.
fn is_coa_body(object: &serde_json::Map<String, Value>) -> bool {
    ["nas", "action"].iter().any(|k| object.contains_key(*k))
}

/// `Some(reason)` if `POST /api/v1/coa` refuses `json`: an unknown or missing key,
/// or a value that it does not accept. The management API itself judges the body.
/// No NAS is connected, so the answer to a good one is that the NAS is not.
#[cfg(all(feature = "observability", feature = "tls"))]
#[path = "support/management.rs"]
mod management;

#[cfg(all(feature = "observability", feature = "tls"))]
fn refused_coa_body(json: &str) -> Option<String> {
    use radius_server::coa::NasRegistry;
    use radius_server::state::{MemoryStateBackend, SharedSessionManager};
    use std::{
        net::TcpListener,
        sync::{Arc, RwLock},
        time::Duration,
    };

    let dir = tempfile::tempdir().unwrap();
    let pki = management::ManagementPki::new(dir.path());
    let path = dir.path().join("policy.json");
    let config = Config {
        mgmt: Some(serde_json::from_value(pki.config(&path, false)).unwrap()),
        ..Config::default()
    };
    let policy = AccessPolicy::from_json(
        r#"{"statements":[{"effect":"Allow","action":["radius:SendCoA"],"resource":["*"]}]}"#,
        ContextSources {
            client_certificate: true,
            trust_forwarded_identity: false,
        },
    )
    .unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let listener = rt.spawn(async move {
        radius_server::start_mgmt_server(
            Arc::new(config),
            Arc::new(SharedSessionManager::new(Arc::new(
                MemoryStateBackend::new(),
            ))),
            Arc::new(RwLock::new(PolicyConfig::default())),
            None,
            radius_server::MgmtSecurity {
                access_policy: Some(Arc::new(RwLock::new(Arc::new(policy)))),
                ..Default::default()
            },
            None,
            Arc::new(NasRegistry::default()),
            ([127, 0, 0, 1], port).into(),
        )
        .await
        .map_err(|error| error.to_string())
    });
    let request = format!(
        "POST /api/v1/coa HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    let response = (0..40)
        .find_map(|_| {
            std::thread::sleep(Duration::from_millis(10));
            pki.request(port, &request)
        })
        .expect("management fixture did not respond");
    listener.abort();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    let status = headers
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("HTTP/1.1 ");
    let accepted = status.starts_with("404") && body.contains("is not connected");
    (!accepted).then(|| format!("{status}: {}", body.trim_end()))
}

#[cfg(not(all(feature = "observability", feature = "tls")))]
fn refused_coa_body(_json: &str) -> Option<String> {
    None
}

fn assert_none(problems: &[String]) {
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
}

/// The configurations and policies that the repository ships as files.
fn shipped_files() -> Vec<PathBuf> {
    let mut paths = vec![root().join("config.example.json")];
    for dir in ["examples", "examples/configs", "tests/interop/usg-radius"] {
        paths.extend(files(dir, "json"));
    }
    paths
}

/// The names of the `${NAME}` references in `value`, comments (`_` keys) left out.
#[cfg(all(feature = "tls", unix))]
fn env_references(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::Object(object) => object
            .iter()
            .filter(|(key, _)| !key.starts_with('_'))
            .for_each(|(_, v)| env_references(v, names)),
        Value::Array(values) => values.iter().for_each(|v| env_references(v, names)),
        Value::String(text) => names.extend(
            text.split("${")
                .skip(1)
                .filter_map(|rest| rest.split_once('}'))
                .map(|(name, _)| name.to_owned()),
        ),
        _ => {}
    }
}

/// Run `usg-radius --validate` with only `names` in the environment, each with
/// some value. `Err` is what the server wrote to stderr.
#[cfg(all(feature = "tls", unix))]
fn validate<'a>(path: &Path, names: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .arg("--validate")
        .arg(path)
        .env_clear()
        .envs(names.map(|name| (name, format!("value-of-{name}"))))
        .output()
        .unwrap();
    if output.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&output.stderr).into_owned())
}

/// Every shipped server configuration loads when the variables that it names are
/// set, and without any one of them the error names that variable. A process for
/// each load, because tests share one environment.
///
/// Only the builds that support every other block: without `revocation`, a file
/// with that block must be refused for that reason.
#[cfg(all(feature = "tls", unix))]
#[test]
fn shipped_configurations_load() {
    let mut loaded = 0;
    let mut problems = Vec::new();
    for path in shipped_files() {
        let name = path.file_name().unwrap().to_string_lossy();
        if name.starts_with("access-policy") || name.starts_with("policy") {
            continue;
        }
        let config: Value = serde_json::from_str(&read(&path)).unwrap();
        let mut names = BTreeSet::new();
        env_references(&config, &mut names);

        let result = validate(&path, names.iter());
        if !cfg!(feature = "revocation") && !config["eap"]["tls"]["revocation"].is_null() {
            let refused = result.expect_err(&name);
            assert!(
                refused.contains("`revocation` feature"),
                "{name}: {refused}"
            );
            continue;
        }
        loaded += 1;
        if let Err(e) = result {
            problems.push(format!("{}: {e}", path.display()));
            continue;
        }
        for missing in &names {
            match validate(&path, names.iter().filter(|n| *n != missing)) {
                Err(e) if e.contains(missing.as_str()) => {}
                Err(e) => problems.push(format!("{name} without {missing}: {e}")),
                Ok(()) => problems.push(format!("{name} loads without {missing}")),
            }
        }
    }
    assert_none(&problems);
    assert!(loaded >= 15, "only {loaded} configurations loaded");
}

/// The container image ships this file: it has no secret of its own, and no
/// client network that holds every address.
#[test]
fn the_container_example_has_no_default_secret_or_open_client() {
    let config: Value =
        serde_json::from_str(&read(&root().join("examples/configs/docker.json"))).unwrap();
    let is_reference = |v: &Value| {
        v.as_str()
            .and_then(|s| s.strip_prefix("${")?.strip_suffix('}'))
            .is_some_and(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    };
    assert!(is_reference(&config["secret"]), "secret");
    let clients = config["clients"].as_array().unwrap();
    let users = config["users"].as_array().unwrap();
    assert!(!clients.is_empty() && !users.is_empty());
    for client in clients {
        let address = client["address"].as_str().unwrap();
        assert!(is_reference(&client["secret"]), "secret of {address}");
        assert!(!address.ends_with("/0"), "{address} is open to everyone");
    }
    for user in users {
        assert!(is_reference(&user["password"]), "password of a user");
    }
}

/// These files are complete, so each one must also parse.
#[test]
fn shipped_files_have_only_known_keys() {
    let paths = shipped_files();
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
    let mut coa_bodies = 0;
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
            } else if is_coa_body(&object) {
                coa_bodies += 1;
                refused_coa_body(&json)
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
    assert!(coa_bodies >= 1, "no CoA request body found");
}

/// The check of the documented CoA bodies notices each kind of mistake.
#[cfg(all(feature = "observability", feature = "tls"))]
#[test]
fn a_wrong_coa_body_is_noticed() {
    let good = r#"{"nas": "n", "action": "coa", "user_name": "u",
        "changes": [{"name": "Session-Timeout", "value": "600"}]}"#;
    assert_eq!(refused_coa_body(good), None);
    for (right, wrong, reason) in [
        (r#""nas""#, r#""nass""#, "unknown field `nass`"),
        (r#""action""#, r#""acton""#, "unknown field `acton`"),
        (
            r#""user_name""#,
            r#""username""#,
            "unknown field `username`",
        ),
        (r#""changes""#, r#""change""#, "unknown field `change`"),
        (r#""value""#, r#""val""#, "unknown field `val`"),
        ("Session-Timeout", "Session-Timeot", "Session-Timeot"),
        ("600", "ten", "Session-Timeout"),
    ] {
        let json = good.replace(right, wrong);
        let object: Value = serde_json::from_str(&json).unwrap();
        assert!(is_coa_body(object.as_object().unwrap()), "{wrong}");
        let refused = refused_coa_body(&json).expect(wrong);
        assert!(refused.contains(reason), "{wrong}: {refused}");
    }
}
