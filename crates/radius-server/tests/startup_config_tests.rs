//! SEC-009: the `usg-radius` binary never replaces an existing
//! configuration file. A file that fails to load or validate is reported,
//! left byte-identical, and the process exits 1. A missing file gets an
//! example whose secrets are CHANGE_ME placeholders, the process exits
//! non-zero, and the written file is refused on the next load.

use radius_server::config::{Config, ConfigError, PLACEHOLDER_PREFIX};
use std::process::{Command, Output};

fn run(path: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .arg(path)
        .env("RUST_LOG", "info")
        .output()
        .expect("run usg-radius")
}

/// A runtime-built value so no credential literal appears in source.
fn runtime_secret(tag: &str) -> String {
    format!("startup-{tag}-{}", std::process::id())
}

#[test]
fn invalid_existing_config_is_left_untouched_and_exits_1() {
    let dir = tempfile::tempdir().unwrap();
    let unset_var = format!("USG_RADIUS_SEC009_UNSET_{}", std::process::id());
    let cases = [
        ("parse", "{ this is not json".to_string()),
        (
            "placeholder",
            serde_json::json!({"secret": format!("{PLACEHOLDER_PREFIX}_{}", runtime_secret("p"))})
                .to_string(),
        ),
        (
            "unset-var",
            serde_json::json!({
                "secret": runtime_secret("s"),
                "users": [{"username": "u", "password": format!("${{{unset_var}}}")}],
            })
            .to_string(),
        ),
    ];
    for (name, contents) in cases {
        let path = dir.path().join(format!("{name}.json"));
        std::fs::write(&path, &contents).unwrap();
        let out = run(&path);
        assert_eq!(out.status.code(), Some(1), "{name}: exit status");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            contents,
            "{name}: the existing file was modified"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("could not load"), "{name}: {stderr}");
    }
}

#[test]
fn missing_config_gets_a_placeholder_example_and_exits_nonzero() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let out = run(&path);
    assert!(!out.status.success(), "a generated example must not exit 0");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("CHANGE_ME"), "{stderr}");
    assert!(path.exists(), "the example was not written");
    match Config::from_file(&path) {
        Err(ConfigError::Invalid(msg)) => assert!(msg.contains("placeholder"), "{msg}"),
        Err(e) => panic!("expected a placeholder refusal, got {e}"),
        Ok(_) => panic!("the generated example loaded"),
    }
    // A second run finds the file, refuses it and leaves it as written.
    let written = std::fs::read(&path).unwrap();
    let out = run(&path);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read(&path).unwrap(), written);
}

// ---------------------------------------------------------------------------
// QA, final run (SEC-009 boundaries).
// ---------------------------------------------------------------------------

fn run_args(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .args(args)
        .env("RUST_LOG", "info")
        .output()
        .expect("run usg-radius")
}

/// The generated-example path exits exactly 1 (not merely non-zero), and
/// `--validate` on a missing file reports it and writes nothing.
#[test]
fn qa_missing_file_exit_code_is_1_and_validate_never_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("generated.json");
    let out = run(&path);
    assert_eq!(out.status.code(), Some(1), "example path exit status");
    assert!(path.exists());

    let missing = dir.path().join("validate-missing.json");
    let out = run_args(&[missing.as_os_str(), std::ffi::OsStr::new("--validate")]);
    assert_eq!(out.status.code(), Some(1), "--validate on a missing file");
    assert!(!missing.exists(), "--validate must not generate an example");
}

/// More existing-but-invalid files, each left byte-identical with exit 1:
/// a zero-length file, an empty `${VAR}` expansion in a user password, an
/// unset `${VAR}` in a proxy home-server secret, and a CHANGE_ME home-server
/// secret. None of the error output carries a value from the file.
#[test]
fn qa_more_invalid_existing_files_are_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let pid = std::process::id();
    let empty_var = format!("USG_RADIUS_QAF_EMPTY_{pid}");
    let unset_var = format!("USG_RADIUS_QAF_UNSET_{pid}");
    let secret = runtime_secret("qaf");
    let placeholder = format!("{PLACEHOLDER_PREFIX}_{}", runtime_secret("home"));
    let proxy = |home_secret: String| {
        serde_json::json!({
            "secret": secret,
            "proxy": {"enabled": false, "pools": [{"name": "p", "servers": [
                {"address": "192.0.2.10:1812", "secret": home_secret}
            ]}]},
        })
        .to_string()
    };
    let cases = [
        ("zero-length", String::new(), None),
        (
            "empty-var",
            serde_json::json!({
                "secret": secret,
                "users": [{"username": "u", "password": format!("${{{empty_var}}}")}],
            })
            .to_string(),
            Some("users[0].password"),
        ),
        (
            "unset-home",
            proxy(format!("${{{unset_var}}}")),
            Some("proxy.pools[0].servers[0].secret"),
        ),
        (
            "placeholder-home",
            proxy(placeholder.clone()),
            Some("proxy.pools[0].servers[0].secret"),
        ),
    ];
    for (name, contents, key) in cases {
        let path = dir.path().join(format!("{name}.json"));
        std::fs::write(&path, &contents).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
            .arg(&path)
            .env("RUST_LOG", "info")
            .env(&empty_var, "")
            .env_remove(&unset_var)
            .output()
            .expect("run usg-radius");
        assert_eq!(out.status.code(), Some(1), "{name}: exit status");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            contents,
            "{name}: the existing file was modified"
        );
        let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
        let all = String::from_utf8_lossy(&all);
        if let Some(key) = key {
            assert!(all.contains(key), "{name}: {all}");
        }
        assert!(!all.contains(&secret), "{name}: output echoes the secret");
        assert!(
            !all.contains(&placeholder),
            "{name}: output echoes the value"
        );
    }
}

/// An existing file the process cannot read (permission denied, not
/// NotFound) is not replaced: exit 1, contents and mode unchanged.
#[cfg(unix)]
#[test]
fn qa_unreadable_existing_file_is_not_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unreadable.json");
    let contents = serde_json::json!({"secret": runtime_secret("unreadable")}).to_string();
    std::fs::write(&path, &contents).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        // Running as root: permission bits do not apply; nothing to prove.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        return;
    }
    let out = run(&path);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(mode, 0o000, "the file's mode was changed");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
}

/// `create_new` does not follow a dangling symlink: a config path that is a
/// symlink to a missing target gets no example written through it (so a
/// planted link cannot direct the write elsewhere), and the process exits 1.
/// A path whose parent directory is missing also exits 1 and creates nothing.
#[cfg(unix)]
#[test]
fn qa_dangling_symlink_and_missing_parent_create_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("elsewhere.json");
    let link = dir.path().join("config.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let out = run(&link);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !target.exists(),
        "the example was written through the symlink"
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the symlink was replaced"
    );

    let nested = dir.path().join("no-such-dir").join("config.json");
    let out = run(&nested);
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.path().join("no-such-dir").exists());
}

/// CRYPTO-009: a mistyped secret in an existing file is reported by
/// category and position only. Neither the startup log/stderr nor the
/// `--validate` stderr quotes the value.
#[test]
fn parse_error_output_does_not_quote_the_value() {
    let dir = tempfile::tempdir().unwrap();
    let digits = format!("{}{}", 123_456, std::process::id());
    let word = runtime_secret("parse");
    let cases = [
        (
            "integer",
            format!("{{\"secret\": {digits}}}"),
            digits.clone(),
        ),
        (
            "string",
            format!("{{\"secret\": \"x\", \"auth_backend\": \"{word}\"}}"),
            word.clone(),
        ),
    ];
    for (name, contents, value) in cases {
        let path = dir.path().join(format!("{name}.json"));
        std::fs::write(&path, &contents).unwrap();
        for validate in [false, true] {
            let mut args = vec![path.as_os_str()];
            if validate {
                args.push(std::ffi::OsStr::new("--validate"));
            }
            let out = run_args(&args);
            assert_eq!(out.status.code(), Some(1), "{name}/{validate}");
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!all.contains(&value), "{name}/{validate}: {all}");
            assert!(all.contains("line 1, column"), "{name}/{validate}: {all}");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
    }
}

/// SEC-011: the generated example is created owner-only (0600).
#[cfg(unix)]
#[test]
fn generated_example_is_mode_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let out = run(&path);
    assert_eq!(out.status.code(), Some(1));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// Two proxy realm entries whose suffix patterns differ only in case select
/// the same realms (ASCII case-insensitive: RFC 7542 §3 MAY for all-ASCII
/// realms, folding per RFC 4343 §3), so
/// the second is unreachable: the binary refuses the file at load, exit 1,
/// leaves it byte-identical, and names both entries without echoing the
/// patterns or the secrets.
#[test]
fn proxy_realms_differing_only_in_case_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let secret = runtime_secret("realm-case");
    let home_secret = runtime_secret("realm-case-home");
    let contents = serde_json::json!({
        "secret": secret,
        "proxy": {
            "enabled": true,
            "pools": [{"name": "home", "servers": [
                {"address": "192.0.2.10:1812", "secret": home_secret}
            ]}],
            "realms": [
                {"name": "lower-entry", "match": {"type": "suffix", "pattern": "usg.test"}, "pool": "home"},
                {"name": "mixed-entry", "match": {"type": "suffix", "pattern": "USG.Test"}, "pool": "home"}
            ],
        },
    })
    .to_string();
    let path = dir.path().join("realm-case.json");
    std::fs::write(&path, &contents).unwrap();

    match Config::from_file(&path) {
        Err(ConfigError::Invalid(msg)) => {
            assert!(msg.contains("'lower-entry' and 'mixed-entry'"), "{msg}")
        }
        Err(e) => panic!("expected a validation refusal, got {e}"),
        Ok(_) => panic!("a case-duplicate realm config loaded"),
    }

    let out = run(&path);
    assert_eq!(out.status.code(), Some(1), "exit status");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        contents,
        "the existing file was modified"
    );
    let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
    let all = String::from_utf8_lossy(&all);
    assert!(all.contains("mixed-entry"), "{all}");
    assert!(!all.contains("USG.Test"), "output echoes the pattern");
    assert!(!all.contains(&secret), "output echoes the secret");
    assert!(!all.contains(&home_secret), "output echoes the home secret");
}

/// The log of a server started with this `mgmt` block and an access policy
/// that requires a group, up to the line that says the management API starts.
#[cfg(feature = "observability")]
fn mgmt_startup_log(trust_forwarded_identity: Option<bool>) -> String {
    // The RADIUS port is free when chosen, but another process can take it
    // before the server binds it, which stops the server.
    let mut log = String::new();
    for _ in 0..3 {
        let started;
        (started, log) = try_mgmt_startup_log(trust_forwarded_identity);
        if started {
            return log;
        }
    }
    panic!("the management API did not start:\n{log}");
}

#[cfg(feature = "observability")]
fn try_mgmt_startup_log(trust_forwarded_identity: Option<bool>) -> (bool, String) {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("access-policy.json");
    std::fs::write(
        &policy,
        serde_json::json!({"statements": [{
            "effect": "Allow", "action": ["radius:*"], "resource": ["*"],
            "condition": [
                {"operator": "StringEquals", "key": "identity:Group", "values": ["operators"]}
            ],
        }]})
        .to_string(),
    )
    .unwrap();
    let mut mgmt = serde_json::json!({"access_policy_file": policy});
    if let Some(trust) = trust_forwarded_identity {
        mgmt["trust_forwarded_identity"] = trust.into();
    }
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .unwrap()
        .port();
    let config = dir.path().join("config.json");
    std::fs::write(
        &config,
        serde_json::json!({
            "secret": runtime_secret("mgmt"), "transport": "udp-insecure",
            "listen_address": "127.0.0.1", "listen_port": port, "accounting_port": "disabled",
            "mgmt": mgmt,
        })
        .to_string(),
    )
    .unwrap();

    // Port 0: the test needs the log, not a known address.
    let mut child = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .arg(&config)
        .env("RUST_LOG", "info")
        .env("HEALTH_PORT", "0")
        .env("METRICS_PORT", "0")
        .env("MGMT_PORT", "0")
        .stdout(Stdio::piped())
        .spawn()
        .expect("run usg-radius");
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut log = String::new();
    let mut started = false;
    while !started && let Ok(line) = rx.recv_timeout(Duration::from_secs(30)) {
        started = line.contains("Starting management API on");
        log.push_str(&line);
        log.push('\n');
    }
    let _ = child.kill();
    let _ = child.wait();
    (started, log)
}

/// The warnings about forwarded identity headers reach the log of the binary,
/// which loads its configuration before it sets up logging.
#[cfg(feature = "observability")]
#[test]
fn mgmt_forwarded_identity_warning_is_logged_at_startup() {
    const SPOOFABLE: &str = "be any user or group to the access policy";
    const IGNORED: &str = "headers are ignored";
    for (trust, expected, other) in [
        (None, IGNORED, SPOOFABLE),
        (Some(false), IGNORED, SPOOFABLE),
        (Some(true), SPOOFABLE, IGNORED),
    ] {
        let log = mgmt_startup_log(trust);
        assert_eq!(log.matches(expected).count(), 1, "{trust:?}:\n{log}");
        assert!(!log.contains(other), "{trust:?}:\n{log}");
    }
}

/// The binary exits 1 and names the statement when the policy would grant more
/// without an identity, for an omitted and an explicit `false`.
#[cfg(feature = "observability")]
#[test]
fn mgmt_policy_that_opens_up_without_identity_stops_the_start() {
    let deny = serde_json::json!({
        "sid": "NoContractors", "effect": "Deny", "action": ["*"], "resource": ["*"],
        "condition": [
            {"operator": "StringEquals", "key": "identity:Group", "values": ["contractors"]}
        ],
    });
    for trust in [None, Some(false)] {
        let dir = tempfile::tempdir().unwrap();
        let policy = dir.path().join("access-policy.json");
        std::fs::write(
            &policy,
            serde_json::json!({"statements": [deny]}).to_string(),
        )
        .unwrap();
        let mut mgmt = serde_json::json!({"access_policy_file": policy});
        if let Some(trust) = trust {
            mgmt["trust_forwarded_identity"] = trust.into();
        }
        let config = dir.path().join("config.json");
        std::fs::write(
            &config,
            serde_json::json!({
                "secret": runtime_secret("refuse"), "transport": "udp-insecure",
                "listen_address": "127.0.0.1", "mgmt": mgmt,
            })
            .to_string(),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
            .arg(&config)
            .env("RUST_LOG", "info")
            .env("HEALTH_PORT", "0")
            .env("METRICS_PORT", "0")
            .env("MGMT_PORT", "0")
            .output()
            .expect("run usg-radius");
        let log = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "{trust:?}:\n{log}");
        assert!(log.contains("NoContractors"), "{trust:?}:\n{log}");
        assert!(!log.contains("Starting management API on"), "{log}");
    }
}

/// An `eap` block that validates, for the certificate files in `dir`, with
/// these extra keys.
fn eap_config(dir: &std::path::Path, extra: serde_json::Value) -> serde_json::Value {
    let mut eap = serde_json::json!({
        "enable_tls": true,
        "tls": {"cert_path": dir.join("s.crt"), "key_path": dir.join("s.key")},
    });
    let block = eap.as_object_mut().unwrap();
    block.extend(extra.as_object().unwrap().clone());
    serde_json::json!({
        "secret": runtime_secret("eap"), "transport": "udp-insecure",
        "listen_address": "127.0.0.1", "accounting_port": "disabled", "eap": eap,
    })
}

/// `eap.tls_session_resumption`: on unless `false`, and `--validate` reports
/// the value in effect. A misspelled key is named in a warning, escaped and
/// without its value, and leaves the default.
#[test]
fn eap_session_resumption_is_reported_by_validate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let value = runtime_secret("unknown-value");
    let misspelled = "tls_sesion_resumption\nforged";
    for (extra, on, unknown) in [
        (serde_json::json!({}), true, false),
        (
            serde_json::json!({"tls_session_resumption": true}),
            true,
            false,
        ),
        (
            serde_json::json!({"tls_session_resumption": false}),
            false,
            false,
        ),
        (serde_json::json!({ misspelled: value }), true, true),
    ] {
        std::fs::write(&path, eap_config(dir.path(), extra).to_string()).unwrap();
        let (config, keys) = Config::from_file_with_unknown_eap_keys(&path).unwrap();
        assert_eq!(config.eap.unwrap().tls_session_resumption, on);
        assert_eq!(!keys.is_empty(), unknown);

        let out = run_args(&[path.as_os_str(), std::ffi::OsStr::new("--validate")]);
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        let line = format!(
            "EAP TLS session resumption: {}\n",
            if on { "on" } else { "off" }
        );
        assert!(text.contains(&line));
        let warning = r#"unknown key "tls_sesion_resumption\nforged" in the eap block"#;
        assert_eq!(text.contains(warning), unknown);
        assert_eq!(text.contains("unknown key"), unknown);
        assert!(!text.contains(&value), "the value is not shown");
    }
}

/// Anything but a boolean is refused; the error names the key and does not
/// quote the value.
#[test]
fn eap_session_resumption_of_another_type_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let text = runtime_secret("not-a-bool");
    for bad in [
        serde_json::json!(text),
        serde_json::json!("false"),
        serde_json::json!(0),
        serde_json::Value::Null,
    ] {
        let extra = serde_json::json!({ "tls_session_resumption": bad });
        std::fs::write(&path, eap_config(dir.path(), extra).to_string()).unwrap();
        for args in [vec![], vec![std::ffi::OsStr::new("--validate")]] {
            let out = run_args(&[vec![path.as_os_str()], args].concat());
            assert_eq!(out.status.code(), Some(1));
            let all = [out.stdout.as_slice(), out.stderr.as_slice()].concat();
            let all = String::from_utf8_lossy(&all);
            assert!(all.contains("eap.tls_session_resumption must be true or false"));
            assert!(!all.contains(&text), "the value is not shown");
        }
    }
}

/// The startup log has the value in effect, and the unknown keys. The server
/// then stops because its port is taken.
#[cfg(feature = "tls")]
#[test]
fn eap_session_resumption_is_logged_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["radius.test".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    std::fs::write(dir.path().join("s.crt"), cert.pem()).unwrap();
    std::fs::write(dir.path().join("s.key"), key.serialize_pem()).unwrap();
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let path = dir.path().join("config.json");
    for (extra, on, unknown) in [
        (serde_json::json!({ "resumption": false }), true, true),
        (
            serde_json::json!({"tls_session_resumption": false}),
            false,
            false,
        ),
    ] {
        let mut config = eap_config(dir.path(), extra);
        config["listen_port"] = taken.local_addr().unwrap().port().into();
        std::fs::write(&path, config.to_string()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
            .arg(&path)
            .env("RUST_LOG", "info")
            .env("HEALTH_PORT", "0")
            .env("METRICS_PORT", "0")
            .env("MGMT_PORT", "0")
            .output()
            .expect("run usg-radius");
        assert_eq!(out.status.code(), Some(1));
        let log = String::from_utf8_lossy(&out.stdout);
        let line = format!(
            "EAP TLS session resumption: {}\n",
            if on { "on" } else { "off" }
        );
        assert!(log.contains(&line));
        let warning = r#"unknown key "resumption" in the eap block is ignored"#;
        assert_eq!(log.contains(warning), unknown);
    }
}
