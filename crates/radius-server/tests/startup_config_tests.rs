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
        .env_remove("POLICY_FILE")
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
        .env_remove("POLICY_FILE")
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
            .env_remove("POLICY_FILE")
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
        .env_remove("POLICY_FILE")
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

/// The binary exits 1 and names the statement when the policy denies a group
/// and no request can carry one, for an omitted and an explicit `false`.
#[cfg(feature = "observability")]
#[test]
fn mgmt_policy_that_needs_an_identity_stops_the_start_without_one() {
    let deny = serde_json::json!({
        "sid": "NoContractors", "effect": "Deny", "action": ["*"], "resource": ["*"],
        "condition": [
            {"operator": "StringEquals", "key": "identity:Group", "values": ["contractors"]}
        ],
    });
    // A start that is not refused stops here instead of running on.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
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
                "listen_address": "127.0.0.1", "listen_port": port,
                "accounting_port": "disabled", "mgmt": mgmt,
            })
            .to_string(),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
            .arg(&config)
            .env("RUST_LOG", "info")
            .env_remove("POLICY_FILE")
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

/// stdout and stderr of a finished run.
fn all_output(out: &Output) -> String {
    [out.stdout.as_slice(), out.stderr.as_slice()]
        .iter()
        .map(|b| String::from_utf8_lossy(b))
        .collect()
}

/// An unknown key stops the start and `--validate` alike: exit 1, the key
/// named by its path, no value shown, and the file left as it was.
#[test]
fn unknown_key_is_refused_by_path_at_start_and_by_validate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let secret = runtime_secret("unknown-key");
    let contents = serde_json::json!({
        "secret": secret,
        "clients": [{"address": "192.0.2.1", "secret": secret, "secrett": secret}],
        "mgmt": {"tls": {"cert_path": "c", "key_path": "k", "client_ca": "ca"}},
    })
    .to_string();
    std::fs::write(&path, &contents).unwrap();
    for extra in [None, Some("--validate")] {
        let mut args = vec![path.as_os_str()];
        args.extend(extra.map(std::ffi::OsStr::new));
        let out = run_args(&args);
        assert_eq!(out.status.code(), Some(1), "{extra:?}");
        let all = all_output(&out);
        assert!(!all.contains(&secret), "{extra:?}: output echoes a secret");
        for key in ["clients[0].secrett", "mgmt.tls.client_ca"] {
            assert!(all.contains(key), "{extra:?}: {key} is not named");
        }
        assert!(!all.contains("validated successfully"), "{extra:?}");
    }
    assert!(
        std::fs::read_to_string(&path).unwrap() == contents,
        "the existing file was modified"
    );
}

/// Run `--validate` on a minimal configuration with these policy files.
fn validate_with(
    dir: &std::path::Path,
    access_policy: Option<&std::path::Path>,
    policy: Option<&std::path::Path>,
) -> Output {
    let path = dir.join("config.json");
    let mut config = serde_json::json!({"secret": runtime_secret("validate")});
    if let Some(file) = access_policy {
        config["mgmt"] = serde_json::json!({"access_policy_file": file});
    }
    std::fs::write(&path, config.to_string()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_usg-radius"));
    command
        .arg(&path)
        .arg("--validate")
        .env_remove("POLICY_FILE");
    if let Some(file) = policy {
        command.env("POLICY_FILE", file);
    }
    command.output().expect("run usg-radius")
}

/// `--validate` reads both policy files with the functions startup uses.
#[test]
fn validate_checks_the_contents_of_the_policy_files() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.json");
    let policy = dir.path().join("policy.json");
    let good_access: &[u8] =
        br#"{"statements":[{"effect":"Allow","action":["radius:Get*"],"resource":["*"]}]}"#;
    let good_policy: &[u8] =
        br#"{"policy_sets":[{"id":"s","name":"s","rules":[],"condition":{"type":"always"}}]}"#;
    let bad_access: [(&[u8], &str); 4] = [
        (
            br#"{"statements":[{"effect":"Allow","action":["*"],"resource":["*"],"contition":[]}]}"#,
            "statements[0].contition",
        ),
        (
            br#"{"statements":[{"effect":"Allow","action":[],"resource":["*"]}]}"#,
            "has no actions",
        ),
        // Refused because no request can carry an identity.
        (
            br#"{"statements":[{"effect":"Deny","action":["*"],"resource":["*"],"condition":[{"operator":"StringEquals","key":"identity:Group","values":["g"]}]}]}"#,
            "its Deny cannot single out the callers it names",
        ),
        (b"\xff\xfe", "mgmt.access_policy_file"),
    ];
    let bad_policy: [(&[u8], &str); 7] = [
        (
            br#"{"policy_sets":[{"id":"s","name":"s","rules":[],"condition":{"type":"attr","attribute":"NAS-Identifer","operator":"equals","value":"x"}}]}"#,
            "unknown attribute 'NAS-Identifer'",
        ),
        (
            br#"{"policy_sets":[{"id":"s","name":"s","rules":[],"condition":{"type":"attr","attribute":"NAS-IP-Address","operator":"in_cidr","value":"10.0.0.0/33"}}]}"#,
            "invalid CIDR '10.0.0.0/33'",
        ),
        (
            br#"{"policy_sets":[{"id":"s","name":"s","rules":[],"enabld":false}]}"#,
            "policy_sets[0].enabld",
        ),
        (
            br#"{"policy_sets":[{"id":"s","name":"s","rules":[],"condition":{"type":"always","value":"x"}}]}"#,
            "does not take `value`",
        ),
        (
            br#"{"policy_sets":[{"id":"s","name":"s","rules":[],"condition":{"type":"present","attribute":"NAS-Port-Typ"}}]}"#,
            "unknown attribute 'NAS-Port-Typ'",
        ),
        (
            br#"{"authz_profiles":[{"id":"p","name":"p","effect":"accept","attributes":[{"name":"Session-Timeout","value":"1h"}]}]}"#,
            "attribute 'Session-Timeout' = '1h' is not a whole number",
        ),
        (b"{", "POLICY_FILE"),
    ];

    std::fs::write(&access, good_access).unwrap();
    std::fs::write(&policy, good_policy).unwrap();
    let out = validate_with(dir.path(), Some(&access), Some(&policy));
    assert_eq!(out.status.code(), Some(0), "both files are valid");
    assert!(out.stderr.is_empty(), "no warning for valid files");

    for (contents, expected) in bad_access {
        std::fs::write(&access, contents).unwrap();
        let out = validate_with(dir.path(), Some(&access), Some(&policy));
        assert_refused(&out, expected);
    }
    std::fs::write(&access, good_access).unwrap();
    for (contents, expected) in bad_policy {
        std::fs::write(&policy, contents).unwrap();
        let out = validate_with(dir.path(), Some(&access), Some(&policy));
        assert_refused(&out, expected);
    }
}

fn assert_refused(out: &Output, expected: &str) {
    assert_eq!(out.status.code(), Some(1), "{expected}: exit status");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(expected), "{expected}: not reported");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("validated successfully"), "{expected}");
}

const NOT_APPLIED: &str = "neither a policy set nor a default_profile, so it is not applied";
const PROFILE_ONLY: &str = r#"{"authz_profiles":[{"id":"p","name":"p","effect":"reject"}]}"#;

/// Profiles that nothing refers to: valid, but every user is accepted.
#[test]
fn validate_warns_about_a_policy_that_is_not_applied() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.json");
    for (contents, warned) in [(PROFILE_ONLY, true), ("{}", false)] {
        std::fs::write(&policy, contents).unwrap();
        let out = validate_with(dir.path(), None, Some(&policy));
        assert_eq!(out.status.code(), Some(0), "{contents}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.contains(NOT_APPLIED), warned, "{contents}");
    }
}

/// The same warning in the log of a start, which ends at the taken port.
#[test]
fn start_warns_about_a_policy_that_is_not_applied() {
    let dir = tempfile::tempdir().unwrap();
    let policy = dir.path().join("policy.json");
    std::fs::write(&policy, PROFILE_ONLY).unwrap();
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = dir.path().join("config.json");
    std::fs::write(
        &config,
        serde_json::json!({
            "secret": runtime_secret("not-applied"), "transport": "udp-insecure",
            "listen_address": "127.0.0.1", "listen_port": taken.local_addr().unwrap().port(),
            "accounting_port": "disabled",
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .arg(&config)
        .env("RUST_LOG", "info")
        .env("POLICY_FILE", &policy)
        .env("HEALTH_PORT", "0")
        .env("METRICS_PORT", "0")
        .env("MGMT_PORT", "0")
        .output()
        .expect("run usg-radius");
    assert!(all_output(&out).contains(NOT_APPLIED));
}

/// `--validate` and a start both name, once, the UDP clients that need not
/// send a Message-Authenticator, and a `true` that an earlier client makes
/// ineffective; they say nothing when every client must send it.
#[test]
fn clients_without_required_message_authenticator_are_named_once() {
    const WARNING: &str = "Clients not required to send a Message-Authenticator: ";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let secret = runtime_secret("message-authenticator");
    // The start ends at the taken port.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for (switch, warned) in [(serde_json::Value::Null, true), (true.into(), false)] {
        let config = serde_json::json!({
            "secret": secret, "transport": "udp-insecure",
            "listen_address": "127.0.0.1", "listen_port": taken.local_addr().unwrap().port(),
            "accounting_port": "disabled",
            "clients": [
                {"address": "192.0.2.1", "name": "Gateway", "secret": secret,
                 "require_message_authenticator": true},
                {"address": "192.0.2.2", "name": "Switch", "secret": secret,
                 "require_message_authenticator": switch},
                {"address": "192.0.2.2/32", "name": "Shadowed", "secret": secret,
                 "require_message_authenticator": true},
            ],
        });
        std::fs::write(&path, config.to_string()).unwrap();
        for validate in [true, false] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_usg-radius"));
            command
                .arg(&path)
                .env("RUST_LOG", "info")
                .env("HEALTH_PORT", "0")
                .env("METRICS_PORT", "0")
                .env("MGMT_PORT", "0")
                .env_remove("POLICY_FILE");
            if validate {
                command.arg("--validate");
            }
            let out = command.output().expect("run usg-radius");
            let case = format!("validate {validate}, warned {warned}");
            assert_eq!(out.status.code(), Some(i32::from(!validate)), "{case}");
            let all = all_output(&out);
            assert_eq!(all.matches(WARNING).count(), usize::from(warned), "{case}");
            assert_eq!(
                all.contains(&format!("{WARNING}Switch (192.0.2.2). ")),
                warned,
                "{case}"
            );
            assert_eq!(
                all.matches("true on client Shadowed (192.0.2.2/32) has no effect")
                    .count(),
                usize::from(warned),
                "{case}"
            );
            assert!(!all.contains(&secret), "{case}: output holds a secret");
            if validate {
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(stderr.contains(WARNING), warned, "{case}: stderr");
            }
        }
    }
}

/// A policy file that cannot be read here may exist on the server, so
/// `--validate` says that it was not checked and does not fail.
#[test]
fn validate_warns_about_policy_files_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("no-access.json");
    let policy = dir.path().join("no-policy.json");
    let out = validate_with(dir.path(), Some(&access), Some(&policy));
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    for (what, file) in [
        ("mgmt.access_policy_file", &access),
        ("POLICY_FILE", &policy),
    ] {
        let line = format!("{what} {} was not checked", file.display());
        assert!(stderr.contains(&line), "{what}: no warning");
    }
    assert!(stderr.contains("would start with an empty policy"));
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
/// the value in effect.
#[test]
fn eap_session_resumption_is_reported_by_validate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    for (extra, on) in [
        (serde_json::json!({}), true),
        (serde_json::json!({"tls_session_resumption": true}), true),
        (serde_json::json!({"tls_session_resumption": false}), false),
    ] {
        std::fs::write(&path, eap_config(dir.path(), extra).to_string()).unwrap();
        let config = Config::from_file(&path).unwrap();
        assert_eq!(config.eap.unwrap().tls_session_resumption, on);

        let out = run_args(&[path.as_os_str(), std::ffi::OsStr::new("--validate")]);
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8_lossy(&out.stdout);
        let line = format!(
            "EAP TLS session resumption: {}\n",
            if on { "on" } else { "off" }
        );
        assert!(text.contains(&line));
    }
}

/// A misspelled `tls_session_resumption` does not leave the default in place:
/// the start and `--validate` name it, escaped and without its value. It is
/// also reported before a wrong type of the correctly spelled key.
#[test]
fn eap_session_resumption_misspelled_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let value = runtime_secret("unknown-value");
    for (extra, key) in [
        (
            serde_json::json!({ "tls_sesion_resumption\nforged": value }),
            r#"eap["tls_sesion_resumption\nforged"]"#,
        ),
        (serde_json::json!({ "resumption": false }), "eap.resumption"),
        (
            serde_json::json!({ "resumption": value, "tls_session_resumption": value }),
            "eap.resumption",
        ),
    ] {
        std::fs::write(&path, eap_config(dir.path(), extra).to_string()).unwrap();
        for args in [vec![], vec![std::ffi::OsStr::new("--validate")]] {
            let out = run_args(&[vec![path.as_os_str()], args].concat());
            assert_eq!(out.status.code(), Some(1), "{key}");
            let all = all_output(&out);
            let expected = format!("Unknown configuration keys: {key} (");
            assert!(all.contains(&expected), "{key}: not named");
            assert!(!all.contains(&value), "{key}: the value is shown");
        }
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
            let all = all_output(&out);
            assert!(all.contains("eap.tls_session_resumption must be true or false"));
            assert!(!all.contains(&text), "the value is not shown");
        }
    }
}

/// The startup log has the value in effect. The server then stops because its
/// port is taken.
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
    for (extra, on) in [
        (serde_json::json!({}), true),
        (serde_json::json!({"tls_session_resumption": false}), false),
    ] {
        let mut config = eap_config(dir.path(), extra);
        config["listen_port"] = taken.local_addr().unwrap().port().into();
        std::fs::write(&path, config.to_string()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
            .arg(&path)
            .env("RUST_LOG", "info")
            .env_remove("POLICY_FILE")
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
    }
}

/// A policy file that `--validate` refuses stops the start too, for the same
/// stated reason, and the value of an unknown key is in neither output.
#[cfg(feature = "observability")]
#[test]
fn policy_files_are_refused_alike_at_start_and_by_validate() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.json");
    let policy = dir.path().join("policy.json");
    let value = runtime_secret("policy-value");
    let set = |extra: serde_json::Value| {
        let mut set = serde_json::json!({"id": "s", "name": "s", "rules": []});
        set.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::json!({"policy_sets": [set]})
    };
    let open = serde_json::json!({"statements": []});
    // A `Deny` that would not do what it says.
    let dead = |action: &str, operator: &str, key: &str, value: &str| {
        serde_json::json!({"statements": [{
            "sid": "Dead", "effect": "Deny", "action": [action], "resource": ["*"],
            "condition": [{"operator": operator, "key": key, "values": [value]}],
        }]})
    };
    // A start that is not refused stops here instead of running on.
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    for (access_policy, policy_config, reason) in [
        (
            serde_json::json!({"statements": [{
                "effect": "Allow", "action": ["*"], "resource": ["*"], "contition": [value],
            }]}),
            serde_json::json!({}),
            "unknown keys: statements[0].contition (",
        ),
        (
            open.clone(),
            set(serde_json::json!({"enabld": value})),
            "unknown keys: policy_sets[0].enabld (",
        ),
        (
            open,
            set(serde_json::json!({"condition": {"type": "always", "value": value}})),
            "a condition of type `always` does not take `value`",
        ),
        (
            serde_json::json!({"statements": []}),
            serde_json::json!({"authz_profiles": [{
                "id": "p", "name": "p", "effect": "accept",
                "attributes": [{"name": "Session-Timeout", "value": "1h"}],
            }]}),
            "attribute 'Session-Timeout' = '1h' is not a whole number",
        ),
        (
            serde_json::json!({"statements": []}),
            set(serde_json::json!({"condition": {"type": "present", "attribute": "NAS-Port-Typ"}})),
            "unknown attribute 'NAS-Port-Typ'",
        ),
        (
            dead("*", "StringEquals", "identity:group", "x"),
            serde_json::json!({}),
            "statement 'Dead': unknown condition key 'identity:group'",
        ),
        (
            dead("*", "StringEquals", "tls:ClientCN", "x"),
            serde_json::json!({}),
            "statement 'Dead' has a condition on tls:ClientCN, but no request carries it",
        ),
        (
            dead(
                "radius:UpdatePolicy",
                "StringEquals",
                "request:Method",
                "PUT",
            ),
            serde_json::json!({}),
            "statement 'Dead': action 'radius:UpdatePolicy' never matches",
        ),
        (
            dead("*", "StringEquals", "request:SourceIp", "10.0.0.0/8"),
            serde_json::json!({}),
            "statement 'Dead': '10.0.0.0/8' in the condition on 'request:SourceIp' never matches",
        ),
    ] {
        std::fs::write(&access, access_policy.to_string()).unwrap();
        std::fs::write(&policy, policy_config.to_string()).unwrap();
        let config = dir.path().join("config.json");
        std::fs::write(
            &config,
            serde_json::json!({
                "secret": runtime_secret("alike"), "transport": "udp-insecure",
                "listen_address": "127.0.0.1", "listen_port": port,
                "accounting_port": "disabled", "mgmt": {"access_policy_file": access},
            })
            .to_string(),
        )
        .unwrap();
        for extra in [None, Some("--validate")] {
            let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
                .arg(&config)
                .args(extra)
                .env("RUST_LOG", "trace")
                .env("POLICY_FILE", &policy)
                .env("HEALTH_PORT", "0")
                .env("METRICS_PORT", "0")
                .env("MGMT_PORT", "0")
                .output()
                .expect("run usg-radius");
            assert_eq!(out.status.code(), Some(1), "{extra:?}: {reason}");
            let all = all_output(&out);
            assert!(all.contains(reason), "{extra:?}: {reason}: not reported");
            assert!(!all.contains(&value), "{extra:?}: {reason}: value shown");
        }
    }
}

/// A running server, stopped when dropped.
#[cfg(all(feature = "observability", unix))]
struct Running {
    child: std::process::Child,
    log: std::sync::mpsc::Receiver<String>,
}

#[cfg(all(feature = "observability", unix))]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(all(feature = "observability", unix))]
impl Running {
    fn start(config: &std::path::Path, mgmt_port: u16) -> Self {
        use std::io::{BufRead, BufReader};
        let mut child = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
            .arg(config)
            .env("RUST_LOG", "info")
            .env_remove("POLICY_FILE")
            .env("HEALTH_PORT", "0")
            .env("METRICS_PORT", "0")
            .env("MGMT_PORT", mgmt_port.to_string())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("run usg-radius");
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (tx, log) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Running { child, log }
    }

    /// The next log line that has `text`; `None` if the server stops or 30
    /// seconds pass without one.
    fn line_with(&self, text: &str) -> Option<String> {
        while let Ok(line) = self.log.recv_timeout(std::time::Duration::from_secs(30)) {
            if line.contains(text) {
                return Some(line);
            }
        }
        None
    }

    fn hang_up(&self) {
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .expect("run kill");
        assert!(status.success());
    }
}

/// The status code of `GET path` on the management API.
#[cfg(all(feature = "observability", unix))]
fn mgmt_get(port: u16, path: &str) -> Option<u16> {
    use std::io::{Read, Write};
    let timeout = Some(std::time::Duration::from_secs(10));
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(timeout).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    response.split(' ').nth(1)?.parse().ok()
}

/// A server whose policy lets a loopback caller only read the status, and its
/// management port. `trust` is `mgmt.trust_forwarded_identity`.
#[cfg(all(feature = "observability", unix))]
fn start_with_status_only(dir: &std::path::Path, trust: bool) -> (Running, u16) {
    let access = dir.join("access.json");
    let config = dir.join("config.json");
    write_allow(&access, "radius:GetStatus", "condition");
    // Another process can take a port between its choice and its use.
    for _ in 0..3 {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpListener::bind("[::]:0").unwrap();
        let (port, mgmt_port) = (
            udp.local_addr().unwrap().port(),
            tcp.local_addr().unwrap().port(),
        );
        drop((udp, tcp));
        std::fs::write(
            &config,
            serde_json::json!({
                "secret": runtime_secret("hup"), "transport": "udp-insecure",
                "listen_address": "127.0.0.1", "listen_port": port,
                "accounting_port": "disabled", "mgmt": {
                    "access_policy_file": access, "trust_forwarded_identity": trust,
                },
            })
            .to_string(),
        )
        .unwrap();
        let server = Running::start(&config, mgmt_port);
        // The handler is installed before this line; a SIGHUP before it
        // would end the process.
        if server.line_with("SIGHUP will reload").is_none() {
            continue;
        }
        let up = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(100));
            mgmt_get(mgmt_port, "/api/v1/status") == Some(200)
        });
        if up {
            assert_eq!(mgmt_get(mgmt_port, "/api/v1/policy"), Some(403));
            return (server, mgmt_port);
        }
    }
    panic!("the server did not start");
}

/// Write an `Allow` of `action` for loopback callers, with its condition
/// under `condition_key`.
#[cfg(all(feature = "observability", unix))]
fn write_allow(access: &std::path::Path, action: &str, condition_key: &str) {
    let policy = serde_json::json!({"statements": [{
        "effect": "Allow", "action": [action], "resource": ["*"],
        condition_key: [{
            "operator": "IpAddress", "key": "request:SourceIp", "values": ["127.0.0.0/8"],
        }],
    }]});
    std::fs::write(access, policy.to_string()).unwrap();
}

/// Reload with SIGHUP: refused with `reason`, and the policy of
/// [`start_with_status_only`] still decides.
#[cfg(all(feature = "observability", unix))]
fn assert_reload_refused(server: &Running, port: u16, reason: &str) {
    server.hang_up();
    let line = server.line_with("access-policy reload").expect("no result");
    assert!(line.contains("keeping current"), "{line}");
    assert!(line.contains(reason), "{line}");
    assert_eq!(mgmt_get(port, "/api/v1/policy"), Some(403));
    assert_eq!(mgmt_get(port, "/api/v1/status"), Some(200));
}

/// SIGHUP to the running server with a misspelled `condition` on an `Allow`:
/// the policy in force stays, and requests are decided by it. Without the
/// refusal the new policy would allow every caller. The corrected file is
/// then taken.
#[cfg(all(feature = "observability", unix))]
#[test]
fn sighup_with_an_unknown_key_keeps_the_policy_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.json");
    let (server, port) = start_with_status_only(dir.path(), false);

    write_allow(&access, "*", "contition");
    assert_reload_refused(&server, port, "unknown keys: statements[0].contition");

    write_allow(&access, "*", "condition");
    server.hang_up();
    assert!(
        server
            .line_with("reloaded management access policy")
            .is_some()
    );
    assert_eq!(mgmt_get(port, "/api/v1/policy"), Some(200));
}

/// SIGHUP with an `Allow` for everyone and a `Deny` that cannot do what it says:
/// the policy in force stays.
#[cfg(all(feature = "observability", unix))]
#[test]
fn sighup_with_a_dead_statement_keeps_the_policy_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.json");
    let (server, port) = start_with_status_only(dir.path(), false);
    for (key, value, reason) in [
        ("request:SourceIP", "127.0.0.1", "unknown condition key"),
        ("request:SourceIp", "127.0.0.0/8", "never matches"),
        ("tls:ClientCN", "x", "client_ca_path is not set"),
    ] {
        let policy = serde_json::json!({"statements": [
            {"effect": "Allow", "action": ["*"], "resource": ["*"]},
            {
                "effect": "Deny", "action": ["*"], "resource": ["*"],
                "condition": [{"operator": "StringEquals", "key": key, "values": [value]}],
            },
        ]});
        std::fs::write(&access, policy.to_string()).unwrap();
        assert_reload_refused(&server, port, reason);
    }
}

/// The policies of `start_validate_and_reload_agree`: a name, the condition of a
/// `Deny` (operator, key, value) and whether it is accepted without and with
/// `mgmt.trust_forwarded_identity`.
#[cfg(all(feature = "observability", unix))]
#[rustfmt::skip]
const DENY_CONDITIONS: [(&str, [&str; 3], [bool; 2]); 14] = [
    ("range", ["NotIpAddress", "request:SourceIp", "127.0.0.0/8"], [true, true]),
    ("address", ["StringEquals", "request:SourceIp", "192.0.2.1"], [true, true]),
    ("method", ["StringEquals", "request:Method", "PUT"], [true, true]),
    ("everyone but a CN", ["StringNotEquals", "tls:ClientCN", "x"], [true, true]),
    ("group", ["StringEquals", "identity:Group", "x"], [false, true]),
    ("CN", ["StringEquals", "tls:ClientCN", "x"], [false, false]),
    ("unknown key", ["StringEquals", "identity:group", "x"], [false, false]),
    ("Bool", ["Bool", "request:Method", "true"], [false, false]),
    ("operator for the key", ["IpAddress", "request:Method", "10.0.0.0/8"], [false, false]),
    ("range as text", ["StringEquals", "request:SourceIp", "10.0.0.0/8"], [false, false]),
    ("bad range", ["IpAddress", "request:SourceIp", "10.0.0.0/33"], [false, false]),
    ("unknown method", ["StringEquals", "request:Method", "PATCH"], [false, false]),
    ("empty value", ["StringEquals", "request:Method", ""], [false, false]),
    ("no route left", ["StringNotLike", "request:Action", "*"], [false, false]),
];

/// The refusal in the output of a start, `--validate` or a reload: the text after
/// the path of the policy file.
#[cfg(all(feature = "observability", unix))]
fn refusal(output: &str, access: &std::path::Path) -> Option<String> {
    let path = access.to_str().unwrap();
    output.lines().find_map(|line| {
        let (before, after) = line.split_once(path)?;
        let after = ["is refused: ", "is invalid: ", ": "]
            .iter()
            .find_map(|lead| after.trim_start().strip_prefix(lead))?;
        // The only other line of this form is a warning about a missing file.
        (!before.contains("WARNING")).then(|| after.to_string())
    })
}

/// Write a configuration that uses `access`. A start that does not refuse the
/// policy stops at `taken`.
#[cfg(all(feature = "observability", unix))]
fn write_config_at_taken_port(
    dir: &std::path::Path,
    access: &std::path::Path,
    trust: bool,
    taken: &std::net::UdpSocket,
) -> std::path::PathBuf {
    let config = dir.join("second.json");
    let json = serde_json::json!({
        "secret": runtime_secret("agree"), "transport": "udp-insecure",
        "listen_address": "127.0.0.1", "listen_port": taken.local_addr().unwrap().port(),
        "accounting_port": "disabled",
        "mgmt": {"access_policy_file": access, "trust_forwarded_identity": trust},
    });
    std::fs::write(&config, json.to_string()).unwrap();
    config
}

/// Exit status and refusal of a run that ends by itself.
#[cfg(all(feature = "observability", unix))]
fn run_to_the_end(
    config: &std::path::Path,
    extra: Option<&str>,
    access: &std::path::Path,
) -> (Option<i32>, Option<String>) {
    let out = Command::new(env!("CARGO_BIN_EXE_usg-radius"))
        .arg(config)
        .args(extra)
        .env("RUST_LOG", "error")
        .env_remove("POLICY_FILE")
        .env("HEALTH_PORT", "0")
        .env("METRICS_PORT", "0")
        .env("MGMT_PORT", "0")
        .output()
        .expect("run usg-radius");
    (out.status.code(), refusal(&all_output(&out), access))
}

/// One set of policies through the three ways into the server: each policy is
/// accepted by all or refused by all with the same words. An accepted reload is
/// in force and a refused one leaves the policy as it was.
#[cfg(all(feature = "observability", unix))]
fn check_start_validate_and_reload(trust: bool) {
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.json");
    let (server, port) = start_with_status_only(dir.path(), trust);
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = write_config_at_taken_port(dir.path(), &access, trust, &taken);
    for (what, [operator, key, value], accepted) in DENY_CONDITIONS {
        let accepted = accepted[usize::from(trust)];
        let policy = serde_json::json!({"statements": [
            {"effect": "Allow", "action": ["*"], "resource": ["*"]},
            {
                "sid": "D", "effect": "Deny", "action": ["*"], "resource": ["*"],
                "condition": [{"operator": operator, "key": key, "values": [value]}],
            },
        ]});
        std::fs::write(&access, policy.to_string()).unwrap();

        let (validated, by_validate) = run_to_the_end(&config, Some("--validate"), &access);
        let (started, by_start) = run_to_the_end(&config, None, &access);
        server.hang_up();
        let line = server.line_with("SIGHUP").expect("no reload result");

        assert_eq!(validated, Some(i32::from(!accepted)), "{what}");
        assert_eq!(started, Some(1), "{what}");
        assert_eq!(by_validate.is_none(), accepted, "{what}: {by_validate:?}");
        assert_eq!(by_start, by_validate, "{what}: start");
        assert_eq!(refusal(&line, &access), by_validate, "{what}: reload");
        if accepted {
            assert!(line.contains("reloaded management access policy"), "{line}");
            // The new policy decides: a CN or group that the caller lacks
            // counts against it.
            let denied = key.starts_with("tls:") || key.starts_with("identity:");
            let expected = if denied { 403 } else { 200 };
            assert_eq!(mgmt_get(port, "/api/v1/policy"), Some(expected), "{what}");
            write_allow(&access, "radius:GetStatus", "condition");
            server.hang_up();
            assert!(server.line_with("reloaded management").is_some(), "{what}");
        } else {
            assert!(line.contains("keeping current"), "{line}");
        }
        assert_eq!(mgmt_get(port, "/api/v1/policy"), Some(403), "{what}");
        assert_eq!(mgmt_get(port, "/api/v1/status"), Some(200), "{what}");
    }
}

#[cfg(all(feature = "observability", unix))]
#[test]
fn start_validate_and_reload_agree() {
    check_start_validate_and_reload(false);
}

#[cfg(all(feature = "observability", unix))]
#[test]
fn start_validate_and_reload_agree_with_trusted_headers() {
    check_start_validate_and_reload(true);
}
