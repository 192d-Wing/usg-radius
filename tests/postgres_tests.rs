//! PostgreSQL Authentication Handler Tests
//!
//! Configuration schema, fail-closed validation and redaction run without a
//! database. The live tests are `#[ignore]`d and read `PGTEST_HOST`,
//! `PGTEST_PORT`, `PGTEST_USER`, `PGTEST_PASSWORD`, `PGTEST_DB` and (for TLS)
//! `PGTEST_CA`; without `PGTEST_CA` they use the `allow_cleartext` lab path.

use radius_server::strict_json::{self, StrictJsonError};
use radius_server::{PgConnectionConfig, PostgresAuthHandler, PostgresConfig, PostgresError};

/// Runtime-built password so no credential literal appears in source.
fn test_password() -> String {
    ["pw", "-", &std::process::id().to_string()].concat()
}

/// A TLS block validates wherever radius-server has the TLS bridge (`tls`
/// feature on Unix); elsewhere it is refused with the feature message, never
/// downgraded. (This crate's own `tls` feature does not decide radius-server's.)
fn assert_validates_or_needs_tls_feature(config: &PostgresConfig) {
    if let Err(e) = config.validate() {
        assert!(e.to_string().contains("requires the `tls` feature"), "{e}");
    }
}

/// A committed test CA certificate, used as the `ca_path` trust anchor.
fn test_ca_path() -> String {
    format!("{}/tests/pki/ca/root-ca.crt", env!("CARGO_MANIFEST_DIR"))
}

fn tls_connection() -> PgConnectionConfig {
    PgConnectionConfig {
        host: "db.example.com".to_string(),
        password: test_password().into(),
        ca_path: Some(test_ca_path()),
        ..Default::default()
    }
}

/// A `postgres` block with the given extra keys after a TLS `connection`.
fn postgres_json(extra: &str) -> String {
    format!(
        r#"{{
            "connection": {{
                "host": "db.example.com", "database": "radius", "username": "radius",
                "password": "{}", "ca_path": "/etc/radius/pg-ca.pem"
            }}{extra}
        }}"#,
        test_password()
    )
}

fn config_error(config: &PostgresConfig) -> String {
    match config.validate() {
        Err(e @ PostgresError::Config(_)) => {
            let shown = e.to_string();
            assert!(!shown.contains(&test_password()), "{shown}");
            shown
        }
        other => panic!("expected a Config error, got {other:?}"),
    }
}

#[test]
fn test_postgres_config_default() {
    let config = PostgresConfig::default();
    assert_eq!(config.max_connections, 10);
    assert_eq!(config.timeout, 10);
    assert_eq!(config.password_hash, "bcrypt");
    assert!(config.query.contains("SELECT"));
    assert_eq!(config.connection.port, 5432);
    assert!(!config.connection.allow_cleartext);
    assert!(config.connection.ca_path.is_none());
    // The template has no password or CA, so it does not validate.
    assert!(config.validate().is_err());
}

#[test]
fn test_postgres_config_serialization() {
    let config = PostgresConfig {
        connection: tls_connection(),
        max_connections: 20,
        timeout: 15,
        query: "SELECT username, password_hash FROM users WHERE username = $1".to_string(),
        password_hash: "bcrypt".to_string(),
        attributes_query: Some(
            "SELECT attribute_type, attribute_value FROM user_attributes WHERE username = $1"
                .to_string(),
        ),
        ..Default::default()
    };

    let json = serde_json::to_string_pretty(&config).expect("Failed to serialize");
    assert!(json.contains("\"connection\""));
    assert!(json.contains("\"ca_path\""));
    assert!(json.contains("bcrypt"));
    assert!(json.contains("user_attributes"));
    // The removed key is never written.
    assert!(!json.contains("\"url\""));

    let deserialized: PostgresConfig = serde_json::from_str(&json).expect("Failed to deserialize");
    assert_eq!(deserialized.connection.host, config.connection.host);
    assert_eq!(deserialized.connection.ca_path, config.connection.ca_path);
    assert_eq!(deserialized.max_connections, config.max_connections);
    assert_eq!(deserialized.query, config.query);
    assert_eq!(deserialized.password_hash, config.password_hash);
    assert_validates_or_needs_tls_feature(&deserialized);
}

#[test]
fn test_postgres_config_with_defaults() {
    let config: PostgresConfig = serde_json::from_str(&postgres_json("")).expect("parse");
    assert_eq!(config.connection.port, 5432);
    assert_eq!(config.connection.connect_timeout_secs, 10);
    assert_eq!(config.max_connections, 10);
    assert_eq!(config.timeout, 10);
    assert_eq!(config.password_hash, "bcrypt");
    assert!(config.query.contains("SELECT"));
    assert!(config.attributes_query.is_none());
    assert_validates_or_needs_tls_feature(&config);
}

#[test]
fn test_postgres_config_environment_variable_placeholder() {
    let json = r#"{
        "connection": {
            "host": "db.example.com", "database": "radius", "username": "radius",
            "password": "${DB_PASSWORD}", "ca_path": "/etc/radius/pg-ca.pem"
        }
    }"#;
    let config: PostgresConfig = serde_json::from_str(json).expect("parse");
    // Expansion happens in Config::from_file, not in PostgresConfig.
    let shown = serde_json::to_string(&config).unwrap();
    assert!(shown.contains("${DB_PASSWORD}"));
}

#[test]
fn test_postgres_config_custom_query_and_algorithms() {
    let config: PostgresConfig = serde_json::from_str(&postgres_json(
        r#", "query": "SELECT u.username, u.password_hash FROM users u JOIN departments d ON u.dept_id = d.id WHERE u.username = $1 AND d.active = true", "password_hash": "plain""#,
    ))
    .expect("parse");
    assert!(config.query.contains("JOIN departments"));
    assert_eq!(config.password_hash, "plain");
}

#[test]
fn test_postgres_config_connection_pool_settings() {
    let config: PostgresConfig =
        serde_json::from_str(&postgres_json(r#", "max_connections": 50, "timeout": 30"#))
            .expect("parse");
    assert_eq!(config.max_connections, 50);
    assert_eq!(config.timeout, 30);
}

#[test]
fn legacy_url_config_is_refused() {
    let pw = test_password();
    let json = format!(
        r#"{{"url": "postgresql://radius:{pw}@db.example.com:5432/radius", "max_connections": 10}}"#
    );
    let config: PostgresConfig = serde_json::from_str(&json).expect("parse");
    let msg = config_error(&config);
    assert!(msg.contains("postgres.url is no longer supported"), "{msg}");
    assert!(!format!("{config:?}").contains(&pw));
}

#[test]
fn sslmode_in_connection_is_refused() {
    let json = postgres_json("").replace(
        r#""ca_path": "/etc/radius/pg-ca.pem""#,
        r#""ca_path": "/etc/radius/pg-ca.pem", "sslmode": "disable""#,
    );
    match strict_json::from_str::<PostgresConfig>(&json) {
        Err(e @ StrictJsonError::UnknownKeys(_)) => {
            let shown = format!("{e} {e:?}");
            assert!(shown.contains("unknown keys: connection.sslmode "));
            assert!(!shown.contains(&test_password()), "quotes the password");
        }
        _ => panic!("sslmode was not refused as an unknown key"),
    }
}

#[test]
fn allow_cleartext_and_ca_path_refused() {
    let config = PostgresConfig {
        connection: PgConnectionConfig {
            allow_cleartext: true,
            ..tls_connection()
        },
        ..Default::default()
    };
    assert!(config_error(&config).contains("mutually exclusive"));
}

#[test]
fn missing_ca_path_refused() {
    let config = PostgresConfig {
        connection: PgConnectionConfig {
            ca_path: None,
            ..tls_connection()
        },
        ..Default::default()
    };
    let msg = config_error(&config);
    assert!(msg.contains("ca_path is required"), "{msg}");
}

#[test]
fn cleartext_opt_in_validates() {
    let config = PostgresConfig {
        connection: PgConnectionConfig {
            ca_path: None,
            allow_cleartext: true,
            ..tls_connection()
        },
        ..Default::default()
    };
    assert!(config.validate().is_ok());
}

#[test]
fn server_config_debug_redacts_postgres_password() {
    let pw = test_password();
    let config = radius_server::Config {
        postgres: Some(PostgresConfig {
            connection: tls_connection(),
            ..Default::default()
        }),
        ..radius_server::Config::default()
    };
    let json = serde_json::to_string(&config).expect("serialize");
    let back: radius_server::Config = serde_json::from_str(&json).expect("deserialize");
    for c in [&config, &back] {
        let shown = format!("{c:?}");
        assert!(!shown.contains(&pw));
        assert!(shown.contains("DbPassword(<redacted>)"));
        assert!(!format!("{c:#?}").contains(&pw));
    }
}

/// An unreachable TLS server fails construction quickly, as a TLS or
/// connection error, never a panic or an accepting handler.
#[cfg(all(feature = "tls", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_with_unreachable_tls_server_fails_closed() {
    let config = PostgresConfig {
        connection: PgConnectionConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            connect_timeout_secs: 2,
            ..tls_connection()
        },
        timeout: 5,
        ..Default::default()
    };
    let started = std::time::Instant::now();
    match PostgresAuthHandler::new(config).await {
        Err(PostgresError::Tls(msg)) | Err(PostgresError::Connection(msg)) => {
            assert!(!msg.contains(&test_password()), "{msg}");
        }
        Err(e) => panic!("expected a TLS/connection error, got {e}"),
        Ok(_) => panic!("expected an error, got a handler"),
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// QA: a CA bundle that is not PEM fails construction as a configuration
/// error (no connection attempt, no handler), naming `ca_path` but not the
/// password.
#[cfg(all(feature = "tls", unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_with_unusable_ca_bundle_is_a_config_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bad = dir.path().join("not-a-ca.pem");
    std::fs::write(&bad, b"this is not PEM\n").expect("write");
    let config = PostgresConfig {
        connection: PgConnectionConfig {
            host: "127.0.0.1".to_string(),
            port: 1,
            ca_path: Some(bad.to_str().expect("utf-8 path").to_string()),
            ..tls_connection()
        },
        ..Default::default()
    };
    match PostgresAuthHandler::new(config).await {
        Err(e @ PostgresError::Config(_)) => {
            let shown = e.to_string();
            assert!(shown.contains("ca_path"), "{shown}");
            assert!(!shown.contains(&test_password()), "{shown}");
        }
        Err(e) => panic!("expected Config, got {e}"),
        Ok(_) => panic!("expected Config, got a handler"),
    }
}

/// QA: a server config file in the old URL form does not load; the error
/// names the migration and never the URL.
#[test]
fn old_url_server_config_file_fails_to_load() {
    let pw = test_password();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"secret": "s3cret-for-test", "transport": "udp-insecure",
                "postgres": {{"url": "postgresql://radius:{pw}@db.example.com/radius"}},
                "accounting_database_url": "postgresql://acct:{pw}@db.example.com/radius"}}"#
        ),
    )
    .expect("write");
    let err = radius_server::Config::from_file(&path).expect_err("must not load");
    let shown = err.to_string();
    assert!(shown.contains("no longer supported"), "{shown}");
    assert!(!shown.contains(&pw), "{shown}");
    assert!(!shown.contains("db.example.com"), "{shown}");
}

/// QA: the accounting store through the public API refuses a TLS block
/// without `ca_path` before any I/O.
#[tokio::test]
async fn accounting_connect_refuses_missing_ca() {
    use radius_server::accounting::postgres::PostgresAccountingHandler;
    let config = radius_server::AccountingDatabaseConfig {
        connection: PgConnectionConfig {
            ca_path: None,
            ..tls_connection()
        },
        max_connections: 2,
        acquire_timeout_secs: 2,
        allow_privileged_role: false,
    };
    match PostgresAccountingHandler::connect(&config).await {
        Err(e @ radius_server::PgConnectError::Config(_)) => {
            let shown = e.to_string();
            assert!(shown.contains("ca_path is required"), "{shown}");
            assert!(!shown.contains(&test_password()), "{shown}");
        }
        Err(e) => panic!("expected Config, got {e}"),
        Ok(_) => panic!("expected Config, got a handler"),
    }
}

/// Settings for the live tests (see the module docs).
fn live_config(query: &str, password_hash: &str) -> PostgresConfig {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let ca_path = var("PGTEST_CA");
    PostgresConfig {
        connection: PgConnectionConfig {
            host: var("PGTEST_HOST").unwrap_or_else(|| "localhost".into()),
            port: var("PGTEST_PORT")
                .and_then(|p| p.parse().ok())
                .unwrap_or(5432),
            database: var("PGTEST_DB").unwrap_or_else(|| "radius_test".into()),
            username: var("PGTEST_USER").unwrap_or_else(|| "radius".into()),
            password: var("PGTEST_PASSWORD")
                .expect("set PGTEST_PASSWORD to run the live-database tests")
                .into(),
            allow_cleartext: ca_path.is_none(),
            ca_path,
            ..Default::default()
        },
        query: query.to_string(),
        password_hash: password_hash.to_string(),
        ..Default::default()
    }
}

const ENABLED_QUERY: &str =
    "SELECT username, password_hash FROM users WHERE username = $1 AND enabled = true";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore] // Requires a PostgreSQL server (PGTEST_* variables)
async fn test_postgres_connection_and_authentication() {
    use radius_server::AuthHandler;

    let handler = PostgresAuthHandler::new(live_config(ENABLED_QUERY, "bcrypt"))
        .await
        .expect("Failed to create handler");

    // Assumes `testuser` exists with the bcrypt hash of PGTEST_USER_PASSWORD.
    if let Ok(pw) = std::env::var("PGTEST_USER_PASSWORD") {
        assert!(handler.authenticate("testuser", &pw));
    }
    assert!(!handler.authenticate("testuser", &test_password()));
    assert!(!handler.authenticate("nonexistent", &test_password()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore] // Requires a PostgreSQL server (PGTEST_* variables)
async fn test_postgres_connection_pool_concurrency() {
    use radius_server::AuthHandler;
    use std::sync::Arc;

    let handler = Arc::new(
        PostgresAuthHandler::new(live_config(ENABLED_QUERY, "bcrypt"))
            .await
            .expect("Failed to create handler"),
    );
    let mut handles = vec![];
    for _ in 0..10 {
        let h = Arc::clone(&handler);
        let pw = test_password();
        handles.push(tokio::spawn(async move { h.authenticate("testuser", &pw) }));
    }
    for handle in handles {
        handle.await.expect("Task panicked");
    }
}
