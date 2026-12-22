//! Credential backend selection for the server binary (`auth_backend`).
//!
//! Builds the one [`AuthHandler`] the configuration selects: the in-memory
//! `users` list, the LDAP directory or the PostgreSQL database. There is no
//! chaining and no fallback, so a backend error is always an Access-Reject
//! (RFC 2865 §4.2/§4.3) and never a weaker backend's verdict. The binary wraps
//! the result in [`crate::EapAuthHandler`] when an `eap` block is configured.
//!
//! Startup is connect-or-fail: the LDAP handler opens one connection (TLS
//! handshake and service Bind) and the PostgreSQL handler one pooled
//! connection (TLS bridge and SCRAM) before the server starts, so an
//! unreachable or misconfigured backend stops the process with its reason
//! instead of rejecting every request.

use crate::config::{AuthBackend, Config, User};
use crate::ldap_auth::{LdapAuthHandler, LdapConfig, LdapError, LogEscaped};
use crate::postgres_auth::{PostgresAuthHandler, PostgresConfig, PostgresError};
use crate::server::{AuthHandler, SimpleAuthHandler};
use std::sync::Arc;
use thiserror::Error;
use tracing::info;

/// Why the selected backend could not be built. The payloads are the
/// backends' own errors, which escape peer-supplied text and never carry a
/// password.
#[derive(Error, Debug)]
pub enum BackendInitError {
    #[error("auth_backend ldap: {0}")]
    Ldap(#[from] LdapError),
    #[error("auth_backend postgres: {0}")]
    Postgres(#[from] PostgresError),
    /// The selected backend's block is absent (`Config::validate` refuses
    /// this; reachable only with a configuration built in code).
    #[error("{0}")]
    Missing(&'static str),
}

/// Build the authentication handler `config.auth_backend` selects.
///
/// Must run inside a multi-thread Tokio runtime: the LDAP and PostgreSQL
/// handlers bridge their async clients with `block_in_place`.
///
/// # Errors
/// [`BackendInitError`] when the backend's block is missing, its
/// configuration is refused, or its server cannot be reached and
/// authenticated to.
pub async fn build_auth_handler(config: &Config) -> Result<Arc<dyn AuthHandler>, BackendInitError> {
    match config.auth_backend {
        AuthBackend::Users => Ok(Arc::new(users_handler(&config.users))),
        AuthBackend::Ldap => {
            let ldap = config.ldap.clone().ok_or(BackendInitError::Missing(
                "auth_backend is \"ldap\" but no ldap block is configured",
            ))?;
            Ok(Arc::new(ldap_handler(ldap).await?))
        }
        AuthBackend::Postgres => {
            let pg = config.postgres.clone().ok_or(BackendInitError::Missing(
                "auth_backend is \"postgres\" but no postgres block is configured",
            ))?;
            Ok(Arc::new(PostgresAuthHandler::new(pg).await?))
        }
    }
}

/// One line naming the selected backend and its non-secret endpoint, for
/// the startup log and `--validate`. Never contains a password.
pub fn describe(config: &Config) -> String {
    match config.auth_backend {
        AuthBackend::Users => format!("users ({} configured)", config.users.len()),
        AuthBackend::Ldap => config
            .ldap
            .as_ref()
            .map_or_else(|| "ldap (no ldap block)".to_string(), describe_ldap),
        AuthBackend::Postgres => config.postgres.as_ref().map_or_else(
            || "postgres (no postgres block)".to_string(),
            describe_postgres,
        ),
    }
}

fn describe_ldap(ldap: &LdapConfig) -> String {
    format!(
        "ldap ({} server URL(s), base DN {})",
        ldap.get_server_urls().len(),
        LogEscaped(&ldap.base_dn)
    )
}

fn describe_postgres(pg: &PostgresConfig) -> String {
    let conn = &pg.connection;
    format!(
        "postgres (host {}, port {}, database {}, {})",
        LogEscaped(&conn.host),
        conn.port,
        LogEscaped(&conn.database),
        if conn.allow_cleartext {
            "cleartext (allow_cleartext)"
        } else {
            "TLS 1.3 / ML-KEM-1024"
        }
    )
}

/// The in-memory `users` list. Usernames are logged, passwords never.
fn users_handler(users: &[User]) -> SimpleAuthHandler {
    let mut handler = SimpleAuthHandler::new();
    for user in users {
        handler.add_user(&user.username, &user.password);
        info!(username = %LogEscaped(&user.username), "Added user");
    }
    handler
}

/// Build the LDAP handler and prove the directory is usable (TLS handshake
/// against `ca_path`, service Bind) before the server starts.
async fn ldap_handler(ldap: LdapConfig) -> Result<LdapAuthHandler, LdapError> {
    let handler = LdapAuthHandler::new(ldap)?;
    handler.check_connection().await?;
    Ok(handler)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap_auth::fake_ldap::{self, Script};
    use crate::pg_transport::PgConnectionConfig;

    /// Runtime-built secrets so no credential literal appears in source.
    fn sentinel(tag: &str) -> String {
        ["backends-", tag, "-", &std::process::id().to_string()].concat()
    }

    fn closed_port() -> u16 {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    }

    fn ldap_config(port: u16, bind_password: &str) -> LdapConfig {
        LdapConfig {
            url: format!("ldap://127.0.0.1:{port}"),
            base_dn: "dc=example,dc=com".to_string(),
            bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
            bind_password: Some(bind_password.into()),
            allow_cleartext_bind: true,
            timeout: 1,
            acquire_timeout: 1,
            ..LdapConfig::default()
        }
    }

    fn ldap_backend(ldap: LdapConfig) -> Config {
        Config {
            auth_backend: AuthBackend::Ldap,
            ldap: Some(ldap),
            ..Config::default()
        }
    }

    fn postgres_backend(port: u16, password: &str) -> Config {
        Config {
            auth_backend: AuthBackend::Postgres,
            postgres: Some(PostgresConfig {
                connection: PgConnectionConfig {
                    host: "127.0.0.1".into(),
                    port,
                    password: password.into(),
                    allow_cleartext: true,
                    connect_timeout_secs: 1,
                    ..PgConnectionConfig::default()
                },
                timeout: 1,
                password_hash: crate::config::POSTGRES_PASSWORD_HASH.to_string(),
                ..PostgresConfig::default()
            }),
            ..Config::default()
        }
    }

    fn assert_error_hides(err: &BackendInitError, secret: &str) {
        assert!(!err.to_string().contains(secret), "{err}");
        assert!(!format!("{err:?}").contains(secret), "{err:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_users_backend_authenticates_configured_users() {
        let pw = sentinel("user");
        let config = Config {
            users: vec![User {
                username: "alice".to_string(),
                password: pw.clone(),
                attributes: Default::default(),
            }],
            ..Config::default()
        };
        let handler = build_auth_handler(&config).await.unwrap();
        assert!(handler.authenticate("alice", &pw));
        assert!(!handler.authenticate("alice", &[pw.as_str(), "x"].concat()));
        assert!(!handler.authenticate("bob", &pw));
    }

    /// Q6 connect-or-fail: a directory that cannot be reached fails the
    /// build (Connection), and the error holds no bind password.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_ldap_backend_fails_when_directory_unreachable() {
        let pw = sentinel("bind");
        let config = ldap_backend(ldap_config(closed_port(), &pw));
        let err = match build_auth_handler(&config).await {
            Err(e) => e,
            Ok(_) => panic!("an unreachable directory must fail startup"),
        };
        assert!(
            matches!(err, BackendInitError::Ldap(LdapError::Connection(_))),
            "{err:?}"
        );
        assert!(err.to_string().starts_with("auth_backend ldap: "), "{err}");
        assert_error_hides(&err, &pw);
    }

    /// The built LDAP handler authenticates through the directory: the
    /// service Bind at startup, then search + user Bind per request; a wrong
    /// service password fails startup with a Bind error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_ldap_backend_against_fake_directory_accepts_and_rejects() {
        let svc_pw = sentinel("svc");
        let user_pw = sentinel("alice");
        let mut script = Script::new(fake_ldap::Mode::None);
        script.accounts = vec![
            ("cn=svc,dc=example,dc=com".to_string(), svc_pw.clone()),
            (script.entry_dn.clone(), user_pw.clone()),
        ];
        let (port, _counters) = fake_ldap::spawn(script).await;

        let handler = build_auth_handler(&ldap_backend(ldap_config(port, &svc_pw)))
            .await
            .unwrap();
        assert!(handler.authenticate("alice", &user_pw));
        assert!(!handler.authenticate("alice", &[user_pw.as_str(), "x"].concat()));

        let wrong = [svc_pw.as_str(), "x"].concat();
        let err = match build_auth_handler(&ldap_backend(ldap_config(port, &wrong))).await {
            Err(e) => e,
            Ok(_) => panic!("a refused service bind must fail startup"),
        };
        assert!(
            matches!(err, BackendInitError::Ldap(LdapError::Bind(_))),
            "{err:?}"
        );
        assert_error_hides(&err, &wrong);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_postgres_backend_fails_without_server() {
        let pw = sentinel("db");
        let err = match build_auth_handler(&postgres_backend(closed_port(), &pw)).await {
            Err(e) => e,
            Ok(_) => panic!("an unreachable database must fail startup"),
        };
        assert!(
            matches!(
                err,
                BackendInitError::Postgres(PostgresError::Connection(_))
            ),
            "{err:?}"
        );
        assert!(
            err.to_string().starts_with("auth_backend postgres: "),
            "{err}"
        );
        assert_error_hides(&err, &pw);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_missing_block_is_an_error_not_another_backend() {
        for backend in [AuthBackend::Ldap, AuthBackend::Postgres] {
            let config = Config {
                auth_backend: backend,
                ..Config::default()
            };
            match build_auth_handler(&config).await {
                Err(BackendInitError::Missing(msg)) => assert!(msg.contains(backend.as_str())),
                Err(e) => panic!("expected Missing, got {e}"),
                Ok(_) => panic!("expected Missing, got a handler"),
            }
        }
    }

    #[test]
    fn describe_contains_no_secret() {
        let pw = sentinel("describe");
        let ldap = describe(&ldap_backend(ldap_config(636, &pw)));
        assert_eq!(ldap, "ldap (1 server URL(s), base DN dc=example,dc=com)");
        let pg = describe(&postgres_backend(5432, &pw));
        assert_eq!(
            pg,
            "postgres (host 127.0.0.1, port 5432, database radius, cleartext (allow_cleartext))"
        );
        let users = describe(&Config {
            users: vec![User {
                username: "alice".to_string(),
                password: pw.clone(),
                attributes: Default::default(),
            }],
            ..Config::default()
        });
        assert_eq!(users, "users (1 configured)");
        for line in [ldap, pg, users] {
            assert!(!line.contains(&pw), "{line}");
        }
    }
}
