//! Credential backend selection for the server binary (`auth_backend`), and
//! the durable accounting store (`accounting_backend`).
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

use crate::accounting::durable::DurableAccounting;
use crate::accounting::file::FileAccountingHandler;
use crate::accounting::pg_schema::StoreCheckError;
use crate::accounting::postgres::PostgresAccountingHandler;
use crate::accounting::{AccountingHandler, SimpleAccountingHandler};
use crate::config::{AccountingBackend, AuthBackend, Config, User};
use crate::ldap_auth::{LdapAuthHandler, LdapConfig, LdapError, LogEscaped};
use crate::pg_transport::{AccountingDatabaseConfig, PgConnectError};
use crate::postgres_auth::{PostgresAuthHandler, PostgresConfig, PostgresError};
use crate::server::{AuthHandler, SimpleAuthHandler};
use std::sync::Arc;
use thiserror::Error;
use tracing::{info, warn};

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
    /// The accounting file could not be opened or failed its checks.
    #[error("accounting_backend file: {0}")]
    AccountingFile(std::io::Error),
    /// The accounting database could not be reached or authenticated to.
    #[error("accounting_backend postgres: {0}")]
    AccountingPostgres(PgConnectError),
    /// The accounting schema is missing or out of date.
    #[error("accounting_backend postgres: {0}")]
    AccountingSchema(String),
    /// The accounting role lacks a privilege ingest needs.
    #[error("accounting_backend postgres: {0}")]
    AccountingGrants(String),
    /// The accounting role could change or erase records (NIST SP 800-53
    /// AU-9) and `allow_privileged_role` is not set.
    #[error("accounting_backend postgres: {0}")]
    AccountingPrivileges(String),
    /// The accounting role could not be checked (the text is escaped).
    #[error("accounting_backend postgres: {0}")]
    AccountingCheck(String),
}

impl From<StoreCheckError> for BackendInitError {
    fn from(e: StoreCheckError) -> Self {
        // Only the query error holds text from the database. The others are
        // static, and LogEscaped would cut a long list of causes before the
        // remedy at its end (LOG_FIELD_MAX_BYTES).
        let text = match &e {
            StoreCheckError::Query(_) => LogEscaped(&e.to_string()).to_string(),
            StoreCheckError::Schema(_)
            | StoreCheckError::Unexpected(_)
            | StoreCheckError::MissingGrants(_)
            | StoreCheckError::Privileged(_) => e.to_string(),
        };
        match e {
            StoreCheckError::Schema(_) | StoreCheckError::Unexpected(_) => {
                Self::AccountingSchema(text)
            }
            StoreCheckError::MissingGrants(_) => Self::AccountingGrants(text),
            StoreCheckError::Privileged(_) => Self::AccountingPrivileges(text),
            StoreCheckError::Query(_) => Self::AccountingCheck(text),
        }
    }
}

/// The accounting handler the binary installs, and its parts.
pub struct BuiltAccounting {
    /// Store first, then live view: install this with
    /// `ServerConfig::with_accounting_handler` and the management API.
    pub handler: Arc<DurableAccounting>,
    /// The per-pod live view (`/api/v1/sessions`), for the stale-session
    /// reaper.
    pub live: Arc<SimpleAccountingHandler>,
    /// The PostgreSQL store, when selected.
    pub postgres: Option<Arc<PostgresAccountingHandler>>,
}

/// Build the accounting handler `config.accounting_backend` selects.
///
/// Connect-or-fail, like [`build_auth_handler`]: the file is opened (and
/// checked) and the database reached, authenticated to and its schema and
/// role checked before the server starts, so a store that cannot record
/// stops the process with its reason instead of leaving every NAS without an
/// Accounting-Response.
///
/// # Errors
/// [`BackendInitError`] when the store's key is missing, the file is
/// refused, or the database cannot be reached, lacks the schema, or its role
/// is not append-only.
pub async fn build_accounting(config: &Config) -> Result<BuiltAccounting, BackendInitError> {
    let live = Arc::new(SimpleAccountingHandler::new());
    let (store, postgres): (Option<Arc<dyn AccountingHandler>>, _) = match config.accounting_backend
    {
        AccountingBackend::Memory => (None, None),
        AccountingBackend::File => (Some(file_store(config).await?), None),
        AccountingBackend::Postgres => {
            let pg = postgres_store(config).await?;
            (Some(pg.clone() as Arc<dyn AccountingHandler>), Some(pg))
        }
    };
    Ok(BuiltAccounting {
        handler: Arc::new(DurableAccounting::new(Arc::clone(&live), store)),
        live,
        postgres,
    })
}

async fn file_store(config: &Config) -> Result<Arc<dyn AccountingHandler>, BackendInitError> {
    let path = config
        .accounting_log_path
        .as_deref()
        .ok_or(BackendInitError::Missing(
            "accounting_backend is \"file\" but accounting_log_path is not set",
        ))?;
    let handler = FileAccountingHandler::new(path.into())
        .await
        .map_err(BackendInitError::AccountingFile)?;
    #[cfg(unix)]
    if let Some(audit) = config.audit_log_path.as_deref()
        && same_file(handler.path(), std::path::Path::new(audit))
    {
        // CWE-41: `Config::validate` compares the strings; an alias (`//`,
        // `.`, a symlinked directory) is caught here, by device and inode
        // once both exist, so accounting and audit records never share a
        // file (AU-9).
        return Err(BackendInitError::AccountingFile(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "accounting_log_path {}: is the same file as audit_log_path",
                LogEscaped(&handler.path().to_string_lossy())
            ),
        )));
    }
    Ok(Arc::new(handler))
}

/// Whether `accounting` (canonical, already open) and `audit` name the same
/// file: the same device and inode when the audit file exists (it is opened
/// before the accounting store), else the same canonical path.
#[cfg(unix)]
fn same_file(accounting: &std::path::Path, audit: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if let (Ok(a), Ok(b)) = (std::fs::metadata(accounting), std::fs::metadata(audit)) {
        return (a.dev(), a.ino()) == (b.dev(), b.ino());
    }
    match (audit.parent(), audit.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|p| p.join(name) == accounting)
            .unwrap_or(false),
        _ => false,
    }
}

/// Connect through the TLS bridge (`connect` only, never a caller-built
/// pool), then check the schema and that the role cannot change or erase
/// records (NIST SP 800-53 AU-9). No DDL: the schema belongs to another role.
async fn postgres_store(
    config: &Config,
) -> Result<Arc<PostgresAccountingHandler>, BackendInitError> {
    let db = config
        .accounting_database
        .as_ref()
        .ok_or(BackendInitError::Missing(
            "accounting_backend is \"postgres\" but no accounting_database block is configured",
        ))?;
    let handler = PostgresAccountingHandler::connect(db)
        .await
        .map_err(BackendInitError::AccountingPostgres)?;
    let check = handler.verify_store(db.allow_privileged_role).await?;
    if check.violations.is_empty() {
        info!("accounting store is append-only for the accounting_database role");
    } else {
        // NIST SP 800-53 AC-6(9): the opt-out is logged at every start.
        warn!(
            "accounting_database.allow_privileged_role is set: the accounting_database role is \
             not append-only ({}); a compromised server could erase or rewrite accounting \
             records (NIST SP 800-53 AU-9)",
            check.violations.join(", ")
        );
    }
    Ok(Arc::new(handler))
}

/// One line naming the accounting store and its non-secret location, for
/// the startup log and `--validate`. Never contains a password.
pub fn describe_accounting(config: &Config) -> String {
    match config.accounting_backend {
        AccountingBackend::Memory => "memory (per pod, not durable)".to_string(),
        AccountingBackend::File => format!(
            "file ({})",
            LogEscaped(config.accounting_log_path.as_deref().unwrap_or("<unset>"))
        ),
        AccountingBackend::Postgres => config.accounting_database.as_ref().map_or_else(
            || "postgres (no accounting_database block)".to_string(),
            describe_accounting_db,
        ),
    }
}

fn describe_accounting_db(db: &AccountingDatabaseConfig) -> String {
    describe_connection("postgres", &db.connection)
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
    describe_connection("postgres", &pg.connection)
}

fn describe_connection(label: &str, conn: &crate::pg_transport::PgConnectionConfig) -> String {
    format!(
        "{label} (host {}, port {}, database {}, {})",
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
        handler.add_user(&user.username, user.password.expose());
        info!(username = ?LogEscaped(&user.username), "Added user");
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
        // Fixed messages: the error is never formatted into the panic
        // message (CodeQL rust/cleartext-logging).
        assert!(
            !err.to_string().contains(secret),
            "error Display must not echo the password"
        );
        assert!(
            !format!("{err:?}").contains(secret),
            "error Debug must not echo the password"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_users_backend_authenticates_configured_users() {
        let pw = sentinel("user");
        let config = Config {
            users: vec![User {
                username: "alice".to_string(),
                password: pw.clone().into(),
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
            "expected an LDAP Connection error"
        );
        assert!(
            err.to_string().starts_with("auth_backend ldap: "),
            "error must name auth_backend ldap"
        );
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
            "expected an LDAP Bind error"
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
            "expected a PostgreSQL Connection error"
        );
        assert!(
            err.to_string().starts_with("auth_backend postgres: "),
            "error must name auth_backend postgres"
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
                Err(_) => panic!("expected Missing, got another error"),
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
                password: pw.clone().into(),
                attributes: Default::default(),
            }],
            ..Config::default()
        });
        assert_eq!(users, "users (1 configured)");
        for line in [ldap, pg, users] {
            assert!(!line.contains(&pw), "{line}");
        }
    }

    // --- accounting_backend ---

    fn file_backend(path: &std::path::Path) -> Config {
        Config {
            accounting_backend: AccountingBackend::File,
            accounting_log_path: Some(path.to_string_lossy().into_owned()),
            ..Config::default()
        }
    }

    fn accounting_postgres(port: u16, password: &str) -> Config {
        Config {
            accounting_backend: AccountingBackend::Postgres,
            accounting_database: Some(AccountingDatabaseConfig {
                connection: PgConnectionConfig {
                    host: "127.0.0.1".into(),
                    port,
                    password: password.into(),
                    allow_cleartext: true,
                    connect_timeout_secs: 1,
                    ..PgConnectionConfig::default()
                },
                max_connections: 2,
                acquire_timeout_secs: 2,
                allow_privileged_role: false,
            }),
            ..Config::default()
        }
    }

    #[cfg(unix)]
    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[tokio::test]
    async fn build_memory_accounting_has_no_store() {
        let built = build_accounting(&Config::default()).await.unwrap();
        assert!(!built.handler.has_store());
        assert!(built.postgres.is_none());
        assert!(Arc::ptr_eq(built.handler.live(), &built.live));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn build_file_accounting_opens_0600_file() {
        use std::os::unix::fs::MetadataExt;
        let dir = private_dir();
        let path = dir.path().join("accounting.jsonl");
        let built = build_accounting(&file_backend(&path)).await.unwrap();
        assert!(built.handler.has_store());
        assert!(built.postgres.is_none());
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn build_file_accounting_refuses_symlink() {
        let dir = private_dir();
        let target = dir.path().join("elsewhere");
        let link = dir.path().join("accounting.jsonl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = match build_accounting(&file_backend(&link)).await {
            Err(e) => e,
            Ok(_) => panic!("a symlinked accounting file must fail startup"),
        };
        assert!(
            matches!(err, BackendInitError::AccountingFile(_)),
            "expected an AccountingFile error"
        );
        assert!(
            err.to_string().starts_with("accounting_backend file: "),
            "error must name accounting_backend file"
        );
        assert!(!target.exists());
    }

    /// QA-002 / CWE-41: an `accounting_log_path` that aliases the audit log
    /// (`//`, `.`, a symlinked directory) passes the string comparison in
    /// `Config::validate` and is refused at startup by device and inode.
    #[cfg(unix)]
    #[tokio::test]
    async fn build_file_accounting_refuses_audit_log_alias() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_dir();
        let audit = dir.path().join("audit.log");
        std::fs::write(&audit, "").unwrap();
        std::fs::set_permissions(&audit, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let base = dir.path().to_string_lossy().into_owned();
        let aliases = [
            format!("{base}//audit.log"),
            format!("{base}/./audit.log"),
            link.join("audit.log").to_string_lossy().into_owned(),
        ];
        for alias in &aliases {
            let mut config = file_backend(std::path::Path::new(alias));
            config.audit_log_path = Some(audit.to_string_lossy().into_owned());
            let err = match build_accounting(&config).await {
                Err(e) => e,
                Ok(_) => panic!("an accounting path aliasing the audit log must fail startup"),
            };
            assert!(
                err.to_string()
                    .contains("is the same file as audit_log_path"),
                "expected the audit-alias refusal"
            );
        }
        // Not yet existing audit file: caught by the canonical path.
        let fresh = dir.path().join("fresh.log");
        let mut config = file_backend(&link.join("fresh.log"));
        config.audit_log_path = Some(fresh.to_string_lossy().into_owned());
        assert!(build_accounting(&config).await.is_err());

        // A distinct file next to the audit log is accepted.
        let mut config = file_backend(&dir.path().join("accounting.jsonl"));
        config.audit_log_path = Some(audit.to_string_lossy().into_owned());
        assert!(build_accounting(&config).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn build_postgres_accounting_fails_without_server() {
        let pw = sentinel("acct-db");
        let err = match build_accounting(&accounting_postgres(closed_port(), &pw)).await {
            Err(e) => e,
            Ok(_) => panic!("an unreachable accounting database must fail startup"),
        };
        assert!(
            matches!(err, BackendInitError::AccountingPostgres(_)),
            "expected an AccountingPostgres error"
        );
        assert!(
            err.to_string().starts_with("accounting_backend postgres: "),
            "error must name accounting_backend postgres"
        );
        assert_error_hides(&err, &pw);
    }

    #[tokio::test]
    async fn a_missing_accounting_key_is_an_error_not_memory() {
        for backend in [AccountingBackend::File, AccountingBackend::Postgres] {
            let config = Config {
                accounting_backend: backend,
                ..Config::default()
            };
            match build_accounting(&config).await {
                Err(BackendInitError::Missing(msg)) => assert!(msg.contains(backend.as_str())),
                Err(_) => panic!("expected Missing, got another error"),
                Ok(_) => panic!("expected Missing, got a handler"),
            }
        }
    }

    /// The role-check errors keep their kind and text, and hold no
    /// configured role name or password.
    #[test]
    fn store_check_errors_name_the_backend_and_the_fix() {
        let grants = "crates/radius-server/migrations/accounting/grants.sql";
        let cases: [(StoreCheckError, &str); 4] = [
            (
                StoreCheckError::Schema(vec!["x"]),
                "crates/radius-server/migrations/accounting/0002_append_only.sql",
            ),
            (StoreCheckError::MissingGrants(vec!["x"]), grants),
            (
                StoreCheckError::Privileged(vec!["x"]),
                "accounting_database.allow_privileged_role",
            ),
            (
                StoreCheckError::Query(sqlx::Error::PoolTimedOut),
                "role check failed",
            ),
        ];
        for (error, want) in cases {
            let text = error.to_string();
            let built = BackendInitError::from(error);
            assert_eq!(
                built.to_string(),
                ["accounting_backend postgres: ", &text].concat(),
                "the static text needs no escaping"
            );
            assert!(text.contains(want), "{text}");
        }
    }

    /// However many causes there are, the operator sees all of them and the
    /// remedy after them.
    #[test]
    fn long_store_refusals_are_not_cut() {
        use crate::accounting::pg_schema::FORBIDDEN;
        use crate::log_escape::LOG_FIELD_MAX_BYTES;
        let labels: Vec<_> = FORBIDDEN.iter().map(|(_, label)| *label).collect();
        for (error, remedy) in [
            (
                StoreCheckError::Privileged(labels.clone()),
                "allow_privileged_role = true",
            ),
            (
                StoreCheckError::Schema(labels.clone()),
                "upgrade_single_role.sql",
            ),
            (
                StoreCheckError::Unexpected(labels.clone()),
                "drop it as the owner role",
            ),
            (StoreCheckError::MissingGrants(labels.clone()), "grants.sql"),
        ] {
            let text = BackendInitError::from(error).to_string();
            assert!(
                text.len() > LOG_FIELD_MAX_BYTES,
                "too short to test the limit"
            );
            assert!(text.contains(remedy), "the remedy is missing");
            for label in &labels {
                assert!(text.contains(label), "a cause is missing");
            }
        }
    }

    /// The removed retention key is refused at load, so no store is built
    /// and no connection is made.
    #[cfg(unix)]
    #[test]
    fn retention_key_is_refused_at_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_dir();
        let path = dir.path().join("config.json");
        let pw = sentinel("db");
        let load = |extra: serde_json::Value| {
            let mut json = serde_json::to_value(accounting_postgres(1, &pw)).unwrap();
            json["secret"] = sentinel("shared-secret").into();
            json["accounting_database"]["connection"]["password"] = pw.as_str().into();
            json["accounting_retention_days"] = extra;
            std::fs::write(&path, json.to_string()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            Config::from_file(&path).map_err(|e| e.to_string())
        };
        assert!(load(serde_json::Value::Null).is_ok());
        match load(serde_json::json!(30)) {
            Err(msg) => assert!(msg.contains("accounting_retention_days is no longer supported")),
            Ok(_) => panic!("the removed key must be refused"),
        }
    }

    #[test]
    fn describe_accounting_contains_no_secret() {
        let pw = sentinel("describe-acct");
        let memory = describe_accounting(&Config::default());
        assert_eq!(memory, "memory (per pod, not durable)");
        let file = describe_accounting(&file_backend(std::path::Path::new(
            "/var/log/radius/accounting/accounting.jsonl",
        )));
        assert_eq!(file, "file (/var/log/radius/accounting/accounting.jsonl)");
        let pg = describe_accounting(&accounting_postgres(5432, &pw));
        assert_eq!(
            pg,
            "postgres (host 127.0.0.1, port 5432, database radius, cleartext (allow_cleartext))"
        );
        for line in [memory, file, pg] {
            assert!(
                !line.contains(&pw),
                "describe_accounting output must not contain the password"
            );
        }
    }

    /// CWE-117: a configured username stays inside one quoted field.
    #[test]
    fn added_user_log_quotes_username() {
        use crate::log_escape::test_support::{
            assert_hostile_field_contained, capture_logs, hostile_value,
        };
        let users = [User {
            username: hostile_value("u"),
            password: sentinel("user").into(),
            attributes: Default::default(),
        }];
        let (_, log) = capture_logs(|| users_handler(&users));
        assert_hostile_field_contained(&log, "Added user", "username");
    }
}
