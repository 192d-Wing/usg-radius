//! Live tests of the append-only accounting store (NIST SP 800-53 AU-9)
//! against a real PostgreSQL. `#[ignore]`d: set `PGTEST_HOST`, `PGTEST_PORT`,
//! `PGTEST_DB`, `PGTEST_USER` (a superuser), `PGTEST_PASSWORD` and, for TLS,
//! `PGTEST_CA`, then
//! `cargo test -p radius-server --lib accounting::pg_schema -- --ignored
//! --test-threads=1`. CI runs them through `tests/postgres-live.sh`.
//!
//! Each test gets its own schema and roles, set up from the shipped files,
//! and drops them again. Run one test at a time all the same: two of them
//! GRANT on the shared database, and PostgreSQL can refuse concurrent changes
//! of one catalog row ("tuple concurrently updated"). PostgreSQL itself
//! enforces what is asserted here; failure text is SQLSTATE codes and static
//! labels only.

use super::*;
use crate::accounting::postgres::PostgresAccountingHandler;
use crate::accounting::{AccountingHandler, AccountingResult};
use crate::pg_transport::{self, AccountingDatabaseConfig, PgTransportPool};
use radius_proto::{Code, Packet};
use sqlx::{AssertSqlSafe, PgPool};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

mod nas_identity;
mod regressions;
mod upgrade;

/// Roles, without the per-test prefix.
const OWNER: &str = "owner";
const WRITER: &str = "writer";
const RETENTION: &str = "retention";
/// LOGIN, member of the owner role.
const PRIVILEGED: &str = "priv";

/// SQLSTATE `insufficient_privilege`, also raised by the guard trigger.
const REFUSED: &str = "42501";
/// SQLSTATE `check_violation`.
const CHECK_VIOLATION: &str = "23514";

/// A test's own database, without the per-test prefix.
const OWN_DATABASE: &str = "db";

const SESSION: &str = "s-1";
const USER: &str = "live-user";
const APPEND_ONLY: &str = "closed session record is append-only";

const COUNT_SESSIONS: &str = "SELECT count(*)::text FROM @s.radius_sessions";
const COUNT_EVENTS: &str = "SELECT count(*)::text FROM @s.radius_accounting_events";
/// Every closed session row, all columns.
const CLOSED_ROWS: &str = "SELECT coalesce(string_agg(r::text, ';' ORDER BY id), '') \
     FROM @s.radius_sessions r WHERE NOT is_active";
/// Every event row, all columns.
const EVENT_ROWS: &str = "SELECT coalesce(string_agg(e::text, ';' ORDER BY id), '') \
     FROM @s.radius_accounting_events e";
const PURGE: &str = "SELECT sessions_deleted || ',' || events_deleted \
     FROM @s.radius_accounting_purge()";

/// One schema and its roles. In SQL passed to its methods, `@` stands for the
/// per-test name prefix: `@s` is the schema, `@writer` the writer role.
struct Store {
    admin: PgTransportPool,
    base: AccountingDatabaseConfig,
    prefix: String,
}

fn sqlstate(e: &sqlx::Error) -> String {
    e.as_database_error()
        .and_then(|e| e.code())
        .map_or_else(|| "no SQLSTATE".into(), |code| code.into_owned())
}

/// The value, or a panic naming only `what` and the SQLSTATE.
fn ok<T>(what: &str, result: Result<T, sqlx::Error>) -> T {
    result.unwrap_or_else(|e| panic!("{what} failed: {}", sqlstate(&e)))
}

/// Assert that the server refused the statement with 42501.
fn assert_refused<T>(what: &str, result: Result<T, sqlx::Error>) -> String {
    match result {
        Ok(_) => panic!("must be refused: {what}"),
        Err(e) => {
            assert_eq!(sqlstate(&e), REFUSED, "{what}");
            e.to_string()
        }
    }
}

async fn open(config: &AccountingDatabaseConfig) -> PgTransportPool {
    pg_transport::connect_pool(&config.connection, 2, Duration::from_secs(10))
        .await
        .expect("connect")
}

impl Store {
    /// The schema and roles, with no tables.
    async fn empty() -> Store {
        Store::create(None).await
    }

    /// With `defaults`, in a database of its own that has these settings, so
    /// that what a test does to the database does not reach other tests.
    async fn create(defaults: Option<&[&str]>) -> Store {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let prefix = format!(
            "qa{}_{}_",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut base = pg_transport::test_db_config_from_env();
        base.max_connections = 2;
        let mut admin = open(&base).await;
        if let Some(defaults) = defaults {
            let name = [&prefix, OWN_DATABASE].concat();
            let mut statements = vec![format!("CREATE DATABASE {name}")];
            statements.extend(
                defaults
                    .iter()
                    .map(|set| format!("ALTER DATABASE {name} SET {set}")),
            );
            for statement in statements {
                let run = sqlx::raw_sql(AssertSqlSafe(statement))
                    .execute(admin.pool())
                    .await;
                ok("own database", run);
            }
            base.connection.database = name;
            admin = open(&base).await;
        }
        let password = format!("{:032x}", rand::random::<u128>());
        base.connection.password = password.clone().into();
        let store = Store {
            admin,
            base,
            prefix,
        };
        store
            .admin(&format!(
                "CREATE ROLE @{OWNER} NOLOGIN;
                 CREATE ROLE @{RETENTION} NOLOGIN;
                 CREATE ROLE @{WRITER} LOGIN PASSWORD '{password}';
                 CREATE ROLE @{PRIVILEGED} LOGIN PASSWORD '{password}' IN ROLE @{OWNER};
                 CREATE SCHEMA @s AUTHORIZATION @{OWNER};
                 ALTER ROLE @{WRITER} SET search_path = @s;
                 ALTER ROLE @{PRIVILEGED} SET search_path = @s;"
            ))
            .await;
        store
    }

    /// The shipped migrations as the owner role, then the shipped grants.
    async fn migrated() -> Store {
        let store = Store::empty().await;
        store.migrate_as_owner(MIGRATION_TABLES).await;
        store.migrate_as_owner(MIGRATION_APPEND_ONLY).await;
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        store.grant().await;
        store
    }

    fn sql(&self, template: &str) -> AssertSqlSafe<String> {
        AssertSqlSafe(template.replace('@', &self.prefix))
    }

    fn name(&self, name: &str) -> String {
        [&self.prefix, name].concat()
    }

    async fn migrate_as_owner(&self, file: &'static str) {
        ok("migration", self.as_role(OWNER, file).await);
    }

    async fn grant(&self) {
        let grants =
            render_grants_for_test(&self.name("s"), &self.name(WRITER), &self.name(RETENTION));
        let mut tx = self.admin.pool().begin().await.unwrap();
        let run = sqlx::raw_sql(AssertSqlSafe(grants)).execute(&mut *tx).await;
        ok("grants.sql", run);
        // grants.sql sets search_path; do not leave it on a pooled session.
        ok(
            "RESET",
            sqlx::raw_sql("RESET search_path").execute(&mut *tx).await,
        );
        tx.commit().await.unwrap();
    }

    /// Run statements as the superuser.
    async fn admin(&self, template: &str) {
        let run = sqlx::raw_sql(self.sql(template))
            .execute(self.admin.pool())
            .await;
        ok("superuser statement", run);
    }

    /// One text value read as the superuser.
    async fn read(&self, template: &str) -> String {
        let row = sqlx::query_scalar(self.sql(template))
            .fetch_one(self.admin.pool())
            .await;
        ok("superuser query", row)
    }

    /// Run statements with the privileges of `role` (a NOLOGIN role has no
    /// connection of its own) in one transaction.
    async fn as_role(&self, role: &str, template: &str) -> Result<(), sqlx::Error> {
        let mut tx = self.admin.pool().begin().await?;
        let enter = format!("SET LOCAL ROLE @{role}; SET LOCAL search_path = @s;");
        sqlx::raw_sql(self.sql(&enter)).execute(&mut *tx).await?;
        sqlx::raw_sql(self.sql(template)).execute(&mut *tx).await?;
        tx.commit().await
    }

    /// The purge function's result, run as the retention role.
    async fn purge(&self) -> String {
        let mut tx = self.admin.pool().begin().await.unwrap();
        let enter = self.sql(&format!("SET LOCAL ROLE @{RETENTION}"));
        ok("SET ROLE", sqlx::raw_sql(enter).execute(&mut *tx).await);
        let deleted = sqlx::query_scalar(self.sql(PURGE))
            .fetch_one(&mut *tx)
            .await;
        tx.commit().await.unwrap();
        ok("purge as the retention role", deleted)
    }

    fn config(&self, role: &str) -> AccountingDatabaseConfig {
        let mut config = self.base.clone();
        config.connection.username = self.name(role);
        config
    }

    /// A pool logged in as `role`.
    async fn login(&self, role: &str) -> PgTransportPool {
        open(&self.config(role)).await
    }

    async fn handler(&self, role: &str) -> PostgresAccountingHandler {
        PostgresAccountingHandler::connect(&self.config(role))
            .await
            .expect("connect the handler")
    }

    async fn drop_all(&self) {
        let roles = format!(
            "SELECT rolname FROM pg_roles WHERE starts_with(rolname, '{}')",
            self.prefix
        );
        let roles: Vec<String> = sqlx::query_scalar(AssertSqlSafe(roles))
            .fetch_all(self.admin.pool())
            .await
            .unwrap_or_default();
        let mut cleanup: Vec<String> = ["@s", "@s_old", "@s_new", "@mark"]
            .map(|schema| format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
            .into();
        cleanup.extend(roles.iter().map(|role| format!("DROP OWNED BY {role}")));
        cleanup.extend(roles.iter().map(|role| format!("DROP ROLE {role}")));
        for statement in cleanup {
            let _ = sqlx::raw_sql(self.sql(&statement))
                .execute(self.admin.pool())
                .await;
        }
        let own = self.name(OWN_DATABASE);
        if self.base.connection.database == own {
            let shared = open(&pg_transport::test_db_config_from_env()).await;
            let drop = AssertSqlSafe(format!("DROP DATABASE {own} WITH (FORCE)"));
            let _ = sqlx::raw_sql(drop).execute(shared.pool()).await;
        }
    }
}

/// Run `body` on `store`, then drop the schema and roles whatever happened.
async fn run<F, Fut>(store: Store, body: F)
where
    F: FnOnce(Arc<Store>) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let store = Arc::new(store);
    let outcome = tokio::spawn(body(Arc::clone(&store))).await;
    store.drop_all().await;
    if let Err(e) = outcome {
        std::panic::resume_unwind(e.into_panic());
    }
}

fn nas() -> IpAddr {
    IpAddr::from([192, 0, 2, 40])
}

fn packet() -> Packet {
    Packet::new(Code::AccountingRequest, 1, [0u8; 16])
}

async fn start(handler: &PostgresAccountingHandler, session: &str) {
    let result = handler.handle_start(session, USER, nas(), &packet()).await;
    assert!(matches!(result, Ok(AccountingResult::Success)), "Start");
}

async fn stop(handler: &PostgresAccountingHandler, session: &str) {
    let result = handler.handle_stop(session, USER, nas(), &packet()).await;
    assert!(matches!(result, Ok(AccountingResult::Success)), "Stop");
}

async fn execute(pool: &PgPool, sql: AssertSqlSafe<String>) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(sql).execute(pool).await.map(|_| ())
}

/// The labels the check gives, asserting that the opt-out reports the same
/// ones and that the role is refused without it when there are any.
async fn role_violations(handler: &PostgresAccountingHandler) -> Vec<&'static str> {
    let allowed = handler
        .verify_store(true)
        .await
        .expect("no schema or grant problem")
        .violations;
    match handler.verify_store(false).await {
        Ok(check) => {
            assert!(check.violations.is_empty());
            assert!(allowed.is_empty(), "accepted without the opt-out");
        }
        Err(StoreCheckError::Privileged(refused)) => assert_eq!(refused, allowed),
        Err(_) => panic!("unexpected kind of error"),
    }
    allowed
}

/// Every forbidden label, except those of `without` (column names).
fn forbidden_labels(without: &[&str]) -> Vec<&'static str> {
    FORBIDDEN
        .iter()
        .filter(|(column, _)| !without.contains(column))
        .map(|(_, label)| *label)
        .collect()
}

const OWNS_LABEL: &str = "owns objects in the database";
const ASSIGNED_LABEL: &str = "can set id, created_at or closed_at of an accounting record";

// L1: the role the shipped files set up passes the startup check.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn shipped_grants_make_an_append_only_writer() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        assert!(role_violations(&handler).await.is_empty());
        // Applying the files again (an upgrade) changes nothing.
        store.migrate_as_owner(MIGRATION_TABLES).await;
        store.migrate_as_owner(MIGRATION_APPEND_ONLY).await;
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        store.grant().await;
        assert!(role_violations(&handler).await.is_empty());
    })
    .await;
}

// L2-L4: every statement by which the writer could change or erase a stored
// record, or weaken the guard, is refused by PostgreSQL and changes nothing.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn writer_cannot_change_or_erase_records() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        stop(&handler, SESSION).await;
        start(&handler, "s-active").await;
        let (closed, events) = (store.read(CLOSED_ROWS).await, store.read(EVENT_ROWS).await);
        assert!(!closed.is_empty() && !events.is_empty());

        let writer = store.login(WRITER).await;
        for statement in [
            "DELETE FROM radius_sessions",
            "DELETE FROM radius_accounting_events",
            "TRUNCATE radius_sessions",
            "TRUNCATE radius_accounting_events",
            "DROP TABLE radius_sessions",
            "UPDATE radius_accounting_events SET username = 'x'",
            "INSERT INTO radius_accounting_events (id, timestamp, event_type, nas_ip) \
             SELECT 1, 0, 'x', '192.0.2.1' \
             ON CONFLICT (id) DO UPDATE SET username = 'x'",
            "MERGE INTO radius_sessions r USING (SELECT 1) o ON r.is_active \
             WHEN MATCHED THEN DELETE",
            "UPDATE radius_sessions SET session_id = 'x' WHERE is_active",
            "UPDATE radius_sessions SET nas_ip = '192.0.2.1' WHERE is_active",
            // Columns the database assigns.
            "UPDATE radius_sessions SET closed_at = '1970-01-01' WHERE session_id = 's-1'",
            "INSERT INTO radius_sessions (id, session_id, username, nas_ip, start_time, \
             last_update) OVERRIDING SYSTEM VALUE \
             SELECT id, 'x', 'x', '192.0.2.1', 0, 0 FROM radius_sessions WHERE NOT is_active \
             ON CONFLICT (id) DO UPDATE SET username = 'x'",
            "INSERT INTO radius_accounting_events (timestamp, event_type, nas_ip, created_at) \
             VALUES (0, 'x', '192.0.2.1', '2001-01-01')",
            "INSERT INTO radius_accounting_events (id, timestamp, event_type, nas_ip) \
             VALUES (1000, 0, 'x', '192.0.2.1')",
            "UPDATE radius_accounting_settings SET retention_days = 1",
            "DELETE FROM radius_accounting_settings",
            "SELECT * FROM radius_accounting_purge()",
            "SELECT setval('radius_accounting_events_id_seq', 1)",
            "ALTER TABLE radius_sessions DISABLE TRIGGER radius_sessions_append_only",
            "DROP TRIGGER radius_sessions_append_only ON radius_sessions",
            "CREATE TRIGGER t BEFORE INSERT ON radius_accounting_events FOR EACH ROW \
             EXECUTE FUNCTION radius_sessions_append_only()",
            "ALTER FUNCTION radius_accounting_purge() SECURITY INVOKER",
            "CREATE TABLE @s.t (i int)",
            "SET session_replication_role = replica",
            "SET ROLE @owner",
            "SET ROLE @retention",
        ] {
            assert_refused(
                statement,
                execute(writer.pool(), store.sql(statement)).await,
            );
        }
        // Reaching a closed row: refused by the trigger, whichever way.
        for statement in [
            "UPDATE radius_sessions SET input_octets = 0 WHERE session_id = 's-1'",
            "UPDATE radius_sessions SET is_active = true WHERE session_id = 's-1'",
            // All rows, the active one included: nothing is changed.
            "UPDATE radius_sessions SET username = 'x'",
            "MERGE INTO radius_sessions r USING (SELECT 1) o ON NOT r.is_active \
             WHEN MATCHED THEN UPDATE SET username = 'x'",
        ] {
            let text = assert_refused(
                statement,
                execute(writer.pool(), store.sql(statement)).await,
            );
            assert!(text.contains(APPEND_ONLY), "{statement}");
        }
        assert!(
            store.read(CLOSED_ROWS).await == closed,
            "a closed row changed"
        );
        assert!(store.read(EVENT_ROWS).await == events, "an event changed");
        assert_eq!(store.read(COUNT_SESSIONS).await, "2");
    })
    .await;
}

// L5: Start, Interim-Update, Stop and Accounting-Off naming a closed session
// are answered (no trigger error) and leave the closed record alone.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn handler_never_touches_a_closed_record() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        start(&handler, SESSION).await; // duplicate Start: same active row
        assert_eq!(store.read(COUNT_SESSIONS).await, "1");
        stop(&handler, SESSION).await;
        let closed = store.read(CLOSED_ROWS).await;
        assert_eq!(store.read(COUNT_EVENTS).await, "3");

        stop(&handler, SESSION).await; // repeated Stop: event only
        let interim = handler
            .handle_interim_update(SESSION, USER, nas(), &packet())
            .await;
        assert!(matches!(interim, Ok(AccountingResult::Success)));
        assert!(
            store.read(CLOSED_ROWS).await == closed,
            "closed row changed"
        );
        assert_eq!(store.read(COUNT_SESSIONS).await, "1");
        assert_eq!(store.read(COUNT_EVENTS).await, "5");

        start(&handler, SESSION).await; // the id is reused: a second row
        assert!(
            store.read(CLOSED_ROWS).await == closed,
            "closed row changed"
        );
        assert_eq!(store.read(COUNT_SESSIONS).await, "2");
        let off = handler.handle_accounting_off(nas(), &packet()).await;
        assert!(matches!(off, Ok(AccountingResult::Success)));
        let after = store.read(CLOSED_ROWS).await;
        assert!(after.starts_with(&closed), "Accounting-Off changed it");
        assert_eq!(after.matches(';').count(), 1, "two closed rows");
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 0);
    })
    .await;
}

// L6: a member of the owner role, and a superuser.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn owner_member_and_superuser_are_refused() {
    run(Store::migrated().await, |store| async move {
        let owner_member = store.handler(PRIVILEGED).await;
        // Facts about grants or functions this store does not have.
        const ABSENT: [&str; 3] = ["alter_system", "owner_definer_fn", "owner_relation_write"];
        let all = forbidden_labels(&ABSENT);
        let from = all
            .iter()
            .position(|label| label.ends_with("owner of the accounting schema"))
            .unwrap();
        assert_eq!(role_violations(&owner_member).await, all[from..]);
        store
            .admin("REVOKE @owner FROM @priv; ALTER ROLE @priv SUPERUSER")
            .await;
        let superuser = store.handler(PRIVILEGED).await;
        assert_eq!(role_violations(&superuser).await, all);
    })
    .await;
}

// A1-A4: privileges the writer does not inherit but can reach by SET ROLE.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn privileges_reachable_by_set_role_are_refused() {
    const DELETE_LABEL: &[&str] = &["can DELETE radius_sessions"];
    run(Store::migrated().await, |store| async move {
        store
            .admin(
                "CREATE ROLE @eraser NOLOGIN; CREATE ROLE @middle NOLOGIN;
                 GRANT USAGE ON SCHEMA @s TO @eraser;
                 GRANT DELETE, SELECT ON @s.radius_sessions TO @eraser",
            )
            .await;
        let cases: [(&str, &str, &[&str]); 7] = [
            (
                "ALTER ROLE @writer NOINHERIT; GRANT @eraser TO @writer",
                "REVOKE @eraser FROM @writer; ALTER ROLE @writer INHERIT",
                DELETE_LABEL,
            ),
            (
                "GRANT @eraser TO @writer WITH INHERIT FALSE, SET TRUE",
                "REVOKE @eraser FROM @writer",
                DELETE_LABEL,
            ),
            (
                // Can grant itself the rest.
                "GRANT @eraser TO @writer WITH ADMIN TRUE, INHERIT FALSE, SET FALSE",
                "REVOKE @eraser FROM @writer",
                DELETE_LABEL,
            ),
            (
                "GRANT @eraser TO @middle WITH INHERIT FALSE;
                 GRANT @middle TO @writer WITH INHERIT FALSE",
                "REVOKE @middle FROM @writer; REVOKE @eraser FROM @middle",
                DELETE_LABEL,
            ),
            (
                "GRANT pg_write_server_files TO @writer WITH INHERIT FALSE",
                "REVOKE pg_write_server_files FROM @writer",
                &["is a member of pg_write_server_files"],
            ),
            (
                "GRANT pg_execute_server_program TO @writer WITH INHERIT FALSE",
                "REVOKE pg_execute_server_program FROM @writer",
                &["is a member of pg_execute_server_program"],
            ),
            (
                "ALTER ROLE @middle CREATEROLE BYPASSRLS;
                 GRANT @middle TO @writer WITH INHERIT FALSE",
                "REVOKE @middle FROM @writer; ALTER ROLE @middle NOCREATEROLE NOBYPASSRLS",
                &["has BYPASSRLS", "has CREATEROLE"],
            ),
        ];
        for (setup, undo, labels) in cases {
            store.admin(setup).await;
            // A new login: the role's settings are read at connect.
            let handler = store.handler(WRITER).await;
            assert_eq!(role_violations(&handler).await, labels, "{setup}");
            handler.close().await;
            store.admin(undo).await;
            let handler = store.handler(WRITER).await;
            assert!(role_violations(&handler).await.is_empty(), "{undo}");
            handler.close().await;
        }

        // The case is real: DELETE is refused, then allowed after SET ROLE.
        store
            .admin("GRANT @eraser TO @writer WITH INHERIT FALSE, SET TRUE")
            .await;
        let writer = store.login(WRITER).await;
        let delete = "DELETE FROM @s.radius_sessions";
        assert_refused(delete, execute(writer.pool(), store.sql(delete)).await);
        let through_role = format!("SET ROLE @eraser; {delete}; RESET ROLE");
        ok(
            "DELETE after SET ROLE",
            execute(writer.pool(), store.sql(&through_role)).await,
        );
    })
    .await;
}

// A2: `ALTER ROLE ... SET role` makes current_user a harmless role, but
// RESET ROLE returns to the over-privileged login role.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_role_setting_does_not_hide_the_login_role() {
    run(Store::migrated().await, |store| async move {
        store
            .admin(
                "GRANT @writer TO @priv;
                 ALTER ROLE @priv SET role = @writer",
            )
            .await;
        let pool = store.login(PRIVILEGED).await;
        let current: bool = sqlx::query_scalar("SELECT current_user <> session_user")
            .fetch_one(pool.pool())
            .await
            .unwrap();
        assert!(current, "the setting is in effect");
        let labels = role_violations(&store.handler(PRIVILEGED).await).await;
        assert!(labels.contains(&"is a member of the owner of radius_sessions"));
    })
    .await;
}

// Each privilege the check forbids, granted directly to the writer, is
// reported with its own label by the real catalogue functions.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn each_forbidden_grant_is_detected() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let cases: [(&str, &[&str]); 21] = [
            (
                "CREATE ON SCHEMA @s",
                &["can CREATE in the accounting schema"],
            ),
            (
                "DELETE ON @s.radius_sessions",
                &["can DELETE radius_sessions"],
            ),
            (
                "TRUNCATE ON @s.radius_sessions",
                &["can TRUNCATE radius_sessions"],
            ),
            (
                "TRIGGER ON @s.radius_sessions",
                &["can create triggers on radius_sessions"],
            ),
            (
                "UPDATE ON @s.radius_accounting_events",
                &["can UPDATE radius_accounting_events", ASSIGNED_LABEL],
            ),
            // One column is enough to rewrite a record.
            (
                "UPDATE (username) ON @s.radius_accounting_events",
                &["can UPDATE radius_accounting_events"],
            ),
            (
                "DELETE ON @s.radius_accounting_events",
                &["can DELETE radius_accounting_events"],
            ),
            (
                "TRUNCATE ON @s.radius_accounting_events",
                &["can TRUNCATE radius_accounting_events"],
            ),
            (
                "TRIGGER ON @s.radius_accounting_events",
                &["can create triggers on radius_accounting_events"],
            ),
            (
                "UPDATE (retention_days) ON @s.radius_accounting_settings",
                &["can write radius_accounting_settings"],
            ),
            (
                "DELETE ON @s.radius_accounting_settings",
                &["can write radius_accounting_settings"],
            ),
            (
                "EXECUTE ON FUNCTION @s.radius_accounting_purge()",
                &["can EXECUTE radius_accounting_purge()"],
            ),
            (
                "SET ON PARAMETER session_replication_role",
                &["can SET session_replication_role"],
            ),
            (
                "pg_write_all_data",
                &[
                    "can DELETE radius_sessions",
                    "can UPDATE radius_accounting_events",
                    "can DELETE radius_accounting_events",
                    "can write radius_accounting_settings",
                    ASSIGNED_LABEL,
                ],
            ),
            (
                "INSERT (created_at) ON @s.radius_accounting_events",
                &[ASSIGNED_LABEL],
            ),
            ("INSERT (id) ON @s.radius_sessions", &[ASSIGNED_LABEL]),
            (
                "UPDATE (closed_at) ON @s.radius_sessions",
                &[ASSIGNED_LABEL],
            ),
            // setval() moves the ids of later events onto stored ones.
            (
                "UPDATE ON SEQUENCE @s.radius_accounting_events_id_seq",
                &[ASSIGNED_LABEL],
            ),
            ("CREATE ON DATABASE @db", &["can CREATE in the database"]),
            (
                "CREATE ON SCHEMA public",
                &["owns or can CREATE in a schema other than the accounting schema"],
            ),
            (
                "ALTER SYSTEM ON PARAMETER archive_command",
                &["can ALTER SYSTEM SET a server parameter"],
            ),
        ];
        let database = store.base.connection.database.clone();
        for (privilege, labels) in cases {
            let privilege = privilege.replace("@db", &format!("\"{database}\""));
            store.admin(&format!("GRANT {privilege} TO @writer")).await;
            assert_eq!(role_violations(&handler).await, labels, "{privilege}");
            store
                .admin(&format!("REVOKE {privilege} FROM @writer"))
                .await;
            assert!(role_violations(&handler).await.is_empty(), "{privilege}");
        }
        // The same privilege granted to PUBLIC, not to the role.
        store
            .admin("GRANT DELETE ON @s.radius_accounting_events TO PUBLIC")
            .await;
        assert_eq!(
            role_violations(&handler).await,
            ["can DELETE radius_accounting_events"]
        );
    })
    .await;
}

// A weakened guard or a missing grant stops startup, opt-out or not.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_weakened_guard_or_missing_grant_is_refused() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let trigger = "ALTER TABLE @s.radius_sessions";
        let name = "TRIGGER radius_sessions_append_only";
        for state in ["DISABLE", "ENABLE", "ENABLE REPLICA"] {
            store.admin(&format!("{trigger} {state} {name}")).await;
            for allow in [false, true] {
                assert!(
                    matches!(
                        handler.verify_store(allow).await,
                        Err(StoreCheckError::Schema(v)) if v == [SHAPE[0].1]
                    ),
                    "{state}"
                );
            }
        }
        store
            .admin(&format!("{trigger} ENABLE ALWAYS {name}"))
            .await;
        assert!(role_violations(&handler).await.is_empty());

        for (privilege, label) in [
            ("UPDATE ON @s.radius_sessions", REQUIRED[0].1),
            ("INSERT ON @s.radius_accounting_events", REQUIRED[1].1),
            (
                "USAGE ON SEQUENCE @s.radius_accounting_events_id_seq",
                REQUIRED[1].1,
            ),
            ("SELECT ON @s.radius_accounting_settings", REQUIRED[2].1),
        ] {
            store
                .admin(&format!("REVOKE {privilege} FROM @writer"))
                .await;
            for allow in [false, true] {
                assert!(
                    matches!(
                        handler.verify_store(allow).await,
                        Err(StoreCheckError::MissingGrants(v)) if v == [label]
                    ),
                    "{privilege}"
                );
            }
            // Not a GRANT of `privilege`: that would be table-wide.
            store.grant().await;
        }
        assert!(role_violations(&handler).await.is_empty());
    })
    .await;
}

// L7: retention. Only the retention role can purge, only by the owner-set
// period, and only closed sessions and events older than it.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn purge_deletes_only_aged_closed_records() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, "recent").await;
        stop(&handler, "recent").await;
        start(&handler, "active").await;
        // closed_at is the trigger's, so aged rows need it disabled; the
        // transaction restores it. One hour each side of the 1-day period.
        store
            .admin(
                "ALTER TABLE @s.radius_sessions DISABLE TRIGGER radius_sessions_append_only;
                 INSERT INTO @s.radius_sessions
                     (session_id, username, nas_ip, start_time, last_update, is_active, closed_at)
                 VALUES
                     ('aged', 'u', '192.0.2.1', 0, 0, false, now() - interval '25 hours'),
                     ('kept', 'u', '192.0.2.1', 0, 0, false, now() - interval '23 hours'),
                     ('old-active', 'u', '192.0.2.1', 0, 0, true, NULL);
                 ALTER TABLE @s.radius_sessions
                     ENABLE ALWAYS TRIGGER radius_sessions_append_only;
                 INSERT INTO @s.radius_accounting_events (timestamp, event_type, session_id, nas_ip)
                 SELECT extract(epoch FROM now())::bigint - h * 3600, 'start', 'h' || h, '192.0.2.1'
                   FROM (VALUES (25), (23)) AS v(h)",
            )
            .await;
        assert_eq!(store.purge().await, "0,0", "no period: keep forever");
        ok(
            "the owner sets the period",
            store
                .as_role(
                    OWNER,
                    "UPDATE radius_accounting_settings SET retention_days = 1",
                )
                .await,
        );
        for statement in [
            "DELETE FROM radius_sessions",
            "DELETE FROM radius_accounting_events",
            "TRUNCATE radius_accounting_events",
            "SELECT * FROM radius_accounting_events",
            "UPDATE radius_accounting_settings SET retention_days = 1",
        ] {
            assert_refused(statement, store.as_role(RETENTION, statement).await);
        }
        let writer = store.login(WRITER).await;
        assert_refused(PURGE, execute(writer.pool(), store.sql(PURGE)).await);

        assert_eq!(store.purge().await, "1,1");
        assert_eq!(store.purge().await, "0,0", "repeated");
        assert_eq!(
            store
                .read(
                    "SELECT string_agg(session_id, ',' ORDER BY session_id) FROM @s.radius_sessions"
                )
                .await,
            "active,kept,old-active,recent"
        );
        assert_eq!(store.read(COUNT_EVENTS).await, "4");
        assert_eq!(
            store
                .read(
                    "SELECT count(*)::text FROM @s.radius_accounting_events \
                     WHERE session_id = 'h25'"
                )
                .await,
            "0"
        );
    })
    .await;
}

// The owner cannot set a period that deletes everything or overflows.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn retention_period_bounds() {
    run(Store::migrated().await, |store| async move {
        let set =
            |days: &str| format!("UPDATE radius_accounting_settings SET retention_days = {days}");
        for days in ["0", "-1", "36501"] {
            match store.as_role(OWNER, &set(days)).await {
                Err(e) => assert_eq!(sqlstate(&e), CHECK_VIOLATION, "{days}"),
                Ok(()) => panic!("accepted {days}"),
            }
        }
        for days in ["1", "36500", "NULL"] {
            ok(days, store.as_role(OWNER, &set(days)).await);
            assert_eq!(store.purge().await, "0,0", "{days}");
        }
        match store
            .as_role(
                OWNER,
                "INSERT INTO radius_accounting_settings VALUES (false, 2, 1)",
            )
            .await
        {
            Err(e) => assert_eq!(sqlstate(&e), CHECK_VIOLATION),
            Ok(()) => panic!("a second settings row was accepted"),
        }
    })
    .await;
}

// The SECURITY DEFINER function uses the pinned schema, not the caller's
// search_path or temporary tables.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn purge_ignores_the_callers_tables() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        stop(&handler, SESSION).await;
        let mut tx = store.admin.pool().begin().await.unwrap();
        let shadow = format!(
            "SET LOCAL ROLE @{RETENTION};
             CREATE TEMP TABLE radius_accounting_settings (retention_days integer) ON COMMIT DROP;
             INSERT INTO radius_accounting_settings VALUES (-1000);
             SET LOCAL search_path = pg_temp"
        );
        ok(
            "shadow table",
            sqlx::raw_sql(store.sql(&shadow)).execute(&mut *tx).await,
        );
        let deleted: Result<String, _> = sqlx::query_scalar(store.sql(PURGE))
            .fetch_one(&mut *tx)
            .await;
        assert_eq!(ok("purge", deleted), "0,0");
        tx.commit().await.unwrap();
        assert_eq!(store.read(COUNT_SESSIONS).await, "1");
    })
    .await;
}

// L8: closed_at and the bookkeeping times are the database's, whatever the
// writer supplies, so it cannot age a record into the next purge. The shipped
// grants refuse those columns; the trigger holds even under the table-wide
// privileges an earlier grants.sql gave, which the check reports.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn writer_cannot_backdate_a_record() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        store
            .admin("GRANT INSERT, UPDATE ON @s.radius_sessions TO @writer")
            .await;
        assert_eq!(role_violations(&handler).await, [ASSIGNED_LABEL]);
        let writer = store.login(WRITER).await;
        let backdate = "UPDATE radius_sessions SET is_active = false, stop_time = 0, \
             closed_at = '1970-01-01', created_at = '1970-01-01', updated_at = '1970-01-01'";
        ok("close", execute(writer.pool(), store.sql(backdate)).await);
        let insert = "INSERT INTO radius_sessions (session_id, username, nas_ip, start_time, \
             last_update, is_active, closed_at, created_at, updated_at) VALUES \
             ('s-2', 'u', '192.0.2.1', 0, 0, false, '1970-01-01', '1970-01-01', '1970-01-01')";
        ok("insert", execute(writer.pool(), store.sql(insert)).await);
        // An active row cannot carry a closing time.
        let active = "INSERT INTO radius_sessions (session_id, username, nas_ip, start_time, \
             last_update, closed_at) VALUES ('s-3', 'u', '192.0.2.1', 0, 0, '1970-01-01')";
        ok("active", execute(writer.pool(), store.sql(active)).await);
        assert_eq!(
            store
                .read(
                    "SELECT count(*)::text FROM @s.radius_sessions
                      WHERE NOT is_active AND closed_at > now() - interval '5 minutes'
                        AND created_at > now()::timestamp - interval '5 minutes'
                        AND updated_at > now()::timestamp - interval '5 minutes'"
                )
                .await,
            "2"
        );
        assert_eq!(
            store
                .read("SELECT (closed_at IS NULL)::text FROM @s.radius_sessions WHERE is_active")
                .await,
            "true"
        );
        // The shortest period deletes neither.
        ok(
            "period",
            store
                .as_role(
                    OWNER,
                    "UPDATE radius_accounting_settings SET retention_days = 1",
                )
                .await,
        );
        assert_eq!(store.purge().await, "0,0");
        // Applying grants.sql again removes the table-wide privileges.
        store.grant().await;
        assert!(role_violations(&handler).await.is_empty());
        for statement in [backdate, insert, active] {
            assert_refused(
                statement,
                execute(writer.pool(), store.sql(statement)).await,
            );
        }
    })
    .await;
}

// L9: no schema, then half a schema: refused with what is missing.
// `migrate()`, run concurrently and again, gives a store the writer can use.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn missing_schema_is_refused_and_migrate_is_idempotent() {
    run(Store::empty().await, |store| async move {
        store.admin("GRANT USAGE ON SCHEMA @s TO @writer").await;
        let writer = store.handler(WRITER).await;
        let missing: Vec<_> = PRESENCE.iter().map(|(_, label)| *label).collect();
        for allow in [false, true] {
            assert!(matches!(
                writer.verify_store(allow).await,
                Err(StoreCheckError::Schema(v)) if v == missing
            ));
        }
        store.migrate_as_owner(MIGRATION_TABLES).await;
        assert!(matches!(
            writer.verify_store(true).await,
            Err(StoreCheckError::Schema(v)) if v == missing[2..]
        ));
        store
            .admin("DROP TABLE @s.radius_sessions, @s.radius_accounting_events")
            .await;

        store.admin("ALTER ROLE @priv SET role = @owner").await;
        let (a, b) = (
            store.handler(PRIVILEGED).await,
            store.handler(PRIVILEGED).await,
        );
        let (first, second) = tokio::join!(a.migrate(), b.migrate());
        ok("migrate", first);
        ok("concurrent migrate", second);
        ok("migrate again", a.migrate().await);
        store.grant().await;
        assert!(role_violations(&writer).await.is_empty());
        start(&writer, SESSION).await;
        stop(&writer, SESSION).await;
    })
    .await;
}

// L10: the guard holds for a superuser with replication triggers off.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn guard_fires_in_replica_mode() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        stop(&handler, SESSION).await;
        let closed = store.read(CLOSED_ROWS).await;
        let mut tx = store.admin.pool().begin().await.unwrap();
        let replica = "SET LOCAL session_replication_role = replica";
        ok(replica, sqlx::raw_sql(replica).execute(&mut *tx).await);
        let update = "UPDATE @s.radius_sessions SET input_octets = 1";
        let text = assert_refused(
            update,
            sqlx::raw_sql(store.sql(update)).execute(&mut *tx).await,
        );
        assert!(text.contains(APPEND_ONLY));
        drop(tx);
        assert!(
            store.read(CLOSED_ROWS).await == closed,
            "closed row changed"
        );
    })
    .await;
}

// One transaction per event, with the server's real role: an event the
// database refuses leaves no session row either, so nothing is answered.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn refused_event_rolls_back_the_session_row() {
    run(Store::migrated().await, |store| async move {
        store
            .admin(
                "ALTER TABLE @s.radius_accounting_events
                 ADD CONSTRAINT refuse_all CHECK (event_type IS NULL)",
            )
            .await;
        let handler = store.handler(WRITER).await;
        let result = handler.handle_start(SESSION, USER, nas(), &packet()).await;
        assert!(result.is_err(), "a refused event must be an error");
        assert_eq!(store.read(COUNT_SESSIONS).await, "0");
    })
    .await;
}
