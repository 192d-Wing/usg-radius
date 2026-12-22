//! Live regression tests for the security (SEC) and RFC conformance (RFC)
//! review findings on the append-only store. Same setup as the parent module.
//! Where a test asserts that an attack fails, a control shows that the attack
//! works without the fix, so the test cannot pass for another reason.

use super::*;
use radius_proto::Attribute;
use radius_proto::attributes::AttributeType;

/// The start of migration 2's refusal of objects it did not create.
const PLANTED: &str = "carry objects these migrations did not create";
const DEFINER_LABEL: &str =
    "can EXECUTE a SECURITY DEFINER function of the owner of the accounting tables";
const OTHER_SCHEMA_LABEL: &str = "owns or can CREATE in a schema other than the accounting schema";
const TABLES: [&str; 2] = ["radius_sessions", "radius_accounting_events"];
const COUNT_BY_STATE: &str = "SELECT concat_ws(',', count(*) FILTER (WHERE NOT is_active), \
     count(*) FILTER (WHERE is_active)) FROM @s.radius_sessions";

/// The startup check's violations for the writer as they would be after
/// `setup`, which is run by the superuser and rolled back. Grants on the
/// database, on parameters or to PUBLIC would otherwise be seen by tests
/// running in parallel.
async fn violations_after(store: &Store, setup: &str) -> Vec<&'static str> {
    let mut tx = store.admin.pool().begin().await.unwrap();
    ok(
        setup,
        sqlx::raw_sql(store.sql(setup)).execute(&mut *tx).await,
    );
    let login = "SET LOCAL SESSION AUTHORIZATION @writer; SET LOCAL search_path = @s";
    ok(
        login,
        sqlx::raw_sql(store.sql(login)).execute(&mut *tx).await,
    );
    let row = ok(
        "check query",
        sqlx::query(SQL_ROLE_FACTS).fetch_one(&mut *tx).await,
    );
    let facts = ok("facts", RoleFacts::from_row(&row));
    assert!(schema_problems(&facts, Some(SCHEMA_VERSION)).is_empty());
    violations(&facts)
}

pub(super) fn success(what: &str, result: Result<AccountingResult, radius_proto::AccountingError>) {
    assert!(matches!(result, Ok(AccountingResult::Success)), "{what}");
}

fn nas_b() -> IpAddr {
    IpAddr::from([192, 0, 2, 41])
}

/// An Accounting-Request with Acct-Input-Octets.
pub(super) fn counted(octets: u32) -> Packet {
    let mut packet = packet();
    let value = octets.to_be_bytes().to_vec();
    packet.add_attribute(Attribute::new(AttributeType::AcctInputOctets as u8, value).unwrap());
    packet
}

// SEC-001: the purge caller's TimeZone does not move the cutoff.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn purge_cutoff_ignores_the_callers_timezone() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        stop(&handler, SESSION).await;
        // A zone that moved from UTC-167h to UTC+167h 9 days ago, so that a
        // date before the change is 334 hours later than it looks. The
        // reviewer's string is this one for a fixed date.
        let zone = store
            .read(
                "SELECT format('<S>167<D>-167,J%s/0,J%s/0', (d + 355) % 365 + 1, (d + 8) % 365 + 1)
                   FROM (SELECT extract(doy FROM now())::int AS d) AS today",
            )
            .await;
        for days in [10, 13] {
            let period = format!("UPDATE radius_accounting_settings SET retention_days = {days}");
            ok("period", store.as_role(OWNER, &period).await);
            let mut tx = store.admin.pool().begin().await.unwrap();
            let enter = format!("SET LOCAL ROLE @{RETENTION}; SET LOCAL timezone = '{zone}'");
            ok(
                "zone",
                sqlx::raw_sql(store.sql(&enter)).execute(&mut *tx).await,
            );
            // Control: in this session the unpinned cutoff is in the future.
            let future = format!("SELECT now() - make_interval(days => {days}) > now()");
            let future: Result<bool, _> = sqlx::query_scalar(AssertSqlSafe(future))
                .fetch_one(&mut *tx)
                .await;
            assert!(ok("control", future), "the zone does not move the cutoff");
            let deleted: Result<String, _> = sqlx::query_scalar(store.sql(PURGE))
                .fetch_one(&mut *tx)
                .await;
            assert_eq!(ok("purge", deleted), "0,0", "{days} days");
            tx.commit().await.unwrap();
        }
        assert_eq!(store.read(COUNT_SESSIONS).await, "1");
        assert_eq!(store.read(COUNT_EVENTS).await, "2");
    })
    .await;
}

/// (name in the migration's message, statement, undo, EXTRA index). `@t` is
/// the record table.
const PLANTS: [(&str, &str, &str, usize); 12] = [
    (
        "trigger planted",
        "CREATE TRIGGER planted BEFORE DELETE ON @s.@t FOR EACH ROW \
         EXECUTE FUNCTION @s.planted_trigger()",
        "DROP TRIGGER planted ON @s.@t",
        0,
    ),
    (
        "rule planted",
        "CREATE RULE planted AS ON INSERT TO @s.@t DO ALSO NOTHING",
        "DROP RULE planted ON @s.@t",
        0,
    ),
    (
        "policy planted",
        "CREATE POLICY planted ON @s.@t USING (true)",
        "DROP POLICY planted ON @s.@t",
        1,
    ),
    (
        "foreign key planted",
        "ALTER TABLE @s.@t ADD CONSTRAINT planted FOREIGN KEY (username) \
         REFERENCES @s.planted_users ON DELETE CASCADE",
        "ALTER TABLE @s.@t DROP CONSTRAINT planted",
        1,
    ),
    (
        "parent table",
        "ALTER TABLE @s.@t INHERIT @s.planted_parent",
        "ALTER TABLE @s.@t NO INHERIT @s.planted_parent",
        1,
    ),
    (
        "use of function",
        "ALTER TABLE @s.@t ALTER COLUMN username SET DEFAULT @s.planted_definer()",
        "ALTER TABLE @s.@t ALTER COLUMN username DROP DEFAULT",
        1,
    ),
    (
        "use of function",
        "ALTER TABLE @s.@t ADD CONSTRAINT planted CHECK (@s.planted_definer() IS NOT NULL)",
        "ALTER TABLE @s.@t DROP CONSTRAINT planted",
        1,
    ),
    (
        "child table",
        "CREATE TABLE @s.planted_kid () INHERITS (@s.@t)",
        "DROP TABLE @s.planted_kid",
        1,
    ),
    (
        "foreign key planted",
        "CREATE TABLE @s.planted_ref (r bigint, CONSTRAINT planted FOREIGN KEY (r) \
         REFERENCES @s.@t (id))",
        "DROP TABLE @s.planted_ref",
        1,
    ),
    // RFC-007: these make ingest refuse a record on every resend. The CHECK
    // could also run code, through a function that is built in.
    (
        "unique index",
        "CREATE UNIQUE INDEX planted ON @s.@t (session_id)",
        "DROP INDEX @s.planted",
        1,
    ),
    (
        "unique index",
        "ALTER TABLE @s.@t ADD CONSTRAINT planted EXCLUDE (session_id WITH =)",
        "ALTER TABLE @s.@t DROP CONSTRAINT planted",
        1,
    ),
    (
        "CHECK constraint planted",
        "ALTER TABLE @s.@t ADD CONSTRAINT planted \
         CHECK (query_to_xml('select 1', true, true, '') IS NOT NULL)",
        "ALTER TABLE @s.@t DROP CONSTRAINT planted",
        1,
    ),
];

/// What the plants refer to, owned by the writer as the old single role.
const PLANT_HELPERS: &str = "\
    CREATE TABLE @s.planted_users (username varchar(255) PRIMARY KEY);
    CREATE TABLE @s.planted_parent (nas_ip inet NOT NULL);
    CREATE FUNCTION @s.planted_trigger() RETURNS trigger LANGUAGE plpgsql
        SECURITY DEFINER AS $$ BEGIN RETURN OLD; END $$;
    CREATE FUNCTION @s.planted_definer() RETURNS text LANGUAGE sql
        SECURITY DEFINER AS $$ SELECT 'x'::text $$;
    ALTER TABLE @s.planted_users OWNER TO @writer;
    ALTER TABLE @s.planted_parent OWNER TO @writer;
    ALTER FUNCTION @s.planted_trigger() OWNER TO @writer;
    ALTER FUNCTION @s.planted_definer() OWNER TO @writer;";

// SEC-002: migration 2 stops, changing nothing, on each kind of object the
// old role could have left on either record table.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn migration_stops_on_planted_objects() {
    run(Store::empty().await, |store| async move {
        store.migrate_as_owner(MIGRATION_TABLES).await;
        store.admin(PLANT_HELPERS).await;
        for table in TABLES {
            for (named, plant, undo, _) in PLANTS {
                store.admin(&plant.replace("@t", table)).await;
                match store.as_role(OWNER, MIGRATION_APPEND_ONLY).await {
                    Ok(()) => panic!("migrated with a planted object: {named} on {table}"),
                    Err(e) => {
                        let text = e.to_string();
                        assert!(text.contains(PLANTED), "{named} on {table}");
                        assert!(text.contains(named), "not named: {named} on {table}");
                    }
                }
                store.admin(&undo.replace("@t", table)).await;
            }
        }
        let applied = "SELECT concat_ws(',', to_regclass('@s.radius_accounting_settings') IS NULL,
                to_regclass('@s.radius_sessions_active_nas_session') IS NULL)";
        assert_eq!(store.read(applied).await, "t,t", "partly migrated");
        // Without them the same database migrates.
        store.migrate_as_owner(MIGRATION_APPEND_ONLY).await;
        assert_eq!(store.read(applied).await, "f,f");
    })
    .await;
}

// SEC-002: the same objects added after installation stop the server, opt-out
// or not, each with the label of its kind.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn startup_refuses_planted_objects() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        store.admin(PLANT_HELPERS).await;
        assert_eq!(
            role_violations(&handler).await,
            [OWNS_LABEL],
            "helpers alone"
        );
        for table in TABLES {
            for (named, plant, undo, extra) in PLANTS {
                store.admin(&plant.replace("@t", table)).await;
                for allow in [false, true] {
                    assert!(
                        matches!(
                            handler.verify_store(allow).await,
                            Err(StoreCheckError::Unexpected(v)) if v == [EXTRA[extra].1]
                        ),
                        "{named} on {table}, opt-out {allow}"
                    );
                }
                store.admin(&undo.replace("@t", table)).await;
                assert_eq!(role_violations(&handler).await, [OWNS_LABEL], "{undo}");
            }
        }
    })
    .await;
}

// SEC-002: why parent tables and foreign keys are refused. PostgreSQL checks
// no privilege on the record table for these deletes, so the append-only
// writer erases every record through a table it owns.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_parent_or_cascade_would_bypass_the_grants() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        store.admin(PLANT_HELPERS).await;
        let writer = store.login(WRITER).await;
        let users = format!("INSERT INTO @s.planted_users VALUES ('{USER}')");
        for (index, erase) in [
            (3, "DELETE FROM @s.planted_users"),
            (4, "DELETE FROM @s.planted_parent"),
        ] {
            let (named, plant, undo, _) = PLANTS[index];
            ok("user", execute(writer.pool(), store.sql(&users)).await);
            start(&handler, SESSION).await;
            stop(&handler, SESSION).await;
            for table in TABLES {
                let direct = format!("DELETE FROM @s.{table}");
                assert_refused(table, execute(writer.pool(), store.sql(&direct)).await);
                store.admin(&plant.replace("@t", table)).await;
            }
            ok(named, execute(writer.pool(), store.sql(erase)).await);
            assert_eq!(store.read(COUNT_SESSIONS).await, "0", "{named}");
            assert_eq!(store.read(COUNT_EVENTS).await, "0", "{named}");
            for table in TABLES {
                store.admin(&undo.replace("@t", table)).await;
            }
        }
    })
    .await;
}

// SEC-003: the writer's TimeZone does not shift the times the database
// assigns, on either table.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn writers_timezone_does_not_shift_stored_times() {
    run(Store::migrated().await, |store| async move {
        let writer = store.login(WRITER).await;
        for zone in ["<A>167", "<A>-167"] {
            // The columns the server writes; one string, so one session.
            let write = format!(
                "SET timezone = '{zone}';
                 INSERT INTO radius_sessions (session_id, username, nas_ip, start_time,
                     last_update, is_active) VALUES ('{zone}', 'u', '192.0.2.40', 0, 0, true);
                 UPDATE radius_sessions SET is_active = false WHERE session_id = '{zone}';
                 INSERT INTO radius_accounting_events (timestamp, event_type, session_id, nas_ip)
                     VALUES (0, 'start', '{zone}', '192.0.2.40');
                 RESET timezone"
            );
            ok(zone, execute(writer.pool(), store.sql(&write)).await);
        }
        let near = "BETWEEN -300 AND 300";
        let age = |column: &str| {
            format!("extract(epoch FROM (now() AT TIME ZONE 'UTC') - {column}) {near}")
        };
        let sessions = format!(
            "SELECT count(*)::text FROM @s.radius_sessions WHERE {} AND {}
                AND extract(epoch FROM now() - closed_at) {near}",
            age("created_at"),
            age("updated_at")
        );
        assert_eq!(store.read(&sessions).await, "2");
        let events = format!(
            "SELECT count(*)::text FROM @s.radius_accounting_events WHERE {}",
            age("created_at")
        );
        assert_eq!(store.read(&events).await, "2");
    })
    .await;
}

// SEC-004: the writer has INSERT on no column the database assigns, and a
// table-wide INSERT left from an earlier grants.sql is reported, usable for
// forging, and removed by running grants.sql again.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn table_wide_insert_is_reported_and_removed() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let writer = store.login(WRITER).await;
        let forge_event = "INSERT INTO radius_accounting_events \
             (id, timestamp, event_type, nas_ip, created_at) \
             VALUES (5000, 0, 'x', '192.0.2.40', '2001-01-01')";
        let forge_session = "INSERT INTO radius_sessions (id, session_id, username, nas_ip, \
             start_time, last_update) OVERRIDING SYSTEM VALUE \
             VALUES (5000, 'x', 'u', '192.0.2.40', 0, 0)";
        for (table, forge) in [(TABLES[0], forge_session), (TABLES[1], forge_event)] {
            for column in ["id", "created_at", "updated_at", "closed_at"] {
                if table == TABLES[1] && column.ends_with("ed_at") && column != "created_at" {
                    continue; // events have neither
                }
                let held = format!(
                    "SELECT has_column_privilege('@writer', '@s.{table}', '{column}', \
                     'INSERT, UPDATE')::text"
                );
                assert_eq!(store.read(&held).await, "false", "{table}.{column}");
            }
            assert_refused(table, execute(writer.pool(), store.sql(forge)).await);
            store
                .admin(&format!("GRANT INSERT ON @s.{table} TO @writer"))
                .await;
            assert_eq!(role_violations(&handler).await, [ASSIGNED_LABEL], "{table}");
            ok("control", execute(writer.pool(), store.sql(forge)).await);
            store.grant().await;
            assert!(role_violations(&handler).await.is_empty(), "{table}");
            assert_refused(table, execute(writer.pool(), store.sql(forge)).await);
        }
    })
    .await;
}

// SEC-005: a writer that could CREATE anywhere could divert other replicas'
// new connections to tables it owns. The shipped role cannot; the check
// reports the privilege whoever holds it, and refuses a diverted login.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn writer_cannot_divert_records_to_its_own_schema() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let writer = store.login(WRITER).await;
        let decoy = "CREATE SCHEMA @decoy";
        assert_refused(decoy, execute(writer.pool(), store.sql(decoy)).await);
        let public = "CREATE TABLE public.@t (i int)";
        assert_refused(public, execute(writer.pool(), store.sql(public)).await);

        let database = store.base.connection.database.clone();
        for (setup, label) in [
            (
                format!("GRANT CREATE ON DATABASE \"{database}\" TO PUBLIC"),
                "can CREATE in the database",
            ),
            (
                "CREATE SCHEMA @s2; GRANT CREATE ON SCHEMA @s2 TO PUBLIC".into(),
                OTHER_SCHEMA_LABEL,
            ),
            (
                "CREATE ROLE @maker; CREATE SCHEMA @s2; GRANT CREATE ON SCHEMA @s2 TO @maker;
                 GRANT @maker TO @writer WITH INHERIT FALSE"
                    .into(),
                OTHER_SCHEMA_LABEL,
            ),
        ] {
            assert_eq!(violations_after(&store, &setup).await, [label], "{setup}");
        }

        // The attack, for a role that had the privilege for a moment.
        store
            .admin(
                "CREATE SCHEMA @decoy AUTHORIZATION @writer;
                 CREATE TABLE @decoy.radius_accounting_events
                     (LIKE @s.radius_accounting_events INCLUDING ALL);
                 ALTER TABLE @decoy.radius_accounting_events OWNER TO @writer",
            )
            .await;
        let divert = "ALTER ROLE @writer SET search_path = @decoy, @s";
        ok(divert, execute(writer.pool(), store.sql(divert)).await);
        // Already running: reported at the next check.
        assert_eq!(
            role_violations(&handler).await,
            [OTHER_SCHEMA_LABEL, OWNS_LABEL]
        );
        // A restart resolves the decoy and is refused, opt-out or not.
        let restarted = store.handler(WRITER).await;
        for allow in [false, true] {
            assert!(matches!(
                restarted.verify_store(allow).await,
                Err(StoreCheckError::Schema(v)) if v.contains(&SHAPE[3].1)
            ));
        }
        store.admin("DROP SCHEMA @decoy CASCADE").await;
    })
    .await;
}

// SEC-002, defence in depth: what the writer owns anywhere in the database,
// and what it may write among the owner's other relations. A role that shares
// auth_backend's tables through grants only is not reported.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn other_ownership_and_owner_relations_are_reported() {
    const WRITES: &str = "can write another table or view of the owner of the accounting tables";
    const VIEW: &str = "SET LOCAL ROLE @owner;
         CREATE VIEW @s.v AS SELECT * FROM @s.radius_accounting_events; RESET ROLE;";
    run(Store::migrated().await, |store| async move {
        let cases: [(&str, &[&str]); 11] = [
            (
                "CREATE SCHEMA @s2; CREATE TABLE @s2.door (i int);
                 ALTER TABLE @s2.door OWNER TO @writer",
                &[OWNS_LABEL],
            ),
            (
                "CREATE FUNCTION @s.g() RETURNS int LANGUAGE sql AS 'SELECT 1';
                 ALTER FUNCTION @s.g() OWNER TO @writer",
                &[OWNS_LABEL],
            ),
            // An owner that revoked its own CREATE can grant it again.
            (
                "CREATE SCHEMA @s2 AUTHORIZATION @writer;
                 REVOKE ALL ON SCHEMA @s2 FROM @writer",
                &[OTHER_SCHEMA_LABEL, OWNS_LABEL],
            ),
            ("GRANT DELETE ON @s.v TO @writer", &[WRITES]),
            ("GRANT INSERT ON @s.v TO PUBLIC", &[WRITES]),
            ("GRANT UPDATE (username) ON @s.v TO @writer", &[WRITES]),
            (
                "CREATE ROLE @maker; GRANT TRUNCATE ON @s.v TO @maker;
                 GRANT @maker TO @writer WITH INHERIT FALSE",
                &[WRITES],
            ),
            ("GRANT SELECT ON @s.v TO @writer", &[]),
            // PUBLIC may execute a new function.
            (
                "SET LOCAL ROLE @owner;
                 CREATE FUNCTION @s.g() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
                 RESET ROLE",
                &[DEFINER_LABEL],
            ),
            (
                "SET LOCAL ROLE @owner;
                 CREATE FUNCTION @s.g() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
                 REVOKE EXECUTE ON FUNCTION @s.g() FROM PUBLIC; RESET ROLE",
                &[],
            ),
            (
                "CREATE TABLE @s.users (name text);
                 GRANT SELECT, INSERT, UPDATE ON @s.users TO @writer;
                 ALTER DEFAULT PRIVILEGES FOR ROLE @writer GRANT SELECT ON TABLES TO @retention",
                &[],
            ),
        ];
        for (setup, labels) in cases {
            let setup = [VIEW, setup].concat();
            assert_eq!(violations_after(&store, &setup).await, labels, "{setup}");
        }
    })
    .await;
}

// SEC-006: ALTER SYSTEM on any parameter, held directly, through a role that
// needs SET ROLE, or through PUBLIC.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn alter_system_is_refused_however_it_is_held() {
    const LABEL: &str = "can ALTER SYSTEM SET a server parameter";
    run(Store::migrated().await, |store| async move {
        for (setup, labels) in [
            (
                "GRANT ALTER SYSTEM ON PARAMETER restore_command TO @writer",
                &[LABEL][..],
            ),
            (
                "GRANT ALTER SYSTEM ON PARAMETER restore_command TO PUBLIC",
                &[LABEL],
            ),
            (
                "CREATE ROLE @tuner; GRANT @tuner TO @writer WITH INHERIT FALSE;
                 GRANT ALTER SYSTEM ON PARAMETER work_mem TO @tuner",
                &[LABEL],
            ),
            // SET alone changes this role's own sessions only.
            ("GRANT SET ON PARAMETER log_min_messages TO @writer", &[]),
        ] {
            assert_eq!(violations_after(&store, setup).await, labels, "{setup}");
        }
        let writer = store.login(WRITER).await;
        let set = "ALTER SYSTEM SET work_mem = '4MB'";
        assert_refused(set, execute(writer.pool(), store.sql(set)).await);
    })
    .await;
}

// RFC-003: Acct-Session-Id is unique per NAS only (RFC 2866 5.5). Two NASes
// using one id at the same time each keep their own record.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn two_nases_with_one_session_id_keep_their_own_records() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let row = "SELECT string_agg(concat_ws('|', host(nas_ip), username, is_active, \
             input_octets), ',' ORDER BY nas_ip) FROM @s.radius_sessions";
        for (ip, user) in [(nas(), "user-a"), (nas_b(), "user-b")] {
            let result = handler.handle_start(SESSION, user, ip, &packet()).await;
            success("Start", result);
        }
        let interim = handler
            .handle_interim_update(SESSION, "user-b", nas_b(), &counted(20))
            .await;
        success("Interim-Update from B", interim);
        assert_eq!(
            store.read(row).await,
            "192.0.2.40|user-a|t|0,192.0.2.41|user-b|t|20"
        );
        let stop_a = handler
            .handle_stop(SESSION, "user-a", nas(), &counted(100))
            .await;
        success("Stop from A", stop_a);
        assert_eq!(
            store.read(row).await,
            "192.0.2.40|user-a|f|100,192.0.2.41|user-b|t|20"
        );
        // A going down closes nothing of B's.
        let off = handler.handle_accounting_off(nas(), &packet()).await;
        success("Accounting-Off from A", off);
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 1);
        let stop_b = handler
            .handle_stop(SESSION, "user-b", nas_b(), &counted(200))
            .await;
        success("Stop from B", stop_b);
        assert_eq!(
            store.read(row).await,
            "192.0.2.40|user-a|f|100,192.0.2.41|user-b|f|200"
        );
        assert_eq!(store.read(COUNT_EVENTS).await, "6", "one per request");
    })
    .await;
}

// RFC-005: a Stop processed after Accounting-Off is answered and stored as an
// event with its counters; the closed row stays as it was (RFC-002, accepted).
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn stop_after_accounting_off_is_answered_and_stored() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        let off = handler.handle_accounting_off(nas(), &packet()).await;
        success("Accounting-Off", off);
        let closed = store.read(CLOSED_ROWS).await;
        let late = handler
            .handle_stop(SESSION, USER, nas(), &counted(100))
            .await;
        success("late Stop", late);
        assert_eq!(store.read(COUNT_BY_STATE).await, "1,0");
        assert!(
            store.read(CLOSED_ROWS).await == closed,
            "closed row changed"
        );
        assert_eq!(
            store
                .read(
                    "SELECT string_agg(concat_ws('|', event_type, input_octets), ',' ORDER BY id)
                       FROM @s.radius_accounting_events"
                )
                .await,
            "start,accounting_off,stop|100"
        );
    })
    .await;
}

// RFC-005: a Start and Stop that are both resent as new requests are answered
// and stored again. The first record is kept; the summary table then holds
// the session twice (RFC-001, accepted).
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn resent_start_and_stop_are_answered_and_stored() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let mut first = String::new();
        for round in 1..=2 {
            start(&handler, SESSION).await;
            let result = handler
                .handle_stop(SESSION, USER, nas(), &counted(100))
                .await;
            success("Stop", result);
            assert_eq!(store.read(COUNT_BY_STATE).await, format!("{round},0"));
            let closed = store.read(CLOSED_ROWS).await;
            assert!(closed.starts_with(&first), "the first record changed");
            first = closed;
        }
        assert_eq!(store.read(COUNT_EVENTS).await, "4", "one per request");
    })
    .await;
}

/// Wait until `count` of the writer's statements are blocked on a lock.
pub(super) async fn wait_for_blocked(store: &Store, count: usize) {
    let blocked = "SELECT count(*)::text FROM pg_stat_activity \
         WHERE usename = '@writer' AND wait_event_type = 'Lock'";
    for _ in 0..150 {
        if store.read(blocked).await == count.to_string() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{count} statements did not block on the active row");
}

// RFC-005: a Start and a Stop for one session in flight together. Both are
// queued on the active row, in each order, then released: whichever is first,
// both are answered (the guard trigger never fires) and both are stored.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn start_concurrent_with_stop_is_answered_and_stored() {
    run(Store::migrated().await, |store| async move {
        // Closed, active rows: Stop first leaves the new Start's row active.
        for (stop_first, rows) in [(true, "1,1"), (false, "1,0")] {
            store
                .admin("TRUNCATE @s.radius_sessions, @s.radius_accounting_events")
                .await;
            let handler = Arc::new(store.handler(WRITER).await);
            start(&handler, SESSION).await;
            let mut lock = store.admin.pool().begin().await.unwrap();
            let hold = "SELECT 1 FROM @s.radius_sessions FOR UPDATE";
            ok(
                hold,
                sqlx::raw_sql(store.sql(hold)).execute(&mut *lock).await,
            );
            let mut requests = Vec::new();
            for (queued, is_stop) in [stop_first, !stop_first].into_iter().enumerate() {
                let handler = Arc::clone(&handler);
                requests.push(tokio::spawn(async move {
                    if is_stop {
                        stop(&handler, SESSION).await;
                    } else {
                        start(&handler, SESSION).await;
                    }
                }));
                wait_for_blocked(&store, queued + 1).await;
            }
            lock.commit().await.unwrap();
            for request in requests {
                request.await.expect("answered with Success");
            }
            assert_eq!(
                store.read(COUNT_BY_STATE).await,
                rows,
                "Stop first: {stop_first}"
            );
            assert_eq!(store.read(COUNT_EVENTS).await, "3", "one per request");
        }
    })
    .await;
}

// RFC-006 (accepted, documented): the NAS is its source address. When that
// changes during a session, Interim-Update and Stop are still answered and
// stored as events, and no other row is touched; the session row stays active.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn requests_from_a_new_source_address_are_answered_and_stored() {
    run(Store::migrated().await, |store| async move {
        let rows = "SELECT string_agg(concat_ws('|', host(nas_ip), is_active, input_octets), \
             ',' ORDER BY id) FROM @s.radius_sessions";
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        let interim = handler
            .handle_interim_update(SESSION, USER, nas_b(), &counted(20))
            .await;
        success("Interim-Update from the new address", interim);
        let moved = handler
            .handle_stop(SESSION, USER, nas_b(), &counted(100))
            .await;
        success("Stop from the new address", moved);
        assert_eq!(store.read(rows).await, "192.0.2.40|t|0");

        // The Start resent from there opens a second row, which its Stop closes.
        let again = handler
            .handle_start(SESSION, USER, nas_b(), &packet())
            .await;
        success("Start from the new address", again);
        let closing = handler
            .handle_stop(SESSION, USER, nas_b(), &counted(100))
            .await;
        success("second Stop", closing);
        assert_eq!(store.read(rows).await, "192.0.2.40|t|0,192.0.2.41|f|100");
        assert_eq!(
            store
                .read(
                    "SELECT string_agg(concat_ws('|', event_type, host(nas_ip), input_octets), \
                         ',' ORDER BY id) FROM @s.radius_accounting_events"
                )
                .await,
            "start|192.0.2.40,interim_update|192.0.2.41|20,stop|192.0.2.41|100,\
             start|192.0.2.41,stop|192.0.2.41|100"
        );
    })
    .await;
}

// RFC-007: the unique index of an earlier draft (one active row per session
// id, whatever the NAS) and a CHECK, left on the tables: migration 2 and the
// startup check both refuse them. The control shows why: the second NAS's
// Start fails on every resend. A plain index is not refused.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_leftover_constraint_that_refuses_records_is_refused() {
    let leftovers = [
        (
            "CREATE UNIQUE INDEX radius_sessions_active_session_id
                 ON @s.radius_sessions (session_id) WHERE is_active",
            "DROP INDEX @s.radius_sessions_active_session_id",
            "radius_sessions_active_session_id",
        ),
        (
            "ALTER TABLE @s.radius_sessions ADD CONSTRAINT one_nas
                 CHECK (nas_ip = '192.0.2.40'::inet)",
            "ALTER TABLE @s.radius_sessions DROP CONSTRAINT one_nas",
            "one_nas",
        ),
    ];
    run(Store::migrated().await, move |store| async move {
        let handler = store.handler(WRITER).await;
        start(&handler, SESSION).await;
        for (leave, undo, name) in leftovers {
            store.admin(leave).await;
            for _resend in 0..2 {
                let refused = handler
                    .handle_start(SESSION, USER, nas_b(), &packet())
                    .await;
                assert!(refused.is_err(), "control: {name} refuses nothing");
            }
            assert_eq!(store.read(COUNT_EVENTS).await, "1", "{name}");
            for allow in [false, true] {
                assert!(
                    matches!(
                        handler.verify_store(allow).await,
                        Err(StoreCheckError::Unexpected(v)) if v == [EXTRA[1].1]
                    ),
                    "{name}, opt-out {allow}"
                );
            }
            match store.as_role(OWNER, MIGRATION_APPEND_ONLY).await {
                Ok(()) => panic!("migrated with {name}"),
                Err(e) => assert!(e.to_string().contains(name), "not named: {name}"),
            }
            store.admin(undo).await;
        }
        store
            .admin("CREATE INDEX plain ON @s.radius_sessions (framed_ip)")
            .await;
        assert!(role_violations(&handler).await.is_empty());
        let accepted = handler
            .handle_start(SESSION, USER, nas_b(), &packet())
            .await;
        success("Start from the second NAS", accepted);
        assert_eq!(store.read(COUNT_BY_STATE).await, "0,2");
    })
    .await;
}

// SEC-013: quote_all_identifiers, which the writer can set on itself, does not
// make a correct store look wrong, nor a wrong one correct.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn quoted_identifiers_do_not_change_the_startup_check() {
    const NAME: &str = "radius_sessions_active_nas_session";
    run(Store::migrated().await, |store| async move {
        for setting in ["off", "on"] {
            let set = format!("ALTER ROLE @writer SET quote_all_identifiers = {setting}");
            store.admin(&set).await;
            // The sessions of a new pool have it.
            let handler = store.handler(WRITER).await;
            let pool = store.login(WRITER).await;
            let shown = sqlx::query_scalar::<_, String>("SHOW quote_all_identifiers")
                .fetch_one(pool.pool())
                .await;
            assert_eq!(ok("SHOW", shown), setting);
            assert!(role_violations(&handler).await.is_empty(), "{setting}");

            for (index, active) in [
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, session_id) NULLS NOT DISTINCT \
                         WHERE is_active",
                    true,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, session_id) WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, session_id) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (session_id, nas_id, nas_ip) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, username) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id) INCLUDE (session_id) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id) INCLUDE (session_id, username) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, session_id, username) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, lower(session_id)) NULLS NOT DISTINCT \
                         WHERE is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, session_id) NULLS NOT DISTINCT",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, session_id) NULLS NOT DISTINCT \
                         WHERE NOT is_active",
                    false,
                ),
                (
                    "UNIQUE INDEX @i ON @t (nas_ip, nas_id, session_id) NULLS NOT DISTINCT \
                         WHERE is_active AND id > 0",
                    false,
                ),
                (
                    "INDEX @i ON @t (nas_ip, nas_id, session_id) WHERE is_active",
                    false,
                ),
            ] {
                let create = index
                    .replace("@i", NAME)
                    .replace("@t", "@s.radius_sessions");
                store
                    .admin(&format!("DROP INDEX @s.{NAME}; CREATE {create}"))
                    .await;
                let result = handler.verify_store(true).await;
                if active {
                    assert!(result.is_ok(), "{setting}: {index}");
                } else {
                    assert!(
                        matches!(result, Err(StoreCheckError::Schema(v)) if v == [SHAPE[2].1]),
                        "{setting}: {index}"
                    );
                }
            }
            let restore = format!(
                "DROP INDEX @s.{NAME};
                 CREATE UNIQUE INDEX {NAME} ON @s.radius_sessions
                     (nas_ip, nas_id, session_id) NULLS NOT DISTINCT WHERE is_active"
            );
            store.admin(&restore).await;

            // A primary key on another column is still an extra unique index.
            for (key, extra) in [("session_id", true), ("id", false)] {
                let change = format!(
                    "ALTER TABLE @s.radius_sessions DROP CONSTRAINT radius_sessions_pkey,
                         ADD CONSTRAINT radius_sessions_pkey PRIMARY KEY ({key})"
                );
                store.admin(&change).await;
                let result = handler.verify_store(true).await;
                if extra {
                    assert!(
                        matches!(result, Err(StoreCheckError::Unexpected(v)) if v == [EXTRA[1].1]),
                        "{setting}: {key}"
                    );
                } else {
                    assert!(result.is_ok(), "{setting}: {key}");
                }
            }
        }
    })
    .await;
}

// SEC-013: the same for 0002 and 0003, on a new store and applied again.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn quoted_identifiers_do_not_change_the_migration() {
    run(Store::empty().await, |store| async move {
        let quoted = format!(
            "SET LOCAL quote_all_identifiers = on; {MIGRATION_APPEND_ONLY} {MIGRATION_NAS_IDENTITY}"
        );
        store.migrate_as_owner(MIGRATION_TABLES).await;
        for run in ["new", "again"] {
            ok(run, store.as_role(OWNER, &quoted).await);
        }
        store.grant().await;
        let writer = store.handler(WRITER).await;
        assert!(role_violations(&writer).await.is_empty());

        for (plant, undo) in [
            (
                "CREATE UNIQUE INDEX planted ON @s.radius_accounting_events (session_id)",
                "DROP INDEX @s.planted",
            ),
            (
                "ALTER TABLE @s.radius_sessions DROP CONSTRAINT radius_sessions_pkey,
                     ADD CONSTRAINT radius_sessions_pkey PRIMARY KEY (session_id)",
                "ALTER TABLE @s.radius_sessions DROP CONSTRAINT radius_sessions_pkey,
                     ADD CONSTRAINT radius_sessions_pkey PRIMARY KEY (id)",
            ),
        ] {
            store.admin(plant).await;
            let text = match store.as_role(OWNER, &quoted).await {
                Ok(()) => panic!("must stop: {plant}"),
                Err(e) => e.to_string(),
            };
            assert!(text.contains("unique index"), "{text}");
            store.admin(undo).await;
        }
        ok("restored", store.as_role(OWNER, &quoted).await);
    })
    .await;
}
