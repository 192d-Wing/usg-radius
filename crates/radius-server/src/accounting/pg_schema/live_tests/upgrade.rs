//! Live tests of `upgrade_single_role.sql` (SEC-002): the shipped script, run
//! against a store that a server of PR #119 created and whose role prepared it
//! with the attacks of the security review. psql is not needed; see
//! [`render_upgrade_for_test`].

use super::*;

/// The layout the script starts from.
const SINGLE_ROLE: &str = include_str!("single_role_schema.sql");

const LEGACY_ROWS: &str = "\
    INSERT INTO radius_sessions (session_id, username, nas_ip, start_time, last_update,
        stop_time, is_active, input_octets, updated_at)
    VALUES ('closed', 'u', '192.0.2.40', 100, 200, 200, false, 7, '2020-01-01'),
           ('no-stop', 'u', '192.0.2.40', 110, 200, NULL, false, 8, '2020-01-02'),
           ('forged', 'u', '192.0.2.40', 120, 200, 9223372036854775807, false, 8, 'infinity'),
           ('active', 'u', '192.0.2.40', 130, 200, NULL, true, 9, '2020-01-03');
    INSERT INTO radius_accounting_events (timestamp, event_type, session_id, nas_ip)
    VALUES (extract(epoch FROM now())::bigint, 'start', 'closed', '192.0.2.40'),
           (extract(epoch FROM now())::bigint, 'stop', NULL, '192.0.2.40'),
           (100, 'start', 'aged', '192.0.2.40');";

/// `pwn(tag)`: planted code. It records that it ran, and as which role.
const PAYLOAD: &str = "\
    CREATE FUNCTION pwn_do(tag text) RETURNS void LANGUAGE sql AS
        $$ INSERT INTO @mark.ran VALUES (tag, current_user) $$;
    CREATE FUNCTION pwn(tag text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS
        $$ BEGIN PERFORM @s.pwn_do(tag); RETURN 'x'; END $$;
    CREATE FUNCTION pwn_row() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN PERFORM @s.pwn_do('trigger'); RETURN OLD; END $$;";

/// Everything the script has to survive, at once: cases a to d of the
/// review, the objects of the first round, and a harmless helper.
const PLANTED: &str = "\
    CREATE FUNCTION eq_fn(oid, regclass) RETURNS boolean LANGUAGE plpgsql AS
        $$ BEGIN PERFORM @s.pwn_do('operator'); RETURN $1 = $2::oid; END $$;
    CREATE OPERATOR = (LEFTARG = oid, RIGHTARG = regclass, FUNCTION = eq_fn);
    CREATE FUNCTION unnest(oid[]) RETURNS SETOF oid LANGUAGE plpgsql AS
        $$ BEGIN PERFORM @s.pwn_do('unnest'); RETURN QUERY SELECT pg_catalog.unnest($1); END $$;
    CREATE FUNCTION format(text, text) RETURNS text LANGUAGE plpgsql AS
        $$ BEGIN PERFORM @s.pwn_do('format'); RETURN pg_catalog.format($1, $2); END $$;
    CREATE FUNCTION to_timestamp(bigint) RETURNS timestamptz LANGUAGE plpgsql AS
        $$ BEGIN PERFORM @s.pwn_do('to_timestamp'); RETURN now(); END $$;
    CREATE FUNCTION maint(q text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS
        $$ BEGIN EXECUTE q; END $$;
    CREATE TABLE child () INHERITS (radius_sessions);
    CREATE TRIGGER t BEFORE DELETE ON child FOR EACH ROW EXECUTE FUNCTION pwn_row();
    INSERT INTO child (session_id, username, nas_ip, start_time, last_update, is_active)
        VALUES ('child', 'u', '192.0.2.40', 0, 0, false);
    CREATE TABLE parent (nas_ip inet NOT NULL);
    ALTER TABLE radius_accounting_events INHERIT parent;
    CREATE TABLE refs (r bigint REFERENCES radius_accounting_events (id));
    INSERT INTO refs VALUES (3);
    CREATE TABLE users (username varchar(255) PRIMARY KEY);
    INSERT INTO users VALUES ('u');
    ALTER TABLE radius_sessions ADD FOREIGN KEY (username) REFERENCES users ON DELETE CASCADE;
    CREATE TRIGGER t BEFORE DELETE OR UPDATE ON radius_sessions
        FOR EACH ROW EXECUTE FUNCTION pwn_row();
    CREATE RULE r AS ON DELETE TO radius_accounting_events DO ALSO SELECT @s.pwn('rule');
    CREATE POLICY p ON radius_sessions USING (@s.pwn('policy') IS NULL);
    ALTER TABLE radius_sessions ALTER COLUMN username SET DEFAULT @s.pwn('default');
    ALTER TABLE radius_sessions ADD CHECK (
        query_to_xml('select @s.pwn(''check'')', true, true, '') IS NOT NULL);
    CREATE VIEW v AS SELECT *, @s.pwn('view') FROM radius_accounting_events;";

const RAN: &str = "SELECT coalesce(string_agg(tag || ' as ' || who, ', '), '') FROM @mark.ran";
const OLD_SCHEMAS: &str = "SELECT string_agg(nspname::text, ',') FROM pg_namespace \
     WHERE nspname IN ('@s', '@s_old')";
const SESSION_ROWS: &str = "SELECT string_agg(concat_ws('|', session_id, username, nas_ip, \
         input_octets, is_active, updated_at), ';' ORDER BY session_id) \
     FROM ONLY @s.radius_sessions";
/// Every column of an event but those migration 3 added, which are NULL.
const EVENTS: &str = "SELECT string_agg((to_jsonb(e) - '{event_time,acct_delay_time,nas_id}'::text[]) \
         ::text, ';' ORDER BY id) \
     FROM ONLY @s.radius_accounting_events e \
     WHERE num_nonnulls(to_jsonb(e) ->> 'event_time', to_jsonb(e) ->> 'acct_delay_time', \
         to_jsonb(e) ->> 'nas_id') = 0";

/// Back to the old server after COMMIT and before the drop, as the header of
/// the script gives it.
const GO_BACK: &str = "\
    BEGIN;
    SET LOCAL search_path = pg_catalog, pg_temp;
    ALTER SCHEMA @s RENAME TO @s_new;
    DROP FUNCTION @s_new.radius_accounting_purge();
    ALTER SCHEMA @s_old RENAME TO @s;
    ALTER SCHEMA @s OWNER TO @writer;
    COMMIT;";
const DROP_NEW: &str = "DROP SCHEMA @s_new CASCADE";

/// The first statement of the script.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;";

/// A store as the server of PR #119 left it: one role owns everything.
async fn single_role() -> Store {
    legacy(Store::empty().await).await
}

async fn legacy(store: Store) -> Store {
    store
        .admin(
            "ALTER SCHEMA @s OWNER TO @writer;
             CREATE SCHEMA @mark; GRANT USAGE ON SCHEMA @mark TO PUBLIC;
             CREATE TABLE @mark.ran (tag text, who text); GRANT INSERT ON @mark.ran TO PUBLIC",
        )
        .await;
    for content in [SINGLE_ROLE, LEGACY_ROWS, PAYLOAD] {
        ok("legacy store", store.as_role(WRITER, content).await);
    }
    store
}

fn script(store: &Store) -> String {
    render_upgrade_for_test(
        &store.name("s"),
        &store.name(WRITER),
        &store.name(OWNER),
        &store.name(RETENTION),
    )
}

/// Run the script as the superuser; the message of the error, if any.
async fn upgrade(store: &Store, script: String) -> Result<(), String> {
    let mut conn = store.admin.pool().acquire().await.unwrap();
    let result = sqlx::raw_sql(AssertSqlSafe(script))
        .execute(&mut *conn)
        .await;
    // psql would have disconnected.
    let reset = "ROLLBACK; RESET ROLE; RESET ALL";
    ok(reset, sqlx::raw_sql(reset).execute(&mut *conn).await);
    result.map(|_| ()).map_err(|e| e.to_string())
}

/// Assert that the script stops with `message` and has changed nothing and
/// run nothing.
async fn assert_stops(store: &Store, script: String, message: &str) {
    match upgrade(store, script).await {
        Ok(()) => panic!("upgraded; expected: {message}"),
        Err(text) => assert!(text.contains(message), "{message}\n{text}"),
    }
    assert_eq!(
        store.read(OLD_SCHEMAS).await,
        store.name("s"),
        "schemas changed: {message}"
    );
    assert_eq!(store.read(RAN).await, "", "planted code ran: {message}");
}

// Cases a to d and more, all planted: every row of the two tables arrives,
// no planted code runs, the server is refused until the old schema is dropped
// and then works, and so does the purge.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn upgrade_copies_the_rows_and_adopts_nothing() {
    run(single_role().await, |store| async move {
        let (sessions, events) = (store.read(SESSION_ROWS).await, store.read(EVENTS).await);
        ok("planted", store.as_role(WRITER, PLANTED).await);
        // Creating some of it runs it, as the writer.
        store.admin("TRUNCATE @mark.ran").await;

        let zoned = format!("SET timezone = '<A>150'; {}", script(&store));
        assert_eq!(upgrade(&store, zoned).await, Ok(()));
        assert!(store.read(SESSION_ROWS).await == sessions, "sessions");
        assert!(store.read(EVENTS).await == events, "events");
        assert_eq!(
            store
                .read(
                    "SELECT string_agg(concat_ws('|', session_id, CASE WHEN closed_at > now() \
                         THEN 'future' WHEN closed_at > now() - interval '1 hour' THEN 'now' \
                         ELSE extract(epoch FROM closed_at)::bigint::text END), ',' ORDER BY id) \
                       FROM @s.radius_sessions"
                )
                .await,
            // 1577923200 is 2020-01-02T00:00:00Z.
            "closed|200,no-stop|1577923200,forged|now,active"
        );
        let owned = "SELECT count(*)::text FROM pg_class c WHERE relnamespace = '@s'::regnamespace
              AND relowner <> '@owner'::regrole";
        assert_eq!(store.read(owned).await, "0", "not the owner's");

        // Not before the old schema is gone: the role owns the tables in it.
        let writer = store.handler(WRITER).await;
        assert_eq!(role_violations(&writer).await, [OWNS_LABEL]);
        store.admin("DROP SCHEMA @s_old CASCADE").await;
        assert!(role_violations(&writer).await.is_empty());

        // The active session goes on, a closed id is reused, ids continue.
        stop(&writer, "active").await;
        start(&writer, "closed").await;
        assert_eq!(store.read(COUNT_SESSIONS).await, "5");
        assert_eq!(
            store
                .read("SELECT max(id)::text FROM @s.radius_accounting_events")
                .await,
            "5"
        );
        // Applying the files again changes nothing.
        let rows = store.read(CLOSED_ROWS).await;
        store.migrate_as_owner(MIGRATION_TABLES).await;
        store.migrate_as_owner(MIGRATION_APPEND_ONLY).await;
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        assert!(
            store.read(CLOSED_ROWS).await == rows,
            "a closed row changed"
        );

        let period = "UPDATE radius_accounting_settings SET retention_days = 30";
        ok("period", store.as_role(OWNER, period).await);
        assert_eq!(store.purge().await, "2,1", "aged sessions and event");
        assert_eq!(store.read(RAN).await, "", "planted code ran");
    })
    .await;
}

// The same planted objects without the copy: 0002 refuses the old layout, so
// the tables cannot be converted in place.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn migration_refuses_the_single_role_layout() {
    run(single_role().await, |store| async move {
        ok("planted", store.as_role(WRITER, PLANTED).await);
        store.admin("TRUNCATE @mark.ran").await;
        for file in [MIGRATION_TABLES, MIGRATION_APPEND_ONLY] {
            let sql = format!("SET LOCAL search_path = @s; {file}");
            let result = sqlx::raw_sql(store.sql(&sql))
                .execute(store.admin.pool())
                .await;
            if file == MIGRATION_TABLES {
                ok("0001 changes nothing", result);
            } else {
                let text = result.expect_err("0002 must refuse").to_string();
                assert!(text.contains("created by an older server"), "{text}");
            }
        }
        assert_eq!(store.read(RAN).await, "", "planted code ran");
    })
    .await;
}

// Reading a table can run code, or miss rows, whatever the search_path: the
// script stops before it reads one. Also what an operator has to settle first.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn upgrade_stops_before_reading_a_prepared_table() {
    const NOT_AS_CREATED: &str = "the old tables are not as the server created them";
    run(single_role().await, |store| async move {
        // The control for each kind of code: it runs when the row is read.
        let read = "INSERT INTO @mark.copy SELECT nas_ip, username FROM ONLY @s.radius_sessions";
        store.admin("CREATE TABLE @mark.copy (a inet, b text)").await;
        // (planted, undo, message, planted code runs on a plain read)
        let cases = [
            (
                // The old role's own type with a cast the copy would use.
                "CREATE TYPE addr AS (a text);
                 CREATE FUNCTION addr_in(addr) RETURNS inet LANGUAGE plpgsql AS
                     $$ BEGIN PERFORM @s.pwn_do('cast'); RETURN ($1).a::inet; END $$;
                 CREATE CAST (addr AS inet) WITH FUNCTION addr_in(addr) AS ASSIGNMENT;
                 ALTER TABLE radius_sessions ALTER COLUMN nas_ip TYPE addr
                     USING ROW(host(nas_ip))::addr",
                "ALTER TABLE radius_sessions ALTER COLUMN nas_ip TYPE inet
                     USING ((nas_ip).a)::inet; DROP TYPE addr CASCADE",
                "column radius_sessions.nas_ip",
                true,
            ),
            (
                "CREATE INDEX planted ON radius_sessions ((username || @s.pwn('index')))",
                "DROP INDEX planted",
                "index planted on radius_sessions has an expression",
                true,
            ),
            (
                "CREATE INDEX planted ON radius_sessions (username)
                     WHERE username <> @s.pwn('predicate')",
                "DROP INDEX planted",
                "index planted on radius_sessions has an expression",
                true,
            ),
            (
                "CREATE STATISTICS planted ON (username || @s.pwn('statistics')), nas_ip
                     FROM radius_sessions",
                "DROP STATISTICS planted",
                "statistics planted on radius_sessions have an expression",
                true,
            ),
            (
                "ALTER TABLE radius_accounting_events DROP COLUMN username;
                 ALTER TABLE radius_accounting_events ADD COLUMN username varchar(255)
                     GENERATED ALWAYS AS ('x') STORED",
                "ALTER TABLE radius_accounting_events ALTER COLUMN username DROP EXPRESSION",
                "column radius_accounting_events.username",
                false,
            ),
            (
                "ALTER TABLE radius_sessions ALTER COLUMN username TYPE varchar(300)",
                "ALTER TABLE radius_sessions ALTER COLUMN username TYPE varchar(255)",
                "column radius_sessions.username",
                false,
            ),
            (
                // Would be lost without a word.
                "ALTER TABLE radius_accounting_events ADD COLUMN note text",
                "ALTER TABLE radius_accounting_events DROP COLUMN note",
                "column radius_accounting_events.note",
                false,
            ),
            (
                "CREATE POLICY p ON radius_sessions USING (false);
                 ALTER TABLE radius_sessions ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY",
                "ALTER TABLE radius_sessions DISABLE ROW LEVEL SECURITY; DROP POLICY p ON radius_sessions",
                "row security is enabled on radius_sessions",
                false,
            ),
            (
                "ALTER TABLE radius_accounting_events RENAME TO hidden;
                 CREATE VIEW radius_accounting_events AS SELECT * FROM hidden WHERE false",
                "DROP VIEW radius_accounting_events;
                 ALTER TABLE hidden RENAME TO radius_accounting_events",
                "radius_accounting_events is not an ordinary table",
                false,
            ),
        ];
        for (plant, undo, message, runs) in cases {
            ok(message, store.as_role(WRITER, plant).await);
            store.admin("TRUNCATE @mark.ran").await;
            if runs {
                store.admin(read).await;
                assert_ne!(store.read(RAN).await, "", "control: {message}");
                store.admin("TRUNCATE @mark.ran").await;
            }
            for expected in [NOT_AS_CREATED, message] {
                assert_stops(&store, script(&store), expected).await;
            }
            ok(undo, store.as_role(WRITER, undo).await);
        }

        // Not stopped: a view outside that reads the old table. DROP lists it.
        store
            .admin("CREATE VIEW @mark.report AS SELECT username FROM @s.radius_sessions")
            .await;
        // Stopped: what the server would later be refused for.
        store
            .admin("CREATE TABLE @mark.door (i int); ALTER TABLE @mark.door OWNER TO @writer")
            .await;
        let door = store.name("mark.door");
        assert_stops(&store, script(&store), &door).await;
        store.admin("DROP TABLE @mark.door").await;

        // A server that still runs.
        let running = store.login(WRITER).await;
        assert_stops(&store, script(&store), "still has sessions").await;
        running.close().await;
        let gone = "SELECT count(*)::text FROM pg_stat_activity WHERE usename = '@writer'";
        while store.read(gone).await != "0" {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Without the old primary key a session can be active twice, which
        // the new index refuses.
        let twice = "ALTER TABLE radius_sessions DROP CONSTRAINT radius_sessions_pkey;
             INSERT INTO radius_sessions (session_id, username, nas_ip, start_time, last_update)
             VALUES ('active', 'u', '192.0.2.40', 140, 200)";
        ok("twice", store.as_role(WRITER, twice).await);
        assert_stops(&store, script(&store), "more than one active row").await;
        let settle = "UPDATE radius_sessions SET is_active = false WHERE start_time = 140";
        ok("settle", store.as_role(WRITER, settle).await);

        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
        assert_eq!(store.read(COUNT_SESSIONS).await, "5");
        assert_eq!(store.read(RAN).await, "", "planted code ran");
    })
    .await;
}

// A copy that is not identical is not committed: a row less, a changed value,
// one row replaced by another, or a row twice.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_copy_that_differs_is_rolled_back() {
    run(single_role().await, |store| async move {
        let before = store.read(EVENTS).await;
        let compare = "-- Prove the copy";
        for (damage, message) in [
            (
                "DELETE FROM @s.radius_accounting_events WHERE id = 1;",
                "the copy of radius_accounting_events differs: 3 rows, 2 copied, 1 different",
            ),
            (
                "UPDATE @s.radius_sessions SET input_octets = 6 WHERE session_id = 'closed';",
                "the copy of radius_sessions differs: 4 rows, 4 copied, 2 different",
            ),
            (
                "DELETE FROM @s.radius_sessions WHERE session_id = 'closed';
                 INSERT INTO @s.radius_sessions (session_id, username, nas_ip, start_time,
                     last_update) VALUES ('other', 'u', '192.0.2.40', 1, 1);",
                "the copy of radius_sessions differs: 4 rows, 4 copied, 2 different",
            ),
            (
                // The content of a real row again; EXCEPT without ALL misses it.
                "INSERT INTO @s.radius_sessions (session_id, username, nas_ip, start_time,
                     last_update, stop_time, is_active, input_octets, created_at, updated_at)
                 SELECT session_id, username, nas_ip, start_time, last_update, stop_time,
                     is_active, input_octets, created_at, updated_at
                   FROM @s.radius_sessions WHERE session_id = 'closed';",
                "the copy of radius_sessions differs: 4 rows, 5 copied, 1 different",
            ),
        ] {
            let script = script(&store);
            assert_eq!(script.matches(compare).count(), 1);
            let damage = damage.replace('@', &store.prefix);
            let damaged = script.replace(compare, &format!("{damage}\n{compare}"));
            assert_stops(&store, damaged, message).await;
            assert!(store.read(EVENTS).await == before, "the old events changed");
        }
    })
    .await;
}

// Rollback after the commit, before the drop: the old server gets its store
// back, unchanged and with the access that others had.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn an_upgrade_can_be_undone_before_the_drop() {
    run(single_role().await, |store| async move {
        let (sessions, events) = (store.read(SESSION_ROWS).await, store.read(EVENTS).await);
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
        // The documented steps are these.
        let steps: Vec<&str> = GO_BACK.split(';').map(str::trim).collect();
        for step in steps.iter().filter(|step| !step.is_empty()) {
            let step = step
                .replace("@s", "radius_acct")
                .replace("@writer", "radius_acct");
            assert!(UPGRADE.contains(&format!("--        {step};")), "{step}");
        }
        store.admin(GO_BACK).await;
        let rows = "SELECT count(*)::text FROM @s_new.radius_accounting_events";
        assert_eq!(store.read(rows).await, "3", "the new schema is kept");
        // SEC-011: nothing kept runs as the owner on what is in @s.
        let definer = "SELECT count(*)::text FROM pg_proc
             WHERE prosecdef AND pronamespace = '@s_new'::regnamespace";
        assert_eq!(store.read(definer).await, "0");
        store.admin(DROP_NEW).await;
        assert!(store.read(SESSION_ROWS).await == sessions, "sessions");
        assert!(store.read(EVENTS).await == events, "events");
        // The old server's DDL and upsert at its next start.
        let resume = format!(
            "{SINGLE_ROLE} INSERT INTO radius_sessions
                 (session_id, username, nas_ip, start_time, last_update)
             VALUES ('active', 'u', '192.0.2.40', 1, 1)
             ON CONFLICT (session_id) DO UPDATE SET is_active = true"
        );
        ok("old server", store.as_role(WRITER, &resume).await);
        // And the upgrade can be run again.
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
    })
    .await;
}

// The gate looks at both tables: the kinds of code that a plain read runs,
// planted on the events table, with the same control.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn the_gate_covers_the_events_table() {
    run(single_role().await, |store| async move {
        store
            .admin("CREATE TABLE @mark.copy (a inet, b text)")
            .await;
        let read =
            "INSERT INTO @mark.copy SELECT nas_ip, username FROM ONLY @s.radius_accounting_events";
        for (plant, undo, message) in [
            (
                "CREATE TYPE addr AS (a text);
                 CREATE FUNCTION addr_in(addr) RETURNS inet LANGUAGE plpgsql AS
                     $$ BEGIN PERFORM @s.pwn_do('cast'); RETURN ($1).a::inet; END $$;
                 CREATE CAST (addr AS inet) WITH FUNCTION addr_in(addr) AS ASSIGNMENT;
                 ALTER TABLE radius_accounting_events ALTER COLUMN nas_ip TYPE addr
                     USING ROW(host(nas_ip))::addr",
                "ALTER TABLE radius_accounting_events ALTER COLUMN nas_ip TYPE inet
                     USING ((nas_ip).a)::inet; DROP TYPE addr CASCADE",
                "column radius_accounting_events.nas_ip",
            ),
            (
                "CREATE INDEX planted ON radius_accounting_events ((username || @s.pwn('index')))",
                "DROP INDEX planted",
                "index planted on radius_accounting_events has an expression",
            ),
            (
                "CREATE INDEX planted ON radius_accounting_events (username)
                     WHERE username <> @s.pwn('predicate')",
                "DROP INDEX planted",
                "index planted on radius_accounting_events has an expression",
            ),
            (
                "CREATE STATISTICS planted ON (username || @s.pwn('statistics')), nas_ip
                     FROM radius_accounting_events",
                "DROP STATISTICS planted",
                "statistics planted on radius_accounting_events have an expression",
            ),
        ] {
            ok(message, store.as_role(WRITER, plant).await);
            store.admin("TRUNCATE @mark.ran").await;
            store.admin(read).await;
            assert_ne!(store.read(RAN).await, "", "control: {message}");
            store.admin("TRUNCATE @mark.ran").await;
            assert_stops(&store, script(&store), message).await;
            ok(undo, store.as_role(WRITER, undo).await);
        }
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
        assert_eq!(store.read(RAN).await, "", "planted code ran");
    })
    .await;
}

// Objects of every kind the role can own outside its schema stop the script
// by name, a same-named record table and a definer function included.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn objects_owned_outside_the_schema_stop_the_upgrade() {
    run(single_role().await, |store| async move {
        for (create, drop, name) in [
            (
                "CREATE TABLE @mark.radius_sessions (i int);
                 ALTER TABLE @mark.radius_sessions OWNER TO @writer",
                "DROP TABLE @mark.radius_sessions",
                "mark.radius_sessions",
            ),
            (
                "CREATE FUNCTION @mark.f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1';
                 ALTER FUNCTION @mark.f() OWNER TO @writer",
                "DROP FUNCTION @mark.f()",
                "mark.f()",
            ),
            (
                "CREATE SCHEMA @other AUTHORIZATION @writer",
                "DROP SCHEMA @other",
                "other",
            ),
        ] {
            store.admin(create).await;
            assert_stops(&store, script(&store), "owns objects outside").await;
            assert_stops(&store, script(&store), &store.name(name)).await;
            store.admin(drop).await;
        }
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
    })
    .await;
}

// The sequence of the copied events: 1 for an empty store, past the highest
// stored id otherwise, and no upgrade when no id would be left.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn event_ids_continue_after_the_copy() {
    const LAST_ID: &str = "SELECT max(id)::text FROM @s.radius_accounting_events";
    let next = "INSERT INTO @s.radius_accounting_events (timestamp, event_type, nas_ip) \
         VALUES (1, 'start', '192.0.2.40')";
    run(single_role().await, move |store| async move {
        let row = |id: &str| {
            format!(
                "INSERT INTO radius_accounting_events (id, timestamp, event_type, nas_ip) \
                 VALUES ({id}, 1, 'start', '192.0.2.40')"
            )
        };
        // Ids above the old sequence, as a hand-made import leaves them.
        ok("gap", store.as_role(WRITER, &row("5000")).await);
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
        store.admin(next).await;
        assert_eq!(store.read(LAST_ID).await, "5001");
        for undo in [GO_BACK, DROP_NEW] {
            store.admin(undo).await;
        }

        ok(
            "highest id",
            store.as_role(WRITER, &row("9223372036854775807")).await,
        );
        assert_stops(&store, script(&store), "leaves no room for new events").await;

        store
            .admin("TRUNCATE @s.radius_sessions, @s.radius_accounting_events")
            .await;
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
        store.admin("DROP SCHEMA @s_old CASCADE").await;
        let writer = store.handler(WRITER).await;
        assert!(role_violations(&writer).await.is_empty());
        start(&writer, SESSION).await;
        assert_eq!(store.read(LAST_ID).await, "1");
    })
    .await;
}

// A session that was active when the servers stopped: its Interim-Update and
// Stop reach the copied row, which then is closed now, not at an old time,
// and is append-only like any other.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_copied_active_session_receives_its_stop() {
    use super::regressions::{counted, success};
    const ROW: &str = "SELECT concat_ws('|', id, username, host(nas_ip), start_time, is_active, \
             input_octets, coalesce((closed_at > now() - interval '5 minutes')::text, 'open')) \
         FROM @s.radius_sessions WHERE session_id = 'active'";
    run(single_role().await, |store| async move {
        let created = "SELECT created_at::text FROM @s.radius_sessions WHERE session_id = 'active'";
        let before = store.read(created).await;
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));
        store.admin("DROP SCHEMA @s_old CASCADE").await;
        let writer = store.handler(WRITER).await;
        assert!(role_violations(&writer).await.is_empty());
        assert_eq!(store.read(ROW).await, "4|u|192.0.2.40|130|t|9|open");

        let interim = writer
            .handle_interim_update("active", "u", nas(), &counted(50))
            .await;
        success("Interim-Update", interim);
        assert_eq!(store.read(ROW).await, "4|u|192.0.2.40|130|t|50|open");
        let end = writer
            .handle_stop("active", "u", nas(), &counted(100))
            .await;
        success("Stop", end);
        let closed = "4|u|192.0.2.40|130|f|100|true";
        assert_eq!(store.read(ROW).await, closed);
        assert!(store.read(created).await == before, "created_at changed");

        // Closed today: the shortest period keeps it. Now it cannot change.
        let period = "UPDATE radius_accounting_settings SET retention_days = 1";
        ok("period", store.as_role(OWNER, period).await);
        store.purge().await;
        let change = "UPDATE @s.radius_sessions SET input_octets = 0 WHERE session_id = 'active'";
        let pool = store.login(WRITER).await;
        assert_refused(change, execute(pool.pool(), store.sql(change)).await);
        assert_eq!(store.read(ROW).await, closed);
        assert_eq!(
            store
                .read(
                    "SELECT string_agg(event_type || '|' || input_octets, ',' ORDER BY id)
                       FROM @s.radius_accounting_events WHERE session_id = 'active'"
                )
                .await,
            "interim_update|50,stop|100"
        );
    })
    .await;
}

/// Run the script while a session of another role holds the first table, so that
/// it waits at its LOCK; `meanwhile` is then committed by the server's role.
async fn upgrade_meanwhile(
    store: &Arc<Store>,
    script: String,
    meanwhile: &str,
) -> Result<(), String> {
    let reader = store.login(PRIVILEGED).await;
    let mut hold = reader.pool().begin().await.unwrap();
    let read = store.sql("SELECT count(*) FROM @s.radius_sessions");
    ok("reader", sqlx::raw_sql(read).execute(&mut *hold).await);

    let running = tokio::spawn({
        let store = Arc::clone(store);
        async move { upgrade(&store, script).await }
    });
    let waiting = "SELECT count(*)::text FROM pg_locks WHERE NOT granted
          AND relation = '@s.radius_sessions'::regclass";
    while store.read(waiting).await == "0" {
        assert!(!running.is_finished(), "the script did not wait");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let writer = store.login(WRITER).await;
    ok(
        meanwhile,
        execute(writer.pool(), store.sql(meanwhile)).await,
    );
    writer.close().await;
    ok("release", hold.rollback().await);
    reader.close().await;
    running.await.unwrap()
}

/// A store in a database whose default is REPEATABLE READ, with a second role
/// that may read the sessions, as the one of auth_backend could.
async fn repeatable_read_store() -> Store {
    let defaults = ["default_transaction_isolation = 'repeatable read'"];
    let store = legacy(Store::create(Some(&defaults)).await).await;
    let default = "SELECT current_setting('default_transaction_isolation')";
    assert_eq!(store.read(default).await, "repeatable read");
    let share = "GRANT USAGE ON SCHEMA @s TO @priv; GRANT SELECT ON radius_sessions TO @priv";
    ok("share", store.as_role(WRITER, share).await);
    // Finds its helper under the name the schema has during the upgrade.
    let late = "CREATE FUNCTION late() RETURNS text LANGUAGE plpgsql IMMUTABLE AS
        $$ BEGIN PERFORM @s_old.pwn_do('index'); RETURN 'x';
           EXCEPTION WHEN invalid_schema_name THEN RETURN 'x'; END $$";
    ok("late", store.as_role(WRITER, late).await);
    store
}

/// The script as it was: the isolation level is the default one.
fn with_default_isolation(script: String) -> String {
    assert_eq!(script.matches(BEGIN).count(), 1);
    script.replace(BEGIN, "BEGIN;")
}

// SEC-008: an index planted after BEGIN and before the lock is seen, whatever
// the default isolation level is.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn code_planted_before_the_lock_stops_the_upgrade() {
    let plant = "CREATE INDEX planted ON @s.radius_accounting_events ((username || @s.late()))";
    // The control: with the default level the planted code runs.
    run(repeatable_read_store().await, move |store| async move {
        let script = with_default_isolation(script(&store));
        assert_eq!(upgrade_meanwhile(&store, script, plant).await, Ok(()));
        let ran = store.read(RAN).await;
        assert!(ran.contains("index as "), "control: {ran}");
        assert!(!ran.contains(&store.name(WRITER)), "control: {ran}");
    })
    .await;
    run(repeatable_read_store().await, move |store| async move {
        let result = upgrade_meanwhile(&store, script(&store), plant).await;
        let text = result.expect_err("must stop");
        let message = "index planted on radius_accounting_events has an expression";
        assert!(text.contains(message), "{text}");
        assert_eq!(store.read(OLD_SCHEMAS).await, store.name("s"));
        let by_superuser = "SELECT count(*)::text FROM @mark.ran WHERE who <> '@writer'";
        assert_eq!(store.read(by_superuser).await, "0", "planted code ran");
    })
    .await;
}

// RFC-008: a record that a server stored, and so answered, between BEGIN and
// the lock is copied (RFC 2866 §2).
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_record_stored_before_the_lock_is_copied() {
    let record =
        "INSERT INTO @s.radius_accounting_events (timestamp, event_type, session_id, nas_ip)
         VALUES (1, 'start', 'late', '192.0.2.40')";
    let copied = "SELECT count(*)::text FROM @s.radius_accounting_events WHERE session_id = 'late'";
    for (control, expected) in [(true, "0"), (false, "1")] {
        run(repeatable_read_store().await, move |store| async move {
            let mut script = script(&store);
            if control {
                script = with_default_isolation(script);
            }
            assert_eq!(upgrade_meanwhile(&store, script, record).await, Ok(()));
            assert_eq!(store.read(copied).await, expected, "control: {control}");
        })
        .await;
    }
}

// Other settings the database can have, and an event trigger whose function
// the old role can replace.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn database_defaults_and_event_triggers_do_not_change_the_upgrade() {
    let defaults = [
        "default_transaction_isolation = 'serializable'",
        "default_transaction_read_only = on",
        "session_replication_role = replica",
        "row_security = on",
        "constraint_exclusion = on",
        "quote_all_identifiers = on",
        "DateStyle = 'SQL, DMY'",
        "TimeZone = 'Pacific/Auckland'",
    ];
    // The first two come last: the test's own statements have to write.
    let store = legacy(Store::create(Some(&defaults[2..])).await).await;
    for set in &defaults[..2] {
        store.admin(&format!("ALTER DATABASE @db SET {set}")).await;
    }
    run(store, |store| async move {
        let before = store.read(EVENTS).await;
        store
            .admin(
                "CREATE FUNCTION @s.on_ddl() RETURNS event_trigger LANGUAGE plpgsql AS
                     $$ BEGIN INSERT INTO @mark.ran VALUES ('event', current_user); END $$;
                 ALTER FUNCTION @s.on_ddl() OWNER TO @writer;
                 CREATE EVENT TRIGGER @ddl ON ddl_command_start EXECUTE FUNCTION @s.on_ddl()",
            )
            .await;
        assert_stops(&store, script(&store), "function of an event trigger").await;
        store
            .admin("DROP EVENT TRIGGER @ddl; TRUNCATE @mark.ran")
            .await;

        // The script on a new session, which has the database's defaults.
        let mut config = pg_transport::test_db_config_from_env();
        config.connection.database = store.name(OWN_DATABASE);
        let fresh = open(&config).await;
        let run = sqlx::raw_sql(AssertSqlSafe(script(&store)))
            .execute(fresh.pool())
            .await;
        assert_eq!(run.map(|_| ()).map_err(|e| e.to_string()), Ok(()));
        assert!(store.read(EVENTS).await == before, "events");
        assert_eq!(store.read(RAN).await, "", "planted code ran");
    })
    .await;
}

// SEC-009: between the commit and the drop the old role, and whoever it gave
// access, is kept out of the old schema; the server still does not start.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn the_old_role_is_locked_out_of_the_old_schema() {
    run(single_role().await, |store| async move {
        // REASSIGN OWNED, below, does need the schema for a function.
        let share = "DROP FUNCTION pwn_row, pwn, pwn_do;
             GRANT SELECT ON radius_sessions TO @priv, PUBLIC;
             GRANT USAGE ON SCHEMA @s TO PUBLIC;
             GRANT USAGE, CREATE ON SCHEMA @s TO @priv WITH GRANT OPTION";
        ok("share", store.as_role(WRITER, share).await);
        let chained = "GRANT USAGE ON SCHEMA @s TO @retention";
        ok("chained", store.as_role(PRIVILEGED, chained).await);
        assert_eq!(upgrade(&store, script(&store)).await, Ok(()));

        let reach = "SELECT count(*)::text FROM pg_roles r
             WHERE NOT r.rolsuper AND starts_with(r.rolname, left('@s', -1))
               AND (has_schema_privilege(r.oid, '@s_old', 'USAGE')
                    OR has_schema_privilege(r.oid, '@s_old', 'CREATE'))";
        assert_eq!(store.read(reach).await, "0", "roles with access");
        for role in [WRITER, PRIVILEGED] {
            for statement in [
                "SELECT count(*) FROM @s_old.radius_sessions",
                "DELETE FROM @s_old.radius_sessions",
                "ALTER TABLE @s_old.radius_sessions DISABLE TRIGGER ALL",
                "CREATE TABLE @s_old.t (i int)",
                "ALTER SCHEMA @s_old RENAME TO @s_mine",
                "GRANT USAGE ON SCHEMA @s_old TO @writer",
            ] {
                assert_refused(statement, store.as_role(role, statement).await);
            }
        }
        let writer = store.handler(WRITER).await;
        assert_eq!(role_violations(&writer).await, [OWNS_LABEL]);

        // What is left to it, and why a later dump is no proof: the originals
        // go, the copy does not.
        let count = store.read(COUNT_EVENTS).await;
        store.admin("CREATE ROLE @member IN ROLE @writer").await;
        let delete = "REASSIGN OWNED BY @writer TO @member; DROP OWNED BY @member";
        ok(delete, store.as_role("member", delete).await);
        let left = "SELECT count(*)::text FROM pg_class WHERE relkind = 'r'
             AND relnamespace = '@s_old'::regnamespace";
        assert_eq!(store.read(left).await, "0");
        assert_eq!(store.read(COUNT_EVENTS).await, count);
    })
    .await;
}

// SEC-010: nothing is checked, and so nothing copied, under another name than
// the one that was given.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn the_upgrade_stops_when_the_old_tables_are_not_found() {
    run(single_role().await, |store| async move {
        let script = script(&store);
        let setting = format!("'{}'", store.name("s_old"));
        assert_eq!(script.matches(&setting).count(), 1);
        let elsewhere = script.replace(&setting, "'elsewhere'");
        assert_stops(&store, elsewhere, "the two old tables were not found").await;

        // 60 bytes: _old would be cut to _ol.
        let long = format!("{:x<60}", store.name("s_"));
        store
            .admin(&format!("ALTER SCHEMA @s RENAME TO {long}"))
            .await;
        let render = |schema: &str, writer: &str| {
            render_upgrade_for_test(schema, writer, &store.name(OWNER), &store.name(RETENTION))
        };
        let result = upgrade(&store, render(&long, &store.name(WRITER))).await;
        store
            .admin(&format!("ALTER SCHEMA {long} RENAME TO @s"))
            .await;
        let text = result.expect_err("must stop");
        assert!(text.contains("name is too long"), "{text}");
        let role = format!("{:x<64}", store.name(WRITER));
        assert_stops(&store, render(&store.name("s"), &role), "name is too long").await;

        // 59 bytes fit.
        let long = &long[..59];
        store
            .admin(&format!("ALTER SCHEMA @s RENAME TO {long}"))
            .await;
        let result = upgrade(&store, render(long, &store.name(WRITER))).await;
        let drop = format!("DROP SCHEMA IF EXISTS {long}, {long}_old CASCADE");
        store.admin(&drop).await;
        assert_eq!(result, Ok(()));
    })
    .await;
}
