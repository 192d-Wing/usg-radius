-- usg-radius PostgreSQL accounting: upgrade a store whose tables belong to the
-- server's own role to the append-only layout (NIST SP 800-53 AU-9).
--
-- That role could prepare anything in its schema: functions, operators,
-- casts, triggers, constraints, index expressions. Nothing of it is adopted.
-- The rows of the two tables are copied into a new schema, compared, and the
-- old schema is set aside as <acct_schema>_old, out of that role's reach.
-- This file drops nothing.
--
-- Use the current minor release of the server and of pg_dump. Without the fix
-- for CVE-2024-7348 (in 12.20, 13.16, 14.13, 15.8, 16.4 and 17) the owner of a
-- table can run code as the superuser who dumps it.
--
-- A psql script; it opens and commits its own transaction, so do not add -1.
-- Until COMMIT any error undoes everything and the old server can be started
-- again. Variables:
--
--   acct_schema     the schema of the two tables, for example radius_acct
--   writer_role     the server's role, which owns them now
--   owner_role      the new owner (NOLOGIN), see grants.sql
--   retention_role  the role that will run radius_accounting_purge()
--
-- 1. Create the owner and retention roles (header of grants.sql).
-- 2. Stop every server that uses writer_role. Keep them stopped until step 5,
--    and let nothing else log in as that role. If the original tables may be
--    needed as evidence, dump them now: see step 4.
-- 3. As a superuser, in the accounting database:
--
--      psql -X -v acct_schema=radius_acct -v writer_role=radius_acct
--           -v owner_role=radius_acct_owner -v retention_role=radius_acct_retention
--           -f upgrade_single_role.sql
--
-- 4. Back up the old schema, then drop it. The schema now belongs to the
--    superuser who ran step 3, so the old role cannot read or change a row in
--    it. It still owns the tables, and REASSIGN OWNED and DROP OWNED need no
--    access to the schema: with the help of a role that is a member of it,
--    the tables can still be deleted. So the dump shows what is there when it
--    is taken; what proves the copy is the comparison before COMMIT.
--    DROP lists what CASCADE removes, objects outside the schema included
--    (psql shows the first 100, the server log all of them); COMMIT only if
--    that is right:
--
--      pg_dump -Fc -n radius_acct_old -f radius_acct_old.dump <database>
--      psql -X <database>
--        BEGIN;
--        SET LOCAL search_path = pg_catalog, pg_temp;
--        DROP SCHEMA radius_acct_old CASCADE;
--        COMMIT;    -- or ROLLBACK;
--
-- 5. Start the new server. Before step 4 it refuses to start, because its
--    role still owns the tables in the old schema (allow_privileged_role would
--    let it start; do not set that for this).
--
-- To go back after COMMIT but before the drop. This returns to a design in
-- which the server's role can erase its records, until this file is run again.
--
-- a. Stop every server and disable the job that runs the purge: the name
--    radius_acct belongs to the old role again afterwards, and so does what
--    the job would call there.
-- b. As a superuser. The new schema is kept, because a server that was still
--    running after COMMIT may have written to it. Its purge function is not:
--    it looks for its tables in radius_acct, where the old role could prepare
--    them, and runs as owner_role.
--
--        BEGIN;
--        SET LOCAL search_path = pg_catalog, pg_temp;
--        ALTER SCHEMA radius_acct RENAME TO radius_acct_new;
--        DROP FUNCTION radius_acct_new.radius_accounting_purge();
--        ALTER SCHEMA radius_acct_old RENAME TO radius_acct;
--        ALTER SCHEMA radius_acct OWNER TO radius_acct;    -- writer_role
--        -- and a GRANT for each access that step 3 reported as revoked
--        COMMIT;
--
-- c. Before starting the old server, look for records written after COMMIT.
--    Log in as the old role for the first query. Do not use a superuser, not
--    even with SET ROLE, which code of the old role can undo:
--
--        psql -X -U radius_acct <database>
--        SELECT COALESCE(max(id), 0) FROM radius_acct.radius_accounting_events;
--
--    Then as a superuser, with that number, on the new schema only:
--
--        SELECT * FROM radius_acct_new.radius_accounting_events
--         WHERE id > <number> ORDER BY id;
--
-- d. Start the old server. Drop radius_acct_new when no record in it is
--    needed any more, and before running this file again.
--
-- To go back after the drop, see docs/docs/backends/POSTGRES_INTEGRATION.md.
--
-- Do not query the old tables as a superuser, whatever their schema is called:
-- radius_acct before this file and after going back, radius_acct_old between.
-- Views, index expressions and casts there run with the privileges of whoever
-- reads. For the same reason never restore the dump as a superuser into this
-- cluster; use an isolated one.
--
-- A store in the schema public has to move to a schema of its own first
-- (ALTER TABLE ... SET SCHEMA for both tables). If auth_backend uses the same
-- role, that keeps working as long as the role owns no object outside
-- acct_schema; this file stops otherwise.

\set ON_ERROR_STOP on
\set old_schema :acct_schema _old

-- READ COMMITTED whatever the default is: each query below has to see what was
-- committed before the LOCK, not a snapshot from before it.
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
-- Only built-in functions, operators and casts by name.
SET LOCAL search_path = pg_catalog, pg_temp;
-- An error instead of silently missing rows, if row security applied.
SET LOCAL row_security = off;
-- The planner does not look at CHECK constraints.
SET LOCAL constraint_exclusion = off;
-- The checks compare the text of names.
SET LOCAL quote_all_identifiers = off;
SET LOCAL lock_timeout = '30s';
SELECT set_config('usg_radius.new_schema', :'acct_schema', true),
       set_config('usg_radius.old_schema', :'old_schema', true),
       set_config('usg_radius.writer_role', :'writer_role', true),
       set_config('usg_radius.owner_role', :'owner_role', true);

DO $$
BEGIN
    IF current_setting('is_superuser') <> 'on' THEN
        RAISE EXCEPTION 'run this file as a superuser';
    END IF;
    -- PostgreSQL shortens a long identifier without an error. The checks
    -- below compare names, so they would look for something else.
    IF EXISTS (SELECT 1 FROM unnest(ARRAY['new_schema', 'old_schema', 'writer_role', 'owner_role']) AS v(name)
                WHERE current_setting('usg_radius.' || v.name)::name::text
                      <> current_setting('usg_radius.' || v.name)) THEN
        RAISE EXCEPTION 'a role or schema name is too long'
            USING HINT = 'acct_schema can have 59 bytes, because _old is added to it, a role 63';
    END IF;
    IF current_setting('usg_radius.new_schema') = 'public' THEN
        RAISE EXCEPTION 'the schema public cannot be replaced'
            USING HINT = 'move radius_sessions and radius_accounting_events to a schema of '
                'their own (ALTER TABLE ... SET SCHEMA), then name that one';
    END IF;
    IF pg_has_role(current_setting('usg_radius.writer_role'),
                   current_setting('usg_radius.owner_role'), 'MEMBER') THEN
        RAISE EXCEPTION 'writer_role must not be owner_role or a member of it';
    END IF;
    -- Not ended here: a server that still runs would only connect again.
    IF EXISTS (SELECT 1 FROM pg_stat_activity
                WHERE usename = current_setting('usg_radius.writer_role') AND datname = current_database()
                  AND pid <> pg_backend_pid()) THEN
        RAISE EXCEPTION 'writer_role still has sessions in this database'
            USING HINT = 'stop the servers; end what is left with SELECT '
                'pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = ...';
    END IF;
    -- Only a superuser creates an event trigger, but anyone can own its
    -- function, and the statements below would run it.
    IF EXISTS (SELECT 1 FROM pg_event_trigger e
                 JOIN pg_proc p ON p.oid = e.evtfoid
                 JOIN pg_roles r ON r.oid = p.proowner
                WHERE e.evtenabled <> 'D' AND r.rolname = current_setting('usg_radius.writer_role')) THEN
        RAISE EXCEPTION 'writer_role owns the function of an event trigger'
            USING HINT = 'review the function, then drop the event trigger or give '
                'the function another owner';
    END IF;
END
$$;
-- Triggers fire as usual, whatever the database default is.
SET LOCAL session_replication_role = origin;

ALTER SCHEMA :"acct_schema" RENAME TO :"old_schema";
CREATE SCHEMA :"acct_schema" AUTHORIZATION :"owner_role";

-- Nothing about the two tables can change from here to COMMIT.
LOCK TABLE ONLY :"old_schema".radius_sessions, ONLY :"old_schema".radius_accounting_events
    IN ACCESS EXCLUSIVE MODE;

SET LOCAL ROLE :"owner_role";
SET LOCAL search_path = :"acct_schema";
\ir 0001_accounting_tables.sql
RESET ROLE;
SET LOCAL search_path = pg_catalog, pg_temp;

-- Before any row is read: reading a table can run code the old role planted.
-- An assignment runs casts from a column's type, a generated column its
-- expression, and planning alone runs constant parts of index and statistics
-- expressions, all as this superuser. So the old tables must be plain ones
-- with exactly the columns and types of 0001 and no such expression. This
-- reads catalogues only.
DO $$
DECLARE
    v_new text := current_setting('usg_radius.new_schema');
    v_old text := current_setting('usg_radius.old_schema');
    v_old_oid oid := (SELECT oid FROM pg_namespace WHERE nspname = v_old);
    v_role oid := (SELECT oid FROM pg_roles
                    WHERE rolname = current_setting('usg_radius.writer_role'));
    v_found text;
BEGIN
    -- A table that is not found would have nothing to report.
    IF (SELECT count(*) FROM pg_class
         WHERE relnamespace = v_old_oid
           AND relname IN ('radius_sessions', 'radius_accounting_events')) <> 2 THEN
        RAISE EXCEPTION 'the two old tables were not found';
    END IF;

    WITH t AS (
        SELECT n.relname, o.oid AS old, n.oid AS new
          FROM pg_class n
          JOIN pg_class o ON o.relname = n.relname AND o.relnamespace = v_old_oid
         WHERE n.oid IN (format('%I.radius_sessions', v_new)::regclass,
                         format('%I.radius_accounting_events', v_new)::regclass)
    ), oc AS (
        SELECT t.relname, a.* FROM t JOIN pg_attribute a ON a.attrelid = t.old
         WHERE a.attnum > 0 AND NOT a.attisdropped
    ), nc AS (
        -- Without the columns that the append-only layout adds.
        SELECT t.relname, a.* FROM t JOIN pg_attribute a ON a.attrelid = t.new
         WHERE a.attnum > 0 AND NOT a.attisdropped
           AND NOT (t.relname = 'radius_sessions' AND a.attname IN ('id', 'closed_at'))
    )
    SELECT string_agg(f.what, ', ') INTO v_found
      FROM (
        SELECT format('%s is not an ordinary table', t.relname)
          FROM t JOIN pg_class c ON c.oid = t.old WHERE c.relkind <> 'r'
        UNION ALL
        SELECT format('row security is enabled on %s', t.relname)
          FROM t JOIN pg_class c ON c.oid = t.old WHERE c.relrowsecurity
        UNION ALL
        SELECT format('column %s.%I is missing, unexpected, generated or not of the type in 0001',
                      COALESCE(oc.relname, nc.relname), COALESCE(oc.attname, nc.attname))
          FROM oc FULL JOIN nc ON nc.relname = oc.relname AND nc.attname = oc.attname
         WHERE oc.attname IS NULL OR nc.attname IS NULL OR oc.attgenerated <> ''
            OR oc.atttypid <> nc.atttypid OR oc.atttypmod <> nc.atttypmod
        UNION ALL
        SELECT format('index %I on %s has an expression or a WHERE clause', c.relname, t.relname)
          FROM t JOIN pg_index i ON i.indrelid = t.old JOIN pg_class c ON c.oid = i.indexrelid
         WHERE i.indexprs IS NOT NULL OR i.indpred IS NOT NULL
        UNION ALL
        SELECT format('statistics %I on %s have an expression', e.stxname, t.relname)
          FROM t JOIN pg_statistic_ext e ON e.stxrelid = t.old WHERE e.stxexprs IS NOT NULL
      ) AS f(what);
    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'the old tables are not as the server created them: %', v_found
            USING HINT = 'review each one, then drop it or restore the column; '
                'read no row of these tables as a superuser before that';
    END IF;

    -- What the role would still own afterwards. The new server refuses to
    -- start with such a role, so stop while the old one can still run.
    SELECT string_agg(f.what, ', ') INTO v_found
      FROM (
        SELECT format('%s %s', i.type, i.identity)
          FROM pg_shdepend s
         CROSS JOIN LATERAL pg_identify_object(s.classid, s.objid, s.objsubid) i
         WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = v_role AND s.deptype = 'o'
           AND s.dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND s.classid <> 'pg_default_acl'::regclass
           AND NOT (s.classid = 'pg_namespace'::regclass AND s.objid = v_old_oid)
           AND i.schema IS DISTINCT FROM quote_ident(v_old)
        UNION ALL
        SELECT 'this database' FROM pg_database
         WHERE datname = current_database() AND datdba = v_role
      ) AS f(what);
    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'writer_role owns objects outside the accounting schema: %', v_found
            USING HINT = 'review each one, then drop it or give it another owner '
                '(ALTER ... OWNER TO) and grant writer_role only what it needs';
    END IF;

    -- To review: what the later DROP SCHEMA ... CASCADE takes along besides
    -- the two tables. Not a reason to stop: views for reports are legitimate,
    -- nothing here acts on the new tables, and DROP lists it again.
    SELECT string_agg(DISTINCT format('%s %s', i.type, i.identity), ', ') INTO v_found
      FROM pg_depend d
     CROSS JOIN LATERAL pg_identify_object(d.refclassid, d.refobjid, 0) r
     CROSS JOIN LATERAL pg_identify_object(d.classid, d.objid, 0) i
     WHERE r.schema = quote_ident(v_old)
       AND i.schema IS DISTINCT FROM quote_ident(v_old)
       AND i.schema IS DISTINCT FROM 'pg_toast'
       AND (i.schema IS NOT NULL OR strpos(i.identity, quote_ident(v_old) || '.') = 0);
    IF v_found IS NOT NULL THEN
        RAISE WARNING 'outside the old schema, but dropped with it: %', v_found;
    END IF;
    SELECT string_agg(c.oid::regclass::text, ', ') INTO v_found
      FROM pg_class c
     WHERE c.relnamespace = v_old_oid AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
       AND c.relname NOT IN ('radius_sessions', 'radius_accounting_events');
    IF v_found IS NOT NULL THEN
        RAISE WARNING 'not copied, and dropped with the old schema: %', v_found;
    END IF;

    -- A setting stays when the database gets another owner. Names only.
    SELECT string_agg(DISTINCT split_part(c.setting, '=', 1), ', ') INTO v_found
      FROM pg_db_role_setting s
     CROSS JOIN LATERAL unnest(s.setconfig) AS c(setting)
     WHERE s.setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
       AND s.setrole IN (0, v_role)
       AND NOT (s.setrole = v_role AND split_part(c.setting, '=', 1) = 'search_path');
    IF v_found IS NOT NULL THEN
        RAISE WARNING 'settings of this database or of writer_role to review: %', v_found
            USING HINT = 'see pg_db_role_setting; the old role may have set them';
    END IF;
END
$$;

-- closed_at starts the retention period of a closed session. The old layout
-- has no such column: use the stop time, else the last update (written in
-- UTC), and no time in the future.
INSERT INTO :"acct_schema".radius_sessions (
    session_id, username, nas_ip, framed_ip, start_time, last_update, stop_time,
    input_octets, output_octets, input_packets, output_packets, session_time,
    terminate_cause, is_active, created_at, updated_at, closed_at)
SELECT session_id, username, nas_ip, framed_ip, start_time, last_update, stop_time,
       input_octets, output_octets, input_packets, output_packets, session_time,
       terminate_cause, is_active, created_at, updated_at,
       CASE WHEN NOT is_active THEN
           LEAST(CASE WHEN stop_time BETWEEN 0 AND 253402300799 THEN to_timestamp(stop_time)
                      ELSE updated_at AT TIME ZONE 'UTC' END, now())
       END
  FROM ONLY :"old_schema".radius_sessions
 ORDER BY start_time;

INSERT INTO :"acct_schema".radius_accounting_events (
    id, timestamp, event_type, session_id, username, nas_ip, framed_ip,
    session_time, input_octets, output_octets, input_packets, output_packets,
    terminate_cause, created_at)
SELECT id, timestamp, event_type, session_id, username, nas_ip, framed_ip,
       session_time, input_octets, output_octets, input_packets, output_packets,
       terminate_cause, created_at
  FROM ONLY :"old_schema".radius_accounting_events;

-- Prove the copy: the same number of rows, and no row on one side only.
DO $$
DECLARE
    v_new text := current_setting('usg_radius.new_schema');
    v_old text := current_setting('usg_radius.old_schema');
    v_table text;
    v_columns text;
    v_old_rows bigint;
    v_new_rows bigint;
    v_different bigint;
    v_max bigint;
BEGIN
    FOREACH v_table IN ARRAY ARRAY['radius_sessions', 'radius_accounting_events'] LOOP
        SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) INTO v_columns
          FROM pg_attribute
         WHERE attrelid = format('%I.%I', v_old, v_table)::regclass
           AND attnum > 0 AND NOT attisdropped;
        EXECUTE format('SELECT count(*) FROM ONLY %I.%I', v_old, v_table) INTO v_old_rows;
        EXECUTE format('SELECT count(*) FROM ONLY %I.%I', v_new, v_table) INTO v_new_rows;
        EXECUTE format(
            'SELECT count(*) FROM ('
            '(SELECT %1$s FROM ONLY %2$I.%4$I EXCEPT ALL SELECT %1$s FROM ONLY %3$I.%4$I)'
            ' UNION ALL '
            '(SELECT %1$s FROM ONLY %3$I.%4$I EXCEPT ALL SELECT %1$s FROM ONLY %2$I.%4$I)'
            ') AS d', v_columns, v_old, v_new, v_table) INTO v_different;
        IF v_old_rows <> v_new_rows OR v_different <> 0 THEN
            RAISE EXCEPTION 'the copy of % differs: % rows, % copied, % different',
                v_table, v_old_rows, v_new_rows, v_different;
        END IF;
        RAISE NOTICE '%: % rows copied, content identical', v_table, v_new_rows;
    END LOOP;

    -- One active row per NAS and session id is all the new index allows. The
    -- old primary key guaranteed it; without that key an operator has to
    -- decide which row is the session.
    EXECUTE format(
        'SELECT count(*) FROM (SELECT 1 FROM %I.radius_sessions WHERE is_active '
        'GROUP BY nas_ip, session_id HAVING count(*) > 1) AS d', v_new) INTO v_different;
    IF v_different <> 0 THEN
        RAISE EXCEPTION '% sessions have more than one active row in radius_sessions', v_different
            USING HINT = 'the old primary key on session_id is missing: for each session keep '
                'one row active and set is_active = false on the others, then run this file again';
    END IF;

    EXECUTE format('SELECT max(id) FROM %I.radius_accounting_events', v_new) INTO v_max;
    IF v_max > 4611686018427387904 THEN
        RAISE EXCEPTION 'the highest id in radius_accounting_events leaves no room for new events'
            USING HINT = 'the server cannot have assigned it: review that row';
    END IF;
    PERFORM setval(pg_get_serial_sequence(format('%I.radius_accounting_events', v_new), 'id'),
                   GREATEST(v_max, 1), COALESCE(v_max >= 1, false));
END
$$;

SET LOCAL ROLE :"owner_role";
SET LOCAL search_path = :"acct_schema";
\ir 0002_append_only.sql
\ir 0003_nas_identity.sql
RESET ROLE;
\ir grants.sql
SET LOCAL search_path = pg_catalog, pg_temp;

-- The old role must not change the original rows any more. Only the schema
-- changes hands, not what is in it: a function or view given to a superuser
-- would run the old role's code with a superuser's privileges.
ALTER SCHEMA :"old_schema" OWNER TO CURRENT_USER;
DO $$
DECLARE
    v_old text := current_setting('usg_radius.old_schema');
    v_acl record;
BEGIN
    FOR v_acl IN
        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                    ELSE quote_ident(pg_get_userbyid(a.grantee)) END AS grantee,
               string_agg(DISTINCT a.privilege_type, ', ') AS privileges
          FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
         WHERE n.nspname = v_old AND a.grantee <> n.nspowner
         GROUP BY a.grantee
    LOOP
        EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %s CASCADE', v_old, v_acl.grantee);
        RAISE NOTICE 'revoked on the old schema: % from %', v_acl.privileges, v_acl.grantee;
    END LOOP;
    IF EXISTS (SELECT 1 FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
                WHERE n.nspname = v_old AND a.grantee <> n.nspowner) THEN
        RAISE EXCEPTION 'another role still has access to the old schema';
    END IF;
END
$$;
COMMIT;

\echo 'Upgrade committed. The old tables are in schema' :old_schema
\echo 'The rows were compared before the commit. The old role can no longer reach that schema,'
\echo 'but it still owns the tables and they can be deleted with it, so a later dump is no proof.'
\echo 'Next, before starting the server (it refuses to start until this is done):'
\echo '  1. pg_dump -Fc -n' :old_schema '-f' :old_schema'.dump <database>'
\echo '     with server and pg_dump at their current minor releases (CVE-2024-7348)'
\echo '  2. In psql -X: BEGIN; SET LOCAL search_path = pg_catalog, pg_temp;'
\echo '     DROP SCHEMA' :old_schema 'CASCADE;'
\echo '     Read the list of dropped objects, then COMMIT; or ROLLBACK;'
\echo 'Never query the old tables as a superuser, whatever their schema is called, nor restore'
\echo 'the dump as one into this cluster.'
\echo 'To go back before the drop, follow the header of this file; after the drop,'
\echo 'docs/docs/backends/POSTGRES_INTEGRATION.md. Disable the retention job first.'
