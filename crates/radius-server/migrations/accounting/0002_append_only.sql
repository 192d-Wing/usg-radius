-- usg-radius PostgreSQL accounting, migration 2: append-only records
-- (NIST SP 800-53 AU-9) and in-database retention (AU-11).
--
-- Run after 0001 as the owner role, in one transaction (psql -1), with
-- search_path set to the accounting schema; then run grants.sql. Idempotent.
-- Needs PostgreSQL 15 or later.

-- Stop, before changing anything, if the tables are missing, have the layout
-- of an older server, or carry something these files did not create. Such an
-- object can erase, rewrite or refuse records whatever the grants say:
--   a trigger, rule, policy or called function runs with the owner's
--   privileges when the owner runs the purge; so does a child table's trigger;
--   a DELETE on a parent table, or on a table referenced with ON DELETE
--   CASCADE, needs no privilege on the record table;
--   a foreign key pointing here makes the purge fail;
--   another unique index or a CHECK constraint makes ingest refuse a record,
--   on every resend, and a CHECK can run code through built-in functions.
-- The server repeats this at every start (accounting/pg_schema.rs).
--
-- The search runs with search_path = pg_catalog, so that no function or
-- operator in the accounting schema can take the place of a built-in one: it
-- runs with the owner's privileges.
DO $$
DECLARE
    v_schema text := pg_catalog.current_schema();
    v_path text := pg_catalog.current_setting('search_path');
    v_sessions oid;
    v_events oid;
    v_found text;
BEGIN
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);
    v_sessions := to_regclass(format('%I.radius_sessions', v_schema));
    v_events := to_regclass(format('%I.radius_accounting_events', v_schema));
    IF v_sessions IS NULL OR v_events IS NULL THEN
        RAISE EXCEPTION 'radius_sessions or radius_accounting_events is not in the current schema: '
            'run 0001_accounting_tables.sql and set search_path to the accounting schema';
    END IF;
    IF (SELECT count(*) FROM pg_attribute
         WHERE attrelid = v_sessions AND attname IN ('id', 'closed_at') AND NOT attisdropped) < 2 THEN
        RAISE EXCEPTION 'radius_sessions was created by an older server'
            USING HINT = 'use upgrade_single_role.sql: its tables are copied, not converted';
    END IF;
    SELECT string_agg(f.what, ', ') INTO v_found
      FROM (
        SELECT format('trigger %I on %s', t.tgname, t.tgrelid::regclass)
          FROM pg_trigger t
         WHERE t.tgrelid IN (v_sessions, v_events) AND NOT t.tgisinternal
           AND NOT (t.tgrelid = v_sessions AND t.tgname = 'radius_sessions_append_only')
        UNION ALL
        SELECT format('rule %I on %s', w.rulename, w.ev_class::regclass)
          FROM pg_rewrite w WHERE w.ev_class IN (v_sessions, v_events)
        UNION ALL
        SELECT format('policy %I on %s', p.polname, p.polrelid::regclass)
          FROM pg_policy p WHERE p.polrelid IN (v_sessions, v_events)
        UNION ALL
        SELECT format('foreign key %I on %s to %s', c.conname, c.conrelid::regclass,
                      c.confrelid::regclass)
          FROM pg_constraint c
         WHERE c.contype = 'f'
           AND (c.conrelid IN (v_sessions, v_events) OR c.confrelid IN (v_sessions, v_events))
        UNION ALL
        SELECT format('CHECK constraint %I on %s', c.conname, c.conrelid::regclass)
          FROM pg_constraint c WHERE c.contype = 'c' AND c.conrelid IN (v_sessions, v_events)
        UNION ALL
        SELECT format('unique index %s', i.indexrelid::regclass)
          FROM pg_index i
         WHERE i.indrelid IN (v_sessions, v_events) AND (i.indisunique OR i.indisexclusion)
           AND NOT (i.indisprimary AND i.indnatts = 1
                    -- By number: quote_all_identifiers changes the text.
                    AND EXISTS (SELECT 1 FROM pg_attribute a
                                 WHERE a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                                   AND a.attname = 'id'))
           AND i.indexrelid IS DISTINCT FROM
               to_regclass(format('%I.radius_sessions_active_nas_session', v_schema))
        UNION ALL
        SELECT format('parent table %s of %s', i.inhparent::regclass, i.inhrelid::regclass)
          FROM pg_inherits i WHERE i.inhrelid IN (v_sessions, v_events)
        UNION ALL
        SELECT format('child table %s of %s', i.inhrelid::regclass, i.inhparent::regclass)
          FROM pg_inherits i WHERE i.inhparent IN (v_sessions, v_events)
        UNION ALL
        -- Built-in objects are pinned and have no pg_depend row.
        SELECT format('use of %s', pg_describe_object(d.refclassid, d.refobjid, 0))
          FROM pg_depend d
         WHERE d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass, 'pg_type'::regclass)
           AND (d.classid, d.objid) IN (
                SELECT 'pg_class'::regclass::oid, c.oid
                  FROM pg_class c WHERE c.oid IN (v_sessions, v_events)
                UNION ALL
                SELECT 'pg_class'::regclass, x.indexrelid
                  FROM pg_index x WHERE x.indrelid IN (v_sessions, v_events)
                UNION ALL
                SELECT 'pg_constraint'::regclass, c.oid
                  FROM pg_constraint c WHERE c.conrelid IN (v_sessions, v_events)
                UNION ALL
                SELECT 'pg_attrdef'::regclass, a.oid
                  FROM pg_attrdef a WHERE a.adrelid IN (v_sessions, v_events)
                UNION ALL
                SELECT 'pg_statistic_ext'::regclass, e.oid
                  FROM pg_statistic_ext e WHERE e.stxrelid IN (v_sessions, v_events))
      ) AS f(what);
    IF v_found IS NOT NULL THEN
        RAISE EXCEPTION 'the accounting tables carry objects these migrations did not create: %',
            v_found
            USING HINT = 'review and drop them, then run this file again';
    END IF;
    PERFORM set_config('search_path', v_path, true);
END
$$;

-- Acct-Session-Id is unique per NAS only, so two NASes may use one id at the
-- same time.
CREATE UNIQUE INDEX IF NOT EXISTS radius_sessions_active_nas_session
    ON radius_sessions (nas_ip, session_id) WHERE is_active;
CREATE INDEX IF NOT EXISTS idx_sessions_session_id ON radius_sessions (session_id);
CREATE INDEX IF NOT EXISTS idx_sessions_closed_at
    ON radius_sessions (closed_at) WHERE NOT is_active;

-- Owner-only settings. retention_days NULL keeps records forever.
CREATE TABLE IF NOT EXISTS radius_accounting_settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    schema_version INTEGER NOT NULL,
    retention_days INTEGER
        CHECK (retention_days IS NULL OR retention_days BETWEEN 1 AND 36500)
);

INSERT INTO radius_accounting_settings AS s (singleton, schema_version)
VALUES (true, 2)
ON CONFLICT (singleton) DO UPDATE
    SET schema_version = GREATEST(s.schema_version, 2);

-- A closed session record cannot be changed by anyone through SQL UPDATE, and
-- the bookkeeping times come from the database clock, not from the writer.
-- clock_timestamp(), not now(): a writer holding a transaction open could
-- otherwise backdate closed_at and have the record purged early. timezone is
-- pinned because created_at and updated_at have no time zone: the writer's
-- own setting would shift them by up to 7 days.
CREATE OR REPLACE FUNCTION radius_sessions_append_only()
    RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    SET timezone = 'UTC'
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NOT OLD.is_active THEN
            RAISE EXCEPTION USING
                ERRCODE = 'insufficient_privilege',
                MESSAGE = 'radius_sessions: a closed session record is append-only';
        END IF;
        IF NEW.id IS DISTINCT FROM OLD.id
           OR NEW.session_id IS DISTINCT FROM OLD.session_id
           OR NEW.nas_ip IS DISTINCT FROM OLD.nas_ip THEN
            RAISE EXCEPTION USING
                ERRCODE = 'insufficient_privilege',
                MESSAGE = 'radius_sessions: id, session_id and nas_ip cannot be changed';
        END IF;
        NEW.created_at := OLD.created_at;
    ELSE
        NEW.created_at := clock_timestamp();
    END IF;
    NEW.updated_at := clock_timestamp();
    NEW.closed_at := CASE WHEN NEW.is_active THEN NULL ELSE clock_timestamp() END;
    RETURN NEW;
END
$$;

CREATE OR REPLACE TRIGGER radius_sessions_append_only
    BEFORE INSERT OR UPDATE ON radius_sessions
    FOR EACH ROW EXECUTE FUNCTION radius_sessions_append_only();

-- ALWAYS: session_replication_role = replica does not skip it.
ALTER TABLE radius_sessions ENABLE ALWAYS TRIGGER radius_sessions_append_only;

-- Retention. The caller chooses neither the period (owner-set) nor the clock:
-- subtracting days from now() is calendar arithmetic in the session's
-- TimeZone, which can move the cutoff by up to 14 days, so it is pinned.
CREATE OR REPLACE FUNCTION radius_accounting_purge()
    RETURNS TABLE (sessions_deleted bigint, events_deleted bigint)
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    SET timezone = 'UTC'
AS $$
DECLARE
    v_days integer;
BEGIN
    sessions_deleted := 0;
    events_deleted := 0;
    SELECT s.retention_days INTO v_days FROM radius_accounting_settings s;
    IF v_days IS NOT NULL THEN
        DELETE FROM radius_sessions r
         WHERE NOT r.is_active
           AND r.closed_at < now() - make_interval(days => v_days);
        GET DIAGNOSTICS sessions_deleted = ROW_COUNT;
        DELETE FROM radius_accounting_events e
         WHERE e.timestamp < extract(epoch FROM now())::bigint - v_days::bigint * 86400;
        GET DIAGNOSTICS events_deleted = ROW_COUNT;
    END IF;
    RETURN NEXT;
END
$$;

-- Pin the SECURITY DEFINER search_path to the schema this file ran in, so a
-- caller cannot substitute its own tables or functions.
DO $$
BEGIN
    EXECUTE pg_catalog.format(
        'ALTER FUNCTION radius_accounting_purge() SET search_path = pg_catalog, %I, pg_temp',
        current_schema()::text);
END
$$;

REVOKE ALL ON FUNCTION radius_accounting_purge() FROM PUBLIC;
REVOKE ALL ON FUNCTION radius_sessions_append_only() FROM PUBLIC;
REVOKE ALL ON TABLE radius_sessions, radius_accounting_events, radius_accounting_settings
    FROM PUBLIC;
