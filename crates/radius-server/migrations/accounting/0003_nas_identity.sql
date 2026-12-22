-- usg-radius PostgreSQL accounting, migration 3: NAS identity and event time
-- (RFC 2866 5.1, 5.2 and 5.13).
--
-- Run after 0002 as the owner role, in one transaction (psql -1), with
-- search_path set to the accounting schema; then run grants.sql, which has
-- grants for the new columns. Idempotent. To upgrade a database that already
-- has 0001 and 0002, stop the servers first: one that expects version 2 can
-- store no Start after this file (header of grants.sql).
--
-- 0002 replaces the guard function with its own version, so run this file
-- again whenever 0002 is run again. The server refuses to start without it.
--
-- New columns, all without a default, so existing rows are not rewritten:
--   nas_id           the NAS named in the packet: ip:<NAS-IP-Address>,
--                    ipv6:<NAS-IPv6-Address>, id:<NAS-Identifier> or
--                    idhex:<NAS-Identifier in hexadecimal>. In
--                    radius_sessions '' when the packet named none and NULL
--                    in rows from before this migration, which the server
--                    still matches by source address alone. In
--                    radius_accounting_events NULL in both cases.
--   event_time       when the event happened: timestamp (the arrival) minus
--                    Acct-Delay-Time. NULL in rows from before.
--   acct_delay_time  Acct-Delay-Time as sent (32 bits unsigned).

DO $$
BEGIN
    IF pg_catalog.to_regclass(pg_catalog.format('%I.radius_accounting_settings',
                                                pg_catalog.current_schema())) IS NULL THEN
        RAISE EXCEPTION 'radius_accounting_settings is not in the current schema: '
            'run 0002_append_only.sql first and set search_path to the accounting schema';
    END IF;
END
$$;

ALTER TABLE radius_sessions ADD COLUMN IF NOT EXISTS nas_id TEXT;
ALTER TABLE radius_accounting_events
    ADD COLUMN IF NOT EXISTS nas_id TEXT,
    ADD COLUMN IF NOT EXISTS event_time BIGINT,
    ADD COLUMN IF NOT EXISTS acct_delay_time BIGINT;

-- One active session per source address, NAS and Acct-Session-Id. NULLS NOT
-- DISTINCT keeps the rows from before unique as they were. The name stays the
-- same, so that 0002 does not add its narrower index again.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_index i
         WHERE i.indexrelid = pg_catalog.to_regclass(pg_catalog.format(
                   '%I.radius_sessions_active_nas_session', pg_catalog.current_schema()))
           AND i.indnkeyatts = 3) THEN
        DROP INDEX IF EXISTS radius_sessions_active_nas_session;
        CREATE UNIQUE INDEX radius_sessions_active_nas_session
            ON radius_sessions (nas_ip, nas_id, session_id) NULLS NOT DISTINCT WHERE is_active;
    END IF;
END
$$;

-- As in 0002, and nas_id is fixed once inserted, like the rest of the key.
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
           OR NEW.nas_ip IS DISTINCT FROM OLD.nas_ip
           OR NEW.nas_id IS DISTINCT FROM OLD.nas_id THEN
            RAISE EXCEPTION USING
                ERRCODE = 'insufficient_privilege',
                MESSAGE = 'radius_sessions: id, session_id, nas_ip and nas_id cannot be changed';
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

UPDATE radius_accounting_settings SET schema_version = GREATEST(schema_version, 3);
