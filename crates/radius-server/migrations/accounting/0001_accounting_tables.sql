-- usg-radius PostgreSQL accounting, migration 1: the two accounting tables.
--
-- Run as the owner role (radius_acct_owner), never as the server's role, with
-- search_path set to the accounting schema. The role setup and run order are
-- in grants.sql. Idempotent; a no-op on a database that already has them.
-- Tables that an older server created itself have another layout, which 0002
-- refuses: use upgrade_single_role.sql.

-- One session may have several closed rows (the closed record is kept when its
-- Acct-Session-Id is used again, NIST SP 800-53 AU-9) and at most one active
-- row, so the key is a surrogate. closed_at starts the retention period.

CREATE TABLE IF NOT EXISTS radius_sessions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id VARCHAR(255) NOT NULL,
    username VARCHAR(255) NOT NULL,
    nas_ip INET NOT NULL,
    framed_ip INET,
    start_time BIGINT NOT NULL,
    last_update BIGINT NOT NULL,
    stop_time BIGINT,
    input_octets BIGINT NOT NULL DEFAULT 0,
    output_octets BIGINT NOT NULL DEFAULT 0,
    input_packets BIGINT NOT NULL DEFAULT 0,
    output_packets BIGINT NOT NULL DEFAULT 0,
    session_time INTEGER NOT NULL DEFAULT 0,
    terminate_cause INTEGER,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    closed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_sessions_username ON radius_sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_nas_ip ON radius_sessions(nas_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_is_active ON radius_sessions(is_active);
CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON radius_sessions(start_time);

-- One row per accounting event: the audit trail. created_at has no time zone
-- and the writer can set its session's TimeZone, so now() alone would let it
-- shift the time by days; clock_timestamp(), because now() stays at the start
-- of a transaction the writer may hold open.
CREATE TABLE IF NOT EXISTS radius_accounting_events (
    id BIGSERIAL PRIMARY KEY,
    timestamp BIGINT NOT NULL,
    event_type VARCHAR(50) NOT NULL,
    session_id VARCHAR(255),
    username VARCHAR(255),
    nas_ip INET NOT NULL,
    framed_ip INET,
    session_time INTEGER,
    input_octets BIGINT,
    output_octets BIGINT,
    input_packets BIGINT,
    output_packets BIGINT,
    terminate_cause INTEGER,
    created_at TIMESTAMP NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC')
);

CREATE INDEX IF NOT EXISTS idx_events_session_id ON radius_accounting_events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_username ON radius_accounting_events(username);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON radius_accounting_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON radius_accounting_events(event_type);
