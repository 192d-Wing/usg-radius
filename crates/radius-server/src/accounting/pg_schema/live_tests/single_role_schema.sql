-- What the server of PR #119 (4d68000) created at startup, as its own role: the
-- layout upgrade_single_role.sql starts from. Copied from accounting/postgres.rs
-- of that commit.
CREATE TABLE IF NOT EXISTS radius_sessions (
    session_id VARCHAR(255) PRIMARY KEY,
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
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_username ON radius_sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_nas_ip ON radius_sessions(nas_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_is_active ON radius_sessions(is_active);
CREATE INDEX IF NOT EXISTS idx_sessions_start_time ON radius_sessions(start_time);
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
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_events_session_id ON radius_accounting_events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_username ON radius_accounting_events(username);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON radius_accounting_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON radius_accounting_events(event_type);
