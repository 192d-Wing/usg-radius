//! PostgreSQL accounting handler
//!
//! This module provides a PostgreSQL-based implementation of the AccountingHandler trait
//! that stores accounting records and active sessions in a PostgreSQL database.

use super::attrs::AcctFields;
use super::origin::{EventTime, NasKey};
use super::pg_schema::{self, RoleFacts, StoreCheck, StoreCheckError};
use super::{AccountingHandler, AccountingResult, Session};
use crate::ldap_auth::LogEscaped;
use crate::pg_transport::{self, AccountingDatabaseConfig, PgConnectError, PgTransportPool};
use radius_proto::{AccountingError, Packet};
use sqlx::postgres::PgRow;
use sqlx::{Acquire, PgConnection, PgPool, Postgres, Row, Transaction};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

/// Key of the transaction-scoped advisory lock `migrate` takes, so
/// concurrent runs serialize their DDL instead of racing on `pg_type` unique
/// violations. ASCII "usg_acct".
const MIGRATE_LOCK_KEY: i64 = 0x7573_675f_6163_6374;

// `nas_ip` / `framed_ip` are INET columns. Text is bound and cast with
// `$n::inet` (there is no implicit text -> inet assignment for a bind
// parameter typed text), and read back as text with `host(...)`.

// The guard trigger refuses any UPDATE of a closed session row, which would
// fail the transaction and leave the NAS unanswered. Every session statement
// therefore addresses active rows only.

// A session is one Acct-Session-Id on one NAS: two NASes may use the same id at
// the same time, and must not close or overwrite each other's record. The NAS
// is the authenticated source address (`nas_ip`) and, within it, the NAS the
// packet names (`nas_id`, '' for none; see `origin::NasKey`). `nas_id IS NULL`
// marks a row from before migration 3, which is matched by source address
// alone, as it was when it was written.
// `id`, `created_at`, `updated_at` and `closed_at` are set by the database; the
// server's role has no privilege to write them (grants.sql).
//
// `start_time` and `stop_time` are event times (arrival minus
// Acct-Delay-Time, RFC 2866 §5.2); `last_update` is the last arrival.

/// Start: insert, or refresh this NAS's active session with this id, unless
/// that one started later (a delayed Start of an earlier session). A closed
/// record with the same id is kept and a new row is added (NIST SP 800-53
/// AU-9). An active row from before migration 3 is refreshed in place of an
/// insert, so that its session does not get a second row.
const SQL_START_SESSION: &str = r#"
    WITH earlier AS (
        UPDATE radius_sessions
        SET
            username = $2,
            framed_ip = $4::inet,
            start_time = GREATEST(start_time, $5),
            last_update = $6
        WHERE session_id = $1 AND nas_ip = $3::inet AND nas_id IS NULL AND is_active = true
        RETURNING 1
    )
    INSERT INTO radius_sessions (
        session_id, username, nas_ip, nas_id, framed_ip,
        start_time, last_update, is_active
    )
    SELECT $1, $2, $3::inet, $7, $4::inet, $5, $6, true
    WHERE NOT EXISTS (SELECT 1 FROM earlier)
    ON CONFLICT (nas_ip, nas_id, session_id) WHERE is_active DO UPDATE SET
        username = EXCLUDED.username,
        framed_ip = EXCLUDED.framed_ip,
        start_time = EXCLUDED.start_time,
        last_update = EXCLUDED.last_update
    WHERE radius_sessions.start_time <= EXCLUDED.start_time
"#;

/// Whether a closed session of this NAS with this id ended at or after `$4`:
/// a delayed Start then belongs to it.
const SQL_CLOSED_SINCE: &str = r#"
    SELECT EXISTS (
        SELECT 1 FROM radius_sessions
        WHERE session_id = $1 AND nas_ip = $2::inet AND (nas_id = $3 OR nas_id IS NULL)
            AND is_active = false AND stop_time >= $4
    )
"#;

/// Stop: close the active session whose Start carried the same Acct-Session-Id
/// (RFC 2866 §5.5) from the same NAS, with its final counters. A repeated Stop
/// matches no row; its event is still recorded.
const SQL_STOP_SESSION: &str = r#"
    UPDATE radius_sessions
    SET
        is_active = false,
        stop_time = GREATEST($1, start_time),
        last_update = $11,
        session_time = COALESCE($2, session_time),
        input_octets = COALESCE($3, input_octets),
        output_octets = COALESCE($4, output_octets),
        input_packets = COALESCE($5, input_packets),
        output_packets = COALESCE($6, output_packets),
        terminate_cause = $7,
        framed_ip = COALESCE($9::inet, framed_ip)
    WHERE session_id = $8 AND nas_ip = $10::inet AND (nas_id = $12 OR nas_id IS NULL)
        AND is_active = true
"#;

/// Interim-Update: refresh an active session's counters.
const SQL_INTERIM_SESSION: &str = r#"
    UPDATE radius_sessions
    SET
        last_update = $1,
        session_time = COALESCE($2, session_time),
        input_octets = COALESCE($3, input_octets),
        output_octets = COALESCE($4, output_octets),
        input_packets = COALESCE($5, input_packets),
        output_packets = COALESCE($6, output_packets),
        framed_ip = COALESCE($8::inet, framed_ip)
    WHERE session_id = $7 AND nas_ip = $9::inet AND (nas_id = $10 OR nas_id IS NULL)
        AND is_active = true
"#;

/// Accounting-On and Accounting-Off (RFC 2866 §5.1): close the active sessions
/// of the NAS that started at or before `$5`, at the time of the event.
const SQL_NAS_RESTART: &str = r#"
    UPDATE radius_sessions
    SET
        is_active = false,
        stop_time = GREATEST($1, start_time),
        last_update = $2
    WHERE nas_ip = $3::inet AND (nas_id = $4 OR nas_id IS NULL)
        AND is_active = true AND start_time <= $5
"#;

/// One row per accounting event (the audit trail).
const SQL_INSERT_EVENT: &str = r#"
    INSERT INTO radius_accounting_events (
        timestamp, event_type, session_id, username, nas_ip,
        framed_ip, session_time, input_octets, output_octets,
        input_packets, output_packets, terminate_cause,
        nas_id, event_time, acct_delay_time
    ) VALUES ($1, $2, $3, $4, $5::inet, $6::inet, $7, $8, $9, $10, $11, $12, $13, $14, $15)
"#;

const SQL_ACTIVE_SESSIONS: &str = r#"
    SELECT
        session_id, username, host(nas_ip) AS nas_ip, nas_id, host(framed_ip) AS framed_ip,
        start_time, last_update, input_octets, output_octets,
        input_packets, output_packets, session_time, terminate_cause
    FROM radius_sessions
    WHERE is_active = true
    ORDER BY start_time DESC
"#;

/// The active session with this id, else the most recent closed one. The
/// lookup has no NAS: when several NASes use the id, the latest started of the
/// active sessions is returned.
const SQL_GET_SESSION: &str = r#"
    SELECT
        session_id, username, host(nas_ip) AS nas_ip, nas_id, host(framed_ip) AS framed_ip,
        start_time, last_update, input_octets, output_octets,
        input_packets, output_packets, session_time, terminate_cause
    FROM radius_sessions
    WHERE session_id = $1
    ORDER BY is_active DESC, start_time DESC, id DESC
    LIMIT 1
"#;

const SQL_NAS_USAGE: &str = r#"
    SELECT
        COALESCE(SUM(input_octets), 0)::bigint as total_input,
        COALESCE(SUM(output_octets), 0)::bigint as total_output,
        COALESCE(SUM(session_time), 0)::bigint as total_time,
        COUNT(*) as session_count
    FROM radius_sessions
    WHERE nas_ip = $1::inet
        AND start_time >= $2
        AND start_time <= $3
"#;

const SQL_ACTIVE_BY_NAS: &str = r#"
    SELECT
        host(nas_ip) AS nas_ip,
        COUNT(*) as session_count
    FROM radius_sessions
    WHERE is_active = true
    GROUP BY radius_sessions.nas_ip
    ORDER BY session_count DESC
"#;

const SQL_EXPORT_SESSIONS_ACTIVE: &str = r#"
    SELECT
        session_id, username, host(nas_ip) AS nas_ip, host(framed_ip) AS framed_ip,
        start_time, stop_time, session_time,
        input_octets, output_octets, is_active
    FROM radius_sessions
    WHERE start_time >= $1
        AND start_time <= $2
        AND is_active = true
    ORDER BY start_time DESC
"#;

const SQL_EXPORT_SESSIONS_ALL: &str = r#"
    SELECT
        session_id, username, host(nas_ip) AS nas_ip, host(framed_ip) AS framed_ip,
        start_time, stop_time, session_time,
        input_octets, output_octets, is_active
    FROM radius_sessions
    WHERE start_time >= $1
        AND start_time <= $2
    ORDER BY start_time DESC
"#;

/// Map a database failure at `stage` to a store error. The caller logs it
/// escaped; it carries no record content beyond what PostgreSQL reports.
fn store_error(stage: &'static str, e: sqlx::Error) -> AccountingError {
    AccountingError::InvalidAttributeValue {
        attribute: stage,
        reason: e.to_string(),
    }
}

/// A 32-bit RADIUS counter as PostgreSQL `INTEGER`, refused (never wrapped)
/// when it does not fit.
fn pg_i32(name: &'static str, value: u32) -> Result<i32, AccountingError> {
    i32::try_from(value).map_err(|_| AccountingError::InvalidAttributeValue {
        attribute: name,
        reason: "out of range for the database column".to_string(),
    })
}

/// A 64-bit counter as PostgreSQL `BIGINT`, refused (never wrapped) when it
/// does not fit.
fn pg_i64(name: &'static str, value: u64) -> Result<i64, AccountingError> {
    i64::try_from(value).map_err(|_| AccountingError::InvalidAttributeValue {
        attribute: name,
        reason: "out of range for the database column".to_string(),
    })
}

fn opt_i32(name: &'static str, value: Option<u32>) -> Result<Option<i32>, AccountingError> {
    value.map(|v| pg_i32(name, v)).transpose()
}

fn opt_i64(name: &'static str, value: Option<u64>) -> Result<Option<i64>, AccountingError> {
    value.map(|v| pg_i64(name, v)).transpose()
}

/// A Unix time as PostgreSQL `BIGINT`.
fn pg_time(seconds: u64) -> i64 {
    i64::try_from(seconds).unwrap_or(i64::MAX)
}

/// RFC 2866 §2: the commit of an accounting event waits for its WAL flush,
/// whatever the role, database or server default is.
const SQL_SYNCHRONOUS_COMMIT: &str = "SET LOCAL synchronous_commit TO on";

/// Upper bound on each statement of an accounting transaction, so a stalled
/// store fails the record (no response, NAS retransmits) instead of holding
/// the NAS's in-flight slots indefinitely.
const SQL_STATEMENT_TIMEOUT: &str = "SET LOCAL statement_timeout = '5s'";

/// How a U+0000 in a text value is stored: the six characters `\u0000`,
/// the same text the file store writes for it (JSON escaping).
const PG_NUL_ESCAPE: &str = "\\u0000";

/// A NAS-supplied string as PostgreSQL `text` can hold it. Acct-Session-Id
/// SHOULD be UTF-8 (RFC 2866 §5.5) and User-Name may be (RFC 2865 §5.1). The
/// server accepts U+0000 in valid UTF-8, but PostgreSQL rejects it in `text`
/// (SQLSTATE 22021): every insert, and every retransmission, would fail and
/// the record would never be answered. Replacing it makes the record
/// storable and deterministic (the Start, Interim-Update and Stop of one
/// session map to the same row). A value that already contains the literal
/// text `\u0000` stores the same way; the event row keeps the NAS and time.
fn pg_text(value: &str) -> String {
    if value.contains('\0') {
        value.replace('\0', PG_NUL_ESCAPE)
    } else {
        value.to_string()
    }
}

/// One accounting event, converted losslessly to column types (text values
/// through [`pg_text`]).
struct EventRow {
    time: EventTime,
    event_type: &'static str,
    session_id: Option<String>,
    username: Option<String>,
    nas_ip: String,
    /// `''` when the packet names no NAS.
    nas_id: String,
    framed_ip: Option<String>,
    session_time: Option<i32>,
    input_octets: Option<i64>,
    output_octets: Option<i64>,
    input_packets: Option<i64>,
    output_packets: Option<i64>,
    terminate_cause: Option<i32>,
}

impl EventRow {
    /// Parse `packet` strictly. As it is, a NAS event (On / Off).
    fn new(
        event_type: &'static str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Result<Self, AccountingError> {
        let fields = AcctFields::from_packet(packet)?;
        Ok(EventRow {
            time: EventTime::now(packet),
            event_type,
            session_id: None,
            username: None,
            nas_ip: nas_ip.to_string(),
            nas_id: NasKey::from_packet(nas_ip, packet).nas_id,
            framed_ip: fields.framed_ip.map(|ip| ip.to_string()),
            session_time: opt_i32("Acct-Session-Time", fields.session_time)?,
            input_octets: opt_i64("Acct-Input-Octets", fields.input_octets)?,
            output_octets: opt_i64("Acct-Output-Octets", fields.output_octets)?,
            input_packets: opt_i64("Acct-Input-Packets", fields.input_packets)?,
            output_packets: opt_i64("Acct-Output-Packets", fields.output_packets)?,
            terminate_cause: opt_i32("Acct-Terminate-Cause", fields.terminate_cause)?,
        })
    }

    /// A session event.
    fn session(
        event_type: &'static str,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Result<Self, AccountingError> {
        let mut row = Self::new(event_type, nas_ip, packet)?;
        row.session_id = Some(pg_text(session_id));
        row.username = Some(pg_text(username));
        Ok(row)
    }
}

/// Insert the event row on the event's transaction.
async fn log_event(conn: &mut PgConnection, event: &EventRow) -> Result<(), AccountingError> {
    sqlx::query(SQL_INSERT_EVENT)
        .bind(pg_time(event.time.arrival))
        .bind(event.event_type)
        .bind(event.session_id.as_deref())
        .bind(event.username.as_deref())
        .bind(&event.nas_ip)
        .bind(event.framed_ip.as_deref())
        .bind(event.session_time)
        .bind(event.input_octets)
        .bind(event.output_octets)
        .bind(event.input_packets)
        .bind(event.output_packets)
        .bind(event.terminate_cause)
        .bind((!event.nas_id.is_empty()).then_some(&event.nas_id))
        .bind(pg_time(event.time.event()))
        .bind(event.time.delay.map(i64::from))
        .execute(conn)
        .await
        .map_err(|e| store_error("event_log", e))?;
    Ok(())
}

/// Commit, then report success: only now may the server answer.
async fn commit(tx: Transaction<'_, Postgres>) -> Result<AccountingResult, AccountingError> {
    tx.commit()
        .await
        .map_err(|e| store_error("database_commit", e))?;
    Ok(AccountingResult::Success)
}

/// A `Session` from a row of [`SQL_ACTIVE_SESSIONS`] / [`SQL_GET_SESSION`].
fn session_from_row(row: &PgRow) -> Result<Session, sqlx::Error> {
    let nas_ip: String = row.try_get("nas_ip")?;
    let framed_ip: Option<String> = row.try_get("framed_ip")?;
    let to_u64 = |v: i64| u64::try_from(v).unwrap_or(0);
    Ok(Session {
        session_id: row.try_get("session_id")?,
        username: row.try_get("username")?,
        nas_ip: nas_ip
            .parse()
            .map_err(|e: std::net::AddrParseError| sqlx::Error::Decode(Box::new(e)))?,
        nas_id: row
            .try_get::<Option<String>, _>("nas_id")?
            .filter(|id| !id.is_empty()),
        framed_ip: framed_ip.and_then(|s| s.parse().ok()),
        start_time: to_u64(row.try_get("start_time")?),
        last_update: to_u64(row.try_get("last_update")?),
        input_octets: to_u64(row.try_get("input_octets")?),
        output_octets: to_u64(row.try_get("output_octets")?),
        input_packets: to_u64(row.try_get("input_packets")?),
        output_packets: to_u64(row.try_get("output_packets")?),
        session_time: row
            .try_get::<Option<i32>, _>("session_time")?
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0),
        terminate_cause: row
            .try_get::<Option<i32>, _>("terminate_cause")?
            .and_then(|v| u32::try_from(v).ok()),
    })
}

/// [`session_from_row`], logging (escaped) and skipping a row that does not
/// decode instead of panicking.
fn decode_session(row: &PgRow) -> Option<Session> {
    session_from_row(row)
        .map_err(|e| {
            tracing::warn!(
                error = ?LogEscaped(&e.to_string()),
                "skipping an accounting session row that does not decode"
            );
        })
        .ok()
}

/// PostgreSQL accounting handler
///
/// Stores accounting data in a PostgreSQL database with two main tables:
/// - `radius_sessions`: active and completed sessions; a trigger refuses any
///   change to a completed one
/// - `radius_accounting_events`: every accounting event, insert-only
///
/// The server's role can neither delete nor truncate either table
/// ([`Self::verify_store`]); the schema is in `migrations/accounting/`.
pub struct PostgresAccountingHandler {
    /// Declared before `transport` so this handle drops first.
    pool: PgPool,
    /// The verified transport that owns `pool` when built by [`Self::connect`].
    transport: Option<PgTransportPool>,
}

impl PostgresAccountingHandler {
    /// Create a handler around a caller-supplied pool.
    ///
    /// Transport security is then the caller's responsibility: this crate
    /// enables no sqlx TLS feature. Use [`Self::connect`] for the verified
    /// TLS 1.3 / ML-KEM-1024 transport.
    ///
    /// # Arguments
    /// * `pool` - PostgreSQL connection pool
    pub fn new(pool: PgPool) -> Self {
        PostgresAccountingHandler {
            pool,
            transport: None,
        }
    }

    /// Validate `config` and connect through [`pg_transport::connect_pool`]
    /// (TLS to a server verified against `ca_path`, or the `allow_cleartext`
    /// lab opt-in). One connection is opened here, so TLS, CA, host name and
    /// authentication failures surface at construction. Must be called inside
    /// a Tokio runtime.
    pub async fn connect(config: &AccountingDatabaseConfig) -> Result<Self, PgConnectError> {
        config.validate()?;
        let transport = pg_transport::connect_pool(
            &config.connection,
            config.max_connections,
            std::time::Duration::from_secs(config.acquire_timeout_secs),
        )
        .await?;
        Ok(PostgresAccountingHandler {
            pool: transport.pool().clone(),
            transport: Some(transport),
        })
    }

    /// TLS parameters of the most recent bridged connection (`None` for a
    /// caller-supplied pool or the cleartext path).
    #[cfg(feature = "tls")]
    pub fn last_negotiated(&self) -> Option<pg_transport::Negotiated> {
        self.transport.as_ref().and_then(|t| t.last_negotiated())
    }

    /// Close the pool, then stop the TLS bridge (if any).
    pub async fn close(self) {
        self.pool.close().await;
        if let Some(transport) = self.transport {
            transport.close().await;
        }
    }

    /// Apply the embedded schema migrations (`migrations/accounting/`).
    ///
    /// For tests and tooling: run as the owner role, which can then erase
    /// records. The server binary never calls this; it only checks the schema
    /// with [`Self::verify_store`]. `grants.sql` is not applied.
    ///
    /// Runs in one transaction behind a transaction-scoped advisory lock, so
    /// concurrent runs serialize (PostgreSQL DDL is transactional).
    pub async fn migrate(&self) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATE_LOCK_KEY)
            .execute(&mut *tx)
            .await?;
        // Several statements in one string need the simple-query protocol
        // (`raw_sql`): PostgreSQL refuses multiple commands in a prepared
        // statement, which `query` would use.
        for migration in [
            pg_schema::MIGRATION_TABLES,
            pg_schema::MIGRATION_APPEND_ONLY,
            pg_schema::MIGRATION_NAS_IDENTITY,
        ] {
            sqlx::raw_sql(migration).execute(&mut *tx).await?;
        }
        tx.commit().await
    }

    /// Check that the schema is in place and that the connected role can add
    /// accounting records but not change or erase them (NIST SP 800-53 AU-9).
    /// Read-only.
    ///
    /// # Errors
    /// [`StoreCheckError`] when the schema or a needed grant is missing, the
    /// check cannot run, or the role is over-privileged. With
    /// `allow_privileged_role` only the last is returned as
    /// [`StoreCheck::violations`] instead, for the caller to log.
    pub async fn verify_store(
        &self,
        allow_privileged_role: bool,
    ) -> Result<StoreCheck, StoreCheckError> {
        let row = sqlx::query(pg_schema::SQL_ROLE_FACTS)
            .fetch_one(&self.pool)
            .await?;
        let facts = RoleFacts::from_row(&row)?;
        let version: Option<i32> = if facts.can_read_version() {
            sqlx::query_scalar(pg_schema::SQL_SCHEMA_VERSION)
                .fetch_optional(&self.pool)
                .await?
        } else {
            None
        };
        pg_schema::evaluate(&facts, version, allow_privileged_role)
    }

    /// Start a transaction for one accounting event.
    ///
    /// RFC 2866 §2: the Accounting-Response is sent only after the record
    /// is durable, so the commit must not be acknowledged before it reaches
    /// the WAL on disk. `SET LOCAL synchronous_commit TO on` holds whatever
    /// the role, database or server default is.
    ///
    /// Store latency is bounded too: acquiring a connection by the pool's
    /// `acquire_timeout_secs`, and each statement of the transaction by
    /// [`SQL_STATEMENT_TIMEOUT`] (a lock held by another session, a stalled
    /// primary). A statement that times out is an error, so the record is
    /// not stored, nothing is answered and the NAS retransmits (RFC 2866
    /// §2). A COMMIT cancelled after the WAL flush may still have landed;
    /// the retransmission then records the event again (at-least-once, as
    /// for any commit error).
    // TODO(gap): `statement_timeout` is enforced by the server; a network
    // path that black-holes an established connection is bounded only by
    // TCP keepalive, not by a client-side deadline.
    async fn begin_durable(&self) -> Result<Transaction<'_, Postgres>, AccountingError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| store_error("database_begin", e))?;
        for setting in [SQL_SYNCHRONOUS_COMMIT, SQL_STATEMENT_TIMEOUT] {
            sqlx::query(setting)
                .execute(&mut *tx)
                .await
                .map_err(|e| store_error("database_begin", e))?;
        }
        Ok(tx)
    }

    /// Get total usage for a specific user within a time range
    ///
    /// Returns (total_input_octets, total_output_octets, total_session_time, session_count)
    // `SUM(bigint)` and `AVG(integer)` are NUMERIC in PostgreSQL, which sqlx
    // does not decode as i64 or f64, so the reporting queries cast them. A
    // total outside the i64 range is an `sqlx::Error`.
    pub async fn get_user_usage(
        &self,
        username: &str,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<(i64, i64, i64, i64), sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let row = sqlx::query(
            r#"
            SELECT
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COALESCE(SUM(session_time), 0)::bigint as total_time,
                COUNT(*) as session_count
            FROM radius_sessions
            WHERE username = $1
                AND start_time >= $2
                AND start_time <= $3
            "#,
        )
        .bind(username)
        .bind(start_ts)
        .bind(end_ts)
        .fetch_one(&self.pool)
        .await?;

        Ok((
            row.get("total_input"),
            row.get("total_output"),
            row.get("total_time"),
            row.get("session_count"),
        ))
    }

    /// Get total usage for a specific NAS within a time range
    ///
    /// Returns (total_input_octets, total_output_octets, total_session_time, session_count)
    pub async fn get_nas_usage(
        &self,
        nas_ip: &str,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<(i64, i64, i64, i64), sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let row = sqlx::query(SQL_NAS_USAGE)
            .bind(nas_ip)
            .bind(start_ts)
            .bind(end_ts)
            .fetch_one(&self.pool)
            .await?;

        Ok((
            row.get("total_input"),
            row.get("total_output"),
            row.get("total_time"),
            row.get("session_count"),
        ))
    }

    /// Get top users by bandwidth usage within a time range
    ///
    /// Returns a list of (username, total_input_octets, total_output_octets, total_octets, session_count)
    pub async fn get_top_users_by_bandwidth(
        &self,
        limit: i64,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<Vec<(String, i64, i64, i64, i64)>, sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let rows = sqlx::query(
            r#"
            SELECT
                username,
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COALESCE(SUM(input_octets + output_octets), 0)::bigint as total_octets,
                COUNT(*) as session_count
            FROM radius_sessions
            WHERE start_time >= $1
                AND start_time <= $2
            GROUP BY username
            ORDER BY total_octets DESC
            LIMIT $3
            "#,
        )
        .bind(start_ts)
        .bind(end_ts)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .iter()
            .map(|row| {
                (
                    row.get("username"),
                    row.get("total_input"),
                    row.get("total_output"),
                    row.get("total_octets"),
                    row.get("session_count"),
                )
            })
            .collect())
    }

    /// Get session duration statistics for a user within a time range
    ///
    /// Returns (avg_session_time, min_session_time, max_session_time, total_session_time)
    pub async fn get_user_session_stats(
        &self,
        username: &str,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<(f64, i32, i32, i64), sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let row = sqlx::query(
            r#"
            SELECT
                COALESCE(AVG(session_time), 0)::float8 as avg_time,
                COALESCE(MIN(session_time), 0) as min_time,
                COALESCE(MAX(session_time), 0) as max_time,
                COALESCE(SUM(session_time), 0)::bigint as total_time
            FROM radius_sessions
            WHERE username = $1
                AND start_time >= $2
                AND start_time <= $3
                AND session_time > 0
            "#,
        )
        .bind(username)
        .bind(start_ts)
        .bind(end_ts)
        .fetch_one(&self.pool)
        .await?;

        Ok((
            row.get("avg_time"),
            row.get("min_time"),
            row.get("max_time"),
            row.get("total_time"),
        ))
    }

    /// Get daily usage aggregation for a user
    ///
    /// Returns a list of (date, total_input_octets, total_output_octets, session_count)
    /// Date is in YYYY-MM-DD format
    pub async fn get_daily_usage_by_user(
        &self,
        username: &str,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<Vec<(String, i64, i64, i64)>, sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let rows = sqlx::query(
            r#"
            SELECT
                TO_CHAR(TO_TIMESTAMP(start_time), 'YYYY-MM-DD') as date,
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COUNT(*) as session_count
            FROM radius_sessions
            WHERE username = $1
                AND start_time >= $2
                AND start_time <= $3
            GROUP BY date
            ORDER BY date DESC
            "#,
        )
        .bind(username)
        .bind(start_ts)
        .bind(end_ts)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .iter()
            .map(|row| {
                (
                    row.get("date"),
                    row.get("total_input"),
                    row.get("total_output"),
                    row.get("session_count"),
                )
            })
            .collect())
    }

    /// Get hourly usage aggregation for a specific date
    ///
    /// Returns a list of (hour, total_input_octets, total_output_octets, session_count)
    /// Hour is 0-23
    pub async fn get_hourly_usage(
        &self,
        start_timestamp: i64,
        end_timestamp: i64,
    ) -> Result<Vec<(i32, i64, i64, i64)>, sqlx::Error> {
        let rows = sqlx::query(
            r#"
            SELECT
                EXTRACT(HOUR FROM TO_TIMESTAMP(start_time))::INTEGER as hour,
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COUNT(*) as session_count
            FROM radius_sessions
            WHERE start_time >= $1
                AND start_time <= $2
            GROUP BY hour
            ORDER BY hour
            "#,
        )
        .bind(start_timestamp)
        .bind(end_timestamp)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .iter()
            .map(|row| {
                (
                    row.get("hour"),
                    row.get("total_input"),
                    row.get("total_output"),
                    row.get("session_count"),
                )
            })
            .collect())
    }

    /// Get currently active sessions count
    pub async fn get_active_sessions_count(&self) -> Result<i64, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT COUNT(*) as count
            FROM radius_sessions
            WHERE is_active = true
            "#,
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(row.get("count"))
    }

    /// Get active sessions grouped by NAS
    ///
    /// Returns a list of (nas_ip, session_count)
    pub async fn get_active_sessions_by_nas(&self) -> Result<Vec<(String, i64)>, sqlx::Error> {
        let rows = sqlx::query(SQL_ACTIVE_BY_NAS).fetch_all(&self.pool).await?;

        Ok(rows
            .iter()
            .map(|row| (row.get("nas_ip"), row.get("session_count")))
            .collect())
    }

    /// Export user usage data to CSV format
    ///
    /// Returns CSV string with columns: username, total_input_mb, total_output_mb, total_mb, session_count, avg_session_minutes
    pub async fn export_user_usage_csv(
        &self,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<String, sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let rows = sqlx::query(
            r#"
            SELECT
                username,
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COALESCE(SUM(input_octets + output_octets), 0)::bigint as total_octets,
                COUNT(*) as session_count,
                COALESCE(AVG(session_time), 0)::float8 as avg_session_time
            FROM radius_sessions
            WHERE start_time >= $1
                AND start_time <= $2
            GROUP BY username
            ORDER BY total_octets DESC
            "#,
        )
        .bind(start_ts)
        .bind(end_ts)
        .fetch_all(&self.pool)
        .await?;

        let mut csv = String::from(
            "username,total_input_mb,total_output_mb,total_mb,session_count,avg_session_minutes\n",
        );

        for row in rows {
            let username: String = row.get("username");
            let total_input: i64 = row.get("total_input");
            let total_output: i64 = row.get("total_output");
            let total_octets: i64 = row.get("total_octets");
            let session_count: i64 = row.get("session_count");
            let avg_session_time: f64 = row.get("avg_session_time");

            // Convert bytes to MB (1 MB = 1,048,576 bytes)
            let input_mb = total_input as f64 / 1_048_576.0;
            let output_mb = total_output as f64 / 1_048_576.0;
            let total_mb = total_octets as f64 / 1_048_576.0;
            let avg_minutes = avg_session_time / 60.0;

            csv.push_str(&format!(
                "\"{}\",{:.2},{:.2},{:.2},{},{:.2}\n",
                username.replace('"', "\"\""), // Escape quotes in username
                input_mb,
                output_mb,
                total_mb,
                session_count,
                avg_minutes
            ));
        }

        Ok(csv)
    }

    /// Export sessions data to CSV format
    ///
    /// Returns CSV string with session details
    pub async fn export_sessions_csv(
        &self,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
        active_only: bool,
    ) -> Result<String, sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        let query = if active_only {
            SQL_EXPORT_SESSIONS_ACTIVE
        } else {
            SQL_EXPORT_SESSIONS_ALL
        };

        let rows = sqlx::query(query)
            .bind(start_ts)
            .bind(end_ts)
            .fetch_all(&self.pool)
            .await?;

        let mut csv = String::from(
            "session_id,username,nas_ip,framed_ip,start_time,stop_time,duration_minutes,input_mb,output_mb,total_mb,status\n",
        );

        for row in rows {
            let session_id: String = row.get("session_id");
            let username: String = row.get("username");
            let nas_ip: String = row.get("nas_ip");
            let framed_ip: Option<String> = row.get("framed_ip");
            let start_time: i64 = row.get("start_time");
            let stop_time: Option<i64> = row.get("stop_time");
            let session_time: Option<i32> = row.get("session_time");
            let input_octets: i64 = row.get("input_octets");
            let output_octets: i64 = row.get("output_octets");
            let is_active: bool = row.get("is_active");

            let duration_minutes = session_time.unwrap_or(0) as f64 / 60.0;
            let input_mb = input_octets as f64 / 1_048_576.0;
            let output_mb = output_octets as f64 / 1_048_576.0;
            let total_mb = (input_octets + output_octets) as f64 / 1_048_576.0;
            let status = if is_active { "active" } else { "completed" };

            csv.push_str(&format!(
                "\"{}\",\"{}\",\"{}\",\"{}\",{},{},{:.2},{:.2},{:.2},{:.2},{}\n",
                session_id.replace('"', "\"\""),
                username.replace('"', "\"\""),
                nas_ip,
                framed_ip.unwrap_or_default(),
                start_time,
                stop_time.map(|t| t.to_string()).unwrap_or_default(),
                duration_minutes,
                input_mb,
                output_mb,
                total_mb,
                status
            ));
        }

        Ok(csv)
    }

    /// Generate a JSON usage report with summary statistics
    ///
    /// Returns a comprehensive JSON report with user usage, top users, and summary stats
    pub async fn generate_usage_report_json(
        &self,
        start_timestamp: Option<i64>,
        end_timestamp: Option<i64>,
    ) -> Result<String, sqlx::Error> {
        let start_ts = start_timestamp.unwrap_or(0);
        let end_ts = end_timestamp.unwrap_or(i64::MAX);

        // Get summary statistics
        let summary = sqlx::query(
            r#"
            SELECT
                COUNT(DISTINCT username) as total_users,
                COUNT(*) as total_sessions,
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COALESCE(SUM(session_time), 0)::bigint as total_time,
                COALESCE(AVG(session_time), 0)::float8 as avg_session_time
            FROM radius_sessions
            WHERE start_time >= $1
                AND start_time <= $2
            "#,
        )
        .bind(start_ts)
        .bind(end_ts)
        .fetch_one(&self.pool)
        .await?;

        let total_users: i64 = summary.get("total_users");
        let total_sessions: i64 = summary.get("total_sessions");
        let total_input: i64 = summary.get("total_input");
        let total_output: i64 = summary.get("total_output");
        let total_time: i64 = summary.get("total_time");
        let avg_session_time: f64 = summary.get("avg_session_time");
        // Two in-range i64 totals can exceed i64 when added.
        let total_bytes = i128::from(total_input) + i128::from(total_output);

        // Get top 10 users by bandwidth
        let top_users_rows = sqlx::query(
            r#"
            SELECT
                username,
                COALESCE(SUM(input_octets), 0)::bigint as total_input,
                COALESCE(SUM(output_octets), 0)::bigint as total_output,
                COALESCE(SUM(input_octets + output_octets), 0)::bigint as total_octets,
                COUNT(*) as session_count
            FROM radius_sessions
            WHERE start_time >= $1
                AND start_time <= $2
            GROUP BY username
            ORDER BY total_octets DESC
            LIMIT 10
            "#,
        )
        .bind(start_ts)
        .bind(end_ts)
        .fetch_all(&self.pool)
        .await?;

        // Build JSON manually for better control
        let mut json = String::from("{\n");

        // Report metadata
        json.push_str("  \"report_type\": \"usage_summary\",\n");
        json.push_str(&format!(
            "  \"generated_at\": {},\n",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        ));

        if start_timestamp.is_some() || end_timestamp.is_some() {
            json.push_str("  \"time_range\": {\n");
            if let Some(start) = start_timestamp {
                let comma = if end_timestamp.is_some() { "," } else { "" };
                json.push_str(&format!("    \"start\": {start}{comma}\n"));
            }
            if let Some(end) = end_timestamp {
                json.push_str(&format!("    \"end\": {}\n", end));
            }
            json.push_str("  },\n");
        }

        // Summary statistics
        json.push_str("  \"summary\": {\n");
        json.push_str(&format!("    \"total_users\": {},\n", total_users));
        json.push_str(&format!("    \"total_sessions\": {},\n", total_sessions));
        json.push_str(&format!("    \"total_input_bytes\": {},\n", total_input));
        json.push_str(&format!("    \"total_output_bytes\": {},\n", total_output));
        json.push_str(&format!("    \"total_bytes\": {},\n", total_bytes));
        json.push_str(&format!(
            "    \"total_input_mb\": {:.2},\n",
            total_input as f64 / 1_048_576.0
        ));
        json.push_str(&format!(
            "    \"total_output_mb\": {:.2},\n",
            total_output as f64 / 1_048_576.0
        ));
        json.push_str(&format!(
            "    \"total_mb\": {:.2},\n",
            total_bytes as f64 / 1_048_576.0
        ));
        json.push_str(&format!(
            "    \"total_session_time_seconds\": {},\n",
            total_time
        ));
        json.push_str(&format!(
            "    \"avg_session_time_seconds\": {:.2}\n",
            avg_session_time
        ));
        json.push_str("  },\n");

        // Top users
        json.push_str("  \"top_users\": [\n");
        for (i, row) in top_users_rows.iter().enumerate() {
            let username: String = row.get("username");
            let total_input: i64 = row.get("total_input");
            let total_output: i64 = row.get("total_output");
            let total_octets: i64 = row.get("total_octets");
            let session_count: i64 = row.get("session_count");

            json.push_str("    {\n");
            json.push_str(&format!(
                "      \"username\": {},\n",
                serde_json::Value::from(username)
            ));
            json.push_str(&format!("      \"total_input_bytes\": {},\n", total_input));
            json.push_str(&format!(
                "      \"total_output_bytes\": {},\n",
                total_output
            ));
            json.push_str(&format!("      \"total_bytes\": {},\n", total_octets));
            json.push_str(&format!(
                "      \"total_mb\": {:.2},\n",
                total_octets as f64 / 1_048_576.0
            ));
            json.push_str(&format!("      \"session_count\": {}\n", session_count));

            if i < top_users_rows.len() - 1 {
                json.push_str("    },\n");
            } else {
                json.push_str("    }\n");
            }
        }
        json.push_str("  ]\n");
        json.push('}');

        Ok(json)
    }
}

impl PostgresAccountingHandler {
    /// RFC 2866 §2, one transaction per event: the session statement and
    /// the event row commit together or not at all (a failure drops `tx`,
    /// which rolls back).
    ///
    /// A delayed Start whose session is already closed (its Stop, or the
    /// NAS's Accounting-On or -Off, was stored first) is stored as an event
    /// only (RFC 2866 §5.2): a second row would count the session twice and
    /// stay active. The check comes after the insert because that waits for a
    /// transaction which is closing the session, and a statement sees what was
    /// committed before it began (READ COMMITTED); the savepoint takes the
    /// insert back.
    async fn record_start(&self, event: EventRow) -> Result<AccountingResult, AccountingError> {
        let mut tx = self.begin_durable().await?;
        let mut session = tx
            .begin()
            .await
            .map_err(|e| store_error("database_insert", e))?;
        sqlx::query(SQL_START_SESSION)
            .bind(event.session_id.as_deref())
            .bind(event.username.as_deref())
            .bind(&event.nas_ip)
            .bind(event.framed_ip.as_deref())
            .bind(pg_time(event.time.event()))
            .bind(pg_time(event.time.arrival))
            .bind(&event.nas_id)
            .execute(&mut *session)
            .await
            .map_err(|e| store_error("database_insert", e))?;
        let already_closed = match event.time.belongs_if_closed_since() {
            None => false,
            Some(since) => sqlx::query_scalar(SQL_CLOSED_SINCE)
                .bind(event.session_id.as_deref())
                .bind(&event.nas_ip)
                .bind(&event.nas_id)
                .bind(pg_time(since))
                .fetch_one(&mut *session)
                .await
                .map_err(|e| store_error("database_insert", e))?,
        };
        if already_closed {
            session.rollback().await
        } else {
            session.commit().await
        }
        .map_err(|e| store_error("database_insert", e))?;
        log_event(&mut tx, &event).await?;
        commit(tx).await
    }

    async fn record_stop(&self, event: EventRow) -> Result<AccountingResult, AccountingError> {
        let mut tx = self.begin_durable().await?;
        sqlx::query(SQL_STOP_SESSION)
            .bind(pg_time(event.time.event()))
            .bind(event.session_time)
            .bind(event.input_octets)
            .bind(event.output_octets)
            .bind(event.input_packets)
            .bind(event.output_packets)
            .bind(event.terminate_cause)
            .bind(event.session_id.as_deref())
            .bind(event.framed_ip.as_deref())
            .bind(&event.nas_ip)
            .bind(pg_time(event.time.arrival))
            .bind(&event.nas_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| store_error("database_update", e))?;
        log_event(&mut tx, &event).await?;
        commit(tx).await
    }

    async fn record_interim(&self, event: EventRow) -> Result<AccountingResult, AccountingError> {
        let mut tx = self.begin_durable().await?;
        sqlx::query(SQL_INTERIM_SESSION)
            .bind(pg_time(event.time.arrival))
            .bind(event.session_time)
            .bind(event.input_octets)
            .bind(event.output_octets)
            .bind(event.input_packets)
            .bind(event.output_packets)
            .bind(event.session_id.as_deref())
            .bind(event.framed_ip.as_deref())
            .bind(&event.nas_ip)
            .bind(&event.nas_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| store_error("database_update", e))?;
        log_event(&mut tx, &event).await?;
        commit(tx).await
    }

    /// Accounting-On or Accounting-Off: close the NAS's sessions that started
    /// at or before `cutoff` (none without one).
    async fn record_restart(
        &self,
        event: EventRow,
        cutoff: Option<u64>,
    ) -> Result<AccountingResult, AccountingError> {
        let mut tx = self.begin_durable().await?;
        if let Some(cutoff) = cutoff {
            sqlx::query(SQL_NAS_RESTART)
                .bind(pg_time(event.time.event()))
                .bind(pg_time(event.time.arrival))
                .bind(&event.nas_ip)
                .bind(&event.nas_id)
                .bind(pg_time(cutoff))
                .execute(&mut *tx)
                .await
                .map_err(|e| store_error("database_update", e))?;
        }
        log_event(&mut tx, &event).await?;
        commit(tx).await
    }
}

impl AccountingHandler for PostgresAccountingHandler {
    fn handle_start(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let event = EventRow::session("start", session_id, username, nas_ip, packet);
        Box::pin(async move { self.record_start(event?).await })
    }

    fn handle_stop(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let event = EventRow::session("stop", session_id, username, nas_ip, packet);
        Box::pin(async move { self.record_stop(event?).await })
    }

    fn handle_interim_update(
        &self,
        session_id: &str,
        username: &str,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let event = EventRow::session("interim_update", session_id, username, nas_ip, packet);
        Box::pin(async move { self.record_interim(event?).await })
    }

    fn handle_accounting_on(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let event = EventRow::new("accounting_on", nas_ip, packet);
        Box::pin(async move {
            let event = event?;
            let cutoff = event.time.on_cutoff();
            self.record_restart(event, cutoff).await
        })
    }

    fn handle_accounting_off(
        &self,
        nas_ip: IpAddr,
        packet: &Packet,
    ) -> Pin<Box<dyn Future<Output = Result<AccountingResult, AccountingError>> + Send + '_>> {
        let event = EventRow::new("accounting_off", nas_ip, packet);
        Box::pin(async move {
            let event = event?;
            let cutoff = event.time.off_cutoff();
            self.record_restart(event, cutoff).await
        })
    }

    fn get_active_sessions(&self) -> Pin<Box<dyn Future<Output = Vec<Session>> + Send + '_>> {
        Box::pin(async move {
            let rows = sqlx::query(SQL_ACTIVE_SESSIONS)
                .fetch_all(&self.pool)
                .await
                .unwrap_or_default();
            rows.iter().filter_map(decode_session).collect()
        })
    }

    fn get_session(
        &self,
        session_id: &str,
    ) -> Pin<Box<dyn Future<Output = Option<Session>> + Send + '_>> {
        let session_id = session_id.to_string();
        Box::pin(async move {
            let row = sqlx::query(SQL_GET_SESSION)
                .bind(&session_id)
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten()?;
            decode_session(&row)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use radius_proto::Code;

    fn create_test_packet() -> Packet {
        Packet::new(Code::AccountingRequest, 1, [0u8; 16])
    }

    #[tokio::test]
    #[ignore] // Requires running PostgreSQL instance
    async fn test_postgres_handler_basic() {
        // This test requires a running PostgreSQL instance. The tests here
        // share tables, so run them one at a time: tests/postgres-live.sh
        // does, and lists the PGTEST_* settings.

        let handler = PostgresAccountingHandler::connect(&pg_transport::test_db_config_from_env())
            .await
            .expect("Failed to connect to database");

        handler.migrate().await.expect("Failed to run migrations");

        let packet = create_test_packet();
        let result = handler
            .handle_start(
                "test_session",
                "testuser",
                "192.168.1.1".parse().unwrap(),
                &packet,
            )
            .await;

        assert!(result.is_ok());

        // Verify session was created
        let session = handler.get_session("test_session").await;
        assert!(session.is_some());
        assert_eq!(session.unwrap().username, "testuser");
    }

    #[tokio::test]
    #[ignore] // Requires running PostgreSQL instance
    async fn test_postgres_aggregation_queries() {
        let handler = PostgresAccountingHandler::connect(&pg_transport::test_db_config_from_env())
            .await
            .expect("Failed to connect to database");

        handler.migrate().await.expect("Failed to run migrations");

        // Clean up any existing test data
        sqlx::query("DELETE FROM radius_sessions WHERE username LIKE 'test_%'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");

        // Create test sessions with different users and timestamps
        let base_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // User 1: 3 sessions with varying usage
        for i in 0..3 {
            sqlx::query(
                r#"
                INSERT INTO radius_sessions (
                    session_id, username, nas_ip, start_time, last_update,
                    input_octets, output_octets, session_time, is_active
                ) VALUES ($1, $2, $3::inet, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(format!("session_user1_{}", i))
            .bind("test_user1")
            .bind("192.168.1.1")
            .bind(base_time - 3600 * i)
            .bind(base_time - 3600 * i)
            .bind((i + 1) * 1000000) // 1MB, 2MB, 3MB
            .bind((i + 1) * 500000) // 0.5MB, 1MB, 1.5MB
            .bind((i + 1) * 300) // 300s, 600s, 900s
            .bind(false)
            .execute(&handler.pool)
            .await
            .expect("Failed to insert test session");
        }

        // User 2: 2 sessions
        for i in 0..2 {
            sqlx::query(
                r#"
                INSERT INTO radius_sessions (
                    session_id, username, nas_ip, start_time, last_update,
                    input_octets, output_octets, session_time, is_active
                ) VALUES ($1, $2, $3::inet, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(format!("session_user2_{}", i))
            .bind("test_user2")
            .bind("192.168.1.2")
            .bind(base_time - 7200 * i)
            .bind(base_time - 7200 * i)
            .bind((i + 1) * 2000000) // 2MB, 4MB
            .bind((i + 1) * 1000000) // 1MB, 2MB
            .bind((i + 1) * 600) // 600s, 1200s
            .bind(i == 0) // First session is active
            .execute(&handler.pool)
            .await
            .expect("Failed to insert test session");
        }

        // Test get_user_usage
        let (input, output, time, count) = handler
            .get_user_usage("test_user1", None, None)
            .await
            .expect("Failed to get user usage");

        assert_eq!(count, 3, "Expected 3 sessions for test_user1");
        assert_eq!(input, 6000000, "Expected 6MB total input"); // 1+2+3 MB
        assert_eq!(output, 3000000, "Expected 3MB total output"); // 0.5+1+1.5 MB
        assert_eq!(time, 1800, "Expected 1800s total time"); // 300+600+900

        // Test get_nas_usage
        let (input, output, _time, count) = handler
            .get_nas_usage("192.168.1.2", None, None)
            .await
            .expect("Failed to get NAS usage");

        assert_eq!(count, 2, "Expected 2 sessions for NAS 192.168.1.2");
        assert_eq!(input, 6000000, "Expected 6MB total input"); // 2+4 MB
        assert_eq!(output, 3000000, "Expected 3MB total output"); // 1+2 MB

        // Test get_top_users_by_bandwidth
        let top_users = handler
            .get_top_users_by_bandwidth(10, None, None)
            .await
            .expect("Failed to get top users");

        assert!(top_users.len() >= 2, "Expected at least 2 users");

        // test_user1 should have more total bandwidth (9MB vs 9MB, but check ordering)
        let user1_entry = top_users.iter().find(|(u, _, _, _, _)| u == "test_user1");
        assert!(user1_entry.is_some(), "test_user1 should be in top users");

        let (_, input, output, total, count) = user1_entry.unwrap();
        assert_eq!(*input, 6000000);
        assert_eq!(*output, 3000000);
        assert_eq!(*total, 9000000);
        assert_eq!(*count, 3);

        // Test get_user_session_stats
        let (avg, min, max, total) = handler
            .get_user_session_stats("test_user1", None, None)
            .await
            .expect("Failed to get session stats");

        assert_eq!(avg, 600.0, "Expected average of 600s");
        assert_eq!(min, 300, "Expected min of 300s");
        assert_eq!(max, 900, "Expected max of 900s");
        assert_eq!(total, 1800, "Expected total of 1800s");

        // Test get_active_sessions_count
        let active_count = handler
            .get_active_sessions_count()
            .await
            .expect("Failed to get active sessions count");

        assert!(active_count >= 1, "Expected at least 1 active session");

        // Test get_active_sessions_by_nas
        let active_by_nas = handler
            .get_active_sessions_by_nas()
            .await
            .expect("Failed to get active sessions by NAS");

        assert!(
            !active_by_nas.is_empty(),
            "Expected at least one NAS with active sessions"
        );

        let nas_entry = active_by_nas.iter().find(|(nas, _)| nas == "192.168.1.2");
        assert!(
            nas_entry.is_some(),
            "Expected 192.168.1.2 to have active sessions"
        );
        assert_eq!(
            nas_entry.unwrap().1,
            1,
            "Expected 1 active session for 192.168.1.2"
        );

        // Test get_daily_usage_by_user
        let daily_usage = handler
            .get_daily_usage_by_user("test_user1", None, None)
            .await
            .expect("Failed to get daily usage");

        assert!(
            !daily_usage.is_empty(),
            "Expected at least one day of usage"
        );

        // Test get_hourly_usage
        let hourly_usage = handler
            .get_hourly_usage(base_time - 86400, base_time)
            .await
            .expect("Failed to get hourly usage");

        // Other tests may share the database, so these are lower bounds.
        assert!(hourly_usage.iter().map(|h| h.3).sum::<i64>() >= 5);
        assert!(hourly_usage.iter().map(|h| h.1).sum::<i64>() >= 12_000_000);

        // Clean up test data
        sqlx::query("DELETE FROM radius_sessions WHERE username LIKE 'test_%'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");
    }

    #[tokio::test]
    #[ignore] // Requires running PostgreSQL instance
    async fn test_export_user_usage_csv() {
        let handler = PostgresAccountingHandler::connect(&pg_transport::test_db_config_from_env())
            .await
            .expect("Failed to connect to database");

        handler.migrate().await.expect("Failed to run migrations");

        // Clean up any existing test data
        sqlx::query("DELETE FROM radius_sessions WHERE username LIKE 'export_test_%'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");

        let base_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // Create test sessions
        for i in 0..3 {
            sqlx::query(
                r#"
                INSERT INTO radius_sessions (
                    session_id, username, nas_ip, start_time, last_update,
                    input_octets, output_octets, session_time, is_active
                ) VALUES ($1, $2, $3::inet, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(format!("export_session_{}", i))
            .bind(format!("export_test_user{}", i % 2)) // Two users
            .bind("192.168.1.1")
            .bind(base_time - 3600 * i)
            .bind(base_time - 3600 * i)
            .bind((i + 1) * 10_485_760) // 10MB, 20MB, 30MB
            .bind((i + 1) * 5_242_880) // 5MB, 10MB, 15MB
            .bind((i + 1) * 600) // 600s, 1200s, 1800s
            .bind(false)
            .execute(&handler.pool)
            .await
            .expect("Failed to insert test session");
        }

        // Export to CSV
        let csv = handler
            .export_user_usage_csv(None, None)
            .await
            .expect("Failed to export CSV");

        // Verify CSV format
        assert!(csv.contains(
            "username,total_input_mb,total_output_mb,total_mb,session_count,avg_session_minutes"
        ));
        assert!(csv.contains("export_test_user"));

        // Should have header + 2 users
        let lines: Vec<&str> = csv.lines().collect();
        assert!(lines.len() >= 3, "Expected at least header + 2 data rows");
        // 10 + 30 MB in, 5 + 15 MB out, mean of 600 s and 1800 s
        assert!(lines.contains(&"\"export_test_user0\",40.00,20.00,60.00,2,20.00"));

        // Clean up test data
        sqlx::query("DELETE FROM radius_sessions WHERE username LIKE 'export_test_%'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");
    }

    #[tokio::test]
    #[ignore] // Requires running PostgreSQL instance
    async fn test_export_sessions_csv() {
        let handler = PostgresAccountingHandler::connect(&pg_transport::test_db_config_from_env())
            .await
            .expect("Failed to connect to database");

        handler.migrate().await.expect("Failed to run migrations");

        // Clean up any existing test data
        sqlx::query("DELETE FROM radius_sessions WHERE username = 'export_session_test'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");

        let base_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // Create test sessions (one active, one completed)
        sqlx::query(
            r#"
            INSERT INTO radius_sessions (
                session_id, username, nas_ip, start_time, last_update,
                input_octets, output_octets, session_time, is_active
            ) VALUES ($1, $2, $3::inet, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind("active_session")
        .bind("export_session_test")
        .bind("192.168.1.1")
        .bind(base_time)
        .bind(base_time)
        .bind(10_485_760) // 10MB
        .bind(5_242_880) // 5MB
        .bind(600)
        .bind(true) // Active
        .execute(&handler.pool)
        .await
        .expect("Failed to insert active session");

        sqlx::query(
            r#"
            INSERT INTO radius_sessions (
                session_id, username, nas_ip, start_time, last_update, stop_time,
                input_octets, output_octets, session_time, is_active
            ) VALUES ($1, $2, $3::inet, $4, $5, $6, $7, $8, $9, $10)
            "#,
        )
        .bind("completed_session")
        .bind("export_session_test")
        .bind("192.168.1.1")
        .bind(base_time - 7200)
        .bind(base_time - 3600)
        .bind(base_time - 3600)
        .bind(20_971_520) // 20MB
        .bind(10_485_760) // 10MB
        .bind(1200)
        .bind(false) // Completed
        .execute(&handler.pool)
        .await
        .expect("Failed to insert completed session");

        // Export all sessions
        let csv_all = handler
            .export_sessions_csv(None, None, false)
            .await
            .expect("Failed to export all sessions CSV");

        assert!(csv_all.contains("session_id,username,nas_ip,framed_ip,start_time,stop_time,duration_minutes,input_mb,output_mb,total_mb,status"));
        assert!(csv_all.contains("active_session"));
        assert!(csv_all.contains("completed_session"));
        assert!(csv_all.contains("active"));
        assert!(csv_all.contains("completed"));

        // Export active sessions only
        let csv_active = handler
            .export_sessions_csv(None, None, true)
            .await
            .expect("Failed to export active sessions CSV");

        assert!(csv_active.contains("active_session"));
        assert!(!csv_active.contains("completed_session"));

        // Clean up test data
        sqlx::query("DELETE FROM radius_sessions WHERE username = 'export_session_test'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");
    }

    #[tokio::test]
    #[ignore] // Requires running PostgreSQL instance
    async fn test_generate_usage_report_json() {
        let handler = PostgresAccountingHandler::connect(&pg_transport::test_db_config_from_env())
            .await
            .expect("Failed to connect to database");

        handler.migrate().await.expect("Failed to run migrations");

        // Clean up any existing test data
        sqlx::query("DELETE FROM radius_sessions WHERE username LIKE 'report_test_%'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");

        let base_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        // Create test sessions for multiple users
        for user_id in 0..5 {
            for session_id in 0..2 {
                sqlx::query(
                    r#"
                    INSERT INTO radius_sessions (
                        session_id, username, nas_ip, start_time, last_update,
                        input_octets, output_octets, session_time, is_active
                    ) VALUES ($1, $2, $3::inet, $4, $5, $6, $7, $8, $9)
                    "#,
                )
                .bind(format!("report_session_{}_{}", user_id, session_id))
                .bind(format!("report_test_user{}", user_id))
                .bind("192.168.1.1")
                .bind(base_time - (user_id * 3600 + session_id * 1800))
                .bind(base_time - (user_id * 3600 + session_id * 1800))
                .bind((user_id + 1) * (session_id + 1) * 10_485_760) // Varying usage
                .bind((user_id + 1) * (session_id + 1) * 5_242_880)
                .bind((user_id + 1) * (session_id + 1) * 300)
                .bind(false)
                .execute(&handler.pool)
                .await
                .expect("Failed to insert test session");
            }
        }

        // A username with a quote, a backslash and a control character, and
        // enough traffic to be in the top ten.
        let odd_user = "report_test_\"a\\b\n";
        sqlx::query(
            r#"
            INSERT INTO radius_sessions (
                session_id, username, nas_ip, start_time, last_update,
                input_octets, output_octets, session_time, is_active
            ) VALUES ('report_session_odd', $1, '192.168.1.1', $2, $2, $3, $4, 60, false)
            "#,
        )
        .bind(odd_user)
        .bind(base_time)
        .bind(1_i64 << 40)
        .bind(1_i64 << 39)
        .execute(&handler.pool)
        .await
        .expect("Failed to insert test session");

        // Every combination of range bounds gives valid JSON.
        for (start, end) in [
            (None, None),
            (Some(0), None),
            (None, Some(i64::MAX)),
            (Some(0), Some(i64::MAX)),
        ] {
            let json = handler
                .generate_usage_report_json(start, end)
                .await
                .expect("Failed to generate JSON report");
            let report: serde_json::Value =
                serde_json::from_str(&json).expect("the report is not valid JSON");
            assert_eq!(report["time_range"]["start"].as_i64(), start);
            assert_eq!(report["time_range"]["end"].as_i64(), end);
            let top = report["top_users"].as_array().unwrap();
            let odd = top
                .iter()
                .find(|u| u["username"] == odd_user)
                .expect("the odd username is not in the report");
            assert_eq!(odd["total_input_bytes"], 1_i64 << 40);
            assert_eq!(odd["total_output_bytes"], 1_i64 << 39);
            assert_eq!(odd["total_bytes"], (1_i64 << 40) + (1_i64 << 39));
        }

        // Generate JSON report
        let json = handler
            .generate_usage_report_json(None, None)
            .await
            .expect("Failed to generate JSON report");

        // Verify JSON structure
        assert!(json.contains("\"report_type\": \"usage_summary\""));
        assert!(json.contains("\"generated_at\":"));
        assert!(json.contains("\"summary\":"));
        assert!(json.contains("\"total_users\":"));
        assert!(json.contains("\"total_sessions\":"));
        assert!(json.contains("\"total_input_bytes\":"));
        assert!(json.contains("\"total_output_bytes\":"));
        assert!(json.contains("\"total_mb\":"));
        assert!(json.contains("\"top_users\":"));
        assert!(json.contains("report_test_user"));

        // Verify it's valid JSON by attempting to parse (basic check)
        assert!(json.starts_with('{'));
        assert!(json.ends_with('}'));

        // Clean up test data
        sqlx::query("DELETE FROM radius_sessions WHERE username LIKE 'report_test_%'")
            .execute(&handler.pool)
            .await
            .expect("Failed to clean up test data");
    }

    // ---------------------------------------------------------------------
    // QA additions (plan §8 gap analysis): `connect` without a database.
    // ---------------------------------------------------------------------

    fn qa_sentinel() -> String {
        ["acct-sentinel-", &std::process::id().to_string()].concat()
    }

    fn qa_config(conn: pg_transport::PgConnectionConfig) -> AccountingDatabaseConfig {
        AccountingDatabaseConfig {
            connection: conn,
            max_connections: 2,
            acquire_timeout_secs: 3,
            allow_privileged_role: false,
        }
    }

    fn qa_cleartext() -> pg_transport::PgConnectionConfig {
        pg_transport::PgConnectionConfig {
            host: "127.0.0.1".into(),
            password: qa_sentinel().into(),
            allow_cleartext: true,
            connect_timeout_secs: 2,
            ..Default::default()
        }
    }

    fn qa_closed_port() -> u16 {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    }

    async fn qa_connect_err(config: &AccountingDatabaseConfig) -> PgConnectError {
        match PostgresAccountingHandler::connect(config).await {
            Err(e) => {
                assert!(!e.to_string().contains(&qa_sentinel()), "{e}");
                assert!(!format!("{e:?}").contains(&qa_sentinel()), "{e:?}");
                e
            }
            Ok(_) => panic!("expected an error, got a handler"),
        }
    }

    // Invalid blocks are refused before any I/O: no CA without the opt-in,
    // CA together with the opt-in, zero pool bounds.
    #[tokio::test]
    async fn connect_refuses_invalid_config_before_io() {
        let no_ca = pg_transport::PgConnectionConfig {
            allow_cleartext: false,
            ..qa_cleartext()
        };
        let both = pg_transport::PgConnectionConfig {
            ca_path: Some("/nonexistent/ca.pem".into()),
            ..qa_cleartext()
        };
        for (config, want) in [
            (
                qa_config(no_ca),
                "accounting_database.connection.ca_path is required",
            ),
            (qa_config(both), "mutually exclusive"),
            (
                AccountingDatabaseConfig {
                    max_connections: 0,
                    ..qa_config(qa_cleartext())
                },
                "accounting_database.max_connections",
            ),
            (
                AccountingDatabaseConfig {
                    acquire_timeout_secs: 0,
                    ..qa_config(qa_cleartext())
                },
                "accounting_database.acquire_timeout_secs",
            ),
        ] {
            let e = qa_connect_err(&config).await;
            assert!(
                matches!(&e, PgConnectError::Config(m) if m.contains(want)),
                "{e}"
            );
        }
    }

    // Cleartext opt-in to a closed port: Connect error, no handler.
    #[tokio::test]
    async fn connect_cleartext_unreachable_fails_closed() {
        let config = qa_config(pg_transport::PgConnectionConfig {
            port: qa_closed_port(),
            ..qa_cleartext()
        });
        let e = qa_connect_err(&config).await;
        assert!(matches!(e, PgConnectError::Connect(_)), "{e}");
    }

    // TLS to a closed port: the bridge's TCP failure is reported as a TLS
    // failure (not a generic sqlx error), with no handler.
    #[cfg(all(feature = "tls", unix))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_tls_unreachable_fails_closed() {
        let chain = crate::test_pki::gen_chain();
        let paths = chain.write_to_tempdir();
        let config = qa_config(pg_transport::PgConnectionConfig {
            port: qa_closed_port(),
            allow_cleartext: false,
            ca_path: Some(paths.ca.clone()),
            ..qa_cleartext()
        });
        let e = qa_connect_err(&config).await;
        assert!(
            matches!(
                e,
                PgConnectError::Tls(pg_transport::PgTlsFailure::Connect(_))
            ),
            "{e}"
        );
    }

    // A caller-supplied pool reports no negotiated TLS parameters.
    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn caller_supplied_pool_has_no_negotiated_tls() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        let handler = PostgresAccountingHandler::new(pool);
        assert!(handler.last_negotiated().is_none());
        handler.close().await;
    }

    // ---------------------------------------------------------------------
    // Accounting persistence (plan §8.2): SQL shape and conversions, no
    // database needed.
    // ---------------------------------------------------------------------

    /// Every statement that binds `nas_ip` / `framed_ip` casts the text
    /// parameter to INET, and every SELECT of them reads text via `host()`.
    #[test]
    fn inet_columns_are_cast_on_bind_and_read() {
        for (name, sql) in [
            ("start", SQL_START_SESSION),
            ("event", SQL_INSERT_EVENT),
            ("restart", SQL_NAS_RESTART),
            ("nas_usage", SQL_NAS_USAGE),
            ("stop", SQL_STOP_SESSION),
            ("interim", SQL_INTERIM_SESSION),
        ] {
            assert!(sql.contains("::inet"), "{name}: {sql}");
        }
        assert_eq!(SQL_START_SESSION.matches("::inet").count(), 4);
        assert_eq!(SQL_INSERT_EVENT.matches("::inet").count(), 2);
        for (name, sql) in [
            ("active", SQL_ACTIVE_SESSIONS),
            ("get", SQL_GET_SESSION),
            ("export_active", SQL_EXPORT_SESSIONS_ACTIVE),
            ("export_all", SQL_EXPORT_SESSIONS_ALL),
        ] {
            assert!(sql.contains("host(nas_ip) AS nas_ip"), "{name}");
            assert!(sql.contains("host(framed_ip) AS framed_ip"), "{name}");
        }
        assert!(SQL_ACTIVE_BY_NAS.contains("host(nas_ip) AS nas_ip"));
    }

    #[test]
    fn pg_int_conversions_are_lossless() {
        assert!(pg_i32("Acct-Session-Time", u32::MAX).is_err());
        assert_eq!(
            pg_i32("Acct-Session-Time", i32::MAX as u32).unwrap(),
            i32::MAX
        );
        assert!(pg_i64("Acct-Input-Octets", u64::MAX).is_err());
        assert_eq!(
            pg_i64("Acct-Input-Octets", 4_294_968_296).unwrap(),
            4_294_968_296
        );
        match pg_i32("Acct-Terminate-Cause", u32::MAX) {
            Err(AccountingError::InvalidAttributeValue { attribute, reason }) => {
                assert_eq!(attribute, "Acct-Terminate-Cause");
                assert!(!reason.contains("4294967295"), "{reason}");
            }
            other => panic!("unexpected {other:?}"),
        }
        // An event whose session time does not fit INTEGER is refused, not
        // wrapped to a negative number.
        let mut packet = create_test_packet();
        let kind = radius_proto::AttributeType::AcctSessionTime as u8;
        packet.add_attribute(radius_proto::Attribute::new(kind, vec![0xff; 4]).unwrap());
        assert!(EventRow::new("stop", "192.0.2.1".parse().unwrap(), &packet).is_err());
    }

    /// PostgreSQL `text` cannot hold U+0000 (SQLSTATE 22021): a NUL in
    /// User-Name or Acct-Session-Id is stored as the text `\u0000`, the same
    /// text the file store writes, so the record is storable and every event
    /// of the session maps to the same row.
    #[test]
    fn event_row_escapes_nul_in_text_columns() {
        let packet = Packet::new(Code::AccountingRequest, 1, [0u8; 16]);
        let nas: IpAddr = "192.0.2.1".parse().unwrap();
        let username = ["alice", "\0", "x\0"].concat();
        let session_id = ["\0", "sess", "\0\0"].concat();
        let row = EventRow::session("start", &session_id, &username, nas, &packet).unwrap();
        assert_eq!(row.username.as_deref(), Some(r"alice\u0000x\u0000"));
        assert_eq!(row.session_id.as_deref(), Some(r"\u0000sess\u0000\u0000"));
        for value in [&row.username, &row.session_id] {
            assert!(!value.as_deref().unwrap().contains('\0'));
        }
        let again = EventRow::session("stop", &session_id, &username, nas, &packet).unwrap();
        assert_eq!(again.session_id, row.session_id, "deterministic");

        // Values without NUL are unchanged, backslashes included.
        let plain = EventRow::session("start", "s-1", r"DOMAIN\bob", nas, &packet).unwrap();
        assert_eq!(plain.username.as_deref(), Some(r"DOMAIN\bob"));
        assert_eq!(plain.session_id.as_deref(), Some("s-1"));
    }

    /// The part of `sql` after its last WHERE, whitespace collapsed.
    fn last_where(sql: &str) -> String {
        let tail = sql.rsplit("WHERE").next().unwrap_or_default();
        tail.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// No session statement addresses a closed row: the guard trigger would
    /// fail the transaction and the NAS would never be answered.
    #[test]
    fn session_statements_address_active_rows_only() {
        assert!(
            SQL_START_SESSION
                .contains("ON CONFLICT (nas_ip, nas_id, session_id) WHERE is_active DO UPDATE")
        );
        assert!(!SQL_START_SESSION.contains("stop_time"));
        for (name, sql) in [
            ("stop", SQL_STOP_SESSION),
            ("interim", SQL_INTERIM_SESSION),
            ("restart", SQL_NAS_RESTART),
        ] {
            assert!(last_where(sql).contains("AND is_active = true"), "{name}");
        }
        // One NAS's Stop or Interim-Update never reaches another's session.
        for (name, sql, nas) in [
            (
                "stop",
                SQL_STOP_SESSION,
                "nas_ip = $10::inet AND (nas_id = $12 OR nas_id IS NULL)",
            ),
            (
                "interim",
                SQL_INTERIM_SESSION,
                "nas_ip = $9::inet AND (nas_id = $10 OR nas_id IS NULL)",
            ),
            (
                "restart",
                SQL_NAS_RESTART,
                "nas_ip = $3::inet AND (nas_id = $4 OR nas_id IS NULL)",
            ),
            (
                "closed",
                SQL_CLOSED_SINCE,
                "nas_ip = $2::inet AND (nas_id = $3 OR nas_id IS NULL)",
            ),
        ] {
            assert!(last_where(sql).contains(nas), "{name}");
        }
        // One id can have several rows: the active one is preferred.
        assert_eq!(
            last_where(SQL_GET_SESSION),
            "session_id = $1 ORDER BY is_active DESC, start_time DESC, id DESC LIMIT 1"
        );
    }

    /// The writer role may not write these columns.
    #[test]
    fn no_statement_writes_a_database_assigned_column() {
        for sql in [
            SQL_START_SESSION,
            SQL_STOP_SESSION,
            SQL_INTERIM_SESSION,
            SQL_NAS_RESTART,
            SQL_INSERT_EVENT,
        ] {
            for column in ["created_at", "updated_at", "closed_at"] {
                assert!(!sql.contains(column), "{column}: {sql}");
            }
        }
    }

    /// The writer role has neither privilege (NIST SP 800-53 AU-9).
    #[test]
    fn no_statement_deletes_or_truncates() {
        for sql in [
            SQL_START_SESSION,
            SQL_STOP_SESSION,
            SQL_INTERIM_SESSION,
            SQL_NAS_RESTART,
            SQL_INSERT_EVENT,
            SQL_ACTIVE_SESSIONS,
            SQL_GET_SESSION,
            SQL_NAS_USAGE,
            SQL_ACTIVE_BY_NAS,
            SQL_EXPORT_SESSIONS_ACTIVE,
            SQL_EXPORT_SESSIONS_ALL,
            SQL_SYNCHRONOUS_COMMIT,
            SQL_STATEMENT_TIMEOUT,
        ] {
            assert!(!sql.contains("DELETE"), "{sql}");
            assert!(!sql.contains("TRUNCATE"), "{sql}");
        }
        assert!(!SQL_INSERT_EVENT.contains("UPDATE"));
    }

    /// Every accounting transaction is durable and time-bounded; both
    /// settings are transaction-local (SEC-002).
    #[test]
    fn durable_transaction_settings_are_local() {
        for setting in [SQL_SYNCHRONOUS_COMMIT, SQL_STATEMENT_TIMEOUT] {
            assert!(setting.starts_with("SET LOCAL "), "{setting}");
        }
        assert!(SQL_STATEMENT_TIMEOUT.contains("statement_timeout"));
    }

    #[test]
    fn store_error_names_stage_only() {
        let e = store_error("event_log", sqlx::Error::PoolTimedOut);
        match &e {
            AccountingError::InvalidAttributeValue { attribute, .. } => {
                assert_eq!(*attribute, "event_log")
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(
            e.to_string()
                .starts_with("Invalid attribute value for event_log: ")
        );
    }

    #[test]
    fn migrate_lock_key_is_usg_acct() {
        assert_eq!(MIGRATE_LOCK_KEY.to_be_bytes(), *b"usg_acct");
    }

    /// Start, Interim-Update and Stop through the handler; the session row
    /// and events read back with `host()` (the INET bind/read fix).
    #[tokio::test]
    #[ignore] // Requires running PostgreSQL instance
    async fn start_interim_stop_round_trip_reads_inet() {
        use radius_proto::{Attribute, AttributeType};
        let handler = PostgresAccountingHandler::connect(&pg_transport::test_db_config_from_env())
            .await
            .expect("Failed to connect to database");
        handler.migrate().await.expect("Failed to run migrations");
        let session = ["rt-", &std::process::id().to_string()].concat();
        let nas: IpAddr = "192.0.2.40".parse().unwrap();
        let mut packet = create_test_packet();
        for (kind, value) in [
            (AttributeType::FramedIpAddress, vec![192, 0, 2, 10]),
            (AttributeType::AcctSessionTime, vec![0, 0, 0, 30]),
            (AttributeType::AcctInputOctets, vec![0, 0, 0x03, 0xE8]),
            (AttributeType::AcctInputGigawords, vec![0, 0, 0, 1]),
            (AttributeType::AcctTerminateCause, vec![0, 0, 0, 1]),
        ] {
            packet.add_attribute(Attribute::new(kind as u8, value).unwrap());
        }
        let start = handler
            .handle_start(&session, "rt-user", nas, &packet)
            .await;
        assert!(start.is_ok());
        let live = handler.get_session(&session).await.expect("session row");
        assert_eq!(live.nas_ip, nas);
        assert_eq!(live.framed_ip, Some("192.0.2.10".parse().unwrap()));
        let interim = handler
            .handle_interim_update(&session, "rt-user", nas, &packet)
            .await;
        assert!(interim.is_ok());
        let stop = handler.handle_stop(&session, "rt-user", nas, &packet).await;
        assert!(stop.is_ok());
        let row = sqlx::query(
            "SELECT host(nas_ip) AS nas_ip, input_octets, is_active FROM radius_sessions \
             WHERE session_id = $1",
        )
        .bind(&session)
        .fetch_one(&handler.pool)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("nas_ip"), "192.0.2.40");
        assert_eq!(row.get::<i64, _>("input_octets"), 4_294_968_296);
        assert!(!row.get::<bool, _>("is_active"));
        let events: Vec<String> = sqlx::query(
            "SELECT event_type FROM radius_accounting_events WHERE session_id = $1 ORDER BY id",
        )
        .bind(&session)
        .fetch_all(&handler.pool)
        .await
        .unwrap()
        .iter()
        .map(|r| r.get("event_type"))
        .collect();
        assert_eq!(events, ["start", "interim_update", "stop"]);
    }
}
