//! The PostgreSQL accounting schema: embedded migrations and the startup
//! check of the server's role (NIST SP 800-53 AU-9, AC-6).
//!
//! The server never runs DDL. The files in `migrations/accounting/` are
//! applied by the owner role; the server connects as a writer role that can
//! add accounting records but not change or remove them. [`evaluate`]
//! decides from catalogue facts ([`SQL_ROLE_FACTS`]) whether that holds.
//! A fact that is unknown (NULL) counts against the role.

use sqlx::Row;
use sqlx::postgres::PgRow;
use std::collections::BTreeMap;
use thiserror::Error;

/// Migration 1: the tables.
pub(crate) const MIGRATION_TABLES: &str =
    include_str!("../../migrations/accounting/0001_accounting_tables.sql");

/// Migration 2: append-only guard, settings and purge function.
pub(crate) const MIGRATION_APPEND_ONLY: &str =
    include_str!("../../migrations/accounting/0002_append_only.sql");

/// Migration 3: NAS identity and event time.
pub(crate) const MIGRATION_NAS_IDENTITY: &str =
    include_str!("../../migrations/accounting/0003_nas_identity.sql");

/// Lowest `radius_accounting_settings.schema_version` this server accepts.
pub const SCHEMA_VERSION: i32 = 3;

/// The applied schema version; read only when [`RoleFacts::can_read_version`].
pub(crate) const SQL_SCHEMA_VERSION: &str = "SELECT schema_version FROM radius_accounting_settings";

/// One row of booleans, one column per entry of [`PRESENCE`], [`SHAPE`],
/// [`EXTRA`], [`REQUIRED`] and [`FORBIDDEN`].
///
/// Forbidden privileges are evaluated over every role the login role is a
/// member of (`reachable`): `has_table_privilege` alone reports inherited
/// privileges only, but a NOINHERIT member can still `SET ROLE` and use
/// them. `session_user`, because `ALTER ROLE ... SET role` makes
/// `current_user` differ and `RESET ROLE` undoes it. Required privileges are
/// those `current_user` has without any SET ROLE.
pub(crate) const SQL_ROLE_FACTS: &str = r#"
WITH o AS (
  SELECT to_regclass('radius_sessions')                        AS sessions,
         to_regclass('radius_accounting_events')               AS events,
         to_regclass('radius_accounting_settings')             AS settings,
         to_regclass('radius_sessions_active_nas_session')     AS active_index,
         to_regprocedure('radius_accounting_purge()')          AS purge_fn,
         to_regprocedure('radius_sessions_append_only()')      AS guard_fn
), reachable AS (
  SELECT x.oid, x.rolname, x.rolsuper, x.rolbypassrls, x.rolcreaterole
    FROM pg_roles x
   WHERE pg_has_role(session_user, x.oid, 'MEMBER') OR x.rolname = current_user
), attached AS (
  -- What belongs to a record table and can depend on code or on other tables.
  SELECT 'pg_class'::regclass::oid AS classid, t.oid AS objid
    FROM o CROSS JOIN unnest(ARRAY[o.sessions, o.events]::oid[]) AS t(oid)
  UNION ALL
  SELECT 'pg_class'::regclass, i.indexrelid
    FROM o JOIN pg_index i ON i.indrelid IN (o.sessions, o.events)
  UNION ALL
  SELECT 'pg_constraint'::regclass, c.oid
    FROM o JOIN pg_constraint c ON c.conrelid IN (o.sessions, o.events)
  UNION ALL
  SELECT 'pg_attrdef'::regclass, a.oid
    FROM o JOIN pg_attrdef a ON a.adrelid IN (o.sessions, o.events)
  UNION ALL
  SELECT 'pg_statistic_ext'::regclass, e.oid
    FROM o JOIN pg_statistic_ext e ON e.stxrelid IN (o.sessions, o.events)
), forbidden AS (
  SELECT
    bool_or(x.rolsuper)                                        AS is_superuser,
    bool_or(x.rolbypassrls)                                    AS bypass_rls,
    bool_or(x.rolcreaterole)                                   AS create_role,
    bool_or(x.rolname = 'pg_write_server_files')               AS write_server_files,
    bool_or(x.rolname = 'pg_execute_server_program')           AS execute_server_program,
    bool_or(has_parameter_privilege(x.oid, 'session_replication_role', 'SET'))
                                                               AS set_replication_role,
    -- Every ALTER SYSTEM grant, to a role or PUBLIC, has an entry here.
    bool_or(EXISTS (SELECT 1 FROM pg_parameter_acl p
                     WHERE has_parameter_privilege(x.oid, p.parname, 'ALTER SYSTEM')))
                                                               AS alter_system,
    -- Any role can point its own search_path at a schema it can create in.
    bool_or(has_database_privilege(x.oid, current_database(), 'CREATE')) AS database_create,
    bool_or(EXISTS (SELECT 1 FROM pg_namespace n
                     WHERE n.oid IS DISTINCT FROM cs.relnamespace
                       AND n.nspname !~ '^pg_(toast_)?temp_'
                       -- An owner without CREATE can grant it to itself.
                       AND (n.nspowner = x.oid
                            OR has_schema_privilege(x.oid, n.oid, 'CREATE'))))
                                                               AS other_schema_create,
    -- Ownership in this database, by any role but the bootstrap superuser. A
    -- table of its own can carry a trigger that calls another role's function,
    -- or stand in for a record table. Default privileges are no object.
    bool_or(EXISTS (SELECT 1 FROM pg_shdepend s
                     WHERE s.refclassid = 'pg_authid'::regclass AND s.refobjid = x.oid
                       AND s.deptype = 'o' AND s.classid <> 'pg_default_acl'::regclass
                       AND s.dbid = (SELECT b.oid FROM pg_database b
                                      WHERE b.datname = current_database())))
                                                               AS owns_objects,
    bool_or(has_schema_privilege(x.oid, cs.relnamespace, 'CREATE'))  AS schema_create,
    bool_or(has_table_privilege(x.oid, o.sessions, 'DELETE'))        AS sessions_delete,
    bool_or(has_table_privilege(x.oid, o.sessions, 'TRUNCATE'))      AS sessions_truncate,
    bool_or(has_table_privilege(x.oid, o.sessions, 'TRIGGER'))       AS sessions_trigger,
    bool_or(has_any_column_privilege(x.oid, o.events, 'UPDATE'))     AS events_update,
    bool_or(has_table_privilege(x.oid, o.events, 'DELETE'))          AS events_delete,
    bool_or(has_table_privilege(x.oid, o.events, 'TRUNCATE'))        AS events_truncate,
    bool_or(has_table_privilege(x.oid, o.events, 'TRIGGER'))         AS events_trigger,
    bool_or(has_any_column_privilege(x.oid, o.settings, 'INSERT, UPDATE')
            OR has_table_privilege(x.oid, o.settings, 'DELETE, TRUNCATE, TRIGGER'))
                                                                     AS settings_write,
    -- By column number: a name that does not exist would be an error.
    bool_or(EXISTS (SELECT 1 FROM pg_attribute a
                     WHERE a.attrelid IN (o.sessions, o.events)
                       AND a.attname IN ('id', 'created_at', 'closed_at')
                       AND has_column_privilege(x.oid, a.attrelid, a.attnum, 'INSERT, UPDATE'))
            OR EXISTS (SELECT 1 FROM pg_depend q JOIN pg_class sq ON sq.oid = q.objid
                        WHERE q.classid = 'pg_class'::regclass
                          AND q.refclassid = 'pg_class'::regclass
                          AND q.refobjid IN (o.sessions, o.events)
                          AND q.deptype IN ('a', 'i')
                          -- CASE: an error if evaluated for an index.
                          AND CASE WHEN sq.relkind = 'S'
                                   THEN has_sequence_privilege(x.oid, sq.oid, 'UPDATE') END))
                                                                     AS assigned_columns,
    bool_or(has_function_privilege(x.oid, o.purge_fn, 'EXECUTE'))    AS purge_execute,
    bool_or(EXISTS (SELECT 1 FROM pg_proc df
                     WHERE df.prosecdef
                       AND df.proowner IN (cs.relowner, ce.relowner, cm.relowner)
                       AND df.oid IS DISTINCT FROM o.purge_fn
                       AND has_function_privilege(x.oid, df.oid, 'EXECUTE')))
                                                                     AS owner_definer_fn,
    -- A view of the owner writes to the record tables with its privileges.
    -- Not the relations initdb created (PUBLIC may UPDATE pg_settings).
    bool_or(EXISTS (SELECT 1 FROM pg_class r
                     WHERE r.relkind IN ('r', 'p', 'v', 'm', 'f') AND r.oid >= 16384
                       AND r.relowner IN (cs.relowner, ce.relowner, cm.relowner)
                       AND r.oid NOT IN (o.sessions, o.events, o.settings)
                       AND (has_table_privilege(x.oid, r.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')
                            OR has_any_column_privilege(x.oid, r.oid, 'INSERT, UPDATE'))))
                                                                     AS owner_relation_write
  FROM o
  LEFT JOIN pg_class cs ON cs.oid = o.sessions
  LEFT JOIN pg_class ce ON ce.oid = o.events
  LEFT JOIN pg_class cm ON cm.oid = o.settings
  CROSS JOIN reachable x
)
SELECT
  o.sessions IS NOT NULL                                       AS has_sessions,
  o.events   IS NOT NULL                                       AS has_events,
  o.settings IS NOT NULL                                       AS has_settings,
  o.purge_fn IS NOT NULL                                       AS has_purge_fn,
  -- BEFORE INSERT OR UPDATE FOR EACH ROW (tgtype 1+2+4+16), without a WHEN
  -- clause or column list, ENABLE ALWAYS.
  EXISTS (SELECT 1 FROM pg_trigger t
           WHERE t.tgrelid = o.sessions AND t.tgname = 'radius_sessions_append_only'
             AND t.tgfoid = o.guard_fn AND t.tgenabled = 'A' AND t.tgtype = 23
             AND t.tgqual IS NULL AND t.tgattr::text = '')     AS guard_always,
  -- Running 0002 again brings back a guard function that lets nas_id change.
  strpos(pg.prosrc, 'NEW.nas_id IS DISTINCT FROM OLD.nas_id') > 0
                                                               AS guard_nas_id,
  EXISTS (SELECT 1 FROM pg_index i
           WHERE i.indrelid = o.sessions AND i.indexrelid = o.active_index
             AND i.indisunique AND i.indisvalid AND i.indnatts = 3
             AND i.indnkeyatts = 3 AND i.indnullsnotdistinct
             -- Columns by number (an expression is 0) and both spellings of
             -- the predicate: the role can SET quote_all_identifiers.
             AND EXISTS (SELECT 1 FROM pg_attribute a
                          WHERE a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                            AND a.attname = 'nas_ip')
             AND EXISTS (SELECT 1 FROM pg_attribute a
                          WHERE a.attrelid = i.indrelid AND a.attnum = i.indkey[1]
                            AND a.attname = 'nas_id')
             AND EXISTS (SELECT 1 FROM pg_attribute a
                          WHERE a.attrelid = i.indrelid AND a.attnum = i.indkey[2]
                            AND a.attname = 'session_id')
             AND pg_get_expr(i.indpred, i.indrelid) IN ('is_active', '"is_active"'))
                                                               AS active_index,
  -- Code or tables that act on the record tables whatever the grants say; the
  -- same rules as at the start of 0002_append_only.sql.
  (NOT EXISTS (SELECT 1 FROM pg_trigger t
                WHERE t.tgrelid IN (o.sessions, o.events) AND NOT t.tgisinternal
                  AND NOT (t.tgrelid = o.sessions
                           AND t.tgname = 'radius_sessions_append_only'))
   AND NOT EXISTS (SELECT 1 FROM pg_rewrite w
                    WHERE w.ev_class IN (o.sessions, o.events)))
                                                               AS no_extra_triggers,
  (NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid IN (o.sessions, o.events))
   AND NOT EXISTS (SELECT 1 FROM pg_constraint c
                    WHERE (c.conrelid IN (o.sessions, o.events) AND c.contype IN ('f', 'c'))
                       OR (c.confrelid IN (o.sessions, o.events) AND c.contype = 'f'))
   AND NOT EXISTS (SELECT 1 FROM pg_index i
                    WHERE i.indrelid IN (o.sessions, o.events)
                      AND (i.indisunique OR i.indisexclusion)
                      AND NOT (i.indisprimary AND i.indnatts = 1
                               AND EXISTS (SELECT 1 FROM pg_attribute a
                                            WHERE a.attrelid = i.indrelid
                                              AND a.attnum = i.indkey[0]
                                              AND a.attname = 'id'))
                      AND i.indexrelid IS DISTINCT FROM o.active_index)
   AND NOT EXISTS (SELECT 1 FROM pg_inherits i
                    WHERE i.inhrelid IN (o.sessions, o.events)
                       OR i.inhparent IN (o.sessions, o.events))
   -- Built-in functions, operators and types have no pg_depend row.
   AND NOT EXISTS (SELECT 1 FROM pg_depend d JOIN attached USING (classid, objid)
                    WHERE d.refclassid IN ('pg_proc'::regclass, 'pg_operator'::regclass,
                                           'pg_type'::regclass)))
                                                               AS no_extra_attachments,
  (ce.relnamespace = cs.relnamespace AND cm.relnamespace = cs.relnamespace
     AND pp.pronamespace = cs.relnamespace AND pg.pronamespace = cs.relnamespace)
                                                               AS one_schema,
  -- The columns the ingest statements write (accounting/postgres.rs).
  (has_table_privilege(o.sessions, 'SELECT')
     AND (SELECT bool_and(COALESCE(has_column_privilege(o.sessions, a.attnum, 'INSERT'), false))
            FROM unnest('{session_id, username, nas_ip, nas_id, framed_ip, start_time,
                          last_update, is_active}'::text[]) AS n(name)
            LEFT JOIN pg_attribute a ON a.attrelid = o.sessions AND a.attname = n.name)
     AND (SELECT bool_and(COALESCE(has_column_privilege(o.sessions, a.attnum, 'UPDATE'), false))
            FROM unnest('{username, framed_ip, start_time, last_update, is_active, stop_time,
                          session_time, input_octets, output_octets, input_packets,
                          output_packets, terminate_cause}'::text[]) AS n(name)
            LEFT JOIN pg_attribute a ON a.attrelid = o.sessions AND a.attname = n.name))
                                                               AS sessions_ingest,
  ((SELECT bool_and(COALESCE(has_column_privilege(o.events, a.attnum, 'INSERT'), false))
      FROM unnest('{timestamp, event_type, session_id, username, nas_ip, framed_ip,
                    session_time, input_octets, output_octets, input_packets, output_packets,
                    terminate_cause, nas_id, event_time, acct_delay_time}'::text[]) AS n(name)
      LEFT JOIN pg_attribute a ON a.attrelid = o.events AND a.attname = n.name)
     AND has_sequence_privilege(pg_get_serial_sequence(o.events::text, 'id'), 'USAGE'))
                                                               AS events_ingest,
  has_table_privilege(o.settings, 'SELECT')                    AS settings_read,
  -- An owner can drop the objects, disable the trigger or replace a function.
  pg_has_role(session_user, d.datdba,    'MEMBER')             AS owns_database,
  pg_has_role(session_user, ns.nspowner, 'MEMBER')             AS owns_schema,
  pg_has_role(session_user, cs.relowner, 'MEMBER')             AS owns_sessions,
  pg_has_role(session_user, ce.relowner, 'MEMBER')             AS owns_events,
  pg_has_role(session_user, cm.relowner, 'MEMBER')             AS owns_settings,
  pg_has_role(session_user, pg.proowner, 'MEMBER')             AS owns_guard_fn,
  pg_has_role(session_user, pp.proowner, 'MEMBER')             AS owns_purge_fn,
  f.*
FROM o
CROSS JOIN forbidden f
JOIN pg_database d        ON d.datname = current_database()
LEFT JOIN pg_class cs     ON cs.oid = o.sessions
LEFT JOIN pg_class ce     ON ce.oid = o.events
LEFT JOIN pg_class cm     ON cm.oid = o.settings
LEFT JOIN pg_namespace ns ON ns.oid = cs.relnamespace
LEFT JOIN pg_proc pg      ON pg.oid = o.guard_fn
LEFT JOIN pg_proc pp      ON pp.oid = o.purge_fn
"#;

/// A column of [`SQL_ROLE_FACTS`] and what to report when it fails. Labels
/// are static: no role name, value or quote character.
type Check = (&'static str, &'static str);

const SETTINGS_READ: &str = "settings_read";

/// Objects the ingest statements and the check need (must be true). An
/// object is also "not found" when the role lacks USAGE on its schema.
const PRESENCE: &[Check] = &[
    (
        "has_sessions",
        "table radius_sessions not found in search_path",
    ),
    (
        "has_events",
        "table radius_accounting_events not found in search_path",
    ),
    (
        "has_settings",
        "table radius_accounting_settings not found in search_path",
    ),
    (
        "has_purge_fn",
        "function radius_accounting_purge() not found in search_path",
    ),
];

/// Properties of those objects (must be true); reported once all exist.
const SHAPE: &[Check] = &[
    (
        "guard_always",
        "trigger radius_sessions_append_only is missing, altered or not ENABLE ALWAYS",
    ),
    (
        "guard_nas_id",
        "function radius_sessions_append_only() is not the one of 0003_nas_identity.sql",
    ),
    (
        "active_index",
        "unique index radius_sessions_active_nas_session is missing or altered",
    ),
    (
        "one_schema",
        "the accounting tables and functions are not all in one schema",
    ),
];

/// Objects on the record tables that the migrations did not create (must be
/// absent: true). Reported once the schema is complete; applying the
/// migrations again does not remove them.
const EXTRA: &[Check] = &[
    ("no_extra_triggers", "a trigger or rule"),
    (
        "no_extra_attachments",
        "a policy, foreign key from or to them, CHECK constraint, unique index, parent or child \
         table, or use of a function, operator or type that is not built in",
    ),
];

const OLD_VERSION: &str = "radius_accounting_settings.schema_version is missing or too old";

/// Privileges ingest needs (must be true).
const REQUIRED: &[Check] = &[
    (
        "sessions_ingest",
        "SELECT on radius_sessions, or INSERT or UPDATE on the columns the server writes",
    ),
    (
        "events_ingest",
        "INSERT on the columns of radius_accounting_events the server writes, or USAGE on \
         its id sequence",
    ),
    (SETTINGS_READ, "SELECT on radius_accounting_settings"),
];

/// Ways the role could change, erase, divert or misdate records (must be
/// false).
pub(crate) const FORBIDDEN: &[Check] = &[
    ("is_superuser", "is a superuser"),
    ("bypass_rls", "has BYPASSRLS"),
    ("create_role", "has CREATEROLE"),
    ("write_server_files", "is a member of pg_write_server_files"),
    (
        "execute_server_program",
        "is a member of pg_execute_server_program",
    ),
    ("set_replication_role", "can SET session_replication_role"),
    ("alter_system", "can ALTER SYSTEM SET a server parameter"),
    ("database_create", "can CREATE in the database"),
    (
        "other_schema_create",
        "owns or can CREATE in a schema other than the accounting schema",
    ),
    ("owns_database", "is a member of the database owner"),
    (
        "owns_schema",
        "is a member of the owner of the accounting schema",
    ),
    (
        "owns_sessions",
        "is a member of the owner of radius_sessions",
    ),
    (
        "owns_events",
        "is a member of the owner of radius_accounting_events",
    ),
    (
        "owns_settings",
        "is a member of the owner of radius_accounting_settings",
    ),
    (
        "owns_guard_fn",
        "is a member of the owner of radius_sessions_append_only()",
    ),
    (
        "owns_purge_fn",
        "is a member of the owner of radius_accounting_purge()",
    ),
    // After upgrade_single_role.sql the role owns the tables in the old
    // schema (not the schema itself) until that is dropped. Not
    // for a role shared with auth_backend that only has grants on its tables.
    ("owns_objects", "owns objects in the database"),
    ("schema_create", "can CREATE in the accounting schema"),
    ("sessions_delete", "can DELETE radius_sessions"),
    ("sessions_truncate", "can TRUNCATE radius_sessions"),
    ("sessions_trigger", "can create triggers on radius_sessions"),
    ("events_update", "can UPDATE radius_accounting_events"),
    ("events_delete", "can DELETE radius_accounting_events"),
    ("events_truncate", "can TRUNCATE radius_accounting_events"),
    (
        "events_trigger",
        "can create triggers on radius_accounting_events",
    ),
    ("settings_write", "can write radius_accounting_settings"),
    // Forging these changes no stored record, but gives a new one a false
    // database time, or takes ids that later inserts then collide with.
    (
        "assigned_columns",
        "can set id, created_at or closed_at of an accounting record",
    ),
    ("purge_execute", "can EXECUTE radius_accounting_purge()"),
    (
        "owner_definer_fn",
        "can EXECUTE a SECURITY DEFINER function of the owner of the accounting tables",
    ),
    (
        "owner_relation_write",
        "can write another table or view of the owner of the accounting tables",
    ),
];

/// The row of [`SQL_ROLE_FACTS`], by column name. `None` (SQL NULL) and an
/// absent name are both "unknown".
#[derive(Debug, Clone, Default)]
pub(crate) struct RoleFacts(BTreeMap<&'static str, Option<bool>>);

impl RoleFacts {
    /// Read every checked column.
    ///
    /// # Errors
    /// The column is absent or not a boolean (a query/table mismatch).
    pub(crate) fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        [PRESENCE, SHAPE, EXTRA, REQUIRED, FORBIDDEN]
            .into_iter()
            .flatten()
            .map(|(column, _)| Ok((*column, row.try_get(*column)?)))
            .collect::<Result<_, _>>()
            .map(RoleFacts)
    }

    /// Whether `column` is known to be `value`.
    fn is(&self, column: &str, value: bool) -> bool {
        self.0.get(column).copied().flatten() == Some(value)
    }

    /// Whether [`SQL_SCHEMA_VERSION`] can be run by this role.
    pub(crate) fn can_read_version(&self) -> bool {
        PRESENCE.iter().all(|(column, _)| self.is(column, true)) && self.is(SETTINGS_READ, true)
    }

    /// The labels of `checks` whose column is not known to be `expected`.
    fn failing(&self, checks: &[Check], expected: bool) -> Vec<&'static str> {
        checks
            .iter()
            .filter(|(column, _)| !self.is(column, expected))
            .map(|(_, label)| *label)
            .collect()
    }
}

/// Missing or unusable schema objects. An unreadable version is reported by
/// [`missing_grants`] instead when the role simply lacks SELECT.
fn schema_problems(facts: &RoleFacts, version: Option<i32>) -> Vec<&'static str> {
    let missing = facts.failing(PRESENCE, true);
    if !missing.is_empty() {
        return missing;
    }
    let mut problems = facts.failing(SHAPE, true);
    if facts.can_read_version() && version.is_none_or(|v| v < SCHEMA_VERSION) {
        problems.push(OLD_VERSION);
    }
    problems
}

/// Privileges ingest needs that the role does not have.
fn missing_grants(facts: &RoleFacts) -> Vec<&'static str> {
    facts.failing(REQUIRED, true)
}

/// Ways the role can change or erase stored records.
fn violations(facts: &RoleFacts) -> Vec<&'static str> {
    facts.failing(FORBIDDEN, false)
}

/// A store the server may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreCheck {
    /// Why the role is not append-only; empty unless
    /// `accounting_database.allow_privileged_role` let it through.
    pub violations: Vec<&'static str>,
}

/// Why the server refuses the accounting database. Messages hold static
/// text only: no role name, password or stored value.
#[derive(Debug, Error)]
pub enum StoreCheckError {
    /// The migrations were not (all) applied. Never opt-outable.
    #[error(
        "accounting schema not ready: {}; apply \
         crates/radius-server/migrations/accounting/0002_append_only.sql and \
         0003_nas_identity.sql as the owner role (0001_accounting_tables.sql first on an \
         empty database), then grants.sql; if the \
         server itself created the tables, use upgrade_single_role.sql instead \
         (docs/docs/backends/POSTGRES_INTEGRATION.md, Upgrading from a single role)",
        .0.join(", ")
    )]
    Schema(Vec<&'static str>),
    /// Something on the record tables could erase, rewrite or refuse records
    /// whatever the grants say. Never opt-outable.
    #[error(
        "radius_sessions or radius_accounting_events carries an object the migrations did not \
         create: {}; review it, then drop it as the owner role or a superuser \
         (crates/radius-server/migrations/accounting/0002_append_only.sql names each one when \
         run again, then run 0003_nas_identity.sql; allow_privileged_role does not apply)",
        .0.join("; ")
    )]
    Unexpected(Vec<&'static str>),
    /// Ingest would fail on the first packet. Never opt-outable.
    #[error(
        "the accounting_database role lacks {}; apply \
         crates/radius-server/migrations/accounting/grants.sql",
        .0.join(", ")
    )]
    MissingGrants(Vec<&'static str>),
    /// The role could change or erase records (NIST SP 800-53 AU-9).
    #[error(
        "the accounting_database role is not append-only: {}; grant it only what \
         crates/radius-server/migrations/accounting/grants.sql grants (after \
         upgrade_single_role.sql, first back up and drop the old schema it names), or set \
         accounting_database.allow_privileged_role = true (not recommended, \
         NIST SP 800-53 AU-9)",
        .0.join(", ")
    )]
    Privileged(Vec<&'static str>),
    /// The check itself failed, so nothing is known about the role.
    #[error("accounting role check failed (PostgreSQL 15 or later is needed): {0}")]
    Query(#[from] sqlx::Error),
}

/// Decide whether the store may be used. Schema problems, unexpected objects
/// and missing grants win over violations and ignore `allow_privileged_role`.
pub(crate) fn evaluate(
    facts: &RoleFacts,
    version: Option<i32>,
    allow_privileged_role: bool,
) -> Result<StoreCheck, StoreCheckError> {
    let problems = schema_problems(facts, version);
    if !problems.is_empty() {
        return Err(StoreCheckError::Schema(problems));
    }
    let unexpected = facts.failing(EXTRA, true);
    if !unexpected.is_empty() {
        return Err(StoreCheckError::Unexpected(unexpected));
    }
    let missing = missing_grants(facts);
    if !missing.is_empty() {
        return Err(StoreCheckError::MissingGrants(missing));
    }
    let violations = violations(facts);
    if !violations.is_empty() && !allow_privileged_role {
        return Err(StoreCheckError::Privileged(violations));
    }
    Ok(StoreCheck { violations })
}

/// `grants.sql` as shipped, for the tests.
#[cfg(test)]
pub(crate) const GRANTS: &str = include_str!("../../migrations/accounting/grants.sql");

/// The upgrade from the single-role layout, as shipped, for the tests.
#[cfg(test)]
pub(crate) const UPGRADE: &str =
    include_str!("../../migrations/accounting/upgrade_single_role.sql");

/// `upgrade_single_role.sql` as psql would send it: files included, variables
/// quoted, other meta-commands (settings and messages) left out.
#[cfg(test)]
pub(crate) fn render_upgrade_for_test(
    schema: &str,
    writer: &str,
    owner: &str,
    retention: &str,
) -> String {
    let mut sql = String::new();
    for line in UPGRADE.lines() {
        let text = match line.strip_prefix("\\ir ") {
            Some("0001_accounting_tables.sql") => MIGRATION_TABLES,
            Some("0002_append_only.sql") => MIGRATION_APPEND_ONLY,
            Some("0003_nas_identity.sql") => MIGRATION_NAS_IDENTITY,
            Some("grants.sql") => GRANTS,
            Some(other) => panic!("unknown file {other}"),
            None if line.starts_with('\\') => continue,
            None => line,
        };
        sql.push_str(text);
        sql.push('\n');
    }
    for (name, value) in [
        ("acct_schema", schema),
        ("old_schema", &format!("{schema}_old")),
        ("writer_role", writer),
        ("owner_role", owner),
        ("retention_role", retention),
    ] {
        sql = sql
            .replace(&format!(":\"{name}\""), &format!("\"{value}\""))
            .replace(&format!(":'{name}'"), &format!("'{value}'"));
    }
    sql
}

/// `grants.sql` with its three psql variables replaced by quoted
/// identifiers, so a live test can run the shipped file without psql.
#[cfg(test)]
pub(crate) fn render_grants_for_test(schema: &str, writer: &str, retention: &str) -> String {
    let quoted = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    GRANTS
        .replace(":\"acct_schema\"", &quoted(schema))
        .replace(":\"writer_role\"", &quoted(writer))
        .replace(":\"retention_role\"", &quoted(retention))
}

#[cfg(test)]
mod live_tests;

#[cfg(test)]
mod tests {
    use super::*;

    const WRITER_VAR: &str = ":\"writer_role\"";
    const RETENTION_VAR: &str = ":\"retention_role\"";

    /// The facts of a correctly granted writer.
    fn good() -> RoleFacts {
        let required = [PRESENCE, SHAPE, EXTRA, REQUIRED].into_iter().flatten();
        RoleFacts(
            required
                .map(|(column, _)| (*column, Some(true)))
                .chain(FORBIDDEN.iter().map(|(column, _)| (*column, Some(false))))
                .collect(),
        )
    }

    fn with(column: &'static str, value: Option<bool>) -> RoleFacts {
        let mut facts = good();
        facts.0.insert(column, value);
        facts
    }

    fn check(facts: &RoleFacts, allow: bool) -> Result<StoreCheck, StoreCheckError> {
        evaluate(facts, Some(SCHEMA_VERSION), allow)
    }

    /// SQL text without comments, whitespace collapsed.
    fn normalized(sql: &str) -> String {
        sql.lines()
            .map(|line| line.split("--").next().unwrap_or_default())
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn a_granted_writer_passes() {
        for allow in [false, true] {
            assert!(check(&good(), allow).unwrap().violations.is_empty());
        }
    }

    #[test]
    fn each_forbidden_privilege_is_a_violation() {
        for (column, label) in FORBIDDEN {
            for value in [Some(true), None] {
                let facts = with(column, value);
                assert_eq!(violations(&facts), [*label], "{column}");
                assert!(
                    matches!(check(&facts, false), Err(StoreCheckError::Privileged(v)) if v == [*label]),
                    "{column} must refuse startup"
                );
                assert_eq!(check(&facts, true).unwrap().violations, [*label]);
            }
        }
    }

    #[test]
    fn each_schema_problem_is_refused_even_with_the_opt_out() {
        for (column, label) in PRESENCE.iter().chain(SHAPE) {
            for value in [Some(false), None] {
                let facts = with(column, value);
                for allow in [false, true] {
                    assert!(
                        matches!(check(&facts, allow), Err(StoreCheckError::Schema(v)) if v == [*label]),
                        "{column} must be a schema problem"
                    );
                }
            }
        }
    }

    #[test]
    fn each_unexpected_object_is_refused_even_with_the_opt_out() {
        for (column, label) in EXTRA {
            for value in [Some(false), None] {
                let facts = with(column, value);
                for allow in [false, true] {
                    let error = check(&facts, allow).unwrap_err();
                    // SEC-007: applying the files again would not help.
                    let text = error.to_string();
                    assert!(text.contains("review it, then drop it"), "{text}");
                    assert!(!text.contains("; apply"), "{text}");
                    assert!(
                        matches!(error, StoreCheckError::Unexpected(v) if v == [*label]),
                        "{column} must be an unexpected object"
                    );
                }
            }
        }
    }

    #[test]
    fn an_old_or_unknown_schema_version_is_refused() {
        for version in [None, Some(0), Some(SCHEMA_VERSION - 1)] {
            for allow in [false, true] {
                assert!(matches!(
                    evaluate(&good(), version, allow),
                    Err(StoreCheckError::Schema(v)) if v == [OLD_VERSION]
                ));
            }
        }
        assert!(evaluate(&good(), Some(SCHEMA_VERSION + 1), false).is_ok());
    }

    #[test]
    fn each_missing_grant_is_refused_even_with_the_opt_out() {
        for (column, label) in REQUIRED {
            for value in [Some(false), None] {
                let facts = with(column, value);
                // The version cannot be read without SELECT on settings.
                let version = facts.can_read_version().then_some(SCHEMA_VERSION);
                for allow in [false, true] {
                    assert!(
                        matches!(
                            evaluate(&facts, version, allow),
                            Err(StoreCheckError::MissingGrants(v)) if v == [*label]
                        ),
                        "{column} must be a missing grant"
                    );
                }
            }
        }
    }

    #[test]
    fn schema_problems_then_missing_grants_win_over_violations() {
        let mut facts = with("sessions_delete", Some(true));
        facts.0.insert("sessions_ingest", Some(false));
        assert!(matches!(
            check(&facts, false),
            Err(StoreCheckError::MissingGrants(_))
        ));
        facts.0.insert("guard_always", Some(false));
        assert!(matches!(
            check(&facts, false),
            Err(StoreCheckError::Schema(_))
        ));
        // Nothing known at all: refused.
        assert!(check(&RoleFacts::default(), true).is_err());
    }

    #[test]
    fn messages_name_the_fix_and_hold_no_quotes() {
        let labels = |checks: &[Check]| checks.iter().map(|(_, l)| *l).collect::<Vec<_>>();
        let dir = "crates/radius-server/migrations/accounting/";
        let cases = [
            (
                StoreCheckError::Schema(labels(PRESENCE)),
                "0002_append_only.sql",
            ),
            (StoreCheckError::Schema(labels(SHAPE)), "grants.sql"),
            (
                StoreCheckError::Schema(labels(SHAPE)),
                "upgrade_single_role.sql",
            ),
            (
                StoreCheckError::Unexpected(labels(EXTRA)),
                "allow_privileged_role does not apply",
            ),
            (
                StoreCheckError::Privileged(labels(FORBIDDEN)),
                "drop the old schema",
            ),
            (
                StoreCheckError::MissingGrants(labels(REQUIRED)),
                "grants.sql",
            ),
            (
                StoreCheckError::Privileged(labels(FORBIDDEN)),
                "accounting_database.allow_privileged_role",
            ),
        ];
        for (error, names) in cases {
            let text = error.to_string();
            assert!(text.contains(names), "{text}");
            assert!(text.contains(dir), "{text}");
            assert!(!text.contains(['\'', '"', '\n']), "{text}");
        }
    }

    /// Every checked column is produced by the query, and every forbidden
    /// privilege is evaluated from the login role, not `current_user`.
    #[test]
    fn role_facts_query_produces_every_column() {
        let sql = normalized(SQL_ROLE_FACTS);
        for (column, _) in [PRESENCE, SHAPE, EXTRA, REQUIRED, FORBIDDEN]
            .into_iter()
            .flatten()
        {
            let alias = format!(" AS {column}");
            assert!(
                sql.contains(&format!("{alias},")) || sql.contains(&format!("{alias} FROM")),
                "{column}"
            );
        }
        assert!(sql.contains("pg_has_role(session_user, x.oid, 'MEMBER')"));
        let forbidden = sql
            .split("forbidden AS (")
            .nth(1)
            .and_then(|rest| rest.split("CROSS JOIN reachable x").next())
            .unwrap();
        for call in forbidden.split("_privilege(").skip(1) {
            assert!(call.starts_with("x.oid, "), "{call}");
        }
        assert_eq!(
            sql.matches("pg_has_role(").count(),
            sql.matches("pg_has_role(session_user, ").count()
        );
    }

    /// The migrations run unchanged from psql and through sqlx: no psql
    /// meta-command or variable, no transaction control.
    #[test]
    fn migrations_are_plain_sql() {
        for sql in [
            MIGRATION_TABLES,
            MIGRATION_APPEND_ONLY,
            MIGRATION_NAS_IDENTITY,
        ] {
            for line in sql.lines() {
                assert!(!line.trim_start().starts_with('\\'), "{line}");
            }
            let sql = normalized(sql);
            for token in [":'", ":\"", "COMMIT", "ROLLBACK", "BEGIN;", "START TRANS"] {
                assert!(!sql.contains(token), "{token}");
            }
        }
    }

    #[test]
    fn append_only_migration_holds_the_guards() {
        let sql = normalized(MIGRATION_APPEND_ONLY);
        for text in [
            "BEFORE INSERT OR UPDATE ON radius_sessions FOR EACH ROW",
            "ENABLE ALWAYS TRIGGER radius_sessions_append_only",
            "SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'",
            "RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'",
            "OR NEW.nas_ip IS DISTINCT FROM OLD.nas_ip",
            "ALTER FUNCTION radius_accounting_purge() SET search_path = pg_catalog, %I, pg_temp",
            "REVOKE ALL ON FUNCTION radius_accounting_purge() FROM PUBLIC",
            "ON radius_sessions (nas_ip, session_id) WHERE is_active",
            "VALUES (true, 2)",
            "GREATEST(s.schema_version, 2)",
        ] {
            assert!(sql.contains(text), "{text}");
        }
    }

    #[test]
    fn nas_identity_migration_keeps_the_guard() {
        let sql = normalized(MIGRATION_NAS_IDENTITY);
        let version = format!(
            "SET schema_version = {SCHEMA_VERSION} WHERE schema_version < {SCHEMA_VERSION};"
        );
        for text in [
            "OR NEW.nas_id IS DISTINCT FROM OLD.nas_id",
            "ON radius_sessions (nas_ip, nas_id, session_id) NULLS NOT DISTINCT WHERE is_active",
            version.as_str(),
        ] {
            assert!(sql.contains(text), "{text}");
        }
        // The guard function is the one of 0002 but for nas_id.
        let guard = |sql: &str| {
            let sql = normalized(sql);
            let from = sql
                .find("CREATE OR REPLACE FUNCTION radius_sessions_append_only()")
                .unwrap();
            let body = &sql[from..];
            body[..body.find("END $$;").unwrap()].to_string()
        };
        assert_eq!(
            guard(MIGRATION_NAS_IDENTITY)
                .replace(" OR NEW.nas_id IS DISTINCT FROM OLD.nas_id", "")
                .replace(
                    "session_id, nas_ip and nas_id cannot",
                    "session_id and nas_ip cannot"
                ),
            guard(MIGRATION_APPEND_ONLY)
        );
    }

    /// The whole grant list, so any added privilege fails this test.
    #[test]
    fn grants_are_least_privilege() {
        let sql = normalized(GRANTS);
        let grants: Vec<&str> = sql
            .split(';')
            .map(str::trim)
            .filter(|statement| statement.starts_with("GRANT "))
            .collect();
        let to = |what: &str, role: &str| format!("GRANT {what} TO {role}");
        let schema = "USAGE ON SCHEMA :\"acct_schema\"";
        assert_eq!(
            grants,
            [
                to(schema, WRITER_VAR),
                to("SELECT ON TABLE radius_sessions", WRITER_VAR),
                to(
                    "INSERT (session_id, username, nas_ip, nas_id, framed_ip, start_time, \
                     last_update, is_active) ON TABLE radius_sessions",
                    WRITER_VAR
                ),
                to(
                    "UPDATE (username, framed_ip, start_time, last_update, is_active, stop_time, \
                     session_time, input_octets, output_octets, input_packets, output_packets, \
                     terminate_cause) ON TABLE radius_sessions",
                    WRITER_VAR
                ),
                to(
                    "INSERT (timestamp, event_type, session_id, username, nas_ip, framed_ip, \
                     session_time, input_octets, output_octets, input_packets, output_packets, \
                     terminate_cause, nas_id, event_time, acct_delay_time) \
                     ON TABLE radius_accounting_events",
                    WRITER_VAR
                ),
                to(
                    "USAGE ON SEQUENCE radius_accounting_events_id_seq",
                    WRITER_VAR
                ),
                to("SELECT ON TABLE radius_accounting_settings", WRITER_VAR),
                to(schema, RETENTION_VAR),
                to(
                    "EXECUTE ON FUNCTION radius_accounting_purge()",
                    RETENTION_VAR
                ),
            ]
        );
    }

    #[test]
    fn grants_use_only_the_three_variables() {
        assert!(!GRANTS.lines().any(|line| line.starts_with('\\')));
        let rendered = render_grants_for_test("s", "w\"x", "r");
        assert!(!rendered.contains(":\""));
        assert!(!rendered.contains(":'"));
        assert!(rendered.contains("GRANT SELECT ON TABLE radius_sessions TO \"w\"\"x\";"));
    }

    /// The column lists of `grants.sql` are the ones the startup check
    /// requires, and the REVOKE that removes older, wider grants comes first.
    #[test]
    fn granted_columns_are_the_required_columns() {
        let (grants, facts) = (normalized(GRANTS), normalized(SQL_ROLE_FACTS));
        let lists: Vec<&str> = ["GRANT INSERT (", "GRANT UPDATE ("]
            .into_iter()
            .flat_map(|start| grants.split(start).skip(1))
            .filter_map(|rest| rest.split(')').next())
            .collect();
        assert_eq!(lists.len(), 3);
        for list in lists {
            assert!(facts.contains(&format!("'{{{list}}}'::text[]")), "{list}");
            for column in ["id", "created_at", "updated_at", "closed_at"] {
                assert!(!list.split(", ").any(|c| c == column), "{column}");
            }
        }
        let revoke = "REVOKE ALL ON TABLE radius_sessions, radius_accounting_events, \
                      radius_accounting_settings FROM PUBLIC, :\"writer_role\"";
        let revoked = grants.find(revoke).expect("REVOKE ALL");
        assert!(revoked < grants.find("GRANT ").unwrap());
    }

    /// The upgrade reads rows only after its checks, under a lock, commits
    /// only a compared copy, and neither adopts nor drops the old objects.
    #[test]
    fn upgrade_checks_then_copies_then_compares() {
        let sql = normalized(UPGRADE);
        let mut from = 0;
        for step in [
            "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE; SET LOCAL search_path = pg_catalog, pg_temp;",
            "a role or schema name is too long",
            "writer_role still has sessions",
            "RENAME TO :\"old_schema\"",
            "LOCK TABLE ONLY :\"old_schema\".radius_sessions, ONLY",
            "\\ir 0001_accounting_tables.sql RESET ROLE; SET LOCAL search_path = pg_catalog, pg_temp;",
            "the two old tables were not found",
            "the old tables are not as the server created them",
            "writer_role owns objects outside",
            "FROM ONLY :\"old_schema\".radius_sessions ORDER",
            "FROM ONLY :\"old_schema\".radius_accounting_events;",
            "EXCEPT ALL",
            "\\ir 0002_append_only.sql",
            "\\ir 0003_nas_identity.sql",
            "\\ir grants.sql SET LOCAL search_path = pg_catalog, pg_temp;",
            "ALTER SCHEMA :\"old_schema\" OWNER TO CURRENT_USER;",
            "another role still has access to the old schema'; END IF; END $$; COMMIT;",
            "\\echo 'Upgrade committed.",
        ] {
            let at = sql[from..].find(step);
            from += at.unwrap_or_else(|| panic!("missing or out of order: {step}")) + step.len();
        }
        assert_eq!(
            sql.matches("COMMIT;").count(),
            2,
            "one, and one in the advice"
        );
        let statements = sql.split("\\echo").next().unwrap();
        for word in ["DROP SCHEMA", "OWNER TO radius", "REASSIGN"] {
            assert!(!statements.contains(word), "{word}");
        }
        // The copied columns are every column of 0001 but the new ones.
        for table in ["radius_sessions", "radius_accounting_events"] {
            let body = MIGRATION_TABLES
                .split(&format!("CREATE TABLE IF NOT EXISTS {table} ("))
                .nth(1)
                .and_then(|rest| rest.split("\n);").next())
                .unwrap();
            let list = sql
                .split(&format!("INSERT INTO :\"acct_schema\".{table} ("))
                .nth(1)
                .and_then(|rest| rest.split(')').next())
                .unwrap();
            let copied: Vec<&str> = list.split(',').map(str::trim).collect();
            for line in body.lines().filter(|line| !line.trim().is_empty()) {
                let column = line.split_whitespace().next().unwrap();
                let assigned = (table, column) == ("radius_sessions", "id");
                assert_eq!(copied.contains(&column), !assigned, "{table}.{column}");
            }
        }
        let rendered = render_upgrade_for_test("s", "w", "o", "r");
        assert!(
            !rendered.contains(":\"") && !rendered.contains(":'") && !rendered.contains("\n\\")
        );
    }

    /// The header of grants.sql sends an upgrade to the script.
    #[test]
    fn grants_header_points_to_the_upgrade() {
        assert!(GRANTS.contains("upgrade_single_role.sql"));
        let steps = GRANTS.lines().filter_map(|line| line.strip_prefix("--   "));
        for step in steps {
            assert!(
                !step.contains("OWNER TO") && !step.contains("REASSIGN"),
                "{step}"
            );
        }
    }

    /// The migration looks for foreign objects before it changes a table.
    #[test]
    fn migration_checks_attachments_first() {
        let sql = normalized(MIGRATION_APPEND_ONLY);
        let check = sql
            .find("RAISE EXCEPTION 'the accounting tables carry")
            .unwrap();
        assert!(check < sql.find("CREATE UNIQUE INDEX").unwrap());
        let path = "set_config('search_path', 'pg_catalog, pg_temp', true)";
        assert!(sql.find(path).unwrap() < sql.find("string_agg(").unwrap());
        for catalog in [
            "pg_trigger",
            "pg_rewrite",
            "pg_policy",
            "pg_inherits",
            "pg_depend",
            "pg_constraint",
            "pg_index",
        ] {
            let from = format!("FROM {catalog} ");
            assert!(sql[..check].contains(&from), "{catalog}");
            assert!(normalized(SQL_ROLE_FACTS).contains(&from), "{catalog}");
        }
    }
}
