-- usg-radius PostgreSQL accounting: least-privilege grants (NIST SP 800-53
-- AU-9, AC-5, AC-6). A psql script with three variables; run it as a
-- superuser (or as the owner role) after every migration. Re-running it
-- removes any other privilege the two roles held on these objects, including
-- table-wide INSERT or UPDATE from an earlier version of this file.
--
--   acct_schema     the accounting schema
--   writer_role     the server's role (accounting_database.connection.username)
--   retention_role  the role that runs radius_accounting_purge()
--
-- Roles, once per cluster (the owner is NOLOGIN; a DBA uses it by SET ROLE;
-- give the retention role LOGIN only if a scheduler connects as it: external
-- cron does, and pg_cron does by default):
--
--   CREATE ROLE radius_acct_owner NOLOGIN;
--   CREATE ROLE radius_acct LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS;
--   \password radius_acct
--   CREATE ROLE radius_acct_retention NOLOGIN;
--   CREATE SCHEMA radius_acct AUTHORIZATION radius_acct_owner;
--   ALTER ROLE radius_acct SET search_path = radius_acct;
--
-- Schema and grants, as a superuser in this directory. psql -1 (one
-- transaction) works only with -f or -c, so save these lines as install.sql:
--
--   SET ROLE radius_acct_owner;
--   SET search_path = radius_acct;
--   \i 0001_accounting_tables.sql
--   \i 0002_append_only.sql
--   \i 0003_nas_identity.sql
--   RESET ROLE;
--   \i grants.sql
--
-- and run:
--
--   psql -X -1 -v ON_ERROR_STOP=1 -v acct_schema=radius_acct
--        -v writer_role=radius_acct -v retention_role=radius_acct_retention
--        -f install.sql
--
-- Upgrade from schema version 2 (0001 and 0002 applied, no nas_id column): stop
-- every server that uses the database, run the same install.sql, start the new
-- server. A server that expects version 2 does not work with version 3, nor
-- the other way round.
--
-- Upgrade from a single role that owns the tables: do not hand its objects to
-- the owner role (ALTER ... OWNER TO, REASSIGN OWNED). It could have left code
-- on them that would then run with the owner's privileges. Run
-- upgrade_single_role.sql, which copies the rows and applies all three files.
--
-- The writer must own nothing in the database and not be able to CREATE there,
-- or it could point its search_path at tables of its own. The server refuses
-- such a role. A cluster upgraded from PostgreSQL 14 or earlier may need, as a superuser:
--
--   REVOKE CREATE ON SCHEMA public FROM PUBLIC;

SET search_path = :"acct_schema";

REVOKE ALL ON TABLE radius_sessions, radius_accounting_events, radius_accounting_settings
    FROM PUBLIC, :"writer_role", :"retention_role";
REVOKE ALL ON SEQUENCE radius_sessions_id_seq, radius_accounting_events_id_seq
    FROM PUBLIC, :"writer_role", :"retention_role";
REVOKE ALL ON FUNCTION radius_accounting_purge()
    FROM PUBLIC, :"writer_role", :"retention_role";
REVOKE CREATE ON SCHEMA :"acct_schema" FROM PUBLIC, :"writer_role", :"retention_role";

-- The server: insert events, insert and update sessions (the trigger refuses
-- closed rows), read the schema version. No DELETE, TRUNCATE or TRIGGER. Only
-- the columns the server writes: id, created_at, updated_at and closed_at are
-- the database's, and session_id, nas_ip and nas_id are fixed once inserted.
GRANT USAGE ON SCHEMA :"acct_schema" TO :"writer_role";
GRANT SELECT ON TABLE radius_sessions TO :"writer_role";
GRANT INSERT (session_id, username, nas_ip, nas_id, framed_ip, start_time, last_update, is_active)
    ON TABLE radius_sessions TO :"writer_role";
GRANT UPDATE (username, framed_ip, start_time, last_update, is_active, stop_time, session_time,
              input_octets, output_octets, input_packets, output_packets, terminate_cause)
    ON TABLE radius_sessions TO :"writer_role";
GRANT INSERT (timestamp, event_type, session_id, username, nas_ip, framed_ip, session_time,
              input_octets, output_octets, input_packets, output_packets, terminate_cause,
              nas_id, event_time, acct_delay_time)
    ON TABLE radius_accounting_events TO :"writer_role";
GRANT USAGE ON SEQUENCE radius_accounting_events_id_seq TO :"writer_role";
GRANT SELECT ON TABLE radius_accounting_settings TO :"writer_role";

-- Retention: run the purge function, nothing else.
GRANT USAGE ON SCHEMA :"acct_schema" TO :"retention_role";
GRANT EXECUTE ON FUNCTION radius_accounting_purge() TO :"retention_role";
