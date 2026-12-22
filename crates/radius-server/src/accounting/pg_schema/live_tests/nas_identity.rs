//! Live tests of migration 3: NAS identity, Accounting-On and event times
//! (RFC 2866 5.1, 5.2, 5.13). Same setup as the parent module.

use super::regressions::{self, success};
use super::{
    CLOSED_ROWS, COUNT_EVENTS, COUNT_SESSIONS, MIGRATION_APPEND_ONLY, MIGRATION_NAS_IDENTITY,
    MIGRATION_TABLES, OLD_VERSION, SESSION, SHAPE, Store, StoreCheckError, USER, WRITER,
    assert_refused, execute, nas, ok, packet, role_violations, run,
};
use crate::accounting::AccountingHandler;
use crate::accounting::postgres::PostgresAccountingHandler;
use radius_proto::attributes::AttributeType;
use radius_proto::{Attribute, Packet};
use std::net::IpAddr;
use std::sync::Arc;

/// `session|nas_ip|nas_id|active`, one per session row.
const ROWS: &str = "SELECT coalesce(string_agg(concat_ws('|', session_id, host(nas_ip), \
     coalesce(nas_id, 'NULL'), is_active), ',' ORDER BY id), '') FROM @s.radius_sessions";

/// A packet of the NAS that calls itself `nas`, sent `delay` seconds late.
fn from_nas(nas: &str, delay: u32) -> Packet {
    let mut packet = packet();
    for (kind, value) in [
        (AttributeType::NasIdentifier, nas.as_bytes().to_vec()),
        (AttributeType::AcctDelayTime, delay.to_be_bytes().to_vec()),
    ] {
        packet.add_attribute(Attribute::new(kind as u8, value).unwrap());
    }
    packet
}

fn other_source() -> IpAddr {
    IpAddr::from([192, 0, 2, 41])
}

async fn start_at(handler: &PostgresAccountingHandler, id: &str, source: IpAddr, packet: &Packet) {
    success(
        "Start",
        handler.handle_start(id, USER, source, packet).await,
    );
}

async fn stop_at(handler: &PostgresAccountingHandler, id: &str, source: IpAddr, packet: &Packet) {
    success("Stop", handler.handle_stop(id, USER, source, packet).await);
}

async fn on(handler: &PostgresAccountingHandler, source: IpAddr, packet: &Packet) {
    success(
        "Accounting-On",
        handler.handle_accounting_on(source, packet).await,
    );
}

// RFC 2866 5.1: Accounting-On closes what the NAS had open before it, and
// nothing that started after it, nothing of a sibling behind the same source
// address, and nothing of another client that uses the same name.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn accounting_on_closes_only_the_nas_earlier_sessions() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start_at(&handler, "old", nas(), &from_nas("a", 100)).await;
        start_at(&handler, "new", nas(), &from_nas("a", 10)).await;
        start_at(&handler, "old", nas(), &from_nas("b", 100)).await;
        start_at(&handler, "old", other_source(), &from_nas("a", 100)).await;

        on(&handler, nas(), &from_nas("a", 50)).await;
        assert_eq!(
            store.read(ROWS).await,
            "old|192.0.2.40|id:a|f,new|192.0.2.40|id:a|t,\
             old|192.0.2.40|id:b|t,old|192.0.2.41|id:a|t"
        );
        // The session ended when the NAS restarted, not when that arrived.
        let ended = "SELECT (r.stop_time = e.event_time)::text FROM @s.radius_sessions r, \
             @s.radius_accounting_events e \
             WHERE NOT r.is_active AND e.event_type = 'accounting_on'";
        assert_eq!(store.read(ended).await, "true");
        let closed = store.read(CLOSED_ROWS).await;

        // The same Accounting-On again, later, still leaves the new session.
        on(&handler, nas(), &from_nas("a", 51)).await;
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 3);
        // The next restart closes it.
        on(&handler, nas(), &from_nas("a", 0)).await;
        assert_eq!(
            store.read(ROWS).await,
            "old|192.0.2.40|id:a|f,new|192.0.2.40|id:a|f,\
             old|192.0.2.40|id:b|t,old|192.0.2.41|id:a|t"
        );
        assert!(store.read(CLOSED_ROWS).await.starts_with(&closed));
        assert_eq!(store.read(COUNT_EVENTS).await, "7", "one per request");
    })
    .await;
}

// A session that starts in the second of an Accounting-On may have started
// after it, so it stays; Accounting-Off closes it.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_session_of_the_same_second_outlives_accounting_on_only() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        // Arrival times are whole seconds of a moving clock; pin the start
        // to the event time that the next record gets, or later.
        start_at(&handler, SESSION, nas(), &from_nas("a", 0)).await;
        store
            .admin("UPDATE @s.radius_sessions SET start_time = start_time + 5")
            .await;
        on(&handler, nas(), &from_nas("a", 0)).await;
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 1);
        store
            .admin("UPDATE @s.radius_sessions SET start_time = start_time - 5")
            .await;
        let off = handler
            .handle_accounting_off(nas(), &from_nas("a", 0))
            .await;
        success("Accounting-Off", off);
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 0);
    })
    .await;
}

// A delay over the bound is stored as sent, but not believed: the event gets
// its arrival time and closes nothing.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn an_absurd_delay_is_stored_and_closes_nothing() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start_at(&handler, SESSION, nas(), &from_nas("a", 100)).await;
        on(&handler, nas(), &from_nas("a", u32::MAX)).await;
        let off = handler
            .handle_accounting_off(nas(), &from_nas("a", u32::MAX))
            .await;
        success("Accounting-Off", off);
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 1);
        assert_eq!(
            store
                .read(
                    "SELECT string_agg(concat_ws('|', event_type, nas_id, acct_delay_time, \
                         timestamp - event_time), ',' ORDER BY id) \
                         FROM @s.radius_accounting_events"
                )
                .await,
            "start|id:a|100|100,accounting_on|id:a|4294967295|0,accounting_off|id:a|4294967295|0"
        );
    })
    .await;
}

// Two NASes behind one source address use one session id at the same time,
// and a third client claims the name of one of them.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn nases_behind_one_source_keep_their_own_records() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        for name in ["a", "b"] {
            start_at(&handler, SESSION, nas(), &from_nas(name, 0)).await;
        }
        start_at(&handler, SESSION, nas(), &packet()).await; // names no NAS
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 3);

        // Another client cannot stop, update or take over NAS a's session.
        let claims_a = from_nas("a", 0);
        stop_at(&handler, SESSION, other_source(), &claims_a).await;
        let off = handler
            .handle_accounting_off(other_source(), &claims_a)
            .await;
        success("Accounting-Off", off);
        assert_eq!(handler.get_active_sessions_count().await.unwrap(), 3);

        stop_at(&handler, SESSION, nas(), &from_nas("b", 0)).await;
        assert_eq!(
            store.read(ROWS).await,
            "s-1|192.0.2.40|id:a|t,s-1|192.0.2.40|id:b|f,s-1|192.0.2.40||t"
        );
        let sessions = handler.get_active_sessions().await;
        let mut names: Vec<_> = sessions.iter().map(|s| s.nas_id.as_deref()).collect();
        names.sort_unstable();
        assert_eq!(names, [None, Some("id:a")]);
    })
    .await;
}

// RFC 2866 5.2: a delayed Start whose session was closed by its Stop or by
// Accounting-On is an event, not a second session. A new session with that id
// gets its row, and an even later copy of the old Start does not alter it.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_delayed_start_of_a_closed_session_adds_no_row() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        let ids = ["stopped", "restarted"];
        for id in ids {
            start_at(&handler, id, nas(), &from_nas("a", 100)).await;
        }
        stop_at(&handler, "stopped", nas(), &from_nas("a", 50)).await;
        on(&handler, nas(), &from_nas("a", 40)).await;
        let closed = store.read(CLOSED_ROWS).await;
        for id in ids {
            start_at(&handler, id, nas(), &from_nas("a", 101)).await;
        }
        assert_eq!(store.read(COUNT_SESSIONS).await, "2");
        assert!(
            store.read(CLOSED_ROWS).await == closed,
            "a closed row changed"
        );

        // The id again, from a sibling and for a later session.
        start_at(&handler, "stopped", nas(), &from_nas("b", 100)).await;
        start_at(&handler, "stopped", nas(), &from_nas("a", 20)).await;
        let started = "SELECT start_time::text FROM @s.radius_sessions \
             WHERE is_active AND nas_id = 'id:a'";
        let time = store.read(started).await;
        start_at(&handler, "stopped", nas(), &from_nas("a", 102)).await;
        assert_eq!(store.read(started).await, time);
        assert_eq!(store.read(COUNT_SESSIONS).await, "4");
        assert_eq!(store.read(COUNT_EVENTS).await, "9", "one per request");
    })
    .await;
}

// The delayed Start arrives while the Stop is still being stored: it waits for
// the Stop and then sees the closed session.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_delayed_start_waiting_for_the_stop_adds_no_row() {
    run(Store::migrated().await, |store| async move {
        let handler = Arc::new(store.handler(WRITER).await);
        start_at(&handler, SESSION, nas(), &from_nas("a", 100)).await;
        let mut lock = store.admin.pool().begin().await.unwrap();
        let hold = "SELECT 1 FROM @s.radius_sessions FOR UPDATE";
        ok(
            hold,
            sqlx::raw_sql(store.sql(hold)).execute(&mut *lock).await,
        );
        let mut requests = Vec::new();
        for is_stop in [true, false] {
            let handler = Arc::clone(&handler);
            requests.push(tokio::spawn(async move {
                if is_stop {
                    stop_at(&handler, SESSION, nas(), &from_nas("a", 0)).await;
                } else {
                    start_at(&handler, SESSION, nas(), &from_nas("a", 101)).await;
                }
            }));
            regressions::wait_for_blocked(&store, requests.len()).await;
        }
        lock.commit().await.unwrap();
        for request in requests {
            request.await.expect("answered with Success");
        }
        assert_eq!(store.read(ROWS).await, "s-1|192.0.2.40|id:a|f");
        assert_eq!(store.read(COUNT_EVENTS).await, "3", "one per request");
    })
    .await;
}

// The upgrade from version 2: refused before, then the old rows are kept, and
// an open session is updated, not doubled, by records that name the NAS.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn a_version_2_store_is_upgraded_in_place() {
    run(Store::empty().await, |store| async move {
        store.migrate_as_owner(MIGRATION_TABLES).await;
        store.migrate_as_owner(MIGRATION_APPEND_ONLY).await;
        store
            .admin(
                "INSERT INTO @s.radius_sessions
                     (session_id, username, nas_ip, start_time, last_update, is_active, stop_time)
                 VALUES ('done', 'u', '192.0.2.40', 1, 1, false, 2),
                        ('resent', 'u', '192.0.2.40', 1, 1, true, NULL),
                        ('open', 'u', '192.0.2.40', 1, 1, true, NULL),
                        ('open', 'u', '192.0.2.41', 1, 1, true, NULL);
                 INSERT INTO @s.radius_accounting_events (timestamp, event_type, nas_ip)
                 VALUES (1, 'start', '192.0.2.40');
                 GRANT USAGE ON SCHEMA @s TO @writer;
                 GRANT SELECT ON @s.radius_accounting_settings TO @writer",
            )
            .await;
        let handler = store.handler(WRITER).await;
        for allow in [false, true] {
            assert!(matches!(
                handler.verify_store(allow).await,
                Err(StoreCheckError::Schema(v)) if v.contains(&OLD_VERSION)
            ));
        }
        // Run again, it leaves the settings row alone (xmin), and it never
        // lowers a later version.
        let version = "SELECT concat_ws('|', schema_version, xmin) \
             FROM @s.radius_accounting_settings";
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        let migrated = store.read(version).await;
        assert!(migrated.starts_with("3|"), "{migrated}");
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        assert_eq!(store.read(version).await, migrated, "run again");
        let settings = "UPDATE @s.radius_accounting_settings SET schema_version =";
        store.admin(&format!("{settings} 4")).await;
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        assert!(store.read(version).await.starts_with("4|"), "lowered");
        store.admin(&format!("{settings} 3")).await;
        store.grant().await;
        assert!(role_violations(&handler).await.is_empty());

        start_at(&handler, "resent", nas(), &from_nas("a", 0)).await;
        assert_eq!(store.read(COUNT_SESSIONS).await, "4", "no second row");
        stop_at(&handler, "resent", nas(), &from_nas("a", 0)).await;
        on(&handler, nas(), &from_nas("a", 0)).await;
        assert_eq!(
            store.read(ROWS).await,
            "done|192.0.2.40|NULL|f,resent|192.0.2.40|NULL|f,\
             open|192.0.2.40|NULL|f,open|192.0.2.41|NULL|t"
        );
    })
    .await;
}

// nas_id is part of the key: the writer cannot change it, the trigger refuses
// it even with the privilege, and the server notices when running 0002 again
// brought back the guard that does not know the column.
#[tokio::test]
#[ignore] // Requires running PostgreSQL instance
async fn nas_id_is_fixed_once_stored() {
    run(Store::migrated().await, |store| async move {
        let handler = store.handler(WRITER).await;
        start_at(&handler, SESSION, nas(), &from_nas("a", 0)).await;
        let writer = store.login(WRITER).await;
        let update = "UPDATE radius_sessions SET nas_id = 'id:b'";
        assert_refused(update, execute(writer.pool(), store.sql(update)).await);
        store
            .admin("GRANT UPDATE (nas_id) ON @s.radius_sessions TO @writer")
            .await;
        let text = assert_refused(update, execute(writer.pool(), store.sql(update)).await);
        assert!(text.contains("nas_id cannot be changed"), "{text}");

        store.migrate_as_owner(MIGRATION_APPEND_ONLY).await;
        for allow in [false, true] {
            assert!(matches!(
                handler.verify_store(allow).await,
                Err(StoreCheckError::Schema(v)) if v == [SHAPE[1].1]
            ));
        }
        store.migrate_as_owner(MIGRATION_NAS_IDENTITY).await;
        store.grant().await;
        assert!(role_violations(&handler).await.is_empty());
    })
    .await;
}
