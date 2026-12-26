#![allow(clippy::unwrap_used)]

use super::*;
use crate::{SuflyorP100Decision, SuflyorP100DecisionNotices, snapshot_now};
use serde_json::json;

const SEED: &str = "
    INSERT INTO users(id, uuid, sub_token) VALUES ('acct', 'fixture-id', 'fixture');
    INSERT INTO servers(id, address, ssh_user, hoster)
        VALUES ('server', '192.0.2.1', 'fixture', 'generic');
    INSERT INTO grants(user_id, server_id) VALUES ('acct', 'server');";

async fn fixture(dir: &Path) -> SqliteInventory {
    let inv = SqliteInventory::open(&dir.join("inv.db")).await.unwrap();
    sqlx::raw_sql(SEED).execute(inv.pool()).await.unwrap();
    inv
}

async fn manual(inv: &SqliteInventory, path: &Path) -> i64 {
    let report = verify_snapshot(path).await.unwrap();
    assert_eq!(report.overall, CheckStatus::Ok);
    inv.audit("admin", "backup.self_test", path.file_name().unwrap().to_str(),
        Some(&json!({"overall":"ok","snapshot_path":path,"snapshot_age_seconds":report.snapshot_age_seconds})),
    ).await.unwrap();
    inv.history_retention().await.unwrap().confirmation.unwrap()
}

async fn scheduled(inv: &SqliteInventory, path: &Path, status: &str) {
    inv.audit(
        "admin",
        "backup.snapshot",
        None,
        Some(
            &json!({"trigger":"scheduler", "snapshot_path": path, "verification":status,
            "snapshot_err":null, "verify_err":null, "prune_err":null}),
        ),
    )
    .await
    .unwrap();
}

async fn count(inv: &SqliteInventory, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(inv.pool()).await.unwrap()
}

#[tokio::test]
async fn confirmation_requires_a_current_check_and_restore_of_this_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let inv = fixture(dir.path()).await;
    let other = tempfile::tempdir().unwrap();
    let foreign = fixture(other.path()).await;
    let initial = inv.history_retention().await.unwrap();
    assert!(!initial.enabled && initial.confirmation.is_none());
    assert!(
        !inv.enable_history_retention(424_242, dir.path())
            .await
            .unwrap()
    );
    assert!(
        !inv.disable_history_retention(initial.revision)
            .await
            .unwrap()
    );
    assert_eq!(inv.history_retention().await.unwrap(), initial);
    let wrong = snapshot_now(&foreign, other.path()).await.unwrap();
    let check = manual(&inv, &wrong).await;
    assert!(
        !inv.enable_history_retention(check, other.path())
            .await
            .unwrap()
    );

    let snapshot = snapshot_now(&inv, dir.path()).await.unwrap();
    let stale = manual(&inv, &snapshot).await;
    sqlx::query("UPDATE audit_log SET ts = '2000-01-01T00:00:00Z' WHERE id = ?1")
        .bind(stale)
        .execute(inv.pool())
        .await
        .unwrap();
    assert!(
        !inv.enable_history_retention(stale, dir.path())
            .await
            .unwrap()
    );
    let check = manual(&inv, &snapshot).await;
    inv.audit(
        "admin",
        "backup.self_test",
        None,
        Some(&json!({"overall":"fail"})),
    )
    .await
    .unwrap();
    assert!(
        !inv.enable_history_retention(check, dir.path())
            .await
            .unwrap()
    );
    let replaced = manual(&inv, &snapshot).await;
    std::fs::remove_file(&snapshot).unwrap();
    std::os::unix::fs::symlink(&wrong, &snapshot).unwrap();
    assert!(
        !inv.enable_history_retention(replaced, dir.path())
            .await
            .unwrap()
    );
    assert!(!inv.history_retention().await.unwrap().enabled);
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM audit_log WHERE action='backup.history_retention.set'"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn failed_audit_rolls_back_replay_state_and_slot_then_concurrent_retry_runs_once() {
    let dir = tempfile::tempdir().unwrap();
    let inv = fixture(dir.path()).await;
    let manual_dir = dir.path().join("manual");
    let copy = snapshot_now(&inv, &manual_dir).await.unwrap();
    let check = manual(&inv, &copy).await;
    assert!(
        inv.enable_history_retention(check, &manual_dir)
            .await
            .unwrap()
    );
    inv.close().await;
    let db = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&db).await.unwrap();
    let peer = SqliteInventory::open(&db).await.unwrap();
    let active = inv.history_retention().await.unwrap();
    assert!(active.enabled);
    assert!(
        !inv.disable_history_retention(active.revision + 1)
            .await
            .unwrap()
    );
    assert_eq!(inv.history_retention().await.unwrap(), active);
    sqlx::raw_sql(
        "UPDATE audit_log SET ts='1999-01-01T00:00:00Z'
         WHERE action IN ('backup.self_test', 'backup.history_retention.set');
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 501)
         INSERT INTO audit_log(ts, actor, action) SELECT '2000-01-01T00:00:00Z','test','old' FROM n;
         INSERT INTO suflyor_p100_telegram_updates(update_id, received_at)
            VALUES (63, '2000-01-01T00:00:00Z');",
    )
    .execute(inv.pool())
    .await
    .unwrap();
    let copy = snapshot_now(&inv, dir.path()).await.unwrap();
    assert_eq!(
        verify_snapshot(&copy).await.unwrap().overall,
        CheckStatus::Ok
    );
    scheduled(&inv, &copy, "ok").await;
    assert!(inv.purge_verified_history(&copy).await.is_err());
    std::fs::hard_link(&copy, dir.path().join("last-verified.db")).unwrap();
    scheduled(&inv, &copy, "warn").await;
    assert_eq!(inv.purge_verified_history(&copy).await.unwrap(), 0);
    scheduled(&inv, &copy, "ok").await;
    sqlx::query(
        "CREATE TRIGGER ignore_purge BEFORE INSERT ON audit_log
         WHEN NEW.action='backup.history_retention.purge' BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(inv.pool())
    .await
    .unwrap();
    assert!(inv.purge_verified_history(&copy).await.is_err());
    assert_eq!(
        count(&peer, "SELECT count(*) FROM audit_log WHERE action='old'").await,
        501
    );
    assert_eq!(
        count(&peer, "SELECT count(*) FROM suflyor_p100_telegram_updates").await,
        1
    );
    assert_eq!(
        count(&peer, "SELECT count(*) FROM suflyor_p100_replay").await,
        0
    );
    sqlx::query("DROP TRIGGER ignore_purge")
        .execute(inv.pool())
        .await
        .unwrap();

    let (one, two) = tokio::join!(
        inv.purge_verified_history(&copy),
        peer.purge_verified_history(&copy)
    );
    assert_eq!(one.unwrap() + two.unwrap(), 501);
    assert_eq!(
        count(&inv, "SELECT count(*) FROM audit_log WHERE action='old'").await,
        1
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM audit_log WHERE action='backup.history_retention.purge'"
        )
        .await,
        1
    );
    assert_eq!(inv.purge_verified_history(&copy).await.unwrap(), 0);
    // Another successful scheduler event cannot spend this UTC hour again.
    let spent = count(&inv, "SELECT last_batch_hour FROM history_retention").await;
    scheduled(&inv, &copy, "ok").await;
    let second = inv.purge_verified_history(&copy).await.unwrap();
    if Utc::now().timestamp().div_euclid(3600) == spent {
        assert_eq!(second, 0);
    }
    assert!(inv.suflyor_p100_update_processed(63).await.unwrap());
    assert!(!inv.suflyor_p100_record_update(63, None).await.unwrap());
    assert!(inv.suflyor_p100_record_update(62, None).await.unwrap());
}

const CYCLES: &str = "
    INSERT INTO audit_log(ts, actor, action) VALUES
      ('2026-07-03T01:59:59.999+02:00','test','expired'),
      ('2026-07-03T02:00:00.000+02:00','test','boundary'),
      ('2026-07-02T23:30:00-01:00','test','recent'),
      ('not-a-date','test','unknown'),
      ('2020-01-01T00:00:00Z','test','server.deploy'),
      ('2020-01-01T00:00:00Z','test','user.grant'),
      ('2020-01-01T00:00:00Z','test','server.kernel.disable');
    WITH cases(id) AS (VALUES ('retired'),('unsent'),('claimed'),('leased'),('recent-sent'),
          ('retry'),('recent-update'),('recent-decision'),('recent-change'),('unknown'),('latest'))
    INSERT INTO suflyor_p100_requests(id, account_id, state, start_token, created_at, updated_at,
                                        expires_at, decided_at, outbox_lease_until)
    SELECT id,'acct','denied','fixture-start-token-' || id,'2020-01-01T00:00:00Z',
           CASE WHEN id='recent-change' THEN '2026-09-01T00:00:00Z' ELSE '2020-01-01T00:00:00Z' END,
           '2020-01-02T00:00:00Z',
           CASE WHEN id='recent-decision' THEN '2026-09-01T00:00:00Z'
                WHEN id='unknown' THEN NULL ELSE '2020-01-01T00:00:00Z' END,
           CASE WHEN id='claimed' THEN '2026-10-01T00:01:00Z' END
    FROM cases;
    UPDATE suflyor_p100_requests SET expired_at=decided_at,telegram_chat_id=7,telegram_user_id=8
      WHERE id='latest';
    INSERT INTO users(id, uuid, sub_token) VALUES ('second','another-id','fixture-2');
    INSERT INTO suflyor_p100_requests(id, account_id, state, start_token, created_at, updated_at, expires_at)
    VALUES ('active','second','pending','fixture-start-active','2020-01-01T00:00:00Z',
            '2020-01-01T00:00:00Z','2099-01-01T00:00:00Z');
    INSERT INTO audit_log(ts,actor,action,target,payload)
    VALUES ('2020-01-01T00:00:00Z','system','suflyor.p100.request.create','second',json_object('request_id','active')),
           ('2020-01-01T00:00:00Z','telegram','suflyor.p100.request.deny','unsent',NULL);
    INSERT INTO suflyor_p100_telegram_outbox(request_id,chat_id,kind,payload,created_at,sent_at,lease_until,last_attempt_at)
    SELECT id, 7, CASE WHEN id='latest' THEN 'owner_request' ELSE 'subscriber_expired' END, '{}', '2020-01-02T00:00:00Z',
           CASE WHEN id='unsent' THEN NULL WHEN id='recent-sent' THEN '2026-07-03T00:00:00Z'
                ELSE '2020-01-02T00:00:00Z' END,
           CASE WHEN id='leased' THEN '2026-10-01T00:01:00Z' END,
           CASE WHEN id='retry' THEN '2026-09-30T00:01:00Z' END
    FROM suflyor_p100_requests;
    INSERT INTO suflyor_p100_telegram_updates(update_id,request_id,received_at)
    SELECT rowid + 100, id,
           CASE WHEN id='recent-update' THEN '2026-09-01T00:00:00Z' ELSE '2020-01-02T00:00:00Z' END
    FROM suflyor_p100_requests;
    INSERT INTO suflyor_p100_telegram_updates(update_id,request_id,received_at)
    VALUES (1,NULL,'2020-01-01T00:00:00Z'),(64,'missing','2020-01-01T00:00:00Z'),
           (65,NULL,'2026-07-03T00:00:00Z');";

#[tokio::test]
async fn only_entirely_closed_cycles_expire_and_old_updates_cannot_decide_a_new_request() {
    let dir = tempfile::tempdir().unwrap();
    let inv = fixture(dir.path()).await;
    sqlx::raw_sql(CYCLES).execute(inv.pool()).await.unwrap();
    let now = "2026-10-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
    let mut tx = inv.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(purge::purge_rows(&mut tx, now, 0).await.unwrap(), 6);
    assert_eq!(purge::purge_rows(&mut tx, now, 0).await.unwrap(), 0);
    tx.commit().await.unwrap();
    let row = inv.recent_audit(1).await.unwrap().pop().unwrap();
    assert_eq!(row.action, "backup.history_retention.purge");
    assert_eq!(
        row.payload,
        Some(json!({"days":90,"audit":1,"requests":1,"retired":0,"updates":3,"outbox":1}))
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM audit_log WHERE action='expired'"
        )
        .await,
        0
    );
    assert_eq!(
        count(&inv, "SELECT count(*) FROM audit_log WHERE actor='test'").await,
        6
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM suflyor_p100_requests WHERE id='retired'"
        )
        .await,
        0
    );
    assert_eq!(
        count(&inv, "SELECT count(*) FROM suflyor_p100_requests").await,
        11
    );
    assert_eq!(
        count(&inv, "SELECT count(*) FROM suflyor_p100_telegram_outbox").await,
        11
    );
    assert_eq!(
        count(&inv, "SELECT count(*) FROM suflyor_p100_telegram_updates").await,
        12
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM suflyor_p100_telegram_updates WHERE update_id=65"
        )
        .await,
        1
    );
    let latest = inv.suflyor_p100_request("acct").await.unwrap().unwrap();
    assert_eq!(latest.id, "latest");
    // An expiry message is still owed when the next cycle starts.
    assert_eq!(latest.telegram_chat_id, Some(7));
    sqlx::query(
        "INSERT INTO suflyor_p100_telegram_outbox(request_id,chat_id,kind,payload,created_at,sent_at)
         VALUES ('latest', 7, 'subscriber_expired', '{}', '2020-01-03T00:00:00Z', '2020-01-04T00:00:00Z')"
    ).execute(inv.pool()).await.unwrap();
    assert_eq!(clean_once(&inv).await, 4);
    let expired = inv.suflyor_p100_request("acct").await.unwrap().unwrap();
    assert_eq!(expired.state.as_str(), "denied");
    assert!(expired.expired_at.is_some());
    assert!(expired.telegram_chat_id.is_none());
    assert!(expired.telegram_user_id.is_none());
    assert!(inv.suflyor_p100_outbox("latest").await.unwrap().is_empty());
    let decision = inv
        .suflyor_p100_decide(
            101,
            "active",
            true,
            9,
            now,
            SuflyorP100DecisionNotices {
                decided: &[],
                expired: &[],
            },
        )
        .await
        .unwrap();
    assert!(matches!(decision, SuflyorP100Decision::Duplicate { .. }));
    assert_eq!(
        inv.suflyor_p100_request("second")
            .await
            .unwrap()
            .unwrap()
            .state
            .as_str(),
        "pending"
    );
}

#[tokio::test]
async fn large_cycle_keeps_receipts_until_the_last_update_and_rolls_back_partial_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let inv = fixture(dir.path()).await;
    sqlx::raw_sql(CYCLES).execute(inv.pool()).await.unwrap();
    sqlx::query(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 128)
         INSERT INTO suflyor_p100_telegram_updates(update_id,request_id,received_at)
         SELECT 1000+i,'retired','2020-01-02T00:00:00Z' FROM n",
    )
    .execute(inv.pool())
    .await
    .unwrap();
    let now = "2026-10-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
    let mut tx = inv.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(purge::purge_rows(&mut tx, now, 0).await.unwrap(), 131);
    tx.commit().await.unwrap();
    let remaining = "SELECT count(*) FROM suflyor_p100_telegram_updates WHERE request_id='retired'";
    assert_eq!(count(&inv, remaining).await, 1);
    assert_eq!(inv.suflyor_p100_outbox("retired").await.unwrap().len(), 1);
    sqlx::query(
        "CREATE TRIGGER keep_receipt BEFORE DELETE ON suflyor_p100_telegram_outbox
                 BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(inv.pool())
    .await
    .unwrap();
    let mut tx = inv.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert!(purge::purge_rows(&mut tx, now, 0).await.is_err());
    tx.rollback().await.unwrap();
    assert_eq!(count(&inv, remaining).await, 1);
    assert_eq!(inv.suflyor_p100_outbox("retired").await.unwrap().len(), 1);
    sqlx::query("DROP TRIGGER keep_receipt")
        .execute(inv.pool())
        .await
        .unwrap();
    let mut tx = inv.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(purge::purge_rows(&mut tx, now, 0).await.unwrap(), 3);
    tx.commit().await.unwrap();
    assert!(
        inv.suflyor_p100_request_by_id("retired")
            .await
            .unwrap()
            .is_none()
    );
    assert!(inv.suflyor_p100_update_processed(1128).await.unwrap());
}

async fn clean_once(inv: &SqliteInventory) -> u64 {
    let now = "2026-10-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
    let mut tx = inv.pool().begin_with("BEGIN IMMEDIATE").await.unwrap();
    let n = purge::purge_rows(&mut tx, now, 0).await.unwrap();
    tx.commit().await.unwrap();
    n
}

#[tokio::test]
async fn closed_latest_is_redacted_but_keeps_decision_and_replay_tombstone() {
    let dir = tempfile::tempdir().unwrap();
    let inv = fixture(dir.path()).await;
    sqlx::raw_sql(r#"
        INSERT INTO suflyor_p100_requests (id, account_id, state, start_token, created_at, updated_at, expires_at, claimed_at, telegram_chat_id, telegram_user_id, decided_at, decided_by)
        VALUES ('older-denied', 'acct', 'denied', 'oldtoken_denied_0001', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-01T00:00:00Z', 111, 222, '2026-01-02T00:00:00Z', 222),
               ('latest-approved', 'acct', 'approved', 'oldtoken_approved_01', '2026-02-01T00:00:00Z', '2026-02-02T00:00:00Z', '2026-02-02T00:00:00Z', '2026-02-01T00:00:00Z', 333, 444, '2026-02-02T00:00:00Z', 444);
        INSERT INTO suflyor_p100_telegram_updates (update_id, request_id, received_at) VALUES (7001, 'latest-approved', '2026-02-01T00:00:00Z');
        INSERT INTO suflyor_p100_telegram_outbox (request_id, chat_id, kind, payload, created_at, sent_at)
        VALUES ('latest-approved', 333, 'owner_decision', 'old-telegram-payload', '2026-02-01T00:00:00Z', '2026-02-02T00:00:00Z');
    "#).execute(inv.pool()).await.unwrap();
    assert_eq!(clean_once(&inv).await, 4);

    let r = inv.suflyor_p100_request("acct").await.unwrap().unwrap();
    assert_eq!(r.state.as_str(), "approved");
    assert!(r.telegram_user_id.is_none() && r.telegram_chat_id.is_none());
    assert!(
        inv.suflyor_p100_request_by_token("oldtoken_approved_01")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        inv.suflyor_p100_request_by_token("oldtoken_denied_0001")
            .await
            .unwrap()
            .is_none()
    );

    assert!(r.decided_by.is_none() && r.claimed_at.is_none());
    assert_ne!(r.start_token, "oldtoken_approved_01");
    assert!(
        inv.suflyor_p100_request_by_id("latest-approved")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        inv.suflyor_p100_outbox("latest-approved")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM suflyor_p100_telegram_updates WHERE update_id=7001"
        )
        .await,
        0
    );
    assert!(inv.suflyor_p100_update_processed(7001).await.unwrap());
    assert_eq!(clean_once(&inv).await, 0);
    sqlx::query(
        "INSERT INTO suflyor_p100_requests(id,account_id,start_token,expires_at)
                 VALUES ('new','acct','token_for_new_cycle','2099-01-01T00:00:00Z')",
    )
    .execute(inv.pool())
    .await
    .unwrap();
    assert_eq!(clean_once(&inv).await, 1);
    assert_eq!(
        count(&inv, "SELECT count(*) FROM suflyor_p100_requests").await,
        1
    );
}

#[tokio::test]
async fn pruning_deploy_history_keeps_the_live_configuration_and_pending_changes() {
    use vpnctl_core::{ServerId, UserId};
    let dir = tempfile::tempdir().unwrap();
    let inv = fixture(dir.path()).await;
    let server = ServerId("server".into());
    let user = UserId("acct".into());
    sqlx::raw_sql(
        r#"
        UPDATE grants SET created_at='2020-01-07T00:00:00Z' WHERE user_id='acct' AND server_id='server';
        INSERT INTO audit_log(ts,actor,action,target,payload) VALUES
          ('2020-01-01T00:00:00Z','test','server.deploy','server',NULL),
          ('2020-01-02T00:00:00Z','test','server.kernel.disable','server','{"kernel":"xray"}'),
          ('2020-01-03T00:00:00Z','test','server.deploy','server',NULL),
          ('2020-01-04T00:00:00Z','test','server.kernel.disable','server','{"kernel":"xray"}'),
          ('2020-01-05T00:00:00Z','test','server.kernel.disable','server','{"kernel":"other"}'),
          ('2020-01-06T00:00:00Z','test','user.grant','acct','{"server":"server"}'),
          ('2020-01-07T00:00:00Z','test','user.grant','acct','{"server":"server"}'),
          ('2020-01-07T00:00:00Z','test','server.deploy','server',NULL),
          ('2020-01-08T00:00:00Z','test','user.grant','acct','{"server":"server"}'),
          ('2020-01-09T00:00:00Z','test','user.grant','acct','{"server":"other"}');
    "#,
    )
    .execute(inv.pool())
    .await
    .unwrap();
    let kernels = inv.retired_server_kernels(&server).await.unwrap();
    assert_eq!(kernels.len(), 2);
    assert_eq!(clean_once(&inv).await, 3);
    assert_eq!(inv.retired_server_kernels(&server).await.unwrap(), kernels);
    // The current grant and the deploy tie at the same instant. Strict
    // comparison alone would hide the server from the user after cleanup.
    assert!(
        inv.servers_deployed_since_grant(&user)
            .await
            .unwrap()
            .contains(&server),
        "tied grant no longer proves deployment"
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM audit_log WHERE action='user.grant' AND ts='2020-01-06T00:00:00Z'"
        )
        .await,
        0
    );
    assert!(inv.server_pending_deploy(&server).await.unwrap());
    assert_eq!(
        inv.servers_pending_deploy_for_user(&user, std::slice::from_ref(&server))
            .await
            .unwrap(),
        vec![server]
    );
    assert_eq!(
        count(
            &inv,
            "SELECT count(*) FROM audit_log WHERE action='server.deploy'
                         AND ts IN ('2020-01-01T00:00:00Z','2020-01-07T00:00:00Z')"
        )
        .await,
        2
    );
}
