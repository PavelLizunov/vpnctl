#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use sqlx::SqlitePool;
use tempfile::TempDir;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

async fn inventory() -> (TempDir, SqliteInventory) {
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    (dir, inv)
}

async fn add_user(inv: &SqliteInventory, id: &str, uuid: &str) -> UserId {
    inv.add_user(&User {
        id: UserId(id.to_owned()),
        uuid: uuid.to_owned(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .unwrap();
    UserId(id.to_owned())
}

async fn audit_snapshot(inv: &SqliteInventory) -> Vec<Value> {
    let mut audit: Vec<_> = inv
        .recent_audit(100)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| {
            json!({
                "action": entry.action,
                "actor": entry.actor,
                "target": entry.target,
                "payload": entry.payload,
            })
        })
        .collect();
    audit.sort_by_cached_key(Value::to_string);
    audit
}

async fn connect(dir: &TempDir) -> SqlitePool {
    let path = dir.path().join("inv.db");
    // Keep fixture DDL on one connection. SQLite can otherwise prepare a
    // repeated CREATE against a schema cached before another connection's DROP.
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn stored_lapse(pool: &SqlitePool, user: &UserId) -> Option<i64> {
    sqlx::query_scalar("SELECT boosty_lapsed_since FROM users WHERE id = ?")
        .bind(&user.0)
        .fetch_one(pool)
        .await
        .unwrap()
}

const CONFIRM_SUBSCRIBER: i64 = 42;
const CONFIRM_SINCE: i64 = 1000;
const CONFIRM_REPORT: &str =
    r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"demo":[42,1000]}}"#;

async fn confirmation_inventory() -> (TempDir, SqliteInventory, UserId) {
    let (dir, inv) = inventory().await;
    let user = add_user(&inv, "demo", "00000000-0000-4000-8000-000000000001").await;
    inv.link_boosty_subscriber(&user, CONFIRM_SUBSCRIBER)
        .await
        .unwrap();
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, CONFIRM_SUBSCRIBER, Some(CONFIRM_SINCE))
            .await
            .unwrap(),
        Some(Some(CONFIRM_SINCE)),
    );
    (dir, inv, user)
}

async fn store_confirmation_report(inv: &SqliteInventory, report: &str) -> String {
    inv.set_boosty_last_report(report).await.unwrap();
    let (stored, synced_at) = inv.boosty_last_report().await.unwrap().unwrap();
    assert_eq!(stored, report);
    synced_at
}

async fn assert_confirmation_rejected(
    inv: &SqliteInventory,
    pool: &SqlitePool,
    user: &UserId,
    expected_report: &str,
    expected_synced_at: &str,
) {
    let before = audit_snapshot(inv).await;
    let lapse = stored_lapse(pool, user).await;
    let report = inv.boosty_last_report().await.unwrap();
    assert!(
        !inv.confirm_boosty_lapse(
            user,
            CONFIRM_SUBSCRIBER,
            CONFIRM_SINCE,
            expected_report,
            expected_synced_at,
        )
        .await
        .unwrap(),
        "unexpected confirmation with report {expected_report:?}",
    );
    assert!(!inv.get_user(user).await.unwrap().unwrap().disabled);
    assert_eq!(stored_lapse(pool, user).await, lapse);
    assert_eq!(inv.boosty_last_report().await.unwrap(), report);
    assert_eq!(audit_snapshot(inv).await, before);
}

async fn assert_confirmation_disables_once(
    inv: &SqliteInventory,
    pool: &SqlitePool,
    user: &UserId,
    report: &str,
    synced_at: &str,
) {
    let mut expected = audit_snapshot(inv).await;
    expected.push(json!({
        "action": "boosty.disable",
        "actor": "admin",
        "target": &user.0,
        "payload": {"reason": "operator-confirmed lapse"},
    }));
    expected.sort_by_cached_key(Value::to_string);

    assert!(
        inv.confirm_boosty_lapse(user, CONFIRM_SUBSCRIBER, CONFIRM_SINCE, report, synced_at)
            .await
            .unwrap(),
    );
    assert!(inv.get_user(user).await.unwrap().unwrap().disabled);
    assert_eq!(audit_snapshot(inv).await, expected);

    let lapse = stored_lapse(pool, user).await;
    let last_report = inv.boosty_last_report().await.unwrap();
    assert!(
        !inv.confirm_boosty_lapse(user, CONFIRM_SUBSCRIBER, CONFIRM_SINCE, report, synced_at)
            .await
            .unwrap(),
    );
    assert!(inv.get_user(user).await.unwrap().unwrap().disabled);
    assert_eq!(stored_lapse(pool, user).await, lapse);
    assert_eq!(inv.boosty_last_report().await.unwrap(), last_report);
    assert_eq!(audit_snapshot(inv).await, expected);
}

#[tokio::test]
async fn confirmation_disables_once_and_writes_the_operator_audit() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    let synced_at = store_confirmation_report(&inv, CONFIRM_REPORT).await;
    assert_confirmation_disables_once(&inv, &pool, &user, CONFIRM_REPORT, &synced_at).await;
}

#[tokio::test]
async fn confirmation_rejects_decisions_invalidated_by_recovery_or_relinking() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    for since in [None, Some(CONFIRM_SINCE + 1), Some(CONFIRM_SINCE - 1)] {
        assert_eq!(
            inv.observe_boosty_lapse_for(&user, CONFIRM_SUBSCRIBER, since)
                .await
                .unwrap(),
            Some(since),
        );
        let synced_at = store_confirmation_report(&inv, CONFIRM_REPORT).await;
        assert_confirmation_rejected(&inv, &pool, &user, CONFIRM_REPORT, &synced_at).await;
        assert_eq!(stored_lapse(&pool, &user).await, since);
    }

    let replacement_subscriber = 43;
    inv.link_boosty_subscriber(&user, replacement_subscriber)
        .await
        .unwrap();
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, replacement_subscriber, Some(CONFIRM_SINCE))
            .await
            .unwrap(),
        Some(Some(CONFIRM_SINCE)),
    );
    let synced_at = store_confirmation_report(&inv, CONFIRM_REPORT).await;
    assert_confirmation_rejected(&inv, &pool, &user, CONFIRM_REPORT, &synced_at).await;
    assert_eq!(stored_lapse(&pool, &user).await, Some(CONFIRM_SINCE));
}

const REJECT_AUDIT: &str = "CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log
    BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END";

async fn subscription_inventory(
    disabled: bool,
    lapse: Option<i64>,
) -> (TempDir, SqliteInventory, SqlitePool, UserId) {
    let (dir, inv) = inventory().await;
    let user = add_user(&inv, "alpha", "00000000-0000-4000-8000-000000000001").await;
    let other = add_user(&inv, "beta", "00000000-0000-4000-8000-000000000002").await;
    for (account, subscriber) in [(&user, 101), (&other, 202)] {
        inv.link_boosty_subscriber(account, subscriber)
            .await
            .unwrap();
        assert_eq!(
            inv.observe_boosty_lapse_for(account, subscriber, lapse)
                .await
                .unwrap(),
            Some(lapse),
        );
    }
    let pool = connect(&dir).await;
    if disabled {
        let update = sqlx::query("UPDATE users SET disabled = 1")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(update.rows_affected(), 2);
    }
    assert_eq!(
        inv.get_user(&user).await.unwrap().unwrap().disabled,
        disabled
    );
    assert_eq!(stored_lapse(&pool, &user).await, lapse);
    (dir, inv, pool, user)
}

// Compare every persisted field, including those not exposed on User, for both accounts.
async fn snapshot_users(pool: &SqlitePool) {
    sqlx::query("CREATE TABLE expected_users AS SELECT * FROM users")
        .execute(pool)
        .await
        .unwrap();
}

async fn assert_expected_users(pool: &SqlitePool) {
    let identical: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT * FROM users EXCEPT SELECT * FROM expected_users)
            AND NOT EXISTS (SELECT * FROM expected_users EXCEPT SELECT * FROM users)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(identical, "stored user rows differ from the expected state");
}

async fn assert_subscription_noops(
    inv: &SqliteInventory,
    pool: &SqlitePool,
    attempts: &[(&UserId, i64, Option<i64>)],
) {
    sqlx::query(
        "CREATE TRIGGER reject_subscription_update BEFORE UPDATE ON users
         BEGIN SELECT RAISE(ABORT, 'unexpected user update'); END",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(REJECT_AUDIT).execute(pool).await.unwrap();
    let before = audit_snapshot(inv).await;
    for &(user, subscriber, observed) in attempts {
        assert!(
            !inv.apply_boosty_subscription_state(user, subscriber, observed)
                .await
                .unwrap(),
            "unexpected change for {} / {subscriber} / {observed:?}",
            user.0,
        );
        assert_expected_users(pool).await;
        assert_eq!(audit_snapshot(inv).await, before);
    }
}

#[tokio::test]
async fn subscription_rejects_recovery_replacement_and_new_lapses() {
    for (observed, current) in [
        (Some(0), None),
        (Some(1000), Some(999)),
        (Some(1000), Some(1001)),
        (None, Some(0)),
    ] {
        let (_dir, inv, pool, user) = subscription_inventory(observed.is_none(), observed).await;
        assert_eq!(
            inv.observe_boosty_lapse_for(&user, 101, None)
                .await
                .unwrap(),
            Some(None)
        );
        if current.is_some() {
            assert_eq!(
                inv.observe_boosty_lapse_for(&user, 101, current)
                    .await
                    .unwrap(),
                Some(current)
            );
        }
        assert_eq!(stored_lapse(&pool, &user).await, current);
        snapshot_users(&pool).await;
        assert_subscription_noops(&inv, &pool, &[(&user, 101, observed)]).await;
    }
}
