#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use sqlx::SqlitePool;
use tempfile::TempDir;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

const OBSERVED: &str = "boosty.lapse.observed";
const CLEARED: &str = "boosty.lapse.cleared";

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

async fn assert_audit_change(
    inv: &SqliteInventory,
    mut previous: Vec<Value>,
    action: &str,
    user: &UserId,
    since: Option<i64>,
) {
    previous.push(json!({
        "action": action,
        "actor": "boosty-bridge",
        "target": &user.0,
        "payload": {"lapsed_since": since},
    }));
    previous.sort_by_cached_key(Value::to_string);
    assert_eq!(audit_snapshot(inv).await, previous);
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

#[tokio::test]
async fn matching_link_records_the_earliest_timestamp_and_can_clear_it() {
    let (dir, inv) = inventory().await;
    let user = add_user(&inv, "alpha", "00000000-0000-4000-8000-000000000001").await;
    inv.link_boosty_subscriber(&user, 101).await.unwrap();
    let pool = connect(&dir).await;

    for (since, action) in [
        (Some(i64::MAX), OBSERVED),
        (Some(0), OBSERVED),
        (Some(i64::MIN), OBSERVED),
        (None, CLEARED),
        (Some(40), OBSERVED),
    ] {
        let before = audit_snapshot(&inv).await;
        assert_eq!(
            inv.observe_boosty_lapse_for(&user, 101, since)
                .await
                .unwrap(),
            Some(since),
        );
        assert_eq!(stored_lapse(&pool, &user).await, since);
        assert_audit_change(&inv, before, action, &user, since).await;
    }
}

#[tokio::test]
async fn redundant_observations_do_not_write_state_or_audit() {
    let (dir, inv) = inventory().await;
    let lapsed = add_user(&inv, "alpha", "00000000-0000-4000-8000-000000000001").await;
    let cleared = add_user(&inv, "beta", "00000000-0000-4000-8000-000000000002").await;
    inv.link_boosty_subscriber(&lapsed, 101).await.unwrap();
    inv.link_boosty_subscriber(&cleared, 202).await.unwrap();
    inv.observe_boosty_lapse_for(&lapsed, 101, Some(42))
        .await
        .unwrap();
    inv.observe_boosty_lapse_for(&cleared, 202, Some(42))
        .await
        .unwrap();
    inv.observe_boosty_lapse_for(&cleared, 202, None)
        .await
        .unwrap();

    let pool = connect(&dir).await;
    sqlx::query(
        "CREATE TRIGGER reject_user_update BEFORE UPDATE ON users
         BEGIN SELECT RAISE(ABORT, 'unexpected redundant update'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = audit_snapshot(&inv).await;

    for since in [42, 43] {
        assert_eq!(
            inv.observe_boosty_lapse_for(&lapsed, 101, Some(since))
                .await
                .unwrap(),
            Some(Some(42)),
        );
    }
    assert_eq!(
        inv.observe_boosty_lapse_for(&cleared, 202, None)
            .await
            .unwrap(),
        Some(None),
    );
    assert_eq!(stored_lapse(&pool, &lapsed).await, Some(42));
    assert_eq!(stored_lapse(&pool, &cleared).await, None);
    assert_eq!(audit_snapshot(&inv).await, before);
}

#[tokio::test]
async fn another_users_subscriber_id_cannot_record_or_clear_a_lapse() {
    let (dir, inv) = inventory().await;
    let first = add_user(&inv, "alpha", "00000000-0000-4000-8000-000000000001").await;
    let second = add_user(&inv, "beta", "00000000-0000-4000-8000-000000000002").await;
    inv.link_boosty_subscriber(&first, 101).await.unwrap();
    inv.link_boosty_subscriber(&second, 202).await.unwrap();
    inv.observe_boosty_lapse_for(&first, 101, Some(30))
        .await
        .unwrap();
    inv.observe_boosty_lapse_for(&second, 202, Some(40))
        .await
        .unwrap();
    let pool = connect(&dir).await;
    let before = audit_snapshot(&inv).await;

    for since in [Some(10), None] {
        assert_eq!(
            inv.observe_boosty_lapse_for(&first, 202, since)
                .await
                .unwrap(),
            None,
        );
        assert_eq!(stored_lapse(&pool, &first).await, Some(30));
        assert_eq!(stored_lapse(&pool, &second).await, Some(40));
        assert_eq!(audit_snapshot(&inv).await, before);
    }
}

#[tokio::test]
async fn only_the_current_link_can_change_the_lapse() {
    let (dir, inv) = inventory().await;
    let user = add_user(&inv, "alpha", "00000000-0000-4000-8000-000000000001").await;
    let pool = connect(&dir).await;

    let before = audit_snapshot(&inv).await;
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, 101, Some(10))
            .await
            .unwrap(),
        None,
    );
    assert_eq!(stored_lapse(&pool, &user).await, None);
    assert_eq!(audit_snapshot(&inv).await, before);

    inv.link_boosty_subscriber(&user, 101).await.unwrap();
    inv.observe_boosty_lapse_for(&user, 101, Some(30))
        .await
        .unwrap();
    inv.link_boosty_subscriber(&user, 202).await.unwrap();
    assert_eq!(stored_lapse(&pool, &user).await, None);
    let before = audit_snapshot(&inv).await;
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, 101, Some(10))
            .await
            .unwrap(),
        None,
    );
    assert_eq!(stored_lapse(&pool, &user).await, None);
    assert_eq!(audit_snapshot(&inv).await, before);

    assert_eq!(
        inv.observe_boosty_lapse_for(&user, 202, Some(60))
            .await
            .unwrap(),
        Some(Some(60)),
    );
    let before = audit_snapshot(&inv).await;
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, 101, None)
            .await
            .unwrap(),
        None,
    );
    assert_eq!(stored_lapse(&pool, &user).await, Some(60));
    assert_eq!(audit_snapshot(&inv).await, before);

    inv.unlink_boosty_subscriber(&user).await.unwrap();
    let unlinked_lapse = stored_lapse(&pool, &user).await;
    let before = audit_snapshot(&inv).await;
    for since in [Some(10), None] {
        assert_eq!(
            inv.observe_boosty_lapse_for(&user, 202, since)
                .await
                .unwrap(),
            None,
        );
        assert_eq!(stored_lapse(&pool, &user).await, unlinked_lapse);
        assert_eq!(audit_snapshot(&inv).await, before);
    }

    inv.link_boosty_subscriber(&user, 303).await.unwrap();
    let before = audit_snapshot(&inv).await;
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, 202, Some(10))
            .await
            .unwrap(),
        None,
    );
    assert_eq!(stored_lapse(&pool, &user).await, None);
    assert_eq!(audit_snapshot(&inv).await, before);
    assert_eq!(
        inv.observe_boosty_lapse_for(&user, 303, Some(70))
            .await
            .unwrap(),
        Some(Some(70)),
    );
    assert_audit_change(&inv, before, OBSERVED, &user, Some(70)).await;
}

#[tokio::test]
async fn failed_audit_insert_rolls_back_each_lapse_transition() {
    let (dir, inv) = inventory().await;
    let user = add_user(&inv, "alpha", "00000000-0000-4000-8000-000000000001").await;
    inv.link_boosty_subscriber(&user, 101).await.unwrap();
    let pool = connect(&dir).await;

    for (existing, attempts) in [(None, &[Some(30)][..]), (Some(30), &[Some(20), None][..])] {
        if let Some(since) = existing {
            assert_eq!(
                inv.observe_boosty_lapse_for(&user, 101, Some(since))
                    .await
                    .unwrap(),
                Some(existing),
            );
        }
        sqlx::query(
            "CREATE TRIGGER reject_lapse_audit BEFORE INSERT ON audit_log
             WHEN NEW.action LIKE 'boosty.lapse.%'
             BEGIN SELECT RAISE(ABORT, 'fixture failure'); END",
        )
        .execute(&pool)
        .await
        .unwrap();
        let before = audit_snapshot(&inv).await;

        for &since in attempts {
            assert!(
                inv.observe_boosty_lapse_for(&user, 101, since)
                    .await
                    .is_err(),
                "the audit trigger should reject the transition from {existing:?} to {since:?}",
            );
            assert_eq!(stored_lapse(&pool, &user).await, existing);
            assert_eq!(audit_snapshot(&inv).await, before);
        }

        sqlx::query("DROP TRIGGER reject_lapse_audit")
            .execute(&pool)
            .await
            .unwrap();
    }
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
async fn confirmation_requires_a_stored_report() {
    let (_source_dir, source) = inventory().await;
    let synced_at = store_confirmation_report(&source, CONFIRM_REPORT).await;
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    assert_eq!(inv.boosty_last_report().await.unwrap(), None);
    assert_confirmation_rejected(&inv, &pool, &user, CONFIRM_REPORT, &synced_at).await;
}

#[tokio::test]
async fn confirmation_requires_the_current_report_bytes() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    inv.set_boosty_last_report(CONFIRM_REPORT).await.unwrap();
    let current_report = format!("{CONFIRM_REPORT}\n");
    let synced_at = store_confirmation_report(&inv, &current_report).await;

    assert_confirmation_rejected(&inv, &pool, &user, CONFIRM_REPORT, &synced_at).await;
    assert_confirmation_disables_once(&inv, &pool, &user, &current_report, &synced_at).await;
}

#[tokio::test]
async fn confirmation_requires_the_current_sync_timestamp_even_for_identical_bytes() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    let stale = store_confirmation_report(&inv, CONFIRM_REPORT).await;
    let update = sqlx::query(
        "UPDATE boosty_settings
         SET last_sync_at = CASE last_sync_at
             WHEN '2099-01-01T00:00:00Z' THEN '2099-01-01T00:00:01Z'
             ELSE '2099-01-01T00:00:00Z' END
         WHERE last_sync_at = ?",
    )
    .bind(&stale)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(update.rows_affected(), 1);
    let (report, current) = inv.boosty_last_report().await.unwrap().unwrap();
    assert_eq!(report, CONFIRM_REPORT);
    assert_ne!(current, stale);

    assert_confirmation_rejected(&inv, &pool, &user, &report, &stale).await;
    assert_confirmation_disables_once(&inv, &pool, &user, &report, &current).await;
}

#[tokio::test]
async fn confirmation_requires_pending_membership_and_an_exact_decision_for_the_user() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;

    for report in [
        r#"{"observed_at":2050,"lapsed_pending":["demo"]}"#,
        r#"{"observed_at":2050,"lapse_decisions":{"demo":[42,1000]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["other"],"lapse_decisions":{"demo":[42,1000]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"other":[42,1000]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"demo":[43,1000]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"demo":[42,999]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"demo":[42,"1000"]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"demo":["42",1000]}}"#,
        r#"{"observed_at":2050,"lapsed_pending":["demo"],"lapse_decisions":{"demo":[42,1000,0]}}"#,
    ] {
        let synced_at = store_confirmation_report(&inv, report).await;
        assert_confirmation_rejected(&inv, &pool, &user, report, &synced_at).await;
        assert_eq!(stored_lapse(&pool, &user).await, Some(CONFIRM_SINCE));
    }
}

#[tokio::test]
async fn matching_pending_and_decision_cannot_validate_a_malformed_sync_report() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    for (field, invalid) in [
        ("observed_at", json!("2050")),
        ("enabled", json!(null)),
        ("enabled", json!("other")),
        ("enabled", json!(["other", false])),
        ("subscribers", json!(null)),
        ("subscribers", json!({"subscriber_id": 42})),
        ("subscribers", json!([42])),
        (
            "subscribers",
            json!([{"subscriber_id": 42}, {"subscriber_id": "7"}]),
        ),
        ("subscribers", json!([{"subscriber_id": 42.5}])),
        ("total_subscribers", json!(null)),
        ("total_subscribers", json!(-1)),
        ("total_subscribers", json!(1.5)),
        ("total_subscribers", json!("1")),
        ("lapsed_pending", json!(["demo", null])),
        ("lapse_decisions", json!({"demo": [42, 1000], "other": [7]})),
    ] {
        let mut report: Value = serde_json::from_str(CONFIRM_REPORT).unwrap();
        report[field] = invalid;
        let report = report.to_string();
        let synced_at = store_confirmation_report(&inv, &report).await;
        assert_confirmation_rejected(&inv, &pool, &user, &report, &synced_at).await;
    }

    for report in ["null", "[]", r#"["demo", {"demo":[42,1000]}]"#] {
        let synced_at = store_confirmation_report(&inv, report).await;
        assert_confirmation_rejected(&inv, &pool, &user, report, &synced_at).await;
    }
}

#[tokio::test]
async fn confirmation_accepts_well_typed_sync_fields_and_defaults_omitted_fields() {
    for (subscribers, total) in [(json!([]), 0), (json!([{"subscriber_id": 42}]), 1)] {
        let (dir, inv, user) = confirmation_inventory().await;
        let pool = connect(&dir).await;
        let report = json!({
            "lapsed_pending": ["demo"],
            "lapse_decisions": {"demo": [42, 1000]},
            "enabled": ["other"],
            "subscribers": subscribers,
            "total_subscribers": total,
        })
        .to_string();
        let synced_at = store_confirmation_report(&inv, &report).await;
        assert_confirmation_disables_once(&inv, &pool, &user, &report, &synced_at).await;
    }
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

#[tokio::test]
async fn confirmation_rolls_back_when_either_write_fails() {
    let (dir, inv, user) = confirmation_inventory().await;
    let synced_at = store_confirmation_report(&inv, CONFIRM_REPORT).await;
    let pool = connect(&dir).await;
    let before = audit_snapshot(&inv).await;

    for trigger_sql in [
        "CREATE TRIGGER reject_confirmation BEFORE INSERT ON audit_log
         WHEN NEW.action = 'boosty.disable'
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
        "CREATE TRIGGER reject_confirmation BEFORE UPDATE ON users
         WHEN OLD.id = 'demo'
         BEGIN SELECT RAISE(ABORT, 'fixture user update failure'); END",
    ] {
        sqlx::query(trigger_sql).execute(&pool).await.unwrap();
        assert!(
            inv.confirm_boosty_lapse(
                &user,
                CONFIRM_SUBSCRIBER,
                CONFIRM_SINCE,
                CONFIRM_REPORT,
                &synced_at,
            )
            .await
            .is_err(),
            "fixture trigger should reject the confirmation: {trigger_sql}",
        );
        assert!(!inv.get_user(&user).await.unwrap().unwrap().disabled);
        assert_eq!(stored_lapse(&pool, &user).await, Some(CONFIRM_SINCE));
        assert_eq!(audit_snapshot(&inv).await, before);

        sqlx::query("DROP TRIGGER reject_confirmation")
            .execute(&pool)
            .await
            .unwrap();
    }

    assert_confirmation_disables_once(&inv, &pool, &user, CONFIRM_REPORT, &synced_at).await;
}

const IGNORE_AUDIT: &str = "CREATE TRIGGER ignore_audit BEFORE INSERT ON audit_log
    BEGIN SELECT RAISE(IGNORE); END";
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
async fn subscription_flips_only_the_matched_account_and_audits_once() {
    for (observed, action) in [
        (Some(0), "boosty.disable"),
        (Some(i64::MAX), "boosty.disable"),
        (None, "boosty.enable"),
    ] {
        let (_dir, inv, pool, user) = subscription_inventory(observed.is_none(), observed).await;
        snapshot_users(&pool).await;
        let update = sqlx::query("UPDATE expected_users SET disabled = ? WHERE id = ?")
            .bind(observed.is_some())
            .bind(&user.0)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(update.rows_affected(), 1);
        let mut expected = audit_snapshot(&inv).await;
        expected.push(json!({
            "actor": "boosty-bridge",
            "action": action,
            "target": &user.0,
            "payload": {"reason": "subscription reconcile"},
        }));
        expected.sort_by_cached_key(Value::to_string);

        assert!(
            inv.apply_boosty_subscription_state(&user, 101, observed)
                .await
                .unwrap()
        );
        assert_eq!(
            inv.get_user(&user).await.unwrap().unwrap().disabled,
            observed.is_some()
        );
        assert_eq!(stored_lapse(&pool, &user).await, observed);
        assert_expected_users(&pool).await;
        assert_eq!(audit_snapshot(&inv).await, expected);

        assert_subscription_noops(&inv, &pool, &[(&user, 101, observed)]).await;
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

#[tokio::test]
async fn subscription_requires_the_current_user_and_subscriber_even_with_an_identical_lapse() {
    for observed in [Some(1000), None] {
        let (_dir, inv, pool, user) = subscription_inventory(observed.is_none(), observed).await;
        inv.link_boosty_subscriber(&user, 303).await.unwrap();
        assert_eq!(
            inv.observe_boosty_lapse_for(&user, 303, observed)
                .await
                .unwrap(),
            Some(observed)
        );
        assert_eq!(stored_lapse(&pool, &user).await, observed);
        let missing = UserId("missing".to_owned());
        snapshot_users(&pool).await;
        assert_subscription_noops(
            &inv,
            &pool,
            &[
                (&user, 101, observed),
                (&user, 202, observed),
                (&missing, 303, observed),
            ],
        )
        .await;
    }
}

#[tokio::test]
async fn subscription_rejects_an_unlinked_account() {
    let (_dir, inv, pool, user) = subscription_inventory(true, None).await;
    inv.unlink_boosty_subscriber(&user).await.unwrap();
    assert!(inv.get_user(&user).await.unwrap().unwrap().disabled);
    assert_eq!(stored_lapse(&pool, &user).await, None);
    snapshot_users(&pool).await;
    assert_subscription_noops(&inv, &pool, &[(&user, 101, None)]).await;
}

#[tokio::test]
async fn subscription_flips_roll_back_on_aborted_or_ignored_audit_inserts() {
    for trigger in [REJECT_AUDIT, IGNORE_AUDIT] {
        for observed in [Some(1000), None] {
            let (_dir, inv, pool, user) =
                subscription_inventory(observed.is_none(), observed).await;
            snapshot_users(&pool).await;
            let before = audit_snapshot(&inv).await;
            sqlx::query(trigger).execute(&pool).await.unwrap();
            assert!(
                inv.apply_boosty_subscription_state(&user, 101, observed)
                    .await
                    .is_err(),
                "expected failed audit for {observed:?} with {trigger}",
            );
            assert_expected_users(&pool).await;
            assert_eq!(audit_snapshot(&inv).await, before);
        }
    }
}

#[tokio::test]
async fn ignored_audit_rolls_back_recording_backdating_and_clearing_a_lapse() {
    for (original, attempted) in [(None, Some(30)), (Some(30), Some(20)), (Some(30), None)] {
        let (_dir, inv, pool, user) = subscription_inventory(false, original).await;
        snapshot_users(&pool).await;
        let before = audit_snapshot(&inv).await;
        sqlx::query(IGNORE_AUDIT).execute(&pool).await.unwrap();
        assert!(
            inv.observe_boosty_lapse_for(&user, 101, attempted)
                .await
                .is_err(),
            "ignored audit for {original:?} -> {attempted:?} must fail",
        );
        assert_expected_users(&pool).await;
        assert_eq!(audit_snapshot(&inv).await, before);
    }
}

#[tokio::test]
async fn ignored_confirmation_audit_preserves_users_and_report() {
    let (dir, inv, user) = confirmation_inventory().await;
    let pool = connect(&dir).await;
    let synced_at = store_confirmation_report(&inv, CONFIRM_REPORT).await;
    let report = inv.boosty_last_report().await.unwrap();
    snapshot_users(&pool).await;
    let before = audit_snapshot(&inv).await;
    sqlx::query(IGNORE_AUDIT).execute(&pool).await.unwrap();

    assert!(
        inv.confirm_boosty_lapse(
            &user,
            CONFIRM_SUBSCRIBER,
            CONFIRM_SINCE,
            CONFIRM_REPORT,
            &synced_at,
        )
        .await
        .is_err()
    );
    assert_expected_users(&pool).await;
    assert_eq!(inv.boosty_last_report().await.unwrap(), report);
    assert_eq!(audit_snapshot(&inv).await, before);
}

#[tokio::test]
async fn ignored_lapse_updates_fail_only_when_the_observation_requires_a_change() {
    for (original, attempted) in [(None, Some(30)), (Some(30), Some(20)), (Some(30), None)] {
        let (_dir, inv, pool, user) = subscription_inventory(false, original).await;
        snapshot_users(&pool).await;
        let before = audit_snapshot(&inv).await;
        sqlx::query(
            "CREATE TRIGGER ignore_lapse BEFORE UPDATE OF boosty_lapsed_since ON users
             BEGIN SELECT RAISE(IGNORE); END",
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            inv.observe_boosty_lapse_for(&user, 101, attempted)
                .await
                .is_err(),
            "ignored lapse update for {original:?} -> {attempted:?} must fail",
        );
        assert_expected_users(&pool).await;
        assert_eq!(audit_snapshot(&inv).await, before);

        assert_eq!(
            inv.observe_boosty_lapse_for(&user, 101, original)
                .await
                .unwrap(),
            Some(original),
        );
        assert_expected_users(&pool).await;
        assert_eq!(audit_snapshot(&inv).await, before);
    }
}
