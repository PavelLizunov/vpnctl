#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};
use sqlx::SqlitePool;
use tempfile::TempDir;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

async fn inventory() -> (TempDir, SqliteInventory, SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&path).await.unwrap();
    let pool = SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    (dir, inv, pool)
}

async fn add_user(inv: &SqliteInventory, name: &str, number: u8, disabled: bool) -> User {
    let user = User {
        id: UserId(name.to_owned()),
        uuid: format!("00000000-0000-4000-8000-{number:012}"),
        tuic_password: Some(format!("fixture-password-{name}")),
        wireguard_pubkey: Some(format!("{number:042}A=")),
        wireguard_private: Some(format!("{number:042}Q=")),
        sub_token: Some(format!("{number:064x}")),
        vpn_router_device_id: None,
        disabled,
    };
    inv.add_user(&user).await.unwrap();
    user
}

async fn audit(inv: &SqliteInventory) -> Vec<Value> {
    let mut rows: Vec<_> = inv
        .recent_audit(100)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| {
            json!({
                "actor": entry.actor,
                "action": entry.action,
                "target": entry.target,
                "payload": entry.payload,
            })
        })
        .collect();
    rows.sort_by_cached_key(Value::to_string);
    rows
}

async fn assert_change(
    inv: &SqliteInventory,
    mut before: Vec<Value>,
    actor: &str,
    user: &UserId,
    desired: Option<i64>,
) {
    let action = if desired.is_some() {
        "boosty.link"
    } else {
        "boosty.unlink"
    };
    before.push(json!({
        "actor": actor,
        "action": action,
        "target": &user.0,
        "payload": desired.map(|id| json!({"subscriber_id": id})),
    }));
    before.sort_by_cached_key(Value::to_string);
    assert_eq!(audit(inv).await, before);
}

async fn assert_account(inv: &SqliteInventory, expected: &User) {
    let actual = inv.get_user(&expected.id).await.unwrap().unwrap();
    assert_eq!(actual.id.0, expected.id.0);
    assert_eq!(actual.disabled, expected.disabled);
    assert_eq!(actual.uuid, expected.uuid);
    assert_eq!(actual.tuic_password, expected.tuic_password);
    assert_eq!(actual.wireguard_pubkey, expected.wireguard_pubkey);
    assert_eq!(actual.wireguard_private, expected.wireguard_private);
    assert_eq!(actual.sub_token, expected.sub_token);
    assert_eq!(actual.vpn_router_device_id, expected.vpn_router_device_id);
}

async fn assert_state(
    inv: &SqliteInventory,
    pool: &SqlitePool,
    user: &User,
    subscriber: i64,
    linked: bool,
    since: Option<i64>,
) {
    assert_account(inv, user).await;
    let stored: Option<i64> =
        sqlx::query_scalar("SELECT boosty_lapsed_since FROM users WHERE id = ?")
            .bind(&user.id.0)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(stored, since);
    // Re-observing the stored value is a no-op and identifies the current subscriber.
    assert_eq!(
        inv.observe_boosty_lapse_for(&user.id, subscriber, stored)
            .await
            .unwrap(),
        linked.then_some(since),
    );
}

async fn observe(inv: &SqliteInventory, user: &UserId, subscriber: i64, since: Option<i64>) {
    assert_eq!(
        inv.observe_boosty_lapse_for(user, subscriber, since)
            .await
            .unwrap(),
        Some(since),
    );
}

async fn seed_orphaned_lapse(pool: &SqlitePool, user: &UserId) {
    let result = sqlx::query("UPDATE users SET boosty_lapsed_since = 77 WHERE id = ?")
        .bind(&user.0)
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(result.rows_affected(), 1);
}

#[tokio::test]
async fn sharing_a_subscriber_preserves_accounts_and_clears_only_the_changed_lapse() {
    let (_dir, inv, pool) = inventory().await;
    let alpha = add_user(&inv, "alpha", 1, false).await;
    let beta = add_user(&inv, "beta", 2, true).await;
    let id = i64::MAX;

    let before = audit(&inv).await;
    assert!(
        inv.set_boosty_admin_link(&alpha.id, None, Some(id))
            .await
            .unwrap()
    );
    assert_change(&inv, before, "admin", &alpha.id, Some(id)).await;
    observe(&inv, &alpha.id, id, Some(31)).await;
    seed_orphaned_lapse(&pool, &beta.id).await;

    let before = audit(&inv).await;
    assert!(
        inv.set_boosty_admin_link(&beta.id, None, Some(id))
            .await
            .unwrap()
    );
    assert_state(&inv, &pool, &alpha, id, true, Some(31)).await;
    assert_state(&inv, &pool, &beta, id, true, None).await;
    assert_change(&inv, before, "admin", &beta.id, Some(id)).await;
    observe(&inv, &beta.id, id, Some(42)).await;

    let before = audit(&inv).await;
    assert!(
        inv.set_boosty_admin_link(&alpha.id, Some(id), None)
            .await
            .unwrap()
    );
    assert_state(&inv, &pool, &alpha, id, false, None).await;
    assert_state(&inv, &pool, &beta, id, true, Some(42)).await;
    assert_change(&inv, before, "admin", &alpha.id, None).await;

    let before = audit(&inv).await;
    assert!(
        inv.set_boosty_admin_link(&beta.id, Some(id), None)
            .await
            .unwrap()
    );
    assert_state(&inv, &pool, &beta, id, false, None).await;
    assert_change(&inv, before, "admin", &beta.id, None).await;
}

#[tokio::test]
async fn invalid_missing_stale_and_repeated_forms_leave_no_trace() {
    let (_dir, inv, pool) = inventory().await;
    let user = add_user(&inv, "alpha", 1, false).await;
    let missing = UserId("missing".to_owned());
    seed_orphaned_lapse(&pool, &user.id).await;
    let before = audit(&inv).await;
    for (expected, desired) in [(None, Some(1)), (Some(1), None)] {
        assert!(
            !inv.set_boosty_admin_link(&missing, expected, desired)
                .await
                .unwrap()
        );
    }
    assert!(inv.get_user(&missing).await.unwrap().is_none());

    for (expected, desired) in [
        (None, None),
        (None, Some(0)),
        (None, Some(-1)),
        (None, Some(i64::MIN)),
        (Some(1), None),
        (Some(1), Some(1)),
        (Some(1), Some(2)),
    ] {
        assert!(
            !inv.set_boosty_admin_link(&user.id, expected, desired)
                .await
                .unwrap()
        );
        assert_state(&inv, &pool, &user, 1, false, Some(77)).await;
        assert_eq!(audit(&inv).await, before);
    }

    assert!(
        inv.set_boosty_admin_link(&user.id, None, Some(1))
            .await
            .unwrap()
    );
    assert_state(&inv, &pool, &user, 1, true, None).await;
    observe(&inv, &user.id, 1, Some(15)).await;
    let before = audit(&inv).await;
    for (expected, desired) in [
        (None, None),
        (None, Some(1)),
        (None, Some(2)),
        (Some(0), None),
        (Some(-1), None),
        (Some(i64::MIN), None),
        (Some(2), None),
        (Some(1), Some(1)),
        (Some(1), Some(2)),
        (Some(1), Some(0)),
        (Some(2), Some(1)),
    ] {
        assert!(
            !inv.set_boosty_admin_link(&user.id, expected, desired)
                .await
                .unwrap()
        );
        assert_state(&inv, &pool, &user, 1, true, Some(15)).await;
        assert_eq!(audit(&inv).await, before);
    }

    assert!(
        inv.set_boosty_admin_link(&user.id, Some(1), None)
            .await
            .unwrap()
    );
    let before = audit(&inv).await;
    assert!(
        !inv.set_boosty_admin_link(&user.id, Some(1), None)
            .await
            .unwrap()
    );
    assert_state(&inv, &pool, &user, 1, false, None).await;
    assert_eq!(audit(&inv).await, before);
}

#[tokio::test]
async fn cli_relinks_and_recovery_survive_stale_admin_forms_and_repeated_cli_calls() {
    let (_dir, inv, pool) = inventory().await;
    let user = add_user(&inv, "alpha", 1, true).await;
    let before = audit(&inv).await;
    inv.link_boosty_subscriber(&user.id, 11).await.unwrap();
    assert_state(&inv, &pool, &user, 11, true, None).await;
    assert_change(&inv, before, "cli", &user.id, Some(11)).await;
    observe(&inv, &user.id, 11, Some(10)).await;

    let before = audit(&inv).await;
    inv.link_boosty_subscriber(&user.id, 11).await.unwrap();
    assert_state(&inv, &pool, &user, 11, true, Some(10)).await;
    assert_eq!(audit(&inv).await, before);

    inv.link_boosty_subscriber(&user.id, 22).await.unwrap();
    assert_state(&inv, &pool, &user, 22, true, None).await;
    assert_state(&inv, &pool, &user, 11, false, None).await;
    assert_change(&inv, before, "cli", &user.id, Some(22)).await;

    for since in [Some(20), None] {
        observe(&inv, &user.id, 22, since).await;
        let before = audit(&inv).await;
        assert!(
            !inv.set_boosty_admin_link(&user.id, Some(11), None)
                .await
                .unwrap()
        );
        assert!(
            !inv.set_boosty_admin_link(&user.id, None, Some(11))
                .await
                .unwrap()
        );
        assert_state(&inv, &pool, &user, 22, true, since).await;
        assert_eq!(audit(&inv).await, before);
    }

    observe(&inv, &user.id, 22, Some(30)).await;
    let before = audit(&inv).await;
    inv.unlink_boosty_subscriber(&user.id).await.unwrap();
    assert_state(&inv, &pool, &user, 22, false, None).await;
    assert_change(&inv, before, "cli", &user.id, None).await;

    let before = audit(&inv).await;
    inv.unlink_boosty_subscriber(&user.id).await.unwrap();
    assert_state(&inv, &pool, &user, 22, false, None).await;
    assert_eq!(audit(&inv).await, before);
}

#[tokio::test]
async fn either_write_failure_rolls_back_admin_and_cli_transitions() {
    let (_dir, inv, pool) = inventory().await;
    let free = add_user(&inv, "alpha", 1, false).await;
    let linked = add_user(&inv, "beta", 2, true).await;
    seed_orphaned_lapse(&pool, &free.id).await;
    inv.link_boosty_subscriber(&linked.id, 11).await.unwrap();
    observe(&inv, &linked.id, 11, Some(42)).await;
    let before = audit(&inv).await;

    // Reuse one SQLite schema cache when dropping and recreating the same trigger.
    let mut ddl = pool.acquire().await.unwrap();
    for trigger in [
        "CREATE TRIGGER reject_change BEFORE INSERT ON audit_log
         WHEN NEW.action IN ('boosty.link', 'boosty.unlink')
         BEGIN SELECT RAISE(ABORT, 'audit fixture failure'); END",
        "CREATE TRIGGER reject_change BEFORE UPDATE ON users
         BEGIN SELECT RAISE(ABORT, 'user fixture failure'); END",
    ] {
        sqlx::query(trigger).execute(&mut *ddl).await.unwrap();

        assert!(
            inv.set_boosty_admin_link(&free.id, None, Some(22))
                .await
                .is_err()
        );
        assert_state(&inv, &pool, &free, 22, false, Some(77)).await;
        assert!(
            inv.set_boosty_admin_link(&linked.id, Some(11), None)
                .await
                .is_err()
        );
        assert_state(&inv, &pool, &linked, 11, true, Some(42)).await;
        assert!(inv.link_boosty_subscriber(&free.id, 22).await.is_err());
        assert_state(&inv, &pool, &free, 22, false, Some(77)).await;
        assert!(inv.link_boosty_subscriber(&linked.id, 33).await.is_err());
        assert_state(&inv, &pool, &linked, 11, true, Some(42)).await;
        assert!(inv.unlink_boosty_subscriber(&linked.id).await.is_err());
        assert_state(&inv, &pool, &linked, 11, true, Some(42)).await;
        assert_eq!(audit(&inv).await, before);

        sqlx::query("DROP TRIGGER reject_change")
            .execute(&mut *ddl)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn concurrent_same_account_forms_commit_and_audit_exactly_one_winner() {
    let (dir, inv, pool) = inventory().await;
    let other = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let user = add_user(&inv, "alpha", 1, false).await;

    for second_id in [11, 22] {
        let before = audit(&inv).await;
        let (first, second) = tokio::join!(
            inv.set_boosty_admin_link(&user.id, None, Some(11)),
            other.set_boosty_admin_link(&user.id, None, Some(second_id)),
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_ne!(first, second);
        let winner = if first { 11 } else { second_id };
        assert_state(&inv, &pool, &user, winner, true, None).await;
        assert_change(&inv, before, "admin", &user.id, Some(winner)).await;

        observe(&inv, &user.id, winner, Some(42)).await;
        let before = audit(&inv).await;
        let (first, second) = tokio::join!(
            inv.set_boosty_admin_link(&user.id, Some(winner), None),
            other.set_boosty_admin_link(&user.id, Some(winner), None),
        );
        assert_ne!(first.unwrap(), second.unwrap());
        assert_state(&inv, &pool, &user, winner, false, None).await;
        assert_change(&inv, before, "admin", &user.id, None).await;
    }
}

#[tokio::test]
async fn admin_can_remove_but_not_create_an_exact_legacy_nonpositive_link() {
    use sqlx::{Column, Row, ValueRef};

    let (_dir, inv, pool) = inventory().await;
    let user = add_user(&inv, "alpha", 1, false).await;

    for (legacy, stale) in [(0, -1), (-1, 0), (i64::MIN, -1)] {
        inv.link_boosty_subscriber(&user.id, legacy).await.unwrap();
        observe(&inv, &user.id, legacy, Some(42)).await;
        let before = audit(&inv).await;
        assert!(
            !inv.set_boosty_admin_link(&user.id, Some(stale), None)
                .await
                .unwrap()
        );
        assert_state(&inv, &pool, &user, legacy, true, Some(42)).await;
        assert_eq!(audit(&inv).await, before);

        assert!(
            inv.set_boosty_admin_link(&user.id, Some(legacy), None)
                .await
                .unwrap()
        );
        assert_state(&inv, &pool, &user, legacy, false, None).await;
        assert_change(&inv, before, "admin", &user.id, None).await;

        let before = audit(&inv).await;
        for (expected, desired) in [(Some(legacy), None), (None, Some(legacy))] {
            assert!(
                !inv.set_boosty_admin_link(&user.id, expected, desired)
                    .await
                    .unwrap()
            );
            assert_state(&inv, &pool, &user, legacy, false, None).await;
            assert_eq!(audit(&inv).await, before);
        }
    }

    // The JSON audit snapshot cannot distinguish SQL NULL from a stored JSON null.
    let unlinks = sqlx::query("SELECT * FROM audit_log WHERE action = 'boosty.unlink'")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(unlinks.len(), 3);
    for row in unlinks {
        let payload = row
            .columns()
            .iter()
            .find(|column| column.name().starts_with("payload"))
            .unwrap();
        assert!(row.try_get_raw(payload.ordinal()).unwrap().is_null());
    }
}
