#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use tempfile::TempDir;

use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir)).await.expect("open")
}

fn user(id: &str) -> User {
    User {
        id: UserId(id.to_string()),
        uuid: format!("uuid-of-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[tokio::test]
async fn deleting_user_keeps_their_access_rows_with_null_user_id() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    inv.log_sub_access(&UserId("alice".into()), "9.9.9.9", None, 200, 100)
        .await
        .unwrap();

    let raw = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(&dir).display()))
        .await
        .unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&raw)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = 'alice'")
        .execute(&raw)
        .await
        .unwrap();

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sub_access_log WHERE ip = '9.9.9.9' AND user_id IS NULL",
    )
    .fetch_one(&raw)
    .await
    .unwrap();
    assert_eq!(
        count, 1,
        "row must SURVIVE user delete with user_id NULLed (was the \
         CASCADE→SET NULL fix in migration 0004)"
    );

    let n = inv
        .distinct_ips_for_user(&UserId("alice".into()), 24)
        .await
        .unwrap();
    assert_eq!(
        n, 0,
        "deleted user's orphaned rows must not show up in \
         distinct_ips_for_user — it filters by `user_id = ?1`"
    );
    raw.close().await;
}
