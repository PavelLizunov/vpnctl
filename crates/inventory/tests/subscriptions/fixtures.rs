#![allow(clippy::unwrap_used)]

use super::common::db_path;
use tempfile::TempDir;
use vpnctl_core::{User, UserId};

pub(super) fn user(id: &str) -> User {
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

pub(super) async fn raw_pool(dir: &TempDir) -> sqlx::SqlitePool {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(dir).display()))
        .await
        .unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .unwrap();
    pool
}

pub(super) async fn inject_sub_access_at(pool: &sqlx::SqlitePool, uid: &str, ip: &str, ts: &str) {
    sqlx::query(
        "INSERT INTO sub_access_log (ts, user_id, ip, status, bytes)
         VALUES (?1, ?2, ?3, 200, 100)",
    )
    .bind(ts)
    .bind(uid)
    .bind(ip)
    .execute(pool)
    .await
    .unwrap();
}

pub(super) async fn inject_sub_access_offset(
    pool: &sqlx::SqlitePool,
    uid: &str,
    ip: &str,
    offset: &str,
) {
    sqlx::query(
        "INSERT INTO sub_access_log (ts, user_id, ip, status, bytes)
         VALUES (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1), ?2, ?3, 200, 100)",
    )
    .bind(offset)
    .bind(uid)
    .bind(ip)
    .execute(pool)
    .await
    .unwrap();
}
