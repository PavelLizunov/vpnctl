#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctl_inventory::{SqliteInventory, VpnCumulativeCounter, VpnCumulativeTick};

fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir))
        .await
        .expect("open inventory")
}

fn server(id: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(id: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("uuid-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn counter(id: &str, upload_total: u64, download_total: u64) -> VpnCumulativeCounter {
    VpnCumulativeCounter {
        user_id: UserId(id.into()),
        upload_total,
        download_total,
    }
}

fn tick(
    server_upload_total: u64,
    server_download_total: u64,
    uptime_seconds: u64,
    active_connections: u32,
    users: Vec<VpnCumulativeCounter>,
) -> VpnCumulativeTick {
    VpnCumulativeTick {
        server_upload_total,
        server_download_total,
        uptime_seconds,
        generation: None,
        active_connections,
        users,
    }
}

#[derive(Debug)]
struct RawRow {
    user_id: Option<String>,
    upload_bytes: u64,
    download_bytes: u64,
}

async fn rows(dir: &TempDir, server_id: &ServerId) -> Vec<RawRow> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(dir).display()))
        .await
        .expect("connect to test inventory");
    let raw: Vec<(Option<String>, i64, i64)> = sqlx::query_as(
        "SELECT user_id, upload_bytes, download_bytes \
         FROM vpn_connection_stats WHERE server_id = ? ORDER BY rowid",
    )
    .bind(&server_id.0)
    .fetch_all(&pool)
    .await
    .expect("read raw VPN rows");
    pool.close().await;
    raw.into_iter()
        .map(|(user_id, upload, download)| RawRow {
            user_id,
            upload_bytes: upload.try_into().expect("non-negative upload"),
            download_bytes: download.try_into().expect("non-negative download"),
        })
        .collect()
}

fn sums_for(rows: &[RawRow], user_id: Option<&str>) -> (u64, u64) {
    rows.iter()
        .filter(|row| row.user_id.as_deref() == user_id)
        .fold((0, 0), |(upload, download), row| {
            (upload + row.upload_bytes, download + row.download_bytes)
        })
}

async fn fixture(dir: &TempDir, users: &[&str]) -> (SqliteInventory, ServerId) {
    let inv = open(dir).await;
    let server_id = ServerId("edge-1".into());
    inv.add_server(&server("edge-1")).await.expect("add server");
    for id in users {
        inv.add_user(&user(id)).await.expect("add user");
    }
    (inv, server_id)
}

#[tokio::test]
async fn reopening_the_database_continues_persisted_baselines() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 2_000, 172_800, 1, vec![counter("alice", 400, 500)]),
    )
    .await
    .unwrap();
    drop(inv);

    let reopened = open(&dir).await;
    let written = reopened
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(1_300, 2_500, 172_860, 4, vec![counter("alice", 500, 700)]),
        )
        .await
        .unwrap();
    assert_eq!(written, 1);
    reopened
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(1_300, 2_500, 172_920, 5, vec![counter("alice", 500, 700)]),
        )
        .await
        .unwrap();
    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, Some("alice")), (100, 200));
    assert_eq!(sums_for(&raw, None), (200, 300));
}
