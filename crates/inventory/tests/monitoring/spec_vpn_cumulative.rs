#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::common::db_path;
use super::common::open;

use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctl_inventory::{SqliteInventory, VpnCumulativeCounter, VpnCumulativeTick};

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
    active_connections: u32,
}

async fn rows(dir: &TempDir, server_id: &ServerId) -> Vec<RawRow> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(dir).display()))
        .await
        .expect("connect to test inventory");
    let raw: Vec<(Option<String>, i64, i64, i64)> = sqlx::query_as(
        "SELECT user_id, upload_bytes, download_bytes, active_connections \
         FROM vpn_connection_stats WHERE server_id = ? ORDER BY rowid",
    )
    .bind(&server_id.0)
    .fetch_all(&pool)
    .await
    .expect("read raw VPN rows");
    pool.close().await;
    raw.into_iter()
        .map(|(user_id, upload, download, active)| RawRow {
            user_id,
            upload_bytes: upload.try_into().expect("non-negative upload"),
            download_bytes: download.try_into().expect("non-negative download"),
            active_connections: active.try_into().expect("non-negative connections"),
        })
        .collect()
}

fn row_for<'a>(rows: &'a [RawRow], user_id: Option<&str>) -> &'a RawRow {
    rows.iter()
        .find(|row| row.user_id.as_deref() == user_id)
        .unwrap_or_else(|| panic!("missing raw row for {user_id:?}: {rows:?}"))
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
async fn changed_generation_counts_fresh_totals_even_above_the_baseline() {
    for changed in [
        "00000000-0000-0000-0000-000000000001:200",
        "00000000-0000-0000-0000-000000000002:100",
    ] {
        let dir = TempDir::new().unwrap();
        let (inv, server_id) = fixture(&dir, &["alice"]).await;
        let mut sample = tick(100, 200, 100, 1, vec![counter("alice", 60, 120)]);
        sample.generation = Some("00000000-0000-0000-0000-000000000001:100".into());
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap();
        drop(inv);
        let inv = open(&dir).await;
        sample = tick(150, 300, 200, 2, vec![counter("alice", 90, 180)]);
        sample.generation = Some(changed.into());
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap();
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap();
        let raw = rows(&dir, &server_id).await;
        assert_eq!(sums_for(&raw, Some("alice")), (90, 180));
        assert_eq!(sums_for(&raw, None), (60, 120));

        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(&dir).display()))
            .await
            .unwrap();
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT generation FROM vpn_server_counter_baselines WHERE server_id = ?1",
        )
        .bind(&server_id.0)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored.as_deref(), Some(changed));
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'vpn_stats.generation'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 2, "an unchanged token must not add an audit row");
        pool.close().await;
        inv.close().await;
    }
}

#[tokio::test]
async fn same_generation_uses_deltas_despite_lower_uptime() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;
    for (upload, download, uptime) in [(100, 200, 1_000), (150, 300, 900)] {
        let mut sample = tick(
            upload,
            download,
            uptime,
            1,
            vec![counter("alice", upload, download)],
        );
        sample.generation = Some("00000000-0000-0000-0000-000000000001:100".into());
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap();
    }
    assert_eq!(
        sums_for(&rows(&dir, &server_id).await, Some("alice")),
        (50, 100)
    );
}

#[tokio::test]
async fn missing_generation_on_either_observation_keeps_the_uptime_heuristic() {
    for missing_prior in [true, false] {
        let dir = TempDir::new().unwrap();
        let (inv, server_id) = fixture(&dir, &["alice"]).await;
        for (index, (upload, download, uptime)) in
            [(100, 200, 1_000), (150, 300, 10)].into_iter().enumerate()
        {
            let mut sample = tick(
                upload,
                download,
                uptime,
                1,
                vec![counter("alice", upload, download)],
            );
            if (index == 0) != missing_prior {
                sample.generation = Some("00000000-0000-0000-0000-000000000001:100".into());
            }
            inv.record_vpn_cumulative_stats(&server_id, &sample)
                .await
                .unwrap();
        }
        assert_eq!(
            sums_for(&rows(&dir, &server_id).await, Some("alice")),
            (150, 300)
        );
    }
}

#[tokio::test]
async fn first_tick_seeds_then_monotonic_tick_persists_users_and_exact_remainder() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice", "bob"]).await;

    let seeded = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(
                1_000,
                2_000,
                3_600,
                2,
                vec![counter("alice", 100, 300), counter("bob", 200, 100)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(seeded, 0, "the first tick only seeds baselines");
    assert!(rows(&dir, &server_id).await.is_empty());

    let written = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(
                1_600,
                2_700,
                3_660,
                7,
                vec![counter("alice", 200, 500), counter("bob", 400, 200)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        written, 2,
        "user deltas are immediate; remainder is pending"
    );

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(
            1_600,
            2_700,
            3_720,
            9,
            vec![counter("alice", 200, 500), counter("bob", 400, 200)],
        ),
    )
    .await
    .unwrap();

    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, Some("alice")), (100, 200));
    assert_eq!(sums_for(&raw, Some("bob")), (200, 100));
    assert_eq!(sums_for(&raw, None), (300, 400));
    assert_eq!(row_for(&raw, None).active_connections, 9);
    assert_eq!(raw.iter().map(|row| row.upload_bytes).sum::<u64>(), 600);
    assert_eq!(raw.iter().map(|row| row.download_bytes).sum::<u64>(), 700);
}

#[tokio::test]
async fn lower_totals_are_resets_and_current_values_become_deltas() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(
            5_000,
            7_000,
            86_400,
            1,
            vec![counter("alice", 3_000, 4_000)],
        ),
    )
    .await
    .unwrap();

    let written = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(500, 700, 86_460, 3, vec![counter("alice", 300, 400)]),
        )
        .await
        .unwrap();
    assert_eq!(written, 1);
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(500, 700, 86_520, 4, vec![counter("alice", 300, 400)]),
    )
    .await
    .unwrap();

    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, Some("alice")), (300, 400));
    assert_eq!(sums_for(&raw, None), (200, 300));
}

#[tokio::test]
async fn observation_delay_does_not_reset_monotonic_or_unchanged_counters() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 2_000, 1_000, 1, vec![counter("alice", 1_000, 2_000)]),
    )
    .await
    .unwrap();

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(&dir).display()))
        .await
        .unwrap();
    for (upload, download, uptime) in [(1_100, 2_200, 1_060), (1_100, 2_200, 1_060)] {
        sqlx::query(
            "UPDATE vpn_server_counter_baselines SET observed_at = unixepoch() - 120
             WHERE server_id = ?1",
        )
        .bind(&server_id.0)
        .execute(&pool)
        .await
        .unwrap();
        inv.record_vpn_cumulative_stats(
            &server_id,
            &tick(
                upload,
                download,
                uptime,
                1,
                vec![counter("alice", upload, download)],
            ),
        )
        .await
        .unwrap();
    }
    pool.close().await;

    let raw = rows(&dir, &server_id).await;
    assert_eq!(raw.len(), 1, "a delayed quiet tick must not invent traffic");
    assert_eq!(sums_for(&raw, Some("alice")), (100, 200));
    assert_eq!(sums_for(&raw, None), (0, 0));
}

#[tokio::test]
async fn observation_gap_with_lower_counter_still_detects_restart() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 2_000, 60, 1, vec![counter("alice", 1_000, 2_000)]),
    )
    .await
    .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(&dir).display()))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE vpn_server_counter_baselines SET observed_at = unixepoch() - 300
         WHERE server_id = ?1",
    )
    .bind(&server_id.0)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_200, 500, 120, 1, vec![counter("alice", 1_200, 500)]),
    )
    .await
    .unwrap();
    assert_eq!(
        sums_for(&rows(&dir, &server_id).await, Some("alice")),
        (1_200, 500)
    );
}

#[tokio::test]
async fn lower_uptime_resets_both_directions_even_when_one_counter_increases() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 5_000, 86_400, 1, vec![counter("alice", 600, 3_000)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_200, 5_300, 86_460, 1, vec![counter("alice", 700, 3_100)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_500, 2_000, 120, 2, vec![counter("alice", 700, 1_000)]),
    )
    .await
    .unwrap();

    let after_restart = rows(&dir, &server_id).await;
    assert_eq!(
        sums_for(&after_restart, None),
        (100, 200),
        "a restart flushes old pending immediately"
    );
    assert_eq!(row_for(&after_restart, None).active_connections, 2);
    assert!(after_restart.iter().any(|row| {
        row.user_id.as_deref() == Some("alice")
            && (row.upload_bytes, row.download_bytes) == (700, 1_000)
    }));

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_500, 2_000, 180, 3, vec![counter("alice", 700, 1_000)]),
    )
    .await
    .unwrap();

    let raw = rows(&dir, &server_id).await;
    assert_eq!(
        sums_for(&raw, Some("alice")),
        (800, 1_100),
        "the restart observation contributes both fresh counter directions"
    );
    assert_eq!(
        sums_for(&raw, None),
        (900, 1_200),
        "old pending flushes and new restart excess matures exactly once"
    );
}

#[tokio::test]
async fn attributed_ahead_credit_is_repaid_without_emitting_bytes_twice() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 1_000, 10_000, 1, vec![counter("alice", 500, 500)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_100, 1_100, 10_060, 1, vec![counter("alice", 700, 650)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_300, 1_300, 10_120, 1, vec![counter("alice", 700, 650)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_300, 1_300, 10_180, 1, vec![counter("alice", 700, 650)]),
    )
    .await
    .unwrap();

    let raw = rows(&dir, &server_id).await;
    let (user_upload, user_download) = sums_for(&raw, Some("alice"));
    let (remainder_upload, remainder_download) = sums_for(&raw, None);

    assert_eq!((user_upload, user_download), (200, 150));
    assert_eq!(
        (remainder_upload, remainder_download),
        (100, 150),
        "later server growth must repay per-direction credit before remainder"
    );
    assert_eq!(
        (
            user_upload + remainder_upload,
            user_download + remainder_download
        ),
        (300, 300),
        "raw bytes across both ticks must equal net server growth exactly once"
    );
}

#[tokio::test]
async fn server_ahead_pending_is_consumed_by_delayed_user_catch_up() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 1_000, 20_000, 1, vec![counter("alice", 500, 500)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_300, 1_300, 20_060, 1, vec![counter("alice", 600, 600)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_300, 1_300, 20_120, 1, vec![counter("alice", 800, 800)]),
    )
    .await
    .unwrap();

    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, Some("alice")), (300, 300));
    assert_eq!(
        sums_for(&raw, None),
        (0, 0),
        "delayed user growth consumes pending instead of duplicating it"
    );
    assert!(
        raw.iter().all(|row| row.user_id.is_some()),
        "zero-byte active observations must not create NULL-user rows"
    );
}

#[tokio::test]
async fn mixed_reconciliation_consumes_prior_pending_before_current_server_growth() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_000, 1_000, 30_000, 1, vec![counter("alice", 500, 500)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_200, 1_200, 30_060, 1, vec![counter("alice", 500, 500)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_300, 1_300, 30_120, 1, vec![counter("alice", 700, 700)]),
    )
    .await
    .unwrap();

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(1_300, 1_300, 30_180, 1, vec![counter("alice", 800, 800)]),
    )
    .await
    .unwrap();

    let raw = rows(&dir, &server_id).await;
    let users = sums_for(&raw, Some("alice"));
    let remainder = sums_for(&raw, None);
    assert_eq!(users, (300, 300), "user deltas remain immediate and exact");
    assert_eq!(remainder, (0, 0), "fully consumed pending is never emitted");
    assert_eq!(
        (users.0 + remainder.0, users.1 + remainder.1),
        (300, 300),
        "mixed reconciliation must not duplicate pending as NULL remainder"
    );
    assert!(raw.iter().all(|row| row.user_id.is_some()));
}

#[tokio::test]
async fn duplicate_users_fail_without_advancing_any_baseline() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(100, 100, 10_000, 1, vec![counter("alice", 40, 40)]),
    )
    .await
    .unwrap();

    let duplicate = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(
                200,
                200,
                10_060,
                2,
                vec![counter("alice", 80, 80), counter("alice", 80, 80)],
            ),
        )
        .await;
    assert!(duplicate.is_err(), "duplicate users must reject the tick");
    assert!(rows(&dir, &server_id).await.is_empty());

    let written = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(200, 200, 10_060, 2, vec![counter("alice", 80, 80)]),
        )
        .await
        .unwrap();
    assert_eq!(written, 1);
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(200, 200, 10_120, 3, vec![counter("alice", 80, 80)]),
    )
    .await
    .unwrap();
    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, Some("alice")), (40, 40));
    assert_eq!(
        sums_for(&raw, None),
        (60, 60),
        "the rejected tick must not advance server or user baselines"
    );
}

#[tokio::test]
async fn unknown_users_are_skipped_without_losing_server_traffic() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;

    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(
            100,
            200,
            10_000,
            1,
            vec![counter("alice", 40, 50), counter("ghost", 10, 20)],
        ),
    )
    .await
    .unwrap();

    assert!(rows(&dir, &server_id).await.is_empty());

    let written = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(
                200,
                400,
                10_060,
                2,
                vec![counter("alice", 80, 130), counter("ghost", 20, 60)],
            ),
        )
        .await
        .unwrap();
    assert_eq!(written, 1, "known-user deltas must still be persisted");
    assert_eq!(rows(&dir, &server_id).await.len(), 1);

    for (uptime, expected_rows) in [(10_120, 1), (10_180, 0)] {
        let written = inv
            .record_vpn_cumulative_stats(
                &server_id,
                &tick(
                    200,
                    400,
                    uptime,
                    3,
                    vec![counter("alice", 80, 130), counter("ghost", 20, 60)],
                ),
            )
            .await
            .unwrap();
        assert_eq!(written, expected_rows, "pending remainder matures once");
    }
    let raw = rows(&dir, &server_id).await;
    assert_eq!(raw.len(), 2);
    assert_eq!(sums_for(&raw, Some("alice")), (40, 80));
    assert_eq!(sums_for(&raw, None), (60, 120));
    assert!(
        raw.iter()
            .all(|row| row.user_id.as_deref() != Some("ghost"))
    );

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(&dir).display()))
        .await
        .unwrap();
    let baselines: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT user_id, upload_total, download_total
         FROM vpn_user_counter_baselines WHERE server_id = ?1 ORDER BY user_id",
    )
    .bind(&server_id.0)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(baselines, vec![("alice".to_string(), 80, 130)]);
    let server_baseline: (i64, i64) = sqlx::query_as(
        "SELECT upload_total, download_total
         FROM vpn_server_counter_baselines WHERE server_id = ?1",
    )
    .bind(&server_id.0)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(server_baseline, (200, 400));
    pool.close().await;

    let fleet = inv.recent_vpn_stats_fleet(1, 1).await.unwrap();
    assert_eq!(fleet.iter().map(|row| row.upload_bytes).sum::<u64>(), 100);
    assert_eq!(fleet.iter().map(|row| row.download_bytes).sum::<u64>(), 200);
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

#[tokio::test]
async fn empty_user_list_still_writes_the_full_server_remainder_after_seed() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &[]).await;

    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &tick(10, 20, 43_200, 0, vec![]))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &tick(25, 50, 43_260, 17, vec![]))
            .await
            .unwrap(),
        0,
        "new inbound excess remains pending for one observation"
    );
    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &tick(25, 50, 43_320, u32::MAX, vec![]),)
            .await
            .unwrap(),
        1
    );

    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, None), (15, 30));
    assert_eq!(row_for(&raw, None).active_connections, u32::MAX);
}

#[tokio::test]
async fn deleting_a_server_cascades_its_cumulative_baseline() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(100, 100, 10_000, 1, vec![counter("alice", 50, 50)]),
    )
    .await
    .unwrap();

    inv.remove_server(&server_id).await.unwrap();
    inv.add_server(&server("edge-1")).await.unwrap();

    let written = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(500, 500, 7_200, 1, vec![counter("alice", 250, 250)]),
        )
        .await
        .unwrap();
    assert_eq!(
        written, 0,
        "recreated server must receive a fresh first tick"
    );
    assert!(rows(&dir, &server_id).await.is_empty());
}

#[tokio::test]
async fn deleting_a_user_cascades_only_that_users_cumulative_baseline() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &["alice"]).await;
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(100, 100, 10_000, 1, vec![counter("alice", 40, 40)]),
    )
    .await
    .unwrap();

    inv.remove_user(&UserId("alice".into())).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();

    let written = inv
        .record_vpn_cumulative_stats(
            &server_id,
            &tick(150, 150, 10_060, 1, vec![counter("alice", 10, 10)]),
        )
        .await
        .unwrap();
    assert_eq!(
        written, 0,
        "the recreated user is seeded and new inbound excess remains pending"
    );
    inv.record_vpn_cumulative_stats(
        &server_id,
        &tick(150, 150, 10_120, 2, vec![counter("alice", 10, 10)]),
    )
    .await
    .unwrap();
    let raw = rows(&dir, &server_id).await;
    assert_eq!(sums_for(&raw, None), (50, 50));
}

#[tokio::test]
async fn late_counter_failure_rolls_back_all_groups_and_retry_counts_once() {
    let dir = TempDir::new().unwrap();
    let (inv, server_id) = fixture(&dir, &[]).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path(&dir).display()))
        .await
        .unwrap();
    sqlx::query(
        "WITH RECURSIVE ids(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM ids WHERE n<259)
         INSERT INTO users(id, uuid) SELECT 'u'||n, 'id-'||n FROM ids",
    )
    .execute(&pool)
    .await
    .unwrap();
    const SUM: u64 = 260 * 261 / 2;
    let reading = |n: u64| {
        let users = (0..260)
            .rev()
            .map(|i| counter(&format!("u{i}"), (i + 1) * n, 2 * (i + 1) * n))
            .collect();
        let mut sample = tick(SUM * n, 2 * SUM * n, 1000 + n, 2, users);
        sample.generation = Some("first".into());
        sample.users.push(counter("unknown", u64::MAX, u64::MAX));
        sample
    };
    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &reading(1))
            .await
            .unwrap(),
        0
    );
    let mut sample = reading(2);
    sample.users.insert(0, counter("unknown", 1, 1));
    assert!(
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
    sample.users.remove(0);

    // Reject the last raw row after previous groups and user baselines were written.
    sqlx::query(
        "CREATE TRIGGER reject_last BEFORE INSERT ON vpn_connection_stats
         WHEN NEW.user_id='u0' BEGIN SELECT RAISE(ABORT, 'late tick fault'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap_err()
            .to_string()
            .contains("late tick fault")
    );
    assert!(rows(&dir, &server_id).await.is_empty());
    let saved: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM vpn_user_counter_baselines
                 WHERE upload_total=CAST(substr(user_id,2) AS INTEGER)+1
                 AND download_total=2*upload_total),
                (SELECT upload_total FROM vpn_server_counter_baselines),
                (SELECT COUNT(*) FROM vpn_server_hourly)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved, (260, i64::try_from(SUM).unwrap(), 0));

    sqlx::query("DROP TRIGGER reject_last")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap(),
        260
    );
    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap(),
        0
    );
    let raw = rows(&dir, &server_id).await;
    assert_eq!(raw.len(), 260);
    for (row, expected) in raw.iter().zip(&sample.users) {
        assert_eq!(row.user_id.as_ref(), Some(&expected.user_id.0));
        assert_eq!(row.upload_bytes, expected.upload_total / 2);
        assert_eq!(row.download_bytes, expected.download_total / 2);
    }
    // A restart makes even unchanged counters fresh traffic.
    sample.generation = Some("second".into());
    assert_eq!(
        inv.record_vpn_cumulative_stats(&server_id, &sample)
            .await
            .unwrap(),
        260
    );
    let totals: (i64, i64) =
        sqlx::query_as("SELECT SUM(upload_bytes), SUM(download_bytes) FROM vpn_server_hourly")
            .fetch_one(&pool)
            .await
            .unwrap();
    let total = i64::try_from(SUM).unwrap();
    assert_eq!(totals, (3 * total, 6 * total));
    pool.close().await;
}
