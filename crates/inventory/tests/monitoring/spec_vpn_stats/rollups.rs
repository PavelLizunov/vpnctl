use tempfile::TempDir;
use vpnctl_core::{ServerId, UserId};

use super::common::{open, raw_pool, server, server_coeff, ud, user};

#[tokio::test]
async fn migration_0067_corrects_only_provable_daily_seeds() {
    let dir = TempDir::new().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&super::common::db_path(&dir))
        .await
        .unwrap();
    for id in ["s1", "s2"] {
        inv.add_server(&server(id)).await.unwrap();
    }
    for id in ["alice", "bob"] {
        inv.add_user(&user(id)).await.unwrap();
    }
    let pool = raw_pool(&dir).await;
    sqlx::raw_sql(
        "INSERT INTO vpn_user_daily (date, user_id, server_id, upload_bytes, download_bytes)
         VALUES ('2026-01-01', 'alice', 's1', 60, 120),
                ('2026-01-01', 'bob', 's1', 40, 80),
                ('2026-01-02', 'alice', 's1', 100, 200),
                ('2026-01-03', 'alice', 's1', 100, 200),
                ('2026-01-04', 'alice', 's1', 100, 200),
                ('2026-01-01', 'alice', 's2', 500, 600);
         INSERT INTO vpn_connection_stats
             (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
         VALUES ('2026-01-01T01:10:00.000Z', 's1', 'alice', 30, 40, 2),
                ('2026-01-01T23:10:00.000Z', 's1', 'bob', 20, 30, 3),
                ('2026-01-03T00:10:00.000Z', 's1', 'alice', 100, 20, 4),
                ('2026-01-03T01:10:00.000Z', 's1', 'alice', 90, 180, 5),
                ('2026-01-04T01:10:00.000Z', 's1', NULL, 150, 250, 6);
         DROP TABLE vpn_server_hourly;",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(include_str!(
        "../../../migrations/0043_vpn_server_hourly.sql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    // A real midnight bucket that happens to equal the day's total (all user
    // traffic at 00:xx) plus later unattributed traffic is not a seed.
    sqlx::raw_sql(
        "INSERT INTO vpn_user_daily (date, user_id, server_id, upload_bytes, download_bytes)
         VALUES ('2026-01-05', 'alice', 's1', 100, 200);
         INSERT INTO vpn_server_hourly
             (hour, server_id, upload_bytes, download_bytes, active_connections_peak, last_sample_ts)
         VALUES ('2026-01-05T00:00:00.000Z', 's1', 100, 200, 1, '2026-01-05T00:40:00.000Z'),
                ('2026-01-05T03:00:00.000Z', 's1', 50, 70, 1, '2026-01-05T03:40:00.000Z');",
    )
    .execute(&pool)
    .await
    .unwrap();

    let before: Vec<(String, String, i64, i64, i64, String)> = sqlx::query_as(
        "SELECT server_id, hour, upload_bytes, download_bytes,
                active_connections_peak, last_sample_ts
         FROM vpn_server_hourly ORDER BY server_id, hour",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let mut expected = before.clone();
    for row in &mut expected {
        if row.0 == "s1" && row.1 == "2026-01-01T00:00:00.000Z" {
            row.2 = 50;
            row.3 = 130;
        } else if row.0 == "s1" && row.1 == "2026-01-04T00:00:00.000Z" {
            row.2 = 0;
            row.3 = 0;
        }
    }
    assert_ne!(before, expected);

    for _ in 0..2 {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        sqlx::raw_sql(include_str!(
            "../../../migrations/0067_vpn_server_hourly_seed_fix.sql"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let after: Vec<(String, String, i64, i64, i64, String)> = sqlx::query_as(
            "SELECT server_id, hour, upload_bytes, download_bytes,
                    active_connections_peak, last_sample_ts
             FROM vpn_server_hourly ORDER BY server_id, hour",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            after, expected,
            "raw midnight and isolated daily rows stay intact"
        );
        let audits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_log
             WHERE action = 'migration.vpn_server_hourly.seed_fix'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audits, 2, "only changed midnight rows are audited");
    }
    pool.close().await;
    inv.close().await;
}

#[tokio::test]
async fn recent_fleet_stats_collapse_users_per_chart_bucket_without_losing_bytes() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();

    let deltas: Vec<_> = (0..200)
        .map(|i| ud(Some("user"), i + 1, 2, i as u32))
        .collect();
    inv.record_vpn_stats(&ServerId("s1".into()), &deltas)
        .await
        .unwrap();

    let rows = inv.recent_vpn_stats_fleet(24, 24).await.unwrap();
    assert_eq!(
        rows.len(),
        1,
        "dashboard cardinality must be poll minutes, not per-user rows"
    );
    assert_eq!(rows[0].server_id, ServerId("s1".into()));
    assert_eq!(rows[0].user_id, None);
    assert_eq!(rows[0].upload_bytes, 20_100);
    assert_eq!(rows[0].download_bytes, 400);
    assert_eq!(rows[0].active_connections, 199);

    inv.record_vpn_stats(&ServerId("s1".into()), &[ud(None, 5, 6, 300)])
        .await
        .unwrap();
    let rows = inv.recent_vpn_stats_fleet(24, 24).await.unwrap();
    assert_eq!(rows.len(), 1, "same-hour ticks must UPSERT one bucket");
    assert_eq!(rows[0].upload_bytes, 20_105);
    assert_eq!(rows[0].download_bytes, 406);
    assert_eq!(rows[0].active_connections, 300);
    assert!(inv.recent_vpn_stats_fleet(24, 0).await.is_err());
}

#[tokio::test]
async fn weighted_fleet_traffic_by_server_returns_one_scaled_total_per_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server_coeff("s1", 2.0)).await.unwrap();
    inv.record_vpn_stats(
        &ServerId("s1".into()),
        &[ud(Some("user"), 10, 20, 1), ud(None, 4, 6, 1)],
    )
    .await
    .unwrap();

    let rows = inv.weighted_vpn_traffic_by_server(24).await.unwrap();
    assert_eq!(rows, vec![(ServerId("s1".into()), 80)]);
    assert!(
        inv.weighted_vpn_traffic_by_server(0)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn phase5a1_rollup_aggregates_ticks_into_per_user_per_server_daily_totals() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    for u in ["alice", "bob"] {
        inv.add_user(&user(u)).await.unwrap();
    }

    inv.record_vpn_stats(
        &ServerId("s1".into()),
        &[
            ud(Some("alice"), 100, 200, 2),
            ud(Some("bob"), 50, 100, 1),
            ud(None, 200, 400, 3),
        ],
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    inv.record_vpn_stats(
        &ServerId("s1".into()),
        &[ud(Some("alice"), 150, 300, 3), ud(None, 150, 300, 3)],
    )
    .await
    .unwrap();

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let upserted = inv.rollup_vpn_user_daily(&today).await.unwrap();
    assert_eq!(upserted, 2, "alice + bob → 2 rows");

    let alice = inv
        .vpn_user_daily_for_user(&UserId("alice".into()), 7)
        .await
        .unwrap();
    assert_eq!(alice.len(), 1);
    assert_eq!(alice[0].upload_bytes, 250, "100+150 across 2 ticks");
    assert_eq!(alice[0].download_bytes, 500, "200+300");
    assert_eq!(alice[0].active_connections_peak, 3, "max(2,3)");
    assert_eq!(alice[0].server_id.0, "s1");
}

#[tokio::test]
async fn phase5a1_rollup_is_idempotent_second_call_yields_same_data() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.record_vpn_stats(&ServerId("s1".into()), &[ud(Some("alice"), 1000, 2000, 5)])
        .await
        .unwrap();
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();

    inv.rollup_vpn_user_daily(&today).await.unwrap();
    inv.rollup_vpn_user_daily(&today).await.unwrap();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let alice = inv
        .vpn_user_daily_for_user(&UserId("alice".into()), 7)
        .await
        .unwrap();
    assert_eq!(alice.len(), 1, "no duplicate rows from idempotent re-roll");
    assert_eq!(alice[0].upload_bytes, 1000);
    assert_eq!(alice[0].download_bytes, 2000);
}

#[tokio::test]
async fn phase5a1_rollup_excludes_server_wide_null_user_rows() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.record_vpn_stats(&ServerId("s1".into()), &[ud(None, 9999, 9999, 10)])
        .await
        .unwrap();

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let upserted = inv.rollup_vpn_user_daily(&today).await.unwrap();
    assert_eq!(
        upserted, 0,
        "server-wide NULL-user row must NOT create a vpn_user_daily entry"
    );
}

#[tokio::test]
async fn phase5a1_top_users_by_daily_traffic_orders_desc_and_respects_limit() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    for u in ["alice", "bob", "charlie"] {
        inv.add_user(&user(u)).await.unwrap();
    }
    inv.record_vpn_stats(
        &ServerId("s1".into()),
        &[
            ud(Some("alice"), 100, 100, 1),
            ud(Some("bob"), 1000, 1000, 1),
            ud(Some("charlie"), 500, 500, 1),
        ],
    )
    .await
    .unwrap();
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let top = inv.top_users_by_daily_traffic(1, 2).await.unwrap();
    assert_eq!(top.len(), 2, "limit=2 must cap");
    assert_eq!(top[0].user_id.0, "bob", "bob (2000) is top");
    assert_eq!(top[0].upload_bytes, 1000);
    assert_eq!(top[0].download_bytes, 1000);
    assert_eq!(top[0].total_bytes, 2000);
    assert_eq!(top[1].user_id.0, "charlie", "charlie (1000) is second");
}

#[tokio::test]
async fn phase5a1_user_traffic_this_month_sums_from_daily_rollup() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.record_vpn_stats(
        &ServerId("s1".into()),
        &[ud(Some("alice"), 12_000_000, 8_000_000, 2)],
    )
    .await
    .unwrap();
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let total = inv
        .user_traffic_this_month_from_daily(&UserId("alice".into()))
        .await
        .unwrap();
    assert_eq!(total, 20_000_000, "12M up + 8M down");
}

#[tokio::test]
async fn top_users_by_daily_traffic_ranks_by_weighted_bytes() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server_coeff("double", 2.0)).await.unwrap();
    inv.add_server(&server_coeff("single", 1.0)).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.add_user(&user("bob")).await.unwrap();

    inv.record_vpn_stats(
        &ServerId("double".into()),
        &[ud(Some("alice"), 500_000, 500_000, 1)],
    )
    .await
    .unwrap();
    inv.record_vpn_stats(
        &ServerId("single".into()),
        &[ud(Some("bob"), 500_000, 500_000, 1)],
    )
    .await
    .unwrap();
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let top = inv.top_users_by_daily_traffic(1, 10).await.unwrap();
    assert_eq!(top.len(), 2);
    assert_eq!(
        top[0].user_id.0, "alice",
        "alice (×2 → 2M) outranks bob (×1 → 1M) on the daily-rollup path too"
    );
    assert_eq!(top[0].upload_bytes, 1_000_000);
    assert_eq!(top[0].download_bytes, 1_000_000);
    assert_eq!(top[0].total_bytes, 2_000_000);
    assert_eq!(top[1].user_id.0, "bob");
    assert_eq!(top[1].total_bytes, 1_000_000);
}

#[tokio::test]
async fn user_traffic_this_month_from_daily_applies_multi_server_coefficients() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server_coeff("s_double", 2.0))
        .await
        .unwrap();
    inv.add_server(&server_coeff("s_half", 0.5)).await.unwrap();
    inv.add_server(&server_coeff("s_default", 1.0))
        .await
        .unwrap();
    inv.add_server(&server_coeff("s_zero", 0.0)).await.unwrap();

    inv.add_user(&user("alice")).await.unwrap();
    inv.add_user(&user("bob")).await.unwrap();
    inv.add_user(&user("zero_user")).await.unwrap();

    inv.record_vpn_stats(
        &ServerId("s_double".into()),
        &[ud(Some("alice"), 600_000, 400_000, 1)],
    )
    .await
    .unwrap();
    inv.record_vpn_stats(
        &ServerId("s_half".into()),
        &[ud(Some("alice"), 100_000, 300_000, 1)],
    )
    .await
    .unwrap();
    inv.record_vpn_stats(
        &ServerId("s_default".into()),
        &[ud(Some("alice"), 50_000, 50_000, 1)],
    )
    .await
    .unwrap();
    inv.record_vpn_stats(
        &ServerId("s_zero".into()),
        &[ud(Some("alice"), 250_000, 250_000, 1)],
    )
    .await
    .unwrap();

    inv.record_vpn_stats(
        &ServerId("s_default".into()),
        &[ud(Some("zero_user"), 0, 0, 1)],
    )
    .await
    .unwrap();

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let alice_total = inv
        .user_traffic_this_month_from_daily(&UserId("alice".into()))
        .await
        .unwrap();
    assert_eq!(alice_total, 2_300_000);

    let bob_total = inv
        .user_traffic_this_month_from_daily(&UserId("bob".into()))
        .await
        .unwrap();
    assert_eq!(bob_total, 0);

    let zero_total = inv
        .user_traffic_this_month_from_daily(&UserId("zero_user".into()))
        .await
        .unwrap();
    assert_eq!(zero_total, 0);
}

#[tokio::test]
async fn planted_mutation_monthly_daily_rollup_fails_if_unweighted() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server_coeff("double", 2.0)).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();

    inv.record_vpn_stats(
        &ServerId("double".into()),
        &[ud(Some("alice"), 500_000, 500_000, 1)],
    )
    .await
    .unwrap();

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let total = inv
        .user_traffic_this_month_from_daily(&UserId("alice".into()))
        .await
        .unwrap();

    let raw_unweighted_total = 1_000_000;
    let expected_weighted_total = 2_000_000;

    assert_eq!(total, expected_weighted_total);
    assert_ne!(
        total, raw_unweighted_total,
        "planted mutation: unweighted daily monthly sum (1M) must not match weighted result (2M)"
    );
}

#[tokio::test]
async fn rollup_survives_raw_rows_of_a_deleted_user() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    for u in ["alice", "bob"] {
        inv.add_user(&user(u)).await.unwrap();
    }
    inv.record_vpn_stats(
        &ServerId("s1".into()),
        &[ud(Some("alice"), 10, 20, 1), ud(Some("bob"), 30, 40, 1)],
    )
    .await
    .unwrap();
    inv.remove_user(&UserId("alice".into())).await.unwrap();

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let upserted = inv
        .rollup_vpn_user_daily(&today)
        .await
        .expect("a deleted user's raw rows must not abort the whole day's rollup");
    assert_eq!(upserted, 1, "only bob is rolled up");
    let bob = inv
        .vpn_user_daily_for_user(&UserId("bob".into()), 7)
        .await
        .unwrap();
    assert_eq!(bob.len(), 1);
    assert_eq!(bob[0].upload_bytes, 30);
}

#[tokio::test]
async fn retention_catches_up_multiple_missed_days_before_purging() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    let uid = UserId("alice".into());

    for days in [40, 39, 38, 2] {
        let date: String = sqlx::query_scalar("SELECT date('now', ?1)")
            .bind(format!("-{days} days"))
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO vpn_connection_stats
             (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
             VALUES (?1 || 'T01:00:00.000Z', 's1', 'alice', 10, 20, 1)",
        )
        .bind(&date)
        .execute(&pool)
        .await
        .unwrap();
        if days == 40 {
            inv.rollup_vpn_user_daily(&date).await.unwrap();
        }
        sqlx::query(
            "INSERT INTO vpn_connection_stats
             (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
             VALUES (?1 || 'T23:00:00.000Z', 's1', 'alice', 30, 40, 3)",
        )
        .bind(&date)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Startup catch-up completes retained missed days; the purge completes
    // the days it deletes.
    inv.catch_up_vpn_daily_rollups().await.unwrap();
    assert_eq!(inv.purge_vpn_stats_older_than(32).await.unwrap(), 6);
    let daily = inv.vpn_user_daily_for_user(&uid, 90).await.unwrap();
    assert_eq!(daily.len(), 4, "partial and missing days must all catch up");
    for row in &daily {
        assert_eq!(row.upload_bytes, 40);
        assert_eq!(row.download_bytes, 60);
        assert_eq!(row.active_connections_peak, 3);
        inv.rollup_vpn_user_daily(&row.date).await.unwrap();
    }
    assert_eq!(inv.vpn_user_daily_for_user(&uid, 90).await.unwrap(), daily);
    let audits = inv.recent_audit(100).await.unwrap().len();
    assert_eq!(inv.purge_vpn_stats_older_than(32).await.unwrap(), 0);
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audits);
}

#[tokio::test]
async fn retention_keeps_raw_rows_when_rollup_fails() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    sqlx::query(
        "INSERT INTO vpn_connection_stats
         (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
         VALUES ('2000-01-01T12:00:00.000Z', 's1', 'alice', 10, 20, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_daily BEFORE INSERT ON vpn_user_daily
         BEGIN SELECT RAISE(ABORT, 'rollup unavailable'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let audits = inv.recent_audit(100).await.unwrap().len();

    assert!(inv.purge_vpn_stats_older_than(32).await.is_err());
    let raw: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_connection_stats")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(raw, 1, "a failed rollup must never allow raw purge");
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audits);
}

#[tokio::test]
async fn fresh_daily_ranking_merges_raw_ticks_and_rollups_without_double_counting() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    for id in ["alice", "bob"] {
        inv.add_user(&user(id)).await.unwrap();
    }
    let day = |days: u64| {
        (chrono::Utc::now() - chrono::Duration::days(i64::try_from(days).unwrap()))
            .format("%Y-%m-%d")
            .to_string()
    };
    let old_day = day(10);
    let recent_day = day(3);
    let ancient_day = day(400);

    for (date, user_id, up, down) in [
        (old_day.as_str(), "alice", 1_000u64, 2_000u64),
        (recent_day.as_str(), "alice", 100, 200),
        (recent_day.as_str(), "bob", 50, 50),
        (ancient_day.as_str(), "alice", 7, 8),
    ] {
        sqlx::query(
            "INSERT INTO vpn_user_daily (date, user_id, server_id, upload_bytes, download_bytes)
             VALUES (?1, ?2, 's1', ?3, ?4)",
        )
        .bind(date)
        .bind(user_id)
        .bind(i64::try_from(up).unwrap())
        .bind(i64::try_from(down).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    let today_day = day(0);
    for (date, user_id, up, down) in [
        (recent_day.as_str(), "alice", 30u64, 40u64),
        (today_day.as_str(), "alice", 10, 20),
        (today_day.as_str(), "bob", 500, 500),
    ] {
        sqlx::query(
            "INSERT INTO vpn_connection_stats
             (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
             VALUES (?1 || 'T00:00:00.000Z', 's1', ?2, ?3, ?4, 1)",
        )
        .bind(date)
        .bind(user_id)
        .bind(i64::try_from(up).unwrap())
        .bind(i64::try_from(down).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }

    let week = inv.top_users_by_daily_traffic(7, 10).await.unwrap();
    assert_eq!(week.len(), 2);
    assert_eq!(week[0].user_id.0, "bob");
    assert_eq!(week[0].total_bytes, 1_100, "fresh raw day + old daily day");
    assert_eq!(week[1].user_id.0, "alice");
    assert_eq!(
        week[1].total_bytes, 330,
        "partial raw day contributes its remainder exactly once"
    );

    let rolling_week = inv.top_users_by_traffic(24 * 7, 10).await.unwrap();
    assert_eq!(
        rolling_week, week,
        "dashboard rolling ranking must match the day-granular ranking for this fixture"
    );
    let server_week = inv
        .top_users_by_traffic_for_server(&ServerId("s1".into()), 24 * 7, 10)
        .await
        .unwrap();
    assert_eq!(
        server_week,
        vec![(UserId("bob".into()), 1_100), (UserId("alice".into()), 330)],
        "server ranking must use the same rolling merge as the dashboard and user tab"
    );

    let all = inv.top_users_by_daily_traffic(u32::MAX, 10).await.unwrap();
    assert_eq!(all[0].user_id.0, "alice");
    assert_eq!(all[0].total_bytes, 3_345, "ancient daily history retained");
    assert_eq!(all[1].user_id.0, "bob");
    assert_eq!(all[1].total_bytes, 1_100);
    let rolling_all = inv.top_users_by_traffic(u32::MAX, 10).await.unwrap();
    assert_eq!(
        rolling_all, all,
        "unbounded rolling ranking must also retain every daily-only day"
    );
    let all_rows = inv
        .recent_vpn_stats_for_user(&UserId("alice".into()), u32::MAX)
        .await
        .unwrap();
    assert_eq!(
        all_rows.iter().map(|row| row.upload_bytes).sum::<u64>(),
        1_117,
        "user all-history read keeps a partial raw day's daily remainder"
    );
    assert_eq!(
        all_rows.iter().map(|row| row.download_bytes).sum::<u64>(),
        2_228
    );
    let bounded_rows = inv
        .recent_vpn_stats_for_user(&UserId("alice".into()), 24 * 7)
        .await
        .unwrap();
    assert_eq!(
        bounded_rows.iter().map(|row| row.upload_bytes).sum::<u64>(),
        110,
        "bounded user read includes complete daily-only days inside the rolling window"
    );
    assert_eq!(
        bounded_rows
            .iter()
            .map(|row| row.download_bytes)
            .sum::<u64>(),
        220
    );

    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();
    let after_rollup = inv.top_users_by_daily_traffic(7, 10).await.unwrap();
    assert_eq!(
        week, after_rollup,
        "rolling up the fresh day must not double count it"
    );
}

#[tokio::test]
async fn all_history_server_ranking_merges_daily_rows_and_raw_ticks_once() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server_coeff("s1", 2.0)).await.unwrap();
    inv.add_server(&server("s2")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.add_user(&user("bob")).await.unwrap();

    sqlx::query(
        "INSERT INTO vpn_user_daily (date, user_id, server_id, upload_bytes, download_bytes)
         VALUES ('2000-01-01', 'alice', 's1', 100, 200),
                ('2000-01-01', 'bob', 's2', 9_000, 9_000),
                ('2000-01-02', 'alice', 's1', 10, 20)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vpn_connection_stats
         (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
         VALUES ('2000-01-02T03:00:00.000Z', 's1', 'alice', 4, 6, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let ranking = inv
        .top_users_by_traffic_for_server(&ServerId("s1".into()), u32::MAX, 10)
        .await
        .unwrap();
    assert_eq!(ranking.len(), 1, "s2 rows stay out of the s1 ranking");
    assert_eq!(ranking[0].0.0, "alice");
    assert_eq!(
        ranking[0].1, 660,
        "daily remains 30 bytes after a partial raw day, then ×2 coefficient"
    );
}

#[tokio::test]
async fn all_history_includes_old_daily_rows_without_double_counting_raw_days() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.add_user(&user("bob")).await.unwrap();
    let uid = UserId("alice".into());
    sqlx::query(
        "INSERT INTO vpn_user_daily
         (date, user_id, server_id, upload_bytes, download_bytes, active_connections_peak)
         VALUES ('2000-01-01', 'alice', 's1', 100, 200, 2),
                ('2000-01-01', 'bob', 's1', 900, 900, 9)",
    )
    .execute(&pool)
    .await
    .unwrap();
    inv.record_vpn_stats(&ServerId("s1".into()), &[ud(Some("alice"), 10, 20, 1)])
        .await
        .unwrap();
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    inv.rollup_vpn_user_daily(&today).await.unwrap();

    let recent = inv.recent_vpn_stats_for_user(&uid, 24).await.unwrap();
    assert_eq!(
        recent.len(),
        1,
        "bounded windows must still read raw ticks only"
    );
    assert_eq!(recent[0].upload_bytes, 10);
    let all = inv.recent_vpn_stats_for_user(&uid, u32::MAX).await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all.iter().map(|r| r.upload_bytes).sum::<u64>(), 110);
    assert_eq!(all.iter().map(|r| r.download_bytes).sum::<u64>(), 220);
    assert!(all.iter().all(|r| r.user_id.as_ref() == Some(&uid)));
    let top = inv.top_users_by_daily_traffic(u32::MAX, 10).await.unwrap();
    assert_eq!(
        top.len(),
        2,
        "all-history ranking must include old daily rows"
    );
    assert_eq!(top[0].user_id.0, "bob");
    assert_eq!(top[1].total_bytes, 330);
}

#[tokio::test]
async fn fleet_all_history_includes_hourly_rows_older_than_thirty_months() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    sqlx::query(
        "INSERT INTO vpn_server_hourly
         (hour, server_id, upload_bytes, download_bytes, active_connections_peak, last_sample_ts)
         VALUES ('2000-01-01T12:00:00.000Z', 's1', 100, 200, 2, '2000-01-01T12:00:00.000Z')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(inv.recent_vpn_stats_fleet(24, 1).await.unwrap().is_empty());
    let all = inv.recent_vpn_stats_fleet(u32::MAX, 720).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].upload_bytes, 100);
    assert_eq!(all[0].download_bytes, 200);
}

#[tokio::test]
async fn rollup_preserves_totals_of_a_day_partially_purged_by_legacy_retention() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    inv.add_server(&server("s1")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    sqlx::query(
        "INSERT INTO vpn_connection_stats
         (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
         VALUES ('2000-01-01T01:00:00.000Z', 's1', 'alice', 10, 20, 3),
                ('2000-01-01T23:00:00.000Z', 's1', 'alice', 30, 40, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    inv.rollup_vpn_user_daily("2000-01-01").await.unwrap();
    sqlx::query("DELETE FROM vpn_connection_stats WHERE ts < '2000-01-01T12:00:00.000Z'")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(inv.purge_vpn_stats_older_than(32).await.unwrap(), 1);
    let totals: (i64, i64, i64) = sqlx::query_as(
        "SELECT upload_bytes, download_bytes, active_connections_peak
         FROM vpn_user_daily WHERE user_id = 'alice' AND date = '2000-01-01'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        totals,
        (40, 60, 3),
        "partial raw rows cannot replace a complete day"
    );
}

#[tokio::test]
async fn monthly_quota_and_rankings_round_combined_directions_once() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server_coeff("s1", 1.5)).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    let pool = raw_pool(&dir).await;
    sqlx::query(
        "INSERT INTO vpn_connection_stats (ts, user_id, server_id, upload_bytes, download_bytes)
         VALUES (strftime('%Y-%m-01T00:00:00.000Z', 'now'), 'alice', 's1', 1, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let uid = UserId("alice".into());
    assert_eq!(inv.user_traffic_this_month(&uid).await.unwrap(), 3);
    for ranking in [
        inv.top_users_by_traffic(u32::MAX, 1).await.unwrap(),
        inv.top_users_by_daily_traffic(u32::MAX, 1).await.unwrap(),
    ] {
        assert_eq!(ranking[0].total_bytes, 3);
    }
    let node = inv
        .top_users_by_traffic_for_server(&ServerId("s1".into()), u32::MAX, 1)
        .await
        .unwrap();
    assert_eq!(node, vec![(uid, 3)]);
}
