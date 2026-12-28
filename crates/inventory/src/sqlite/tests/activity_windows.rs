use super::{fresh, sample_server, sample_user};
use crate::sqlite::{
    HeavyUser, ProxyMaskedStats, Result, SqliteInventory, SubAccessAggregates, SubDeviceFp,
};
use vpnctl_core::UserId;

#[tokio::test]
async fn startup_rollup_sees_tick_committed_while_waiting_for_writer() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("node")).await?;
    inv.add_user(&sample_user("alice")).await?;
    let tick = "INSERT INTO vpn_connection_stats (ts, server_id, user_id, upload_bytes)
                VALUES (?1, 'node', 'alice', 7)";
    sqlx::query(tick)
        .bind("2024-03-01T00:00:00.000Z")
        .execute(inv.pool())
        .await?;
    let mut writer = inv.pool().begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(tick)
        .bind("2024-03-01T00:00:01.000Z")
        .execute(&mut *writer)
        .await?;
    let catch_up = inv.catch_up_vpn_daily_rollups();
    tokio::pin!(catch_up);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut catch_up)
            .await
            .is_err()
    );
    writer.commit().await?;
    assert_eq!(catch_up.await?, 1);
    let total: i64 = sqlx::query_scalar("SELECT upload_bytes FROM vpn_user_daily")
        .fetch_one(inv.pool())
        .await?;
    assert_eq!(total, 14);
    Ok(())
}

#[tokio::test]
async fn startup_rollups_commit_one_day_at_a_time_and_repair_gaps_on_retry() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("node")).await?;
    inv.add_user(&sample_user("alice")).await?;
    sqlx::raw_sql(
        "INSERT INTO vpn_connection_stats (ts, server_id, user_id, upload_bytes) VALUES
         ('2001-01-01T00:00:00.000Z', 'node', 'alice', 3),
         ('2024-02-29T23:59:59.999Z', 'node', 'alice', 5),
         ('2024-03-01T00:00:00.000Z', 'node', 'alice', 7),
         ('2024-03-01T00:00:00.000Z', 'node', 'alice', 11);
         CREATE TRIGGER refuse_day BEFORE INSERT ON vpn_user_daily
         WHEN NEW.date = '2024-02-29' BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
    )
    .execute(inv.pool())
    .await?;
    assert!(inv.catch_up_vpn_daily_rollups().await.is_err());
    let saved: Vec<(String, i64)> = sqlx::query_as("SELECT date, upload_bytes FROM vpn_user_daily")
        .fetch_all(inv.pool())
        .await?;
    assert_eq!(saved, [("2024-03-01".into(), 18)]);
    sqlx::query("DROP TRIGGER refuse_day")
        .execute(inv.pool())
        .await?;
    assert_eq!(inv.catch_up_vpn_daily_rollups().await?, 2);
    let total: i64 = sqlx::query_scalar("SELECT SUM(upload_bytes) FROM vpn_user_daily")
        .fetch_one(inv.pool())
        .await?;
    assert_eq!(total, 26);
    let audits = inv.recent_audit(100).await?.len();
    assert_eq!(inv.catch_up_vpn_daily_rollups().await?, 0);
    assert_eq!(inv.recent_audit(100).await?.len(), audits);
    Ok(())
}

#[tokio::test]
async fn daily_rollups_cannot_restore_future_bytes_peaks_or_zero_samples() -> Result<()> {
    let inv = fresh().await;
    let mut server = sample_server("weighted");
    server.usage_coefficient = 1.5;
    inv.add_server(&server).await?;
    inv.add_server(&sample_server("other")).await?;
    for id in ["mixed", "future", "zero", "flow", "retained"] {
        inv.add_user(&sample_user(id)).await?;
    }
    sqlx::query(
        "INSERT INTO vpn_connection_stats
         (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
         VALUES
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'weighted', 'mixed', 11, 7, 3),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'weighted', 'zero', 0, 0, 0),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'weighted', 'flow', 0, 0, 4),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+5 minutes'), 'weighted', 'mixed', 99, 900, 88),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+5 minutes'), 'weighted', 'zero', 99, 0, 0),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+5 minutes'), 'weighted', 'flow', 0, 0, 99),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+5 minutes'), 'weighted', 'future', 0, 0, 0)",
    )
    .execute(inv.pool())
    .await?;
    inv.catch_up_vpn_daily_rollups().await?;
    // Clean daily history on both sides of the user/server key must survive.
    sqlx::query(
        "INSERT INTO vpn_user_daily
         (date, user_id, server_id, upload_bytes, download_bytes, active_connections_peak, last_rolled_up_at)
         VALUES (date('now'), 'mixed', 'other', 3, 5, 2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                (date('now'), 'retained', 'weighted', 2, 4, 1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                (date('now'), 'future', 'other', 100, 200, 9, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour'))",
    )
    .execute(inv.pool())
    .await?;
    let mixed = UserId("mixed".into());
    let retained = UserId("retained".into());
    let zero = UserId("zero".into());
    for hours in [24, u32::MAX] {
        let rows = inv.recent_vpn_stats_for_user(&mixed, hours).await?;
        assert_eq!(rows.len(), 2);
        let raw = rows.iter().find(|r| r.server_id == server.id).unwrap();
        assert_eq!(
            (raw.upload_bytes, raw.download_bytes, raw.active_connections),
            (11, 7, 3)
        );
        let flow = inv
            .recent_vpn_stats_for_user(&UserId("flow".into()), hours)
            .await?;
        assert_eq!(flow.len(), 1);
        assert_eq!(flow[0].active_connections, 4);
        assert!(
            inv.recent_vpn_stats_for_user(&UserId("future".into()), hours)
                .await?
                .is_empty()
        );
        let fleet = inv.top_users_by_traffic(hours, 10).await?;
        let days = if hours == u32::MAX { u32::MAX } else { 2 };
        assert_eq!(inv.top_users_by_daily_traffic(days, 10).await?, fleet);
        assert_eq!(fleet.len(), 3);
        assert_eq!(
            fleet[0],
            HeavyUser {
                user_id: mixed.clone(),
                upload_bytes: 19,
                download_bytes: 15,
                total_bytes: 35,
            }
        );
        assert_eq!((&fleet[1].user_id, fleet[1].total_bytes), (&retained, 9));
        assert_eq!((&fleet[2].user_id, fleet[2].total_bytes), (&zero, 0));
        assert_eq!(
            inv.top_users_by_traffic_for_server(&server.id, hours, 10)
                .await?,
            [
                (mixed.clone(), 27),
                (retained.clone(), 9),
                (zero.clone(), 0)
            ]
        );
    }
    Ok(())
}

async fn history(inv: &SqliteInventory, id: &str, hours: u32) -> Result<Vec<(u64, u64, u32)>> {
    let mut values: Vec<_> = inv
        .recent_vpn_stats_for_user(&UserId(id.into()), hours)
        .await?
        .into_iter()
        .map(|row| (row.upload_bytes, row.download_bytes, row.active_connections))
        .collect();
    values.sort_unstable();
    Ok(values)
}

#[tokio::test]
async fn marker_only_catch_up_keeps_future_daily_totals_out_of_all_rankings() -> Result<()> {
    let inv = fresh().await;
    let node = sample_server("node");
    let user = sample_user("zero");
    inv.add_server(&node).await?;
    inv.add_user(&user).await?;
    sqlx::query(
        "INSERT INTO vpn_connection_stats (ts, server_id, user_id)
         VALUES (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'node', 'zero')",
    )
    .execute(inv.pool())
    .await?;
    let future: String = sqlx::query_scalar(
        "INSERT INTO vpn_user_daily
         (date, server_id, user_id, upload_bytes, download_bytes, active_connections_peak, last_rolled_up_at)
         SELECT substr(ts, 1, 10), server_id, user_id, 100, 200, 9,
                strftime('%Y-%m-%dT%H:%M:%fZ', ts, '+1 hour')
         FROM vpn_connection_stats RETURNING last_rolled_up_at",
    )
    .fetch_one(inv.pool())
    .await?;
    assert_eq!(inv.catch_up_vpn_daily_rollups().await?, 1);
    assert_eq!(inv.catch_up_vpn_daily_rollups().await?, 0);
    let stored: (i64, i64, i64, i64, String) = sqlx::query_as(
        "SELECT upload_bytes, download_bytes, active_connections_peak,
                has_zero_byte_sample, last_rolled_up_at FROM vpn_user_daily",
    )
    .fetch_one(inv.pool())
    .await?;
    assert_eq!(stored, (100, 200, 9, 1, future));
    for (hours, days) in [(24, 2), (u32::MAX, u32::MAX)] {
        assert_eq!(history(&inv, "zero", hours).await?, [(0, 0, 0)]);
        let fleet = inv.top_users_by_traffic(hours, 10).await?;
        assert_eq!(inv.top_users_by_daily_traffic(days, 10).await?, fleet);
        assert_eq!(
            fleet,
            [HeavyUser {
                user_id: user.id.clone(),
                upload_bytes: 0,
                download_bytes: 0,
                total_bytes: 0,
            }]
        );
        assert_eq!(
            inv.top_users_by_traffic_for_server(&node.id, hours, 10)
                .await?,
            [(user.id.clone(), 0)]
        );
    }
    Ok(())
}

#[tokio::test]
async fn raw_purge_preserves_zero_and_peak_independently_across_all_rankings() -> Result<()> {
    let inv = fresh().await;
    let node = sample_server("node");
    inv.add_server(&node).await?;
    for id in ["mixed", "flow", "zero", "legacy", "ambiguous", "partial"] {
        inv.add_user(&sample_user(id)).await?;
    }
    sqlx::raw_sql(
        "INSERT INTO vpn_connection_stats
         (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
         VALUES
         (date('now','-40 days') || 'T01:00:00.000Z', 'node', 'mixed', 0, 0, 0),
         (date('now','-40 days') || 'T02:00:00.000Z', 'node', 'mixed', 0, 0, 8),
         (date('now','-40 days') || 'T03:00:00.000Z', 'node', 'flow', 0, 0, 6),
         (date('now','-40 days') || 'T04:00:00.000Z', 'node', 'zero', 0, 0, 0),
         (date('now','-40 days') || 'T05:00:00.000Z', 'node', 'partial', 10, 20, 9);
         INSERT INTO vpn_user_daily (date, server_id, user_id, active_connections_peak)
         VALUES (date('now','-40 days'), 'node', 'legacy', 0),
                (date('now','-40 days'), 'node', 'ambiguous', 7);
         INSERT INTO vpn_user_daily
         (date, server_id, user_id, upload_bytes, download_bytes, active_connections_peak, has_zero_byte_sample)
         VALUES (date('now','-40 days'), 'node', 'partial', 100, 200, 9, 1);",
    )
    .execute(inv.pool())
    .await?;
    for purged in [false, true] {
        if purged {
            assert_eq!(inv.purge_vpn_stats_older_than(32).await?, 5);
        }
        for days in [60, u32::MAX] {
            let hours = days.saturating_mul(24);
            assert_eq!(history(&inv, "mixed", hours).await?, [(0, 0, 0), (0, 0, 8)]);
            assert_eq!(history(&inv, "flow", hours).await?, [(0, 0, 6)]);
            assert_eq!(history(&inv, "zero", hours).await?, [(0, 0, 0)]);
            assert_eq!(history(&inv, "legacy", hours).await?, [(0, 0, 0)]);
            assert_eq!(history(&inv, "ambiguous", hours).await?, [(0, 0, 7)]);
            let partial = history(&inv, "partial", hours).await?;
            if purged {
                assert_eq!(partial, [(0, 0, 0), (100, 200, 9)]);
            } else {
                assert_eq!(partial, [(0, 0, 0), (10, 20, 9), (90, 180, 0)]);
            }
            let fleet = inv.top_users_by_traffic(hours, 10).await?;
            assert_eq!(inv.top_users_by_daily_traffic(days, 10).await?, fleet);
            let server = inv
                .top_users_by_traffic_for_server(&node.id, hours, 10)
                .await?;
            assert_eq!(
                server,
                [
                    (UserId("partial".into()), 300),
                    (UserId("legacy".into()), 0),
                    (UserId("mixed".into()), 0),
                    (UserId("zero".into()), 0),
                ]
            );
            assert_eq!(
                fleet
                    .into_iter()
                    .map(|row| (row.user_id, row.total_bytes))
                    .collect::<Vec<_>>(),
                server
            );
        }
        assert!(inv.top_users_by_daily_traffic(30, 10).await?.is_empty());
        assert!(inv.top_users_by_traffic(24 * 30, 10).await?.is_empty());
    }
    let audits = inv.recent_audit(100).await?.len();
    assert_eq!(inv.purge_vpn_stats_older_than(32).await?, 0);
    assert_eq!(inv.catch_up_vpn_daily_rollups().await?, 0);
    assert_eq!(inv.recent_audit(100).await?.len(), audits);
    Ok(())
}

#[tokio::test]
async fn zero_only_rollup_change_survives_partial_retention_and_later_peaks() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("node")).await?;
    for id in ["peak-left", "zero-left"] {
        inv.add_user(&sample_user(id)).await?;
    }
    sqlx::raw_sql(
        "INSERT INTO vpn_user_daily (date, server_id, user_id, active_connections_peak)
         SELECT '2000-01-01', 'node', id, 5 FROM users;
         INSERT INTO vpn_connection_stats (ts, server_id, user_id, active_connections)
         SELECT '2000-01-01T01:00:00.000Z', 'node', id, 0 FROM users
         UNION ALL
         SELECT '2000-01-01T02:00:00.000Z', 'node', id, 5 FROM users;",
    )
    .execute(inv.pool())
    .await?;
    // Only the new marker changes. Repeating the rollup must be a no-op.
    assert_eq!(inv.catch_up_vpn_daily_rollups().await?, 2);
    let audits = inv.recent_audit(100).await?.len();
    assert_eq!(inv.rollup_vpn_user_daily("2000-01-01").await?, 0);
    assert_eq!(inv.recent_audit(100).await?.len(), audits);
    for id in ["peak-left", "zero-left"] {
        assert_eq!(history(&inv, id, u32::MAX).await?, [(0, 0, 0), (0, 0, 5)]);
    }
    sqlx::raw_sql(
        "DELETE FROM vpn_connection_stats
         WHERE (user_id = 'peak-left' AND active_connections = 0)
            OR (user_id = 'zero-left' AND active_connections = 5);
         UPDATE vpn_connection_stats SET active_connections = 7 WHERE user_id = 'peak-left';",
    )
    .execute(inv.pool())
    .await?;
    assert_eq!(inv.rollup_vpn_user_daily("2000-01-01").await?, 1);
    for purged in [false, true] {
        if purged {
            assert_eq!(inv.purge_vpn_stats_older_than(32).await?, 2);
        }
        assert_eq!(
            history(&inv, "peak-left", u32::MAX).await?,
            [(0, 0, 0), (0, 0, 7)]
        );
        assert_eq!(
            history(&inv, "zero-left", u32::MAX).await?,
            [(0, 0, 0), (0, 0, 5)]
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_later_peak_preserves_a_legacy_daily_zero_without_raw_zero_ticks() -> Result<()> {
    let inv = fresh().await;
    let node = sample_server("node");
    inv.add_server(&node).await?;
    inv.add_user(&sample_user("legacy")).await?;
    sqlx::raw_sql(
        "INSERT INTO vpn_user_daily (date, server_id, user_id)
         VALUES ('2000-01-01', 'node', 'legacy');
         INSERT INTO vpn_connection_stats (ts, server_id, user_id, active_connections)
         VALUES ('2000-01-01T12:00:00.000Z', 'node', 'legacy', 5);",
    )
    .execute(inv.pool())
    .await?;
    for purged in [false, true] {
        if purged {
            assert_eq!(inv.purge_vpn_stats_older_than(32).await?, 1);
        }
        assert_eq!(
            history(&inv, "legacy", u32::MAX).await?,
            [(0, 0, 0), (0, 0, 5)]
        );
        assert_eq!(
            inv.top_users_by_traffic_for_server(&node.id, u32::MAX, 10)
                .await?,
            [(UserId("legacy".into()), 0)]
        );
    }
    Ok(())
}

#[tokio::test]
async fn future_observations_stay_out_of_sharing_and_rolling_activity() -> Result<()> {
    let inv = fresh().await;
    let user = sample_user("future");
    inv.add_user(&user).await?;
    let uid = &user.id;
    sqlx::raw_sql(
        "INSERT INTO sub_access_log (ts, user_id, ip, status, geo_country, ua, device_class)
         VALUES
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour'), 'future', '192.0.2.1', 200, 'US', 'a', 'desktop'),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+2 hours'), 'future', '203.0.113.2', 200, 'DE', 'b', 'mobile'),
         (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+3 hours'), 'future', '10.0.0.1', 200, NULL, 'c', NULL);
         INSERT INTO vpn_user_ip_concurrency (user_id, date, peak_concurrent_ips, updated_at)
         VALUES ('future', date('now'), 9, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour')),
                ('future', date('now', '+2 days'), 7, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
         INSERT INTO vpn_user_source_ips (user_id, source_ip, date, last_seen)
         VALUES ('future', '192.0.2.3', date('now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '+1 hour')),
                ('future', '203.0.113.4', date('now', '+2 days'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));",
    )
    .execute(inv.pool())
    .await?;
    assert!(inv.sharing_signals_for_user(uid, 30, 2.0).await?.is_none());
    assert!(inv.sharing_signals_all_users(30, 2.0).await?.is_empty());
    assert_eq!(
        inv.sub_access_aggregates_for_user(uid, 30).await?,
        SubAccessAggregates::default()
    );
    assert_eq!(
        inv.sub_access_proxy_masked_stats(uid, 30).await?,
        ProxyMaskedStats::default()
    );
    assert_eq!(
        inv.sub_access_device_fingerprint(uid, 30).await?,
        SubDeviceFp::default()
    );
    assert!(inv.ua_clusters_for_user(uid, 24).await?.is_empty());
    assert!(inv.sub_access_by_country(uid, 30).await?.is_empty());
    assert!(inv.sub_access_by_asn(uid, 30, 10).await?.is_empty());
    assert!(inv.sub_access_by_ip(uid, 30, 15).await?.is_empty());
    assert!(inv.top_source_ips_for_user(uid, 30, 20).await?.is_empty());
    assert_eq!(inv.recent_sub_access_paged(uid, 25, 0).await?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn travel_strictly_compares_stored_milliseconds_in_both_scopes() -> Result<()> {
    let inv = fresh().await;
    let user = sample_user("traveler");
    inv.add_user(&user).await?;
    sqlx::query(
        "INSERT INTO sub_access_log (ts, user_id, ip, status, geo_country)
         VALUES (date('now', '-1 day') || 'T02:00:00.000Z', 'traveler', '192.0.2.1', 200, 'US'),
                (date('now', '-1 day') || 'T04:00:00.000Z', 'traveler', '203.0.113.2', 200, 'DE')",
    )
    .execute(inv.pool())
    .await?;
    for (end, hours, hops) in [
        ("04:00:00.000", 2.0, 0),
        ("03:59:59.999", 2.0, 1),
        ("04:00:00.001", 2.0, 0),
        ("03:05:59.999", 1.1, 1),
        ("03:06:00.000", 1.1, 0),
        ("03:06:00.001", 1.1, 0),
        ("03:06:00.000", 1.1 + 0.5 / 3_600_000.0, 1),
        ("02:00:00.000", 0.5 / 3_600_000.0, 1),
        ("02:00:00.001", 1.0 / 3_600_000.0, 0),
        ("02:00:00.001", 1.5 / 3_600_000.0, 1),
    ] {
        sqlx::query("UPDATE sub_access_log SET ts = substr(ts, 1, 11) || ?1 || 'Z' WHERE geo_country = 'DE'")
            .bind(end)
            .execute(inv.pool())
            .await?;
        let scoped = inv
            .sharing_signals_for_user(&user.id, 30, hours)
            .await?
            .unwrap();
        assert_eq!(scoped.impossible_travel_hops, hops, "{end} at {hours}h");
        assert_eq!(inv.sharing_signals_all_users(30, hours).await?, [scoped]);
    }
    Ok(())
}
