use tempfile::TempDir;
use vpnctl_core::UserId;

use crate::common::{open, raw_pool, server_coeff, user};

#[tokio::test]
async fn raw_retention_preserves_the_longest_calendar_month_and_limit_usage() {
    use chrono::NaiveDate;
    use vpnctl_inventory::VPN_STATS_RETENTION_DAYS;

    for year in [2024, 2025] {
        for month in 1..=12 {
            let start = NaiveDate::from_ymd_opt(year, month, 1).unwrap();
            let end = if month == 12 {
                NaiveDate::from_ymd_opt(year + 1, 1, 1).unwrap()
            } else {
                NaiveDate::from_ymd_opt(year, month + 1, 1).unwrap()
            };
            assert!(i64::from(VPN_STATS_RETENTION_DAYS) > (end - start).num_days());
        }
    }

    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server_coeff("s1", 2.0)).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    let uid = UserId("alice".into());
    inv.set_user_traffic_limit(&uid, Some(1_000), Some(80))
        .await
        .unwrap();
    let pool = raw_pool(&dir).await;
    for offset in ["start of month", "-31 days", "-33 days"] {
        sqlx::query(
            "INSERT INTO vpn_connection_stats
             (ts, server_id, user_id, upload_bytes, download_bytes, active_connections)
             VALUES (strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1), 's1', 'alice', 400, 100, 0)",
        )
        .bind(offset)
        .execute(&pool)
        .await
        .unwrap();
    }
    let before = inv.user_traffic_this_month(&uid).await.unwrap();
    let limits_before = inv.users_traffic_vs_limit().await.unwrap();
    assert_eq!(before, 1_000);
    assert_eq!(limits_before[0].1, 1_000);

    assert_eq!(
        inv.purge_vpn_stats_older_than(VPN_STATS_RETENTION_DAYS)
            .await
            .unwrap(),
        1
    );
    let retained: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vpn_connection_stats")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(retained, 2, "even the 31-day-old row must survive");
    assert_eq!(inv.user_traffic_this_month(&uid).await.unwrap(), before);
    assert_eq!(inv.users_traffic_vs_limit().await.unwrap(), limits_before);
}
