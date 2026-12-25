use tempfile::TempDir;

use crate::common::{open, raw_pool, server, user};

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
