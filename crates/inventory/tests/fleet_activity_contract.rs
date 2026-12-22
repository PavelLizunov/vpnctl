#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fleet_activity_contract {
    use chrono::{DateTime, Duration, SecondsFormat, TimeZone, Utc};
    use sqlx::SqlitePool;
    use tempfile::TempDir;
    use vpnctl_inventory::SqliteInventory;
    use vpnctl_inventory::{FleetVpnActivity, FleetVpnNode};

    fn utc(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
            .unwrap()
    }

    fn rfc3339_millis(ts: DateTime<Utc>) -> String {
        ts.to_rfc3339_opts(SecondsFormat::Millis, true)
    }

    async fn fresh_inventory() -> (TempDir, SqliteInventory, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("inventory.sqlite");
        let inventory = SqliteInventory::open(&db_path).await.unwrap();
        let pool = SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        (dir, inventory, pool)
    }

    async fn insert_server(pool: &SqlitePool, id: &str, role: &str) {
        sqlx::query(
            "INSERT INTO servers (id, address, ssh_port, ssh_user, hoster, role) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(format!("{id}.example.invalid"))
        .bind(22_i64)
        .bind("root")
        .bind("test-hoster")
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn insert_stat(
        pool: &SqlitePool,
        ts: DateTime<Utc>,
        server_id: &str,
        user_id: Option<&str>,
        upload_bytes: i64,
        download_bytes: i64,
    ) {
        sqlx::query(
            "INSERT INTO vpn_connection_stats \
             (ts, server_id, user_id, upload_bytes, download_bytes, active_connections) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(rfc3339_millis(ts))
        .bind(server_id)
        .bind(user_id)
        .bind(upload_bytes)
        .bind(download_bytes)
        .bind(1_i64)
        .execute(pool)
        .await
        .unwrap();
    }

    fn node<'a>(activity: &'a FleetVpnActivity, id: &str) -> &'a FleetVpnNode {
        activity
            .nodes
            .iter()
            .find(|(server_id, _)| server_id.0 == id)
            .map(|(_, node)| node)
            .expect("node not found")
    }

    #[tokio::test]
    async fn happy_path_aggregates_vpn_exit_nodes_and_accounts() {
        let (_dir, inventory, pool) = fresh_inventory().await;
        let now = utc(2026, 1, 15, 12, 0, 0);

        insert_server(&pool, "srv-a", "vpn-exit").await;
        insert_server(&pool, "srv-b", "vpn-exit").await;
        insert_server(&pool, "srv-other", "workload-only").await;

        // srv-a within 15m: alice appears twice, bob has zero traffic,
        // NULL contributes once, synthetic accounts are ignored.
        insert_stat(
            &pool,
            now - Duration::minutes(5),
            "srv-a",
            Some("alice"),
            100,
            50,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::minutes(10),
            "srv-a",
            Some("alice"),
            20,
            10,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::minutes(5),
            "srv-a",
            Some("bob"),
            0,
            0,
        )
        .await;
        insert_stat(&pool, now - Duration::minutes(5), "srv-a", None, 70, 30).await;
        insert_stat(
            &pool,
            now - Duration::minutes(6),
            "srv-a",
            Some("assurance-check"),
            5_000,
            5_000,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::minutes(6),
            "srv-a",
            Some("vpnctl-probe"),
            6_000,
            6_000,
        )
        .await;

        // srv-a older traffic: inside 24h but outside 15m, then outside both.
        insert_stat(
            &pool,
            now - Duration::minutes(20),
            "srv-a",
            Some("erin"),
            1_000,
            1_000,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::hours(25),
            "srv-a",
            Some("frank"),
            4_000,
            4_000,
        )
        .await;

        // srv-b shares alice with srv-a and adds carol.
        insert_stat(
            &pool,
            now - Duration::minutes(5),
            "srv-b",
            Some("alice"),
            200,
            100,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::minutes(3),
            "srv-b",
            Some("carol"),
            10,
            0,
        )
        .await;

        // Non-vpn-exit server must not appear or contribute.
        insert_stat(
            &pool,
            now - Duration::minutes(2),
            "srv-other",
            Some("dave"),
            500,
            500,
        )
        .await;

        let activity = inventory.fleet_vpn_activity(now).await.unwrap();

        assert_eq!(activity.nodes.len(), 2);
        assert!(
            activity
                .nodes
                .keys()
                .all(|server_id| server_id.0 != "srv-other")
        );

        let srv_a = node(&activity, "srv-a");
        assert_eq!(srv_a.accounts_15m, 1);
        assert_eq!(srv_a.bytes_15m, 280);
        assert_eq!(srv_a.bytes_24h, 2_280);
        assert_eq!(srv_a.last_sample, Some(now - Duration::minutes(5)));

        let srv_b = node(&activity, "srv-b");
        assert_eq!(srv_b.accounts_15m, 2);
        assert_eq!(srv_b.bytes_15m, 310);
        assert_eq!(srv_b.bytes_24h, 310);
        assert_eq!(srv_b.last_sample, Some(now - Duration::minutes(3)));

        // alice on both servers and carol on srv-b.
        assert_eq!(activity.accounts_15m, 2);
    }

    #[tokio::test]
    async fn boundary_windows_are_open_left_closed_right_and_exclude_future() {
        let (_dir, inventory, pool) = fresh_inventory().await;
        let now = utc(2026, 2, 1, 0, 0, 0);

        insert_server(&pool, "idle", "vpn-exit").await;
        insert_stat(&pool, now, "idle", Some("vpnctl-probe"), 10, 20).await;
        insert_server(&pool, "edge", "vpn-exit").await;

        insert_stat(
            &pool,
            now - Duration::minutes(15),
            "edge",
            Some("at_lower_15"),
            400,
            100,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::minutes(15) + Duration::milliseconds(1),
            "edge",
            Some("after_lower_15"),
            4,
            3,
        )
        .await;
        insert_stat(&pool, now, "edge", Some("at_now"), 2, 1).await;
        insert_stat(
            &pool,
            now + Duration::milliseconds(1),
            "edge",
            Some("future"),
            700,
            300,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::hours(24),
            "edge",
            Some("at_lower_24"),
            300,
            100,
        )
        .await;
        insert_stat(
            &pool,
            now - Duration::hours(24) + Duration::milliseconds(1),
            "edge",
            Some("after_lower_24"),
            5,
            4,
        )
        .await;

        let activity = inventory.fleet_vpn_activity(now).await.unwrap();

        assert_eq!(activity.nodes.len(), 2);
        assert_eq!(node(&activity, "idle").last_sample, None);
        let edge = node(&activity, "edge");
        assert_eq!(edge.accounts_15m, 2);
        assert_eq!(edge.bytes_15m, 10);
        assert_eq!(edge.bytes_24h, 519);
        assert_eq!(edge.last_sample, Some(now));
        assert_eq!(activity.accounts_15m, 2);
    }

    #[tokio::test]
    async fn returns_error_when_stats_table_is_missing() {
        let (_dir, inventory, pool) = fresh_inventory().await;
        let now = utc(2026, 3, 1, 0, 0, 0);

        sqlx::query("DROP TABLE vpn_connection_stats")
            .execute(&pool)
            .await
            .unwrap();

        let result = inventory.fleet_vpn_activity(now).await;
        assert!(result.is_err());
    }
}
