#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use sqlx::SqlitePool;
    use tempfile::TempDir;
    use vpnctl_core::UserId;
    use vpnctl_inventory::{SharingSignals, SqliteInventory};

    async fn inventory() -> (TempDir, SqliteInventory, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.db");
        let inventory = SqliteInventory::open(&path).await.unwrap();
        let pool = SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        (dir, inventory, pool)
    }

    async fn seed_user(pool: &SqlitePool, id: &str, serial: u32) -> UserId {
        sqlx::query("INSERT INTO users (id, uuid) VALUES (?, ?)")
            .bind(id)
            .bind(format!("00000000-0000-4000-8000-{serial:012}"))
            .execute(pool)
            .await
            .unwrap();
        UserId(id.to_owned())
    }

    async fn signals_matching_bulk(
        inventory: &SqliteInventory,
        user: &UserId,
        days: u32,
        travel_hours: f64,
    ) -> SharingSignals {
        let scoped = inventory
            .sharing_signals_for_user(user, days, travel_hours)
            .await
            .unwrap()
            .expect("the requested user has observations");
        let bulk = inventory
            .sharing_signals_all_users(days, travel_hours)
            .await
            .unwrap()
            .into_iter()
            .find(|signals| signals.user_id.0 == user.0)
            .expect("the requested user appears in the bulk results");

        assert_eq!(scoped.user_id.0, user.0);
        assert_eq!(scoped.user_id.0, bulk.user_id.0);
        assert_eq!(scoped.distinct_ips, bulk.distinct_ips);
        assert_eq!(scoped.distinct_asns, bulk.distinct_asns);
        assert_eq!(scoped.distinct_countries, bulk.distinct_countries);
        assert_eq!(scoped.distinct_device_classes, bulk.distinct_device_classes);
        assert_eq!(scoped.typical_concurrent_nets, bulk.typical_concurrent_nets);
        assert_eq!(scoped.max_daily_nets, bulk.max_daily_nets);
        assert_eq!(scoped.impossible_travel_hops, bulk.impossible_travel_hops);
        scoped
    }

    #[tokio::test]
    async fn aggregates_only_eligible_observations_for_the_requested_user() {
        let (_dir, inventory, pool) = inventory().await;
        let alice = seed_user(&pool, "alice", 1).await;
        seed_user(&pool, "bob", 2).await;

        sqlx::query(
            r#"INSERT INTO sub_access_log
                (ts, user_id, ip, status, geo_asn, geo_country, device_class, is_vpn_egress)
            VALUES
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-2 hours'), 'alice', '203.0.113.1', 200, 64501, 'US', 'desktop', 0),
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-110 minutes'), 'alice', '203.0.113.1', 200, 64501, 'US', 'desktop', 0),
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-100 minutes'), 'alice', '10.0.0.1', 200, 64501, 'US', 'desktop', 0),
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-90 minutes'), 'alice', '192.0.2.1', 200, 64503, 'JP', 'tablet', 1),
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 hour'), 'alice', '198.51.100.1', 200, 64502, 'GB', 'mobile', 0),
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-80 minutes'), 'bob', '192.0.2.1', 200, 64504, 'AU', 'tablet', 0)"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"INSERT INTO vpn_user_ip_concurrency (user_id, date, peak_concurrent_ips) VALUES
                ('alice', date('now','-1 day'), 1),
                ('alice', date('now','-2 days'), 2),
                ('alice', date('now','-3 days'), 3),
                ('alice', date('now','-4 days'), 4),
                ('alice', date('now','-5 days'), 9),
                ('bob', date('now','-1 day'), 20)"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"INSERT INTO vpn_user_source_ips (user_id, source_ip, date) VALUES
                ('alice', '203.0.113.1', date('now','-1 day')),
                ('alice', '198.51.100.1', date('now','-1 day')),
                ('alice', '192.0.2.1', date('now','-2 days')),
                ('bob', '192.0.2.1', date('now','-1 day'))"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let signals = signals_matching_bulk(&inventory, &alice, 30, 2.0).await;
        assert_eq!(signals.distinct_ips, 2);
        assert_eq!(signals.distinct_asns, 2);
        assert_eq!(signals.distinct_countries, 2);
        assert_eq!(signals.distinct_device_classes, 2);
        assert_eq!(signals.typical_concurrent_nets.to_string(), "4");
        assert_eq!(signals.max_daily_nets, 2);
        assert_eq!(signals.impossible_travel_hops, 1);
    }

    #[tokio::test]
    async fn source_observations_alone_produce_signals() {
        let (_dir, inventory, pool) = inventory().await;
        let user = seed_user(&pool, "source-only", 1).await;
        sqlx::query(
            r#"INSERT INTO vpn_user_source_ips (user_id, source_ip, date) VALUES
                ('source-only', '203.0.113.1', date('now','-1 day')),
                ('source-only', '198.51.100.1', date('now','-1 day'))"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let signals = signals_matching_bulk(&inventory, &user, 30, 2.0).await;
        assert_eq!(signals.max_daily_nets, 2);
    }

    #[tokio::test]
    async fn concurrency_observations_alone_produce_signals() {
        let (_dir, inventory, pool) = inventory().await;
        let user = seed_user(&pool, "concurrency-only", 1).await;
        sqlx::query(
            r#"INSERT INTO vpn_user_ip_concurrency (user_id, date, peak_concurrent_ips)
            VALUES ('concurrency-only', date('now','-1 day'), 3)"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let signals = signals_matching_bulk(&inventory, &user, 30, 2.0).await;
        assert_eq!(signals.typical_concurrent_nets.to_string(), "3");
    }

    #[tokio::test]
    async fn users_without_observations_do_not_inherit_another_users_signals() {
        let (_dir, inventory, pool) = inventory().await;
        let unobserved = seed_user(&pool, "unobserved", 1).await;
        seed_user(&pool, "observed", 2).await;
        sqlx::query(
            r#"INSERT INTO vpn_user_source_ips (user_id, source_ip, date)
            VALUES ('observed', '203.0.113.1', date('now','-1 day'))"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        for user in [unobserved, UserId("unknown".to_owned())] {
            assert!(
                inventory
                    .sharing_signals_for_user(&user, 30, 2.0)
                    .await
                    .unwrap()
                    .is_none(),
                "unexpected observations for {}",
                user.0
            );
        }
    }

    #[tokio::test]
    async fn observations_older_than_the_requested_window_do_not_create_signals() {
        let (_dir, inventory, pool) = inventory().await;
        let user = seed_user(&pool, "old", 1).await;
        sqlx::query(
            r#"INSERT INTO sub_access_log
                (ts, user_id, ip, status, geo_asn, geo_country, device_class, is_vpn_egress)
            VALUES (strftime('%Y-%m-%dT%H:%M:%fZ','now','-31 days'), 'old', '203.0.113.1', 200, 64501, 'US', 'desktop', 0)"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO vpn_user_ip_concurrency (user_id, date, peak_concurrent_ips)
            VALUES ('old', date('now','-31 days'), 3)"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO vpn_user_source_ips (user_id, source_ip, date)
            VALUES ('old', '198.51.100.1', date('now','-31 days'))"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        assert!(
            inventory
                .sharing_signals_for_user(&user, 30, 2.0)
                .await
                .unwrap()
                .is_none()
        );
        let signals = signals_matching_bulk(&inventory, &user, 32, 2.0).await;
        assert_eq!(signals.distinct_ips, 1);
        assert_eq!(signals.max_daily_nets, 1);
        assert_eq!(signals.typical_concurrent_nets.to_string(), "3");
    }

    #[tokio::test]
    async fn country_changes_count_only_inside_the_requested_travel_interval() {
        let (_dir, inventory, pool) = inventory().await;
        let user = seed_user(&pool, "traveler", 1).await;
        sqlx::query(
            r#"INSERT INTO sub_access_log
                (ts, user_id, ip, status, geo_asn, geo_country, device_class, is_vpn_egress)
            VALUES
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-4 hours'), 'traveler', '203.0.113.1', 200, 64501, 'US', 'desktop', 0),
                (strftime('%Y-%m-%dT%H:%M:%fZ','now','-1 hour'), 'traveler', '198.51.100.1', 200, 64502, 'GB', 'desktop', 0)"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        let shorter = signals_matching_bulk(&inventory, &user, 30, 2.0).await;
        let longer = signals_matching_bulk(&inventory, &user, 30, 4.0).await;
        assert_eq!(shorter.impossible_travel_hops, 0);
        assert_eq!(longer.impossible_travel_hops, 1);
    }

    #[tokio::test]
    async fn closed_inventory_pool_error_is_propagated() {
        let (_dir, inventory, pool) = inventory().await;
        let user = seed_user(&pool, "closed", 1).await;
        inventory.clone().close().await;

        assert!(
            inventory
                .sharing_signals_for_user(&user, 30, 2.0)
                .await
                .is_err()
        );
    }
}
