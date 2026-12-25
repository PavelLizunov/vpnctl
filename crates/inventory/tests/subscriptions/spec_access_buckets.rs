#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::common::open;
use super::fixtures::inject_sub_access_at as inject_at_abs;
use super::fixtures::inject_sub_access_offset as inject_at;
use super::fixtures::raw_pool;
use super::fixtures::user;

use tempfile::TempDir;
use vpnctl_core::UserId;

#[tokio::test]
async fn empty_table_returns_empty_vec() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let buckets = inv.sub_access_buckets("hour", 24).await.unwrap();
    assert!(buckets.is_empty(), "no rows → no buckets");
}

#[tokio::test]
async fn two_rows_in_same_hour_collapse_into_one_bucket_same_ip() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    let raw = raw_pool(&dir).await;
    inject_at(&raw, "alice", "1.1.1.1", "-1 seconds").await;
    inject_at(&raw, "alice", "1.1.1.1", "-2 seconds").await;
    raw.close().await;

    let buckets = inv.sub_access_buckets("hour", 24).await.unwrap();
    assert_eq!(buckets.len(), 1, "same hour → one bucket");
    assert_eq!(buckets[0].hits, 2, "both rows counted");
    assert_eq!(buckets[0].distinct_ips, 1, "same IP → distinct=1");
}

#[tokio::test]
async fn distinct_ips_counts_unique_addresses_within_a_bucket() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    let raw = raw_pool(&dir).await;
    inject_at(&raw, "alice", "1.1.1.1", "-1 seconds").await;
    inject_at(&raw, "alice", "2.2.2.2", "-2 seconds").await;
    raw.close().await;

    let buckets = inv.sub_access_buckets("hour", 24).await.unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].hits, 2);
    assert_eq!(buckets[0].distinct_ips, 2, "two IPs → distinct=2");
}

#[tokio::test]
async fn rows_in_different_hours_produce_two_buckets_oldest_first() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    let raw = raw_pool(&dir).await;
    inject_at(&raw, "alice", "1.1.1.1", "-30 minutes").await;
    inject_at(&raw, "alice", "2.2.2.2", "-3 hours").await;
    raw.close().await;

    let buckets = inv.sub_access_buckets("hour", 24).await.unwrap();
    assert_eq!(buckets.len(), 2, "two distinct hours → two buckets");
    assert!(
        buckets[0].bucket_start < buckets[1].bucket_start,
        "ASC: oldest first, got {:?} then {:?}",
        buckets[0].bucket_start,
        buckets[1].bucket_start,
    );
    assert_eq!(buckets[0].hits, 1);
    assert_eq!(buckets[1].hits, 1);
}

#[tokio::test]
async fn day_bucket_collapses_rows_from_same_date() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    let raw = raw_pool(&dir).await;
    let base = (chrono::Utc::now() - chrono::Duration::days(1))
        .date_naive()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    for (i, ip) in ["1.1.1.1", "2.2.2.2", "3.3.3.3"].iter().enumerate() {
        let ts = (base + chrono::Duration::minutes(i as i64))
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        inject_at_abs(&raw, "alice", ip, &ts).await;
    }
    raw.close().await;

    let buckets = inv.sub_access_buckets("day", 48).await.unwrap();
    assert_eq!(buckets.len(), 1, "same date → one day bucket");
    assert_eq!(buckets[0].hits, 3);
    assert_eq!(buckets[0].distinct_ips, 3);
}

#[tokio::test]
async fn unknown_bucket_kind_returns_err() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    for bad in ["minute", "week", "", "HOUR", "Day"] {
        let res = inv.sub_access_buckets(bad, 24).await;
        assert!(res.is_err(), "bucket={bad:?} must be rejected");
    }
}

#[tokio::test]
async fn since_hours_zero_excludes_all_rows() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    inv.log_sub_access(&UserId("alice".into()), "9.9.9.9", None, 200, 100)
        .await
        .unwrap();

    let buckets = inv.sub_access_buckets("hour", 0).await.unwrap();
    assert!(
        buckets.is_empty(),
        "since_hours=0 → strict `ts > now` excludes everything, got {}",
        buckets.len(),
    );
}

#[tokio::test]
async fn zero_hit_hours_between_active_buckets_are_not_returned() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("alice")).await.unwrap();
    let raw = raw_pool(&dir).await;
    inject_at(&raw, "alice", "1.1.1.1", "-1 hour").await;
    inject_at(&raw, "alice", "2.2.2.2", "-5 hours").await;
    raw.close().await;

    let buckets = inv.sub_access_buckets("hour", 24).await.unwrap();
    assert_eq!(
        buckets.len(),
        2,
        "only hours WITH hits appear — got {} (impl filling gaps?)",
        buckets.len(),
    );
    for b in &buckets {
        assert!(b.hits >= 1, "every returned bucket must have ≥1 hit");
    }
}
