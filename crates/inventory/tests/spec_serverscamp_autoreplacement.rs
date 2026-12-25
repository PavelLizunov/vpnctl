#![allow(clippy::unwrap_used)]

use chrono::{DateTime, Duration, SecondsFormat, TimeZone, Utc};
use tempfile::TempDir;
use vpnctl_core::{Server, ServerId};
use vpnctl_inventory::{ServersCampAutoPolicy, ServersCampJob, SqliteInventory};

const POLICY: &str = r#"{"mode":"automatic"}"#;
const SUMMARY: &str = "Automatic replacement queued for the fixture";
const PAYLOAD: &str = r#"{"reason":"fixture"}"#;
const START: i64 = 1_800_000_000;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap()
}

fn server(name: &str) -> Server {
    Server {
        id: ServerId(name.into()),
        address: format!("{name}.example.test"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "serverscamp".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn add_server(inv: &SqliteInventory, name: &str) -> Server {
    let server = server(name);
    inv.add_server(&server).await.unwrap();
    server
}

fn job(server: &Server, step: &str, active: bool, held: bool) -> ServersCampJob {
    ServersCampJob {
        server_id: server.id.clone(),
        data: format!(r#"{{"step":"{step}"}}"#),
        active,
        held,
    }
}

async fn enqueue(
    inv: &SqliteInventory,
    job: &ServersCampJob,
    policy: &str,
    now: i64,
) -> Option<i64> {
    inv.enqueue_serverscamp_auto_job(job, policy, now, SUMMARY, PAYLOAD)
        .await
        .unwrap()
}

async fn assert_policy(
    inv: &SqliteInventory,
    id: &ServerId,
    data: &str,
    last_started: Option<i64>,
) {
    let policy: ServersCampAutoPolicy = inv.serverscamp_auto_policy(id).await.unwrap().unwrap();
    assert_eq!(&policy.server_id, id);
    assert_eq!(policy.data, data);
    assert_eq!(policy.last_started_at, last_started);
}

async fn assert_job(inv: &SqliteInventory, expected: &ServersCampJob) {
    let stored = inv
        .serverscamp_job(&expected.server_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.server_id, expected.server_id);
    assert_eq!(stored.data, expected.data);
    assert_eq!(stored.active, expected.active);
    assert_eq!(stored.held, expected.held);
}

async fn audit_count(inv: &SqliteInventory) -> usize {
    inv.recent_audit(100).await.unwrap().len()
}

#[tokio::test]
async fn only_an_exact_enabled_policy_can_queue_an_active_unheld_job() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    let queued = job(&edge, "queued", true, false);
    assert!(
        inv.serverscamp_auto_policy(&edge.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(inv.serverscamp_auto_policies().await.unwrap().is_empty());
    let before = audit_count(&inv).await;
    assert_eq!(enqueue(&inv, &queued, POLICY, START).await, None);
    assert_eq!(audit_count(&inv).await, before);

    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    let before = audit_count(&inv).await;
    let stale = r#"{"mode": "automatic"}"#;
    assert_eq!(enqueue(&inv, &queued, stale, START).await, None);
    for (active, held) in [(false, false), (true, true), (false, true)] {
        let invalid = job(&edge, "queued", active, held);
        let result = inv
            .enqueue_serverscamp_auto_job(&invalid, POLICY, START, SUMMARY, PAYLOAD)
            .await;
        assert!(!matches!(result, Ok(Some(_))));
    }
    assert_policy(&inv, &edge.id, POLICY, None).await;
    assert!(inv.serverscamp_job(&edge.id).await.unwrap().is_none());
    assert!(inv.recent_alerts(10, true).await.unwrap().is_empty());
    assert_eq!(audit_count(&inv).await, before);
}

#[tokio::test]
async fn fourth_automatic_start_waits_until_the_oldest_start_leaves_the_daily_window() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    let queued = job(&edge, "queued", true, false);
    let done = job(&edge, "done", false, false);
    for when in [START, START + 3600, START + 7200] {
        assert!(enqueue(&inv, &queued, POLICY, when).await.is_some());
        assert!(
            inv.save_serverscamp_job(&done, Some(&queued.data))
                .await
                .unwrap()
        );
    }
    inv.set_serverscamp_auto_policy(&edge.id, None)
        .await
        .unwrap();
    drop(inv);

    let inv = open(&dir).await;
    let new_policy = r#"{"mode":"automatic","revision":2}"#;
    inv.set_serverscamp_auto_policy(&edge.id, Some(new_policy))
        .await
        .unwrap();
    let policy = inv
        .serverscamp_auto_policy(&edge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(policy.rate_limited_until, Some(START + 86_400));
    let before = audit_count(&inv).await;
    assert_eq!(
        enqueue(&inv, &queued, new_policy, START + 86_399).await,
        None
    );
    assert_eq!(audit_count(&inv).await, before);
    assert_eq!(inv.recent_alerts(10, false).await.unwrap().len(), 3);
    assert_job(&inv, &done).await;
    assert!(
        enqueue(&inv, &queued, new_policy, START + 86_400)
            .await
            .is_some()
    );
}

async fn raw_pool(dir: &TempDir) -> sqlx::SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&format!(
            "sqlite://{}",
            dir.path().join("inventory.db").display()
        ))
        .await
        .unwrap()
}

async fn put_baseline(
    pool: &sqlx::SqlitePool,
    server_id: &str,
    observed_at: i64,
    upload_total: i64,
    download_total: i64,
    upload_pending: i64,
    download_pending: i64,
) {
    sqlx::query(
        "INSERT OR REPLACE INTO vpn_server_counter_baselines(server_id, upload_total, download_total, uptime_seconds, observed_at, upload_pending, download_pending) VALUES (?, ?, ?, 0, ?, ?, ?)",
    )
    .bind(server_id)
    .bind(upload_total)
    .bind(download_total)
    .bind(observed_at)
    .bind(upload_pending)
    .bind(download_pending)
    .execute(pool)
    .await
    .unwrap();
}

async fn put_flow(
    pool: &sqlx::SqlitePool,
    server_id: &str,
    ts: DateTime<Utc>,
    user_id: Option<&str>,
    upload_bytes: i64,
    download_bytes: i64,
    active_connections: i64,
) {
    sqlx::query(
        "INSERT INTO vpn_connection_stats(ts, server_id, user_id, upload_bytes, download_bytes, active_connections) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(ts.to_rfc3339_opts(SecondsFormat::Millis, true))
    .bind(server_id)
    .bind(user_id)
    .bind(upload_bytes)
    .bind(download_bytes)
    .bind(active_connections)
    .execute(pool)
    .await
    .unwrap();
}

async fn marker(pool: &sqlx::SqlitePool, server_id: &str, ts: DateTime<Utc>) {
    put_flow(pool, server_id, ts, None, 0, 0, 0).await;
}

async fn cover(pool: &sqlx::SqlitePool, server_id: &str, now: DateTime<Utc>) {
    for offset in [-360, -270, -180, -90, 0] {
        marker(pool, server_id, now + Duration::seconds(offset)).await;
    }
}

#[tokio::test]
async fn background_traffic_sums_the_closed_window_and_flags_active_connections_per_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    let other = add_server(&inv, "other").await;
    let calm = add_server(&inv, "calm").await;
    let pool = raw_pool(&dir).await;
    let now = Utc.timestamp_opt(START, 250_000_000).unwrap();
    for id in ["edge", "other", "calm"] {
        cover(&pool, id, now).await;
    }
    put_baseline(&pool, "edge", now.timestamp() - 30, 0, 0, 100, 23).await;
    put_baseline(&pool, "other", now.timestamp(), 0, 0, 10, 20).await;
    put_baseline(&pool, "calm", now.timestamp() - 90, 0, 0, 0, 0).await;

    for (id, offset_ms, user, up, down, active) in [
        ("edge", -360_000, Some("alice"), 262_144, 0, 0),
        ("edge", 0, Some("bob"), 0, 262_145, 1),
        ("edge", -180_000, None, 500, 700, 0),
        ("edge", -360_001, Some("before"), 9_000, 9_000, 0),
        ("edge", 1, Some("after"), 8_000, 8_000, 0),
        ("other", -60_000, Some("carol"), 11, 13, 7),
        ("calm", 1, Some("late"), 7_000, 7_000, 3),
    ] {
        put_flow(
            &pool,
            id,
            now + Duration::milliseconds(offset_ms),
            user,
            up,
            down,
            active,
        )
        .await;
    }

    let edge_sum = 262_144u64 + 262_145 + 500 + 700 + 100 + 23;
    assert_eq!(
        inv.serverscamp_background_traffic(&edge.id, now)
            .await
            .unwrap(),
        Some((edge_sum, true))
    );
    assert_eq!(
        inv.serverscamp_background_traffic(&other.id, now)
            .await
            .unwrap(),
        Some((11 + 13 + 10 + 20, true))
    );
    assert_eq!(
        inv.serverscamp_background_traffic(&calm.id, now)
            .await
            .unwrap(),
        Some((0, false))
    );
}
