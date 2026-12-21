#![allow(clippy::unwrap_used)]

use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, SecondsFormat, TimeZone, Utc};
use tempfile::TempDir;
use vpnctl_core::{Server, ServerId};
use vpnctl_inventory::{
    ServerRole, ServersCampAutoPolicy, ServersCampCutover, ServersCampJob, SqliteInventory,
    SqliteInventoryError, VpnStatsDelta,
};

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

async fn gateway_fixture(inv: &SqliteInventory, hoster: &str) -> (Server, ServerId) {
    let gateway = Server {
        address: "192.0.2.11".into(),
        trusted_host_fingerprint: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        hoster: "generic".into(),
        ..server("gateway")
    };
    let edge = Server {
        address: "192.0.2.10".into(),
        trusted_host_fingerprint: Some("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA".into()),
        hoster: hoster.into(),
        ..server("edge")
    };
    inv.add_server(&gateway).await.unwrap();
    inv.add_server(&edge).await.unwrap();
    (edge, gateway.id)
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
async fn pinned_gateway_allows_automatic_replacement_with_a_direct_client_route() {
    for hoster in [
        "SeRvErSCaMp",
        "ClOuDiNg",
        "Clouding.IO",
        "SeRvErSpAcE",
        "Serverspace.IO",
    ] {
        assert_gateway_auto_replacement(hoster).await;
    }
}

async fn assert_gateway_auto_replacement(hoster: &str) {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let (edge, gateway) = gateway_fixture(&inv, hoster).await;
    inv.set_server_routing_policy_as("admin", &edge.id, ServerRole::VpnExit, Some(&gateway))
        .await
        .unwrap();

    let before = audit_count(&inv).await;
    for _ in 0..2 {
        inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
            .await
            .unwrap();
    }
    assert_eq!(audit_count(&inv).await, before + 1);
    assert_policy(&inv, &edge.id, POLICY, None).await;
    let listed = inv.serverscamp_auto_policies().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].server_id, edge.id);
    assert_eq!(listed[0].data, POLICY);

    let queued = job(&edge, "queued", true, false);
    let before = audit_count(&inv).await;
    let stale = r#"{"mode": "automatic"}"#;
    assert_eq!(enqueue(&inv, &queued, stale, START).await, None);
    assert_eq!(audit_count(&inv).await, before);
    assert!(inv.serverscamp_job(&edge.id).await.unwrap().is_none());
    assert!(inv.recent_alerts(10, true).await.unwrap().is_empty());

    let alert_id = enqueue(&inv, &queued, POLICY, START).await.unwrap();
    assert_job(&inv, &queued).await;
    assert_policy(&inv, &edge.id, POLICY, Some(START)).await;
    assert_eq!(audit_count(&inv).await, before + 1);
    let alerts = inv.recent_alerts(10, true).await.unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].id, alert_id);
}

#[tokio::test]
async fn unsupported_gateway_routes_cannot_enable_or_queue_automatic_replacement() {
    for (hoster, client_detour) in [
        ("ClOuDiNg", true),
        ("Clouding.IO", true),
        ("SeRvErSpAcE", true),
        ("Serverspace.IO", true),
        ("serverscamp.com", false),
        ("clouding.example", false),
        ("serverscamp", true),
    ] {
        let dir = TempDir::new().unwrap();
        let inv = open(&dir).await;
        let (edge, gateway) = gateway_fixture(&inv, hoster).await;
        inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
            .await
            .unwrap();
        inv.set_server_routing_policy_as("admin", &edge.id, ServerRole::VpnExit, Some(&gateway))
            .await
            .unwrap();
        if client_detour {
            inv.set_client_detour_via_as("admin", &edge.id, Some(&gateway))
                .await
                .unwrap();
        }

        let before = audit_count(&inv).await;
        let newer = r#"{"mode":"automatic","revision":2}"#;
        assert!(
            matches!(
                inv.set_serverscamp_auto_policy(&edge.id, Some(newer)).await,
                Err(SqliteInventoryError::Invalid(_))
            ),
            "{hoster}"
        );
        let queued = job(&edge, "queued", true, false);
        assert_eq!(
            enqueue(&inv, &queued, POLICY, START).await,
            None,
            "{hoster}"
        );
        assert_policy(&inv, &edge.id, POLICY, None).await;
        assert!(inv.serverscamp_job(&edge.id).await.unwrap().is_none());
        assert!(inv.recent_alerts(10, true).await.unwrap().is_empty());
        assert_eq!(audit_count(&inv).await, before);
    }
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
async fn two_connections_compete_for_one_account_job_and_one_warning_survives_reopen() {
    let dir = TempDir::new().unwrap();
    let first = open(&dir).await;
    let second = open(&dir).await;
    let east = add_server(&first, "east").await;
    let west = add_server(&first, "west").await;
    for id in [&east.id, &west.id] {
        first
            .set_serverscamp_auto_policy(id, Some(POLICY))
            .await
            .unwrap();
    }
    let east_job = job(&east, "queued-east", true, false);
    let west_job = job(&west, "queued-west", true, false);
    let before = audit_count(&first).await;
    let (east_id, west_id) = tokio::join!(
        enqueue(&first, &east_job, POLICY, START),
        enqueue(&second, &west_job, POLICY, START)
    );
    assert_ne!(east_id.is_some(), west_id.is_some());
    let (winner, loser) = if east_id.is_some() {
        (&east_job, &west_job)
    } else {
        (&west_job, &east_job)
    };
    let alert_id = east_id.or(west_id).unwrap();
    drop(first);
    drop(second);

    let inv = open(&dir).await;
    assert_job(&inv, winner).await;
    assert_eq!(
        inv.active_serverscamp_job()
            .await
            .unwrap()
            .unwrap()
            .server_id,
        winner.server_id
    );
    assert!(
        inv.serverscamp_job(&loser.server_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_policy(&inv, &winner.server_id, POLICY, Some(START)).await;
    assert_policy(&inv, &loser.server_id, POLICY, None).await;
    let listed = inv.serverscamp_auto_policies().await.unwrap();
    assert_eq!(listed.len(), 2);
    for (id, started) in [(&winner.server_id, Some(START)), (&loser.server_id, None)] {
        let policy = listed.iter().find(|p| &p.server_id == id).unwrap();
        assert_eq!(policy.data, POLICY);
        assert_eq!(policy.last_started_at, started);
    }
    assert_eq!(audit_count(&inv).await, before + 1);
    let alerts = inv.recent_alerts(10, true).await.unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert.id, alert_id);
    assert_eq!(alert.kind, "server.serverscamp.auto_started");
    assert_eq!(alert.severity, "warning");
    assert_eq!(alert.server_id.as_ref(), Some(&winner.server_id));
    assert_eq!(alert.summary, SUMMARY);
    assert_eq!(alert.payload_json.as_deref(), Some(PAYLOAD));
    assert!(alert.acked_at.is_none());
}

#[tokio::test]
async fn disabling_and_reopening_preserve_the_hourly_cooldown() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    let queued = job(&edge, "queued", true, false);
    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    let first_alert = enqueue(&inv, &queued, POLICY, START).await.unwrap();
    let done = job(&edge, "done", false, false);
    assert!(
        inv.save_serverscamp_job(&done, Some(&queued.data))
            .await
            .unwrap()
    );
    inv.set_serverscamp_auto_policy(&edge.id, None)
        .await
        .unwrap();
    drop(inv);

    let inv = open(&dir).await;
    assert!(
        inv.serverscamp_auto_policy(&edge.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(inv.serverscamp_auto_policies().await.unwrap().is_empty());
    let before = audit_count(&inv).await;
    assert_eq!(enqueue(&inv, &queued, POLICY, START + 3600).await, None);
    assert_eq!(audit_count(&inv).await, before);
    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    assert_policy(&inv, &edge.id, POLICY, Some(START)).await;
    let before = audit_count(&inv).await;
    assert_eq!(enqueue(&inv, &queued, POLICY, START + 3599).await, None);
    assert_policy(&inv, &edge.id, POLICY, Some(START)).await;
    assert_eq!(audit_count(&inv).await, before);
    assert_eq!(inv.recent_alerts(10, true).await.unwrap().len(), 1);
    assert_job(&inv, &done).await;

    let next_alert = enqueue(&inv, &queued, POLICY, START + 3600).await.unwrap();
    assert_ne!(next_alert, first_alert);
    assert_policy(&inv, &edge.id, POLICY, Some(START + 3600)).await;
    assert_job(&inv, &queued).await;
    assert_eq!(inv.recent_alerts(10, false).await.unwrap().len(), 2);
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

#[tokio::test]
async fn manual_hold_blocks_auto_queue_and_completed_cutover_keeps_its_provider_binding() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    let held = job(&edge, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    let queued = job(&edge, "queued", true, false);
    let before = audit_count(&inv).await;
    assert_eq!(enqueue(&inv, &queued, POLICY, START).await, None);
    assert_job(&inv, &held).await;
    assert_policy(&inv, &edge.id, POLICY, None).await;
    assert_eq!(audit_count(&inv).await, before);
    assert!(inv.recent_alerts(10, true).await.unwrap().is_empty());

    let revision = inv.deploy_input_revision(&edge.id).await.unwrap();
    let provider = "a1234567-1234-4234-8234-123456789abc";
    let cutover = ServersCampCutover {
        original: &edge,
        candidate_ipv4: Ipv4Addr::new(192, 0, 2, 23),
        fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA",
        deploy_revision: &revision,
        provider_vps_id: provider,
        clear_jump_via: false,
        forwarding_verified: false,
    };
    let done = job(&edge, "done", false, false);
    assert!(
        inv.commit_serverscamp_cutover(&done, &held.data, cutover)
            .await
            .unwrap()
    );
    assert!(enqueue(&inv, &queued, POLICY, START).await.is_some());
    assert_job(&inv, &queued).await;
    assert_eq!(
        inv.serverscamp_provider_vps_id(&edge.id)
            .await
            .unwrap()
            .as_deref(),
        Some(provider)
    );
}

#[tokio::test]
async fn failed_warning_rolls_back_job_cooldown_and_audit_together() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        dir.path().join("inventory.db").display()
    ))
    .await
    .unwrap();
    sqlx::query("CREATE TRIGGER reject_warning BEFORE INSERT ON admin_alerts BEGIN SELECT RAISE(ABORT, 'fixture warning failure'); END")
        .execute(&pool).await.unwrap();
    let queued = job(&edge, "queued", true, false);
    let before = audit_count(&inv).await;
    assert!(
        inv.enqueue_serverscamp_auto_job(&queued, POLICY, START, SUMMARY, PAYLOAD)
            .await
            .is_err()
    );
    assert!(inv.serverscamp_job(&edge.id).await.unwrap().is_none());
    assert_policy(&inv, &edge.id, POLICY, None).await;
    assert_eq!(audit_count(&inv).await, before);
    assert!(inv.recent_alerts(10, true).await.unwrap().is_empty());
    sqlx::query("DROP TRIGGER reject_warning")
        .execute(&pool)
        .await
        .unwrap();
    assert!(enqueue(&inv, &queued, POLICY, START).await.is_some());
}

#[tokio::test]
async fn traffic_uses_a_closed_per_server_window_and_distinguishes_zero_from_missing() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let silent = add_server(&inv, "no-samples").await;
    let second = Duration::seconds(1);
    for (name, upload_bytes, download_bytes, active_connections, expected) in [
        ("idle", 0, 0, 0, false),
        ("upload", 1, 0, 0, true),
        ("download", 0, 1, 0, true),
        ("connection", 0, 0, 1, true),
    ] {
        let server = add_server(&inv, name).await;
        inv.record_vpn_stats(
            &server.id,
            &[VpnStatsDelta {
                user_id: None,
                upload_bytes,
                download_bytes,
                active_connections,
            }],
        )
        .await
        .unwrap();
        let rows = inv
            .recent_vpn_stats_for_server(&server.id, 1)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        let ts = rows[0].ts;
        for (since, now, value) in [
            (ts, ts, Some(expected)),
            (ts - second, ts, Some(expected)),
            (ts, ts + second, Some(expected)),
            (ts - second - second, ts - second, None),
            (ts + second, ts + second + second, None),
        ] {
            assert_eq!(
                inv.serverscamp_recent_traffic(&server.id, since, now)
                    .await
                    .unwrap(),
                value,
                "{name} in [{since}, {now}]"
            );
        }
        assert_eq!(
            inv.serverscamp_recent_traffic(&silent.id, ts - second, ts + second)
                .await
                .unwrap(),
            None
        );
    }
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

#[tokio::test]
async fn background_traffic_gates_on_baseline_age_boundaries() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    let now = Utc.timestamp_opt(START, 0).unwrap();
    for (name, observed_at, expected) in [
        ("exact-now", now.timestamp(), Some((0, false))),
        ("exact-90", now.timestamp() - 90, Some((0, false))),
        ("stale-91", now.timestamp() - 91, None),
        ("future-1", now.timestamp() + 1, None),
    ] {
        let server = add_server(&inv, name).await;
        cover(&pool, name, now).await;
        put_baseline(&pool, name, observed_at, 0, 0, 0, 0).await;
        assert_eq!(
            inv.serverscamp_background_traffic(&server.id, now)
                .await
                .unwrap(),
            expected,
            "{name}"
        );
    }
    let missing = add_server(&inv, "missing-baseline").await;
    cover(&pool, "missing-baseline", now).await;
    assert_eq!(
        inv.serverscamp_background_traffic(&missing.id, now)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn background_traffic_rejects_negative_counters() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    let now = Utc.timestamp_opt(START, 0).unwrap();
    // Simulate a damaged baseline on this temporary fixture connection only.
    sqlx::query("PRAGMA ignore_check_constraints = ON")
        .execute(&pool)
        .await
        .unwrap();
    for (name, [up, down, pending_up, pending_down], [flow_up, flow_down, active]) in [
        ("flow-upload", [0; 4], [-1, 2, 0]),
        ("flow-download", [0; 4], [2, -1, 0]),
        ("negative-active", [0; 4], [0, 0, -1]),
        ("baseline-upload-pending", [0, 0, -1, 0], [2, 3, 0]),
        ("baseline-download-pending", [0, 0, 0, -1], [2, 3, 0]),
        ("baseline-upload-total", [-1, 0, 0, 0], [2, 3, 0]),
        ("baseline-download-total", [0, -1, 0, 0], [2, 3, 0]),
    ] {
        let server = add_server(&inv, name).await;
        cover(&pool, name, now).await;
        put_baseline(
            &pool,
            name,
            now.timestamp(),
            up,
            down,
            pending_up,
            pending_down,
        )
        .await;
        put_flow(&pool, name, now, Some("user"), flow_up, flow_down, active).await;
        assert_eq!(
            inv.serverscamp_background_traffic(&server.id, now)
                .await
                .unwrap(),
            None,
            "{name}"
        );
    }
}

#[tokio::test]
async fn background_traffic_requires_coverage_with_gaps_at_most_ninety_seconds_including_edges() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    let now = Utc.timestamp_opt(START, 0).unwrap();
    let cases = [
        ("covered", vec![-360, -270, -180, -90, 0], Some((0, false))),
        ("start-edge-90", vec![-270, -180, -90, 0], Some((0, false))),
        ("end-edge-90", vec![-360, -270, -180, -90], Some((0, false))),
        ("start-edge-91", vec![-269, -179, -89, 0], None),
        ("end-edge-91", vec![-360, -270, -180, -91], None),
        ("middle-gap-91", vec![-360, -270, -179, -89, 0], None),
        ("no-rows", vec![], None),
    ];
    for (name, offsets, expected) in cases {
        let server = add_server(&inv, name).await;
        put_baseline(&pool, name, now.timestamp(), 0, 0, 0, 0).await;
        for offset in offsets {
            marker(&pool, name, now + Duration::seconds(offset)).await;
        }
        assert_eq!(
            inv.serverscamp_background_traffic(&server.id, now)
                .await
                .unwrap(),
            expected,
            "{name}"
        );
    }

    for (name, user, up) in [
        ("wrong-user", Some("alice"), 0),
        ("nonzero-marker", None, 1),
    ] {
        let server = add_server(&inv, name).await;
        put_baseline(&pool, name, now.timestamp(), 0, 0, 0, 0).await;
        for offset in [-360, -270, -90, 0] {
            marker(&pool, name, now + Duration::seconds(offset)).await;
        }
        put_flow(&pool, name, now - Duration::seconds(180), user, up, 0, 0).await;
        assert_eq!(
            inv.serverscamp_background_traffic(&server.id, now)
                .await
                .unwrap(),
            None
        );
    }
}

#[tokio::test]
async fn background_traffic_saturates_the_sum_at_u64_max() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let pool = raw_pool(&dir).await;
    let now = Utc.timestamp_opt(START, 0).unwrap();
    for (name, pending, bytes) in [
        ("rows-over", 0, vec![i64::MAX; 3]),
        ("mixed-over", i64::MAX, vec![2]),
        ("exact-max", i64::MAX, vec![1]),
    ] {
        let server = add_server(&inv, name).await;
        cover(&pool, name, now).await;
        put_baseline(&pool, name, now.timestamp(), 0, 0, pending, pending).await;
        for amount in bytes {
            put_flow(&pool, name, now, Some("user"), amount, 0, 0).await;
        }
        assert_eq!(
            inv.serverscamp_background_traffic(&server.id, now)
                .await
                .unwrap(),
            Some((u64::MAX, false)),
            "{name}"
        );
    }
}

#[tokio::test]
async fn auto_policy_update_is_compare_and_swap_without_an_active_job() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let edge = add_server(&inv, "edge").await;
    let updated = r#"{"mode":"automatic","revision":2}"#;

    let before = audit_count(&inv).await;
    assert!(
        !inv.update_serverscamp_auto_policy(&edge.id, POLICY, updated)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv).await, before);
    assert!(
        inv.serverscamp_auto_policy(&edge.id)
            .await
            .unwrap()
            .is_none()
    );

    inv.set_serverscamp_auto_policy(&edge.id, Some(POLICY))
        .await
        .unwrap();
    let before = audit_count(&inv).await;
    for (expected, data) in [(r#"{"mode": "automatic"}"#, updated), (POLICY, POLICY)] {
        assert!(
            !inv.update_serverscamp_auto_policy(&edge.id, expected, data)
                .await
                .unwrap()
        );
        assert_eq!(audit_count(&inv).await, before);
        assert_policy(&inv, &edge.id, POLICY, None).await;
    }

    assert!(
        inv.update_serverscamp_auto_policy(&edge.id, POLICY, updated)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv).await, before + 1);
    assert_policy(&inv, &edge.id, updated, None).await;

    inv.set_serverscamp_auto_policy(&edge.id, None)
        .await
        .unwrap();
    let before = audit_count(&inv).await;
    assert!(
        !inv.update_serverscamp_auto_policy(&edge.id, updated, POLICY)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv).await, before);
    assert!(
        inv.serverscamp_auto_policy(&edge.id)
            .await
            .unwrap()
            .is_none()
    );

    let active = add_server(&inv, "active").await;
    inv.set_serverscamp_auto_policy(&active.id, Some(POLICY))
        .await
        .unwrap();
    assert!(
        inv.save_serverscamp_job(&job(&active, "queued", true, false), None)
            .await
            .unwrap()
    );
    let before = audit_count(&inv).await;
    assert!(
        !inv.update_serverscamp_auto_policy(&active.id, POLICY, updated)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv).await, before);
    assert_policy(&inv, &active.id, POLICY, None).await;
}
