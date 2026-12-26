#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::common::open;
use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId};
use vpnctl_inventory::SqliteInventory;

fn srv(id: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: "1.1.1.1".into(),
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

fn sid(s: &str) -> ServerId {
    ServerId(s.into())
}

async fn fire(inv: &SqliteInventory, kind: &str, server: Option<&ServerId>) -> Option<i64> {
    inv.insert_alert_if_no_unacked(kind, server, "warning", "x", None)
        .await
        .expect("insert_alert_if_no_unacked must not error")
}

#[tokio::test]
async fn acked_source_insert_is_atomic_and_scoped_per_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    inv.add_server(&srv("s2")).await.unwrap();
    let s1 = sid("s1");
    let s2 = sid("s2");
    let payload = Some(r#"{"_source_event":"sample-a:sample-b"}"#);
    let (first, second) = tokio::join!(
        inv.insert_alert_acked_if_new_source(
            "server.singbox.restarted",
            Some(&s1),
            "warning",
            "restart",
            payload
        ),
        inv.insert_alert_acked_if_new_source(
            "server.singbox.restarted",
            Some(&s1),
            "warning",
            "restart",
            payload
        ),
    );
    assert_eq!(
        usize::from(first.unwrap().is_some()) + usize::from(second.unwrap().is_some()),
        1
    );
    assert!(
        inv.insert_alert_acked_if_new_source(
            "server.singbox.restarted",
            Some(&s2),
            "warning",
            "restart",
            payload,
        )
        .await
        .unwrap()
        .is_some()
    );
    assert!(
        inv.insert_alert_acked_if_new_source(
            "server.singbox.restarted",
            Some(&s1),
            "warning",
            "restart",
            Some(r#"{"_source_event":"sample-b:sample-c"}"#),
        )
        .await
        .unwrap()
        .is_some()
    );

    let alerts = inv.recent_alerts(10, true).await.unwrap();
    assert_eq!(alerts.len(), 3);
    assert!(alerts.iter().all(|alert| alert.acked_at.is_some()));
    assert!(inv.recent_alerts(10, false).await.unwrap().is_empty());
}

#[tokio::test]
async fn acked_source_insert_reports_missing_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    assert!(
        inv.insert_alert_acked_if_new_source(
            "server.singbox.restarted",
            Some(&sid("missing")),
            "warning",
            "restart",
            Some(r#"{"_source_event":"sample-a:sample-b"}"#),
        )
        .await
        .is_err()
    );
    assert!(inv.recent_alerts(10, true).await.unwrap().is_empty());
}

#[tokio::test]
async fn protocol_assurance_alerts_dedupe_per_protocol_kind() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let server = sid("s1");

    assert!(
        fire(&inv, "protocol.assurance.failed.hysteria2", Some(&server))
            .await
            .is_some()
    );
    assert!(
        fire(&inv, "protocol.assurance.failed.hysteria2", Some(&server))
            .await
            .is_none()
    );
    assert!(
        fire(
            &inv,
            "protocol.assurance.failed.vless+reality",
            Some(&server)
        )
        .await
        .is_some()
    );
}

#[tokio::test]
async fn insert_if_no_unacked_first_call_returns_some_id() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();

    let res = fire(&inv, "server.singbox.down", Some(&sid("s1"))).await;
    assert!(
        matches!(res, Some(id) if id > 0),
        "first call must return Some(positive_id), got {res:?}"
    );
}

#[tokio::test]
async fn insert_if_no_unacked_second_call_before_ack_returns_none() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();

    let first = fire(&inv, "server.singbox.down", Some(&sid("s1"))).await;
    assert!(first.is_some(), "sanity: first call inserted");

    let second = inv
        .insert_alert_if_no_unacked(
            "server.singbox.down",
            Some(&sid("s1")),
            "critical",
            "different summary, same identity",
            Some(r#"{"tick":2}"#),
        )
        .await;
    assert!(
        matches!(second, Ok(None)),
        "second call must be Ok(None), NOT Err — got {second:?}"
    );
}

#[tokio::test]
async fn insert_if_no_unacked_refires_after_ack() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();

    let first_id = fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("first insert");
    assert_eq!(
        inv.ack_open_alerts("server.singbox.down", Some(&sid("s1")))
            .await
            .unwrap(),
        1,
        "ack_open_alerts must report the one open row"
    );
    let second_id = fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("after ack, must insert a NEW row");
    assert_ne!(second_id, first_id, "re-fire id must differ from acked row");
}

#[tokio::test]
async fn two_callers_same_kind_same_server_dedupe() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let a = fire(&inv, "server.disk.pressure", Some(&sid("s1"))).await;
    let b = fire(&inv, "server.disk.pressure", Some(&sid("s1"))).await;
    assert!(a.is_some(), "first call must insert: {a:?}");
    assert!(b.is_none(), "second call must dedupe: {b:?}");
}

#[tokio::test]
async fn different_server_id_does_not_dedupe() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    inv.add_server(&srv("s2")).await.unwrap();
    let on_s1 = fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("(A, s1) inserts");
    let on_s2 = fire(&inv, "server.singbox.down", Some(&sid("s2")))
        .await
        .expect("(A, s2) must NOT dedupe against (A, s1)");
    assert_ne!(on_s1, on_s2, "different server_id ⇒ different rows");
}

#[tokio::test]
async fn different_kind_does_not_dedupe() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let disk = fire(&inv, "server.disk.pressure", Some(&sid("s1")))
        .await
        .expect("disk pressure inserts");
    let singbox = fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("singbox down on same server must NOT dedupe");
    assert_ne!(disk, singbox, "different kinds ⇒ separate identities");
}

#[tokio::test]
async fn none_and_some_server_id_do_not_dedupe() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let global = fire(&inv, "vpnctld.disk.pressure", None)
        .await
        .expect("(A, None) inserts");
    let per_server = fire(&inv, "vpnctld.disk.pressure", Some(&sid("s1")))
        .await
        .expect("(A, Some(s1)) must NOT dedupe against (A, None)");
    assert_ne!(global, per_server, "NULL is distinct from Some(x)");
}

#[tokio::test]
async fn two_none_callers_dedupe_against_each_other() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let a = fire(&inv, "vpnctld.disk.pressure", None).await;
    let b = fire(&inv, "vpnctld.disk.pressure", None).await;
    assert!(a.is_some(), "first global call must insert: {a:?}");
    assert!(b.is_none(), "second global call must dedupe: {b:?}");
}

#[tokio::test]
async fn ack_open_on_empty_table_returns_zero() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let n = inv
        .ack_open_alerts("server.singbox.down", Some(&sid("s1")))
        .await
        .unwrap();
    assert_eq!(n, 0, "nothing to ack on empty table");
}

#[tokio::test]
async fn ack_open_after_fire_returns_one_then_zero() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("seed insert");
    let first = inv
        .ack_open_alerts("server.singbox.down", Some(&sid("s1")))
        .await
        .unwrap();
    assert_eq!(first, 1, "first ack must affect exactly the open row");
    let second = inv
        .ack_open_alerts("server.singbox.down", Some(&sid("s1")))
        .await
        .unwrap();
    assert_eq!(second, 0, "second ack must be a no-op");
}

#[tokio::test]
async fn ack_open_scope_isolation_kind_server_and_null() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    inv.add_server(&srv("s2")).await.unwrap();

    fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("target");
    fire(&inv, "server.disk.pressure", Some(&sid("s1")))
        .await
        .expect("decoy B,s1");
    fire(&inv, "server.singbox.down", Some(&sid("s2")))
        .await
        .expect("decoy A,s2");
    fire(&inv, "server.singbox.down", None)
        .await
        .expect("decoy A,None");
    assert_eq!(
        inv.unacked_alert_count().await.unwrap(),
        4,
        "sanity: 4 open before ack"
    );

    let n = inv
        .ack_open_alerts("server.singbox.down", Some(&sid("s1")))
        .await
        .unwrap();
    assert_eq!(n, 1, "ack_open_alerts(A, s1) must touch exactly one row");
    assert_eq!(
        inv.unacked_alert_count().await.unwrap(),
        3,
        "exactly three decoys must remain unacked"
    );

    let ack = |kind: &'static str, srv: Option<ServerId>| {
        let inv = inv.clone();
        async move { inv.ack_open_alerts(kind, srv.as_ref()).await.unwrap() }
    };
    assert_eq!(
        ack("server.disk.pressure", Some(sid("s1"))).await,
        1,
        "(B, s1) still open"
    );
    assert_eq!(
        ack("server.singbox.down", Some(sid("s2"))).await,
        1,
        "(A, s2) still open"
    );
    assert_eq!(
        ack("server.singbox.down", None).await,
        1,
        "(A, None) still open"
    );
}

#[tokio::test]
async fn insert_if_no_unacked_ignores_already_acked_history() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();

    let prev = fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("seed insert");
    assert!(
        inv.ack_alert(prev).await.unwrap(),
        "seed row must have been ackable"
    );

    let next = fire(&inv, "server.singbox.down", Some(&sid("s1"))).await;
    assert!(
        next.is_some(),
        "insert_if_no_unacked must fire when the only prior row is acked, got {next:?}"
    );
    assert_ne!(
        next.unwrap(),
        prev,
        "the new row must be distinct from the historical one"
    );
}

#[tokio::test]
async fn ack_open_hides_from_unacked_feed_but_keeps_history() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();

    fire(&inv, "server.singbox.down", Some(&sid("s1")))
        .await
        .expect("seed");
    assert_eq!(
        inv.ack_open_alerts("server.singbox.down", Some(&sid("s1")))
            .await
            .unwrap(),
        1
    );

    let only_unacked = inv.recent_alerts(50, false).await.unwrap();
    assert!(
        only_unacked.iter().all(|a| a.kind != "server.singbox.down"),
        "acked row must NOT appear in unacked feed: {only_unacked:?}"
    );
    let with_history = inv.recent_alerts(50, true).await.unwrap();
    assert!(
        with_history.iter().any(|a| a.kind == "server.singbox.down"
            && a.server_id.as_ref().map(|s| s.0.as_str()) == Some("s1")
            && a.acked_at.is_some()),
        "acked row must remain visible in include_acked=true view: {with_history:?}"
    );
}

#[tokio::test]
async fn telegram_message_id_round_trip_and_recovery_lookup() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("de")).await.unwrap();
    let de = sid("de");

    let id = fire(&inv, "server.unreachable", Some(&de))
        .await
        .expect("fresh insert");
    assert_eq!(
        inv.latest_alert_message_id("server.unreachable", Some(&de))
            .await
            .unwrap(),
        None
    );
    inv.set_alert_telegram_message_id(id, "4242").await.unwrap();
    assert_eq!(
        inv.latest_alert_message_id("server.unreachable", Some(&de))
            .await
            .unwrap()
            .as_deref(),
        Some("4242")
    );
    assert_eq!(
        inv.latest_alert_message_id("server.singbox.down", Some(&de))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        inv.latest_alert_message_id("server.unreachable", Some(&sid("fi")))
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn latest_alert_message_id_global_vs_server_scoped_isolation() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("de")).await.unwrap();
    inv.add_server(&srv("fi")).await.unwrap();
    let de = sid("de");
    let fi = sid("fi");

    let srv_id = fire(&inv, "disk.pressure", Some(&de))
        .await
        .expect("server alert insert");
    inv.set_alert_telegram_message_id(srv_id, "msg-de-1")
        .await
        .unwrap();

    assert_eq!(
        inv.latest_alert_message_id("disk.pressure", None)
            .await
            .unwrap(),
        None,
        "global lookup must not see server-scoped alert"
    );
    assert_eq!(
        inv.latest_alert_message_id("disk.pressure", Some(&de))
            .await
            .unwrap()
            .as_deref(),
        Some("msg-de-1")
    );
    assert_eq!(
        inv.latest_alert_message_id("disk.pressure", Some(&fi))
            .await
            .unwrap(),
        None
    );

    let global_id = fire(&inv, "disk.pressure", None)
        .await
        .expect("global alert insert");
    inv.set_alert_telegram_message_id(global_id, "msg-global-1")
        .await
        .unwrap();

    assert_eq!(
        inv.latest_alert_message_id("disk.pressure", None)
            .await
            .unwrap()
            .as_deref(),
        Some("msg-global-1"),
        "global lookup must find the global alert message id"
    );
    assert_eq!(
        inv.latest_alert_message_id("disk.pressure", Some(&de))
            .await
            .unwrap()
            .as_deref(),
        Some("msg-de-1"),
        "server lookup must still find server alert despite newer global alert"
    );
    assert_eq!(
        inv.latest_alert_message_id("disk.pressure", Some(&fi))
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn source_event_string_dedupes_historically_across_ack() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let s1 = sid("s1");

    let payload_ev1 = serde_json::json!({"_source_event": "evt-alpha"}).to_string();
    let id1 = inv
        .insert_alert_if_no_unacked(
            "health.down",
            Some(&s1),
            "critical",
            "down evt-alpha",
            Some(&payload_ev1),
        )
        .await
        .unwrap()
        .expect("first insert with string _source_event");
    assert!(id1 > 0);

    let dup = inv
        .insert_alert_if_no_unacked(
            "health.down",
            Some(&s1),
            "critical",
            "down evt-alpha retry",
            Some(&payload_ev1),
        )
        .await
        .unwrap();
    assert_eq!(dup, None);

    assert!(inv.ack_alert(id1).await.unwrap());

    let rescan = inv
        .insert_alert_if_no_unacked(
            "health.down",
            Some(&s1),
            "critical",
            "down evt-alpha rescan",
            Some(&payload_ev1),
        )
        .await
        .unwrap();
    assert_eq!(
        rescan, None,
        "identical string _source_event must not reopen after ack"
    );

    let payload_ev2 = serde_json::json!({"_source_event": "evt-beta"}).to_string();
    let id2 = inv
        .insert_alert_if_no_unacked(
            "health.down",
            Some(&s1),
            "critical",
            "down evt-beta",
            Some(&payload_ev2),
        )
        .await
        .unwrap()
        .expect("different string _source_event must insert");
    assert_ne!(id1, id2);
}

#[tokio::test]
async fn source_event_numeric_and_boolean_use_ordinary_unacked_semantics() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    let s1 = sid("s1");

    let num_payload = serde_json::json!({"_source_event": 42}).to_string();
    let num_id1 = inv
        .insert_alert_if_no_unacked(
            "numeric.event",
            Some(&s1),
            "warning",
            "num 1",
            Some(&num_payload),
        )
        .await
        .unwrap()
        .expect("first numeric payload insert");

    let num_dup = inv
        .insert_alert_if_no_unacked(
            "numeric.event",
            Some(&s1),
            "warning",
            "num dup",
            Some(&num_payload),
        )
        .await
        .unwrap();
    assert_eq!(num_dup, None);

    assert!(inv.ack_alert(num_id1).await.unwrap());

    let num_id2 = inv
        .insert_alert_if_no_unacked(
            "numeric.event",
            Some(&s1),
            "warning",
            "num 2",
            Some(&num_payload),
        )
        .await
        .unwrap()
        .expect("numeric payload must refire after ack");
    assert_ne!(num_id1, num_id2);

    let bool_payload = serde_json::json!({"_source_event": true}).to_string();
    let bool_id1 = inv
        .insert_alert_if_no_unacked(
            "bool.event",
            Some(&s1),
            "warning",
            "bool 1",
            Some(&bool_payload),
        )
        .await
        .unwrap()
        .expect("first bool payload insert");

    let bool_dup = inv
        .insert_alert_if_no_unacked(
            "bool.event",
            Some(&s1),
            "warning",
            "bool dup",
            Some(&bool_payload),
        )
        .await
        .unwrap();
    assert_eq!(bool_dup, None);

    assert!(inv.ack_alert(bool_id1).await.unwrap());

    let bool_id2 = inv
        .insert_alert_if_no_unacked(
            "bool.event",
            Some(&s1),
            "warning",
            "bool 2",
            Some(&bool_payload),
        )
        .await
        .unwrap()
        .expect("boolean payload must refire after ack");
    assert_ne!(bool_id1, bool_id2);
}

#[tokio::test]
async fn has_unacked_alert_tracks_open_alerts_and_respects_scope() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("s1")).await.unwrap();
    inv.add_server(&srv("s2")).await.unwrap();
    let s1 = sid("s1");
    let s2 = sid("s2");

    assert!(
        !inv.has_unacked_alert("server.quality.degraded", Some(&s1))
            .await
            .unwrap()
    );
    assert!(
        !inv.has_unacked_alert("server.quality.degraded", None)
            .await
            .unwrap()
    );

    let id1 = inv
        .insert_alert_if_no_unacked(
            "server.quality.degraded",
            Some(&s1),
            "warning",
            "s1 bad",
            None,
        )
        .await
        .unwrap()
        .expect("insert s1 alert");

    assert!(
        inv.has_unacked_alert("server.quality.degraded", Some(&s1))
            .await
            .unwrap()
    );
    assert!(
        !inv.has_unacked_alert("server.quality.degraded", Some(&s2))
            .await
            .unwrap()
    );
    assert!(
        !inv.has_unacked_alert("server.singbox.down", Some(&s1))
            .await
            .unwrap()
    );
    assert!(
        !inv.has_unacked_alert("server.quality.degraded", None)
            .await
            .unwrap()
    );

    assert!(inv.ack_alert(id1).await.unwrap());
    assert!(
        !inv.has_unacked_alert("server.quality.degraded", Some(&s1))
            .await
            .unwrap()
    );

    let id_global = inv
        .insert_alert_if_no_unacked("backup.failed", None, "critical", "backup err", None)
        .await
        .unwrap()
        .expect("insert global alert");

    assert!(inv.has_unacked_alert("backup.failed", None).await.unwrap());
    assert!(
        !inv.has_unacked_alert("backup.failed", Some(&s1))
            .await
            .unwrap()
    );

    assert!(inv.ack_alert(id_global).await.unwrap());
    assert!(!inv.has_unacked_alert("backup.failed", None).await.unwrap());
}

#[tokio::test]
async fn isolated_network_warnings_stay_in_the_digest_across_restart() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("de")).await.unwrap();
    let server = sid("de");
    let tcp = r#"{"stage":"external_path","failure_code":"tcp_connect_failed"}"#;
    let mut quiet = Vec::new();
    for kind in [
        "server.path.unavailable.7",
        "server.quality.degraded",
        "protocol.assurance.failed.example",
    ] {
        let id = inv
            .insert_alert(kind, Some(&server), "warning", "sample", Some(tcp))
            .await
            .unwrap();
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, chrono::Utc::now(), false)
                .await
                .unwrap(),
            None
        );
        quiet.push(id);
    }
    let mut urgent = Vec::new();
    for (kind, severity, payload) in [
        ("server.singbox.down", "critical", None),
        ("server.path.unavailable.8", "critical", Some(tcp)),
        (
            "protocol.assurance.failed.other",
            "warning",
            Some(r#"{"stage":"listener","failure_code":"tcp_connect_failed"}"#),
        ),
        (
            "protocol.assurance.failed.tunnel",
            "warning",
            Some(r#"{"stage":"external_path","failure_code":"transfer_failed"}"#),
        ),
        (
            "protocol.assurance.failed.legacy",
            "warning",
            Some("not-json"),
        ),
        ("server.unreachable", "warning", None),
    ] {
        urgent.push(
            inv.insert_alert(kind, Some(&server), severity, "sample", payload)
                .await
                .unwrap(),
        );
    }
    drop(inv);
    let inv = open(&dir).await;
    let later = chrono::Utc::now() + chrono::Duration::minutes(6);
    let queue = inv.pending_alert_telegram_deliveries(later).await.unwrap();
    assert_eq!(queue.len(), urgent.len());
    for id in urgent {
        assert!(queue.iter().any(|a| a.id == id));
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, later, true)
                .await
                .unwrap(),
            Some(1)
        );
    }
    let digest = inv.telegram_digest_alerts().await.unwrap();
    for id in quiet {
        assert!(digest.iter().any(|a| a.id == id));
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, later, true)
                .await
                .unwrap(),
            None
        );
    }
}

#[tokio::test]
async fn interrupted_recovery_retries_after_restart_unless_a_newer_outage_wins() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let now = chrono::Utc::now();
    let mut ids = Vec::new();
    for name in ["restored", "relapsed"] {
        inv.add_server(&srv(name)).await.unwrap();
        let id = inv
            .insert_alert_acked("server.singbox.up", Some(&sid(name)), "info", "up", None)
            .await
            .unwrap();
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, now, false)
                .await
                .unwrap(),
            Some(1)
        );
        ids.push(id);
    }
    // Old edits may have succeeded without a recorded id. Never replay them.
    inv.insert_alert_acked(
        "server.disk.recovered",
        Some(&sid("restored")),
        "info",
        "legacy",
        None,
    )
    .await
    .unwrap();
    drop(inv);
    let inv = open(&dir).await;
    let later = now + chrono::Duration::minutes(6);
    let queue = inv.pending_alert_telegram_deliveries(later).await.unwrap();
    assert_eq!(queue.len(), 2);
    inv.insert_alert(
        "server.singbox.down",
        Some(&sid("relapsed")),
        "critical",
        "down again",
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(ids[1], later, true)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        inv.claim_alert_telegram_delivery(ids[0], later, true)
            .await
            .unwrap(),
        Some(2)
    );
    inv.record_alert_telegram_delivery(ids[0], Some("42"))
        .await
        .unwrap();
    let queue = inv
        .pending_alert_telegram_deliveries(later + chrono::Duration::hours(1))
        .await
        .unwrap();
    assert!(queue.iter().all(|row| row.kind != "server.singbox.up"));
}

#[tokio::test]
async fn ssh_warning_waits_for_loss_of_traffic_evidence_without_touching_an_older_message() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = sid("de");
    inv.add_server(&srv("de")).await.unwrap();
    let old = fire(&inv, "server.unreachable", Some(&server))
        .await
        .unwrap();
    inv.set_alert_telegram_message_id(old, "123").await.unwrap();
    inv.ack_alert(old).await.unwrap();
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        dir.path().join("inventory.db").display()
    ))
    .await
    .unwrap();
    sqlx::query("UPDATE admin_alerts SET telegram_delivered_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-13 hours') WHERE id = ?1")
        .bind(old)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    inv.record_vpn_stats(
        &server,
        &[vpnctl_inventory::VpnStatsDelta {
            user_id: None,
            upload_bytes: 4,
            download_bytes: 8,
            active_connections: 1,
        }],
    )
    .await
    .unwrap();
    let id = fire(&inv, "server.unreachable", Some(&server))
        .await
        .unwrap();
    let now = chrono::Utc::now();
    assert_eq!(
        inv.latest_alert_message_id("server.unreachable", Some(&server))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        inv.claim_alert_telegram_delivery(id, now, false)
            .await
            .unwrap(),
        None
    );
    let soon = now + chrono::Duration::minutes(10);
    assert!(
        inv.pending_alert_telegram_deliveries(soon)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        inv.claim_alert_telegram_delivery(id, soon, true)
            .await
            .unwrap(),
        None
    );
    let later = now + chrono::Duration::minutes(16);
    assert_eq!(
        inv.pending_alert_telegram_deliveries(later)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        inv.claim_alert_telegram_delivery(id, later, true)
            .await
            .unwrap(),
        Some(1)
    );
}

#[tokio::test]
async fn only_identical_delivered_key_evidence_is_quiet_for_one_day() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = sid("de");
    inv.add_server(&srv("de")).await.unwrap();
    let kind = "server.fingerprint.drift:de";
    let first = r#"{"observed_keys":["example"]}"#;
    let changed = r#"{"observed_keys":["changed"]}"#;
    let now = chrono::Utc::now();
    for (payload, sent, expected) in [
        (first, false, Some(1)),
        (first, true, Some(1)),
        (first, false, None),
        (changed, true, Some(1)),
        (first, true, Some(1)),
    ] {
        let id = inv
            .insert_alert(kind, Some(&server), "warning", "sample", Some(payload))
            .await
            .unwrap();
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, now, false)
                .await
                .unwrap(),
            expected
        );
        if sent {
            inv.set_alert_telegram_message_id(id, "123").await.unwrap();
        }
        if expected.is_none() {
            let later = now + chrono::Duration::minutes(10);
            assert!(
                inv.pending_alert_telegram_deliveries(later)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                inv.claim_alert_telegram_delivery(id, later, true)
                    .await
                    .unwrap(),
                None
            );
        }
        inv.ack_alert(id).await.unwrap();
    }
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        dir.path().join("inventory.db").display()
    ))
    .await
    .unwrap();
    sqlx::query("UPDATE admin_alerts SET telegram_delivered_at = strftime('%Y-%m-%dT%H:%M:%fZ','now','-24 hours') WHERE telegram_delivered_at IS NOT NULL").execute(&pool).await.unwrap();
    let id = inv
        .insert_alert(kind, Some(&server), "warning", "sample", Some(first))
        .await
        .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(id, chrono::Utc::now(), false)
            .await
            .unwrap(),
        Some(1)
    );
}

#[tokio::test]
async fn ssh_warning_reachable_via_secondary_vantage_stays_out_of_telegram_but_in_digest() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = sid("de");
    inv.add_server(&srv("de")).await.unwrap();

    let alive_payload = r#"{"ip":"192.0.2.10","secondary_vantage":{"reachable":true,"via_server_id":"hop1","via_label":"BitFolk","checked_hops":1}}"#;
    let alive_id = inv
        .insert_alert(
            "server.unreachable",
            Some(&server),
            "warning",
            "route failed but server alive",
            Some(alive_payload),
        )
        .await
        .unwrap();
    let now = chrono::Utc::now();
    assert_eq!(
        inv.claim_alert_telegram_delivery(alive_id, now, false)
            .await
            .unwrap(),
        None
    );
    let later = now + chrono::Duration::minutes(20);
    assert!(
        inv.pending_alert_telegram_deliveries(later)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        inv.claim_alert_telegram_delivery(alive_id, later, true)
            .await
            .unwrap(),
        None
    );
    let digest = inv.telegram_digest_alerts().await.unwrap();
    assert!(digest.iter().any(|a| a.id == alive_id));

    inv.ack_alert(alive_id).await.unwrap();

    let dead_payload =
        r#"{"ip":"192.0.2.10","secondary_vantage":{"reachable":false,"checked_hops":2}}"#;
    let dead_id = inv
        .insert_alert(
            "server.unreachable",
            Some(&server),
            "warning",
            "unreachable from both primary and backup",
            Some(dead_payload),
        )
        .await
        .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(dead_id, now, false)
            .await
            .unwrap(),
        Some(1)
    );
}

#[tokio::test]
async fn ssh_warning_flap_dampens_repeat_telegram_pages_for_12_hours() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server_a = sid("de");
    let server_b = sid("nl");
    inv.add_server(&srv("de")).await.unwrap();
    inv.add_server(&srv("nl")).await.unwrap();

    let now = chrono::Utc::now();
    // An undelivered earlier alert must NOT dampen the next one.
    let undelivered = fire(&inv, "server.unreachable", Some(&server_a))
        .await
        .unwrap();
    inv.ack_alert(undelivered).await.unwrap();

    let first = fire(&inv, "server.unreachable", Some(&server_a))
        .await
        .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(first, now, false)
            .await
            .unwrap(),
        Some(1)
    );
    inv.set_alert_telegram_message_id(first, "901")
        .await
        .unwrap();
    inv.ack_alert(first).await.unwrap();

    // Flapping again on server A within 12 hours is kept in the panel & digest, not paged.
    let flap = fire(&inv, "server.unreachable", Some(&server_a))
        .await
        .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(flap, now + chrono::Duration::minutes(1), false)
            .await
            .unwrap(),
        None
    );
    assert!(
        inv.pending_alert_telegram_deliveries(now + chrono::Duration::hours(6))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        inv.pending_alert_telegram_deliveries(
            now + chrono::Duration::hours(11) + chrono::Duration::minutes(59)
        )
        .await
        .unwrap()
        .is_empty()
    );
    assert!(
        inv.telegram_digest_alerts()
            .await
            .unwrap()
            .iter()
            .any(|a| a.id == flap)
    );

    // Different server B is NOT dampened by server A's cooldown.
    let other = fire(&inv, "server.unreachable", Some(&server_b))
        .await
        .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(other, now + chrono::Duration::minutes(5), false)
            .await
            .unwrap(),
        Some(1)
    );

    // Critical alerts on server A are NOT dampened by SSH warning cooldown.
    let crit = inv
        .insert_alert(
            "server.fail2ban.banned_self",
            Some(&server_a),
            "critical",
            "banned",
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        inv.claim_alert_telegram_delivery(crit, now + chrono::Duration::minutes(5), false)
            .await
            .unwrap(),
        Some(1)
    );

    // Once 12 hours have elapsed since the prior delivered alert, the still-open alert becomes eligible.
    let after_cooldown = now + chrono::Duration::hours(12) + chrono::Duration::seconds(5);
    let queue = inv
        .pending_alert_telegram_deliveries(after_cooldown)
        .await
        .unwrap();
    assert!(queue.iter().any(|a| a.id == flap));
    assert_eq!(
        inv.claim_alert_telegram_delivery(flap, after_cooldown, true)
            .await
            .unwrap(),
        Some(1)
    );
}

async fn auto_acks(inv: &SqliteInventory) -> usize {
    inv.recent_audit(1000)
        .await
        .unwrap()
        .iter()
        .filter(|r| r.action == "alert.auto_ack")
        .count()
}

#[tokio::test]
async fn quality_close_is_atomic_idempotent_and_never_edits_manually_acked() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let s = sid("live");
    inv.add_server(&srv("live")).await.unwrap();

    // Manual acknowledgment must not auto-ack or produce an edit.
    let m = fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    inv.set_alert_telegram_message_id(m, "manual-msg")
        .await
        .unwrap();
    inv.ack_alert(m).await.unwrap();
    assert_eq!(inv.close_quality_alert(&s).await.unwrap(), None);
    assert_eq!(auto_acks(&inv).await, 0);

    // No previous Telegram message: closes and auto-acks once, with no edit.
    fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    assert_eq!(inv.close_quality_alert(&s).await.unwrap(), None);
    assert_eq!(inv.unacked_alert_count().await.unwrap(), 0);
    assert_eq!(auto_acks(&inv).await, 1);

    // Pending edit survives repeated reconciliations and restart, then completes once.
    let a = fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    inv.set_alert_telegram_message_id(a, "m-a").await.unwrap();
    assert_eq!(
        inv.close_quality_alert(&s).await.unwrap(),
        Some((a, "m-a".to_string()))
    );
    assert_eq!(
        inv.close_quality_alert(&s).await.unwrap(),
        Some((a, "m-a".to_string()))
    );
    drop(inv);
    let inv = open(&dir).await;
    assert_eq!(
        inv.close_quality_alert(&s).await.unwrap(),
        Some((a, "m-a".to_string()))
    );
    assert_eq!(auto_acks(&inv).await, 2);
    assert!(inv.complete_quality_edit(a).await.unwrap());
    assert!(!inv.complete_quality_edit(a).await.unwrap());
    assert_eq!(inv.close_quality_alert(&s).await.unwrap(), None);

    // Superseded/no-message incidents never return an older pending edit.
    let old = fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    inv.set_alert_telegram_message_id(old, "m-old")
        .await
        .unwrap();
    assert_eq!(
        inv.close_quality_alert(&s).await.unwrap(),
        Some((old, "m-old".to_string()))
    );
    fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    assert_eq!(inv.close_quality_alert(&s).await.unwrap(), None);
    let new = fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    inv.set_alert_telegram_message_id(new, "m-new")
        .await
        .unwrap();
    assert_eq!(
        inv.close_quality_alert(&s).await.unwrap(),
        Some((new, "m-new".to_string()))
    );
    assert_eq!(auto_acks(&inv).await, 5);

    // Completing the old incident must not consume the newer pending edit.
    assert!(inv.complete_quality_edit(old).await.unwrap());
    assert_eq!(
        inv.close_quality_alert(&s).await.unwrap(),
        Some((new, "m-new".to_string()))
    );
    assert!(inv.complete_quality_edit(new).await.unwrap());
    assert_eq!(inv.close_quality_alert(&s).await.unwrap(), None);
    let expired = fire(&inv, "server.quality.degraded", Some(&s))
        .await
        .unwrap();
    assert!(
        inv.claim_alert_telegram_delivery(expired, chrono::Utc::now(), false)
            .await
            .unwrap()
            .is_none()
    );
    inv.set_alert_telegram_message_id(expired, "old-message")
        .await
        .unwrap();
    assert!(inv.close_quality_alert(&s).await.unwrap().is_some());
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(super::common::db_path(&dir)),
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE admin_alerts SET acked_at=datetime('now','-24 hours'),
                 telegram_next_attempt_at=datetime('now','-24 hours') WHERE id=?1",
    )
    .bind(expired)
    .execute(&pool)
    .await
    .unwrap();
    assert!(inv.close_quality_alert(&s).await.unwrap().is_none());
    assert!(!inv.complete_quality_edit(expired).await.unwrap());
    assert_eq!(auto_acks(&inv).await, 6);
}
