#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::{SqliteInventory, SqliteInventoryError};

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open")
}

fn srv(id: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn audit_count(inv: &SqliteInventory, action: &str) -> usize {
    inv.recent_audit(1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.action == action)
        .count()
}

#[tokio::test]
async fn default_display_name_is_none() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("kg")).await.unwrap();
    let got = inv
        .server_display_name(&ServerId("kg".into()))
        .await
        .unwrap();
    assert_eq!(got, None);
}

#[tokio::test]
async fn set_and_get_roundtrip() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("kg")).await.unwrap();
    let sid = ServerId("kg".into());
    inv.set_server_display_name(&sid, Some("Kyrgyzstan"))
        .await
        .unwrap();
    assert_eq!(
        inv.server_display_name(&sid).await.unwrap(),
        Some("Kyrgyzstan".to_string())
    );
}

#[tokio::test]
async fn blank_or_whitespace_clears_to_none() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("kg")).await.unwrap();
    let sid = ServerId("kg".into());
    inv.set_server_display_name(&sid, Some("Kyrgyzstan"))
        .await
        .unwrap();
    inv.set_server_display_name(&sid, Some("   "))
        .await
        .unwrap();
    assert_eq!(inv.server_display_name(&sid).await.unwrap(), None);
}

#[tokio::test]
async fn trims_surrounding_whitespace() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("kg")).await.unwrap();
    let sid = ServerId("kg".into());
    inv.set_server_display_name(&sid, Some("  Kyrgyzstan  "))
        .await
        .unwrap();
    assert_eq!(
        inv.server_display_name(&sid).await.unwrap(),
        Some("Kyrgyzstan".to_string())
    );
}

#[tokio::test]
async fn idempotent_resave_writes_no_audit_row() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("kg")).await.unwrap();
    let sid = ServerId("kg".into());
    inv.set_server_display_name(&sid, Some("Kyrgyzstan"))
        .await
        .unwrap();
    inv.set_server_display_name(&sid, Some("Kyrgyzstan"))
        .await
        .unwrap();
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 1);
}

#[tokio::test]
async fn each_actual_change_audits() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("kg")).await.unwrap();
    let sid = ServerId("kg".into());
    inv.set_server_display_name(&sid, Some("Kyrgyzstan"))
        .await
        .unwrap();
    inv.set_server_display_name(&sid, Some("Bishkek"))
        .await
        .unwrap();
    inv.set_server_display_name(&sid, None).await.unwrap();
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 3);
}

#[tokio::test]
async fn set_on_unknown_server_errors_invalid() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let err = inv
        .set_server_display_name(&ServerId("does-not-exist".into()), Some("X"))
        .await
        .expect_err("must error on unknown server");
    assert!(matches!(err, SqliteInventoryError::Invalid(_)));
}

#[tokio::test]
async fn preserving_rename_keeps_first_effective_label_across_later_edits() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = srv("de");
    let sid = &server.id;
    inv.add_server(&server).await.unwrap();

    inv.set_server_display_name_preserving_subscription(sid, None, "Germany")
        .await
        .unwrap();
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 0);
    assert_eq!(
        inv.server_subscription_display_name(sid, false)
            .await
            .unwrap(),
        None
    );

    inv.set_server_display_name_preserving_subscription(sid, Some("Amber"), "Germany")
        .await
        .unwrap();
    inv.set_server_display_name_preserving_subscription(sid, Some("Aspen"), "Different fallback")
        .await
        .unwrap();
    inv.set_server_display_name(sid, Some(" Aspen "))
        .await
        .unwrap();
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 2);
    assert_eq!(
        inv.server_subscription_display_name(sid, false)
            .await
            .unwrap()
            .as_deref(),
        Some("Germany")
    );
    assert_eq!(
        inv.server_subscription_display_name(sid, true)
            .await
            .unwrap()
            .as_deref(),
        Some("Aspen")
    );

    inv.set_server_display_name(sid, None).await.unwrap();
    inv.set_server_display_name(sid, None).await.unwrap();
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 3);
    assert_eq!(inv.server_display_name(sid).await.unwrap(), None);
    assert_eq!(
        inv.server_subscription_display_name(sid, false)
            .await
            .unwrap()
            .as_deref(),
        Some("Germany")
    );
}

#[tokio::test]
async fn ordinary_and_preserving_renames_capture_the_label_in_write_order() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = srv("de");
    let sid = &server.id;
    inv.add_server(&server).await.unwrap();

    let (ordinary, preserving) = tokio::join!(
        inv.set_server_display_name(sid, Some("West Germany")),
        inv.set_server_display_name_preserving_subscription(sid, Some("Amber"), "Germany"),
    );
    ordinary.unwrap();
    preserving.unwrap();
    let current = inv.server_display_name(sid).await.unwrap();
    let legacy = inv
        .server_subscription_display_name(sid, false)
        .await
        .unwrap();
    assert!(matches!(
        (current.as_deref(), legacy.as_deref()),
        (Some("Amber"), Some("West Germany")) | (Some("West Germany"), Some("Germany"))
    ));
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 2);
}

#[tokio::test]
async fn preserving_rename_keeps_custom_label_when_another_callsign_is_unavailable() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = srv("kg");
    let other = srv("de");
    let sid = &server.id;
    inv.add_server(&server).await.unwrap();
    inv.add_server(&other).await.unwrap();
    inv.set_server_display_name(sid, Some("Kyrgyzstan"))
        .await
        .unwrap();
    assert_eq!(
        inv.server_subscription_display_name(sid, false)
            .await
            .unwrap()
            .as_deref(),
        Some("Kyrgyzstan")
    );
    inv.set_server_display_name(&other.id, Some("Aspen"))
        .await
        .unwrap();
    inv.set_server_display_name_preserving_subscription(sid, Some("Amber"), "KG")
        .await
        .unwrap();

    let err = inv
        .set_server_display_name_preserving_subscription(sid, Some("Aspen"), "KG")
        .await
        .unwrap_err();
    assert!(matches!(err, SqliteInventoryError::AlreadyExists(_)));
    assert_eq!(audit_count(&inv, "server.display_name.set").await, 3);
    assert_eq!(
        inv.server_display_name(sid).await.unwrap().as_deref(),
        Some("Amber")
    );
    assert_eq!(
        inv.server_subscription_display_name(sid, false)
            .await
            .unwrap()
            .as_deref(),
        Some("Kyrgyzstan")
    );
}
