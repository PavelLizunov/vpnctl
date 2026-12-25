#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use tempfile::TempDir;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir)).await.expect("open")
}

fn server(id: &str) -> Server {
    Server {
        id: ServerId(id.to_string()),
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

fn user(id: &str) -> User {
    User {
        id: UserId(id.to_string()),
        uuid: format!("global-uuid-of-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[tokio::test]
async fn override_on_one_server_does_not_leak_to_other_servers() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    inv.add_server(&server("vps-de")).await.unwrap();
    inv.add_server(&server("vps-is")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.grant(&UserId("alice".into()), &ServerId("vps-de".into()))
        .await
        .unwrap();
    inv.grant(&UserId("alice".into()), &ServerId("vps-is".into()))
        .await
        .unwrap();

    inv.set_grant_client_uuid(
        &UserId("alice".into()),
        &ServerId("vps-de".into()),
        "deadbeef-0000-0000-0000-de00de00de00",
    )
    .await
    .unwrap();

    let de = inv
        .client_uuid_for(&UserId("alice".into()), &ServerId("vps-de".into()))
        .await
        .unwrap();
    assert_eq!(de.as_deref(), Some("deadbeef-0000-0000-0000-de00de00de00"));
    let is = inv
        .client_uuid_for(&UserId("alice".into()), &ServerId("vps-is".into()))
        .await
        .unwrap();
    assert_eq!(is.as_deref(), Some("global-uuid-of-alice"));

    let peers_is = inv
        .users_for_server(&ServerId("vps-is".into()))
        .await
        .unwrap();
    assert_eq!(peers_is[0].uuid, "global-uuid-of-alice");
}

#[tokio::test]
async fn set_grant_client_uuid_audits_presence_without_credentials() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    inv.add_server(&server("vps-x")).await.unwrap();
    inv.add_user(&user("alice")).await.unwrap();
    inv.grant(&UserId("alice".into()), &ServerId("vps-x".into()))
        .await
        .unwrap();

    inv.set_grant_client_uuid(
        &UserId("alice".into()),
        &ServerId("vps-x".into()),
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    )
    .await
    .unwrap();

    let recent = inv.recent_audit(10).await.unwrap();
    let row = recent
        .iter()
        .find(|r| r.action == "grant.set_client_uuid")
        .expect("grant.set_client_uuid audit row must be written");
    assert_eq!(row.target.as_deref(), Some("alice"));
    let payload = row.payload.as_ref().expect("payload must be present");
    assert_eq!(payload["server_id"], serde_json::json!("vps-x"));
    assert_eq!(payload["old_client_uuid_set"], false);
    assert_eq!(payload["new_client_uuid_set"], true);
    assert!(
        !payload
            .to_string()
            .contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    );

    inv.set_grant_client_uuid(
        &UserId("alice".into()),
        &ServerId("vps-x".into()),
        "11111111-2222-3333-4444-555555555555",
    )
    .await
    .unwrap();
    let recent = inv.recent_audit(10).await.unwrap();
    let row = recent
        .iter()
        .find(|r| r.action == "grant.set_client_uuid")
        .expect("second grant.set_client_uuid audit row must be present");
    let payload = row.payload.as_ref().unwrap();
    assert_eq!(payload["old_client_uuid_set"], true);
    assert_eq!(payload["new_client_uuid_set"], true);
    for uuid in [
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "11111111-2222-3333-4444-555555555555",
    ] {
        assert!(!payload.to_string().contains(uuid));
    }
}
