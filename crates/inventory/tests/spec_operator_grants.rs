#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open inventory db")
}

fn srv(id: &str, protocols: &[&str]) -> Server {
    Server {
        id: ServerId(id.into()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: protocols.iter().map(|p| ProtocolId((*p).into())).collect(),
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn usr(id: &str) -> User {
    User {
        id: UserId(id.into()),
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
async fn grant_and_revoke_lifecycle() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let server_id = ServerId("srv-eu".into());
    let user_id = UserId("alice".into());

    inv.add_server(&srv("srv-eu", &["vless+reality", "tuic-v5"]))
        .await
        .unwrap();
    inv.add_user(&usr("alice")).await.unwrap();

    assert_eq!(inv.count_grants().await.unwrap(), 0);
    assert!(inv.users_for_server(&server_id).await.unwrap().is_empty());
    assert!(inv.servers_for_user(&user_id).await.unwrap().is_empty());

    inv.grant(&user_id, &server_id).await.unwrap();

    assert_eq!(inv.count_grants().await.unwrap(), 1);
    let users = inv.users_for_server(&server_id).await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].id, user_id);

    let servers = inv.servers_for_user(&user_id).await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].id, server_id);

    let per_server_counts = inv.users_count_per_server().await.unwrap();
    assert_eq!(per_server_counts.get(&server_id).copied(), Some(1));

    inv.revoke(&user_id, &server_id).await.unwrap();

    assert_eq!(inv.count_grants().await.unwrap(), 0);
    assert!(inv.users_for_server(&server_id).await.unwrap().is_empty());
    assert!(inv.servers_for_user(&user_id).await.unwrap().is_empty());
}
