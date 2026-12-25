#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{ServerRole, SqliteInventory, SqliteInventoryError};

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

fn usr(id: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("uuid-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[tokio::test]
async fn grant_rejects_workload_only_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let u = usr("alice");
    let s = srv("workload-node");

    inv.add_user(&u).await.unwrap();
    inv.add_server(&s).await.unwrap();

    inv.set_role(&s.id, ServerRole::WorkloadOnly).await.unwrap();

    let err = inv.grant(&u.id, &s.id).await.unwrap_err();
    match err {
        SqliteInventoryError::Invalid(msg) => {
            assert!(
                msg.contains("workload-only"),
                "expected workload-only error, got: {msg}"
            );
        }
        other => panic!("expected SqliteInventoryError::Invalid, got: {other:?}"),
    }
}
