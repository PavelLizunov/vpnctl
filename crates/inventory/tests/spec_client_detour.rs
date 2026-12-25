#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::SqliteInventory;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open inventory")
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

#[tokio::test]
async fn deleting_client_entry_is_rejected_without_clearing_target_policies() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let entry = ServerId("entry".into());
    inv.add_server(&srv("entry")).await.unwrap();
    for target in ["target-a", "target-b"] {
        inv.add_server(&srv(target)).await.unwrap();
        inv.set_client_detour_via_as("admin", &ServerId(target.into()), Some(&entry))
            .await
            .unwrap();
    }
    let before = inv.recent_audit(100).await.unwrap().len();
    let err = inv.remove_server(&entry).await.unwrap_err().to_string();
    assert!(err.contains("entry") && err.contains("target-a, target-b"));
    assert!(inv.get_server(&entry).await.unwrap().is_some());
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
    for target in ["target-a", "target-b"] {
        let target = ServerId(target.into());
        assert_eq!(
            inv.client_detour_via(&target).await.unwrap(),
            Some(entry.clone())
        );
        inv.remove_server(&target).await.unwrap();
    }
    inv.remove_server(&entry).await.unwrap();
    assert!(inv.get_server(&entry).await.unwrap().is_none());
}
