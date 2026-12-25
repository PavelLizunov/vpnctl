#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId};
use vpnctl_inventory::SqliteInventory;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .expect("open")
}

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
