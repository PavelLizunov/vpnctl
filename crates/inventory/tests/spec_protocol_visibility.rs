#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open")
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

fn s(id: &str) -> ServerId {
    ServerId(id.into())
}
fn p(id: &str) -> ProtocolId {
    ProtocolId(id.into())
}
fn u(id: &str) -> UserId {
    UserId(id.into())
}

async fn setup(dir: &TempDir, protocols: &[&str]) -> SqliteInventory {
    let inv = open(dir).await;
    inv.add_server(&srv("vps-x", protocols)).await.unwrap();
    inv
}
async fn add_grant(inv: &SqliteInventory, who: &str) {
    inv.add_user(&usr(who)).await.unwrap();
    inv.grant(&u(who), &s("vps-x")).await.unwrap();
}
async fn hide(inv: &SqliteInventory, proto: &str, h: bool) {
    inv.set_server_protocol_hidden(&s("vps-x"), &p(proto), h)
        .await
        .unwrap()
}

async fn over(inv: &SqliteInventory, who: &str, proto: &str, dis: bool) {
    inv.set_grant_protocol_override(&u(who), &s("vps-x"), &p(proto), dis)
        .await
        .unwrap()
}
async fn visible(inv: &SqliteInventory, who: &str) -> Vec<String> {
    inv.visible_protocols_for_subscription(&u(who), &s("vps-x"))
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.0)
        .collect()
}

#[tokio::test]
async fn both_axes_at_once_exclude() {
    let dir = TempDir::new().unwrap();
    let inv = setup(&dir, &["vless+reality"]).await;
    add_grant(&inv, "alice").await;
    hide(&inv, "vless+reality", true).await;
    over(&inv, "alice", "vless+reality", true).await;
    assert!(visible(&inv, "alice").await.is_empty(), "deny-by-OR");
}
