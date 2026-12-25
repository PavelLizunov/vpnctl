#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .expect("open")
}

fn user(id: &str, n: u32) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("00000000-0000-0000-0000-{n:012}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[tokio::test]
async fn server_deployed_after_user_mutation_is_not_pending() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("bob", 3)).await.unwrap();
    inv.audit("admin", "user.add", Some("bob"), None)
        .await
        .unwrap();
    inv.audit("admin", "server.deploy", Some("beta"), None)
        .await
        .unwrap();
    let got = inv
        .servers_pending_deploy_for_user(&UserId("bob".into()), &[ServerId("beta".into())])
        .await
        .unwrap();
    assert!(
        got.is_empty(),
        "deploy newer than user mutation → not pending; got: {got:?}"
    );
}

#[tokio::test]
async fn server_deployed_before_user_mutation_is_pending() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("carol", 4)).await.unwrap();
    inv.audit("admin", "server.deploy", Some("gamma"), None)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    inv.audit("admin", "user.add", Some("carol"), None)
        .await
        .unwrap();
    let got = inv
        .servers_pending_deploy_for_user(&UserId("carol".into()), &[ServerId("gamma".into())])
        .await
        .unwrap();
    assert_eq!(got.len(), 1, "user.add after deploy → pending");
    assert_eq!(got[0].0, "gamma");
}

#[tokio::test]
async fn failed_deploy_row_does_not_clear_user_side_pending() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_user(&user("frank", 7)).await.unwrap();
    inv.audit("admin", "user.grant", Some("frank"), None)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    inv.audit(
        "admin",
        "server.deploy.failed",
        Some("srv"),
        Some(&serde_json::json!({
            "ssh_errors": ["sing-box: apply_config failed: node unreachable"],
            "ssh_skip_reason": null,
        })),
    )
    .await
    .unwrap();
    let got = inv
        .servers_pending_deploy_for_user(&UserId("frank".into()), &[ServerId("srv".into())])
        .await
        .unwrap();
    assert_eq!(
        got.len(),
        1,
        "a FAILED deploy must not count as a baseline — server stays pending"
    );

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    inv.audit(
        "admin",
        "server.deploy",
        Some("srv"),
        Some(&serde_json::json!({
            "ssh_errors": [],
            "ssh_skip_reason": null,
        })),
    )
    .await
    .unwrap();
    let got = inv
        .servers_pending_deploy_for_user(&UserId("frank".into()), &[ServerId("srv".into())])
        .await
        .unwrap();
    assert!(got.is_empty(), "successful deploy clears pending");
}

// grant creation instant
// ordinary later deploy
// revoke
// regrant / later grant
// deploy after regrant
// later user mutation
// previous grant cycle
