#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId};
use vpnctl_inventory::{ProviderVpsOrder, SqliteInventory};

const APPROVED: &str = r#"{"version":1,"phase":"approved"}"#;
const SUBMITTING: &str = r#"{"version":1,"phase":"submitting","attempt":"test-vps-a"}"#;

const BOUND: &str = r#"{"version":1,"phase":"bootstrapping","attempt":"test-vps-a"}"#;
const COMPLETE: &str = r#"{"version":1,"phase":"complete","attempt":"test-vps-a"}"#;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap()
}

fn order(nonce: u32, provider: &str, account: &str) -> ProviderVpsOrder {
    ProviderVpsOrder {
        id: format!("00000000-0000-4000-8000-{nonce:012}"),
        provider: provider.into(),
        account: account.into(),
        data: APPROVED.into(),
        active: true,
        server_id: None,
        provider_vps_id: None,
    }
}

async fn add_server(inv: &SqliteInventory, id: &str) -> ServerId {
    let server = Server {
        id: ServerId(id.into()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    server.id
}

async fn audit_count(inv: &SqliteInventory) -> usize {
    inv.recent_audit_paginated(100, 0, None, None, None, None)
        .await
        .unwrap()
        .len()
}

async fn assert_saved(inv: &SqliteInventory, expected: &ProviderVpsOrder) {
    let actual = inv.provider_vps_order(&expected.id).await.unwrap().unwrap();
    assert_eq!(actual.id, expected.id);
    assert_eq!(actual.provider, expected.provider);
    assert_eq!(actual.account, expected.account);
    assert_eq!(actual.data, expected.data);
    assert_eq!(actual.active, expected.active);
    assert_eq!(actual.server_id, expected.server_id);
    assert_eq!(actual.provider_vps_id, expected.provider_vps_id);
}

#[tokio::test]
async fn repeated_nonce_reuses_the_saved_approval() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let approved = order(1, "clouding", "1001");
    let before = audit_count(&inv).await;

    assert!(
        inv.provider_vps_order(&approved.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(inv.save_provider_vps_order(&approved, None).await.unwrap());
    assert!(inv.save_provider_vps_order(&approved, None).await.unwrap());

    let mut conflicting = order(1, "clouding", "1001");
    conflicting.data = SUBMITTING.into();
    assert!(
        !inv.save_provider_vps_order(&conflicting, None)
            .await
            .unwrap()
    );
    assert_saved(&inv, &approved).await;
    assert_eq!(inv.active_provider_vps_orders().await.unwrap().len(), 1);
    assert_eq!(audit_count(&inv).await, before + 1);
}

#[tokio::test]
async fn simultaneous_approvals_only_conflict_within_the_same_provider_account() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let other_connection = open(&dir).await;
    let first = order(1, "serverspace", "1001");
    let competing = order(2, "serverspace", "1001");
    let other_account = order(3, "serverspace", "1002");
    let other_provider = order(4, "clouding", "1001");

    let (first_result, competing_result, other_account_result, other_provider_result) = tokio::join!(
        inv.save_provider_vps_order(&first, None),
        other_connection.save_provider_vps_order(&competing, None),
        inv.save_provider_vps_order(&other_account, None),
        other_connection.save_provider_vps_order(&other_provider, None),
    );

    let first_won = first_result.unwrap();
    assert_ne!(first_won, competing_result.unwrap());
    assert!(other_account_result.unwrap());
    assert!(other_provider_result.unwrap());
    let (winner, loser) = if first_won {
        (&first, &competing)
    } else {
        (&competing, &first)
    };
    assert!(inv.provider_vps_order(&loser.id).await.unwrap().is_none());
    let active = inv.active_provider_vps_orders().await.unwrap();
    let mut active_ids: Vec<_> = active.iter().map(|order| order.id.as_str()).collect();
    active_ids.sort_unstable();
    assert_eq!(
        active_ids,
        [
            winner.id.as_str(),
            other_account.id.as_str(),
            other_provider.id.as_str()
        ]
    );
}

#[tokio::test]
async fn a_terminal_paid_order_cannot_be_reopened_with_its_nonce() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let mut completed = order(1, "clouding", "1001");
    assert!(inv.save_provider_vps_order(&completed, None).await.unwrap());
    completed.server_id = Some(add_server(&inv, "first-node").await);
    completed.provider_vps_id = Some("test-vps-001".into());
    completed.data = COMPLETE.into();
    completed.active = false;
    assert!(
        inv.save_provider_vps_order(&completed, Some(APPROVED))
            .await
            .unwrap()
    );
    assert!(inv.active_provider_vps_orders().await.unwrap().is_empty());
    let before = audit_count(&inv).await;

    let reopened = ProviderVpsOrder {
        id: completed.id.clone(),
        provider: completed.provider.clone(),
        account: completed.account.clone(),
        data: SUBMITTING.into(),
        active: true,
        server_id: completed.server_id.clone(),
        provider_vps_id: completed.provider_vps_id.clone(),
    };
    assert!(
        !inv.save_provider_vps_order(&reopened, Some(COMPLETE))
            .await
            .unwrap()
    );
    assert_saved(&inv, &completed).await;
    assert_eq!(audit_count(&inv).await, before);
    assert!(inv.active_provider_vps_orders().await.unwrap().is_empty());

    let fresh = order(2, "clouding", "1001");
    assert!(inv.save_provider_vps_order(&fresh, None).await.unwrap());
    assert_saved(&inv, &fresh).await;
}

#[tokio::test]
async fn already_bound_resource_is_rejected_without_changing_either_order() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let mut first = order(1, "serverspace", "1001");
    assert!(inv.save_provider_vps_order(&first, None).await.unwrap());
    first.active = false;
    first.data = COMPLETE.into();
    first.server_id = Some(add_server(&inv, "first-node").await);
    first.provider_vps_id = Some("test-vps-001".into());
    assert!(
        inv.save_provider_vps_order(&first, Some(APPROVED))
            .await
            .unwrap()
    );

    let second = order(2, "serverspace", "1001");
    assert!(inv.save_provider_vps_order(&second, None).await.unwrap());
    let mut duplicate = order(2, "serverspace", "1001");
    duplicate.data = BOUND.into();
    duplicate.server_id = Some(add_server(&inv, "second-node").await);
    duplicate.provider_vps_id = first.provider_vps_id.clone();
    let before = audit_count(&inv).await;

    assert!(
        !inv.save_provider_vps_order(&duplicate, Some(APPROVED))
            .await
            .unwrap()
    );
    assert_saved(&inv, &first).await;
    assert_saved(&inv, &second).await;
    assert_eq!(audit_count(&inv).await, before);
}
