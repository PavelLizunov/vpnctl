#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{AuditEntry, SqliteInventory};

const OLD: &str = "11111111-aaaa-4111-8111-111111111111";
const NEW: &str = "22222222-bbbb-4222-8222-222222222222";

const OVERRIDE: &str = "44444444-dddd-4444-8444-444444444444";
const ACTOR: &str = "fixture-operator";

fn fingerprint(uuid: &str) -> String {
    format!("{:x}", Sha256::digest(uuid.to_ascii_lowercase()))
}

fn user(id: &str, uuid: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: uuid.into(),
        tuic_password: Some(format!("{id}-fixture-tuic")),
        wireguard_pubkey: Some(format!("{id}-fixture-wireguard-public")),
        wireguard_private: Some(format!("{id}-fixture-wireguard-private")),
        sub_token: Some(format!("{id}-fixture-subscription")),
        vpn_router_device_id: None,
        disabled: false,
    }
}

async fn add_server(inv: &SqliteInventory, id: &str) -> ServerId {
    let id = ServerId(id.into());
    inv.add_server(&Server {
        address: format!("{}.example.test", id.0),
        id: id.clone(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    id
}

async fn audit(inv: &SqliteInventory) -> Vec<AuditEntry> {
    inv.recent_audit(50).await.unwrap()
}

async fn raw_pool(path: &Path) -> sqlx::SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

#[tokio::test]
async fn rotation_preserves_credentials_and_updates_only_matching_grant_overrides() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&path).await.unwrap();
    let device_id = "0123456789abcdef0123456789abcdef";
    let alice = user("alice", OLD);
    inv.add_user(&alice).await.unwrap();
    inv.set_vpn_router_device_id(&alice.id, device_id)
        .await
        .unwrap();
    let before = inv.get_user(&alice.id).await.unwrap().unwrap();
    assert_eq!(before.tuic_password, alice.tuic_password);
    assert_eq!(before.wireguard_pubkey, alice.wireguard_pubkey);
    assert_eq!(before.wireguard_private, alice.wireguard_private);

    let inherited = add_server(&inv, "inherited").await;
    let matching = add_server(&inv, "matching").await;
    let distinct = add_server(&inv, "distinct").await;
    let unrelated = add_server(&inv, "unrelated").await;
    for server in [&inherited, &matching, &distinct] {
        inv.grant(&alice.id, server).await.unwrap();
    }
    inv.set_grant_client_uuid(&alice.id, &matching, OLD)
        .await
        .unwrap();
    inv.set_grant_client_uuid(&alice.id, &distinct, OVERRIDE)
        .await
        .unwrap();
    let prior_audit_count = audit(&inv).await.len();

    let old_fingerprint = fingerprint(OLD);
    let servers = inv
        .rotate_user_uuid(&alice.id, &old_fingerprint, NEW, ACTOR)
        .await
        .unwrap();
    assert_eq!(servers.len(), 3);
    for server in [&inherited, &matching, &distinct] {
        assert!(servers.contains(server));
    }
    assert!(!servers.contains(&unrelated));

    // The original subscription still resolves to the account and its new identity.
    let stored = inv
        .find_user_by_sub_token(before.sub_token.as_deref().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.id, before.id);
    assert_eq!(stored.uuid, NEW);
    assert_eq!(stored.sub_token, before.sub_token);
    assert_eq!(stored.vpn_router_device_id.as_deref(), Some(device_id));
    assert_eq!(stored.tuic_password, before.tuic_password);
    assert_eq!(stored.wireguard_pubkey, before.wireguard_pubkey);
    assert_eq!(stored.wireguard_private, before.wireguard_private);
    assert_eq!(stored.disabled, before.disabled);
    assert_eq!(inv.count_grants().await.unwrap(), 3);

    let pool = raw_pool(&path).await;
    for (server, stored_override, effective_uuid) in [
        (&inherited, None, NEW),
        (&matching, Some(NEW), NEW),
        (&distinct, Some(OVERRIDE), OVERRIDE),
    ] {
        let client_uuid: Option<String> = sqlx::query_scalar(
            "SELECT client_uuid FROM grants WHERE user_id = ? AND server_id = ?",
        )
        .bind(&alice.id.0)
        .bind(&server.0)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(client_uuid.as_deref(), stored_override);
        assert_eq!(
            inv.client_uuid_for(&alice.id, server)
                .await
                .unwrap()
                .as_deref(),
            Some(effective_uuid)
        );
    }
    assert!(inv.known_user_uuids().await.unwrap().contains(OLD));

    let entries = audit(&inv).await;
    assert_eq!(entries.len(), prior_audit_count + 1);
    let entry = &entries[0];
    assert_eq!(entry.action, "user.uuid.rotate");
    assert_eq!(entry.actor, ACTOR);
    assert_eq!(entry.target.as_deref(), Some("alice"));
    let payload = entry.payload.as_ref().unwrap();
    let counts = payload.as_object().unwrap();
    assert!(counts.values().all(|value| value.as_u64().is_some()));
    assert!(counts.values().any(|value| value.as_u64() == Some(3)));
    assert!(counts.values().any(|value| value.as_u64() == Some(1)));
    let serialized = payload.to_string();
    for value in [OLD, NEW, OVERRIDE, &old_fingerprint] {
        assert!(!serialized.contains(value));
    }

    let replay = inv
        .rotate_user_uuid(&alice.id, &old_fingerprint, NEW, ACTOR)
        .await
        .unwrap();
    assert_eq!(replay.len(), servers.len());
    assert!(servers.iter().all(|server| replay.contains(server)));
    assert_eq!(audit(&inv).await.len(), entries.len());
}
