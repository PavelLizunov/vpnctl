#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn fake_token(name: &str) -> String {
    format!("subtoken-{name}-deadbeef")
}

async fn open_test_inv() -> crate::SqliteInventory {
    let dir = tempfile::tempdir().unwrap();
    std::mem::forget(dir);
    let db = std::env::temp_dir().join(format!(
        "vpnctl-migrate-test-{}.db",
        vpnctl_crypto::gen_password(8).unwrap_or_else(|_| "fallback".into())
    ));
    crate::SqliteInventory::open(&db).await.unwrap()
}

fn plan_with_one_user(server_id: &str, user_name: &str, user_uuid: &str) -> MigrationPlan {
    let inv = BashInventoryEnv {
        server_ip: "203.0.113.1".into(),
        ssh_port: 22,
        reality_public: "PUB".into(),
        short_id: "SID".into(),
        users: vec![user_name.into()],
    };
    let data = BashSingboxData {
        vless_users: vec![BashVlessUser {
            name: user_name.into(),
            uuid: user_uuid.into(),
            flow: None,
        }],
        tuic_users: vec![],
        reality_private: Some("priv".into()),
    };
    build_migration_plan(Some(server_id.into()), &inv, &data, |n| format!("tok-{n}")).unwrap()
}

#[tokio::test]
async fn apply_with_overwrite_preserves_user_grants_on_other_servers() {
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
    let inv = open_test_inv().await;
    inv.add_server(&Server {
        id: ServerId("existing-other".into()),
        address: "198.51.100.99".into(),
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
    inv.add_user(&User {
        id: UserId("alice".into()),
        uuid: "OLD-uuid".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: Some("stale".into()),
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .unwrap();
    inv.grant(&UserId("alice".into()), &ServerId("existing-other".into()))
        .await
        .unwrap();

    let plan = plan_with_one_user("srv-bash", "alice", "00000000-0000-0000-0000-000000000002");
    let outcome = apply_migration_plan(&inv, &plan, true).await.unwrap();
    assert_eq!(outcome.grants_made, 1);

    let servers = inv.servers_for_user(&UserId("alice".into())).await.unwrap();
    let ids: std::collections::HashSet<String> = servers.iter().map(|s| s.id.0.clone()).collect();
    assert!(
        ids.contains("existing-other"),
        "alice's grant on existing-other MUST survive overwrite — got: {ids:?}"
    );
    assert!(
        ids.contains("srv-bash"),
        "alice should ALSO be granted on the newly-migrated bash server"
    );
    assert_eq!(
        outcome.other_server_grants_preserved,
        vec!["alice|existing-other".to_string()],
        "outcome must report the preserved grant for audit visibility"
    );
}

#[test]
fn build_plan_real_fixture_end_to_end() {
    let inv = parse_bash_inventory_env(include_str!(
        "../../tests/fixtures/bash_migration/198.51.100.93.env"
    ))
    .unwrap();
    let data = parse_bash_singbox(
        include_str!("../../tests/fixtures/bash_migration/config.json"),
        include_str!("../../tests/fixtures/bash_migration/keys.env"),
    )
    .unwrap();
    let plan = build_migration_plan(Some("vps-is-01".into()), &inv, &data, fake_token).unwrap();
    assert_eq!(plan.server.id.0, "vps-is-01");
    assert_eq!(plan.users_to_import.len(), 23);
    assert_eq!(plan.skipped.len(), 9);
    assert!(
        plan.users_to_import
            .iter()
            .all(|u| u.tuic_password.is_none())
    );
    let pids: Vec<&str> = plan
        .server
        .enabled_protocols
        .iter()
        .map(|p| p.0.as_str())
        .collect();
    assert_eq!(pids, vec!["vless+reality"]);
    assert!(plan.server_secrets.contains_key("vless.public_key"));
    assert!(plan.server_secrets.contains_key("vless.short_id"));
    assert!(plan.server_secrets.contains_key("vless.private_key"));
    assert_eq!(plan.grants.len(), 23);
}

#[tokio::test]
async fn overwrite_uuid_conflict_preserves_user_and_grants_atomically() {
    use vpnctl_core::UserId;
    let inv = open_test_inv().await;
    let alice_uuid = "00000000-0000-0000-0000-000000000001";
    let bob_uuid = "00000000-0000-0000-0000-000000000002";
    let bob_pinned_uuid = "00000000-0000-0000-0000-000000000003";
    let original = plan_with_one_user("srv-a", "alice", alice_uuid);
    apply_migration_plan(&inv, &original, false).await.unwrap();
    let bob = plan_with_one_user("srv-a", "bob", bob_uuid);
    apply_migration_plan(&inv, &bob, false).await.unwrap();
    inv.set_grant_client_uuid(&bob.users_to_import[0].id, &bob.server.id, bob_pinned_uuid)
        .await
        .unwrap();
    let before: Vec<(String, Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT server_id, client_uuid, created_at, granted_at FROM grants WHERE user_id = 'alice'",
    )
    .fetch_all(&inv.pool)
    .await
    .unwrap();
    let audit_before = inv.recent_audit(100).await.unwrap().len();
    let mut conflicting = original.clone();
    conflicting.users_to_import[0].uuid = bob_pinned_uuid.into();
    conflicting.users_to_import[0].tuic_password = Some("fixture-tuic".into());
    let error = apply_migration_plan(&inv, &conflicting, true)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        crate::SqliteInventoryError::AlreadyExists(_)
    ));
    let alice = inv
        .get_user(&UserId("alice".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice.uuid, alice_uuid);
    assert_eq!(alice.tuic_password, None);
    assert_eq!(alice.sub_token, original.users_to_import[0].sub_token);
    let after: Vec<(String, Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT server_id, client_uuid, created_at, granted_at FROM grants WHERE user_id = 'alice'",
    )
    .fetch_all(&inv.pool)
    .await
    .unwrap();
    assert_eq!(before, after);
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_before);
}
