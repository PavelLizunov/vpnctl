#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{common::open_inv, fixtures::audit_count};
use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};

const PAUSE: &str = "server.maintenance.pause";
const RESUME: &str = "server.maintenance.resume";
const OTHER_PIN: &str = "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";

fn node(name: &str, address: &str) -> Server {
    Server {
        id: ServerId(name.into()),
        address: address.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        hoster: "example".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn ids(servers: Vec<Server>) -> Vec<String> {
    let mut names: Vec<_> = servers.into_iter().map(|server| server.id.0).collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn pause_survives_restart_and_resume_keeps_the_original_access_hidden() {
    let dir = TempDir::new().unwrap();
    let inv = open_inv(&dir).await;
    let target = node("retired", "192.0.2.1");
    let peer = node("peer", "192.0.2.2");
    let protocol = ProtocolId("vless+reality".into());
    let user = User {
        id: UserId("subscriber".into()),
        uuid: "00000000-0000-4000-8000-000000000001".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_server(&target).await.unwrap();
    inv.add_server(&peer).await.unwrap();
    inv.add_user(&user).await.unwrap();
    inv.grant(&user.id, &target.id).await.unwrap();
    for server in [&target, &peer] {
        inv.set_server_protocol_hidden(&server.id, &protocol, true)
            .await
            .unwrap();
    }
    let both = ["peer", "retired"];
    assert!(inv.paused_server_ids().await.unwrap().is_empty());
    assert!(!inv.resume_needs_deploy(&target.id).await.unwrap());
    assert_eq!(ids(inv.list_scheduled_servers().await.unwrap()), both);
    assert_eq!(ids(inv.list_scheduled_fleet_servers().await.unwrap()), both);
    let revision = inv.deploy_input_revision(&target.id).await.unwrap();
    assert!(
        inv.set_maintenance_paused_as("operator", &target, None, true)
            .await
            .unwrap()
    );
    drop(inv);

    let inv = open_inv(&dir).await;
    assert!(inv.maintenance_paused(&target.id).await.unwrap());
    assert_eq!(
        inv.paused_server_ids().await.unwrap(),
        std::collections::HashSet::from([target.id.clone()])
    );
    assert!(
        !inv.set_maintenance_paused_as("operator", &target, None, true)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv, PAUSE).await, 1);
    assert_eq!(ids(inv.list_servers().await.unwrap()), both);
    assert_eq!(ids(inv.list_fleet_servers().await.unwrap()), both);
    assert_eq!(ids(inv.list_scheduled_servers().await.unwrap()), ["peer"]);
    assert_eq!(
        ids(inv.list_scheduled_fleet_servers().await.unwrap()),
        ["peer"]
    );
    assert_eq!(inv.count_grants().await.unwrap(), 1);
    assert_eq!(
        inv.deploy_input_revision(&target.id).await.unwrap(),
        revision
    );
    assert!(inv.resolve_jump_host(&target).await.is_err());
    assert!(
        inv.begin_deploy_revision("operator", &target.id)
            .await
            .is_err()
    );
    assert!(
        inv.set_server_protocol_hidden(&target.id, &protocol, false)
            .await
            .is_err()
    );
    assert!(
        inv.is_server_protocol_hidden(&target.id, &protocol)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv, RESUME).await, 0);

    assert!(
        inv.set_maintenance_paused_as("operator", &target, None, false)
            .await
            .unwrap()
    );
    assert!(inv.resume_needs_deploy(&target.id).await.unwrap());
    assert!(!inv.resume_needs_deploy(&peer.id).await.unwrap());
    assert!(
        !inv.set_maintenance_paused_as("operator", &target, None, false)
            .await
            .unwrap()
    );
    assert_eq!(audit_count(&inv, RESUME).await, 1);
    assert!(!inv.maintenance_paused(&target.id).await.unwrap());
    assert!(inv.paused_server_ids().await.unwrap().is_empty());
    assert!(inv.resolve_jump_host(&target).await.unwrap().is_none());
    assert!(inv.server_pending_deploy(&target.id).await.unwrap());
    assert!(
        inv.add_server_protocol(&target.id, &ProtocolId("hysteria2".into()))
            .await
            .is_err()
    );
    assert!(
        inv.set_server_protocol_hidden(&target.id, &protocol, false)
            .await
            .is_err()
    );
    assert_eq!(ids(inv.list_scheduled_servers().await.unwrap()), both);
    assert_eq!(ids(inv.list_scheduled_fleet_servers().await.unwrap()), both);
    assert!(
        inv.is_server_protocol_hidden(&target.id, &protocol)
            .await
            .unwrap()
    );
    assert_eq!(inv.count_grants().await.unwrap(), 1);
    assert_eq!(
        inv.deploy_input_revision(&target.id).await.unwrap(),
        revision
    );

    // A deploy that started before the last settings edit cannot unlock publication.
    assert_eq!(
        inv.begin_deploy_revision("operator", &target.id)
            .await
            .unwrap(),
        revision
    );
    inv.set_server_secret(&target.id, "vless.short_id", "12345678")
        .await
        .unwrap();
    let current = inv.deploy_input_revision(&target.id).await.unwrap();
    assert_ne!(current, revision);
    let payload = serde_json::json!({});
    assert!(
        !inv.audit_deploy_if_revision("operator", &target.id, &revision, &payload)
            .await
            .unwrap()
    );
    assert!(inv.resume_needs_deploy(&target.id).await.unwrap());
    assert!(
        inv.set_server_protocol_hidden(&target.id, &protocol, false)
            .await
            .is_err()
    );
    assert_eq!(
        inv.begin_deploy_revision("operator", &target.id)
            .await
            .unwrap(),
        current
    );
    assert!(
        inv.audit_deploy_if_revision("operator", &target.id, &current, &payload)
            .await
            .unwrap()
    );
    assert!(!inv.resume_needs_deploy(&target.id).await.unwrap());
    assert!(
        inv.is_server_protocol_hidden(&target.id, &protocol)
            .await
            .unwrap()
    );
    // A later edit invalidates the previous success until applied again.
    inv.set_server_secret(&target.id, "vless.short_id", "87654321")
        .await
        .unwrap();
    assert!(
        !inv.audit_deploy_if_revision("operator", &target.id, &current, &payload)
            .await
            .unwrap()
    );
    assert!(inv.resume_needs_deploy(&target.id).await.unwrap());
    assert!(
        inv.set_server_protocol_hidden(&target.id, &protocol, false)
            .await
            .is_err()
    );
    let latest = inv
        .begin_deploy_revision("operator", &target.id)
        .await
        .unwrap();
    assert!(
        inv.audit_deploy_if_revision("operator", &target.id, &latest, &payload)
            .await
            .unwrap()
    );
    assert!(!inv.resume_needs_deploy(&target.id).await.unwrap());

    // An interrupted rollout of B may have replaced A on the node. Restoring A in
    // inventory must not revive the earlier proof, even after a daemon restart.
    inv.set_server_secret(&target.id, "vless.short_id", "12345678")
        .await
        .unwrap();
    let interrupted = inv
        .begin_deploy_revision("operator", &target.id)
        .await
        .unwrap();
    assert_ne!(interrupted, latest);
    assert_eq!(
        interrupted,
        inv.deploy_input_revision(&target.id).await.unwrap()
    );
    inv.set_server_secret(&target.id, "vless.short_id", "87654321")
        .await
        .unwrap();
    drop(inv);
    let inv = open_inv(&dir).await;
    assert_eq!(inv.deploy_input_revision(&target.id).await.unwrap(), latest);
    let assert_blocked = async || {
        assert!(inv.resume_needs_deploy(&target.id).await.unwrap());
        assert!(
            inv.set_server_protocol_hidden(&target.id, &protocol, false)
                .await
                .is_err()
        );
    };
    assert_blocked().await;
    assert!(
        !inv.audit_deploy_if_revision("operator", &target.id, &interrupted, &payload)
            .await
            .unwrap()
    );
    assert_blocked().await;
    let restored = inv
        .begin_deploy_revision("operator", &target.id)
        .await
        .unwrap();
    assert_eq!(restored, latest);
    assert_blocked().await;
    assert!(
        inv.audit_deploy_if_revision("operator", &target.id, &restored, &payload)
            .await
            .unwrap()
    );
    assert!(!inv.resume_needs_deploy(&target.id).await.unwrap());
    assert!(
        inv.is_server_protocol_hidden(&target.id, &protocol)
            .await
            .unwrap()
    );
    inv.set_server_protocol_hidden(&target.id, &protocol, false)
        .await
        .unwrap();
    assert!(
        !inv.is_server_protocol_hidden(&target.id, &protocol)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_visible_protocol_or_a_dependent_ssh_route_blocks_pause_without_audit() {
    let dir = TempDir::new().unwrap();
    let inv = open_inv(&dir).await;
    let mut target = node("gateway", "192.0.2.1");
    let second = ProtocolId("hysteria2".into());
    target.enabled_protocols.push(second.clone());
    inv.add_server(&target).await.unwrap();
    inv.set_server_protocol_hidden(&target.id, &ProtocolId("vless+reality".into()), true)
        .await
        .unwrap();
    assert!(inv.maintenance_in_use(&target.id).await.unwrap());
    assert!(
        inv.set_maintenance_paused_as("operator", &target, None, true)
            .await
            .is_err()
    );

    inv.set_server_protocol_hidden(&target.id, &second, true)
        .await
        .unwrap();
    assert!(!inv.maintenance_in_use(&target.id).await.unwrap());
    let mut client = node("client", "192.0.2.2");
    client.jump_via = Some(target.id.clone());
    inv.add_server(&client).await.unwrap();
    assert!(inv.maintenance_in_use(&target.id).await.unwrap());
    assert!(
        inv.set_maintenance_paused_as("operator", &target, None, true)
            .await
            .is_err()
    );
    assert!(!inv.maintenance_paused(&target.id).await.unwrap());
    assert!(inv.resolve_jump_host(&client).await.unwrap().is_some());
    assert_eq!(audit_count(&inv, PAUSE).await, 0);

    let gateway = target;
    inv.set_server_protocol_hidden(&client.id, &ProtocolId("vless+reality".into()), true)
        .await
        .unwrap();
    assert!(
        inv.set_maintenance_paused_as("operator", &client, Some(&gateway), true)
            .await
            .unwrap()
    );
    for stale in [
        Server {
            address: "192.0.2.3".into(),
            ..gateway.clone()
        },
        Server {
            trusted_host_fingerprint: Some(OTHER_PIN.into()),
            ..gateway.clone()
        },
    ] {
        assert!(
            inv.set_maintenance_paused_as("operator", &client, Some(&stale), false)
                .await
                .is_err()
        );
        assert!(inv.maintenance_paused(&client.id).await.unwrap());
        assert_eq!(audit_count(&inv, RESUME).await, 0);
    }
    assert!(
        inv.set_maintenance_paused_as("operator", &client, Some(&gateway), false)
            .await
            .unwrap()
    );
    assert!(!inv.maintenance_paused(&client.id).await.unwrap());
    assert_eq!(audit_count(&inv, RESUME).await, 1);
    assert!(inv.server_pending_deploy(&client.id).await.unwrap());
}

#[tokio::test]
async fn neither_stale_ssh_identity_nor_generic_secret_writes_can_toggle_maintenance() {
    let dir = TempDir::new().unwrap();
    let inv = open_inv(&dir).await;
    let target = node("target", "192.0.2.1");
    let peer = node("peer", "192.0.2.2");
    inv.add_server(&target).await.unwrap();
    inv.add_server(&peer).await.unwrap();
    inv.set_server_protocol_hidden(&target.id, &ProtocolId("vless+reality".into()), true)
        .await
        .unwrap();
    let stale_routes = [
        Server {
            address: "192.0.2.3".into(),
            ..target.clone()
        },
        Server {
            ssh_port: 2222,
            ..target.clone()
        },
        Server {
            ssh_user: "other".into(),
            ..target.clone()
        },
        Server {
            trusted_host_fingerprint: Some(OTHER_PIN.into()),
            ..target.clone()
        },
        Server {
            jump_via: Some(peer.id),
            ..target.clone()
        },
    ];
    for (paused, event, value) in [(true, PAUSE, "1"), (false, RESUME, "0")] {
        for stale in &stale_routes {
            assert!(
                inv.set_maintenance_paused_as("operator", stale, None, paused)
                    .await
                    .is_err()
            );
        }
        assert!(
            inv.set_server_secret(&target.id, "ops.maintenance_paused", value)
                .await
                .is_err()
        );
        assert!(
            inv.set_server_secret(&target.id, "ops.maintenance_resumed", value)
                .await
                .is_err()
        );
        assert_eq!(inv.maintenance_paused(&target.id).await.unwrap(), !paused);
        assert_eq!(audit_count(&inv, event).await, 0);
        assert!(
            inv.set_maintenance_paused_as("operator", &target, None, paused)
                .await
                .unwrap()
        );
        assert_eq!(audit_count(&inv, event).await, 1);
    }
}
