#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::{TurnRelay, turnrelay_applied_digest};

const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn server() -> Server {
    Server {
        id: ServerId("de".into()),
        address: "192.0.2.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("turnrelay".into())],
        enabled_protocols: vec![ProtocolId("turnrelay".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(disabled: bool) -> User {
    User {
        id: UserId("alice".into()),
        uuid: "11111111-1111-4111-8111-111111111111".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled,
    }
}

fn base_secrets() -> HashMap<String, String> {
    let mut secrets = HashMap::new();
    secrets.insert(
        "turnrelay.turn_server".into(),
        "turn.example.org:3478".into(),
    );
    secrets.insert("turnrelay.turn_username".into(), "turn-user".into());
    secrets.insert("turnrelay.turn_password".into(), "turn-pass".into());
    secrets.insert("turnrelay.password".into(), "exit-secret".into());
    secrets
}

fn deployed(server: &Server, secrets: &mut HashMap<String, String>) {
    let digest = turnrelay_applied_digest(&RenderCtx::new(server, secrets)).unwrap();
    secrets.insert("observed.turnrelay.applied".into(), digest);
    secrets.insert("observed.turnrelay.cert_sha256".into(), FINGERPRINT.into());
}

fn deployed_secrets() -> HashMap<String, String> {
    let mut secrets = base_secrets();
    let server = server();
    deployed(&server, &mut secrets);
    secrets
}

#[test]
fn client_config_is_unavailable_before_deploy_or_after_rotation() {
    let server = server();

    let mut undeployed = base_secrets();
    assert!(
        TurnRelay
            .client_config(&RenderCtx::new(&server, &undeployed), &user(false))
            .is_err()
    );

    undeployed = deployed_secrets();
    undeployed.remove("observed.turnrelay.cert_sha256");
    assert!(
        TurnRelay
            .client_config(&RenderCtx::new(&server, &undeployed), &user(false))
            .is_err()
    );

    let mut rotated = deployed_secrets();
    rotated.insert("turnrelay.password".into(), "rotated-exit".into());
    assert!(
        TurnRelay
            .client_config(&RenderCtx::new(&server, &rotated), &user(false))
            .is_err(),
        "a rotated exit password must invalidate the profile until redeploy"
    );

    let mut changed_turn = deployed_secrets();
    changed_turn.insert(
        "turnrelay.turn_server".into(),
        "other.example.org:3478".into(),
    );
    assert!(
        TurnRelay
            .client_config(&RenderCtx::new(&server, &changed_turn), &user(false))
            .is_err()
    );

    let mut disabled = deployed_secrets();
    disabled.insert("turnrelay.udp".into(), "false".into());
    assert!(
        TurnRelay
            .client_config(&RenderCtx::new(&server, &disabled), &user(false))
            .is_err()
    );
}

#[test]
fn disabled_users_are_rejected() {
    let server = server();
    let secrets = deployed_secrets();
    assert!(
        TurnRelay
            .client_config(&RenderCtx::new(&server, &secrets), &user(true))
            .is_err()
    );
    assert!(
        TurnRelay
            .share_link(&RenderCtx::new(&server, &secrets), &user(true))
            .is_err()
    );
}

#[test]
fn share_link_is_url_safe_json_and_byte_stable() {
    let server = server();
    let secrets = deployed_secrets();
    let first = TurnRelay
        .share_link(&RenderCtx::new(&server, &secrets), &user(false))
        .unwrap();
    let second = TurnRelay
        .share_link(&RenderCtx::new(&server, &secrets), &user(false))
        .unwrap();
    assert_eq!(first, second);
    let rest = first.strip_prefix("turnrelay://").unwrap();
    let (payload, fragment) = rest.split_once('#').unwrap();
    assert_eq!(fragment, "de%20TurnRelay%20~alice");
    let profile: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    assert_eq!(profile["id"], "turnrelay-de");
    assert_eq!(profile["server_fingerprint"], FINGERPRINT);
}
