#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::Shadowsocks2022;

fn srv() -> Server {
    Server {
        id: ServerId("node-1".to_string()),
        address: "203.0.113.7".to_string(),
        ssh_port: 22,
        ssh_user: "root".to_string(),
        kernels: vec![KernelId("sing-box".to_string())],
        enabled_protocols: vec![ProtocolId("shadowsocks-2022".to_string())],
        trusted_host_fingerprint: None,
        hoster: "generic".to_string(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(name: &str) -> User {
    User {
        id: UserId(name.to_string()),
        uuid: "00000000-0000-0000-0000-000000000001".to_string(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn ctx_with<'a>(server: &'a Server, secrets: &'a HashMap<String, String>) -> RenderCtx<'a> {
    RenderCtx::new(server, secrets)
}

const PSK: &str = "AAECAwQFBgcICQoLDA0ODw==";

fn secrets_with_psk() -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert("ss2022.psk".to_string(), PSK.to_string());
    m
}

#[test]
fn ss_wrong_length_or_invalid_base64_is_rejected_by_every_renderer() {
    let server = srv();
    let protocol = Shadowsocks2022::new();
    for (method, required, wrong) in [
        ("2022-blake3-aes-128-gcm", 16, 32),
        ("2022-blake3-aes-256-gcm", 32, 16),
        ("2022-blake3-chacha20-poly1305", 32, 16),
    ] {
        for psk in [B64.encode(vec![0_u8; wrong]), "invalid!".into()] {
            let secrets = HashMap::from([
                ("ss2022.method".into(), method.into()),
                ("ss2022.psk".into(), psk),
            ]);
            let ctx = ctx_with(&server, &secrets);
            let errors = [
                protocol.server_inbound(&ctx, &[]).unwrap_err(),
                protocol.client_config(&ctx, &user("alice")).unwrap_err(),
                protocol.share_link(&ctx, &user("alice")).unwrap_err(),
            ];
            for error in errors {
                let message = error.to_string();
                assert!(message.contains("ss2022.psk"));
                assert!(message.contains(&format!("{required} bytes")));
                assert!(message.contains(method));
                assert!(!message.contains("invalid!"));
            }
        }
    }
}

#[test]
fn ss_aes128_share_link_and_config_bytes_are_unchanged() {
    let server = srv();
    let secrets = secrets_with_psk();
    let ctx = ctx_with(&server, &secrets);
    let protocol = Shadowsocks2022::new();
    assert_eq!(
        protocol
            .share_link(&ctx, &user("alice"))
            .unwrap()
            .as_bytes(),
        b"ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==@203.0.113.7:8388/#alice"
    );
    assert_eq!(
        serde_json::to_vec(&protocol.client_config(&ctx, &user("alice")).unwrap()).unwrap(),
        br#"{"method":"2022-blake3-aes-128-gcm","password":"AAECAwQFBgcICQoLDA0ODw==","server":"203.0.113.7","server_port":8388,"tag":"ss22-out","type":"shadowsocks"}"#
    );
}

#[test]
fn ss_multi_user_known_answers_pin_share_link_client_and_inbound_bytes() {
    let server = srv();
    let protocol = Shadowsocks2022::new();
    // Independently computed HMAC-SHA256 vectors, keyed by bytes 0..16 / 0..32.
    for (method, psk, derived, encoded) in [
        (
            "2022-blake3-aes-128-gcm",
            PSK,
            "Gjw/MOzkwdF8pDO05jE0+g==",
            "AAECAwQFBgcICQoLDA0ODw==%3AGjw%2FMOzkwdF8pDO05jE0+g==",
        ),
        (
            "2022-blake3-aes-256-gcm",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            "5/cezLXFua1GXJudyg+41zRhwZdoxhC2t+Wznim8mbo=",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=%3A5%2FcezLXFua1GXJudyg+41zRhwZdoxhC2t+Wznim8mbo=",
        ),
    ] {
        let secrets = HashMap::from([
            ("ss2022.psk".into(), psk.into()),
            ("ss2022.method".into(), method.into()),
            ("ss2022.mode".into(), "multi-user".into()),
        ]);
        let ctx = ctx_with(&server, &secrets);
        assert_eq!(
            protocol
                .share_link(&ctx, &user("alice"))
                .unwrap()
                .as_bytes(),
            format!("ss://{method}:{encoded}@203.0.113.7:8388/#alice").as_bytes()
        );
        assert_eq!(
            serde_json::to_vec(&protocol.client_config(&ctx, &user("alice")).unwrap()).unwrap(),
            format!(r#"{{"method":"{method}","password":"{psk}:{derived}","server":"203.0.113.7","server_port":8388,"tag":"ss22-out","type":"shadowsocks"}}"#).as_bytes()
        );
        assert_eq!(
            serde_json::to_vec(&protocol.server_inbound(&ctx, &[user("alice")]).unwrap()).unwrap(),
            format!(r#"{{"listen":"::","listen_port":8388,"method":"{method}","password":"{psk}","tag":"ss22-in","type":"shadowsocks","users":[{{"name":"alice","password":"{derived}"}}]}}"#).as_bytes()
        );
    }
}

#[test]
fn ss_multi_user_removal_and_uuid_rotation_change_only_that_users_key() {
    let server = srv();
    let mut secrets = secrets_with_psk();
    secrets.insert("ss2022.mode".into(), "multi-user".into());
    let without_placeholder = secrets.clone();
    secrets.insert(
        "ss2022.no_users_psk".into(),
        "BAUGBwgJCgsMDQ4PEBESEw==".into(),
    );
    let ctx = ctx_with(&server, &secrets);
    let protocol = Shadowsocks2022::new();
    assert!(
        protocol
            .server_inbound(&ctx_with(&server, &without_placeholder), &[])
            .is_err(),
        "an empty multi-user inbound needs the independent placeholder secret"
    );
    assert!(
        protocol
            .server_secret_specs_for(&without_placeholder)
            .unwrap()
            .iter()
            .any(|spec| matches!(
                spec,
                vpnctl_core::ServerSecretSpec::Base64Key {
                    key: "ss2022.no_users_psk",
                    key_bytes: 16
                }
            ))
    );
    let alice = user("alice");
    let mut bob = user("bob");
    bob.uuid = "ffffffff-ffff-ffff-ffff-ffffffffffff".into();
    let inbound = protocol
        .server_inbound(&ctx, &[alice.clone(), bob.clone()])
        .unwrap();
    assert_eq!(
        inbound["users"],
        serde_json::json!([
            {"name": "alice", "password": "Gjw/MOzkwdF8pDO05jE0+g=="},
            {"name": "bob", "password": "D3EvTuq9vyRr5kw11skwxA=="},
        ])
    );
    let remaining = protocol
        .server_inbound(&ctx, std::slice::from_ref(&bob))
        .unwrap();
    assert_eq!(remaining["users"], serde_json::json!([inbound["users"][1]]));
    assert_eq!(remaining["password"], PSK);
    // An empty list would make sing-box accept the bare server PSK again.
    let empty = protocol.server_inbound(&ctx, &[]).unwrap();
    assert_eq!(
        empty["users"],
        serde_json::json!([{"name": "vpnctl-no-users", "password": "BAUGBwgJCgsMDQ4PEBESEw=="}])
    );
    let mut rotated = alice.clone();
    rotated.uuid.clone_from(&bob.uuid);
    assert_eq!(
        protocol.client_config(&ctx, &rotated).unwrap()["password"],
        "AAECAwQFBgcICQoLDA0ODw==:D3EvTuq9vyRr5kw11skwxA=="
    );
    assert_ne!(
        protocol.share_link(&ctx, &alice).unwrap(),
        protocol.share_link(&ctx, &rotated).unwrap()
    );
    let renamed = User {
        id: UserId("renamed".into()),
        ..alice
    };
    assert_eq!(
        protocol.client_config(&ctx, &renamed).unwrap()["password"],
        "AAECAwQFBgcICQoLDA0ODw==:Gjw/MOzkwdF8pDO05jE0+g=="
    );
}
