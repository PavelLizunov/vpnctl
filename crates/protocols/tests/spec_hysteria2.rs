#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::Hysteria2;

fn srv() -> Server {
    Server {
        id: ServerId("node-1".to_string()),
        address: "203.0.113.7".to_string(),
        ssh_port: 22,
        ssh_user: "root".to_string(),
        kernels: vec![KernelId("sing-box".to_string())],
        enabled_protocols: vec![ProtocolId("hysteria2".to_string())],
        trusted_host_fingerprint: None,
        hoster: "generic".to_string(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(name: &str, pw: Option<&str>) -> User {
    User {
        id: UserId(name.to_string()),
        uuid: "00000000-0000-0000-0000-000000000001".to_string(),
        tuic_password: pw.map(str::to_string),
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

#[test]
fn pinned_hysteria2_native_config_is_stable_and_uri_is_unavailable() {
    let server = srv();
    let user = user("alice", Some("pw1"));
    let protocol = Hysteria2::new();
    for obfs in [false, true] {
        let mut secrets = HashMap::new();
        if obfs {
            secrets.insert("hysteria2.obfs.password".into(), "obfs-pass".into());
        }
        let ctx = ctx_with(&server, &secrets);
        let mut expected = protocol.client_config(&ctx, &user).unwrap();
        assert_eq!(expected["tls"]["insecure"], false);
        assert!(
            expected["tls"]
                .get("certificate_public_key_sha256")
                .is_none()
        );
        let inbound = serde_json::to_vec(&protocol.server_inbound(&ctx, &[]).unwrap()).unwrap();
        secrets.insert("tls.cert_sha256".into(), "ab".repeat(32));
        secrets.insert(
            "observed.tls.cert_public_key_sha256".into(),
            "cd".repeat(32),
        );
        let ctx = ctx_with(&server, &secrets);
        assert!(matches!(
            protocol.share_link(&ctx, &user),
            Err(vpnctl_core::CoreError::ShareLinkUnavailable(_))
        ));
        expected["tls"]["certificate_public_key_sha256"] = json!([STANDARD.encode([0xcd; 32])]);
        assert_eq!(
            serde_json::to_vec(&protocol.client_config(&ctx, &user).unwrap()).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&protocol.server_inbound(&ctx, &[]).unwrap()).unwrap(),
            inbound
        );
    }
}

#[test]
fn h3_client_config_requires_tls_verification_and_h3_alpn() {
    let s = srv();
    let secrets = HashMap::new();
    let ctx = ctx_with(&s, &secrets);
    let u = user("alice", Some("pw"));
    let v = Hysteria2::new().client_config(&ctx, &u).unwrap();
    assert_eq!(
        v.pointer("/tls/insecure").and_then(Value::as_bool),
        Some(false),
    );
    let alpn = v
        .pointer("/tls/alpn")
        .and_then(Value::as_array)
        .expect("tls.alpn must be an array");
    assert!(
        alpn.iter().any(|x| x.as_str() == Some("h3")),
        "client tls.alpn must contain \"h3\"; got {alpn:?}"
    );
}
