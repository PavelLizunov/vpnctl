#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::TrustTunnel;

const ALICE_UUID: &str = "69fcc06e-70c5-4f78-9dec-38d5636b4115";

fn srv() -> Server {
    Server {
        id: ServerId("node-1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("trusttunnel".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(id: &str, uuid: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: uuid.into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn alice() -> User {
    user("alice", ALICE_UUID)
}

fn secrets(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

fn pin_hex() -> String {
    "cd".repeat(32)
}

fn managed(extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut out = secrets(extra);
    out.insert("observed.tls.cert_public_key_sha256".into(), pin_hex());
    out
}

fn link(server: &Server, settings: &HashMap<String, String>, user: &User) -> String {
    let ctx = RenderCtx::new(server, settings);
    TrustTunnel
        .share_link(&ctx, user)
        .expect("TrustTunnel share link must render")
}

#[test]
fn tt3_outbound_rejects_missing_or_malformed_managed_pin() {
    let server = srv();
    let user = alice();
    let pins: Vec<Option<String>> = vec![
        None,
        Some(String::new()),
        Some("zz".repeat(32)),
        Some("cd".repeat(31)),
        Some("cd".repeat(33)),
        Some("abc".into()),
    ];

    for pin in pins {
        let mut settings = HashMap::new();
        if let Some(pin) = &pin {
            settings.insert("observed.tls.cert_public_key_sha256".into(), pin.clone());
        }
        let ctx = RenderCtx::new(&server, &settings);
        assert!(
            TrustTunnel.client_config(&ctx, &user).is_err(),
            "managed outbound must reject pin {pin:?}"
        );
        assert!(
            TrustTunnel.share_link(&ctx, &user).is_err(),
            "managed share link must reject pin {pin:?}"
        );
    }
}

#[test]
fn tt4_share_link_default_managed_tls_is_exact() {
    let server = srv();
    let settings = managed(&[]);
    let link = link(&server, &settings, &alice());

    assert_eq!(
        link,
        format!(
            "trusttunnel://alice:{ALICE_UUID}@203.0.113.7:8444?sni=203.0.113.7&quic=0&udp=1&pk_sha256={}#alice",
            pin_hex()
        )
    );
}
