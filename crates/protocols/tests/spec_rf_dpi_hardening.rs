#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use serde_json::json;
use vpnctl_core::{KernelId, Protocol, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::{DEFAULT_REALITY_FP, DEFAULT_REALITY_SNI, VlessReality};

const TEST_PRIVKEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const TEST_PUBKEY: &str = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE";
const TEST_SHORT_ID: &str = "0102030405060708";

fn fixture_server() -> Server {
    Server {
        id: ServerId("node-1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn fixture_user() -> User {
    User {
        id: UserId("alice".into()),
        uuid: "00000000-0000-0000-0000-000000000001".into(),
        tuic_password: Some("pw-alice".into()),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn secrets(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (String::from(*k), String::from(*v)))
        .collect()
}

fn vless_base_secrets() -> HashMap<String, String> {
    secrets(&[
        ("vless.private_key", TEST_PRIVKEY),
        ("vless.public_key", TEST_PUBKEY),
        ("vless.short_id", TEST_SHORT_ID),
    ])
}

#[test]
fn vless_reality_legacy_secrets_preserve_byte_identical_defaults() {
    let proto = VlessReality::new();
    let server = fixture_server();
    let user = fixture_user();
    let users = std::slice::from_ref(&user);
    let sec = vless_base_secrets();
    let ctx = RenderCtx::new(&server, &sec);

    let inbound = proto.server_inbound(&ctx, users).unwrap();
    assert_eq!(inbound["tls"]["server_name"], json!(DEFAULT_REALITY_SNI));
    assert_eq!(
        inbound["tls"]["reality"]["handshake"]["server"],
        json!(DEFAULT_REALITY_SNI)
    );
    assert_eq!(
        inbound["tls"]["reality"]["handshake"]["server_port"],
        json!(443)
    );

    let client = proto.client_config(&ctx, &user).unwrap();
    assert_eq!(
        client["tls"]["utls"]["fingerprint"],
        json!(DEFAULT_REALITY_FP)
    );

    let link = proto.share_link(&ctx, &user).unwrap();
    let expected_legacy_link = concat!(
        "vless://00000000-0000-0000-0000-000000000001@203.0.113.7:443",
        "?encryption=none&flow=xtls-rprx-vision&security=reality",
        "&sni=yahoo.com&fp=randomized",
        "&pbk=EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
        "&sid=0102030405060708&type=tcp&packetEncoding=xudp#alice",
    );
    assert_eq!(link, expected_legacy_link);

    let mut fallback_sec = vless_base_secrets();
    fallback_sec.insert(String::from("vless.fp"), String::from("Chrome"));
    fallback_sec.insert(
        String::from("vless.handshake_server"),
        String::from("bad host"),
    );
    fallback_sec.insert(String::from("vless.handshake_port"), String::from("0"));
    fallback_sec.insert(String::from("tls.server_name"), String::from("127.0.0.1"));
    let fallback_ctx = RenderCtx::new(&server, &fallback_sec);

    let fallback_inbound = proto.server_inbound(&fallback_ctx, users).unwrap();
    let fallback_client = proto.client_config(&fallback_ctx, &user).unwrap();
    assert_eq!(
        serde_json::to_string(&fallback_inbound).unwrap(),
        serde_json::to_string(&inbound).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&fallback_client).unwrap(),
        serde_json::to_string(&client).unwrap()
    );
    assert_eq!(
        proto.share_link(&fallback_ctx, &user).unwrap(),
        expected_legacy_link
    );
}
