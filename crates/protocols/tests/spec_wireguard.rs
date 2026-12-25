#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::{CLIENT_PRIVKEY_PLACEHOLDER, WireGuard};

const PUBKEY_A: &str = "qXFvJL5KLmM3Of9hVo5GmJ4n0LB9rWYfV4ZE1XGZJks=";
const PUBKEY_B: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAaaa=";
const SERVER_PRIV: &str = "AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLLMMMNNNn=";
const SERVER_PUB: &str = "ZZZAAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLLMMMm=";

fn srv() -> Server {
    Server {
        id: ServerId("wg-node-1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("amneziawg".into())],
        enabled_protocols: vec![ProtocolId("wireguard".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(name: &str, pubkey: Option<&str>) -> User {
    User {
        id: UserId(name.into()),
        uuid: format!("uuid-{name}"),
        tuic_password: None,
        wireguard_pubkey: pubkey.map(str::to_string),
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn user_with_keypair(name: &str, pubkey: &str, privkey: &str) -> User {
    User {
        id: UserId(name.into()),
        uuid: format!("uuid-{name}"),
        tuic_password: None,
        wireguard_pubkey: Some(pubkey.into()),
        wireguard_private: Some(privkey.into()),
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn server_secrets() -> HashMap<String, String> {
    let mut s = HashMap::new();
    s.insert("wireguard.server_private_key".into(), SERVER_PRIV.into());
    s.insert("wireguard.server_public_key".into(), SERVER_PUB.into());
    s
}

#[test]
fn wg_server_inbound_peer_allowed_ips_assigned_by_index() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let users = [user("alice", Some(PUBKEY_A)), user("bob", Some(PUBKEY_B))];
    let v = WireGuard::new().server_inbound(&ctx, &users).unwrap();
    let peers = v.get("peers").and_then(Value::as_array).unwrap();
    assert_eq!(
        peers[0].get("allowed_ips").and_then(Value::as_str),
        Some("10.66.0.2/32")
    );
    assert_eq!(
        peers[1].get("allowed_ips").and_then(Value::as_str),
        Some("10.66.0.3/32")
    );
}

const CLIENT_PRIV_FOR_TEST: &str = "BBBaaaCCCdddEEEfffGGGhhhIIIjjjKKKlllMMMnnno=";

#[test]
fn wg_client_conf_uses_server_generated_private_verbatim() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let u = user_with_keypair("alice", PUBKEY_A, CLIENT_PRIV_FOR_TEST);
    let link = WireGuard::new().share_link(&ctx, &u).unwrap();
    let b64 = link
        .strip_prefix("wireguard://?conf=")
        .and_then(|s| s.split('#').next())
        .expect("share_link must start with wireguard://?conf=");
    let bytes = URL_SAFE_NO_PAD.decode(b64).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains(CLIENT_PRIV_FOR_TEST),
        "conf must embed server-generated private verbatim: {text}"
    );
    assert!(
        !text.contains(CLIENT_PRIVKEY_PLACEHOLDER),
        "conf must NOT have the <PASTE> placeholder when private is set"
    );
}
