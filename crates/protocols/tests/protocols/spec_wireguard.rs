#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::{CLIENT_PRIVKEY_PLACEHOLDER, WIREGUARD_PORT, WireGuard};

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

fn legacy_server() -> Server {
    Server {
        id: ServerId("vps1".into()),
        address: "198.51.100.42".into(),
        kernels: vec![KernelId("sing-box".into())],
        ..srv()
    }
}

fn legacy_secrets() -> HashMap<String, String> {
    HashMap::from([(
        "wireguard.server_public_key".into(),
        "Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=".into(),
    )])
}

fn legacy_user(name: &str) -> User {
    User {
        uuid: "11111111-1111-1111-1111-111111111111".into(),
        wireguard_private: Some("0000000000000000000000000000000000000000000=".into()),
        sub_token: Some("st".into()),
        ..user(name, Some(PUBKEY_A))
    }
}

#[test]
fn wg_metadata_constants_and_envelope() {
    assert_eq!(WireGuard::new().id(), ProtocolId("wireguard".into()));
    assert_eq!(WIREGUARD_PORT, 51820);
    assert!(CLIENT_PRIVKEY_PLACEHOLDER.contains("PASTE"));
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let v = WireGuard::new().server_inbound(&ctx, &[]).unwrap();
    let obj = v.as_object().expect("envelope must be a JSON object");
    for k in [
        "type",
        "tag",
        "listen_port",
        "private_key",
        "address_cidr",
        "peers",
    ] {
        assert!(obj.contains_key(k), "envelope missing key '{k}': {v}");
    }
}

#[test]
fn wg_server_inbound_default_listen_port_is_51820() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let v = WireGuard::new().server_inbound(&ctx, &[]).unwrap();
    assert_eq!(v.get("listen_port").and_then(Value::as_u64), Some(51820));
}

#[test]
fn wg_server_inbound_listen_port_overridden_by_secret() {
    let s = srv();
    let mut secrets = server_secrets();
    secrets.insert("wireguard.listen_port".into(), "12345".into());
    let ctx = RenderCtx::new(&s, &secrets);
    let v = WireGuard::new().server_inbound(&ctx, &[]).unwrap();
    assert_eq!(v.get("listen_port").and_then(Value::as_u64), Some(12345));
}

#[test]
fn wg_server_inbound_skips_users_without_pubkey() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let users = [
        user("alice", Some(PUBKEY_A)),
        user("nopubkey", None),
        user("bob", Some(PUBKEY_B)),
    ];
    let v = WireGuard::new().server_inbound(&ctx, &users).unwrap();
    let peers = v.get("peers").and_then(Value::as_array).unwrap();
    assert_eq!(peers.len(), 2);
    let names: Vec<&str> = peers
        .iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str))
        .collect();
    assert!(!names.contains(&"nopubkey"));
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

#[test]
fn wg_server_inbound_missing_private_key_returns_missing_secret_error() {
    let s = srv();
    let secrets = HashMap::new();
    let ctx = RenderCtx::new(&s, &secrets);
    let err = WireGuard::new().server_inbound(&ctx, &[]).unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("MissingSecret") && msg.contains("wireguard.server_private_key"),
        "expected MissingSecret(wireguard.server_private_key); got {msg}"
    );
}

#[test]
fn wg_server_inbound_invalid_pubkey_format_returns_render_error() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let users = [user("baduser", Some("not-base64-44-chars"))];
    let err = WireGuard::new().server_inbound(&ctx, &users).unwrap_err();
    let msg = format!("{err:?}");
    assert!(msg.contains("Render"), "expected Render error; got {msg}");
    assert!(
        msg.contains("baduser"),
        "msg should name the user; got {msg}"
    );
}

#[test]
fn wg_client_config_uses_placeholder_private_key_never_reads_inventory() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let v = WireGuard::new()
        .client_config(&ctx, &user("alice", Some(PUBKEY_A)))
        .unwrap();
    let priv_key = v
        .pointer("/interface/private_key")
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(priv_key, CLIENT_PRIVKEY_PLACEHOLDER);
}

#[test]
fn wg_client_config_amneziawg_block_present_when_all_obfs_secrets_set() {
    let s = srv();
    let mut secrets = server_secrets();
    for k in [
        "amneziawg.jc",
        "amneziawg.jmin",
        "amneziawg.jmax",
        "amneziawg.s1",
        "amneziawg.s2",
        "amneziawg.h1",
        "amneziawg.h2",
        "amneziawg.h3",
        "amneziawg.h4",
    ] {
        secrets.insert(k.into(), "42".into());
    }
    let ctx = RenderCtx::new(&s, &secrets);
    let v = WireGuard::new()
        .client_config(&ctx, &user("alice", Some(PUBKEY_A)))
        .unwrap();
    assert!(
        v.pointer("/interface/amneziawg").is_some(),
        "amneziawg block must appear when all 9 obfs secrets set; got {v}"
    );
}

#[test]
fn wg_client_config_amneziawg_partial_set_uses_the_server_defaults() {
    let s = srv();
    let mut secrets = server_secrets();
    for k in [
        "amneziawg.jc",
        "amneziawg.jmin",
        "amneziawg.jmax",
        "amneziawg.s1",
        "amneziawg.s2",
        "amneziawg.h1",
        "amneziawg.h2",
        "amneziawg.h3",
    ] {
        secrets.insert(k.into(), "42".into());
    }
    let ctx = RenderCtx::new(&s, &secrets);
    let v = WireGuard::new()
        .client_config(&ctx, &user("alice", Some(PUBKEY_A)))
        .unwrap();
    // The AWG server fills a missing key with its default (H4 = 4); the client
    // must carry the same value or the handshake never matches.
    assert_eq!(
        v.pointer("/interface/amneziawg/h4"),
        Some(&serde_json::json!("4")),
        "got {v}"
    );
    assert_eq!(
        v.pointer("/interface/amneziawg/h3"),
        Some(&serde_json::json!("42"))
    );
}

#[test]
fn wg_share_link_starts_with_wireguard_pseudo_uri() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let link = WireGuard::new()
        .share_link(&ctx, &user("alice", Some(PUBKEY_A)))
        .unwrap();
    assert!(
        link.starts_with("wireguard://?conf="),
        "share_link must start with wireguard://?conf=; got {link}"
    );
    assert!(link.contains("#alice"), "fragment carries user id");
}

#[test]
fn wg_share_link_base64_payload_decodes_to_valid_ini() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let link = WireGuard::new()
        .share_link(&ctx, &user("alice", Some(PUBKEY_A)))
        .unwrap();
    let after_conf = link
        .strip_prefix("wireguard://?conf=")
        .unwrap()
        .split('#')
        .next()
        .unwrap();
    let bytes = URL_SAFE_NO_PAD
        .decode(after_conf)
        .expect("conf decodes as base64url");
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.contains("[Interface]\n"),
        "decoded conf has [Interface]: {text}"
    );
    assert!(text.contains("[Peer]\n"), "decoded conf has [Peer]: {text}");
    assert!(
        text.contains(SERVER_PUB),
        "client conf must reference server's PUBLIC key"
    );
    assert!(text.contains(CLIENT_PRIVKEY_PLACEHOLDER));
    assert!(
        !text.contains(SERVER_PRIV),
        "server private key MUST NOT leak into client conf"
    );
}

#[test]
fn wg_share_link_user_without_pubkey_returns_render_error() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let err = WireGuard::new()
        .share_link(&ctx, &user("nopubkey", None))
        .unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("Render") && msg.contains("nopubkey"),
        "expected hard-error mentioning user; got {msg}"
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

#[test]
fn wg_client_config_outbound_uses_server_generated_private_verbatim() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let u = user_with_keypair("alice", PUBKEY_A, CLIENT_PRIV_FOR_TEST);
    let out = WireGuard::new().client_config(&ctx, &u).unwrap();
    let priv_field = out
        .pointer("/interface/private_key")
        .and_then(serde_json::Value::as_str)
        .expect("private_key must be a string");
    assert_eq!(
        priv_field, CLIENT_PRIV_FOR_TEST,
        "outbound must embed user.wireguard_private verbatim, not placeholder"
    );
}

#[test]
fn wg_client_conf_keeps_placeholder_when_private_is_none() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let u = user("paranoid", Some(PUBKEY_A));
    let link = WireGuard::new().share_link(&ctx, &u).unwrap();
    let b64 = link
        .strip_prefix("wireguard://?conf=")
        .and_then(|s| s.split('#').next())
        .unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(b64).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(
        text.contains(CLIENT_PRIVKEY_PLACEHOLDER),
        "without server-generated private, placeholder MUST remain"
    );
}

#[test]
fn wg_share_link_byte_stable_across_runs() {
    let s = srv();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&s, &secrets);
    let u = user("alice", Some(PUBKEY_A));
    let a = WireGuard::new().share_link(&ctx, &u).unwrap();
    let b = WireGuard::new().share_link(&ctx, &u).unwrap();
    assert_eq!(a, b, "share_link must be byte-stable across runs");
}

#[test]
fn wg_client_config_peer_derived_address_by_index() {
    for (server, secrets, users) in [
        (
            srv(),
            server_secrets(),
            [
                user("alice", Some(PUBKEY_A)),
                user("bob", Some(PUBKEY_B)),
                user("charlie", Some(PUBKEY_A)),
            ],
        ),
        // Peers with the same public key still have distinct IDs.
        (
            legacy_server(),
            legacy_secrets(),
            ["alex", "brian", "clara"].map(legacy_user),
        ),
    ] {
        let peers = users.clone();
        let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
        for (user, expected) in users
            .iter()
            .zip(["10.66.0.2/32", "10.66.0.3/32", "10.66.0.4/32"])
        {
            let cfg = WireGuard::new().client_config(&ctx, user).unwrap();
            assert_eq!(
                cfg.pointer("/interface/address_cidr")
                    .and_then(Value::as_str),
                Some(expected),
                "peer {}",
                user.id.0
            );
        }
    }
}

#[test]
fn wg_client_config_missing_user_from_peers_returns_render_error() {
    for (server, secrets, peer, stranger) in [
        (
            srv(),
            server_secrets(),
            user("alice", Some(PUBKEY_A)),
            user("stranger", Some(PUBKEY_B)),
        ),
        // A matching public key alone must not grant access.
        (
            legacy_server(),
            legacy_secrets(),
            legacy_user("alex"),
            legacy_user("stranger"),
        ),
    ] {
        let peers = [peer];
        let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
        let err = WireGuard::new().client_config(&ctx, &stranger).unwrap_err();
        assert!(
            matches!(err, vpnctl_core::CoreError::Render(_)),
            "expected CoreError::Render for missing user on {}, got {err:?}",
            server.id.0
        );
    }
}

#[test]
fn wg_client_config_overflow_past_254_peers_returns_render_error() {
    let s = srv();
    let secrets = server_secrets();
    let peers: Vec<User> = (0..254)
        .map(|i| user(&format!("u-{i:03}"), Some(PUBKEY_A)))
        .collect();
    let ctx = RenderCtx::with_peers(&s, &secrets, &peers);
    let last = peers.last().unwrap();
    let err = WireGuard::new().client_config(&ctx, last).unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("overflow"),
        "expected overflow error; got {msg}"
    );
}
