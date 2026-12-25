#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::VlessXhttp;

const PRIVATE_KEY: &str = "priv-key-abc123";
const PUBLIC_KEY: &str = "pub-key-xyz789";
const SHORT_ID: &str = "deadbeef";
const PATH_SECRET: &str = "Zq9_path-OK";

fn srv() -> Server {
    Server {
        id: ServerId("xhttp-node-1".into()),
        address: "203.0.113.42".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("xray".into())],
        enabled_protocols: vec![ProtocolId("vless+xhttp".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(name: &str) -> User {
    User {
        id: UserId(name.into()),
        uuid: format!("uuid-{name}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn secrets() -> HashMap<String, String> {
    let mut s = HashMap::new();
    s.insert("vless.private_key".into(), PRIVATE_KEY.into());
    s.insert("vless.public_key".into(), PUBLIC_KEY.into());
    s.insert("vless.short_id".into(), SHORT_ID.into());
    s.insert("vlessxhttp.path".into(), PATH_SECRET.into());
    s
}

#[test]
fn share_link_happy_path_byte_exact() {
    let s = srv();
    let sec = secrets();
    let ctx = RenderCtx::new(&s, &sec);
    let link = VlessXhttp::new().share_link(&ctx, &user("alice")).unwrap();
    let expected = format!(
        "vless://uuid-alice@203.0.113.42:9443?encryption=none&security=reality&sni=yahoo.com\
         &fp=randomized&pbk={PUBLIC_KEY}&sid={SHORT_ID}&type=xhttp&path=%2F{PATH_SECRET}%2F&mode=auto#alice"
    );
    assert_eq!(link, expected);
}
