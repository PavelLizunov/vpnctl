#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::VlessWs;

const DOMAIN: &str = "edge.example.com";
const PATH_SECRET: &str = "Ab3xKp";

fn srv() -> Server {
    Server {
        id: ServerId("ws-node-1".into()),
        address: "203.0.113.9".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless-ws".into())],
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
    s.insert("vlessws.domain".into(), DOMAIN.into());
    s.insert("vlessws.path".into(), PATH_SECRET.into());
    s
}

#[test]
fn share_link_is_byte_exact() {
    let s = srv();
    let sec = secrets();
    let ctx = RenderCtx::new(&s, &sec);
    let link = VlessWs::new().share_link(&ctx, &user("alice")).unwrap();
    let expected = format!(
        "vless://uuid-alice@{DOMAIN}:8443?encryption=none&type=ws&security=tls\
         &sni={DOMAIN}&host={DOMAIN}&path=%2F{PATH_SECRET}&fp=chrome#alice"
    );
    assert_eq!(link, expected);
}
