#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::{ANYTLS_PORT, AnyTls};

fn srv() -> Server {
    Server {
        id: ServerId("node-1".to_string()),
        address: "203.0.113.7".to_string(),
        ssh_port: 22,
        ssh_user: "root".to_string(),
        kernels: vec![KernelId("sing-box".to_string())],
        enabled_protocols: vec![ProtocolId("anytls".to_string())],
        trusted_host_fingerprint: None,
        hoster: "generic".to_string(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(name: &str, pw: Option<&str>) -> User {
    User {
        id: UserId(name.to_string()),
        uuid: "uuid-1".to_string(),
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
fn a4_share_link_scheme_host_port_query_and_fragment() {
    let s = srv();
    let secrets = HashMap::new();
    let ctx = ctx_with(&s, &secrets);
    let u = user("alice", Some("pw"));
    let link = AnyTls::new().share_link(&ctx, &u).unwrap();
    assert!(link.starts_with("anytls://"), "got link: {link}");
    assert!(
        link.contains(&format!("@{}:{}", s.address, ANYTLS_PORT)),
        "host:port must be @203.0.113.7:8843; got {link}"
    );
    assert!(
        link.contains(&format!("sni={}", s.address)),
        "share link must carry sni=<address>; got {link}",
    );
    assert!(
        link.contains("insecure=1"),
        "share link must carry insecure=1; got {link}",
    );
    let frag_idx = link.find('#').expect("share link must have '#' fragment");
    let fragment = &link[frag_idx + 1..];
    assert_eq!(fragment, "alice", "fragment must be user.id; got {link}");
}
