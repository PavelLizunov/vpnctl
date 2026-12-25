use super::*;
use std::collections::HashMap;
use vpnctl_core::{Server, ServerId, UserId};

fn user(id: &str, prefix: u16) -> User {
    let mut key = [7; 32];
    key[..2].copy_from_slice(&prefix.to_be_bytes());
    User {
        id: UserId(id.into()),
        uuid: "test-uuid".into(),
        tuic_password: None,
        wireguard_pubkey: Some(STANDARD.encode(key)),
        wireguard_private: Some(STANDARD.encode([9; 32])),
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn server() -> Server {
    Server {
        id: ServerId("test".into()),
        address: "2001:db8::1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn secrets() -> HashMap<String, String> {
    let mut secrets = HashMap::new();
    for version in [V2, V3] {
        secrets.insert(version.private_key.into(), STANDARD.encode([3; 32]));
        secrets.insert(version.public_key.into(), STANDARD.encode([4; 32]));
        secrets.insert(version.profile_seed.into(), STANDARD.encode([5; 32]));
    }
    secrets.insert(HEADER_KEY.into(), STANDARD.encode([6; 32]));
    secrets
}

#[test]
fn invalid_and_ambiguous_peers_fail_closed() {
    let server = server();
    let secrets = secrets();
    let alice = user("alice", 42);
    let mut duplicate_key = alice.clone();
    duplicate_key.id = UserId("other".into());
    let mut colliding = user("other", 42);
    colliding.wireguard_pubkey = Some(STANDARD.encode({
        let mut key = [8; 32];
        key[..2].copy_from_slice(&42_u16.to_be_bytes());
        key
    }));
    for peers in [
        vec![],
        vec![user("bob", 22)],
        vec![alice.clone(), alice.clone()],
        vec![alice.clone(), duplicate_key],
        vec![alice.clone(), colliding],
    ] {
        let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
        assert!(client_endpoint(V2, &ctx, &alice).is_err());
        if peers.len() > 1 {
            assert!(server_endpoint(V2, &ctx, &peers).is_err());
        }
    }
    let mut disabled = alice.clone();
    disabled.disabled = true;
    disabled.wireguard_pubkey = None;
    let peers = [disabled.clone()];
    let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
    assert!(
        server_endpoint(V3, &ctx, &peers).unwrap()["peers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(client_endpoint(V3, &ctx, &disabled).is_err());
    let peers = [alice.clone()];
    let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
    let mut no_private = alice.clone();
    no_private.wireguard_private = None;
    assert!(client_endpoint(V3, &ctx, &no_private).is_err());
    let mut no_public = alice.clone();
    no_public.wireguard_pubkey = None;
    assert!(client_endpoint(V3, &ctx, &no_public).is_err());
    assert!(render_amnezia_conf(1, &ctx, &alice).is_err());
    assert!(
        AmneziaWg2::new()
            .share_link(&ctx, &alice)
            .unwrap_err()
            .to_string()
            .contains(".conf")
    );
    assert!(
        AmneziaWg3::new()
            .share_link(&ctx, &alice)
            .unwrap_err()
            .to_string()
            .contains(".conf")
    );
}

#[test]
fn awg2_share_link_renders_expected_uri() {
    let server = server();
    let secrets = secrets();
    let alice = user("alice", 256);
    let users = [alice.clone()];
    let ctx = RenderCtx::with_peers(&server, &secrets, &users);

    let link = awg2_share_link(&ctx, &alice).unwrap();
    assert!(link.starts_with("awg://"), "must use awg:// scheme: {link}");
    assert!(
        link.contains("@[2001:db8::1]:51821?"),
        "host and port: {link}"
    );
    assert!(
        link.contains("private_key="),
        "must contain private_key: {link}"
    );
    assert!(
        link.contains("address=10.72.1.2/32"),
        "address cidr: {link}"
    );
    assert!(link.contains("keepalive=25"), "keepalive: {link}");
    assert!(link.contains("jc=8"), "jc param: {link}");
    assert!(link.contains("jmin=37"), "jmin param: {link}");
    assert!(link.contains("jmax=101"), "jmax param: {link}");
    assert!(link.contains("s1=21"), "s1 param: {link}");
    assert!(link.contains("s2=21"), "s2 param: {link}");
    assert!(link.contains("s3=21"), "s3 param: {link}");
    assert!(link.contains("s4=21"), "s4 param: {link}");
    assert!(link.contains("h1=84215046-84215301"), "h1 param: {link}");
    assert!(
        link.contains("h2=1157956870-1157957125"),
        "h2 param: {link}"
    );
    assert!(
        link.contains("h3=2231698694-2231698949"),
        "h3 param: {link}"
    );
    assert!(
        link.contains("h4=3305440518-3305440773"),
        "h4 param: {link}"
    );
    assert!(link.ends_with("#alice"), "tag: {link}");

    let proto = AmneziaWg2::new();
    assert!(proto.share_link(&ctx, &alice).is_err());

    let proto3 = AmneziaWg3::new();
    assert!(proto3.share_link(&ctx, &alice).is_err());
}

#[test]
fn awg3_share_link_renders_expected_uri() {
    let server = server();
    let secrets = secrets();
    let alice = user("alice", 256);
    let users = [alice.clone()];
    let ctx = RenderCtx::with_peers(&server, &secrets, &users);

    let link = awg3_share_link(&ctx, &alice).unwrap();
    assert!(
        link.starts_with("awg3://"),
        "must use awg3:// scheme: {link}"
    );
    assert!(
        link.contains("@[2001:db8::1]:51822?"),
        "host and port for v3: {link}"
    );
    assert!(
        link.contains("private_key="),
        "must contain private_key: {link}"
    );
    assert!(
        link.contains("address=10.73.1.2/32"),
        "address cidr for v3 network 73: {link}"
    );
    assert!(link.contains("keepalive=25"), "keepalive: {link}");
    assert!(link.contains("jc=8"), "jc param: {link}");
    assert!(link.contains("jmin=37"), "jmin param: {link}");
    assert!(link.contains("jmax=101"), "jmax param: {link}");
    assert!(link.contains("s1=21"), "s1 param: {link}");
    assert!(link.contains("s2=21"), "s2 param: {link}");
    assert!(link.contains("s3=21"), "s3 param: {link}");
    assert!(link.contains("s4=21"), "s4 param: {link}");
    assert!(link.contains("h1="), "h1 param: {link}");
    assert!(link.contains("h2="), "h2 param: {link}");
    assert!(link.contains("h3="), "h3 param: {link}");
    assert!(link.contains("h4="), "h4 param: {link}");
    assert!(
        link.contains(&format!("header_protection_key={}", "06".repeat(32))),
        "must contain 64-character lowercase hex header_protection_key: {link}"
    );
    assert!(
        link.contains("content_padding_addition=0-32"),
        "must contain content_padding_addition: {link}"
    );
    assert!(
        link.contains("random_trailers=true"),
        "must contain random_trailers: {link}"
    );
    assert!(
        link.contains("disable_cookies=true"),
        "must contain disable_cookies: {link}"
    );
    assert!(link.ends_with("#alice"), "tag: {link}");
}
