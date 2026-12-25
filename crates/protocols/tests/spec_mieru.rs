#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::Mieru;

const ALICE_UUID: &str = "69fcc06e-70c5-4f78-9dec-38d5636b4115";

fn srv() -> Server {
    Server {
        id: ServerId("node-1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("mieru".into())],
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

fn link(server: &Server, settings: &HashMap<String, String>, user: &User) -> String {
    let ctx = RenderCtx::new(server, settings);
    Mieru
        .share_link(&ctx, user)
        .expect("Mieru share link must render")
}

#[test]
fn mi4_share_link_default_is_exact() {
    let server = srv();
    let settings = HashMap::new();
    let link = link(&server, &settings, &alice());

    assert_eq!(
        link,
        format!(
            "mieru://alice:{ALICE_UUID}@203.0.113.7:8445?transport=tcp&multiplexing=middle&handshake=standard#alice"
        )
    );
}
