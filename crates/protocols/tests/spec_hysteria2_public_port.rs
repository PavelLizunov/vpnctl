#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use serde_json::json;
use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::Hysteria2;

const ADDRESS: &str = "vpn.test.invalid";
const PASSWORD: &str = "synthetic-password-6f4d8a";

fn server() -> Server {
    Server {
        id: ServerId("srv-fixture-01".to_owned()),
        address: ADDRESS.to_owned(),
        ssh_port: 2222,
        ssh_user: "root".to_owned(),
        kernels: vec![KernelId("kernel-fixture".to_owned())],
        enabled_protocols: vec![ProtocolId("hysteria2".to_owned())],
        trusted_host_fingerprint: None,
        hoster: "synthetic-hoster".to_owned(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user() -> User {
    User {
        id: UserId("user-fixture-01".to_owned()),
        uuid: PASSWORD.to_owned(),
        tuic_password: Some(PASSWORD.to_owned()),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[test]
fn client_config_default_matches_fixed_json_bytes() {
    let server = server();
    let user = user();
    let secrets = HashMap::new();
    let ctx = RenderCtx::new(&server, &secrets);
    let protocol = Hysteria2::new();

    let actual = protocol.client_config(&ctx, &user).unwrap();
    let expected = json!({
        "type": "hysteria2",
        "tag": "hy2-out",
        "server": ADDRESS,
        "server_port": 8444,
        "password": PASSWORD,
        "tls": {
            "enabled": true,
            "insecure": false,
            "alpn": ["h3"]
        }
    });

    assert_eq!(actual, expected);
    assert_eq!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
}
