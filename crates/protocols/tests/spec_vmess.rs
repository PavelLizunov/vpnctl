#![allow(clippy::expect_used)]

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};

use vpnctl_core::{Protocol, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::Vmess;

const DOMAIN: &str = "vpn.example.test";
const ALICE_UUID: &str = "69fcc06e-70c5-4f78-9dec-38d5636b4115";

const LINK_JSON: &str = concat!(
    r#"{"add":"vpn.example.test","aid":"0","alpn":"http/1.1","host":"vpn.example.test","#,
    r#""id":"69fcc06e-70c5-4f78-9dec-38d5636b4115","net":"ws","path":"/vmess","#,
    r#""port":"443","ps":"spec-server VMess ~alice","scy":"aes-128-gcm","#,
    r#""sni":"vpn.example.test","tls":"tls","type":"none","v":"2"}"#,
);

fn server() -> Server {
    Server {
        id: ServerId("spec-server".into()),
        address: "192.0.2.10".into(),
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

fn user(id: &str, uuid: &str, disabled: bool) -> User {
    User {
        id: UserId(id.into()),
        uuid: uuid.into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled,
    }
}

fn alice() -> User {
    user("alice", ALICE_UUID, false)
}

fn client_settings() -> HashMap<String, String> {
    HashMap::from([("vmess.domain".into(), DOMAIN.into())])
}

#[test]
fn client_config_matches_sing_box_json_bytes_without_server_tls_material() {
    let server = server();
    let settings = client_settings();
    let ctx = RenderCtx::new(&server, &settings);
    let outbound = Vmess.client_config(&ctx, &alice()).expect("VMess outbound");

    assert_eq!(
        serde_json::to_string(&outbound).expect("serialize outbound"),
        concat!(
            r#"{"alter_id":0,"security":"aes-128-gcm","server":"vpn.example.test","#,
            r#""server_port":443,"tag":"vmess-out","tls":{"alpn":["http/1.1"],"#,
            r#""enabled":true,"server_name":"vpn.example.test"},"transport":{"headers":{"#,
            r#""Host":"vpn.example.test"},"path":"/vmess","type":"ws"},"type":"vmess","#,
            r#""uuid":"69fcc06e-70c5-4f78-9dec-38d5636b4115"}"#,
        )
    );
}

#[test]
fn share_link_matches_v2ray_json_bytes_and_padded_standard_base64() {
    let server = server();
    let settings = client_settings();
    let ctx = RenderCtx::new(&server, &settings);
    let link = Vmess.share_link(&ctx, &alice()).expect("VMess share link");
    let encoded = link.strip_prefix("vmess://").expect("VMess link scheme");

    assert_eq!(encoded, STANDARD.encode(LINK_JSON));
    assert_eq!(
        STANDARD.decode(encoded).expect("decode VMess payload"),
        LINK_JSON.as_bytes()
    );
}

#[test]
fn disabled_users_and_malformed_uuids_cannot_receive_client_config() {
    let server = server();
    let settings = client_settings();
    let ctx = RenderCtx::new(&server, &settings);
    for user in [
        user("disabled", ALICE_UUID, true),
        user("empty", "", false),
        user("malformed", "invalid-uuid", false),
    ] {
        assert!(
            Vmess.client_config(&ctx, &user).is_err(),
            "user {}",
            user.id.0
        );
        assert!(Vmess.share_link(&ctx, &user).is_err(), "user {}", user.id.0);
    }
}
