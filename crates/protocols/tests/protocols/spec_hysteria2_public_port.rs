#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;

use serde_json::json;
use vpnctl_core::{
    CoreError, KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId,
};
use vpnctl_protocols::{Hysteria2, hysteria2_public_port};

const ADDRESS: &str = "vpn.test.invalid";
const PASSWORD: &str = "synthetic-password-6f4d8a";
const TLS_PIN: &str = concat!(
    "0123456789abcdef",
    "fedcba9876543210",
    "0011223344556677",
    "8899aabbccddeeff"
);
const OBFS_PASSWORD: &str = "synthetic-obfs-password-3c9e";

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

fn configured_secrets() -> HashMap<String, String> {
    HashMap::from([
        (
            "observed.tls.cert_public_key_sha256".to_owned(),
            TLS_PIN.to_owned(),
        ),
        (
            "hysteria2.obfs.password".to_owned(),
            OBFS_PASSWORD.to_owned(),
        ),
    ])
}

#[test]
fn public_port_parsing_accepts_empty_whitespace_and_boundaries() {
    assert_eq!(hysteria2_public_port("").unwrap(), 8444);
    assert_eq!(hysteria2_public_port(" \t\r\n ").unwrap(), 8444);
    assert_eq!(hysteria2_public_port("443").unwrap(), 443);
    assert_eq!(hysteria2_public_port("  443\t").unwrap(), 443);
    assert_eq!(hysteria2_public_port("00001").unwrap(), 1);
    assert_eq!(hysteria2_public_port("1").unwrap(), 1);
    assert_eq!(hysteria2_public_port(" 65535\n").unwrap(), 65535);
}

#[test]
fn public_port_parsing_rejects_errors_without_echoing_input() {
    let invalid_inputs = [
        "0",
        "65536",
        "00000",
        "+1",
        "-1",
        "1_000",
        "12 34",
        "443a",
        "abc",
        "12.5",
        "١٢٣",
        "18446744073709551616",
        "INVALID-PORT-MARKER-7f3a",
    ];

    for raw in invalid_inputs {
        let err = hysteria2_public_port(raw).unwrap_err();
        let rendered = format!("{err}");
        let trimmed = raw.trim();
        assert!(
            !rendered.contains(trimmed),
            "error {rendered:?} echoed invalid input {trimmed:?}"
        );
        assert!(
            !rendered.contains(raw),
            "error {rendered:?} echoed invalid input {raw:?}"
        );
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

#[test]
fn client_config_public_port_changes_only_server_port() {
    let server = server();
    let user = user();
    let protocol = Hysteria2::new();

    let default_secrets = HashMap::new();
    let default_ctx = RenderCtx::new(&server, &default_secrets);
    let baseline = protocol.client_config(&default_ctx, &user).unwrap();
    assert_eq!(baseline["server_port"], json!(8444));

    let secrets = HashMap::from([("hysteria2.public_port".to_owned(), " 24443 \n".to_owned())]);
    let ctx = RenderCtx::new(&server, &secrets);
    let actual = protocol.client_config(&ctx, &user).unwrap();

    assert_eq!(actual["server_port"], json!(24443));
    let mut expected = baseline.clone();
    expected["server_port"] = json!(24443);
    assert_eq!(actual, expected);
    assert_eq!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
    assert_ne!(
        serde_json::to_vec(&actual).unwrap(),
        serde_json::to_vec(&baseline).unwrap()
    );
}

#[test]
fn client_config_configured_settings_only_change_server_port() {
    let server = server();
    let user = user();
    let protocol = Hysteria2::new();

    let before_secrets = configured_secrets();
    let before_ctx = RenderCtx::new(&server, &before_secrets);
    let before = protocol.client_config(&before_ctx, &user).unwrap();
    assert_eq!(before["server_port"], json!(8444));

    let mut after_secrets = before_secrets.clone();
    after_secrets.insert("hysteria2.public_port".to_owned(), " 9443\t".to_owned());
    let after_ctx = RenderCtx::new(&server, &after_secrets);
    let after = protocol.client_config(&after_ctx, &user).unwrap();

    assert_eq!(after["server_port"], json!(9443));
    let mut expected_after = before.clone();
    expected_after["server_port"] = json!(9443);
    assert_eq!(after, expected_after);
    assert_eq!(
        serde_json::to_vec(&after).unwrap(),
        serde_json::to_vec(&expected_after).unwrap()
    );
    assert_ne!(
        serde_json::to_vec(&after).unwrap(),
        serde_json::to_vec(&before).unwrap()
    );
}

#[test]
fn client_config_rejects_invalid_public_port_without_echoing_it() {
    let server = server();
    let user = user();
    let protocol = Hysteria2::new();
    let invalid_marker = "INVALID-CLIENT-PORT-MARKER-91c2";

    for invalid in ["0", "65536", "12 34", invalid_marker] {
        let secrets = HashMap::from([("hysteria2.public_port".to_owned(), invalid.to_owned())]);
        let ctx = RenderCtx::new(&server, &secrets);
        let err = protocol.client_config(&ctx, &user).unwrap_err();
        let rendered = format!("{err}");
        assert!(
            !rendered.contains(invalid),
            "error {rendered:?} echoed invalid input {invalid:?}"
        );
    }
}

#[test]
fn server_inbound_keeps_listen_port_and_bytes_when_public_port_changes() {
    let server = server();
    let users = [user()];
    let protocol = Hysteria2::new();

    let before_secrets = configured_secrets();
    let before_ctx = RenderCtx::new(&server, &before_secrets);
    let before = protocol.server_inbound(&before_ctx, &users).unwrap();
    assert_eq!(before["listen_port"], json!(8444));

    let mut after_secrets = before_secrets.clone();
    after_secrets.insert("hysteria2.public_port".to_owned(), " 24443 ".to_owned());
    let after_ctx = RenderCtx::new(&server, &after_secrets);
    let after = protocol.server_inbound(&after_ctx, &users).unwrap();

    assert_eq!(after["listen_port"], json!(8444));
    assert_eq!(
        serde_json::to_vec(&after).unwrap(),
        serde_json::to_vec(&before).unwrap()
    );
}

#[test]
fn share_link_is_unavailable() {
    let server = server();
    let user = user();
    let secrets = HashMap::new();
    let ctx = RenderCtx::new(&server, &secrets);
    let protocol = Hysteria2::new();

    assert!(matches!(
        protocol.share_link(&ctx, &user),
        Err(CoreError::ShareLinkUnavailable(_))
    ));
}
