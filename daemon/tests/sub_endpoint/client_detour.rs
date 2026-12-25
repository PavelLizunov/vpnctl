use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;

use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::{Hysteria2, Naive, TuicV5, VlessReality, VlessWs, VlessXhttp};
use vpnctld::{AppState, router};

async fn seed(dir: &TempDir, grant_entry: bool) -> (AppState, String, JoinHandle<()>) {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut registry = Registry::new();
    registry.register_kernel(Box::new(SingBox::new())).unwrap();
    registry
        .register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    registry
        .register_protocol(Box::new(VlessXhttp::new()))
        .unwrap();
    registry.register_protocol(Box::new(Naive::new())).unwrap();
    registry
        .register_protocol(Box::new(VlessWs::new()))
        .unwrap();
    registry
        .register_protocol(Box::new(Hysteria2::new()))
        .unwrap();
    registry.register_protocol(Box::new(TuicV5::new())).unwrap();

    for (id, address) in [("is", "198.51.100.10"), ("s5", "198.51.100.50")] {
        let server = Server {
            id: ServerId(id.into()),
            address: address.into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        inv.add_server(&server).await.unwrap();
        inv.set_server_secret(&server.id, "vless.public_key", &format!("PUB_{id}"))
            .await
            .unwrap();
        inv.set_server_secret(&server.id, "vless.short_id", "12345678")
            .await
            .unwrap();
    }

    let user = User {
        id: UserId("alice".into()),
        uuid: "11111111-2222-3333-4444-555555555555".into(),
        tuic_password: Some("pw-alice".into()),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_user(&user).await.unwrap();
    inv.grant(&user.id, &ServerId("s5".into())).await.unwrap();
    if grant_entry {
        inv.grant(&user.id, &ServerId("is".into())).await.unwrap();
    }
    inv.set_client_detour_via_as("test", &ServerId("s5".into()), Some(&ServerId("is".into())))
        .await
        .unwrap();

    let token = inv
        .get_user(&user.id)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    let (state, writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(registry));
    (state, token, writer)
}

async fn get_sub_response(state: AppState, uri: &str, user_agent: Option<&str>) -> Response {
    let mut request = Request::builder().uri(uri);
    if let Some(ua) = user_agent {
        request = request.header(header::USER_AGENT, ua);
    }
    router(state)
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn get_sub_at(state: AppState, uri: &str, user_agent: Option<&str>) -> (StatusCode, Vec<u8>) {
    let response = get_sub_response(state, uri, user_agent).await;
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec())
}

async fn get_sub(state: AppState, token: &str, user_agent: Option<&str>) -> (StatusCode, Vec<u8>) {
    get_sub_at(state, &format!("/sub/{token}"), user_agent).await
}

async fn set_protocols(state: &AppState, server_id: &str, protocols: &[&str]) {
    let sid = ServerId(server_id.into());
    let server = state.inv.get_server(&sid).await.unwrap().unwrap();
    for pid in &server.enabled_protocols {
        state.inv.remove_server_protocol(&sid, pid).await.unwrap();
    }
    for pid in protocols {
        state
            .inv
            .add_server_protocol(&sid, &ProtocolId((*pid).into()))
            .await
            .unwrap();
    }
    for (key, value) in [
        ("tls.cert_sha256", &"ab".repeat(32) as &str),
        ("observed.tls.cert_public_key_sha256", &"cd".repeat(32)),
        ("naive.domain", "entry.example.com"),
        ("vlessws.domain", "entry.example.com"),
        ("vlessws.path", "testpath"),
        ("vlessxhttp.path", "testpath"),
    ] {
        state.inv.set_server_secret(&sid, key, value).await.unwrap();
    }
}

#[tokio::test]
async fn pinned_udp_detour_response_byte_equal() {
    for target_pid in ["hysteria2", "tuic-v5"] {
        let dir = TempDir::new().unwrap();
        let (state, token, _writer) = seed(&dir, true).await;
        set_protocols(&state, "s5", &[target_pid]).await;
        let (_, body) = get_sub(state.clone(), &token, Some("SingBox/1.14.0")).await;
        let (status, stock) =
            get_sub_at(state, &format!("/sub/{token}?format=sing-box"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, stock);
        let (tag, target) = if target_pid == "hysteria2" {
            (
                "S5 HY2 ~alice",
                serde_json::json!({
                    "type": "hysteria2", "tag": "S5 HY2 ~alice",
                    "server": "198.51.100.50", "server_port": 8444, "password": "pw-alice",
                    "tls": {
                        "enabled": true, "insecure": false, "alpn": ["h3"],
                        "certificate_public_key_sha256": ["zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0="]
                    },
                    "detour": "Iceland VLESS ~alice"
                }),
            )
        } else {
            (
                "S5 TUIC ~alice",
                serde_json::json!({
                    "type": "tuic", "tag": "S5 TUIC ~alice",
                    "server": "198.51.100.50", "server_port": 8443, "password": "pw-alice",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "congestion_control": "bbr", "udp_relay_mode": "native",
                    "tls": {
                        "enabled": true, "insecure": false, "alpn": ["h3"],
                        "certificate_public_key_sha256": ["zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0="]
                    },
                    "detour": "Iceland VLESS ~alice"
                }),
            )
        };
        let expected = serde_json::json!({
            "log": {"level": "info", "timestamp": true},
            "dns": {
                "servers": [
                    {
                        "tag": "vpn-dns",
                        "type": "https",
                        "server": "1.1.1.1",
                        "path": "/dns-query",
                        "detour": "proxy"
                    },
                    {"tag": "local-dns", "type": "local"}
                ],
                "final": "vpn-dns"
            },
            "outbounds": [
                {"type": "selector", "tag": "proxy", "outbounds": ["Iceland VLESS ~alice", tag],
                 "default": "Iceland VLESS ~alice"},
                {
                    "type": "vless", "tag": "Iceland VLESS ~alice",
                    "server": "198.51.100.10", "server_port": 443,
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
                    "tls": {
                        "enabled": true, "server_name": "yahoo.com",
                        "utls": {"enabled": true, "fingerprint": "randomized"},
                        "reality": {"enabled": true, "public_key": "PUB_is", "short_id": "12345678"}
                    }
                }, target,
                {"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}
            ],
            "route": {
                "rules": [
                    {"action": "sniff"},
                    {"protocol": "dns", "action": "hijack-dns"}
                ],
                "final": "proxy",
                "auto_detect_interface": true,
                "default_domain_resolver": "local-dns"
            }
        });
        assert_eq!(body, expected.to_string().as_bytes());
    }
}

#[tokio::test]
async fn singbox_subscription_omits_target_when_entry_is_not_granted() {
    let dir = TempDir::new().unwrap();
    let (state, token, _writer) = seed(&dir, false).await;
    let (status, body) = get_sub(state, &token, None).await;
    assert_eq!(status, StatusCode::OK);

    let config: Value = serde_json::from_slice(&body).unwrap();
    let outbounds = config["outbounds"].as_array().unwrap();
    assert_eq!(outbounds.len(), 2, "only direct and block: {outbounds:?}");
    assert!(
        outbounds
            .iter()
            .all(|outbound| outbound["server"] != "198.51.100.50"),
        "S5 must not fall back to a direct outbound"
    );
    assert_eq!(
        config["route"]["final"], "block",
        "with no proxy outbound left, route.final must not name a missing `proxy` tag"
    );
}

#[tokio::test]
async fn unique_singbox_tags_keep_legacy_response_byte_equal() {
    let dir = TempDir::new().unwrap();
    let (state, token, _writer) = seed(&dir, true).await;
    let (status, actual) = get_sub(state.clone(), &token, None).await;
    assert_eq!(status, StatusCode::OK);
    let expected = serde_json::json!({
        "log": {"level": "info", "timestamp": true},
        "dns": {
            "servers": [
                {
                    "tag": "vpn-dns",
                    "type": "https",
                    "server": "1.1.1.1",
                    "path": "/dns-query",
                    "detour": "proxy"
                },
                {"tag": "local-dns", "type": "local"}
            ],
            "final": "vpn-dns"
        },
        "outbounds": [
            {
                "type": "selector", "tag": "proxy",
                "outbounds": ["Iceland VLESS ~alice", "S5 VLESS ~alice"],
                "default": "Iceland VLESS ~alice"
            },
            {
                "type": "vless", "tag": "Iceland VLESS ~alice",
                "server": "198.51.100.10", "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
                "tls": {
                    "enabled": true, "server_name": "yahoo.com",
                    "utls": {"enabled": true, "fingerprint": "randomized"},
                    "reality": {"enabled": true, "public_key": "PUB_is", "short_id": "12345678"}
                }
            },
            {
                "type": "vless", "tag": "S5 VLESS ~alice",
                "server": "198.51.100.50", "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
                "detour": "Iceland VLESS ~alice",
                "tls": {
                    "enabled": true, "server_name": "yahoo.com",
                    "utls": {"enabled": true, "fingerprint": "randomized"},
                    "reality": {"enabled": true, "public_key": "PUB_s5", "short_id": "12345678"}
                }
            },
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"}
            ],
            "final": "proxy",
            "auto_detect_interface": true,
            "default_domain_resolver": "local-dns"
        }
    });
    assert_eq!(actual, expected.to_string().as_bytes());
    let (status, stock) = get_sub_at(state, &format!("/sub/{token}?format=sing-box"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stock, expected.to_string().as_bytes());
}
