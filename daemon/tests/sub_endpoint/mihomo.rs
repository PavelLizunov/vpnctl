use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

use vpnctl_kernels::SingBox;
use vpnctl_protocols::VlessReality;
use vpnctld::router;

async fn request_sub(
    state: vpnctld::AppState,
    uri: &str,
    user_agent: Option<&str>,
) -> (StatusCode, header::HeaderMap, Vec<u8>) {
    let mut req = Request::builder().uri(uri);
    if let Some(ua) = user_agent {
        req = req.header(header::USER_AGENT, ua);
    }
    let resp = router(state)
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body.to_vec())
}

fn expected_mihomo_bytes(proxies: Vec<Value>, names: Vec<&str>) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Config<'a> {
        proxies: Vec<Value>,
        #[serde(rename = "proxy-groups")]
        proxy_groups: Vec<Group<'a>>,
        rules: Vec<&'static str>,
    }

    #[derive(serde::Serialize)]
    struct Group<'a> {
        name: &'static str,
        #[serde(rename = "type")]
        group_type: &'static str,
        proxies: Vec<&'a str>,
    }

    serde_saphyr::to_string(&Config {
        proxies,
        proxy_groups: vec![Group {
            name: "VPN",
            group_type: "select",
            proxies: names,
        }],
        rules: vec!["MATCH,VPN"],
    })
    .unwrap()
    .into_bytes()
}

#[tokio::test]
async fn nonempty_mihomo_subscriptions_keep_legacy_bytes() {
    let dir = TempDir::new().unwrap();
    let (state, token) = super::common::seed(&dir).await;
    let expected = expected_mihomo_bytes(
        vec![serde_json::json!({
            "name": "SRV VLESS ~alice", "type": "vless", "server": "10.0.0.1",
            "port": 443, "uuid": "uuid-alice", "network": "tcp", "udp": true,
            "tls": true, "servername": "yahoo.com", "flow": "xtls-rprx-vision",
            "client-fingerprint": "random", "packet-encoding": "xudp",
            "reality-opts": {"public-key": "PUB_TEST", "short-id": "12345678"}
        })],
        vec!["SRV VLESS ~alice"],
    );
    for uri in [
        format!("/api/v1/sub/{token}"),
        format!("/api/v1/sub/{token}?format=mihomo"),
        format!("/sub/{token}?format=mihomo"),
    ] {
        let (status, _, body) = request_sub(state.clone(), &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn chain_missing_self_and_nested_fail_closed() {
    {
        let dir = TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let mut reg = Registry::new();
        reg.register_kernel(Box::new(SingBox::new())).unwrap();
        reg.register_protocol(Box::new(VlessReality::new()))
            .unwrap();

        let srv_entry = Server {
            id: ServerId("srv-entry".into()),
            address: "198.51.100.20".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        let srv_target = Server {
            id: ServerId("srv-target".into()),
            address: "198.51.100.30".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        inv.add_server(&srv_entry).await.unwrap();
        inv.add_server(&srv_target).await.unwrap();
        inv.set_server_secret(&srv_entry.id, "vless.public_key", "PUB_ENTRY")
            .await
            .unwrap();
        inv.set_server_secret(&srv_entry.id, "vless.short_id", "12345678")
            .await
            .unwrap();
        inv.set_server_secret(&srv_target.id, "vless.public_key", "PUB_TARGET")
            .await
            .unwrap();
        inv.set_server_secret(&srv_target.id, "vless.short_id", "12345678")
            .await
            .unwrap();

        let user = User {
            id: UserId("alice".into()),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        };
        inv.add_user(&user).await.unwrap();
        inv.grant(&user.id, &srv_target.id).await.unwrap();
        inv.set_client_detour_via_as("test", &srv_target.id, Some(&srv_entry.id))
            .await
            .unwrap();

        let token = inv
            .get_user(&user.id)
            .await
            .unwrap()
            .unwrap()
            .sub_token
            .unwrap();
        let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));

        let uri = format!("/sub/{token}?format=mihomo");
        let (status, _, body) = request_sub(state, &uri, None).await;
        assert_eq!(status, StatusCode::OK);

        let yaml_str = std::str::from_utf8(&body).unwrap();
        let val: Value = serde_saphyr::from_str(yaml_str).unwrap();
        let proxies = val["proxies"].as_array().unwrap();

        assert!(
            proxies.iter().all(|p| p["server"] != "198.51.100.30"),
            "target proxy on 198.51.100.30 must be omitted when upstream is missing/ungranted"
        );
    }

    {
        let dir = TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let mut reg = Registry::new();
        reg.register_kernel(Box::new(SingBox::new())).unwrap();
        reg.register_protocol(Box::new(VlessReality::new()))
            .unwrap();

        let srv = Server {
            id: ServerId("srv-self".into()),
            address: "198.51.100.40".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        inv.add_server(&srv).await.unwrap();
        inv.set_server_secret(&srv.id, "vless.public_key", "PUB_SELF")
            .await
            .unwrap();
        inv.set_server_secret(&srv.id, "vless.short_id", "12345678")
            .await
            .unwrap();

        let user = User {
            id: UserId("alice".into()),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        };
        inv.add_user(&user).await.unwrap();
        inv.grant(&user.id, &srv.id).await.unwrap();
        assert!(
            inv.set_client_detour_via_as("test", &srv.id, Some(&srv.id))
                .await
                .is_err(),
            "inventory must refuse self-referential client detour"
        );
    }

    {
        let dir = TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let mut reg = Registry::new();
        reg.register_kernel(Box::new(SingBox::new())).unwrap();
        reg.register_protocol(Box::new(VlessReality::new()))
            .unwrap();

        let srv_a = Server {
            id: ServerId("srv-a".into()),
            address: "198.51.100.61".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        let srv_b = Server {
            id: ServerId("srv-b".into()),
            address: "198.51.100.62".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        let srv_c = Server {
            id: ServerId("srv-c".into()),
            address: "198.51.100.63".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        inv.add_server(&srv_a).await.unwrap();
        inv.add_server(&srv_b).await.unwrap();
        inv.add_server(&srv_c).await.unwrap();

        for srv in [&srv_a, &srv_b, &srv_c] {
            inv.set_server_secret(&srv.id, "vless.public_key", "PUB")
                .await
                .unwrap();
            inv.set_server_secret(&srv.id, "vless.short_id", "12345678")
                .await
                .unwrap();
        }

        let user = User {
            id: UserId("alice".into()),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        };
        inv.add_user(&user).await.unwrap();
        inv.grant(&user.id, &srv_a.id).await.unwrap();
        inv.grant(&user.id, &srv_b.id).await.unwrap();
        inv.grant(&user.id, &srv_c.id).await.unwrap();

        inv.set_client_detour_via_as("test", &srv_b.id, Some(&srv_a.id))
            .await
            .unwrap();
        assert!(
            inv.set_client_detour_via_as("test", &srv_c.id, Some(&srv_b.id))
                .await
                .is_err(),
            "inventory must refuse nested client detours"
        );

        let token = inv
            .get_user(&user.id)
            .await
            .unwrap()
            .unwrap()
            .sub_token
            .unwrap();
        let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));

        let uri = format!("/sub/{token}?format=mihomo");
        let (status, _, body) = request_sub(state, &uri, None).await;
        assert_eq!(status, StatusCode::OK);

        let yaml_str = std::str::from_utf8(&body).unwrap();
        let val: Value = serde_saphyr::from_str(yaml_str).unwrap();
        let proxies = val["proxies"].as_array().unwrap();

        let srv_c_proxy = proxies
            .iter()
            .find(|p| p["server"] == "198.51.100.63")
            .expect("srv-c proxy");
        assert!(
            srv_c_proxy.get("dialer-proxy").is_none(),
            "srv-c must not have a dialer-proxy because nested detour was refused"
        );
    }
}
