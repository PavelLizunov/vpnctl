use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctl_inventory::sqlite::direct_ipv6::Profile;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::{
    AnyTls, Hysteria2, Trojan, TuicV5, VlessGrpc, VlessReality, VlessWs, VlessXhttp, WireGuard,
};
use vpnctld::router;

async fn setup_mihomo_env(dir: &TempDir) -> (vpnctld::AppState, String, SqliteInventory) {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(VlessXhttp::new())).unwrap();
    reg.register_protocol(Box::new(Hysteria2::new())).unwrap();
    reg.register_protocol(Box::new(TuicV5::new())).unwrap();
    reg.register_protocol(Box::new(WireGuard::new())).unwrap();
    reg.register_protocol(Box::new(Trojan::new())).unwrap();
    reg.register_protocol(Box::new(AnyTls::new())).unwrap();

    let server_direct = Server {
        id: ServerId("srv-direct".into()),
        address: "198.51.100.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("vless+reality".into()),
            ProtocolId("vless+xhttp".into()),
            ProtocolId("hysteria2".into()),
            ProtocolId("tuic-v5".into()),
            ProtocolId("wireguard".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server_direct).await.unwrap();
    inv.set_server_secret(&server_direct.id, "vless.public_key", "PUB_DIRECT")
        .await
        .unwrap();
    inv.set_server_secret(&server_direct.id, "vless.short_id", "12345678")
        .await
        .unwrap();
    inv.set_server_secret(&server_direct.id, "vlessxhttp.path", "secretpath")
        .await
        .unwrap();
    inv.set_server_secret(&server_direct.id, "hysteria2.obfs.password", "obfs-pass")
        .await
        .unwrap();

    let server_entry = Server {
        id: ServerId("srv-entry".into()),
        address: "198.51.100.20".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("tuic-v5".into()),
            ProtocolId("vless+reality".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server_entry).await.unwrap();
    inv.set_server_secret(&server_entry.id, "vless.public_key", "PUB_ENTRY")
        .await
        .unwrap();
    inv.set_server_secret(&server_entry.id, "vless.short_id", "87654321")
        .await
        .unwrap();

    let server_target = Server {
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
    inv.add_server(&server_target).await.unwrap();
    inv.set_server_secret(&server_target.id, "vless.public_key", "PUB_TARGET")
        .await
        .unwrap();
    inv.set_server_secret(&server_target.id, "vless.short_id", "11223344")
        .await
        .unwrap();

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
    inv.grant(&user.id, &server_direct.id).await.unwrap();
    inv.grant(&user.id, &server_entry.id).await.unwrap();
    inv.grant(&user.id, &server_target.id).await.unwrap();

    inv.set_client_detour_via_as("test", &server_target.id, Some(&server_entry.id))
        .await
        .unwrap();

    let token = inv
        .get_user(&user.id)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();

    let inv_clone = inv.clone();
    let (state, writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    writer.abort();
    (state, token, inv_clone)
}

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
async fn empty_mihomo_subscriptions_fail_closed_byte_equal() {
    for disabled in [false, true] {
        let dir = TempDir::new().unwrap();
        let (state, token) = super::common::seed(&dir).await;
        let user_id = UserId("alice".into());
        if disabled {
            state
                .inv
                .set_user_disabled_audited(&user_id, true, "test")
                .await
                .unwrap();
        } else {
            state
                .inv
                .revoke(&user_id, &ServerId("srv".into()))
                .await
                .unwrap();
        }
        for uri in [
            format!("/api/v1/sub/{token}"),
            format!("/api/v1/sub/{token}?format=mihomo"),
            format!("/sub/{token}?format=mihomo"),
        ] {
            let (status, _, body) = request_sub(state.clone(), &uri, None).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, expected_mihomo_bytes(vec![], vec!["REJECT"]));
        }
    }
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

async fn setup_tls_env(dir: &TempDir) -> (vpnctld::AppState, String, SqliteInventory) {
    let (state, token, inv) = setup_mihomo_env(dir).await;
    let uid = UserId("alice".into());
    for sid in ["srv-entry", "srv-target"] {
        inv.revoke(&uid, &ServerId(sid.into())).await.unwrap();
    }
    for pid in ["trojan", "anytls"] {
        inv.add_server_protocol(&ServerId("srv-direct".into()), &ProtocolId(pid.into()))
            .await
            .unwrap();
    }
    (state, token, inv)
}

fn expected_tls_mihomo(pin: Option<&str>, quic_pinning: bool) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Config {
        proxies: Vec<Value>,
        #[serde(rename = "proxy-groups")]
        proxy_groups: Vec<Group>,
        rules: Vec<&'static str>,
    }
    #[derive(serde::Serialize)]
    struct Group {
        name: &'static str,
        #[serde(rename = "type")]
        group_type: &'static str,
        proxies: Vec<Value>,
    }
    let mut hy2 = json!({
        "name": "SRV-DIRECT HY2 ~alice", "type": "hysteria2", "server": "198.51.100.10",
        "port": 8444, "password": "pw-alice", "udp": true, "skip-cert-verify": false,
        "alpn": ["h3"], "obfs": "salamander", "obfs-password": "obfs-pass"
    });
    let reality = json!({
        "name": "SRV-DIRECT VLESS ~alice", "type": "vless", "server": "198.51.100.10",
        "port": 443, "uuid": "11111111-2222-3333-4444-555555555555", "network": "tcp",
        "udp": true, "tls": true, "servername": "yahoo.com", "flow": "xtls-rprx-vision",
        "client-fingerprint": "random", "packet-encoding": "xudp",
        "reality-opts": {"public-key": "PUB_DIRECT", "short-id": "12345678"}
    });
    let mut proxies = if let Some(pin) = pin {
        hy2["fingerprint"] = json!(pin);
        vec![
            json!({
                "name": "SRV-DIRECT AnyTLS ~alice", "type": "anytls", "server": "198.51.100.10",
                "port": 8843, "password": "pw-alice", "udp": true,
                "skip-cert-verify": true, "fingerprint": pin
            }),
            hy2,
            json!({
                "name": "SRV-DIRECT Trojan ~alice", "type": "trojan", "server": "198.51.100.10",
                "port": 8643, "password": "pw-alice", "udp": true,
                "skip-cert-verify": true, "fingerprint": pin
            }),
            json!({
                "name": "SRV-DIRECT TUIC ~alice", "type": "tuic", "server": "198.51.100.10",
                "port": 8443, "password": "pw-alice", "uuid": "11111111-2222-3333-4444-555555555555",
                "udp": true, "skip-cert-verify": false, "fingerprint": pin, "alpn": ["h3"],
                "congestion-controller": "bbr", "udp-relay-mode": "native"
            }),
            reality,
        ]
    } else {
        vec![reality]
    };
    if !quic_pinning {
        proxies.retain(|proxy| proxy["type"] != "hysteria2" && proxy["type"] != "tuic");
    }
    let names = proxies.iter().map(|proxy| proxy["name"].clone()).collect();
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
async fn certificate_pin_mihomo_tls_proxies_and_legacy_output_byte_equal() {
    let dir = TempDir::new().unwrap();
    let (mut state, token, inv) = setup_tls_env(&dir).await;
    state.rate_limiter = Arc::new(vpnctld::rate_limit::RateLimiter::new(
        16.0,
        0.0,
        std::time::Duration::from_secs(60),
    ));
    let uri = format!("/api/v1/sub/{token}");
    let (status, _, body) = request_sub(state.clone(), &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected_tls_mihomo(None, true));

    let pin = "ab".repeat(32);
    inv.set_server_secrets_audited(
        &ServerId("srv-direct".into()),
        "admin",
        "server.deployed_secrets.set",
        &[("tls.cert_sha256", &pin)],
    )
    .await
    .unwrap();
    let (status, _, without_core_version) = request_sub(state.clone(), &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(without_core_version, expected_tls_mihomo(Some(&pin), false));
    let (status, _, body) = request_sub(state.clone(), &uri, Some("Mihomo/1.19.20")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, expected_tls_mihomo(Some(&pin), true));
    for older in ["Mihomo/1.19.19", "Mihomo/1.19.20-rc.1"] {
        let (status, _, older) = request_sub(state.clone(), &uri, Some(older)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(older, expected_tls_mihomo(Some(&pin), false));
    }
    let (status, _, alias) = request_sub(
        state,
        &format!("/sub/{token}?format=mihomo"),
        Some("Mihomo/1.19.20"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(alias, body);
}

#[tokio::test]
async fn sing_box_quic_routes_require_a_supported_client_and_public_key_pin() {
    let dir = TempDir::new().unwrap();
    let (mut state, token, inv) = setup_tls_env(&dir).await;
    state.rate_limiter = Arc::new(vpnctld::rate_limit::RateLimiter::new(
        16.0,
        0.0,
        std::time::Duration::from_secs(60),
    ));
    let sid = ServerId("srv-direct".into());
    inv.remove_server_protocol(&sid, &ProtocolId("vless+xhttp".into()))
        .await
        .unwrap();
    let uri = format!("/sub/{token}?format=sing-box");
    let (status, _, without_pins) = request_sub(state.clone(), &uri, Some("sing-box/1.13.0")).await;
    assert_eq!(status, StatusCode::OK);
    let expected: Value = serde_json::from_slice(&without_pins).unwrap();
    let outbounds = expected["outbounds"].as_array().unwrap();
    assert!(outbounds.iter().any(|out| out["type"] == "vless"));
    assert!(
        !outbounds
            .iter()
            .any(|out| out["type"] == "hysteria2" || out["type"] == "tuic")
    );

    inv.set_server_secret(&sid, "tls.cert_sha256", &"ab".repeat(32))
        .await
        .unwrap();
    let (status, _, leaf_only) = request_sub(state.clone(), &uri, Some("sing-box/1.13.0")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leaf_only, without_pins);

    inv.set_server_secret(
        &sid,
        "observed.tls.cert_public_key_sha256",
        &"cd".repeat(32),
    )
    .await
    .unwrap();
    for old in ["Sing-Box/1.12.9", "sing-box/1.13.0-rc.1"] {
        let (status, _, old_client) = request_sub(state.clone(), &uri, Some(old)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(old_client, without_pins);
    }
    let (status, _, supported) = request_sub(state.clone(), &uri, Some("sing-box/1.13.0")).await;
    assert_eq!(status, StatusCode::OK);
    let value: Value = serde_json::from_slice(&supported).unwrap();
    for kind in ["hysteria2", "tuic"] {
        let tls = &value["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|out| out["type"] == kind)
            .unwrap()["tls"];
        assert_eq!(
            tls,
            &json!({
                "enabled": true, "insecure": false, "alpn": ["h3"],
                "certificate_public_key_sha256": ["zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0="]
            })
        );
    }
    let alias = format!("/sub/{token}");
    for ua in [None, Some("unknown-client/7"), Some("Mihomo/1.19.20")] {
        let (status, _, legacy) = request_sub(state.clone(), &alias, ua).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(legacy, without_pins);
    }
    let (_, _, legacy_alias) = request_sub(state, &alias, Some("SingBox/1.13.0")).await;
    assert_eq!(legacy_alias, supported);
}

#[tokio::test]
async fn hysteria2_forwarding_changes_only_one_port_in_native_subscription_bytes() {
    let dir = TempDir::new().unwrap();
    let (mut state, token, inv) = setup_tls_env(&dir).await;
    state.rate_limiter = Arc::new(vpnctld::rate_limit::RateLimiter::new(
        32.0,
        0.0,
        std::time::Duration::from_secs(60),
    ));
    let sid = ServerId("srv-direct".into());
    inv.remove_server_protocol(&sid, &ProtocolId("vless+xhttp".into()))
        .await
        .unwrap();
    inv.set_server_secrets_audited(
        &sid,
        "admin",
        "server.deployed_secrets.set",
        &[
            ("tls.cert_sha256", &"ab".repeat(32)),
            ("observed.tls.cert_public_key_sha256", &"cd".repeat(32)),
        ],
    )
    .await
    .unwrap();
    let key = "hysteria2.public_port";
    // A different server must never supply the port for the granted one.
    inv.set_server_secret(&ServerId("srv-entry".into()), key, "12345")
        .await
        .unwrap();
    for (uri, supported, old) in [
        (
            format!("/sub/{token}?format=sing-box"),
            "sing-box/1.13.0",
            "sing-box/1.12.9",
        ),
        (
            format!("/api/v1/sub/{token}"),
            "Mihomo/1.19.20",
            "Mihomo/1.19.19",
        ),
    ] {
        let read = async |ua: &str| {
            let (status, _, bytes) = request_sub(state.clone(), &uri, Some(ua)).await;
            assert_eq!(status, StatusCode::OK);
            String::from_utf8(bytes).unwrap()
        };
        let baseline = read(supported).await;
        let legacy = read(old).await;
        assert_eq!(baseline.matches("8444").count(), 1);
        assert!(baseline.contains("hysteria2"));
        assert!(!legacy.contains("hysteria2"));
        inv.set_server_secret(&sid, key, "23456").await.unwrap();
        assert_eq!(read(supported).await, baseline.replace("8444", "23456"));
        assert_eq!(read(old).await, legacy);
        inv.update_server_secrets_audited(&sid, "admin", "server.quic_tls.set", &[], &[key])
            .await
            .unwrap();
        assert_eq!(read(supported).await, baseline);
    }
}

#[tokio::test]
async fn generic_uri_payloads_omit_quic_and_keep_reality_byte_equal() {
    let pin = "ab".repeat(32);
    let device = "0123456789abcdef0123456789abcdef";
    for protocol in ["hysteria2", "tuic-v5", "vless+reality"] {
        let dir = TempDir::new().unwrap();
        let (state, token, inv) = setup_tls_env(&dir).await;
        let sid = ServerId("srv-direct".into());
        let server = inv.get_server(&sid).await.unwrap().unwrap();
        for pid in &server.enabled_protocols {
            if pid.0 != protocol {
                inv.remove_server_protocol(&sid, pid).await.unwrap();
            }
        }
        inv.set_vpn_router_device_id(&UserId("alice".into()), device)
            .await
            .unwrap();
        let uri = format!("/api/v1/app/config/{device}");
        let sub_uri = format!("/sub/{token}");
        let (status, _, before) = request_sub(state.clone(), &uri, Some("HiddifyNext/1.0.0")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, sub_before) =
            request_sub(state.clone(), &sub_uri, Some("HiddifyNext/1.0.0")).await;
        assert_eq!(status, StatusCode::OK);
        inv.set_server_secret(&sid, "tls.cert_sha256", &pin)
            .await
            .unwrap();
        let (status, _, after) = request_sub(state.clone(), &uri, Some("HiddifyNext/1.0.0")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, sub_after) = request_sub(state, &sub_uri, Some("HiddifyNext/1.0.0")).await;
        assert_eq!(status, StatusCode::OK);
        if protocol != "vless+reality" {
            assert!(before.is_empty());
            assert!(after.is_empty());
            assert!(sub_before.is_empty());
            assert!(sub_after.is_empty());
        } else {
            assert!(!before.is_empty());
            assert_eq!(after, before);
            assert!(!sub_before.is_empty());
            assert_eq!(sub_after, sub_before);
        }
    }
}

#[tokio::test]
async fn deployed_certificate_pin_persists_and_audits_only_changes() {
    use vpnctl_core::{Kernel, RenderCtx};
    use vpnctl_inventory::bootstrap::refresh_deployed_server_secrets;

    let dir = TempDir::new().unwrap();
    let (_, _, inv) = setup_tls_env(&dir).await;
    let sid = ServerId("srv-direct".into());
    let server = inv.get_server(&sid).await.unwrap().unwrap();
    let secrets = inv.list_server_secrets(&sid).await.unwrap();
    let ctx = RenderCtx::new(&server, &secrets);
    let revision = inv.deploy_input_revision(&sid).await.unwrap();
    let kernel = SingBox::new();
    let ssh = vpnctl_ssh::MockTransport::new();
    let before = inv.recent_audit(100).await.unwrap().len();
    assert!(
        !refresh_deployed_server_secrets(&inv, &vpnctl_kernels::Xray::new(), &ssh, &ctx, "admin")
            .await
            .unwrap()
    );
    assert!(ssh.executed_commands().unwrap().is_empty());
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
    assert!(kernel.deployed_server_secrets(&ssh, &ctx).await.is_err());
    let command = ssh.executed_commands().unwrap().pop().unwrap();
    for (octet, changed, audit_count) in [("AB", true, 1), ("AB", false, 1), ("CD", true, 2)] {
        kernel.apply_config(&ssh, b"{}").await.unwrap();
        kernel.open_firewall(&ssh, &ctx, &[]).await.unwrap();
        ssh.expect(
            &command,
            &format!(
                "sha256 Fingerprint={}\n{} *stdin\n",
                [octet; 32].join(":"),
                octet.repeat(32)
            ),
        );
        assert_eq!(
            refresh_deployed_server_secrets(&inv, &kernel, &ssh, &ctx, "admin")
                .await
                .unwrap(),
            changed
        );
        assert_eq!(
            inv.get_server_secret(&sid, "tls.cert_sha256")
                .await
                .unwrap(),
            Some(octet.to_ascii_lowercase().repeat(32))
        );
        assert_eq!(
            inv.get_server_secret(&sid, "observed.tls.cert_public_key_sha256")
                .await
                .unwrap(),
            Some(octet.to_ascii_lowercase().repeat(32))
        );
        let audit = inv.recent_audit(100).await.unwrap();
        assert_eq!(audit.len(), before + audit_count);
        assert_eq!(audit[0].action, "server.deployed_secrets.set");
        assert_eq!(audit[0].actor, "admin");
        assert_eq!(audit[0].target.as_deref(), Some("srv-direct"));
        assert_eq!(
            audit[0].payload,
            Some(json!({"keys": ["tls.cert_sha256", "observed.tls.cert_public_key_sha256"]}))
        );
        assert_eq!(inv.deploy_input_revision(&sid).await.unwrap(), revision);
    }
    ssh.expect(
        &command,
        &format!(
            "sha256 Fingerprint={}\ninvalid *stdin\n",
            ["EF"; 32].join(":")
        ),
    );
    assert!(
        refresh_deployed_server_secrets(&inv, &kernel, &ssh, &ctx, "admin")
            .await
            .is_err()
    );
    assert_eq!(
        inv.get_server_secret(&sid, "tls.cert_sha256")
            .await
            .unwrap(),
        Some("cd".repeat(32))
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before + 2);
    assert!(
        inv.audit_deploy_if_revision("admin", &sid, &revision, &json!({}))
            .await
            .unwrap()
    );
    assert!(!inv.server_pending_deploy(&sid).await.unwrap());

    inv.set_server_secret(&sid, "hysteria2.obfs.password", "changed-input")
        .await
        .unwrap();
    assert_ne!(inv.deploy_input_revision(&sid).await.unwrap(), revision);
}

#[tokio::test]
async fn certificate_pin_follows_server_identity_with_shared_address_and_detour() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_mihomo_env(&dir).await;
    for (sid, octet) in [("srv-entry", "ab"), ("srv-target", "cd")] {
        let sid = ServerId(sid.into());
        inv.add_server_protocol(&sid, &ProtocolId("hysteria2".into()))
            .await
            .unwrap();
        inv.set_server_secret(&sid, "tls.cert_sha256", &octet.repeat(32))
            .await
            .unwrap();
    }
    inv.update_server_address(&ServerId("srv-target".into()), "198.51.100.20", 22, "root")
        .await
        .unwrap();
    let (status, _, body) = request_sub(
        state,
        &format!("/api/v1/sub/{token}"),
        Some("Mihomo/1.19.20"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let config: Value = serde_saphyr::from_str(std::str::from_utf8(&body).unwrap()).unwrap();
    let proxies = config["proxies"].as_array().unwrap();
    let entry = proxies
        .iter()
        .find(|p| p["name"] == "SRV-ENTRY HY2 ~alice")
        .unwrap();
    let target = proxies
        .iter()
        .find(|p| p["name"] == "SRV-TARGET HY2 ~alice")
        .unwrap();
    assert_eq!(entry["server"], target["server"]);
    assert_eq!(entry["fingerprint"], "ab".repeat(32));
    assert_eq!(target["fingerprint"], "cd".repeat(32));
    assert_eq!(target["dialer-proxy"], entry["name"]);
    assert!(!proxies.iter().any(|p| p["name"] == "SRV-DIRECT HY2 ~alice"));
    assert!(
        proxies
            .iter()
            .filter(|p| p["type"] == "vless")
            .all(|p| p.get("fingerprint").is_none())
    );
}

#[tokio::test]
async fn happy_vless_hysteria2_and_chain() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_mihomo_env(&dir).await;

    inv.set_server_secret(
        &ServerId("srv-direct".into()),
        "tls.cert_sha256",
        &"ab".repeat(32),
    )
    .await
    .unwrap();
    let uri = format!("/sub/{token}?format=mihomo");
    let (status, headers, body) = request_sub(state, &uri, Some("Mihomo/1.19.20")).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/yaml");

    let yaml_str = std::str::from_utf8(&body).expect("UTF-8 body");
    assert!(
        !yaml_str.trim_start().starts_with('{'),
        "Mihomo endpoint must return block YAML, not a JSON wrapper"
    );
    let val: Value = serde_saphyr::from_str(yaml_str).expect("parse Mihomo YAML");

    let proxies = val["proxies"].as_array().expect("proxies array");
    assert!(!proxies.is_empty(), "proxies must not be empty");

    let vless = proxies
        .iter()
        .find(|p| p["type"] == "vless" && p["server"] == "198.51.100.10")
        .expect("VLESS proxy on 198.51.100.10");

    assert_eq!(vless["type"], "vless");
    assert_eq!(vless["server"], "198.51.100.10");
    assert!(vless["port"].is_number());
    assert_eq!(vless["uuid"], "11111111-2222-3333-4444-555555555555");
    assert_eq!(vless["flow"], "xtls-rprx-vision");
    assert_eq!(vless["network"], "tcp");
    assert_eq!(vless["udp"], true);
    assert_eq!(vless["tls"], true);
    assert!(vless["servername"].is_string());
    assert_eq!(vless["client-fingerprint"], "random");
    assert!(vless["reality-opts"].is_object());
    assert!(
        vless["reality-opts"]["public-key"].is_string()
            || vless["reality-opts"]["public_key"].is_string()
    );
    assert_eq!(vless["packet-encoding"], "xudp");

    let hy2 = proxies
        .iter()
        .find(|p| p["type"] == "hysteria2" && p["server"] == "198.51.100.10")
        .expect("Hysteria2 proxy on 198.51.100.10");

    assert_eq!(hy2["type"], "hysteria2");
    assert_eq!(hy2["server"], "198.51.100.10");
    assert!(hy2["port"].is_number());
    assert_eq!(hy2["password"], "pw-alice");
    assert!(hy2["alpn"].is_array());
    assert_eq!(hy2["skip-cert-verify"], false);

    let entry_proxy = proxies
        .iter()
        .find(|p| p["server"] == "198.51.100.20")
        .expect("entry proxy on 198.51.100.20");

    let chained_target = proxies
        .iter()
        .find(|p| p["server"] == "198.51.100.30")
        .expect("chained target proxy on 198.51.100.30");

    assert_eq!(
        chained_target["dialer-proxy"], entry_proxy["name"],
        "chained target must specify dialer-proxy naming direct upstream"
    );

    let groups = val["proxy-groups"].as_array().expect("proxy-groups array");
    let vpn_group = groups
        .iter()
        .find(|g| g["name"] == "VPN")
        .expect("VPN proxy group");
    assert_eq!(vpn_group["type"], "select");

    let group_proxies = vpn_group["proxies"].as_array().expect("VPN group proxies");
    assert!(
        group_proxies.contains(&entry_proxy["name"]),
        "VPN group must contain entry proxy name"
    );

    let rules = val["rules"].as_array().expect("rules array");
    assert!(
        rules.iter().any(|r| r == "MATCH,VPN"),
        "rules must contain MATCH,VPN"
    );
}

#[tokio::test]
async fn public_alias_content_type_and_ua_override() {
    let dir1 = TempDir::new().unwrap();
    let (state1, token1, _) = setup_mihomo_env(&dir1).await;
    let dir2 = TempDir::new().unwrap();
    let (state2, token2, _) = setup_mihomo_env(&dir2).await;
    let dir3 = TempDir::new().unwrap();
    let (state3, token3, _) = setup_mihomo_env(&dir3).await;
    let dir4 = TempDir::new().unwrap();
    let (state4, token4, _) = setup_mihomo_env(&dir4).await;

    let uri1 = format!("/sub/{token1}?format=mihomo");
    let uri2 = format!("/api/v1/sub/{token2}?format=mihomo");
    let uri3_no_query = format!("/api/v1/sub/{token3}");
    let uri4_singbox = format!("/api/v1/sub/{token4}?format=sing-box");

    let (status1, headers1, body1) = request_sub(state1, &uri1, None).await;
    let (status2, headers2, body2) = request_sub(state2, &uri2, None).await;
    let (status3, headers3, body3) = request_sub(state3, &uri3_no_query, None).await;
    let (status4, headers4, _) = request_sub(state4, &uri4_singbox, None).await;

    assert_eq!(status1, StatusCode::OK);
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(status3, StatusCode::OK);
    assert_eq!(status4, StatusCode::OK);
    assert_eq!(headers1.get(header::CONTENT_TYPE).unwrap(), "text/yaml");
    assert_eq!(headers2.get(header::CONTENT_TYPE).unwrap(), "text/yaml");
    assert_eq!(headers3.get(header::CONTENT_TYPE).unwrap(), "text/yaml");
    assert_eq!(
        headers4.get(header::CONTENT_TYPE).unwrap(),
        "application/json",
        "explicit sing-box selector must override the public Mihomo default"
    );
    assert_eq!(
        body1, body2,
        "public alias /api/v1/sub and /sub must return identical body"
    );
    assert_eq!(
        body2, body3,
        "public alias /api/v1/sub without query must return byte-identical Mihomo YAML body as explicit ?format=mihomo"
    );

    let yaml_str3 = std::str::from_utf8(&body3).expect("UTF-8 body");
    let _: Value = serde_saphyr::from_str(yaml_str3)
        .expect("public alias /api/v1/sub without query must parse as Mihomo YAML");

    assert_eq!(headers1.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers1.get("x-frame-options").unwrap(), "DENY");

    for ua in [
        "sing-box/1.13.0",
        "HiddifyNext/1.0.0",
        "v2rayN/6.62",
        "ClashMeta/1.18.0",
        "Mihomo/1.18.0",
        "mihoro",
    ] {
        let dir_ua = TempDir::new().unwrap();
        let (state_ua, token_ua, _) = setup_mihomo_env(&dir_ua).await;
        let uri_ua = format!("/sub/{token_ua}?format=mihomo");
        let (status, headers, body) = request_sub(state_ua, &uri_ua, Some(ua)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            "text/yaml",
            "explicit format=mihomo must override UA '{ua}' with text/yaml"
        );
        let yaml_str = std::str::from_utf8(&body).unwrap();
        let _: Value = serde_saphyr::from_str(yaml_str)
            .expect("explicit format=mihomo body must parse as Mihomo YAML regardless of UA");

        let dir_pub_ua = TempDir::new().unwrap();
        let (state_pub_ua, token_pub_ua, _) = setup_mihomo_env(&dir_pub_ua).await;
        let uri_pub_no_query = format!("/api/v1/sub/{token_pub_ua}");
        let (status_pub, headers_pub, body_pub) =
            request_sub(state_pub_ua, &uri_pub_no_query, Some(ua)).await;
        assert_eq!(status_pub, StatusCode::OK);
        assert_eq!(
            headers_pub.get(header::CONTENT_TYPE).unwrap(),
            "text/yaml",
            "public route /api/v1/sub without query must return text/yaml regardless of UA '{ua}'"
        );
        assert_eq!(
            body_pub, body1,
            "public route /api/v1/sub without query with UA '{ua}' must return byte-identical Mihomo YAML body"
        );
    }

    for ua in ["Mihomo/1.18.0", "ClashMeta/1.18.0"] {
        let dir_ua = TempDir::new().unwrap();
        let (state_ua, token_ua, _) = setup_mihomo_env(&dir_ua).await;
        let uri_no_fmt = format!("/sub/{token_ua}");
        let (status, headers, _) = request_sub(state_ua, &uri_no_fmt, Some(ua)).await;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(
            headers.get(header::CONTENT_TYPE).unwrap(),
            "text/yaml",
            "Mihomo-like UA without the explicit selector must keep legacy /sub behavior"
        );
    }
}

#[tokio::test]
async fn chain_same_server_address_entry_and_target() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_mihomo_env(&dir).await;
    let shared_address = "198.51.100.20";
    inv.update_server_address(&ServerId("srv-target".into()), shared_address, 22, "root")
        .await
        .unwrap();

    let uri = format!("/api/v1/sub/{token}");
    let (status, headers, body) = request_sub(state, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/yaml");

    let yaml = std::str::from_utf8(&body).expect("UTF-8 body");
    let val: Value = serde_saphyr::from_str(yaml).expect("parse Mihomo YAML");
    let proxies = val["proxies"].as_array().expect("proxies array");
    assert_eq!(
        proxies
            .iter()
            .filter(|proxy| proxy["server"] == shared_address)
            .count(),
        2,
        "same-address entry and target must both remain"
    );

    let entry = proxies
        .iter()
        .find(|proxy| proxy["reality-opts"]["public-key"] == "PUB_ENTRY")
        .expect("entry proxy");
    let target = proxies
        .iter()
        .find(|proxy| proxy["reality-opts"]["public-key"] == "PUB_TARGET")
        .expect("target proxy");
    assert_eq!(target["dialer-proxy"], entry["name"]);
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

#[tokio::test]
async fn visibility_and_unsupported_filtering() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_mihomo_env(&dir).await;

    let uri = format!("/sub/{token}?format=mihomo");
    let (status, _, body) = request_sub(state.clone(), &uri, Some("Mihomo/1.19.20")).await;
    assert_eq!(status, StatusCode::OK);

    let yaml_str = std::str::from_utf8(&body).unwrap();
    let val: Value = serde_saphyr::from_str(yaml_str).unwrap();
    let proxies = val["proxies"].as_array().unwrap();

    for p in proxies {
        let ty = p["type"].as_str().unwrap_or("");
        assert_ne!(
            ty, "tuic",
            "tuic-v5 protocol must be absent in Mihomo subscription"
        );
        assert_ne!(
            ty, "wireguard",
            "wireguard protocol must be absent in Mihomo subscription"
        );
    }

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    inv.set_server_protocol_hidden(
        &ServerId("srv-direct".into()),
        &ProtocolId("vless+reality".into()),
        true,
    )
    .await
    .unwrap();

    let (status, _, body) = request_sub(state.clone(), &uri, Some("Mihomo/1.19.20")).await;
    assert_eq!(status, StatusCode::OK);
    let yaml_str = std::str::from_utf8(&body).unwrap();
    let val: Value = serde_saphyr::from_str(yaml_str).unwrap();
    let proxies = val["proxies"].as_array().unwrap();

    assert!(
        !proxies
            .iter()
            .any(|p| p["type"] == "vless" && p["server"] == "198.51.100.10"),
        "hidden VLESS protocol must be absent from proxies"
    );

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    inv.set_server_secret(
        &ServerId("srv-direct".into()),
        "tls.cert_sha256",
        &"ab".repeat(32),
    )
    .await
    .unwrap();

    inv.set_grant_protocol_override(
        &UserId("alice".into()),
        &ServerId("srv-direct".into()),
        &ProtocolId("hysteria2".into()),
        true,
    )
    .await
    .unwrap();

    let (status, _, body) = request_sub(state.clone(), &uri, Some("Mihomo/1.19.20")).await;
    assert_eq!(status, StatusCode::OK);
    let yaml_str = std::str::from_utf8(&body).unwrap();
    let val: Value = serde_saphyr::from_str(yaml_str).unwrap();
    let proxies = val["proxies"].as_array().unwrap();

    assert!(
        !proxies
            .iter()
            .any(|p| p["type"] == "hysteria2" && p["server"] == "198.51.100.10"),
        "denied Hysteria2 protocol must be absent from proxies"
    );

    inv.set_server_auto_suppress(&ServerId("srv-entry".into()), true)
        .await
        .unwrap();
    inv.set_server_suppressed(&ServerId("srv-entry".into()), true)
        .await
        .unwrap();
    let (status, _, body) = request_sub(state, &format!("/sub/{token}?format=mihomo"), None).await;
    assert_eq!(status, StatusCode::OK);
    let yaml = std::str::from_utf8(&body).unwrap();
    let val: Value = serde_saphyr::from_str(yaml).unwrap();
    let proxies = val["proxies"].as_array().unwrap();
    assert!(
        proxies
            .iter()
            .all(|p| { p["server"] != "198.51.100.20" && p["server"] != "198.51.100.30" }),
        "suppressed entry and its chained target must both be absent"
    );
}

#[tokio::test]
async fn disabled_no_grant_user_and_unknown_token() {
    {
        let dir = TempDir::new().unwrap();
        let (state, _, _) = setup_mihomo_env(&dir).await;
        let (status, headers, body) = request_sub(state, "/api/v1/sub/unknown-token", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"unknown token\n");
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    }

    {
        let dir = TempDir::new().unwrap();
        let (state, token, _) = setup_mihomo_env(&dir).await;
        let uri = format!("/api/v1/sub/{token}?format=bogus");
        let (status, _, body) = request_sub(state, &uri, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body, b"invalid format selector\n");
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
            id: ServerId("srv1".into()),
            address: "198.51.100.1".into(),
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

        let user = User {
            id: UserId("disabled_user".into()),
            uuid: "22222222-2222-2222-2222-222222222222".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: true,
        };
        inv.add_user(&user).await.unwrap();
        inv.grant(&user.id, &srv.id).await.unwrap();

        let token = inv
            .get_user(&user.id)
            .await
            .unwrap()
            .unwrap()
            .sub_token
            .unwrap();
        let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));

        let uri = format!("/api/v1/sub/{token}");
        let (status, headers, body) = request_sub(state, &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/yaml");

        let yaml_str = std::str::from_utf8(&body).unwrap();
        let val: Value = serde_saphyr::from_str(yaml_str).unwrap();

        let proxies = val["proxies"].as_array().expect("proxies array");
        assert!(
            proxies.is_empty(),
            "disabled user must have empty proxies array"
        );

        let groups = val["proxy-groups"].as_array().expect("proxy-groups array");
        let vpn_group = groups
            .iter()
            .find(|g| g["name"] == "VPN")
            .expect("VPN group");
        assert_eq!(vpn_group["type"], "select");
        let g_proxies = vpn_group["proxies"].as_array().expect("VPN group proxies");
        assert_eq!(g_proxies, &vec![Value::String("REJECT".into())]);

        let rules = val["rules"].as_array().expect("rules array");
        assert!(rules.iter().any(|r| r == "MATCH,VPN"));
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

        let user = User {
            id: UserId("no_grants".into()),
            uuid: "33333333-3333-3333-3333-333333333333".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        };
        inv.add_user(&user).await.unwrap();

        let token = inv
            .get_user(&user.id)
            .await
            .unwrap()
            .unwrap()
            .sub_token
            .unwrap();
        let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));

        let uri = format!("/api/v1/sub/{token}");
        let (status, headers, body) = request_sub(state, &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/yaml");

        let yaml_str = std::str::from_utf8(&body).unwrap();
        let val: Value = serde_saphyr::from_str(yaml_str).unwrap();

        let proxies = val["proxies"].as_array().expect("proxies array");
        assert!(
            proxies.is_empty(),
            "no-grant user must have empty proxies array"
        );

        let groups = val["proxy-groups"].as_array().expect("proxy-groups array");
        let vpn_group = groups
            .iter()
            .find(|g| g["name"] == "VPN")
            .expect("VPN group");
        assert_eq!(vpn_group["type"], "select");
        let g_proxies = vpn_group["proxies"].as_array().expect("VPN group proxies");
        assert_eq!(g_proxies, &vec![Value::String("REJECT".into())]);

        let rules = val["rules"].as_array().expect("rules array");
        assert!(rules.iter().any(|r| r == "MATCH,VPN"));
    }
}

#[tokio::test]
async fn legacy_endpoints_stay_unchanged() {
    let dir = TempDir::new().unwrap();
    let (state, token, _) = setup_mihomo_env(&dir).await;

    let uri_no_query = format!("/sub/{token}");
    let (status1, headers1, body1) = request_sub(state.clone(), &uri_no_query, None).await;
    assert_eq!(status1, StatusCode::OK);
    assert_ne!(
        headers1
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap()),
        Some("text/yaml"),
        "legacy /sub response must not be text/yaml"
    );

    let uri_singbox = format!("/sub/{token}?format=sing-box");
    let (status2, headers2, body2) = request_sub(state, &uri_singbox, None).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(
        headers2.get(header::CONTENT_TYPE).unwrap(),
        "application/json"
    );

    let json_val: Value = serde_json::from_slice(&body2).expect("parse JSON");
    assert!(json_val["outbounds"].is_array());

    assert_ne!(body1, body2);
}

async fn setup_vless_transport_env(dir: &TempDir) -> (vpnctld::AppState, String, SqliteInventory) {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(VlessGrpc::new())).unwrap();
    reg.register_protocol(Box::new(VlessWs::new())).unwrap();
    reg.register_protocol(Box::new(VlessXhttp::new())).unwrap();

    let server = Server {
        id: ServerId("srv".into()),
        address: "198.51.100.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("vless+reality".into()),
            ProtocolId("vless+grpc".into()),
            ProtocolId("vless-ws".into()),
            ProtocolId("vless+xhttp".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    let certificate = super::tls::pem("CERTIFICATE", super::tls::TLS_CERTIFICATE_DER);
    let key = super::tls::pem("PRIVATE KEY", super::tls::TLS_KEY_DER);
    for (key_name, value) in [
        ("vless.public_key", "PUB_TEST"),
        ("vless.short_id", "12345678"),
        ("vlessgrpc.domain", "fixture.example.com"),
        ("vlessgrpc.certificate", certificate.as_str()),
        ("vlessgrpc.key", key.as_str()),
        ("vlessws.domain", "ws.example.com"),
        ("vlessws.path", "Ab3xKp"),
        ("vlessxhttp.path", "secretpath"),
    ] {
        inv.set_server_secret(&server.id, key_name, value)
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
    inv.grant(&user.id, &server.id).await.unwrap();
    let token = inv
        .get_user(&user.id)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    let (state, writer) = vpnctld::make_app_state_for_tests(inv.clone(), Arc::new(reg));
    writer.abort();
    (state, token, inv)
}

#[tokio::test]
async fn permitted_tls_vless_grpc_and_ws_keep_exact_mihomo_fields() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_vless_transport_env(&dir).await;
    let uri = format!("/api/v1/sub/{token}");
    let (status, headers, body) = request_sub(state.clone(), &uri, Some("Mihomo/1.19.34")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "text/yaml");
    let config: Value =
        serde_saphyr::from_str(std::str::from_utf8(&body).unwrap()).expect("parse YAML");
    let proxies = config["proxies"].as_array().unwrap();

    let grpc = proxies
        .iter()
        .find(|proxy| proxy["name"] == "SRV VLESS gRPC ~alice")
        .expect("permitted gRPC proxy");
    assert_eq!(grpc["type"], "vless");
    assert_eq!(grpc["server"], "fixture.example.com");
    assert_eq!(grpc["port"], 8445);
    assert_eq!(grpc["uuid"], "11111111-2222-3333-4444-555555555555");
    assert_eq!(grpc["network"], "grpc");
    assert_eq!(grpc["udp"], true);
    assert_eq!(grpc["tls"], true);
    assert_eq!(grpc["servername"], "fixture.example.com");
    assert_eq!(grpc["alpn"], json!(["h2"]));
    assert_eq!(grpc["skip-cert-verify"], false);
    assert_eq!(grpc["grpc-opts"]["grpc-service-name"], "vpnctl");
    assert!(grpc.get("reality-opts").is_none());
    assert!(grpc.get("client-fingerprint").is_none());

    let ws = proxies
        .iter()
        .find(|proxy| proxy["name"] == "SRV VLESS-WS ~alice")
        .expect("permitted WebSocket proxy");
    assert_eq!(ws["type"], "vless");
    assert_eq!(ws["server"], "ws.example.com");
    assert_eq!(ws["port"], 8443);
    assert_eq!(ws["uuid"], "11111111-2222-3333-4444-555555555555");
    assert_eq!(ws["network"], "ws");
    assert_eq!(ws["udp"], true);
    assert_eq!(ws["tls"], true);
    assert_eq!(ws["servername"], "ws.example.com");
    assert_eq!(ws["client-fingerprint"], "chrome");
    assert_eq!(ws["skip-cert-verify"], false);
    assert_eq!(ws["ws-opts"]["path"], "/Ab3xKp");
    assert_eq!(ws["ws-opts"]["headers"]["Host"], "ws.example.com");
    assert!(ws.get("reality-opts").is_none());
    assert!(ws.get("flow").is_none());

    let reality = proxies
        .iter()
        .find(|proxy| proxy["name"] == "SRV VLESS ~alice")
        .expect("unchanged REALITY proxy");
    assert_eq!(reality["server"], "198.51.100.10");
    assert_eq!(reality["reality-opts"]["public-key"], "PUB_TEST");
    assert!(!proxies.iter().any(|proxy| {
        proxy["name"]
            .as_str()
            .is_some_and(|name| name.contains("XHTTP"))
            || proxy["network"] == "xhttp"
            || proxy.get("xhttp-opts").is_some()
    }));
    assert_eq!(proxies.len(), 3);

    let group = &config["proxy-groups"][0];
    assert_eq!(group["type"], "select");
    let group_proxies = group["proxies"].as_array().unwrap();
    for name in [
        "SRV VLESS ~alice",
        "SRV VLESS gRPC ~alice",
        "SRV VLESS-WS ~alice",
    ] {
        assert!(group_proxies.contains(&json!(name)), "missing {name}");
    }

    inv.set_server_protocol_hidden(
        &ServerId("srv".into()),
        &ProtocolId("vless-ws".into()),
        true,
    )
    .await
    .unwrap();
    let (status, _, body) = request_sub(state, &uri, Some("Mihomo/1.19.34")).await;
    assert_eq!(status, StatusCode::OK);
    let config: Value =
        serde_saphyr::from_str(std::str::from_utf8(&body).unwrap()).expect("parse YAML");
    let proxies = config["proxies"].as_array().unwrap();
    assert!(
        !proxies
            .iter()
            .any(|proxy| proxy["name"] == "SRV VLESS-WS ~alice"),
        "hidden WebSocket protocol must be absent"
    );
    assert!(
        proxies
            .iter()
            .any(|proxy| proxy["name"] == "SRV VLESS gRPC ~alice"),
        "visible gRPC protocol must remain"
    );
}

#[tokio::test]
async fn mihomo_direct_ipv6_grpc_preserves_tls_profile() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_vless_transport_env(&dir).await;
    let sid = ServerId("srv".into());
    let server = inv.get_server(&sid).await.unwrap().unwrap();
    let secrets = inv.list_server_secrets(&sid).await.unwrap();
    let revision = Profile::Grpc.revision(&server, None, &secrets);
    assert!(
        inv.set_direct_ipv6(
            &sid,
            Profile::Grpc,
            &revision,
            Some("2abc:abcd:1234::7".parse().unwrap()),
        )
        .await
        .unwrap()
    );

    let (status, _, body) = request_sub(
        state,
        &format!("/api/v1/sub/{token}"),
        Some("Mihomo/1.19.34"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let config: Value =
        serde_saphyr::from_str(std::str::from_utf8(&body).unwrap()).expect("parse YAML");
    let proxies = config["proxies"].as_array().unwrap();
    let grpc = proxies
        .iter()
        .find(|proxy| proxy["name"] == "SRV VLESS gRPC ~alice")
        .expect("original gRPC proxy");
    let ipv6 = proxies
        .iter()
        .find(|proxy| proxy["name"] == "SRV IPv6 VLESS gRPC ~alice")
        .expect("direct gRPC IPv6 alternate");
    assert_eq!(ipv6["server"], "2abc:abcd:1234::7");
    assert_eq!(ipv6["port"], grpc["port"]);
    assert_eq!(ipv6["uuid"], grpc["uuid"]);
    assert_eq!(ipv6["network"], "grpc");
    assert_eq!(ipv6["grpc-opts"], grpc["grpc-opts"]);
    assert_eq!(ipv6["servername"], grpc["servername"]);
    assert_eq!(ipv6["alpn"], grpc["alpn"]);
    assert_eq!(ipv6["skip-cert-verify"], false);
    assert!(ipv6.get("dialer-proxy").is_none());
    assert!(
        config["proxy-groups"][0]["proxies"]
            .as_array()
            .unwrap()
            .contains(&json!("SRV IPv6 VLESS gRPC ~alice"))
    );
}

#[tokio::test]
async fn mihomo_grpc_and_ws_chains_use_dialer_proxy_and_fail_closed() {
    let dir = TempDir::new().unwrap();
    let (state, token, inv) = setup_vless_transport_env(&dir).await;
    let certificate = super::tls::pem("CERTIFICATE", super::tls::TLS_CERTIFICATE_DER);
    let key = super::tls::pem("PRIVATE KEY", super::tls::TLS_KEY_DER);
    let target = Server {
        id: ServerId("target".into()),
        address: "198.51.100.20".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("vless+grpc".into()),
            ProtocolId("vless-ws".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&target).await.unwrap();
    for (key_name, value) in [
        ("vlessgrpc.domain", "fixture.example.com"),
        ("vlessgrpc.certificate", certificate.as_str()),
        ("vlessgrpc.key", key.as_str()),
        ("vlessws.domain", "ws.example.com"),
        ("vlessws.path", "TargetPath"),
    ] {
        inv.set_server_secret(&target.id, key_name, value)
            .await
            .unwrap();
    }
    let user_id = UserId("alice".into());
    inv.grant(&user_id, &target.id).await.unwrap();
    inv.set_client_detour_via_as("test", &target.id, Some(&ServerId("srv".into())))
        .await
        .unwrap();

    let uri = format!("/api/v1/sub/{token}");
    let entry = ServerId("srv".into());
    for (hide_grpc, hide_reality, expected) in [
        (false, false, "SRV VLESS gRPC ~alice"),
        (false, true, "SRV VLESS gRPC ~alice"),
        (true, false, "SRV VLESS ~alice"),
        (true, true, "SRV VLESS-WS ~alice"),
    ] {
        for (pid, hidden) in [("vless+grpc", hide_grpc), ("vless+reality", hide_reality)] {
            inv.set_server_protocol_hidden(&entry, &ProtocolId(pid.into()), hidden)
                .await
                .unwrap();
        }
        let (status, _, body) = request_sub(state.clone(), &uri, Some("Mihomo/1.19.34")).await;
        assert_eq!(status, StatusCode::OK);
        let config: Value =
            serde_saphyr::from_str(std::str::from_utf8(&body).unwrap()).expect("parse YAML");
        let proxies = config["proxies"].as_array().unwrap();
        for name in ["TARGET VLESS gRPC ~alice", "TARGET VLESS-WS ~alice"] {
            let target_proxy = proxies
                .iter()
                .find(|proxy| proxy["name"] == name)
                .unwrap_or_else(|| panic!("missing chained target {name}"));
            assert_eq!(target_proxy["dialer-proxy"], expected);
        }
        let upstream = proxies
            .iter()
            .find(|proxy| proxy["name"] == expected)
            .unwrap();
        assert!(upstream.get("dialer-proxy").is_none());
    }

    inv.revoke(&user_id, &entry).await.unwrap();
    let (status, _, body) = request_sub(state, &uri, Some("Mihomo/1.19.34")).await;
    assert_eq!(status, StatusCode::OK);
    let config: Value =
        serde_saphyr::from_str(std::str::from_utf8(&body).unwrap()).expect("parse YAML");
    let proxies = config["proxies"].as_array().unwrap();
    assert!(
        proxies.is_empty(),
        "chained targets must not fall back to a direct route: {proxies:?}"
    );
    assert_eq!(config["proxy-groups"][0]["proxies"], json!(["REJECT"]));
}
