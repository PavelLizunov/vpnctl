#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{
    Kernel, KernelId, ProtocolId, Registry, RenderCtx, Server, ServerId, User, UserId,
};
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::{VlessGrpc, VlessReality};
use vpnctld::router;

use super::tls;

const DOMAIN: &str = "fixture.example.com";
const UUID: &str = "69fcc06e-70c5-4f78-9dec-38d5636b4115";
const LINK: &str = "vless://69fcc06e-70c5-4f78-9dec-38d5636b4115@fixture.example.com:8445?encryption=none&security=tls&sni=fixture.example.com&type=grpc&serviceName=vpnctl&alpn=h2#alice";

async fn seed(dir: &TempDir) -> (vpnctld::AppState, String) {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(VlessGrpc::new())).unwrap();

    let server = Server {
        id: ServerId("srv".into()),
        address: "10.0.0.1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("vless+reality".into()),
            ProtocolId("vless+grpc".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    let certificate = tls::pem("CERTIFICATE", tls::TLS_CERTIFICATE_DER);
    let key = tls::pem("PRIVATE KEY", tls::TLS_KEY_DER);
    for (key, value) in [
        ("vless.public_key", "PUB_TEST"),
        ("vless.short_id", "12345678"),
        ("vlessgrpc.domain", DOMAIN),
        ("vlessgrpc.certificate", certificate.as_str()),
        ("vlessgrpc.key", key.as_str()),
    ] {
        inv.set_server_secret(&server.id, key, value).await.unwrap();
    }

    let user = User {
        id: UserId("alice".into()),
        uuid: UUID.into(),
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

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    (state, token)
}

async fn fetch(state: &vpnctld::AppState, path: &str, ua: &str) -> String {
    let response = router(state.clone())
        .oneshot(
            Request::builder()
                .uri(path)
                .header("user-agent", ua)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(body.to_vec()).unwrap()
}

fn decode_v2ray(body: &str) -> String {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .expect("v2ray subscription is base64");
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn granted_user_receives_grpc_outbound_in_stock_singbox_json() {
    let dir = TempDir::new().unwrap();
    let (state, token) = seed(&dir).await;
    let body = fetch(
        &state,
        &format!("/sub/{token}?format=sing-box"),
        "sing-box/1.14",
    )
    .await;
    let config: Value = serde_json::from_str(&body).unwrap();
    let outbound = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outbound| outbound["transport"]["type"] == "grpc")
        .expect("granted vless+grpc outbound");
    assert_eq!(outbound["type"], "vless");
    assert_eq!(outbound["server"], DOMAIN);
    assert_eq!(outbound["server_port"], 8445);
    assert_eq!(outbound["uuid"], UUID);
    assert_eq!(outbound["transport"]["service_name"], "vpnctl");
    assert_eq!(outbound["tls"]["enabled"], true);
    assert_eq!(outbound["tls"]["alpn"], serde_json::json!(["h2"]));
    assert_eq!(outbound["tls"]["server_name"], DOMAIN);
    assert!(outbound["tls"].get("reality").is_none());
    assert!(
        outbound.get("flow").is_none(),
        "authenticated TLS must not set a Vision flow"
    );
}

#[tokio::test]
async fn v2ray_subscription_carries_the_standard_grpc_link() {
    let dir = TempDir::new().unwrap();
    let (state, token) = seed(&dir).await;
    let body = fetch(&state, &format!("/sub/{token}"), "v2rayN/7.0").await;
    let links = decode_v2ray(&body);
    assert!(
        links.lines().any(|line| line == LINK),
        "expected the standard gRPC link: {links}"
    );
}

#[tokio::test]
async fn hiding_the_protocol_removes_it_from_both_subscription_formats() {
    let dir = TempDir::new().unwrap();
    let (state, token) = seed(&dir).await;
    let pid = ProtocolId("vless+grpc".into());
    state
        .inv
        .set_server_protocol_hidden(&ServerId("srv".into()), &pid, true)
        .await
        .unwrap();

    let json = fetch(
        &state,
        &format!("/sub/{token}?format=sing-box"),
        "sing-box/1.14",
    )
    .await;
    assert!(!json.contains("\"grpc\""), "hidden protocol leaked: {json}");
    let links = decode_v2ray(&fetch(&state, &format!("/sub/{token}"), "v2rayN/7.0").await);
    assert!(
        !links.contains("serviceName=vpnctl"),
        "hidden protocol leaked: {links}"
    );
    assert!(
        links.lines().any(|line| line.starts_with("vless://")),
        "other granted routes stay: {links}"
    );
}

#[tokio::test]
async fn protocol_denial_removes_grpc_from_the_inbound_and_issued_subscription() {
    let dir = TempDir::new().unwrap();
    let (state, token) = seed(&dir).await;
    let pid = ProtocolId("vless+grpc".into());
    let sid = ServerId("srv".into());
    let uid = UserId("alice".into());
    let server = state.inv.get_server(&sid).await.unwrap().unwrap();
    let secrets = state.inv.list_server_secrets(&sid).await.unwrap();
    let users = state.inv.users_for_server(&sid).await.unwrap();
    let protocols = [state.registry.protocol(&pid).unwrap()];
    let kernel = SingBox::new();
    let unchecked = RenderCtx::new(&server, &secrets);
    assert!(
        kernel
            .render_config(&unchecked, &users, &protocols)
            .is_err()
    );

    for denied in [false, true] {
        state
            .inv
            .set_grant_protocol_override(&uid, &sid, &pid, denied)
            .await
            .unwrap();
        let ctx = RenderCtx::new(&server, &secrets)
            .with_protocol_denials(state.inv.enabled_protocol_denials(&sid).await.unwrap());
        let config: Value =
            serde_json::from_slice(&kernel.render_config(&ctx, &users, &protocols).unwrap())
                .unwrap();
        let inbounds = config["inbounds"].as_array().unwrap();
        if denied {
            assert!(inbounds.is_empty());
        } else {
            assert_eq!(inbounds.len(), 1);
            assert_eq!(inbounds[0]["users"][0]["uuid"], UUID);
        }
        let body = fetch(
            &state,
            &format!("/sub/{token}?format=sing-box"),
            "sing-box/1.14",
        )
        .await;
        let subscription: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            subscription["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|outbound| outbound["transport"]["type"] == "grpc"),
            !denied
        );
    }
}

#[tokio::test]
async fn direct_grpc_ipv6_preserves_tls_service_name_and_other_profiles_byte_equal() {
    use base64::Engine;
    let dir = TempDir::new().unwrap();
    let (state, token) = seed(&dir).await;
    let sid = ServerId("srv".into());
    let device = "a92b915032b48a2ed45ef72f4171e5f4";
    state
        .inv
        .set_vpn_router_device_id(&UserId("alice".into()), device)
        .await
        .unwrap();
    let sub = format!("/sub/{token}?format=sing-box");
    let app_profiles = async || {
        let req = Request::get(format!("/api/v1/app/config/{device}"))
            .header("user-agent", "VPNRouter/2.51.3")
            .header("X-VPNRouter-Capabilities", "detour-v1")
            .body(Body::empty())
            .unwrap();
        let response = router(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(doc["config"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap()
    };
    let original = app_profiles().await;
    let before = fetch(&state, &sub, "sing-box/1.14").await;
    let page = router(state.clone())
        .oneshot(
            Request::get("/admin/servers/srv/setup")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let bytes = page.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&bytes).unwrap();
    let form = html.split_once("id=\"direct-ipv6-grpc\"").unwrap().1;
    let revision = form
        .split_once("name=\"revision\" value=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let post = async |protocol: &str| {
        let req = Request::post("/admin/servers/srv/direct-ipv6")
            .header("host", "localhost")
            .header("origin", "http://localhost")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "protocol={protocol}&revision={revision}&address=2abc:abcd:1234::7"
            )))
            .unwrap();
        router(state.clone()).oneshot(req).await.unwrap().status()
    };
    assert_eq!(post("vless%2Breality").await, StatusCode::CONFLICT);
    assert_eq!(post("vless%2Bgrpc").await, StatusCode::SEE_OTHER);
    let mut expected: Value = serde_json::from_str(&before).unwrap();
    let outs = expected["outbounds"].as_array_mut().unwrap();
    let i = outs
        .iter()
        .position(|o| o["transport"]["type"] == "grpc")
        .unwrap();
    let mut alt = outs[i].clone();
    let name = alt["tag"]
        .as_str()
        .unwrap()
        .replace(" VLESS gRPC ", " IPv6 VLESS gRPC ");
    alt["server"] = "2abc:abcd:1234::7".into();
    alt["tag"] = name.clone().into();
    outs.insert(i + 1, alt);
    outs[0]["outbounds"]
        .as_array_mut()
        .unwrap()
        .insert(i, name.into());
    assert_eq!(
        fetch(&state, &sub, "sing-box/1.14").await,
        expected.to_string()
    );
    let grpc = original
        .lines()
        .find(|line| line.contains("type=grpc"))
        .unwrap();
    let ipv6 = grpc
        .replace("@fixture.example.com:", "@[2abc:abcd:1234::7]:")
        .replace("%20gRPC%20", "%20IPv6%20gRPC%20");
    assert!(ipv6.contains("IPv6") && ipv6.contains("sni=fixture.example.com"));
    assert_eq!(
        app_profiles().await,
        original.replace(grpc, &format!("{grpc}\n{ipv6}"))
    );
    state
        .inv
        .set_server_protocol_hidden(&sid, &ProtocolId("vless+grpc".into()), true)
        .await
        .unwrap();
    assert!(!fetch(&state, &sub, "sing-box/1.14").await.contains("2abc:"));
    assert!(!app_profiles().await.contains("2abc:"));
}
