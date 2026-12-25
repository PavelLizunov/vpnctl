//! Exercise the real HTTP routes, grants and serializers without any external requests.
use super::*;
use crate::handlers::vpnrouter_reports::sha256_hex;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use serde_json::json;
use std::{net::SocketAddr, sync::Arc};
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

const NOW: i64 = 1_700_006_400 + 3_600;
const PEER: &str = "192.0.2.1:45000";
const ISSUED: &str = "8.8.8.8";
const HIDDEN: &str = "1.1.1.1";
const HEADER: &str = "x-vpnrouter-auto-hints";

async fn get(
    app: &axum::Router,
    path: &str,
    agent: &str,
    capability: &str,
    peer: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let request = Request::get(path)
        .extension(ConnectInfo(peer.parse::<SocketAddr>().unwrap()))
        .header(header::USER_AGENT, agent)
        .header("x-vpnrouter-capabilities", capability)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let mut bytes = to_bytes(body, 1 << 20).await.unwrap().to_vec();
    // The JSON wrapper carries the wall clock. Compare its encoded config bytes.
    if path.starts_with("/api/v1/app/config/") {
        let wrapper: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        bytes = wrapper["config"]
            .as_str()
            .unwrap_or_default()
            .as_bytes()
            .to_vec();
    }
    (parts.status, parts.headers, bytes)
}

#[tokio::test]
async fn voluntary_reports_only_reorder_checks_for_the_currently_issued_profiles() {
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("test.db"))
        .await
        .unwrap();
    let user = User {
        id: UserId("fixture".into()),
        uuid: vpnctl_crypto::gen_uuid(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_user(&user).await.unwrap();
    let device = format!("{:032x}", 123);
    inv.set_vpn_router_device_id(&user.id, &device)
        .await
        .unwrap();
    let token = inv
        .get_user(&user.id)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    for (id, address) in [("visible", ISSUED), ("hidden", HIDDEN)] {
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
        inv.set_server_secret(&server.id, "vless.public_key", "FIXTURE")
            .await
            .unwrap();
        inv.set_server_secret(&server.id, "vless.short_id", "12345678")
            .await
            .unwrap();
        if address == ISSUED {
            inv.grant(&user.id, &server.id).await.unwrap();
        }
    }
    let (mut state, writer) = crate::app::make_app_state_with_rate_limiter(
        inv,
        Arc::new(crate::app::build_registry().unwrap()),
        Arc::new(crate::rate_limit::RateLimiter::new(
            30.0,
            1.0,
            std::time::Duration::from_secs(300),
        )),
    );
    let (access_tx, mut access_rx) = tokio::sync::mpsc::channel(32);
    state.access_log_tx = access_tx;
    state.geo =
        crate::geoip::GeoLookup::test_network(PEER.parse::<SocketAddr>().unwrap().ip(), 65011);
    state.auto_hints = Arc::new(AutoHints {
        fixed_time: Some(NOW),
        ..Default::default()
    });
    let app = crate::app::router(state.clone());
    let code = sha256_hex(ISSUED.as_bytes());
    let hidden = sha256_hex(HIDDEN.as_bytes());
    for _ in 0..5 {
        for node in [&code, &hidden] {
            state.auto_hints.observe(
                NOW - 900,
                Source::Manual,
                65011,
                node,
                "vless",
                "direct",
                Some(true),
            );
        }
        state.auto_hints.observe(
            NOW - 900,
            Source::Probe,
            65011,
            &code,
            "vless",
            "direct",
            Some(false),
        );
    }
    state.auto_hints.observe(
        NOW,
        Source::Manual,
        65011,
        &hidden,
        "vless",
        "direct",
        Some(true),
    );
    let submit = |path: &'static str, result: &'static str| {
        let request = Request::post(path)
            .extension(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()))
            .header(header::CONTENT_TYPE,"application/json")
            .body(Body::from(json!({"schema":1, "node":code, "protocol":"vless", "route":"direct","result":result}).to_string())).unwrap();
        app.clone().oneshot(request)
    };
    assert_eq!(
        submit("/api/v1/vpnrouter/quality", "verified")
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    assert!(access_rx.try_recv().is_err());
    let cap = "detour-v1, auto-hints-v1";
    let path = format!("/sub/{token}");
    for url in [
        &path,
        &format!("/api/v1/sub/{token}"),
        &format!("/api/v1/app/config/{device}"),
    ] {
        let (status, old, before) = get(&app, url, "VPNRouter", "detour-v1", PEER).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!before.is_empty());
        assert!(!old.contains_key(HEADER));
        let (status, headers, after) = get(&app, url, "VPNRouter", cap, PEER).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(before, after);
        assert_eq!(
            headers[HEADER].to_str().unwrap(),
            format!("v1;{code}:vless:+")
        );
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        assert!(
            headers[header::VARY]
                .to_str()
                .unwrap()
                .contains("X-VPNRouter-Capabilities")
        );
    }
    for (agent, peer) in [
        ("OtherVPNRouter", PEER),
        ("VPNRouter", "192.0.2.2:45000"),
        ("VPNRouter", "8.8.8.8:45000"),
    ] {
        let (status, headers, _) = get(&app, &path, agent, cap, peer).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!headers.contains_key(HEADER));
    }
    assert_eq!(
        submit("/api/v1/vpnrouter/probes", "failed")
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let (status, headers, _) = get(&app, &path, "VPNRouter", cap, PEER).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !headers.contains_key(HEADER),
        "opposing probe verdict should cancel the manual signal"
    );
    let (status, headers, _) = get(&app, "/sub/no-such-token", "VPNRouter", cap, PEER).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key(HEADER));
    writer.abort();
}
