#[path = "../common/inventory.rs"]
mod inventory;

use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;

use vpnctl_core::{Registry, ServerId, User};
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::{AmneziaWg, Caddy, SingBox, Xray};
use vpnctl_protocols::{Hysteria2, Naive, VlessReality, VlessXhttp, WireGuard};
use vpnctld::AppState;

use crate::fixtures;

pub(crate) const TEST_DEVICE_ID: &str = "a92b915032b48a2ed45ef72f4171e5f4";
pub(crate) const ALT_DEVICE_ID: &str = "deadbeefdeadbeefdeadbeefdeadbeef";
pub(crate) const NAIVE_DEVICE_ID: &str = "b1b2b3b4b5b6b7b8b9b0b1b2b3b4b5b6";
pub(crate) const HY2_DEVICE_ID: &str = "c1c2c3c4c5c6c7c8c9c0c1c2c3c4c5c6";
pub(crate) const PAIR_DEVICE_ID: &str = "d1d2d3d4d5d6d7d8d9d0d1d2d3d4d5d6";
pub(crate) const AWG_DEVICE_ID: &str = "0123456789abcdef0123456789abcdef";
pub(crate) const XHTTP_DEVICE_ID: &str = "abcdef0123456789abcdef0123456789";

pub(crate) fn tester(tuic_password: Option<&str>) -> User {
    fixtures::user(
        "tester-1",
        "11111111-2222-3333-4444-555555555555",
        tuic_password,
    )
}

pub(crate) async fn grant_device(
    inv: &SqliteInventory,
    user: &User,
    device_id: &str,
    servers: &[&str],
) {
    inv.add_user(user).await.unwrap();
    inv.set_vpn_router_device_id(&user.id, device_id)
        .await
        .unwrap();
    for &sid in servers {
        inv.grant(&user.id, &ServerId(sid.into())).await.unwrap();
    }
}

async fn add_reality_server(inv: &SqliteInventory, sid: &str) {
    let server = fixtures::server(
        sid,
        &format!("{sid}.example.com"),
        &["sing-box"],
        &["vless+reality"],
    );
    inv.add_server(&server).await.unwrap();
    inv.set_server_secret(&server.id, "vless.public_key", &format!("PUB_{sid}"))
        .await
        .unwrap();
    inv.set_server_secret(&server.id, "vless.short_id", "12345678")
        .await
        .unwrap();
}

pub(crate) async fn seed_state(dir: &TempDir) -> AppState {
    let inv = inventory::open(dir).await;
    let reg = fixtures::reality_registry();
    for sid in ["de", "is"] {
        add_reality_server(&inv, sid).await;
    }

    let bare_server = fixtures::server(
        "bare",
        "bare.example.com",
        &["sing-box"],
        &["vless+reality"],
    );
    inv.add_server(&bare_server).await.unwrap();

    grant_device(&inv, &tester(None), TEST_DEVICE_ID, &["de", "is", "bare"]).await;

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

pub(crate) async fn get(
    app: axum::Router,
    path: &str,
    user_agent: &str,
) -> (StatusCode, Vec<u8>, String) {
    let resp = fixtures::get_response(app, path, Some(user_agent)).await;
    let status = resp.status();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body.to_vec(), ct)
}

pub(crate) async fn de_in_subscription(app: axum::Router) -> bool {
    let (status, body, _ct) = get(
        app,
        &format!("/api/v1/app/config/{TEST_DEVICE_ID}"),
        "v2rayN/6.62",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let decoded = BASE64_STANDARD.decode(&body).unwrap();
    let s = String::from_utf8(decoded).unwrap();
    s.split('\n').any(|l| l.contains("@de.example.com"))
}

pub(crate) async fn seed_state_with_naive(dir: &TempDir) -> AppState {
    let inv = inventory::open(dir).await;
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_kernel(Box::new(Caddy::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(Naive::new())).unwrap();

    add_reality_server(&inv, "de").await;

    let cdn = fixtures::server("cdn", "cdn.example.com", &["caddy"], &["naive"]);
    inv.add_server(&cdn).await.unwrap();
    inv.set_server_secret(&cdn.id, "naive.domain", "cdn.example.com")
        .await
        .unwrap();
    inv.set_server_display_name(&cdn.id, Some("Latvia"))
        .await
        .unwrap();

    grant_device(
        &inv,
        &tester(Some("NAIVE_TEST_PW")),
        NAIVE_DEVICE_ID,
        &["de", "cdn"],
    )
    .await;

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

pub(crate) async fn subscription_lines(app: axum::Router, device_id: &str) -> Vec<String> {
    subscription_lines_for_ua(app, device_id, "v2rayN/6.62").await
}

pub(crate) async fn subscription_lines_for_ua(
    app: axum::Router,
    device_id: &str,
    ua: &str,
) -> Vec<String> {
    let (status, body, _ct) = get(app, &format!("/api/v1/app/config/{device_id}"), ua).await;
    assert_eq!(status, StatusCode::OK);
    let body_str = String::from_utf8(body).unwrap();
    let b64 = if body_str.trim_start().starts_with('{') {
        let v: Value = serde_json::from_str(&body_str).unwrap();
        v.get("config")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        body_str
    };
    let decoded = BASE64_STANDARD.decode(b64.as_bytes()).unwrap();
    String::from_utf8(decoded)
        .unwrap()
        .split('\n')
        .map(str::to_owned)
        .collect()
}

pub(crate) async fn seed_state_with_hy2(dir: &TempDir) -> AppState {
    seed_hy2_opts(dir, Some("HY2_TEST_PW"), true).await
}

pub(crate) async fn seed_hy2_opts(
    dir: &TempDir,
    tuic_password: Option<&str>,
    obfs: bool,
) -> AppState {
    let inv = inventory::open(dir).await;
    let mut reg = fixtures::reality_registry();
    reg.register_protocol(Box::new(Hysteria2::new())).unwrap();

    add_reality_server(&inv, "de").await;

    let hy = fixtures::server("hy", "hy.example.com", &["sing-box"], &["hysteria2"]);
    inv.add_server(&hy).await.unwrap();
    inv.set_server_secret(&hy.id, "tls.cert_sha256", &"ab".repeat(32))
        .await
        .unwrap();
    inv.set_server_display_name(&hy.id, Some("Latvia"))
        .await
        .unwrap();
    if obfs {
        inv.set_server_secret(&hy.id, "hysteria2.obfs.password", "OBFSPW123")
            .await
            .unwrap();
    }

    grant_device(&inv, &tester(tuic_password), HY2_DEVICE_ID, &["de", "hy"]).await;

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

pub(crate) async fn seed_state_with_paired_node(dir: &TempDir) -> AppState {
    let inv = inventory::open(dir).await;
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_kernel(Box::new(Caddy::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(Naive::new())).unwrap();
    reg.register_protocol(Box::new(Hysteria2::new())).unwrap();

    let cdn = fixtures::server(
        "cdn",
        "213.155.15.93",
        &["caddy", "sing-box"],
        &["naive", "hysteria2"],
    );
    inv.add_server(&cdn).await.unwrap();
    inv.set_server_secret(&cdn.id, "tls.cert_sha256", &"ab".repeat(32))
        .await
        .unwrap();
    inv.set_server_secret(&cdn.id, "naive.domain", "cdn.example.com")
        .await
        .unwrap();
    inv.set_server_secret(&cdn.id, "hysteria2.obfs.password", "OBFS")
        .await
        .unwrap();
    inv.set_server_display_name(&cdn.id, Some("Latvia"))
        .await
        .unwrap();
    inv.set_server_udp_pair_enabled(&cdn.id, true)
        .await
        .unwrap();

    grant_device(&inv, &tester(Some("PW")), PAIR_DEVICE_ID, &["cdn"]).await;

    let (state, _w) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

pub(crate) async fn add_legacy_awg(inv: &SqliteInventory) -> ServerId {
    let aw = fixtures::server("aw", "203.0.113.50", &["amneziawg"], &["wireguard"]);
    inv.add_server(&aw).await.unwrap();
    for (k, v) in [
        (
            "wireguard.server_public_key",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
        ("amneziawg.jc", "7"),
        ("amneziawg.jmin", "60"),
        ("amneziawg.jmax", "140"),
        ("amneziawg.s1", "30"),
        ("amneziawg.s2", "90"),
        ("amneziawg.h1", "1111111111"),
        ("amneziawg.h2", "2022222222"),
        ("amneziawg.h3", "333333333"),
        ("amneziawg.h4", "444444444"),
    ] {
        inv.set_server_secret(&aw.id, k, v).await.unwrap();
    }
    aw.id
}

pub(crate) fn legacy_awg_user() -> User {
    User {
        wireguard_pubkey: Some("qXFvJL5KLmM3Of9hVo5GmJ4n0LB9rWYfV4ZE1XGZJks=".into()),
        wireguard_private: Some("0000000000000000000000000000000000000000000=".into()),
        ..tester(None)
    }
}

pub(crate) async fn seed_state_with_awg(dir: &TempDir) -> AppState {
    let inv = inventory::open(dir).await;
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_kernel(Box::new(AmneziaWg::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(WireGuard::new())).unwrap();

    add_reality_server(&inv, "de").await;
    let aw = add_legacy_awg(&inv).await;
    inv.set_server_display_name(&aw, Some("Iceland"))
        .await
        .unwrap();

    grant_device(&inv, &legacy_awg_user(), AWG_DEVICE_ID, &["de", &aw.0]).await;

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

pub(crate) async fn seed_state_with_xhttp(dir: &TempDir) -> AppState {
    let inv = inventory::open(dir).await;
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_kernel(Box::new(Xray::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(VlessXhttp::new())).unwrap();

    add_reality_server(&inv, "de").await;

    let xr = fixtures::server("xr", "203.0.113.60", &["xray"], &["vless+xhttp"]);
    inv.add_server(&xr).await.unwrap();
    for (k, v) in [
        ("vless.public_key", "PUB_xr"),
        ("vless.private_key", "PRIV_xr"),
        ("vless.short_id", "abcdef12"),
        ("vless.sni", "yahoo.com"),
        ("vlessxhttp.path", "somepath"),
    ] {
        inv.set_server_secret(&xr.id, k, v).await.unwrap();
    }
    inv.set_server_display_name(&xr.id, Some("Iceland"))
        .await
        .unwrap();

    grant_device(&inv, &tester(None), XHTTP_DEVICE_ID, &["de", "xr"]).await;

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum AwgProfile {
    V2,
    V3,
    Dual,
}

pub(crate) async fn seed_modern_awg(dir: &TempDir, profile: AwgProfile) -> AppState {
    let inv = inventory::open(dir).await;
    let mut reg = fixtures::reality_registry();
    let (v2, v3, label) = match profile {
        AwgProfile::V2 => (true, false, "Iceland2"),
        AwgProfile::V3 => (false, true, "Iceland3"),
        AwgProfile::Dual => (true, true, "Iceland Dual"),
    };
    let mut protocols = Vec::new();
    if v2 {
        reg.register_protocol(Box::new(vpnctl_protocols::AmneziaWg2::new()))
            .unwrap();
        protocols.push("amneziawg2");
    }
    if v3 {
        reg.register_protocol(Box::new(vpnctl_protocols::AmneziaWg3::new()))
            .unwrap();
        protocols.push("amneziawg3");
    }

    add_reality_server(&inv, "de").await;
    let node = fixtures::server("is-new", "203.0.113.60", &["sing-box"], &protocols);
    inv.add_server(&node).await.unwrap();
    for protocol in protocols {
        for (key, value) in [
            (
                "server_public_key",
                "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
            ),
            (
                "server_private_key",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            ),
            (
                "profile_seed",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            ),
        ] {
            inv.set_server_secret(&node.id, &format!("{protocol}.{key}"), value)
                .await
                .unwrap();
        }
    }
    if v3 {
        inv.set_server_secret(
            &node.id,
            "amneziawg3.header_protection_key",
            "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY=",
        )
        .await
        .unwrap();
    }
    inv.set_server_display_name(&node.id, Some(label))
        .await
        .unwrap();

    let user = User {
        wireguard_pubkey: Some("qXFvJL5KLmM3Of9hVo5GmJ4n0LB9rWYfV4ZE1XGZJks=".into()),
        wireguard_private: Some("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=".into()),
        ..tester(None)
    };
    grant_device(&inv, &user, AWG_DEVICE_ID, &["de", "is-new"]).await;

    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}
