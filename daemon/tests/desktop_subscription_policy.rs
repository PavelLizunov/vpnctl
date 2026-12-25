#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Contract tests for the per-server desktop subscription policy.
//!
//! A server can be pinned to a minimum VPNRouter desktop core build. While the
//! pin is set, the node must stay out of every ordinary subscription surface
//! and must reach `/api/v1/app/config/{device_id}` only for a granted device
//! whose VPNRouter identity headers report the pinned core or any newer
//! canonical managed core. Clearing the pin returns the node to ordinary
//! behaviour.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use http_body_util::BodyExt;
use serde_json::Value;

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::VlessReality;
use vpnctld::rate_limit::RateLimiter;
use vpnctld::{AppState, router};

const DEVICE_ID: &str = "a92b915032b48a2ed45ef72f4171e5f4";
const OPEN_ONLY_DEVICE_ID: &str = "deadbeefdeadbeefdeadbeefdeadbeef";
const REQUIRED_CORE: &str = "1.14.4-vpnctl.4";
const LOCKED_SERVER: &str = "desk-locked";
const OPEN_SERVER: &str = "desk-open";

const PLATFORM_HEADER: &str = "x-vpnrouter-platform";
const CORE_HEADER: &str = "x-vpnrouter-core-version";
const SAME_ORIGIN_HOST: &str = "localhost";
const USER_AGENT_HEADER: &str = "user-agent";
const DESKTOP_UA: &str = "VPNRouter";
const BROWSER_UA: &str = "Mozilla/5.0 Firefox/138.0";
const LEGACY_UA: &str = "v2rayN/6.62";

type Headers<'a> = Vec<(&'a str, &'a str)>;

async fn seed(dir: &TempDir) -> (AppState, String) {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut registry = Registry::new();
    registry.register_kernel(Box::new(SingBox::new())).unwrap();
    registry
        .register_protocol(Box::new(VlessReality::new()))
        .unwrap();

    for server_id in [LOCKED_SERVER, OPEN_SERVER] {
        let server = Server {
            id: ServerId(server_id.into()),
            address: format!("{server_id}.example.com"),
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
        inv.set_server_secret(&server.id, "vless.public_key", &format!("PUB_{server_id}"))
            .await
            .unwrap();
        inv.set_server_secret(&server.id, "vless.short_id", "12345678")
            .await
            .unwrap();
    }

    let granted = User {
        id: UserId("desktop-tester".into()),
        uuid: "11111111-2222-3333-4444-555555555555".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_user(&granted).await.unwrap();
    inv.set_vpn_router_device_id(&granted.id, DEVICE_ID)
        .await
        .unwrap();
    for server_id in [LOCKED_SERVER, OPEN_SERVER] {
        inv.grant(&granted.id, &ServerId(server_id.into()))
            .await
            .unwrap();
    }

    // Registered device with a grant on the unrestricted node only. The policy
    // node must never appear for it, no matter how exact its identity headers.
    let open_only = User {
        id: UserId("desktop-open-only".into()),
        uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_user(&open_only).await.unwrap();
    inv.set_vpn_router_device_id(&open_only.id, OPEN_ONLY_DEVICE_ID)
        .await
        .unwrap();
    inv.grant(&open_only.id, &ServerId(OPEN_SERVER.into()))
        .await
        .unwrap();

    let sub_token = inv
        .get_user(&granted.id)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();

    let limiter = Arc::new(RateLimiter::new(100.0, 0.0, Duration::from_secs(60)));
    let (state, _writer) =
        vpnctld::make_app_state_with_rate_limiter(inv, Arc::new(registry), limiter);
    (state, sub_token)
}

fn form_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

async fn post_core_version(
    state: &AppState,
    server: &str,
    core_version: &str,
) -> (StatusCode, Option<String>) {
    let response = router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/servers/{server}/desktop-subscription"))
                .header(header::HOST, SAME_ORIGIN_HOST)
                .header(header::ORIGIN, format!("http://{SAME_ORIGIN_HOST}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "core_version={}",
                    form_encode(core_version)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (status, location)
}

fn assert_setup_redirect(status: StatusCode, location: Option<String>, server: &str) {
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "saving the desktop core must redirect"
    );
    let location = location.expect("303 must carry a Location header");
    let path = location
        .split(['?', '#'])
        .next()
        .unwrap_or(location.as_str());
    assert_eq!(
        path,
        format!("/admin/servers/{server}/setup"),
        "saving the desktop core must land on the server setup page"
    );
}

async fn pin_locked(state: &AppState) {
    let (status, location) = post_core_version(state, LOCKED_SERVER, REQUIRED_CORE).await;
    assert_setup_redirect(status, location, LOCKED_SERVER);
}

async fn get_with_headers(
    state: &AppState,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut request = Request::builder().uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = router(state.clone())
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let response_headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, response_headers, body.to_vec())
}

async fn app_config(
    state: &AppState,
    device_id: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Vec<u8>) {
    let (status, _headers, body) =
        get_with_headers(state, &format!("/api/v1/app/config/{device_id}"), headers).await;
    (status, body)
}

/// Reads the base64 link list out of an app-config response, accepting both
/// the raw (VPN client UA) and JSON-wrapped (browser UA) shapes.
fn app_config_lines(body: &[u8]) -> Vec<String> {
    let raw = std::str::from_utf8(body).expect("app config body must be utf-8");
    let encoded = if raw.trim_start().starts_with('{') {
        let value: Value = serde_json::from_str(raw).expect("app config wrapper must be JSON");
        value
            .get("config")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    } else {
        raw.trim().to_owned()
    };
    let decoded = BASE64_STANDARD
        .decode(encoded.as_bytes())
        .unwrap_or_else(|_| encoded.clone().into_bytes());
    String::from_utf8(decoded)
        .expect("decoded app config must be utf-8")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn server_visible(lines: &[String], server: &str) -> bool {
    let host = format!("{server}.example.com");
    lines.iter().any(|line| line.contains(&host))
}

fn assert_server_presence(lines: &[String], server: &str, expected: bool, context: &str) {
    assert_eq!(
        server_visible(lines, server),
        expected,
        "{context}: unexpected presence for {server} in {lines:?}"
    );
}

async fn assert_app_config_presence(
    state: &AppState,
    device_id: &str,
    headers: &[(&str, &str)],
    locked_visible: bool,
    context: &str,
) {
    let (status, body) = app_config(state, device_id, headers).await;
    assert_eq!(status, StatusCode::OK, "{context}");
    let lines = app_config_lines(&body);
    assert_server_presence(&lines, OPEN_SERVER, true, context);
    assert_server_presence(&lines, LOCKED_SERVER, locked_visible, context);
}

#[tokio::test]
async fn desktop_identity_mismatches_hide_only_the_policy_server() {
    let dir = TempDir::new().unwrap();
    let (state, _token) = seed(&dir).await;
    pin_locked(&state).await;

    let mismatches: Vec<(&str, Headers<'_>)> = vec![
        (
            "missing platform and core headers",
            vec![(USER_AGENT_HEADER, DESKTOP_UA)],
        ),
        (
            "missing platform header",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
        (
            "missing core version header",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
            ],
        ),
        (
            "old core version",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, "1.14.4-vpnctl.2"),
            ],
        ),
        (
            "older base version with a newer fork revision",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, "1.14.3-vpnctl.99"),
            ],
        ),
        (
            "malformed core version without a fork revision",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, "1.14.4"),
            ],
        ),
        (
            "malformed core version with a zero fork revision",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, "1.15.0-vpnctl.0"),
            ],
        ),
        (
            "malformed core version with a revision suffix",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, "1.15.0-vpnctl.10x"),
            ],
        ),
        (
            "malformed core version with a leading zero",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, "1.015.0-vpnctl.1"),
            ],
        ),
        (
            "android platform",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "android"),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
        (
            "unsupported platform",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "ios"),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
        (
            "duplicate platform header",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
        (
            "duplicate core version header",
            vec![
                (USER_AGENT_HEADER, DESKTOP_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, REQUIRED_CORE),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
        (
            "browser user agent",
            vec![
                (USER_AGENT_HEADER, BROWSER_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
        (
            "generic VPN client user agent",
            vec![
                (USER_AGENT_HEADER, LEGACY_UA),
                (PLATFORM_HEADER, "windows"),
                (CORE_HEADER, REQUIRED_CORE),
            ],
        ),
    ];

    for (label, headers) in &mismatches {
        assert_app_config_presence(&state, DEVICE_ID, headers, false, label).await;
    }
}
