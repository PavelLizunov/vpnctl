use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{ProtocolId, ServerId, UserId};
use vpnctld::{AppState, rate_limit::RateLimiter, router};

use crate::common::{HY2_DEVICE_ID, seed_hy2_opts};

const UA: &str = "VPNRouter/2.4.1";
const CAP: &str = "hy2-spki-v1";
const SPKI: &str = "observed.tls.cert_public_key_sha256";

async fn fixture(dir: &TempDir, password: Option<&str>, obfs: bool) -> AppState {
    let mut state = seed_hy2_opts(dir, password, obfs).await;
    state.rate_limiter = Arc::new(RateLimiter::new(100.0, 0.0, Duration::from_secs(60)));
    state
}

async fn payload(state: &AppState, ua: &str, cap: &str) -> String {
    let mut builder = Request::builder()
        .uri(format!("/api/v1/app/config/{HY2_DEVICE_ID}"))
        .header("user-agent", ua);
    if !cap.is_empty() {
        builder = builder.header("X-VPNRouter-Capabilities", cap);
    }
    let response = router(state.clone())
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let blob = if body.starts_with(b"{") {
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        v["config"].as_str().unwrap_or_default().to_owned()
    } else {
        String::from_utf8(body.to_vec()).unwrap()
    };
    String::from_utf8(STANDARD.decode(blob).unwrap()).unwrap()
}

async fn secret(state: &AppState, key: &str, value: &str) {
    state
        .inv
        .set_server_secret(&ServerId("hy".into()), key, value)
        .await
        .unwrap();
}

#[tokio::test]
async fn hy2_capability_appends_direct_uri_and_preserves_other_bytes() {
    let dir = TempDir::new().unwrap();
    let state = fixture(&dir, Some("fixture"), true).await;
    let sid = ServerId("hy".into());
    state
        .inv
        .set_server_display_name(&sid, Some("Flint"))
        .await
        .unwrap();
    state
        .inv
        .update_server_address(&sid, "192.0.2.1", 22, "root")
        .await
        .unwrap();
    secret(&state, "hysteria2.public_port", "23456").await;
    secret(&state, "hysteria2.obfs.password", "pepper").await;
    let baseline = payload(&state, UA, "").await;
    assert!(baseline.starts_with("vless://"));
    assert_eq!(baseline.lines().count(), 1);
    assert_eq!(payload(&state, UA, CAP).await, baseline);
    secret(&state, SPKI, &"CD".repeat(32)).await;
    for (ua, cap) in [
        (UA, ""),
        (UA, "hy2-spki-v10"),
        ("v2rayN/6.62", CAP),
        ("Mozilla/5.0", CAP),
    ] {
        assert_eq!(payload(&state, ua, cap).await, baseline);
    }
    let expected = format!(
        "{baseline}\nhysteria2://fixture@192.0.2.1:23456/?spkiSHA256={}&obfs=salamander&obfs-password=pepper#Flint%20HY2%20~tester-1",
        "cd".repeat(32)
    );
    for ua in [UA, "VPNRouter/2.4.1 v2rayN/6.62"] {
        assert_eq!(
            payload(&state, ua, "future-v1, hy2-spki-v1")
                .await
                .as_bytes(),
            expected.as_bytes()
        );
    }
}

#[tokio::test]
async fn hy2_requires_both_observations_and_a_usable_port() {
    let dir = TempDir::new().unwrap();
    let state = fixture(&dir, Some("a@b:#"), false).await;
    let sid = ServerId("hy".into());
    state
        .inv
        .update_server_address(&sid, "2001:db8::1", 22, "root")
        .await
        .unwrap();
    let baseline = payload(&state, UA, "").await;
    for key in [SPKI, "tls.cert_sha256"] {
        for invalid in ["", &"ab".repeat(31), &"zz".repeat(32), &"ab".repeat(33)] {
            secret(&state, key, invalid).await;
            assert_eq!(payload(&state, UA, CAP).await, baseline);
        }
        secret(&state, key, &"ab".repeat(32)).await;
    }
    let expected = format!(
        "{baseline}\nhysteria2://a%40b%3A%23@[2001:db8::1]:8444/?spkiSHA256={}#Latvia%20HY2%20~tester-1",
        "ab".repeat(32)
    );
    assert_eq!(payload(&state, UA, CAP).await, expected);
    state
        .inv
        .set_server_display_name(&sid, Some("Été #%&?"))
        .await
        .unwrap();
    secret(&state, "tls.server_name", "edge.example.org").await;
    assert_eq!(
        payload(&state, UA, CAP).await,
        expected.replace(
            "#Latvia",
            "&sni=edge.example.org#%C3%89t%C3%A9%20%23%25%26%3F"
        )
    );
    for invalid in ["0", "65536", "12 34"] {
        secret(&state, "hysteria2.public_port", invalid).await;
        assert_eq!(payload(&state, UA, CAP).await, baseline);
    }
    let no_password = TempDir::new().unwrap();
    let other = fixture(&no_password, None, false).await;
    secret(&other, SPKI, &"cd".repeat(32)).await;
    assert_eq!(
        payload(&other, UA, CAP).await,
        payload(&other, UA, "").await
    );
}

#[tokio::test]
async fn hy2_respects_permissions_suppression_and_routing() {
    let dir = TempDir::new().unwrap();
    let state = fixture(&dir, Some("fixture"), true).await;
    let inv = &state.inv;
    let sid = ServerId("hy".into());
    let user = UserId("tester-1".into());
    let pid = ProtocolId("hysteria2".into());
    secret(&state, SPKI, &"cd".repeat(32)).await;
    let baseline = payload(&state, UA, "").await;
    let full = payload(&state, UA, CAP).await;
    assert!(full.contains("hysteria2://"));
    inv.set_server_protocol_hidden(&sid, &pid, true)
        .await
        .unwrap();
    assert_eq!(payload(&state, UA, CAP).await, baseline);
    inv.set_server_protocol_hidden(&sid, &pid, false)
        .await
        .unwrap();
    inv.set_grant_protocol_override(&user, &sid, &pid, true)
        .await
        .unwrap();
    assert_eq!(payload(&state, UA, CAP).await, baseline);
    inv.set_grant_protocol_override(&user, &sid, &pid, false)
        .await
        .unwrap();
    inv.set_client_detour_via_as("test", &sid, Some(&ServerId("de".into())))
        .await
        .unwrap();
    assert!(
        !payload(&state, UA, "detour-v1, hy2-spki-v1")
            .await
            .contains("hysteria2://")
    );
    inv.set_client_detour_via_as("test", &sid, None)
        .await
        .unwrap();
    inv.set_server_auto_suppress(&sid, true).await.unwrap();
    inv.set_server_suppressed(&sid, true).await.unwrap();
    assert_eq!(payload(&state, UA, CAP).await, baseline);
    inv.set_server_suppressed(&sid, false).await.unwrap();
    assert_eq!(payload(&state, UA, CAP).await, full);
    inv.revoke(&user, &sid).await.unwrap();
    assert_eq!(payload(&state, UA, CAP).await, baseline);
    inv.grant(&user, &sid).await.unwrap();
    inv.set_user_disabled(&user, true).await.unwrap();
    assert!(payload(&state, UA, CAP).await.is_empty());
}
