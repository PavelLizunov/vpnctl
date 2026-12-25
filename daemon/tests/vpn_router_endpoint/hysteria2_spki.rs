use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::ServerId;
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
