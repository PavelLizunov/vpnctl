use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{ServerId, UserId};

use vpnctld::router;

use super::common::{TEST_DEVICE_ID, seed_state};

async fn get_with_headers(
    app: axum::Router,
    path: &str,
    user_agent: &str,
    capability: Option<&str>,
) -> (StatusCode, Vec<u8>, String) {
    let mut req = Request::builder()
        .uri(path)
        .header("user-agent", user_agent);
    if let Some(cap) = capability {
        req = req.header("X-VPNRouter-Capabilities", cap);
    }
    let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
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

fn config_blob(body: &[u8]) -> String {
    let body_str = std::str::from_utf8(body).unwrap();
    if body_str.trim_start().starts_with('{') {
        let v: Value = serde_json::from_slice(body).unwrap();
        v.get("config")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        body_str.to_string()
    }
}

fn decode_config_lines(body: &[u8]) -> Vec<String> {
    let b64 = config_blob(body);
    if b64.is_empty() {
        return vec![];
    }
    let decoded = BASE64_STANDARD.decode(b64.as_bytes()).unwrap();
    let s = String::from_utf8(decoded).unwrap();
    if s.is_empty() {
        vec![]
    } else {
        s.split('\n').map(str::to_owned).collect()
    }
}

#[tokio::test]
async fn target_omitted_when_upstream_grant_missing() {
    let dir = TempDir::new().unwrap();
    let state = seed_state(&dir).await;
    state
        .inv
        .set_client_detour_via_as("test", &ServerId("de".into()), Some(&ServerId("is".into())))
        .await
        .unwrap();
    state
        .inv
        .revoke(&UserId("tester-1".into()), &ServerId("is".into()))
        .await
        .unwrap();
    let app = router(state);

    let (status, body, _) = get_with_headers(
        app,
        &format!("/api/v1/app/config/{TEST_DEVICE_ID}"),
        "VPNRouter/1.0",
        Some("detour-v1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let lines = decode_config_lines(&body);
    assert!(
        !lines.iter().any(|l| l.contains("@de.example.com")),
        "target must be omitted when entry grant missing: {lines:?}"
    );
}
