#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::HeaderMap;
use serde_json::{Value, json};

use super::spec_support::Fixture;

fn assert_keys(value: &Value, expected: &[&str]) {
    let mut actual: Vec<_> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

fn assert_safe_headers(headers: &HeaderMap) {
    assert!(
        headers
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .split(',')
            .any(|directive| directive.trim().eq_ignore_ascii_case("no-store"))
    );
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers["referrer-policy"], "no-referrer");
}

fn assert_node_contract(node: &Value) {
    assert_keys(
        node,
        &[
            "endpoint_host",
            "country_iso",
            "memory_total_mib",
            "memory_available_mib",
            "load_1min_x100",
            "activity_level",
            "observed_at",
            "age_seconds",
            "freshness",
        ],
    );
    assert!(node["endpoint_host"].is_string());
    if !node["country_iso"].is_null() {
        let country = node["country_iso"].as_str().unwrap();
        assert_eq!(country.len(), 2);
        assert!(country.bytes().all(|letter| letter.is_ascii_uppercase()));
    }
    for field in [
        "memory_total_mib",
        "memory_available_mib",
        "load_1min_x100",
        "observed_at",
    ] {
        assert!(node[field].is_null() || node[field].as_i64().is_some());
    }
    assert!(node["age_seconds"].is_null() || node["age_seconds"].as_u64().is_some());
    assert!(matches!(
        node["freshness"].as_str(),
        Some("unknown" | "fresh" | "stale")
    ));
}

async fn metadata(fixture: &Fixture, path: &str) -> Value {
    let before = fixture.now();
    let (status, headers, body) = fixture.request(path).await;
    let after = fixture.now();
    assert_eq!(status.as_u16(), 200, "metadata request {path}");
    assert_safe_headers(&headers);
    assert_eq!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap(),
        "application/json"
    );
    assert_keys(
        &body,
        &["schema", "generated_at", "max_age_seconds", "nodes"],
    );
    assert_eq!(body["schema"], 1);
    let generated_at = body["generated_at"].as_i64().unwrap();
    assert!(generated_at >= before && generated_at <= after);
    assert_eq!(body["max_age_seconds"], fixture.ttl());
    for node in body["nodes"].as_array().unwrap() {
        assert_node_contract(node);
    }
    body
}

async fn unauthorized(fixture: &Fixture, path: &str) -> Value {
    let (status, headers, body) = fixture.request(path).await;
    assert_eq!(status.as_u16(), 401, "unauthorized request {path}");
    assert_safe_headers(&headers);
    body
}

fn only_node(body: &Value) -> &Value {
    let nodes = body["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 1);
    &nodes[0]
}

#[tokio::test]
async fn disabled_users_cannot_authenticate_with_either_identity() {
    let fixture = Fixture::new().await;
    let disabled = fixture.user(true).await;
    let node = fixture.node("192.0.2.10", true, "vpn-exit").await;
    fixture.grant(&disabled, &node).await;
    let generic = unauthorized(
        &fixture,
        "/api/v1/app/node-status/device/not-a-valid-credential",
    )
    .await;
    assert_eq!(
        unauthorized(
            &fixture,
            &format!("/api/v1/app/node-status/device/{}", disabled.device_id)
        )
        .await,
        generic
    );
    assert_eq!(
        unauthorized(
            &fixture,
            &format!(
                "/api/v1/app/node-status/subscription/{}",
                disabled.sub_token
            )
        )
        .await,
        generic
    );
}

#[tokio::test]
async fn a_users_projection_contains_only_that_users_granted_nodes() {
    let fixture = Fixture::new().await;
    let user = fixture.user(false).await;
    let other = fixture.user(false).await;
    let own = fixture.node("192.0.2.12", true, "vpn-exit").await;
    let others = fixture.node("192.0.2.13", true, "vpn-exit").await;
    fixture.grant(&user, &own).await;
    fixture.grant(&other, &others).await;
    let own_body = metadata(
        &fixture,
        &format!("/api/v1/app/node-status/device/{}", user.device_id),
    )
    .await;
    let other_body = metadata(
        &fixture,
        &format!("/api/v1/app/node-status/subscription/{}", other.sub_token),
    )
    .await;
    assert_eq!(only_node(&own_body)["endpoint_host"], "192.0.2.12");
    assert_eq!(only_node(&other_body)["endpoint_host"], "192.0.2.13");
}

#[tokio::test]
async fn revoked_grants_disappear_from_both_identity_projections() {
    let fixture = Fixture::new().await;
    let user = fixture.user(false).await;
    let node = fixture.node("192.0.2.14", true, "vpn-exit").await;
    fixture.grant(&user, &node).await;
    let before = metadata(
        &fixture,
        &format!("/api/v1/app/node-status/device/{}", user.device_id),
    )
    .await;
    assert_eq!(only_node(&before)["endpoint_host"], "192.0.2.14");
    fixture.revoke(&user, &node).await;
    for path in [
        format!("/api/v1/app/node-status/device/{}", user.device_id),
        format!("/api/v1/app/node-status/subscription/{}", user.sub_token),
    ] {
        assert_eq!(metadata(&fixture, &path).await["nodes"], json!([]));
    }
}
