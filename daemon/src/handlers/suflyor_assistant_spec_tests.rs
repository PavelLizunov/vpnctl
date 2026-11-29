#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, mpsc};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

use super::nina_assistant::Gateway;
use super::suflyor_assistant::router;

const IDENTITY: &str = "x-vpnctl-identity";
const PATH: &str = "/api/v1/assistant/suflyor";
const DIAGNOSE_PATH: &str = "/api/v1/assistant/diagnose";
const SESSION_HEADER: &str = "x-opencode-session";
const COMPLETIONS_PATH: &str = "/synthetic/chat/completions";
const GO_MODEL: &str = "deepseek-v4.1-flash";
const GATEWAY_KEY: &str = "synthetic-suflyor-gateway-key";
const UPSTREAM_RETRY_AFTER: &str = "16542";
const OUTPUT_TOKENS: u32 = 2048;
const USER_NUMBER: u32 = 0xab;
const CHOICES: [&str; 4] = [
    "use_installed",
    "strata_sq10",
    "strata_sq15",
    "connect_server",
];

struct Fixture {
    app: Router,
    inventory: SqliteInventory,
    writer: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}

impl Fixture {
    async fn new(gateway: Option<Gateway>) -> Self {
        Self::with_routes(router(gateway)).await
    }

    async fn with_routes(routes: Router<crate::app::AppState>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let inventory = SqliteInventory::open(&directory.path().join("inventory.db"))
            .await
            .unwrap();
        let registry = Arc::new(crate::app::build_registry().unwrap());
        let (state, writer) = crate::app::make_app_state_for_tests(inventory.clone(), registry);
        Self {
            app: routes.with_state(state),
            inventory,
            writer,
            _directory: directory,
        }
    }

    async fn user(&self, number: u32, disabled: bool) -> User {
        let user = User {
            id: UserId(format!("synthetic-suflyor-user-{number}")),
            uuid: vpnctl_crypto::gen_uuid(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some(subscription_token(number)),
            vpn_router_device_id: Some(format!("{number:032x}")),
            disabled,
        };
        self.inventory.add_user(&user).await.unwrap();
        user
    }

    async fn send(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

struct Upstream {
    calls: mpsc::Receiver<(HeaderMap, Value)>,
    server: tokio::task::JoinHandle<()>,
}

impl Upstream {
    async fn start((status, body): (StatusCode, Value)) -> (Self, Gateway) {
        let (record, calls) = mpsc::channel();
        let app = Router::new().route(
            COMPLETIONS_PATH,
            post(move |headers: HeaderMap, Json(payload): Json<Value>| {
                let record = record.clone();
                let body = body.clone();
                async move {
                    record.send((headers, payload)).unwrap();
                    let mut response = (status, Json(body)).into_response();
                    response
                        .headers_mut()
                        .insert(RETRY_AFTER, HeaderValue::from_static(UPSTREAM_RETRY_AFTER));
                    response
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://{}{COMPLETIONS_PATH}",
            listener.local_addr().unwrap()
        );
        let gateway = Gateway::new(&endpoint, GO_MODEL, GATEWAY_KEY).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Self { calls, server }, gateway)
    }

    fn calls(&self) -> Vec<(HeaderMap, Value)> {
        self.calls.try_iter().collect()
    }

    fn assert_silent(&self) {
        assert!(self.calls.try_iter().next().is_none());
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn subscription_token(number: u32) -> String {
    format!("synthetic-suflyor-subscription_{number}")
}

fn completion(content: &Value) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"choices": [{"message": {"content": content.to_string()}}]}),
    )
}

fn setup_request_body(choices: &[&str]) -> Value {
    json!({
        "schema": 1,
        "locale": "en",
        "task": "setup",
        "ram_gib": 8,
        "vram_gib": 0,
        "choices": choices,
    })
}

fn setup_body() -> Value {
    setup_request_body(&CHOICES)
}

fn profile_body(description: &str) -> Value {
    json!({
        "schema": 1,
        "locale": "ru",
        "task": "profile",
        "description": description,
    })
}

fn plan_candidate(source: &str, label: &str, download_mib: u32) -> Value {
    json!({"source": source, "label": label, "download_mib": download_mib})
}

fn plan_request_body(goal: Option<&str>, candidates: &[Value]) -> Value {
    let mut body = json!({
        "schema": 2,
        "locale": "en",
        "task": "plan",
        "candidates": candidates,
    });
    if let Some(goal) = goal {
        body["goal"] = json!(goal);
    }
    body
}

fn plan_body() -> Value {
    plan_request_body(
        Some(""),
        &[
            plan_candidate("current", "Current connection", 0),
            plan_candidate("strata", "Strata public model", 4200),
        ],
    )
}

fn plan_reply(order: &[usize], disable_screenshots: bool, answer_style: &str) -> Value {
    json!({
        "order": order,
        "disable_screenshots": disable_screenshots,
        "answer_style": answer_style,
    })
}

fn with_field(mut body: Value, field: &str, value: Value) -> Value {
    body[field] = value;
    body
}

fn credentials(user: &User) -> [(&str, &str); 2] {
    [
        ("subscription", user.sub_token.as_deref().unwrap()),
        ("device", user.vpn_router_device_id.as_deref().unwrap()),
    ]
}

fn request(identity: &str, credential: &str, body: String) -> Request<Body> {
    Request::post(PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {credential}"))
        .header(IDENTITY, identity)
        .body(Body::from(body))
        .unwrap()
}

fn diagnose_request(identity: &str, credential: &str, body: String) -> Request<Body> {
    Request::post(DIAGNOSE_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {credential}"))
        .header(IDENTITY, identity)
        .body(Body::from(body))
        .unwrap()
}

fn nina_report() -> Value {
    json!({
        "schema": 1,
        "state": "active",
        "enabled": null,
        "checks": [
            { "id": "dns.youtube", "ok": true },
            { "id": "dns.discord", "ok": true },
            { "id": "dns.control", "ok": true },
            { "id": "https.youtube", "ok": false },
            { "id": "https.discord", "ok": true },
            { "id": "public_ipv4", "ok": true }
        ]
    })
}

fn assert_no_store(response: &Response) {
    let value = response.headers().get(CACHE_CONTROL).unwrap();
    assert!(
        value
            .to_str()
            .unwrap()
            .split(',')
            .any(|part| part.trim() == "no-store")
    );
}

async fn response_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn assert_completion(
    headers: &HeaderMap,
    payload: &Value,
    expected_fields: &[(&str, Value)],
    user: &User,
) {
    assert_eq!(
        headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
        format!("Bearer {GATEWAY_KEY}")
    );
    assert_eq!(payload["model"], GO_MODEL);
    assert_eq!(payload["max_tokens"], json!(OUTPUT_TOKENS));
    assert_eq!(payload["temperature"], json!(0));
    assert_eq!(payload["stream"], json!(false));
    assert!(payload.get("enable_thinking").is_none());
    let messages = payload["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert!(!messages[0]["content"].as_str().unwrap().trim().is_empty());
    assert_eq!(messages[1]["role"], "user");
    let forwarded_content = messages[1]["content"].as_str().unwrap();
    let forwarded: Value = serde_json::from_str(forwarded_content).unwrap();
    for (field, value) in expected_fields {
        assert_eq!(forwarded.get(*field), Some(value), "{field}");
    }

    let wire = payload.to_string();
    assert!(!wire.contains(GATEWAY_KEY));
    for private in [
        user.id.0.as_str(),
        user.sub_token.as_deref().unwrap(),
        user.vpn_router_device_id.as_deref().unwrap(),
    ] {
        assert!(!wire.contains(private));
        assert!(
            !headers
                .values()
                .any(|value| value.to_str().is_ok_and(|value| value.contains(private)))
        );
    }
}

fn assert_plan_completion(headers: &HeaderMap, payload: &Value, user: &User) {
    assert_eq!(
        headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
        format!("Bearer {GATEWAY_KEY}")
    );
    assert_eq!(headers.get(USER_AGENT).unwrap(), "Suflyor-Assistant/1.0");
    assert_eq!(payload["model"], GO_MODEL);
    assert_eq!(payload["max_tokens"], json!(OUTPUT_TOKENS));
    assert_eq!(payload["temperature"], json!(0));
    assert_eq!(payload["stream"], json!(false));
    assert_eq!(payload["thinking"], json!({"type": "disabled"}));
    let messages = payload["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["role"], "system");
    assert!(!messages[0]["content"].as_str().unwrap().trim().is_empty());
    assert_eq!(messages[1]["role"], "user");
    assert!(!messages[1]["content"].as_str().unwrap().trim().is_empty());

    let wire = payload.to_string();
    assert!(!wire.contains(GATEWAY_KEY));
    for private in [
        user.id.0.as_str(),
        user.sub_token.as_deref().unwrap(),
        user.vpn_router_device_id.as_deref().unwrap(),
    ] {
        assert!(!wire.contains(private));
        assert!(
            !headers
                .values()
                .any(|value| value.to_str().is_ok_and(|value| value.contains(private)))
        );
    }
}

async fn assert_upstream_rejected_as_gateway_error(
    request_body: &Value,
    upstream_response: (StatusCode, Value),
) {
    let (upstream, gateway) = Upstream::start(upstream_response).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(identity, credential, request_body.to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_no_store(&response);
    let text = response_text(response).await;
    assert!(!text.contains(credential));
    assert!(!text.contains(GATEWAY_KEY));
    let calls = upstream.calls();
    assert_eq!(calls.len(), 1);
    assert!(!text.contains("synthetic-private-provider-error"));
}

#[tokio::test]
async fn unconfigured_provider_is_unavailable() {
    let fixture = Fixture::new(None).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);

    for body in [setup_body(), profile_body("Install Suflyor.")] {
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
    }
}

#[tokio::test]
async fn legacy_zen_configuration_returns_service_unavailable() {
    let old = Gateway::new(
        "https://opencode.ai/zen/v1/chat/completions",
        "deepseek-v4.1-flash-free",
        GATEWAY_KEY,
    )
    .unwrap();
    let fixture = Fixture::new(super::suflyor_assistant::go_gateway(Some(old))).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(identity, credential, setup_body().to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_no_store(&response);
}

#[tokio::test]
async fn authentication_denies_missing_malformed_unknown_and_disabled_credentials() {
    let fixture = Fixture::new(None).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let disabled = fixture.user(0xbc, true).await;
    let [(subscription, token), (device, device_id)] = credentials(&user);
    let body = setup_body().to_string();
    let mut absent_bearer = request(subscription, token, body.clone());
    absent_bearer.headers_mut().remove(AUTHORIZATION);
    let mut absent_identity = request(subscription, token, body.clone());
    absent_identity.headers_mut().remove(IDENTITY);
    let mut wrong_scheme = request(subscription, token, body.clone());
    wrong_scheme.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {token}")).unwrap(),
    );
    let mut duplicate_bearer = request(subscription, token, body.clone());
    duplicate_bearer.headers_mut().append(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let mut duplicate_identity = request(subscription, token, body.clone());
    duplicate_identity
        .headers_mut()
        .append(IDENTITY, HeaderValue::from_static("subscription"));
    let oversized_token = format!("synthetic-{}", "a".repeat(247));

    for (case, denied) in [
        ("missing bearer", absent_bearer),
        ("missing identity", absent_identity),
        ("wrong scheme", wrong_scheme),
        ("duplicate bearer", duplicate_bearer),
        ("duplicate identity", duplicate_identity),
        ("unknown identity", request("account", token, body.clone())),
        (
            "invalid token",
            request(subscription, "synthetic.bad", body.clone()),
        ),
        (
            "oversized token",
            request(subscription, &oversized_token, body.clone()),
        ),
        (
            "unknown token",
            request(subscription, "synthetic-unknown", body.clone()),
        ),
        (
            "uppercase device ID",
            request(device, &device_id.to_uppercase(), body.clone()),
        ),
        (
            "unknown device ID",
            request(device, "000000000000000000000000000000cd", body.clone()),
        ),
        (
            "wrong credential type",
            request(device, token, body.clone()),
        ),
    ] {
        assert_eq!(
            fixture.send(denied).await.status(),
            StatusCode::UNAUTHORIZED,
            "{case}"
        );
    }
    for (identity, credential) in credentials(&disabled) {
        assert_eq!(
            fixture
                .send(request(identity, credential, body.clone()))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        fixture
            .send(request(subscription, token, body))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn disabled_accounts_are_forbidden_for_both_identities() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(0xbc, true).await;
    let body = setup_body().to_string();

    for (identity, credential) in credentials(&user) {
        let response = fixture
            .send(request(identity, credential, body.clone()))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_no_store(&response);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn both_identity_forms_share_the_six_request_account_quota() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let other_user = fixture.user(0xbc, false).await;
    let body = setup_body().to_string();
    let identities = credentials(&user);

    for (identity, credential) in identities.into_iter().cycle().take(6) {
        let response = fixture
            .send(request(identity, credential, body.clone()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    for (identity, credential) in identities {
        let response = fixture
            .send(request(identity, credential, body.clone()))
            .await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_no_store(&response);
        assert!(
            !response.headers()[RETRY_AFTER]
                .to_str()
                .unwrap()
                .trim()
                .is_empty()
        );
    }
    let [(identity, credential), _] = credentials(&other_user);
    assert_eq!(
        fixture
            .send(request(identity, credential, body))
            .await
            .status(),
        StatusCode::OK
    );

    let calls = upstream.calls();
    assert_eq!(calls.len(), 7);
}

#[tokio::test]
async fn source_quota_limits_requests_by_peer_before_authentication() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let body = setup_body().to_string();

    for index in 0..=120 {
        let mut request = request("subscription", "synthetic-unknown", body.clone());
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 10], 1234))));
        let response = fixture.send(request).await;
        if index < 120 {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(
                !response.headers()[RETRY_AFTER]
                    .to_str()
                    .unwrap()
                    .trim()
                    .is_empty()
            );
        }
        assert_no_store(&response);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn body_limit_is_exactly_2048_bytes() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let compact = setup_body().to_string();
    assert!(compact.len() < 2048);

    for (length, status) in [
        (2048, StatusCode::OK),
        (2049, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let mut body = compact.clone();
        body.push_str(&" ".repeat(length - compact.len()));
        assert_eq!(body.len(), length);
        let response = fixture.send(request(identity, credential, body)).await;
        assert_eq!(response.status(), status);
        assert_no_store(&response);
    }

    let calls = upstream.calls();
    assert_eq!(calls.len(), 1);
}

#[tokio::test]
async fn invalid_setup_requests_are_rejected_before_the_provider() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let valid = setup_body();
    let mut cases: Vec<(&str, Value)> = vec![
        (
            "unknown field",
            with_field(valid.clone(), "extra", json!("synthetic")),
        ),
        (
            "wrong schema",
            with_field(valid.clone(), "schema", json!(2)),
        ),
        (
            "wrong locale",
            with_field(valid.clone(), "locale", json!("de")),
        ),
        (
            "unknown task",
            with_field(valid.clone(), "task", json!("diagnose")),
        ),
        (
            "url field",
            with_field(
                valid.clone(),
                "url",
                json!("https://synthetic.example.test"),
            ),
        ),
        (
            "command field",
            with_field(valid.clone(), "command", json!("synthetic-command")),
        ),
        (
            "description on setup",
            with_field(valid.clone(), "description", json!("synthetic")),
        ),
        (
            "ram below zero",
            with_field(valid.clone(), "ram_gib", json!(-1)),
        ),
        (
            "ram above limit",
            with_field(valid.clone(), "ram_gib", json!(4097)),
        ),
        (
            "ram not an integer",
            with_field(valid.clone(), "ram_gib", json!(8.5)),
        ),
        (
            "ram not a number",
            with_field(valid.clone(), "ram_gib", json!("8")),
        ),
        (
            "vram above limit",
            with_field(valid.clone(), "vram_gib", json!(4097)),
        ),
        (
            "empty choices",
            with_field(valid.clone(), "choices", json!([])),
        ),
        (
            "five choices",
            with_field(
                valid.clone(),
                "choices",
                json!([
                    "use_installed",
                    "strata_sq10",
                    "strata_sq15",
                    "connect_server",
                    "connect_server"
                ]),
            ),
        ),
        (
            "duplicate choices",
            with_field(
                valid.clone(),
                "choices",
                json!(["use_installed", "use_installed"]),
            ),
        ),
        (
            "unknown choice",
            with_field(
                valid.clone(),
                "choices",
                json!(["use_installed", "synthetic_choice"]),
            ),
        ),
        (
            "choices not an array",
            with_field(valid.clone(), "choices", json!("use_installed")),
        ),
        (
            "profile task with setup fields",
            with_field(valid.clone(), "task", json!("profile")),
        ),
    ];
    for field in ["schema", "task", "ram_gib", "vram_gib", "choices"] {
        let mut body = valid.clone();
        body.as_object_mut().unwrap().remove(field);
        cases.push((field, body));
    }

    for (index, (case, body)) in cases.into_iter().enumerate() {
        let user = fixture.user(0x100 + index as u32, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_no_store(&response);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn invalid_profile_requests_are_rejected_before_the_provider() {
    let (upstream, gateway) = Upstream::start(completion(
        &json!({"name": "Guide", "context": "Synthetic context."}),
    ))
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let valid = profile_body("Install Suflyor.");
    let mut cases: Vec<(&str, Value)> = vec![
        ("empty description", profile_body("")),
        ("whitespace description", profile_body(" \t\n ")),
        ("control character", profile_body("Install\u{0007}Suflyor.")),
        (
            "directional control",
            profile_body("\u{202e}Install Suflyor."),
        ),
        (
            "description not a string",
            with_field(valid.clone(), "description", json!(5)),
        ),
        (
            "unknown field",
            with_field(valid.clone(), "extra", json!("synthetic")),
        ),
        (
            "wrong locale",
            with_field(valid.clone(), "locale", json!("de")),
        ),
        (
            "wrong schema",
            with_field(valid.clone(), "schema", json!(2)),
        ),
        (
            "setup fields on profile",
            with_field(valid.clone(), "ram_gib", json!(8)),
        ),
        ("gateway key", profile_body(GATEWAY_KEY)),
    ];
    for field in ["schema", "task", "description"] {
        let mut body = valid.clone();
        body.as_object_mut().unwrap().remove(field);
        cases.push((field, body));
    }

    for (index, (case, body)) in cases.into_iter().enumerate() {
        let user = fixture.user(0x140 + index as u32, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_no_store(&response);
    }

    let user = fixture.user(0x1ff, false).await;
    for (identity, credential) in credentials(&user) {
        let body = profile_body(&format!("Install Suflyor for {credential}."));
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_no_store(&response);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn invalid_requests_do_not_consume_the_account_quota() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);

    for _ in 0..7 {
        let response = fixture
            .send(request(identity, credential, profile_body("").to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let response = fixture
        .send(request(identity, credential, setup_body().to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(upstream.calls().len(), 1);
}

#[tokio::test]
async fn sibling_credentials_are_rejected_in_profile_input_for_both_identities() {
    let (upstream, gateway) = Upstream::start(completion(
        &json!({"name": "Guide", "context": "Synthetic context."}),
    ))
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;

    for (identity, credential) in credentials(&user) {
        let sibling = if identity == "subscription" {
            user.vpn_router_device_id.as_deref().unwrap()
        } else {
            user.sub_token.as_deref().unwrap()
        };
        let body = profile_body(&format!("Prepare answers for {sibling}."));
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{identity}");
        assert_no_store(&response);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn sibling_credentials_in_model_output_are_gateway_errors() {
    for identity in ["subscription", "device"] {
        let subscription = subscription_token(USER_NUMBER);
        let device = format!("{USER_NUMBER:032x}");
        let (credential, sibling) = if identity == "subscription" {
            (subscription.as_str(), device.as_str())
        } else {
            (device.as_str(), subscription.as_str())
        };
        let (upstream, gateway) = Upstream::start(completion(
            &json!({"name": "Guide", "context": format!("Use {sibling}.")}),
        ))
        .await;
        let fixture = Fixture::new(Some(gateway)).await;
        let _user = fixture.user(USER_NUMBER, false).await;
        let response = fixture
            .send(request(
                identity,
                credential,
                profile_body("Install Suflyor.").to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{identity}");
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(sibling));
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
        assert_eq!(upstream.calls().len(), 1);
    }
}

#[tokio::test]
async fn setup_memory_values_accept_zero_and_the_maximum() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let bodies: Vec<(Value, i32, i32)> = [(0, 4096), (4096, 0)]
        .into_iter()
        .map(|(ram_gib, vram_gib)| {
            let body = with_field(
                with_field(
                    setup_request_body(&["use_installed"]),
                    "ram_gib",
                    json!(ram_gib),
                ),
                "vram_gib",
                json!(vram_gib),
            );
            (body, ram_gib, vram_gib)
        })
        .collect();

    for (body, _, _) in &bodies {
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    let calls = upstream.calls();
    let sent = &calls;
    assert_eq!(sent.len(), bodies.len());
    for ((headers, payload), (_, ram_gib, vram_gib)) in sent.iter().zip(&bodies) {
        assert_completion(
            headers,
            payload,
            &[("ram_gib", json!(ram_gib)), ("vram_gib", json!(vram_gib))],
            &user,
        );
    }
}

#[tokio::test]
async fn both_identities_receive_a_typed_choice_that_was_offered() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "connect_server"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let body = setup_request_body(&["use_installed", "connect_server"]);
    let expected = json!({"schema": 1, "result": {"choice": "connect_server"}});
    let required = [
        ("ram_gib", json!(8)),
        ("vram_gib", json!(0)),
        ("choices", json!(["use_installed", "connect_server"])),
    ];

    for (identity, credential) in credentials(&user) {
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
    }

    let calls = upstream.calls();
    let sent = &calls;
    assert_eq!(sent.len(), 2);
    for (headers, payload) in sent {
        assert_completion(headers, payload, &required, &user);
    }
}

#[tokio::test]
async fn both_identities_receive_a_typed_profile_from_the_trimmed_description() {
    let reply = json!({
        "name": "Synthetic Setup Guide",
        "context": "Use the setup assistant.\nAsk about VRAM.",
    });
    let (upstream, gateway) = Upstream::start(completion(&reply)).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let body = profile_body("  Install\tSuflyor.\nAsk about VRAM.  ");
    let expected = json!({"schema": 1, "result": reply});
    let required = [("description", json!("Install\tSuflyor.\nAsk about VRAM."))];

    for (identity, credential) in credentials(&user) {
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
    }

    let calls = upstream.calls();
    let sent = &calls;
    assert_eq!(sent.len(), 2);
    for (headers, payload) in sent {
        assert_completion(headers, payload, &required, &user);
    }
}

#[tokio::test]
async fn profile_description_bounds_use_trimmed_utf8_bytes() {
    let max_ascii = "a".repeat(768);
    let max_utf8 = "\u{e9}".repeat(384);
    for description in [
        max_ascii.clone(),
        format!("  {max_ascii}  "),
        max_utf8.clone(),
    ] {
        let (upstream, gateway) = Upstream::start(completion(
            &json!({"name": "Guide", "context": "Synthetic context."}),
        ))
        .await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                profile_body(&description).to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);

        let required = [("description", json!(description.trim()))];
        let calls = upstream.calls();
        let sent = &calls;
        assert_eq!(sent.len(), 1);
        assert_completion(&sent[0].0, &sent[0].1, &required, &user);
    }

    let (upstream, gateway) = Upstream::start(completion(
        &json!({"name": "Guide", "context": "Synthetic context."}),
    ))
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    for (index, description) in [
        "a".repeat(769),
        "\u{e9}".repeat(385),
        String::from(" \t\n "),
    ]
    .into_iter()
    .enumerate()
    {
        let user = fixture.user(0x150 + index as u32, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                profile_body(&description).to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn setup_choices_must_be_offered_and_typed() {
    let request_body = setup_request_body(&["use_installed", "strata_sq15"]);
    for content in [
        json!({"choice": "connect_server"}),
        json!({"choice": "synthetic_choice"}),
        json!({"choice": "strata_sq15", "extra": true}),
        json!({"choice": 1}),
        json!({}),
    ] {
        assert_upstream_rejected_as_gateway_error(&request_body, completion(&content)).await;
    }
}

#[tokio::test]
async fn invalid_profile_output_is_a_gateway_error() {
    let overflow = "a".repeat(1537);
    let credential = subscription_token(USER_NUMBER);
    for content in [
        json!({"name": "", "context": "Synthetic context."}),
        json!({"name": "a".repeat(97), "context": "Synthetic context."}),
        json!({"context": "Synthetic context."}),
        json!({"name": "\u{202e}Synthetic", "context": "Synthetic context."}),
        json!({"name": "Syn\nthetic", "context": "Synthetic context."}),
        json!({"name": "Synthetic", "context": "Synthetic\u{0007}context"}),
        json!({"name": "Synthetic", "context": overflow}),
        json!({"name": "Synthetic", "context": "Synthetic context.", "extra": true}),
        json!({"name": "Synthetic", "context": format!("Use {credential}.")}),
        json!({"name": "Synthetic", "context": format!("Use {GATEWAY_KEY}.")}),
    ] {
        assert_upstream_rejected_as_gateway_error(
            &profile_body("Install Suflyor."),
            completion(&content),
        )
        .await;
    }
}

#[tokio::test]
async fn escaped_credentials_in_the_typed_draft_are_rejected() {
    for secret in [
        subscription_token(USER_NUMBER),
        format!("{USER_NUMBER:032x}"),
        GATEWAY_KEY.to_owned(),
    ] {
        let escaped = format!(r"\u{:04x}{}", u32::from(secret.as_bytes()[0]), &secret[1..]);
        let content = format!(r#"{{"name":"Guide","context":"{escaped}"}}"#);
        assert_upstream_rejected_as_gateway_error(
            &profile_body("Prepare a call."),
            (
                StatusCode::OK,
                json!({"choices":[{"message":{"content":content}}]}),
            ),
        )
        .await;
    }
}

#[tokio::test]
async fn profile_output_accepts_the_exact_utf8_limits() {
    for content in [
        json!({"name": "a".repeat(96), "context": "a".repeat(1536)}),
        json!({"name": "\u{e9}".repeat(48), "context": "\u{e9}".repeat(768)}),
    ] {
        let (upstream, gateway) = Upstream::start(completion(&content)).await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                profile_body("Install Suflyor.").to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = response_text(response).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"schema": 1, "result": content})
        );
        assert_eq!(upstream.calls().len(), 1);
    }
}

#[tokio::test]
async fn output_crlf_is_normalized_and_trimmed_before_limits() {
    for (content, expected) in [
        (
            json!({
                "name": "  Guide  ",
                "context": "\r\nLine one.\r\nLine two.\r\n",
            }),
            json!({"name": "Guide", "context": "Line one.\nLine two."}),
        ),
        (
            json!({
                "name": format!("  {}  ", "a".repeat(96)),
                "context": format!("\r\n{}\r\n", "b".repeat(1536)),
            }),
            json!({
                "name": "a".repeat(96),
                "context": "b".repeat(1536),
            }),
        ),
    ] {
        let (_upstream, gateway) = Upstream::start(completion(&content)).await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                profile_body("Install Suflyor.").to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = response_text(response).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"schema": 1, "result": expected})
        );
    }
}

#[tokio::test]
async fn input_crlf_is_normalized_before_forwarding() {
    let (upstream, gateway) = Upstream::start(completion(
        &json!({"name": "Guide", "context": "Synthetic context."}),
    ))
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(
            identity,
            credential,
            profile_body("  Line one.\r\nLine two.  ").to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let calls = upstream.calls();
    let sent = &calls;
    assert_eq!(sent.len(), 1);
    assert_completion(
        &sent[0].0,
        &sent[0].1,
        &[("description", json!("Line one.\nLine two."))],
        &user,
    );
}

#[tokio::test]
async fn malformed_provider_payloads_are_gateway_errors() {
    for upstream_body in [
        json!({"choices": []}),
        json!({"choices": [{"message": {}}]}),
        json!({"choices": [{"message": {"content": "synthetic text"}}]}),
        json!({"error": "synthetic-private-provider-error"}),
        json!({"synthetic": "value"}),
    ] {
        assert_upstream_rejected_as_gateway_error(&setup_body(), (StatusCode::OK, upstream_body))
            .await;
    }
}

#[tokio::test]
async fn provider_server_and_auth_failures_return_a_single_gateway_error() {
    for status in [StatusCode::UNAUTHORIZED, StatusCode::INTERNAL_SERVER_ERROR] {
        assert_upstream_rejected_as_gateway_error(
            &setup_body(),
            (status, json!({"error":"synthetic-private-provider-error"})),
        )
        .await;
    }
}

#[tokio::test]
async fn upstream_throttling_is_preserved_without_falling_back() {
    const PRIVATE_ERROR: &str = "synthetic-private-suflyor-throttle-error";
    let (upstream, gateway) = Upstream::start((
        StatusCode::TOO_MANY_REQUESTS,
        json!({"error": PRIVATE_ERROR}),
    ))
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(identity, credential, setup_body().to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()[RETRY_AFTER], UPSTREAM_RETRY_AFTER);
    assert_no_store(&response);
    let text = response_text(response).await;
    assert!(!text.contains(PRIVATE_ERROR));
    let calls = upstream.calls();
    assert_eq!(calls.len(), 1);
}

#[tokio::test]
async fn plan_returns_a_typed_result_and_one_completion_per_accepted_request() {
    let reply = plan_reply(&[1, 0], false, "keep");
    let (upstream, gateway) = Upstream::start(completion(&reply)).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let body = plan_body().to_string();
    let expected = json!({"schema": 2, "result": reply});

    for (identity, credential) in credentials(&user) {
        let response = fixture
            .send(request(identity, credential, body.clone()))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{identity}");
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
    }

    let calls = upstream.calls();
    let sent = &calls;
    assert_eq!(sent.len(), 2);
    let mut sessions = Vec::new();
    for (headers, payload) in sent {
        assert_plan_completion(headers, payload, &user);
        let session = headers.get(SESSION_HEADER).unwrap().to_str().unwrap();
        assert!(!session.trim().is_empty());
        sessions.push(session.to_owned());
    }
    assert_ne!(sessions[0], sessions[1]);
}

#[tokio::test]
async fn plan_goal_controls_requested_screenshot_and_answer_style_changes() {
    let reply = plan_reply(&[0], true, "short");
    let (upstream, gateway) = Upstream::start(completion(&reply)).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let body = plan_request_body(
        Some("Disable screenshots and keep answers short."),
        &[plan_candidate("current", "Current connection", 0)],
    );
    let response = fixture
        .send(request(identity, credential, body.to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    let text = response_text(response).await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"schema": 2, "result": reply})
    );
    assert_eq!(upstream.calls().len(), 1);

    for content in [
        plan_reply(&[0], true, "keep"),
        plan_reply(&[0], false, "short"),
        plan_reply(&[0], false, "detailed"),
        plan_reply(&[0], true, "short"),
    ] {
        assert_upstream_rejected_as_gateway_error(&plan_body(), completion(&content)).await;
    }
}

#[tokio::test]
async fn plan_rejects_out_of_range_duplicate_and_oversized_index_lists() {
    let body = plan_body();
    for content in [
        plan_reply(&[2], false, "keep"),
        plan_reply(&[0, 2], false, "keep"),
        plan_reply(&[0, 0], false, "keep"),
        plan_reply(&[1, 0, 1], false, "keep"),
        plan_reply(&[0, 1, 0, 1], false, "keep"),
        plan_reply(&[usize::MAX], false, "keep"),
    ] {
        assert_upstream_rejected_as_gateway_error(&body, completion(&content)).await;
    }

    let candidates: Vec<Value> = (0..5).map(|_| plan_candidate("strata", "M", 42)).collect();
    let body = plan_request_body(Some(""), &candidates);
    assert_upstream_rejected_as_gateway_error(
        &body,
        completion(&plan_reply(&[0, 1, 2, 3, 4], false, "keep")),
    )
    .await;
}

#[tokio::test]
async fn plan_candidate_count_bounds_accept_one_and_thirty_two() {
    for (count, order) in [(1_usize, vec![0_usize]), (32, vec![31, 0, 15, 7])] {
        let reply = plan_reply(&order, false, "keep");
        let (upstream, gateway) = Upstream::start(completion(&reply)).await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let candidates: Vec<Value> = (0..count)
            .map(|_| plan_candidate("strata", "M", 42))
            .collect();
        let body = plan_request_body(Some(""), &candidates).to_string();
        assert!(body.len() <= 2048, "{count}");
        let response = fixture.send(request(identity, credential, body)).await;
        assert_eq!(response.status(), StatusCode::OK, "{count}");
        let text = response_text(response).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"schema": 2, "result": reply})
        );
        assert_eq!(upstream.calls().len(), 1);
    }
}

#[tokio::test]
async fn invalid_plan_requests_are_rejected_before_the_provider() {
    let (upstream, gateway) = Upstream::start(completion(&plan_reply(&[0], false, "keep"))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let valid = plan_body();
    let many: Vec<Value> = (0..33).map(|_| plan_candidate("strata", "M", 42)).collect();
    let mut cases: Vec<(&str, Value)> = vec![
        (
            "empty candidates",
            with_field(valid.clone(), "candidates", json!([])),
        ),
        (
            "candidates not an array",
            with_field(valid.clone(), "candidates", json!("synthetic")),
        ),
        (
            "more than 32 candidates",
            with_field(valid.clone(), "candidates", json!(many)),
        ),
        (
            "goal not a string",
            with_field(valid.clone(), "goal", json!(5)),
        ),
        (
            "unknown field",
            with_field(valid.clone(), "extra", json!("synthetic")),
        ),
        (
            "url field",
            with_field(
                valid.clone(),
                "url",
                json!("https://synthetic.example.test"),
            ),
        ),
        (
            "device field",
            with_field(valid.clone(), "device", json!("synthetic-device")),
        ),
        (
            "transcript field",
            with_field(valid.clone(), "transcript", json!("synthetic transcript")),
        ),
        (
            "schema one plan",
            with_field(valid.clone(), "schema", json!(1)),
        ),
        (
            "unknown task",
            with_field(valid.clone(), "task", json!("synthetic")),
        ),
        (
            "candidate without source",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"label": "Public model", "download_mib": 42}]),
            ),
        ),
        (
            "candidate without label",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"source": "strata", "download_mib": 42}]),
            ),
        ),
        (
            "candidate without download size",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"source": "strata", "label": "Public model"}]),
            ),
        ),
        (
            "candidate not an object",
            with_field(valid.clone(), "candidates", json!(["strata"])),
        ),
        (
            "negative download size",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"source": "strata", "label": "Public model", "download_mib": -1}]),
            ),
        ),
        (
            "fractional download size",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"source": "strata", "label": "Public model", "download_mib": 1.5}]),
            ),
        ),
        (
            "download size not a number",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"source": "strata", "label": "Public model", "download_mib": "42"}]),
            ),
        ),
        (
            "empty candidate label",
            with_field(
                valid.clone(),
                "candidates",
                json!([{"source": "strata", "label": "", "download_mib": 42}]),
            ),
        ),
        (
            "unknown candidate field",
            with_field(
                valid.clone(),
                "candidates",
                json!([{
                    "source": "strata",
                    "label": "Public model",
                    "download_mib": 42,
                    "path": "synthetic",
                }]),
            ),
        ),
    ];
    for field in ["schema", "locale", "task", "candidates"] {
        let mut body = valid.clone();
        body.as_object_mut().unwrap().remove(field);
        cases.push((field, body));
    }

    for (index, (case, body)) in cases.into_iter().enumerate() {
        let user = fixture.user(0x200 + index as u32, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_no_store(&response);
    }
    upstream.assert_silent();
}

#[tokio::test]
async fn earlier_schema_one_setup_and_profile_still_work() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(identity, credential, setup_body().to_string()))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    let text = response_text(response).await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"schema": 1, "result": {"choice": "use_installed"}})
    );
    assert_eq!(upstream.calls().len(), 1);

    let (upstream, gateway) = Upstream::start(completion(
        &json!({"name": "Guide", "context": "Synthetic context."}),
    ))
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(
            identity,
            credential,
            profile_body("Install Suflyor.").to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    let text = response_text(response).await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({
            "schema": 1,
            "result": {"name": "Guide", "context": "Synthetic context."},
        })
    );
    assert_eq!(upstream.calls().len(), 1);
}

#[tokio::test]
async fn sibling_products_do_not_consume_suflyor_quota() {
    let (upstream, gateway) =
        Upstream::start(completion(&json!({"choice": "use_installed"}))).await;
    let app = router(Some(gateway.clone())).merge(super::nina_assistant::router(Some(gateway)));
    let fixture = Fixture::with_routes(app).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);

    let response = fixture
        .send(diagnose_request(
            identity,
            credential,
            nina_report().to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    for _ in 0..6 {
        let response = fixture
            .send(request(identity, credential, setup_body().to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let calls = upstream.calls();
    assert_eq!(calls.len(), 7);
}
