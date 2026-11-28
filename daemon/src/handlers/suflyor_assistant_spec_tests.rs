#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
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
const MODELS_PATH: &str = "/synthetic/models";
const COMPLETIONS_PATH: &str = "/synthetic/chat/completions";
const PREFERRED_MODEL: &str = "deepseek-v4.1-flash-free";
const FALLBACK_MODEL: &str = "hy4-flash-free";
const PAID_MODEL: &str = "deepseek-v4.1-flash";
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

type ScriptedReplies = Arc<Mutex<VecDeque<(StatusCode, Value)>>>;

#[derive(Clone)]
enum Reply {
    Fixed(StatusCode, Value),
    Script(ScriptedReplies),
}

impl Reply {
    fn fixed(reply: (StatusCode, Value)) -> Self {
        Self::Fixed(reply.0, reply.1)
    }

    fn script(replies: Vec<(StatusCode, Value)>) -> Self {
        Self::Script(Arc::new(Mutex::new(replies.into())))
    }

    fn next(&self) -> (StatusCode, Value) {
        match self {
            Self::Fixed(status, body) => (*status, body.clone()),
            Self::Script(replies) => replies.lock().unwrap().pop_front().unwrap_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"error": "exhausted"}),
                )
            }),
        }
    }
}

struct Upstream {
    calls: mpsc::Receiver<Call>,
    server: tokio::task::JoinHandle<()>,
}

enum Call {
    Models(HeaderMap),
    Completion(HeaderMap, Value),
}

impl Upstream {
    async fn start(
        models: (StatusCode, Value),
        completion: (StatusCode, Value),
    ) -> (Self, Gateway) {
        Self::start_replies(models, Reply::fixed(completion), PREFERRED_MODEL).await
    }

    async fn start_script(
        models: (StatusCode, Value),
        completions: Vec<(StatusCode, Value)>,
    ) -> (Self, Gateway) {
        Self::start_replies(models, Reply::script(completions), PREFERRED_MODEL).await
    }

    async fn start_preferred(
        preferred: &str,
        models: (StatusCode, Value),
        completion: (StatusCode, Value),
    ) -> (Self, Gateway) {
        Self::start_replies(models, Reply::fixed(completion), preferred).await
    }

    async fn start_replies(
        models: (StatusCode, Value),
        completion: Reply,
        preferred: &str,
    ) -> (Self, Gateway) {
        let (record, calls) = mpsc::channel();
        let models_record = record.clone();
        let (models_status, models_body) = models;
        let completion_record = record;
        let app = Router::new()
            .route(
                MODELS_PATH,
                get(move |headers: HeaderMap| {
                    let record = models_record.clone();
                    let body = models_body.clone();
                    async move {
                        record.send(Call::Models(headers)).unwrap();
                        let mut response = (models_status, Json(body)).into_response();
                        response
                            .headers_mut()
                            .insert(RETRY_AFTER, HeaderValue::from_static(UPSTREAM_RETRY_AFTER));
                        response
                    }
                }),
            )
            .route(
                COMPLETIONS_PATH,
                post(move |headers: HeaderMap, Json(payload): Json<Value>| {
                    let record = completion_record.clone();
                    let completion = completion.clone();
                    async move {
                        record.send(Call::Completion(headers, payload)).unwrap();
                        let (status, body) = completion.next();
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
        let gateway = Gateway::new(&endpoint, preferred, GATEWAY_KEY).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Self { calls, server }, gateway)
    }

    fn calls(&self) -> Vec<Call> {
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

fn model(id: &str, kind: &str, input: f64, output: f64) -> Value {
    json!({
        "id": id,
        "object": "model",
        "type": kind,
        "cost": {
            "text": {
                "input": {"price": input},
                "output": {"price": output},
            }
        }
    })
}

fn free(id: &str) -> Value {
    model(id, "chat", 0.0, 0.0)
}

fn paid(id: &str) -> Value {
    model(id, "chat", 0.5, 0.0)
}

fn unpriced(id: &str) -> Value {
    json!({"id": id, "object": "model", "type": "chat"})
}

fn catalog(entries: Vec<Value>) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"object": "list", "data": Value::Array(entries)}),
    )
}

fn models(ids: &[&str]) -> (StatusCode, Value) {
    catalog(ids.iter().copied().map(free).collect())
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

fn completion_calls(calls: &[Call]) -> Vec<(&HeaderMap, &Value)> {
    calls
        .iter()
        .filter_map(|call| match call {
            Call::Completion(headers, payload) => Some((headers, payload)),
            Call::Models(_) => None,
        })
        .collect()
}

fn models_calls(calls: &[Call]) -> usize {
    calls
        .iter()
        .filter(|call| matches!(call, Call::Models(_)))
        .count()
}

fn models_headers(calls: &[Call]) -> Vec<&HeaderMap> {
    calls
        .iter()
        .filter_map(|call| match call {
            Call::Models(headers) => Some(headers),
            Call::Completion(_, _) => None,
        })
        .collect()
}

fn assert_completion(
    headers: &HeaderMap,
    payload: &Value,
    expected_model: &str,
    expected_fields: &[(&str, Value)],
    user: &User,
) {
    assert_eq!(
        headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
        format!("Bearer {GATEWAY_KEY}")
    );
    assert_eq!(
        headers.get(USER_AGENT).unwrap().to_str().unwrap(),
        "Suflyor-Assistant/1.0"
    );
    assert_eq!(payload["model"], json!(expected_model));
    assert_eq!(payload["max_tokens"], json!(OUTPUT_TOKENS));
    assert_eq!(payload["temperature"], json!(0));
    assert_eq!(payload["stream"], json!(false));
    assert!(payload.get("enable_thinking").is_none());
    if expected_model.starts_with("deepseek-") {
        assert_eq!(payload["thinking"], json!({"type": "disabled"}));
        assert!(payload.get("reasoning_effort").is_none());
    } else if expected_model.starts_with("hy4-") {
        assert_eq!(payload["reasoning_effort"], json!("none"));
        assert!(payload.get("thinking").is_none());
    }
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

async fn assert_upstream_rejected_as_gateway_error(
    request_body: &Value,
    upstream_response: (StatusCode, Value),
) {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        upstream_response,
    )
    .await;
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
    assert_eq!(completion_calls(&calls).len(), 2);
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
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    assert_eq!(completion_calls(&calls).len(), 7);
    assert_eq!(models_calls(&calls), 1);
}

#[tokio::test]
async fn source_quota_limits_requests_by_peer_before_authentication() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    assert_eq!(completion_calls(&calls).len(), 1);
    assert_eq!(models_calls(&calls), 1);
}

#[tokio::test]
async fn invalid_setup_requests_are_rejected_before_the_provider() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"name": "Guide", "context": "Synthetic context."})),
    )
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
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    assert_eq!(completion_calls(&upstream.calls()).len(), 1);
}

#[tokio::test]
async fn sibling_credentials_are_rejected_in_profile_input_for_both_identities() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"name": "Guide", "context": "Synthetic context."})),
    )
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
        let (upstream, gateway) = Upstream::start(
            models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
            completion(&json!({"name": "Guide", "context": format!("Use {sibling}.")})),
        )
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
        assert_eq!(completion_calls(&upstream.calls()).len(), 1);
    }
}

#[tokio::test]
async fn setup_memory_values_accept_zero_and_the_maximum() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), bodies.len());
    for ((headers, payload), (_, ram_gib, vram_gib)) in sent.into_iter().zip(&bodies) {
        assert_completion(
            headers,
            payload,
            PREFERRED_MODEL,
            &[("ram_gib", json!(ram_gib)), ("vram_gib", json!(vram_gib))],
            &user,
        );
    }
    assert_eq!(models_calls(&calls), 1);
}

#[tokio::test]
async fn both_identities_receive_a_typed_choice_that_was_offered() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "connect_server"})),
    )
    .await;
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
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), 2);
    for (headers, payload) in sent {
        assert_completion(headers, payload, PREFERRED_MODEL, &required, &user);
    }
    assert_eq!(models_calls(&calls), 1);
}

#[tokio::test]
async fn both_identities_receive_a_typed_profile_from_the_trimmed_description() {
    let reply = json!({
        "name": "Synthetic Setup Guide",
        "context": "Use the setup assistant.\nAsk about VRAM.",
    });
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&reply),
    )
    .await;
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
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), 2);
    for (headers, payload) in sent {
        assert_completion(headers, payload, PREFERRED_MODEL, &required, &user);
    }
    assert_eq!(models_calls(&calls), 1);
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
        let (upstream, gateway) = Upstream::start(
            models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
            completion(&json!({"name": "Guide", "context": "Synthetic context."})),
        )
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
        let sent = completion_calls(&calls);
        assert_eq!(sent.len(), 1);
        assert_completion(sent[0].0, sent[0].1, PREFERRED_MODEL, &required, &user);
    }

    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"name": "Guide", "context": "Synthetic context."})),
    )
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
async fn profile_output_accepts_the_exact_utf8_limits() {
    for content in [
        json!({"name": "a".repeat(96), "context": "a".repeat(1536)}),
        json!({"name": "\u{e9}".repeat(48), "context": "\u{e9}".repeat(768)}),
    ] {
        let (upstream, gateway) = Upstream::start(
            models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
            completion(&content),
        )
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
        let text = response_text(response).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"schema": 1, "result": content})
        );
        assert_eq!(completion_calls(&upstream.calls()).len(), 1);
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
        let (_upstream, gateway) = Upstream::start(
            models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
            completion(&content),
        )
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
        let text = response_text(response).await;
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"schema": 1, "result": expected})
        );
    }
}

#[tokio::test]
async fn input_crlf_is_normalized_before_forwarding() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"name": "Guide", "context": "Synthetic context."})),
    )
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
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), 1);
    assert_completion(
        sent[0].0,
        sent[0].1,
        PREFERRED_MODEL,
        &[("description", json!("Line one.\nLine two."))],
        &user,
    );
}

#[tokio::test]
async fn successful_catalog_discovery_is_cached_briefly() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let body = setup_request_body(&["use_installed"]).to_string();

    for _ in 0..3 {
        assert_eq!(
            fixture
                .send(request(identity, credential, body.clone()))
                .await
                .status(),
            StatusCode::OK
        );
    }
    let calls = upstream.calls();
    assert_eq!(models_calls(&calls), 1);
    assert_eq!(completion_calls(&calls).len(), 3);
    let headers = models_headers(&calls);
    assert_eq!(
        headers[0].get(AUTHORIZATION).unwrap().to_str().unwrap(),
        format!("Bearer {GATEWAY_KEY}")
    );
    assert_eq!(
        headers[0].get(USER_AGENT).unwrap().to_str().unwrap(),
        "Suflyor-Assistant/1.0"
    );
}

#[tokio::test]
async fn catalog_rejects_paid_non_chat_and_unpriced_allowlisted_models() {
    for (case, listed) in [
        (
            "paid preferred",
            catalog(vec![paid(PREFERRED_MODEL), free(FALLBACK_MODEL)]),
        ),
        (
            "non-chat preferred",
            catalog(vec![
                model(PREFERRED_MODEL, "decision", 0.0, 0.0),
                free(FALLBACK_MODEL),
            ]),
        ),
        (
            "unpriced preferred",
            catalog(vec![unpriced(PREFERRED_MODEL), free(FALLBACK_MODEL)]),
        ),
    ] {
        let (upstream, gateway) =
            Upstream::start(listed, completion(&json!({"choice": "use_installed"}))).await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                setup_request_body(&["use_installed"]).to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{case}");
        let calls = upstream.calls();
        let sent = completion_calls(&calls);
        assert_eq!(sent.len(), 1, "{case}");
        assert_completion(
            sent[0].0,
            sent[0].1,
            FALLBACK_MODEL,
            &[("choices", json!(["use_installed"]))],
            &user,
        );
    }
}

#[tokio::test]
async fn the_preferred_free_model_is_selected_when_available() {
    for listed in [
        vec![PREFERRED_MODEL, FALLBACK_MODEL],
        vec![FALLBACK_MODEL, PREFERRED_MODEL],
    ] {
        let (upstream, gateway) = Upstream::start(
            models(&listed),
            completion(&json!({"choice": "use_installed"})),
        )
        .await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                setup_request_body(&["use_installed"]).to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK);

        let calls = upstream.calls();
        let sent = completion_calls(&calls);
        assert!(!sent.is_empty());
        for (headers, payload) in sent {
            assert_completion(
                headers,
                payload,
                PREFERRED_MODEL,
                &[("choices", json!(["use_installed"]))],
                &user,
            );
        }
        assert_eq!(models_calls(&calls), 1);
    }
}

#[tokio::test]
async fn configured_allowlisted_model_is_preferred_but_paid_configuration_is_ignored() {
    let (upstream, gateway) = Upstream::start_preferred(
        FALLBACK_MODEL,
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(
            identity,
            credential,
            setup_request_body(&["use_installed"]).to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let calls = upstream.calls();
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), 1);
    assert_completion(
        sent[0].0,
        sent[0].1,
        FALLBACK_MODEL,
        &[("choices", json!(["use_installed"]))],
        &user,
    );

    let (upstream, gateway) = Upstream::start_preferred(
        PAID_MODEL,
        catalog(vec![paid(PAID_MODEL), free(PREFERRED_MODEL)]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(0xbc, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(
            identity,
            credential,
            setup_request_body(&["use_installed"]).to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let calls = upstream.calls();
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), 1);
    assert_completion(
        sent[0].0,
        sent[0].1,
        PREFERRED_MODEL,
        &[("choices", json!(["use_installed"]))],
        &user,
    );
}

#[tokio::test]
async fn an_unavailable_preferred_model_falls_back_to_the_next_free_model() {
    for (case, listed) in [
        ("preferred unavailable", models(&[FALLBACK_MODEL])),
        (
            "only paid and fallback",
            catalog(vec![paid(PAID_MODEL), free(FALLBACK_MODEL)]),
        ),
    ] {
        let (upstream, gateway) =
            Upstream::start(listed, completion(&json!({"choice": "use_installed"}))).await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(
                identity,
                credential,
                setup_request_body(&["use_installed"]).to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{case}");

        let calls = upstream.calls();
        let sent = completion_calls(&calls);
        assert!(!sent.is_empty(), "{case}");
        for (headers, payload) in sent {
            assert_completion(
                headers,
                payload,
                FALLBACK_MODEL,
                &[("choices", json!(["use_installed"]))],
                &user,
            );
        }
    }
}

#[tokio::test]
async fn missing_compatible_free_models_are_unavailable() {
    const PRIVATE_ERROR: &str = "synthetic-private-model-list-error";

    for (case, models_response) in [
        (
            "paid models only",
            catalog(vec![paid(PAID_MODEL), paid("synthetic-paid-model")]),
        ),
        (
            "allowlisted free-looking model is paid",
            catalog(vec![paid(PREFERRED_MODEL), paid(FALLBACK_MODEL)]),
        ),
        (
            "allowlisted model has no cost",
            catalog(vec![unpriced(PREFERRED_MODEL), unpriced(FALLBACK_MODEL)]),
        ),
        (
            "allowlisted model is not chat",
            catalog(vec![model(PREFERRED_MODEL, "decision", 0.0, 0.0)]),
        ),
        ("empty model list", models(&[])),
        ("no data", (StatusCode::OK, json!({}))),
        (
            "wrong data type",
            (StatusCode::OK, json!({"data": "synthetic-list"})),
        ),
        (
            "provider error",
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": PRIVATE_ERROR}),
            ),
        ),
    ] {
        let (upstream, gateway) = Upstream::start(
            models_response,
            completion(&json!({"choice": "use_installed"})),
        )
        .await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(identity, credential, setup_body().to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(credential), "{case}");
        assert!(!text.contains(GATEWAY_KEY), "{case}");
        assert!(!text.contains(PAID_MODEL), "{case}");
        assert!(!text.contains(PRIVATE_ERROR), "{case}");
        assert!(completion_calls(&upstream.calls()).is_empty(), "{case}");
    }
}

#[tokio::test]
async fn first_model_unusable_output_falls_back_to_the_next_free_model() {
    let (upstream, gateway) = Upstream::start_script(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        vec![
            completion(&json!({"choice": "not_offered"})),
            completion(&json!({"choice": "use_installed"})),
        ],
    )
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(USER_NUMBER, false).await;
    let [(identity, credential), _] = credentials(&user);
    let response = fixture
        .send(request(
            identity,
            credential,
            setup_request_body(&["use_installed"]).to_string(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let calls = upstream.calls();
    let sent = completion_calls(&calls);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].1["model"], json!(PREFERRED_MODEL));
    assert_eq!(sent[1].1["model"], json!(FALLBACK_MODEL));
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
async fn provider_server_and_auth_failures_fall_back_and_are_hidden() {
    const PRIVATE_ERROR: &str = "synthetic-private-suflyor-upstream-error";
    for (first_status, second_status, expected) in [
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::OK,
            StatusCode::OK,
        ),
        (StatusCode::UNAUTHORIZED, StatusCode::OK, StatusCode::OK),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
        ),
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
        ),
    ] {
        let (upstream, gateway) = Upstream::start_script(
            models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
            vec![
                (first_status, json!({"error": PRIVATE_ERROR})),
                if second_status == StatusCode::OK {
                    completion(&json!({"choice": "use_installed"}))
                } else {
                    (second_status, json!({"error": PRIVATE_ERROR}))
                },
            ],
        )
        .await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(USER_NUMBER, false).await;
        let [(identity, credential), _] = credentials(&user);
        let response = fixture
            .send(request(identity, credential, setup_body().to_string()))
            .await;
        assert_eq!(
            response.status(),
            expected,
            "{first_status}/{second_status}"
        );
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(PRIVATE_ERROR));
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
        assert_eq!(completion_calls(&upstream.calls()).len(), 2);
    }
}

#[tokio::test]
async fn upstream_throttling_is_preserved_without_falling_back() {
    const PRIVATE_ERROR: &str = "synthetic-private-suflyor-throttle-error";
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": PRIVATE_ERROR}),
        ),
    )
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
    assert_eq!(completion_calls(&calls).len(), 1);
}

#[tokio::test]
async fn catalog_throttling_preserves_retry_after_without_a_completion() {
    let (upstream, gateway) = Upstream::start(
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "synthetic-private-catalog-throttle"}),
        ),
        completion(&json!({"choice": "use_installed"})),
    )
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
    assert!(completion_calls(&upstream.calls()).is_empty());
}

#[tokio::test]
async fn sibling_products_do_not_consume_suflyor_quota() {
    let (upstream, gateway) = Upstream::start(
        models(&[PREFERRED_MODEL, FALLBACK_MODEL]),
        completion(&json!({"choice": "use_installed"})),
    )
    .await;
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
    assert_eq!(completion_calls(&calls).len(), 7);
    assert_eq!(models_calls(&calls), 1);
}
