#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, mpsc};

use axum::body::{Body, to_bytes};

use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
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

const COMPLETIONS_PATH: &str = "/synthetic/chat/completions";
const GO_MODEL: &str = "deepseek-v4.1-flash";
const GATEWAY_KEY: &str = "synthetic-suflyor-gateway-key";
const UPSTREAM_RETRY_AFTER: &str = "16542";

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
