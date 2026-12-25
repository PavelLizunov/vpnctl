#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, mpsc};

use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::Response;
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

use super::nina_assistant::Gateway;
use super::vpnrouter_assistant::router;

const IDENTITY: &str = "x-vpnctl-identity";
const PATH: &str = "/api/v1/assistant/vpnrouter/plan";
const STEP_PATH: &str = "/api/v1/assistant/vpnrouter/step";

const MODEL: &str = "synthetic-vpnrouter-model";
const GATEWAY_KEY: &str = "synthetic-vpnrouter-server-key";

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
            id: UserId(format!("synthetic-vpnrouter-user-{number}")),
            uuid: vpnctl_crypto::gen_uuid(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some(format!("synthetic-vpnrouter-subscription_{number}")),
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
    requests: mpsc::Receiver<(HeaderMap, Value)>,
    server: tokio::task::JoinHandle<()>,
}

impl Upstream {
    async fn start(status: StatusCode, body: Value) -> (Self, Gateway) {
        Self::with_gate(status, body, None).await
    }

    async fn with_gate(
        status: StatusCode,
        body: Value,
        gate: Option<(Arc<Semaphore>, Arc<Semaphore>)>,
    ) -> (Self, Gateway) {
        let (record, requests) = mpsc::channel();
        let app = Router::new().route(
            "/synthetic/chat/completions",
            post(move |headers: HeaderMap, Json(payload): Json<Value>| {
                let record = record.clone();
                let body = body.clone();
                let gate = gate.clone();
                async move {
                    record.send((headers, payload)).unwrap();
                    if let Some((entered, release)) = gate {
                        entered.add_permits(1);
                        release.acquire().await.unwrap().forget();
                    }
                    (status, Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://{}/synthetic/chat/completions",
            listener.local_addr().unwrap()
        );
        let gateway = Gateway::new(&endpoint, MODEL, GATEWAY_KEY).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Self { requests, server }, gateway)
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn plan_body(locale: &str, goal: &str, target_available: bool) -> Value {
    json!({
        "schema": 1,
        "locale": locale,
        "goal": goal,
        "target_available": target_available
    })
}

fn completion(inner: &Value) -> Value {
    json!({"choices": [{"message": {"content": inner.to_string()}}]})
}

fn credentials(user: &User) -> [(&str, &str); 2] {
    [
        ("subscription", user.sub_token.as_deref().unwrap()),
        ("device", user.vpn_router_device_id.as_deref().unwrap()),
    ]
}

fn request(identity: &str, credential: &str, body: String) -> Request<Body> {
    request_at(PATH, identity, credential, body)
}

fn request_at(path: &str, identity: &str, credential: &str, body: String) -> Request<Body> {
    Request::post(path)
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
async fn disabled_accounts_are_forbidden_for_both_identities() {
    let (upstream, gateway) = Upstream::start(
        StatusCode::OK,
        completion(&json!({"operation": "route_only_app"})),
    )
    .await;
    let fixture = Fixture::new(Some(gateway)).await;
    let user = fixture.user(0xbc, true).await;
    let body = plan_body("en", "Route only Chrome through the VPN.", true);

    for (identity, credential) in credentials(&user) {
        let response = fixture
            .send(request(identity, credential, body.to_string()))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_no_store(&response);
    }
    assert!(upstream.requests.try_recv().is_err());
}

fn step_body() -> Value {
    json!({
        "schema": 2,
        "locale": "en",
        "goal": "Enable VPN",
        "connected": false,
        "busy": false,
        "simple": true,
        "controls": [
            {"id": 1, "name": "SmpToggleConnectCommand", "kind": "press"},
            {"id": 2, "name": "ChangeMode", "kind": "toggle", "active": false},
            {"id": 3, "name": "ServerRow", "kind": "select", "active": false},
            {"id": 4, "name": "SearchField", "kind": "text"},
            {"id": 32, "name": "SettingsMenu", "kind": "expand"}
        ]
    })
}

fn crash_observation() -> Value {
    json!({
        "fatal": true,
        "fault": "null_reference",
        "area": "startup",
        "signal": "none"
    })
}

fn crash_step_body() -> Value {
    let mut body = step_body();
    body["controls"] = json!([]);
    body["crash"] = crash_observation();
    body
}

fn diagnosis_reply(summary: &str) -> Value {
    json!({"operation": "diagnosis", "summary": summary})
}

#[tokio::test]
async fn step_diagnosis_summary_cannot_echo_account_credentials() {
    for (index, number) in [0xe9_u32, 0xea].into_iter().enumerate() {
        let subscription = format!("synthetic-vpnrouter-subscription_{number}");
        let device = format!("{number:032x}");
        let summary = if index == 0 {
            format!("Synthetic diagnosis for {subscription}.")
        } else {
            format!("Synthetic diagnosis for {device}.")
        };
        let (upstream, gateway) =
            Upstream::start(StatusCode::OK, completion(&diagnosis_reply(&summary))).await;
        let fixture = Fixture::new(Some(gateway)).await;
        let user = fixture.user(number, false).await;
        let [subscription_pair, device_pair] = credentials(&user);
        let (identity, credential) = if index == 0 {
            subscription_pair
        } else {
            device_pair
        };

        let response = fixture
            .send(request_at(
                STEP_PATH,
                identity,
                credential,
                crash_step_body().to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{summary}");
        assert_no_store(&response);
        let text = response_text(response).await;
        assert!(!text.contains(summary.as_str()));
        assert!(!text.contains(subscription.as_str()));
        assert!(!text.contains(device.as_str()));
        assert!(!text.contains(credential));
        assert!(!text.contains(GATEWAY_KEY));
        assert_eq!(upstream.requests.try_iter().count(), 1);
    }
}
