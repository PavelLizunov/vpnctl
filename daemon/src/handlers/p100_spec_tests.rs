//! Specification tests for the P100 gateway and its Telegram request flow.
//!
//! These tests are derived from `docs/specs/suflyor-p100.md` and
//! `docs/specs/suflyor-p100-telegram.md`. They use loopback HTTP fixtures for
//! both the llama/Strata upstream and the Telegram Bot API; no real account,
//! network endpoint or message is involved.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

use super::p100::{P100, RouterTestOptions, SwapPolicy};
use super::p100_telegram::P100Runtime;

const MODEL: &str = "synthetic-p100-model";
const TELEGRAM_SECRET: &str = "synthetic-p100-webhook-secret";
const TELEGRAM_BOT_TOKEN: &str = "1234567890:synthetic_p100_bot";
const TELEGRAM_BOT_USERNAME: &str = "synthetic_p100_bot";
const TELEGRAM_OWNER_ID: i64 = 777;

const STATUS_PATH: &str = "/api/v1/suflyor/p100/status";
const CATALOG_PATH: &str = "/api/v1/suflyor/p100/catalog";
const CONNECT_PATH: &str = "/api/v1/suflyor/p100/connect";
const REQUEST_PATH: &str = "/api/v1/suflyor/p100/request";
const MODELS_PATH: &str = "/api/v1/suflyor/p100/v1/models";
const CHAT_PATH: &str = "/api/v1/suflyor/p100/v1/chat/completions";
const WEBHOOK_PATH: &str = "/api/v1/suflyor/p100/telegram/webhook";
const SECRET_HEADER: &str = "x-telegram-bot-api-secret-token";
const IDENTITY_HEADER: &str = "x-vpnctl-identity";

const FIRST_CHUNK: &str = "data: {\"id\":\"synthetic\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"EARLY\"}}]}\n\n";
const LAST_CHUNK: &str = "data: {\"id\":\"synthetic\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"LATE\"},\"finish_reason\":\"stop\"}]}\n\n";

#[derive(Clone)]
struct Reply {
    status: StatusCode,
    body: Value,
}

impl Reply {
    fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body,
        }
    }
}

#[derive(Clone)]
enum ChatMode {
    Json(Value),
    Sse {
        release: Arc<Semaphore>,
        first: Arc<str>,
        last: Arc<str>,
    },
}

struct ChatRecord {
    headers: HeaderMap,
    payload: Value,
}

struct StrataInner {
    health: Mutex<Reply>,
    slots: Reply,
    slot_barrier: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    models: Reply,
    chat: ChatMode,
    calls: Mutex<Vec<String>>,
    chats: Mutex<Vec<ChatRecord>>,
}

struct MockStrata {
    base: String,
    inner: Arc<StrataInner>,
    server: JoinHandle<()>,
}

struct StrataConfig {
    health: Reply,
    slots: Reply,
    models: Reply,
    chat: ChatMode,
}

impl StrataConfig {
    fn available() -> Self {
        Self {
            health: Reply::ok(json!({
                "status": "ok",
                "model": MODEL,
                "loaded": true,
                "service": "llama",
            })),
            slots: Reply::ok(json!([{"id": 0, "is_processing": false}])),
            models: Reply::ok(json!({
                "object": "list",
                "data": [{"id": MODEL, "object": "model", "owned_by": "local"}],
            })),
            chat: ChatMode::Json(json!({
                "id": "synthetic-completion",
                "object": "chat.completion",
                "model": MODEL,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "synthetic answer"},
                    "finish_reason": "stop",
                }],
            })),
        }
    }

    fn streaming() -> Self {
        let mut config = Self::available();
        config.chat = ChatMode::Sse {
            release: Arc::new(Semaphore::new(0)),
            first: Arc::from(FIRST_CHUNK),
            last: Arc::from(LAST_CHUNK),
        };
        config
    }
}

impl MockStrata {
    async fn start(config: StrataConfig) -> Self {
        let inner = Arc::new(StrataInner {
            health: Mutex::new(config.health),
            slots: config.slots,
            slot_barrier: Mutex::new(None),
            models: config.models,
            chat: config.chat,
            calls: Mutex::new(Vec::new()),
            chats: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/health", get(strata_health))
            .route("/slots", get(strata_slots))
            .route("/v1/models", get(strata_models))
            .route("/v1/chat/completions", post(strata_chat))
            .with_state(Arc::clone(&inner));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base,
            inner,
            server,
        }
    }

    fn base(&self) -> &str {
        &self.base
    }

    fn chat_calls(&self) -> Vec<(HeaderMap, Value)> {
        self.inner
            .chats
            .lock()
            .unwrap()
            .iter()
            .map(|record| (record.headers.clone(), record.payload.clone()))
            .collect()
    }
}

impl Drop for MockStrata {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn strata_health(State(inner): State<Arc<StrataInner>>) -> Response {
    inner.calls.lock().unwrap().push("GET /health".to_owned());
    json_reply(inner.health.lock().unwrap().clone())
}

async fn strata_slots(State(inner): State<Arc<StrataInner>>) -> Response {
    inner.calls.lock().unwrap().push("GET /slots".to_owned());
    let barrier = inner.slot_barrier.lock().unwrap().clone();
    if let Some(barrier) = barrier {
        tokio::time::timeout(Duration::from_secs(2), barrier.wait())
            .await
            .unwrap();
    }
    json_reply(inner.slots.clone())
}

async fn strata_models(State(inner): State<Arc<StrataInner>>) -> Response {
    inner
        .calls
        .lock()
        .unwrap()
        .push("GET /v1/models".to_owned());
    json_reply(inner.models.clone())
}

async fn strata_chat(
    State(inner): State<Arc<StrataInner>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    inner
        .calls
        .lock()
        .unwrap()
        .push("POST /v1/chat/completions".to_owned());
    inner.chats.lock().unwrap().push(ChatRecord {
        headers,
        payload: payload.clone(),
    });
    match &inner.chat {
        ChatMode::Json(body) => json_reply(Reply::ok(body.clone())),
        ChatMode::Sse {
            release,
            first,
            last,
        } => {
            let release = Arc::clone(release);
            let first = first.to_string();
            let last = last.to_string();
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, Infallible>>(8);
            tokio::spawn(async move {
                if tx.send(Ok(Bytes::from(first))).await.is_err() {
                    return;
                }
                let _ = release.acquire().await;
                if tx.send(Ok(Bytes::from(last))).await.is_err() {
                    return;
                }
                let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/event-stream")
                .header(CACHE_CONTROL, "no-store")
                .body(Body::from_stream(ReceiverStream::new(rx)))
                .unwrap()
        }
    }
}

fn json_reply(reply: Reply) -> Response {
    (reply.status, Json(reply.body)).into_response()
}

struct TelegramCall {
    method: String,
    payload: Value,
}

struct TelegramInner {
    calls: Mutex<Vec<TelegramCall>>,
    delivered: Mutex<Vec<TelegramCall>>,
    next_reply: Mutex<Option<(&'static str, Reply)>>,
}

struct MockTelegram {
    base: String,
    inner: Arc<TelegramInner>,
    server: JoinHandle<()>,
}

impl MockTelegram {
    async fn start() -> Self {
        let inner = Arc::new(TelegramInner {
            calls: Mutex::new(Vec::new()),
            delivered: Mutex::new(Vec::new()),
            next_reply: Mutex::new(None),
        });
        let app = Router::new()
            .route("/bot{token}/{method}", post(telegram_api))
            .with_state(Arc::clone(&inner));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base,
            inner,
            server,
        }
    }

    fn base(&self) -> &str {
        &self.base
    }

    fn all_calls(&self) -> usize {
        self.inner.calls.lock().unwrap().len()
    }

    fn delivered(&self, method: &str) -> Vec<Value> {
        self.inner
            .delivered
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.method == method)
            .map(|call| call.payload.clone())
            .collect()
    }
}

impl Drop for MockTelegram {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn telegram_api(
    State(inner): State<Arc<TelegramInner>>,
    Path((_token, method)): Path<(String, String)>,
    Json(payload): Json<Value>,
) -> Response {
    inner.calls.lock().unwrap().push(TelegramCall {
        method: method.clone(),
        payload: payload.clone(),
    });
    if let Some((_, reply)) = inner
        .next_reply
        .lock()
        .unwrap()
        .take_if(|(target, _)| *target == method.as_str())
    {
        return json_reply(reply);
    }
    inner.delivered.lock().unwrap().push(TelegramCall {
        method: method.clone(),
        payload: payload.clone(),
    });
    let result = match method.as_str() {
        "sendMessage" => {
            let chat_id = payload.get("chat_id").cloned().unwrap_or(json!(0));
            json!({
                "message_id": 41,
                "date": 1,
                "chat": {"id": chat_id, "type": "private"},
                "text": payload.get("text").cloned().unwrap_or(json!("")),
            })
        }
        "editMessageText" => {
            let chat_id = payload.get("chat_id").cloned().unwrap_or(json!(0));
            json!({
                "message_id": payload.get("message_id").cloned().unwrap_or(json!(41)),
                "date": 1,
                "chat": {"id": chat_id, "type": "private"},
                "text": payload.get("text").cloned().unwrap_or(json!("")),
            })
        }
        "getMe" => json!({
            "id": 1234567890,
            "is_bot": true,
            "first_name": "Synthetic",
            "username": TELEGRAM_BOT_USERNAME,
        }),
        _ => json!(true),
    };
    (StatusCode::OK, Json(json!({"ok": true, "result": result}))).into_response()
}

struct Fixture {
    gateway: Router,
    telegram: Router,
    full: Router,
    p100: Arc<P100>,
    inventory: SqliteInventory,
    writer: JoinHandle<()>,
    strata: MockStrata,
    telegram_api: MockTelegram,
    runtime: P100Runtime,
    _directory: tempfile::TempDir,
}

impl Fixture {
    async fn new(strata: StrataConfig) -> Self {
        Self::with_p100(strata, |upstream| P100::for_tests(upstream.base(), MODEL)).await
    }

    async fn with_p100(
        strata: StrataConfig,
        make_p100: impl FnOnce(&MockStrata) -> Arc<P100>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let inventory = SqliteInventory::open(&directory.path().join("inventory.db"))
            .await
            .unwrap();
        let strata = MockStrata::start(strata).await;
        let telegram_api = MockTelegram::start().await;
        let runtime = test_runtime(&telegram_api);
        let (mut state, writer) =
            crate::app::make_app_state_for_tests(inventory.clone(), test_registry());
        let p100 = make_p100(&strata);
        state.p100 = Arc::clone(&p100);
        let gateway = super::p100::router(state.clone());
        let telegram =
            super::p100_telegram::router_with_runtime(runtime.clone()).with_state(state.clone());
        let full = crate::app::router(state);
        Self {
            gateway,
            telegram,
            full,
            p100,
            inventory,
            writer,
            strata,
            telegram_api,
            runtime,
            _directory: directory,
        }
    }

    async fn rebuild(&mut self) {
        let (mut state, writer) =
            crate::app::make_app_state_for_tests(self.inventory.clone(), test_registry());
        let p100 = P100::for_tests(self.strata.base(), MODEL);
        state.p100 = Arc::clone(&p100);
        let gateway = super::p100::router(state.clone());
        let telegram = super::p100_telegram::router_with_runtime(self.runtime.clone())
            .with_state(state.clone());
        let full = crate::app::router(state);
        self.writer.abort();
        self.writer = writer;
        self.p100 = p100;
        self.gateway = gateway;
        self.telegram = telegram;
        self.full = full;
    }

    async fn user(&self, number: u32, disabled: bool) -> User {
        let user = User {
            id: UserId(format!("synthetic-p100-user-{number}")),
            uuid: vpnctl_crypto::gen_uuid(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some(format!("synthetic-p100-subscription_{number}")),
            vpn_router_device_id: Some(format!("{number:032x}")),
            disabled,
        };
        self.inventory.add_user(&user).await.unwrap();
        user
    }

    async fn lapse(&self, user: &User, number: u32) {
        self.inventory
            .link_boosty_subscriber(&user.id, i64::from(number) + 1000)
            .await
            .unwrap();
        self.inventory
            .observe_boosty_lapse(&user.id, Some(1))
            .await
            .unwrap();
    }

    async fn recover(&self, user: &User) {
        self.inventory
            .observe_boosty_lapse(&user.id, None)
            .await
            .unwrap();
    }

    async fn disable(&self, user: &User, disabled: bool) {
        self.inventory
            .set_user_disabled(&user.id, disabled)
            .await
            .unwrap();
    }

    async fn gateway(&self, request: Request<Body>) -> Response {
        self.gateway.clone().oneshot(request).await.unwrap()
    }

    async fn webhook(&self, request: Request<Body>) -> Response {
        self.telegram.clone().oneshot(request).await.unwrap()
    }

    async fn full(&self, request: Request<Body>) -> Response {
        self.full.clone().oneshot(request).await.unwrap()
    }

    async fn connect(&self, identity: &str, credential: &str) -> String {
        let response = self
            .gateway(p100_request(CONNECT_PATH, identity, credential))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_json(response).await;
        body["access_token"].as_str().unwrap().to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

fn test_registry() -> Arc<vpnctl_core::Registry> {
    Arc::new(crate::app::build_registry().unwrap())
}

fn test_runtime(telegram: &MockTelegram) -> P100Runtime {
    P100Runtime::for_tests(
        TELEGRAM_BOT_TOKEN,
        TELEGRAM_OWNER_ID,
        TELEGRAM_BOT_USERNAME,
        TELEGRAM_SECRET,
        url::Url::parse(telegram.base()).unwrap(),
    )
}

fn credentials(user: &User) -> [(&str, &str); 2] {
    [
        ("subscription", user.sub_token.as_deref().unwrap()),
        ("device", user.vpn_router_device_id.as_deref().unwrap()),
    ]
}

fn request_with_headers(
    method: Method,
    path: &str,
    authorization: Option<String>,
    identity: Option<&str>,
    body: String,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(authorization) = authorization {
        builder = builder.header(AUTHORIZATION, authorization);
    }
    if let Some(identity) = identity {
        builder = builder.header(IDENTITY_HEADER, identity);
    }
    builder
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

fn p100_request(path: &str, identity: &str, credential: &str) -> Request<Body> {
    request_with_headers(
        Method::POST,
        path,
        Some(format!("Bearer {credential}")),
        Some(identity),
        "{}".to_owned(),
    )
}

fn p100_body_request(path: &str, identity: &str, credential: &str, body: String) -> Request<Body> {
    request_with_headers(
        Method::POST,
        path,
        Some(format!("Bearer {credential}")),
        Some(identity),
        body,
    )
}

fn token_request(method: Method, path: &str, token: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {token}"));
    match body {
        Some(body) => builder
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

fn chat_body(stream: bool) -> Value {
    json!({
        "model": MODEL,
        "messages": [{"role": "user", "content": "synthetic prompt"}],
        "stream": stream,
    })
}

fn webhook_request(secret: Option<&str>, update: &Value) -> Request<Body> {
    let mut builder = Request::post(WEBHOOK_PATH).header(CONTENT_TYPE, "application/json");
    if let Some(secret) = secret {
        builder = builder.header(SECRET_HEADER, secret);
    }
    builder.body(Body::from(update.to_string())).unwrap()
}

fn raw_webhook_request(secret: &str, body: &str) -> Request<Body> {
    Request::post(WEBHOOK_PATH)
        .header(CONTENT_TYPE, "application/json")
        .header(SECRET_HEADER, secret)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn start_update(update_id: i64, chat_id: i64, code: &str) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": update_id,
            "date": 1,
            "chat": {"id": chat_id, "type": "private"},
            "from": {"id": chat_id, "is_bot": false, "first_name": "Synthetic"},
            "text": format!("/start {code}"),
        },
    })
}

fn callback_update(update_id: i64, chat_id: i64, data: &str) -> Value {
    json!({
        "update_id": update_id,
        "callback_query": {
            "id": format!("callback-{update_id}"),
            "from": {"id": chat_id, "is_bot": false, "first_name": "Synthetic"},
            "message": {
                "message_id": 41,
                "date": 1,
                "chat": {"id": chat_id, "type": "private"},
                "text": "synthetic owner card",
            },
            "chat_instance": "synthetic-chat-instance",
            "data": data,
        },
    })
}

async fn response_json(response: Response) -> Value {
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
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

fn assert_p100_token(token: &str) {
    assert_eq!(token.len(), 51, "{token}");
    let suffix = token.strip_prefix("p100_v1_").unwrap();
    assert_eq!(suffix.len(), 43);
    assert!(
        suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    );
}

fn telegram_code(link: &str) -> String {
    let url = url::Url::parse(link).unwrap();
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("t.me"));
    assert!(url.username().is_empty());
    assert!(url.password().is_none());
    assert!(url.fragment().is_none());
    let segments: Vec<&str> = url.path_segments().unwrap().collect();
    assert_eq!(segments.len(), 1);
    assert!(!segments[0].is_empty());
    assert!(
        segments[0]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    );
    assert_eq!(url.query_pairs().count(), 1);
    let mut start = url
        .query_pairs()
        .filter(|(key, _)| key.as_ref() == "start")
        .map(|(_, value)| value.into_owned());
    let code = start.next().unwrap();
    assert!(start.next().is_none());
    assert!((8..=128).contains(&code.len()), "{code}");
    assert!(
        code.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    );
    code
}

fn assert_link_confidential(link: &str, user: &User) {
    for private in [
        user.id.0.as_str(),
        user.sub_token.as_deref().unwrap(),
        user.vpn_router_device_id.as_deref().unwrap(),
    ] {
        assert!(!link.contains(private), "link leaked {private}");
    }
    assert!(!link.contains('@'));
}

fn owner_cards(telegram: &MockTelegram) -> Vec<Value> {
    telegram
        .delivered("sendMessage")
        .into_iter()
        .filter(|payload| payload["chat_id"].as_i64() == Some(TELEGRAM_OWNER_ID))
        .collect()
}

fn chat_messages(telegram: &MockTelegram, chat_id: i64) -> Vec<Value> {
    telegram
        .delivered("sendMessage")
        .into_iter()
        .filter(|payload| payload["chat_id"].as_i64() == Some(chat_id))
        .collect()
}

fn callbacks(card: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(rows) = card["reply_markup"]["inline_keyboard"].as_array() {
        for row in rows {
            if let Some(buttons) = row.as_array() {
                for button in buttons {
                    if let (Some(text), Some(data)) =
                        (button["text"].as_str(), button["callback_data"].as_str())
                    {
                        out.push((text.to_owned(), data.to_owned()));
                    }
                }
            }
        }
    }
    out
}

fn callback_by(card: &Value, needle: &str) -> String {
    callbacks(card)
        .into_iter()
        .find(|(text, _)| text.to_lowercase().contains(needle))
        .map(|(_, data)| data)
        .unwrap_or_else(|| panic!("no callback containing {needle} in {card}"))
}

async fn request_body(fixture: &Fixture, user: &User) -> Value {
    let response = fixture
        .webhook(p100_request(
            REQUEST_PATH,
            "subscription",
            user.sub_token.as_deref().unwrap(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    response_json(response).await
}

async fn status_body(fixture: &Fixture, user: &User) -> Value {
    let response = fixture
        .gateway(p100_request(
            STATUS_PATH,
            "subscription",
            user.sub_token.as_deref().unwrap(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    response_json(response).await
}

async fn start_chat(fixture: &Fixture, update_id: i64, chat_id: i64, code: &str) -> StatusCode {
    fixture
        .webhook(webhook_request(
            Some(TELEGRAM_SECRET),
            &start_update(update_id, chat_id, code),
        ))
        .await
        .status()
}

async fn send_callback(fixture: &Fixture, update_id: i64, chat_id: i64, data: &str) -> StatusCode {
    fixture
        .webhook(webhook_request(
            Some(TELEGRAM_SECRET),
            &callback_update(update_id, chat_id, data),
        ))
        .await
        .status()
}

async fn wait_for_admission(fixture: &Fixture, expected: usize) {
    for _ in 0..100 {
        if fixture.p100.active_streams_for_tests() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        fixture.p100.active_streams_for_tests(),
        expected,
        "P100 admission slot did not settle"
    );
}

#[tokio::test]
async fn meta_routes_reject_missing_unknown_disabled_and_lapsed_identities() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let active = fixture.user(1, false).await;
    let disabled = fixture.user(2, true).await;
    let lapsed = fixture.user(3, false).await;
    fixture.lapse(&lapsed, 3).await;
    let [(subscription, token), _] = credentials(&active);
    let body = "{}".to_owned();

    for path in [STATUS_PATH, CONNECT_PATH] {
        for (name, authorization, identity) in [
            ("missing bearer", None, Some(("subscription", token))),
            ("missing identity", Some(("subscription", token)), None),
            (
                "unknown identity",
                Some(("account", token)),
                Some(("account", token)),
            ),
            (
                "wrong credential type",
                Some(("device", token)),
                Some(("device", token)),
            ),
            (
                "unknown token",
                Some(("subscription", "synthetic-unknown")),
                Some(("subscription", "synthetic-unknown")),
            ),
        ] {
            let authorization = authorization.map(|(_, value)| format!("Bearer {value}"));
            let identity = identity.map(|(identity, _)| identity);
            let request =
                request_with_headers(Method::POST, path, authorization, identity, body.clone());
            let response = fixture.gateway(request).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{name} {path}");
            assert_no_store(&response);
        }
        for (identity, credential) in credentials(&disabled) {
            let response = fixture
                .gateway(p100_request(path, identity, credential))
                .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_no_store(&response);
            assert_eq!(
                response_json(response).await,
                json!({"error": "subscription_disabled"})
            );
        }
        for (identity, credential) in credentials(&lapsed) {
            let response = fixture
                .gateway(p100_request(path, identity, credential))
                .await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{identity} {path}"
            );
            assert_no_store(&response);
            assert_eq!(
                response_json(response).await,
                json!({"error": "subscription_lapsed"})
            );
        }
    }

    for (name, request) in [
        (
            "missing bearer",
            request_with_headers(
                Method::POST,
                REQUEST_PATH,
                None,
                Some("subscription"),
                body.clone(),
            ),
        ),
        (
            "unknown identity",
            request_with_headers(
                Method::POST,
                REQUEST_PATH,
                Some(format!("Bearer {token}")),
                Some("account"),
                body.clone(),
            ),
        ),
        (
            "unknown token",
            p100_body_request(
                REQUEST_PATH,
                "subscription",
                "synthetic-unknown",
                body.clone(),
            ),
        ),
    ] {
        let response = fixture.webhook(request).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{name}");
        assert_no_store(&response);
    }
    for (identity, credential) in credentials(&disabled) {
        let response = fixture
            .webhook(p100_body_request(
                REQUEST_PATH,
                identity,
                credential,
                body.clone(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_no_store(&response);
        assert_eq!(
            response_json(response).await,
            json!({"error": "subscription_disabled"})
        );
    }
    for (identity, credential) in credentials(&lapsed) {
        let response = fixture
            .webhook(p100_body_request(
                REQUEST_PATH,
                identity,
                credential,
                body.clone(),
            ))
            .await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{identity} {REQUEST_PATH}"
        );
        assert_no_store(&response);
        assert_eq!(
            response_json(response).await,
            json!({"error": "subscription_expired"})
        );
    }
    assert_eq!(fixture.telegram_api.all_calls(), 0);
    assert!(
        fixture
            .inventory
            .p100_token_for_user(&disabled.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .inventory
            .p100_token_for_user(&lapsed.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .inventory
            .suflyor_p100_request(disabled.id.0.as_str())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        fixture
            .inventory
            .suflyor_p100_request(lapsed.id.0.as_str())
            .await
            .unwrap()
            .is_none()
    );

    let unknown_field = fixture
        .webhook(p100_body_request(
            REQUEST_PATH,
            subscription,
            token,
            json!({"extra": true}).to_string(),
        ))
        .await;
    assert_eq!(unknown_field.status(), StatusCode::BAD_REQUEST);
    let oversized = fixture
        .gateway(p100_body_request(
            STATUS_PATH,
            subscription,
            token,
            " ".repeat(4097),
        ))
        .await;
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_request = fixture
        .webhook(p100_body_request(
            REQUEST_PATH,
            subscription,
            token,
            " ".repeat(2049),
        ))
        .await;
    assert_eq!(oversized_request.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        fixture
            .inventory
            .suflyor_p100_request(active.id.0.as_str())
            .await
            .unwrap()
            .is_none(),
        "rejected request bodies must not create a request row"
    );

    fixture.recover(&lapsed).await;
    for (identity, credential) in credentials(&lapsed) {
        let response = fixture
            .gateway(p100_request(STATUS_PATH, identity, credential))
            .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{identity} {STATUS_PATH}"
        );
        assert_no_store(&response);
        assert_eq!(
            response_json(response).await,
            json!({"state": "available", "model": MODEL, "request_state": "none"})
        );
    }

    let requested = request_body(&fixture, &lapsed).await;
    assert_eq!(requested["request_state"], "pending");
    let link = requested["telegram_url"].as_str().unwrap();
    let start_code = telegram_code(link);
    assert_link_confidential(link, &lapsed);

    let [(subscription, subscription_token), (device, device_id)] = credentials(&lapsed);
    let repeated = fixture
        .webhook(p100_request(REQUEST_PATH, device, device_id))
        .await;
    assert_eq!(repeated.status(), StatusCode::OK);
    assert_no_store(&repeated);
    assert_eq!(response_json(repeated).await, requested);
    let requests = fixture
        .inventory
        .suflyor_p100_request_history(&lapsed.id.0)
        .await
        .unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].state.as_str(), "pending");
    assert_eq!(requests[0].start_token, start_code);
    assert!(
        fixture
            .inventory
            .suflyor_p100_outbox(&requests[0].id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(fixture.telegram_api.all_calls(), 0);
    assert!(
        fixture
            .inventory
            .p100_token_for_user(&lapsed.id)
            .await
            .unwrap()
            .is_none(),
        "requesting capacity must not mint an inference token"
    );

    let access_token = fixture.connect(subscription, subscription_token).await;
    assert_p100_token(&access_token);
    assert!(!access_token.contains(subscription_token));
    assert!(!access_token.contains(device_id));
    assert_eq!(fixture.connect(device, device_id).await, access_token);
    assert_eq!(
        fixture
            .inventory
            .p100_token_for_user(&lapsed.id)
            .await
            .unwrap()
            .as_deref(),
        Some(access_token.as_str())
    );
}

#[tokio::test]
async fn scoped_token_opens_only_the_p100_inference_surface() {
    let mut fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let [(subscription, subscription_token), (_device, device_id)] = credentials(&user);
    let token = fixture.connect(subscription, subscription_token).await;
    assert_p100_token(&token);
    assert_eq!(
        fixture
            .inventory
            .p100_token_for_user(&user.id)
            .await
            .unwrap()
            .as_deref(),
        Some(token.as_str())
    );

    let models = fixture
        .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
        .await;
    assert_eq!(models.status(), StatusCode::OK);
    assert_no_store(&models);
    let models = response_json(models).await;
    assert_eq!(models["object"], "list");
    assert_eq!(models["data"][0]["id"], MODEL);
    assert_eq!(models["data"][0]["object"], "model");
    assert_eq!(models["data"][0]["owned_by"], "suflyor");

    for credential in [subscription_token, device_id] {
        let response = fixture
            .gateway(token_request(Method::GET, MODELS_PATH, credential, None))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()["www-authenticate"].to_str().unwrap(),
            "Bearer"
        );
    }
    let status_with_p100 = fixture
        .gateway(request_with_headers(
            Method::POST,
            STATUS_PATH,
            Some(format!("Bearer {token}")),
            Some("subscription"),
            "{}".to_owned(),
        ))
        .await;
    assert_eq!(status_with_p100.status(), StatusCode::UNAUTHORIZED);

    let assistant = fixture
        .full(token_request(
            Method::POST,
            "/api/v1/assistant/suflyor",
            &token,
            Some(json!({"task": "setup"})),
        ))
        .await;
    assert_eq!(assistant.status(), StatusCode::UNAUTHORIZED);

    let chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(chat_body(false)),
        ))
        .await;
    assert_eq!(chat.status(), StatusCode::OK);
    assert_no_store(&chat);
    let chat = response_json(chat).await;
    assert_eq!(chat["model"], MODEL);
    assert_eq!(chat["choices"][0]["message"]["content"], "synthetic answer");
    let calls = fixture.strata.chat_calls();
    assert_eq!(calls.len(), 1);
    let (headers, payload) = &calls[0];
    assert_eq!(payload["model"], MODEL);
    assert_eq!(payload["stream"], false);
    assert_eq!(payload["messages"][0]["role"], "user");
    assert!(!payload.to_string().contains(subscription_token));
    assert!(!payload.to_string().contains(device_id));
    assert!(!payload.to_string().contains(user.id.0.as_str()));
    assert!(headers.get(IDENTITY_HEADER).is_none());

    let missing_model = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "messages": [{"role": "user", "content": "fill the model"}],
                "stream": false,
            })),
        ))
        .await;
    assert_eq!(missing_model.status(), StatusCode::OK);
    let calls = fixture.strata.chat_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].1["model"], MODEL);

    let mismatch = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": "synthetic-other-model",
                "messages": [{"role": "user", "content": "wrong model"}],
                "stream": false,
            })),
        ))
        .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fixture.strata.chat_calls().len(), 2);

    let forbidden = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": MODEL,
                "messages": [{"role": "user", "content": "hidden backend"}],
                "url": "http://127.0.0.1:9/private",
                "stream": false,
            })),
        ))
        .await;
    assert_eq!(forbidden.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fixture.strata.chat_calls().len(), 2);

    fixture.disable(&user, true).await;
    for request in [
        token_request(Method::GET, MODELS_PATH, &token, None),
        token_request(Method::POST, CHAT_PATH, &token, Some(chat_body(false))),
    ] {
        let response = fixture.gateway(request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    fixture.disable(&user, false).await;
    assert_eq!(
        fixture
            .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
            .await
            .status(),
        StatusCode::OK
    );

    fixture.lapse(&user, 1).await;
    for request in [
        token_request(Method::GET, MODELS_PATH, &token, None),
        token_request(Method::POST, CHAT_PATH, &token, Some(chat_body(false))),
    ] {
        let response = fixture.gateway(request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    fixture.recover(&user).await;

    fixture.rebuild().await;
    assert_eq!(
        fixture
            .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        fixture
            .inventory
            .p100_token_for_user(&user.id)
            .await
            .unwrap()
            .as_deref(),
        Some(token.as_str())
    );
}

#[tokio::test]
async fn one_admission_slot_is_shared_atomically_and_released_on_cancel() {
    let fixture = Fixture::new(StrataConfig::streaming()).await;
    let first_user = fixture.user(1, false).await;
    let second_user = fixture.user(2, false).await;
    let first_token = fixture
        .connect("subscription", first_user.sub_token.as_deref().unwrap())
        .await;
    let second_token = fixture
        .connect(
            "device",
            second_user.vpn_router_device_id.as_deref().unwrap(),
        )
        .await;

    let first = fixture.gateway(token_request(
        Method::POST,
        CHAT_PATH,
        &first_token,
        Some(chat_body(true)),
    ));
    let second = fixture.gateway(token_request(
        Method::POST,
        CHAT_PATH,
        &second_token,
        Some(chat_body(true)),
    ));
    let (first, second) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(first, second)
    })
    .await
    .expect("concurrent chat admission did not settle");
    let mut statuses = [first.status(), second.status()];
    statuses.sort_by_key(|status| status.as_u16());
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "one upstream slot must be admitted exactly once"
    );
    assert_eq!(fixture.strata.chat_calls().len(), 1);
    assert_eq!(fixture.p100.active_streams_for_tests(), 1);
    assert_eq!(status_body(&fixture, &first_user).await["state"], "busy");
    assert_eq!(
        fixture
            .gateway(p100_request(
                CONNECT_PATH,
                "subscription",
                first_user.sub_token.as_deref().unwrap(),
            ))
            .await
            .status(),
        StatusCode::CONFLICT
    );

    let ok = if first.status() == StatusCode::OK {
        first
    } else {
        second
    };
    drop(ok);
    wait_for_admission(&fixture, 0).await;
    assert_eq!(
        status_body(&fixture, &first_user).await["state"],
        "available"
    );
    assert_eq!(
        fixture
            .gateway(p100_request(
                CONNECT_PATH,
                "subscription",
                first_user.sub_token.as_deref().unwrap(),
            ))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn telegram_webhook_requires_the_exact_secret_and_ignores_unknown_updates() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());

    for secret in [None, Some("synthetic-wrong-secret")] {
        let response = fixture
            .webhook(webhook_request(secret, &start_update(1, 555, &code)))
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_no_store(&response);
    }
    assert_eq!(fixture.telegram_api.all_calls(), 0);

    let malformed = fixture
        .webhook(raw_webhook_request(TELEGRAM_SECRET, "{"))
        .await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    let too_large = fixture
        .webhook(raw_webhook_request(
            TELEGRAM_SECRET,
            &" ".repeat(8 * 1024 + 1),
        ))
        .await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let unknown = fixture
        .webhook(webhook_request(
            Some(TELEGRAM_SECRET),
            &json!({"update_id": 2, "edited_message": {}}),
        ))
        .await;
    assert_eq!(unknown.status(), StatusCode::OK);
    assert_no_store(&unknown);
    assert_eq!(fixture.telegram_api.all_calls(), 0);
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );
}

#[tokio::test]
async fn only_the_owner_can_decide_and_the_decision_is_idempotent() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());
    assert_eq!(start_chat(&fixture, 30, 555, &code).await, StatusCode::OK);
    let card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let approve = callback_by(&card, "approve");
    let deny = callback_by(&card, "deny");

    assert_eq!(
        send_callback(&fixture, 31, 999, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );

    assert_eq!(
        send_callback(&fixture, 32, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "approved"
    );
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 2);

    let delivered = fixture.telegram_api.delivered("sendMessage").len();
    assert_eq!(
        send_callback(&fixture, 32, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        fixture.telegram_api.delivered("sendMessage").len(),
        delivered
    );
    assert_eq!(
        send_callback(&fixture, 33, TELEGRAM_OWNER_ID, &deny).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "approved"
    );

    let other = fixture.user(2, false).await;
    let other_request = request_body(&fixture, &other).await;
    assert_eq!(other_request["request_state"], "pending");
    assert_eq!(
        send_callback(&fixture, 34, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &other).await["request_state"],
        "pending"
    );

    let other_code = telegram_code(other_request["telegram_url"].as_str().unwrap());
    assert_eq!(
        start_chat(&fixture, 35, 556, &other_code).await,
        StatusCode::OK
    );
    let other_card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let other_approve = callback_by(&other_card, "approve");
    let other_id = other_approve.rsplit(':').next().unwrap();
    for (update_id, from, state) in [(36, 999, "pending"), (37, TELEGRAM_OWNER_ID, "approved")] {
        let mut command = start_update(update_id, from, "");
        command["message"]["text"] = json!(format!("/approve {other_id}"));
        assert_eq!(
            fixture
                .webhook(webhook_request(Some(TELEGRAM_SECRET), &command))
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            status_body(&fixture, &other).await["request_state"],
            state,
            "/approve from {from}"
        );
    }
}

#[derive(Clone)]
struct RouterWorkerState {
    aliases: Vec<String>,
    running_state: Option<String>,
    configured_slots: Option<usize>,
    health: Reply,
    slots: Reply,
}

struct MockRouterInner {
    workers: Mutex<Vec<(String, RouterWorkerState)>>,
    calls: Mutex<Vec<String>>,
    chats: Mutex<Vec<ChatRecord>>,
    stream_chat: Mutex<bool>,
    auto_swap_on_chat: Mutex<bool>,
    swap_started: Mutex<Option<Arc<tokio::sync::Notify>>>,
    swap_release: Mutex<Option<Arc<Semaphore>>>,
}

struct MockLlamaSwap {
    base: String,
    inner: Arc<MockRouterInner>,
    server: JoinHandle<()>,
}

impl MockLlamaSwap {
    async fn start(workers: Vec<(String, RouterWorkerState)>) -> Self {
        let inner = Arc::new(MockRouterInner {
            workers: Mutex::new(workers),
            calls: Mutex::new(Vec::new()),
            chats: Mutex::new(Vec::new()),
            stream_chat: Mutex::new(false),
            auto_swap_on_chat: Mutex::new(false),
            swap_started: Mutex::new(None),
            swap_release: Mutex::new(None),
        });
        let app = Router::new()
            .route("/health", get(router_root_health))
            .route("/running", get(router_running))
            .route("/v1/models", get(router_models_list))
            .route("/upstream/{*tail}", get(router_upstream))
            .route("/v1/chat/completions", post(router_chat))
            .with_state(Arc::clone(&inner));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base,
            inner,
            server,
        }
    }

    fn base(&self) -> &str {
        &self.base
    }

    fn set_workers(&self, workers: Vec<(String, RouterWorkerState)>) {
        *self.inner.workers.lock().unwrap() = workers;
    }

    fn enable_auto_swap(&self) -> (Arc<tokio::sync::Notify>, Arc<Semaphore>) {
        *self.inner.auto_swap_on_chat.lock().unwrap() = true;
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(Semaphore::new(0));
        *self.inner.swap_started.lock().unwrap() = Some(Arc::clone(&started));
        *self.inner.swap_release.lock().unwrap() = Some(Arc::clone(&release));
        (started, release)
    }

    fn calls(&self) -> Vec<String> {
        self.inner.calls.lock().unwrap().clone()
    }

    fn chat_calls(&self) -> Vec<(HeaderMap, Value)> {
        self.inner
            .chats
            .lock()
            .unwrap()
            .iter()
            .map(|record| (record.headers.clone(), record.payload.clone()))
            .collect()
    }
}

impl Drop for MockLlamaSwap {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn router_worker(aliases: &[&str], running_state: Option<&str>, slots: Value) -> RouterWorkerState {
    let configured_slots = slots.as_array().map(Vec::len).filter(|&len| len > 0);
    RouterWorkerState {
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        running_state: running_state.map(str::to_owned),
        configured_slots,
        health: Reply::ok(json!({"status": "ok"})),
        slots: Reply::ok(slots),
    }
}

async fn router_root_health(State(inner): State<Arc<MockRouterInner>>) -> Response {
    inner.calls.lock().unwrap().push("GET /health".to_owned());
    (StatusCode::OK, "OK").into_response()
}

async fn router_running(State(inner): State<Arc<MockRouterInner>>) -> Response {
    inner.calls.lock().unwrap().push("GET /running".to_owned());
    let running: Vec<Value> = inner
        .workers
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(model, state)| {
            state.running_state.as_ref().map(|run_state| {
                json!({
                    "model": model,
                    "state": run_state,
                    "proxy": "http://127.0.0.1:18094",
                    "ttl": 0,
                })
            })
        })
        .collect();
    Json(json!({"running": running})).into_response()
}

async fn router_models_list(State(inner): State<Arc<MockRouterInner>>) -> Response {
    inner
        .calls
        .lock()
        .unwrap()
        .push("GET /v1/models".to_owned());
    let data: Vec<Value> = inner
        .workers
        .lock()
        .unwrap()
        .iter()
        .map(|(model, state)| {
            let mut llamaswap = json!({
                "aliases": state.aliases,
                "type": "model",
                "upstream": "llama-server",
            });
            if let Some(slots) = state.configured_slots {
                llamaswap["slots"] = json!(slots);
            }
            json!({
                "id": model,
                "object": "model",
                "owned_by": "llama-swap",
                "meta": {
                    "llamaswap": llamaswap,
                },
                "status": {
                    "value": if state.running_state.as_deref() == Some("ready") { "loaded" } else { "unloaded" }
                }
            })
        })
        .collect();
    Json(json!({"object": "list", "data": data})).into_response()
}

async fn router_upstream(
    State(inner): State<Arc<MockRouterInner>>,
    Path(tail): Path<String>,
) -> Response {
    let tail = tail.trim_start_matches('/');
    inner
        .calls
        .lock()
        .unwrap()
        .push(format!("GET /upstream/{tail}"));
    let Some((model, leaf)) = tail.rsplit_once('/') else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let workers = inner.workers.lock().unwrap();
    let Some((_, worker)) = workers.iter().find(|(id, _)| id == model) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"src": "llama-swap", "error": {"code": "not_found"}})),
        )
            .into_response();
    };
    match leaf {
        "health" => json_reply(worker.health.clone()),
        "slots" => json_reply(worker.slots.clone()),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn router_chat(
    State(inner): State<Arc<MockRouterInner>>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Response {
    inner
        .calls
        .lock()
        .unwrap()
        .push("POST /v1/chat/completions".to_owned());
    let requested = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let (matched_model, needs_swap) = {
        let workers = inner.workers.lock().unwrap();
        let found = workers.iter().find(|(id, state)| {
            id == &requested || state.aliases.iter().any(|alias| alias == &requested)
        });
        match found {
            Some((id, state)) => (
                Some(id.clone()),
                state.running_state.as_deref() != Some("ready"),
            ),
            None => (None, false),
        }
    };
    let Some(active_model) = matched_model else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"src": "llama-swap", "error": {"code": "not_found"}})),
        )
            .into_response();
    };
    if needs_swap && *inner.auto_swap_on_chat.lock().unwrap() {
        let started = inner.swap_started.lock().unwrap().clone();
        let release = inner.swap_release.lock().unwrap().clone();
        if let Some(started) = started {
            started.notify_one();
        }
        if let Some(release) = release {
            let _ = release.acquire().await;
        }
        let mut workers = inner.workers.lock().unwrap();
        for (id, state) in workers.iter_mut() {
            state.running_state = (id == &active_model).then(|| "ready".to_owned());
        }
    }
    inner.chats.lock().unwrap().push(ChatRecord {
        headers,
        payload: payload.clone(),
    });
    let stream = *inner.stream_chat.lock().unwrap()
        && payload.get("stream").and_then(Value::as_bool) == Some(true);
    if stream {
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, Infallible>>(4);
        let _ = sender
            .send(Ok(Bytes::from(format!(
                "data: {{\"id\":\"synthetic\",\"model\":\"{active_model}\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"OK\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
            ))))
            .await;
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(ReceiverStream::new(receiver)))
            .unwrap();
    }
    Json(json!({
        "id": "synthetic-router-completion",
        "object": "chat.completion",
        "model": active_model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": format!("answered by {active_model}")},
            "finish_reason": "stop",
        }],
    }))
    .into_response()
}

#[tokio::test]
async fn router_on_demand_swap_prevents_preemption_tug_of_war_and_honors_cooldown() {
    const QWEN4: &str = "Qwen4-35B-A3B-GSQ-RCO-Q3_K";
    const NEMOCHONK: &str = "NemoChonk-Nano-95B-IQ3_S";
    const GLIMMER: &str = "Muse-Glimmer-1.5-30B-INT4-Projection";
    const ALIAS: &str = "ninitux-ai";

    let router = MockLlamaSwap::start(vec![
        (
            QWEN4.to_owned(),
            router_worker(
                &[ALIAS],
                Some("ready"),
                json!([
                    {"id": 0, "is_processing": true},
                    {"id": 1, "is_processing": false},
                    {"id": 2, "is_processing": false},
                    {"id": 3, "is_processing": false},
                ]),
            ),
        ),
        (
            NEMOCHONK.to_owned(),
            router_worker(&[], None, json!([{"id": 0, "is_processing": false}])),
        ),
        (
            GLIMMER.to_owned(),
            router_worker(&[], None, json!([{"id": 0, "is_processing": false}])),
        ),
    ])
    .await;
    let (swap_started, swap_release) = router.enable_auto_swap();
    let router_base = router.base().to_owned();
    let fixture = Fixture::with_p100(StrataConfig::available(), |_| {
        P100::router_with_options_for_tests(
            &router_base,
            RouterTestOptions {
                alias: Some(ALIAS),
                // Empty, so that only the exclusion can refuse GLIMMER.
                allowed_models: &[],
                excluded_models: &[GLIMMER],
                swap_policy: SwapPolicy::OnDemand,
                swap_cooldown: Duration::from_secs(60),
                swap_timeout: Duration::from_secs(30),
            },
        )
    })
    .await;
    let user = fixture.user(1, false).await;
    let [(identity, credential), _] = credentials(&user);
    let token = fixture.connect(identity, credential).await;

    // 1. Busy upstream slot on Qwen4 blocks swapping to NemoChonk (never preempts!).
    let preempt_qwen = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": NEMOCHONK,
                "messages": [{"role": "user", "content": "swap while qwen busy"}],
            })),
        ))
        .await;
    assert_eq!(preempt_qwen.status(), StatusCode::CONFLICT);
    assert!(router.chat_calls().is_empty());

    // 2. Busy excluded Glimmer session on Strata ALSO blocks Suflyor from evicting Glimmer!
    router.set_workers(vec![
        (
            QWEN4.to_owned(),
            router_worker(
                &[ALIAS],
                None,
                json!([
                    {"id": 0, "is_processing": false},
                    {"id": 1, "is_processing": false},
                    {"id": 2, "is_processing": false},
                    {"id": 3, "is_processing": false},
                ]),
            ),
        ),
        (
            NEMOCHONK.to_owned(),
            router_worker(&[], None, json!([{"id": 0, "is_processing": false}])),
        ),
        (
            GLIMMER.to_owned(),
            router_worker(
                &[],
                Some("ready"),
                json!([{"id": 0, "is_processing": true}]),
            ),
        ),
    ]);
    let preempt_glimmer = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": NEMOCHONK,
                "messages": [{"role": "user", "content": "do not kill glimmer"}],
            })),
        ))
        .await;
    assert_eq!(preempt_glimmer.status(), StatusCode::CONFLICT);
    assert!(router.chat_calls().is_empty());

    // A model the owner excluded stays closed even while it is loaded.
    let excluded = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": GLIMMER,
                "messages": [{"role": "user", "content": "use the excluded model"}],
            })),
        ))
        .await;
    assert_eq!(excluded.status(), StatusCode::BAD_REQUEST);
    assert!(router.chat_calls().is_empty());

    // Asking about an unloaded model through the router would load it and evict the
    // running one, so neither polling nor a refused swap may do that.
    status_body(&fixture, &user).await;
    let calls = router.calls();
    assert!(
        !calls
            .iter()
            .any(|call| call.contains(&format!("/upstream/{NEMOCHONK}/"))),
        "{calls:?}"
    );

    // 3. Make Qwen4 idle -> on-demand swap to NemoChonk is permitted.
    // While it is in flight, a competing request for Qwen4 is rejected (no tug-of-war)
    // and /catalog reports NemoChonk as "loading".
    router.set_workers(vec![
        (
            QWEN4.to_owned(),
            router_worker(
                &[ALIAS],
                Some("ready"),
                json!([
                    {"id": 0, "is_processing": false},
                    {"id": 1, "is_processing": false},
                    {"id": 2, "is_processing": false},
                    {"id": 3, "is_processing": false},
                ]),
            ),
        ),
        (
            NEMOCHONK.to_owned(),
            router_worker(&[], None, json!([{"id": 0, "is_processing": false}])),
        ),
        (
            GLIMMER.to_owned(),
            router_worker(&[], None, json!([{"id": 0, "is_processing": false}])),
        ),
    ]);
    // Connect explicitly to unloaded NemoChonk succeeds when swappable (without waking it yet).
    let connect_unloaded = fixture
        .gateway(p100_body_request(
            CONNECT_PATH,
            identity,
            credential,
            json!({"model": NEMOCHONK}).to_string(),
        ))
        .await;
    assert_eq!(connect_unloaded.status(), StatusCode::OK);
    assert_eq!(
        response_json(connect_unloaded).await,
        json!({"model": NEMOCHONK, "access_token": token})
    );

    let swap_req = token_request(
        Method::POST,
        CHAT_PATH,
        &token,
        Some(json!({
            "model": NEMOCHONK,
            "messages": [{"role": "user", "content": "load nemochonk"}],
        })),
    );
    let swap_app = fixture.gateway.clone();
    let swap_task = tokio::spawn(async move { swap_app.oneshot(swap_req).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(3), swap_started.notified())
        .await
        .expect("swap request did not reach mock router");

    // Competing chat while swap is in flight is rejected with 409 p100_busy (Retry-After: 15).
    let tug_of_war = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": QWEN4,
                "messages": [{"role": "user", "content": "pull back to qwen"}],
            })),
        ))
        .await;
    assert_eq!(tug_of_war.status(), StatusCode::CONFLICT);
    assert_eq!(tug_of_war.headers()["retry-after"].to_str().unwrap(), "15");

    // Catalog reports NemoChonk as loading while swap is in flight.
    let mid_catalog = fixture
        .gateway(p100_body_request(
            CATALOG_PATH,
            identity,
            credential,
            "{}".to_owned(),
        ))
        .await;
    assert_eq!(mid_catalog.status(), StatusCode::OK);
    let mid_json = response_json(mid_catalog).await;
    let nemo_entry = mid_json["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == NEMOCHONK)
        .unwrap();
    assert_eq!(nemo_entry["state"], "loading");

    // Finish the swap -> NemoChonk answers 200 OK.
    swap_release.add_permits(1);
    let swap_resp = tokio::time::timeout(Duration::from_secs(3), swap_task)
        .await
        .expect("swap task timed out")
        .unwrap();
    assert_eq!(swap_resp.status(), StatusCode::OK);
    assert_eq!(response_json(swap_resp).await["model"], NEMOCHONK);
    wait_for_admission(&fixture, 0).await;

    // 4. Immediately after the swap, cooldown blocks swapping back to Qwen4 (tug-of-war prevention).
    let cooldown_blocked = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": QWEN4,
                "messages": [{"role": "user", "content": "swap back immediately"}],
            })),
        ))
        .await;
    assert_eq!(cooldown_blocked.status(), StatusCode::CONFLICT);
    let retry_after: u64 = cooldown_blocked.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry_after), "retry={retry_after}");

    // 5. Meanwhile, NemoChonk (loaded) AND alias/legacy names keep answering immediately
    // without waking Qwen4, and status reports NemoChonk with 1 real slot!
    let post_catalog = fixture
        .gateway(p100_body_request(
            CATALOG_PATH,
            identity,
            credential,
            "{}".to_owned(),
        ))
        .await;
    let post_json = response_json(post_catalog).await;
    assert_eq!(post_json["state"], "available");
    assert_eq!(post_json["model"], NEMOCHONK);
    assert!(post_json["swap_cooldown_remaining_secs"].as_u64().unwrap() >= 1);
    assert_eq!(post_json["models"][0]["id"], NEMOCHONK);
    assert_eq!(post_json["models"][0]["loaded"], true);
    assert_eq!(post_json["models"][0]["slots"], 1);
    assert_eq!(post_json["models"][0]["idle_slots"], 1);

    for model_name in [NEMOCHONK, ALIAS, "Qwen3.8-Flash-Next-UD-IQ2_XS"] {
        let chat = fixture
            .gateway(token_request(
                Method::POST,
                CHAT_PATH,
                &token,
                Some(json!({
                    "model": model_name,
                    "messages": [{"role": "user", "content": "use active nemochonk"}],
                })),
            ))
            .await;
        assert_eq!(chat.status(), StatusCode::OK, "{model_name}");
        assert_eq!(response_json(chat).await["model"], NEMOCHONK);
    }
}
