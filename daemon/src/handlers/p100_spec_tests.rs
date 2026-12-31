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
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, USER_AGENT};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::{SqliteInventory, SuflyorP100OutboxItem, SuflyorP100Request};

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

    fn busy() -> Self {
        let mut config = Self::available();
        config.slots = Reply::ok(json!([{"id": 0, "is_processing": true}]));
        config
    }

    fn offline() -> Self {
        let mut config = Self::available();
        config.health = Reply {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: json!({"error": "synthetic offline"}),
        };
        config
    }

    fn unknown() -> Self {
        let mut config = Self::available();
        config.slots = Reply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            body: json!({"error": "synthetic slot failure"}),
        };
        config
    }

    fn empty_slots() -> Self {
        let mut config = Self::available();
        config.slots = Reply::ok(json!([]));
        config
    }

    fn unloaded() -> Self {
        let mut config = Self::available();
        config.health.body = json!({
            "status": "ok",
            "model": MODEL,
            "loaded": false,
            "service": "llama",
        });
        config
    }

    fn mismatched_model() -> Self {
        let mut config = Self::available();
        config.health.body = json!({
            "status": "ok",
            "model": "synthetic-other-model",
            "loaded": true,
            "service": "llama",
        });
        config
    }

    fn models_fallback() -> Self {
        let mut config = Self::available();
        config.health.body = json!({
            "status": "ok",
            "loaded": true,
            "service": "llama",
        });
        config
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

    fn set_loaded(&self, model: &str, loaded: bool) {
        *self.inner.health.lock().unwrap() = Reply::ok(json!({
            "status": "ok",
            "model": model,
            "loaded": loaded,
        }));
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

    fn release_stream(&self) {
        if let ChatMode::Sse { release, .. } = &self.inner.chat {
            release.add_permits(1);
        }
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

    fn reply_once(&self, method: &'static str, reply: Reply) {
        let mut next = self.inner.next_reply.lock().unwrap();
        assert!(next.is_none(), "previous Telegram reply was never consumed");
        *next = Some((method, reply));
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
        let inventory = crate::test_inventory::open(&directory.path().join("inventory.db")).await;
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

    async fn request_and_outbox(
        &self,
        user: &User,
    ) -> (SuflyorP100Request, Vec<SuflyorP100OutboxItem>) {
        let request = self
            .inventory
            .suflyor_p100_request(&user.id.0)
            .await
            .unwrap()
            .unwrap();
        let rows = self
            .inventory
            .suflyor_p100_outbox(&request.id)
            .await
            .unwrap();
        (request, rows)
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

async fn response_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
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

async fn meta_response(
    fixture: &Fixture,
    path: &str,
    user: &User,
    body: &str,
    user_agent: Option<&str>,
) -> Value {
    let mut req = p100_body_request(
        path,
        "subscription",
        user.sub_token.as_deref().unwrap(),
        body.to_owned(),
    );
    if let Some(ua) = user_agent {
        req.headers_mut().insert(USER_AGENT, ua.parse().unwrap());
    }
    let response = fixture.gateway(req).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    assert_no_store(&response);
    response_json(response).await
}

async fn catalog_body(fixture: &Fixture, user: &User) -> Value {
    meta_response(fixture, CATALOG_PATH, user, "{}", None).await
}

async fn assert_loading_views(fixture: &Fixture, user: &User, target: &str) {
    // Only the exact guided setup client needs a compact fallback.
    for (ua, expected) in [
        (None, "loading"),
        (Some("Suflyor/0.1.0"), "busy"),
        (Some("Suflyor/0.1.1"), "loading"),
    ] {
        let reply = meta_response(fixture, STATUS_PATH, user, "{}", ua).await;
        assert_eq!(
            reply,
            json!({"state": expected, "model": target, "request_state": "none"})
        );
    }
    for (path, body, user_agent) in [
        (STATUS_PATH, r#"{"include_models":true}"#, None),
        (CATALOG_PATH, "{}", None),
        (
            STATUS_PATH,
            r#"{"include_models":true}"#,
            Some("Suflyor/0.1.0"),
        ),
        (CATALOG_PATH, "{}", Some("Suflyor/0.1.0")),
    ] {
        let response = meta_response(fixture, path, user, body, user_agent).await;
        assert_eq!(response["state"], "loading", "{path} {user_agent:?}");
        assert_eq!(response["model"], target, "{path} {user_agent:?}");
        let target_entry = response["models"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == target)
            .unwrap();
        assert_eq!(target_entry["state"], "loading", "{path} {user_agent:?}");
    }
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

async fn first_frame(body: &mut Body) -> Bytes {
    let frame = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .expect("first SSE frame did not arrive before the upstream finished")
        .expect("SSE body ended before the first frame")
        .expect("SSE frame failed");
    frame.into_data().unwrap()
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
async fn status_reports_honest_capacity_for_each_upstream_signal() {
    for case in [
        "available",
        "busy",
        "offline",
        "unknown",
        "empty_slots",
        "unloaded",
        "mismatched_model",
        "models_fallback",
    ] {
        let config = match case {
            "available" => StrataConfig::available(),
            "busy" => StrataConfig::busy(),
            "offline" => StrataConfig::offline(),
            "unknown" => StrataConfig::unknown(),
            "empty_slots" => StrataConfig::empty_slots(),
            "unloaded" => StrataConfig::unloaded(),
            "mismatched_model" => StrataConfig::mismatched_model(),
            "models_fallback" => StrataConfig::models_fallback(),
            _ => unreachable!(),
        };
        let fixture = Fixture::new(config).await;
        let user = fixture.user(1, false).await;
        let (status, body) = {
            let response = fixture
                .gateway(p100_request(
                    STATUS_PATH,
                    "subscription",
                    user.sub_token.as_deref().unwrap(),
                ))
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{case}");
            assert_no_store(&response);
            (response.status(), response_json(response).await)
        };
        let (expected_state, expected_model) = match case {
            "available" | "models_fallback" => ("available", MODEL),
            "busy" => ("busy", MODEL),
            "offline" | "unloaded" => ("offline", MODEL),
            "unknown" | "empty_slots" => ("unknown", MODEL),
            "mismatched_model" => ("offline", "synthetic-other-model"),
            _ => unreachable!(),
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["state"], expected_state, "{case}");
        assert_eq!(body["model"], expected_model, "{case}");
        assert_eq!(body["request_state"], "none", "{case}");
        let calls = fixture.strata.calls();
        assert!(calls.iter().any(|call| call == "GET /health"), "{case}");
        assert!(calls.iter().any(|call| call == "GET /slots"), "{case}");
        if case == "models_fallback" {
            assert!(
                calls.iter().any(|call| call == "GET /v1/models"),
                "missing model must fall back to /v1/models"
            );
        }
    }
}

#[tokio::test]
async fn active_mode_follows_the_loaded_worker_using_the_same_client_token() {
    const OTHER_MODEL: &str = "synthetic-second-model";
    let other = MockStrata::start(StrataConfig::unloaded()).await;
    let fixture = Fixture::with_p100(StrataConfig::available(), |upstream| {
        let duplicate = format!("{}/", upstream.base());
        P100::follow_active_for_tests(&[upstream.base(), &duplicate, other.base()])
    })
    .await;
    let user = fixture.user(1, false).await;
    let [(identity, credential), _] = credentials(&user);
    let token = fixture.connect(identity, credential).await;
    assert_eq!(status_body(&fixture, &user).await["model"], MODEL);
    assert!(other.chat_calls().is_empty());

    other.set_loaded(OTHER_MODEL, true);
    let ambiguous = status_body(&fixture, &user).await;
    assert_eq!(ambiguous["state"], "unknown");
    assert_eq!(ambiguous["model"], "");
    let mut invalid = chat_body(false);
    invalid["backend"] = json!("synthetic-forbidden-backend");
    let response = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(invalid),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(chat_body(false)),
        ))
        .await;
    assert_eq!(chat.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fixture.strata.chat_calls().is_empty());
    assert!(other.chat_calls().is_empty());

    fixture.strata.set_loaded(MODEL, false);
    let status = status_body(&fixture, &user).await;
    assert_eq!(status["state"], "available");
    assert_eq!(status["model"], OTHER_MODEL);
    let connect = fixture
        .gateway(p100_request(CONNECT_PATH, identity, credential))
        .await;
    assert_eq!(connect.status(), StatusCode::OK);
    assert_eq!(
        response_json(connect).await,
        json!({"model": OTHER_MODEL, "access_token": token})
    );
    let models = fixture
        .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
        .await;
    assert_eq!(models.status(), StatusCode::OK);
    assert_eq!(response_json(models).await["data"][0]["id"], OTHER_MODEL);
    let chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(chat_body(false)),
        ))
        .await;
    assert_eq!(chat.status(), StatusCode::OK);
    assert_eq!(response_json(chat).await["model"], OTHER_MODEL);
    assert!(fixture.strata.chat_calls().is_empty());
    let sent = other.chat_calls();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].1["model"], OTHER_MODEL);

    other.set_loaded(OTHER_MODEL, false);
    let offline = status_body(&fixture, &user).await;
    assert_eq!(offline["state"], "offline");
    assert_eq!(offline["model"], "");
}

#[tokio::test]
async fn connect_returns_one_stable_token_only_for_available_capacity() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let [(subscription, token), (device, device_id)] = credentials(&user);
    let first = fixture.connect(subscription, token).await;
    assert_p100_token(&first);
    let body = {
        let response = fixture
            .gateway(p100_request(CONNECT_PATH, subscription, token))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        response_json(response).await
    };
    assert_eq!(body["model"], MODEL);
    assert_eq!(body["access_token"].as_str(), Some(first.as_str()));
    assert_eq!(fixture.connect(device, device_id).await, first);
    assert_eq!(
        fixture
            .inventory
            .p100_token_for_user(&user.id)
            .await
            .unwrap()
            .as_deref(),
        Some(first.as_str())
    );
    assert!(
        fixture
            .inventory
            .p100_subscription_active(&user.id)
            .await
            .unwrap()
    );
    assert!(!first.contains(token));
    assert!(!first.contains(device_id));

    for (config, expected_status, expected_code) in [
        (StrataConfig::busy(), StatusCode::CONFLICT, "p100_busy"),
        (
            StrataConfig::offline(),
            StatusCode::SERVICE_UNAVAILABLE,
            "p100_offline",
        ),
        (
            StrataConfig::unknown(),
            StatusCode::SERVICE_UNAVAILABLE,
            "p100_unknown",
        ),
    ] {
        let fixture = Fixture::new(config).await;
        let user = fixture.user(1, false).await;
        let response = fixture
            .gateway(p100_request(
                CONNECT_PATH,
                "subscription",
                user.sub_token.as_deref().unwrap(),
            ))
            .await;
        assert_eq!(response.status(), expected_status);
        assert_no_store(&response);
        if expected_status == StatusCode::CONFLICT {
            assert_eq!(response.headers()["retry-after"].to_str().unwrap(), "5");
        }
        let text = response_text(response).await;
        assert!(text.contains(expected_code), "{text}");
        assert!(!text.contains(user.sub_token.as_deref().unwrap()));
        assert!(
            fixture
                .inventory
                .p100_token_for_user(&user.id)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn busy_connect_is_409_and_request_still_issues_one_link() {
    let fixture = Fixture::new(StrataConfig::busy()).await;
    let user = fixture.user(1, false).await;
    let connect = fixture
        .gateway(p100_request(
            CONNECT_PATH,
            "subscription",
            user.sub_token.as_deref().unwrap(),
        ))
        .await;
    assert_eq!(connect.status(), StatusCode::CONFLICT);
    assert_no_store(&connect);

    let body = request_body(&fixture, &user).await;
    assert_eq!(body["request_state"], "pending");
    let link = body["telegram_url"].as_str().unwrap();
    telegram_code(link);
    assert_link_confidential(link, &user);
    assert_eq!(fixture.telegram_api.all_calls(), 0);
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
async fn request_reuses_one_confidential_pending_link_across_retries_and_restart() {
    let mut fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let [_, (device, device_id)] = credentials(&user);
    let first = request_body(&fixture, &user).await;
    assert_eq!(first["request_state"], "pending");
    let link = first["telegram_url"].as_str().unwrap();
    telegram_code(link);
    assert_link_confidential(link, &user);
    assert!(!link.contains(TELEGRAM_SECRET));
    assert_eq!(fixture.telegram_api.all_calls(), 0);
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );

    let repeat = request_body(&fixture, &user).await;
    assert_eq!(repeat, first);
    let device_repeat = {
        let response = fixture
            .webhook(p100_request(REQUEST_PATH, device, device_id))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response_json(response).await
    };
    assert_eq!(device_repeat, first);

    fixture.rebuild().await;
    let after_restart = request_body(&fixture, &user).await;
    assert_eq!(after_restart, first);
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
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
async fn streaming_forwards_the_first_sse_chunk_before_the_upstream_finishes() {
    let fixture = Fixture::new(StrataConfig::streaming()).await;
    let user = fixture.user(1, false).await;
    let token = fixture
        .connect("subscription", user.sub_token.as_deref().unwrap())
        .await;
    assert_eq!(fixture.p100.active_streams_for_tests(), 0);

    let response = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(chat_body(true)),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response);
    let content_type = response.headers()[CONTENT_TYPE].to_str().unwrap();
    assert!(
        content_type.starts_with("text/event-stream"),
        "{content_type}"
    );
    assert_eq!(
        response.headers()["x-accel-buffering"].to_str().unwrap(),
        "no"
    );
    assert_eq!(fixture.p100.active_streams_for_tests(), 1);
    let calls = fixture.strata.chat_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1["stream"], true);

    let mut body = response.into_body();
    let first = first_frame(&mut body).await;
    let first = String::from_utf8(first.to_vec()).unwrap();
    assert!(first.contains("EARLY"), "{first}");
    assert!(!first.contains("LATE"), "{first}");

    fixture.strata.release_stream();
    let rest = tokio::time::timeout(Duration::from_secs(3), to_bytes(body, 64 * 1024))
        .await
        .expect("SSE stream did not finish after the mock released it")
        .unwrap();
    let rest = String::from_utf8(rest.to_vec()).unwrap();
    assert!(rest.contains("LATE"), "{rest}");
    assert!(rest.contains("[DONE]"), "{rest}");
    wait_for_admission(&fixture, 0).await;
    let status = status_body(&fixture, &user).await;
    assert_eq!(status["state"], "available");
}

#[tokio::test]
async fn stalled_chat_upload_times_out_before_upstream_admission() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let token = fixture
        .connect("subscription", user.sub_token.as_deref().unwrap())
        .await;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let stream = tokio_stream::once(started_tx)
        .map(|tx| {
            let _ = tx.send(());
            Ok::<_, std::io::Error>(Bytes::from_static(b"{"))
        })
        .chain(tokio_stream::pending());
    let request = Request::post(CHAT_PATH)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream))
        .unwrap();
    let response = tokio::spawn(fixture.gateway.clone().oneshot(request));
    tokio::time::timeout(Duration::from_secs(3), started_rx)
        .await
        .unwrap()
        .unwrap();

    tokio::time::pause();
    let response = tokio::time::timeout(Duration::from_secs(16), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        response_json(response).await["error"]["code"],
        "request_timeout"
    );
    assert_eq!(fixture.p100.active_streams_for_tests(), 0);
    assert!(fixture.strata.chat_calls().is_empty());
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
async fn four_streams_share_one_model_and_cancelling_one_reopens_one_place() {
    for slots in [4, 8] {
        let mut config = StrataConfig::streaming();
        config.slots = Reply::ok(json!(vec![json!({"is_processing":false}); slots]));
        let fixture = Fixture::new(config).await;
        let user = fixture.user(1, false).await;
        let token = fixture
            .connect("subscription", user.sub_token.as_deref().unwrap())
            .await;
        let send = || {
            fixture.gateway(token_request(
                Method::POST,
                CHAT_PATH,
                &token,
                Some(chat_body(true)),
            ))
        };
        let (a, b, c, d, e) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(send(), send(), send(), send(), send())
        })
        .await
        .expect("parallel chat admission did not settle");
        let mut replies = [a, b, c, d, e];
        replies.sort_by_key(|r| r.status().as_u16());
        let [a, b, c, d, e] = replies;
        assert_eq!(e.status(), StatusCode::CONFLICT);
        for reply in [&a, &b, &c, &d] {
            assert_eq!(reply.status(), StatusCode::OK);
        }
        assert_eq!(fixture.strata.chat_calls().len(), 4);
        assert_eq!(status_body(&fixture, &user).await["state"], "busy");
        drop(d);
        wait_for_admission(&fixture, 3).await;
        assert_eq!(status_body(&fixture, &user).await["state"], "available");
        let replacement = send().await;
        assert_eq!(replacement.status(), StatusCode::OK);
        assert_eq!(send().await.status(), StatusCode::CONFLICT);
        assert_eq!(fixture.strata.chat_calls().len(), 5);
        drop((a, b, c, replacement));
        wait_for_admission(&fixture, 0).await;
    }
}

#[tokio::test]
async fn three_external_chats_leave_one_opening_for_competing_users() {
    let mut config = StrataConfig::streaming();
    config.slots = Reply::ok(json!([
        {"id":0,"is_processing":true},{"id":1,"is_processing":false},
        {"id":2,"is_processing":true},{"id":3,"is_processing":true}
    ]));
    let fixture = Fixture::new(config).await;
    let first = fixture.user(1, false).await;
    let second = fixture.user(2, false).await;
    assert_eq!(status_body(&fixture, &first).await["state"], "available");
    let t1 = fixture
        .connect("subscription", first.sub_token.as_deref().unwrap())
        .await;
    let t2 = fixture
        .connect("subscription", second.sub_token.as_deref().unwrap())
        .await;
    // Force both users to observe the same last opening before either claims it.
    *fixture.strata.inner.slot_barrier.lock().unwrap() =
        Some(Arc::new(tokio::sync::Barrier::new(2)));
    let (a, b) = tokio::join!(
        fixture.gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &t1,
            Some(chat_body(true))
        )),
        fixture.gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &t2,
            Some(chat_body(true))
        ))
    );
    let mut codes = [a.status(), b.status()];
    codes.sort_by_key(|s| s.as_u16());
    assert_eq!(codes, [StatusCode::OK, StatusCode::CONFLICT]);
    assert_eq!(fixture.strata.chat_calls().len(), 1);
    drop((a, b));
    wait_for_admission(&fixture, 0).await;
}

#[tokio::test]
async fn every_slot_must_have_a_valid_signal_even_if_one_is_idle() {
    let mut config = StrataConfig::available();
    config.slots = Reply::ok(json!([{"is_processing":false},{"id":1}]));
    let fixture = Fixture::new(config).await;
    let user = fixture.user(1, false).await;
    assert_eq!(status_body(&fixture, &user).await["state"], "unknown");
}

#[tokio::test]
async fn held_local_admission_reports_busy_and_does_not_preempt() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let hold = fixture.p100.hold_admission_for_tests().await;
    assert_eq!(fixture.p100.active_streams_for_tests(), 1);
    assert_eq!(status_body(&fixture, &user).await["state"], "busy");
    let response = fixture
        .gateway(p100_request(
            CONNECT_PATH,
            "subscription",
            user.sub_token.as_deref().unwrap(),
        ))
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response.headers()["retry-after"].to_str().unwrap(), "5");
    drop(hold);
    wait_for_admission(&fixture, 0).await;
    assert_eq!(status_body(&fixture, &user).await["state"], "available");
    assert_eq!(
        fixture
            .gateway(p100_request(
                CONNECT_PATH,
                "subscription",
                user.sub_token.as_deref().unwrap(),
            ))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn connect_ignores_request_state_but_approval_never_preempts_active_work() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let token = fixture
        .connect("subscription", user.sub_token.as_deref().unwrap())
        .await;

    let pending = request_body(&fixture, &user).await;
    assert_eq!(pending["request_state"], "pending");
    assert_eq!(
        fixture
            .gateway(p100_request(
                CONNECT_PATH,
                "subscription",
                user.sub_token.as_deref().unwrap(),
            ))
            .await
            .status(),
        StatusCode::OK
    );

    let code = telegram_code(pending["telegram_url"].as_str().unwrap());
    assert_eq!(start_chat(&fixture, 10, 555, &code).await, StatusCode::OK);
    let card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let approve = callback_by(&card, "approve");
    assert_eq!(
        send_callback(&fixture, 11, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "approved"
    );

    let hold = fixture.p100.hold_admission_for_tests().await;
    assert_eq!(status_body(&fixture, &user).await["state"], "busy");
    let busy = fixture
        .gateway(p100_request(
            CONNECT_PATH,
            "subscription",
            user.sub_token.as_deref().unwrap(),
        ))
        .await;
    assert_eq!(busy.status(), StatusCode::CONFLICT);
    drop(hold);
    wait_for_admission(&fixture, 0).await;
    let after = fixture
        .gateway(p100_request(
            CONNECT_PATH,
            "subscription",
            user.sub_token.as_deref().unwrap(),
        ))
        .await;
    assert_eq!(after.status(), StatusCode::OK);
    assert_eq!(
        response_json(after).await["access_token"].as_str(),
        Some(token.as_str())
    );

    let next_cycle = request_body(&fixture, &user).await;
    assert_eq!(next_cycle["request_state"], "pending");
    assert_ne!(
        next_cycle["telegram_url"], pending["telegram_url"],
        "an approved cycle must not reuse its old deep link"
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
async fn telegram_start_binds_one_owner_card_and_refuses_a_second_chat() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let link = request["telegram_url"].as_str().unwrap();
    let code = telegram_code(link);

    assert_eq!(start_chat(&fixture, 20, 555, &code).await, StatusCode::OK);
    let cards = owner_cards(&fixture.telegram_api);
    assert_eq!(cards.len(), 1, "{cards:?}");
    let card = &cards[0];
    let text = card["text"].as_str().unwrap();
    assert!(
        text.contains(user.id.0.as_str()),
        "owner card must identify the account"
    );
    assert!(
        !text.contains(code.as_str()),
        "owner card leaked the deep-link code"
    );
    assert!(!text.contains(user.sub_token.as_deref().unwrap()));
    assert_eq!(callbacks(card).len(), 2);
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 1);
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );

    let owner_calls = fixture.telegram_api.delivered("sendMessage").len();
    assert_eq!(
        fixture
            .webhook(webhook_request(
                Some(TELEGRAM_SECRET),
                &start_update(20, 555, &code),
            ))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        fixture.telegram_api.delivered("sendMessage").len(),
        owner_calls,
        "replayed update must not duplicate messages"
    );

    assert_eq!(start_chat(&fixture, 21, 556, &code).await, StatusCode::OK);
    assert_eq!(owner_cards(&fixture.telegram_api).len(), 1);
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 1);
    assert_eq!(chat_messages(&fixture.telegram_api, 556).len(), 1);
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

#[tokio::test]
async fn owner_denial_is_terminal_and_reports_denied_to_the_client() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());
    assert_eq!(start_chat(&fixture, 40, 555, &code).await, StatusCode::OK);
    let card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let approve = callback_by(&card, "approve");
    let deny = callback_by(&card, "deny");

    assert_eq!(
        send_callback(&fixture, 41, TELEGRAM_OWNER_ID, &deny).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "denied"
    );
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 2);

    let delivered = fixture.telegram_api.delivered("sendMessage").len();
    assert_eq!(
        send_callback(&fixture, 42, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "denied"
    );
    assert_eq!(
        fixture.telegram_api.delivered("sendMessage").len(),
        delivered
    );
}

#[tokio::test]
async fn expired_request_becomes_denied_and_does_not_block_the_next_request() {
    let mut fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    fixture.runtime.ttl = chrono::Duration::seconds(1);
    fixture.rebuild().await;

    let first = request_body(&fixture, &user).await;
    assert_eq!(first["request_state"], "pending");
    let first_code = telegram_code(first["telegram_url"].as_str().unwrap());
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "denied",
        "an expired pending request must be persisted as denied"
    );

    fixture.runtime.ttl = chrono::Duration::seconds(3600);
    fixture.rebuild().await;
    let second = request_body(&fixture, &user).await;
    assert_eq!(
        second["request_state"], "pending",
        "expiry must not block the next capacity request"
    );
    let second_code = telegram_code(second["telegram_url"].as_str().unwrap());
    assert_ne!(second_code, first_code);

    assert_eq!(
        start_chat(&fixture, 66, 556, &first_code).await,
        StatusCode::OK
    );
    assert_eq!(
        owner_cards(&fixture.telegram_api).len(),
        0,
        "an expired /start must not select the new request"
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );
}

#[tokio::test]
async fn finished_request_allows_a_new_request_and_old_links_do_not_select_it() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let first = request_body(&fixture, &user).await;
    let first_code = telegram_code(first["telegram_url"].as_str().unwrap());
    assert_eq!(
        start_chat(&fixture, 70, 555, &first_code).await,
        StatusCode::OK
    );
    let first_card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let old_approve = callback_by(&first_card, "approve");
    let deny = callback_by(&first_card, "deny");
    assert_eq!(
        send_callback(&fixture, 71, TELEGRAM_OWNER_ID, &deny).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "denied"
    );
    assert_eq!(
        fixture
            .gateway(p100_request(
                CONNECT_PATH,
                "subscription",
                user.sub_token.as_deref().unwrap(),
            ))
            .await
            .status(),
        StatusCode::OK,
        "a denied request must not gate a free-slot connect"
    );

    let second = request_body(&fixture, &user).await;
    assert_eq!(
        second["request_state"], "pending",
        "a finished request must not block the next capacity request"
    );
    let second_link = second["telegram_url"].as_str().unwrap();
    let second_code = telegram_code(second_link);
    assert_ne!(second_code, first_code);
    assert_eq!(owner_cards(&fixture.telegram_api).len(), 1);

    assert_eq!(
        start_chat(&fixture, 72, 556, &first_code).await,
        StatusCode::OK
    );
    assert_eq!(
        owner_cards(&fixture.telegram_api).len(),
        1,
        "an old /start must not select the new request"
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );
    assert_eq!(
        send_callback(&fixture, 73, TELEGRAM_OWNER_ID, &old_approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending",
        "an old decision must not approve the new request"
    );

    assert_eq!(
        start_chat(&fixture, 74, 557, &second_code).await,
        StatusCode::OK
    );
    let cards = owner_cards(&fixture.telegram_api);
    assert_eq!(cards.len(), 2);
    let approve = callback_by(&cards[1], "approve");
    assert_eq!(
        send_callback(&fixture, 75, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "approved"
    );
    assert_eq!(chat_messages(&fixture.telegram_api, 557).len(), 2);
}

#[tokio::test]
async fn telegram_delivery_failure_is_retried_without_duplicate_messages() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());

    fixture.telegram_api.reply_once(
        "sendMessage",
        Reply {
            status: StatusCode::BAD_GATEWAY,
            body: json!({
                "ok": false,
                "error_code": 429,
                "description": format!(
                    "synthetic-private-text {code} {TELEGRAM_SECRET} https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
                ),
            }),
        },
    );
    let failed = fixture
        .webhook(webhook_request(
            Some(TELEGRAM_SECRET),
            &start_update(50, 555, &code),
        ))
        .await;
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response_json(failed).await, json!({"error": "unavailable"}));
    let (claimed, pending) = fixture.request_and_outbox(&user).await;
    assert_eq!(pending.len(), 2);
    assert!(
        pending
            .iter()
            .all(|row| row.sent_at.is_none() && row.lease_until.is_none())
    );
    assert_eq!(pending[0].attempts, 1);
    assert_eq!(pending[1].attempts, 0);
    assert_eq!(
        pending[0].last_error.as_deref(),
        Some("Telegram request failed (HTTP 502, API code 429)")
    );
    assert_eq!(owner_cards(&fixture.telegram_api).len(), 0);
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 0);

    assert_eq!(start_chat(&fixture, 50, 555, &code).await, StatusCode::OK);
    assert_eq!(owner_cards(&fixture.telegram_api).len(), 1);
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 1);
    let (replayed, sent) = fixture.request_and_outbox(&user).await;
    assert_eq!(claimed, replayed);
    assert_eq!(sent.len(), 2);
    for (before, after) in pending.iter().zip(&sent) {
        assert_eq!(after.id, before.id);
        assert_eq!(after.attempts, before.attempts + 1);
        assert!(after.sent_at.is_some());
        assert!(after.last_error.is_none() && after.lease_until.is_none());
    }

    let calls = fixture.telegram_api.all_calls();
    assert_eq!(start_chat(&fixture, 50, 555, &code).await, StatusCode::OK);
    assert_eq!(fixture.telegram_api.all_calls(), calls);
    assert_eq!(fixture.request_and_outbox(&user).await, (claimed, sent));
}

#[tokio::test]
async fn malformed_send_receipts_keep_the_same_decision_notice_pending_until_replay() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());
    assert_eq!(start_chat(&fixture, 80, 555, &code).await, StatusCode::OK);
    let card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let approve = callback_by(&card, "approve");
    let invalid = [
        json!({"ok": true}),
        json!({"ok": true, "result": false}),
        json!({"ok": true, "result": true}),
        json!({"ok": true, "result": {}}),
        json!({"ok": true, "result": {"message_id": 41, "chat": {"id": 556}}}),
    ];
    let mut notice_id = None;
    for (index, body) in invalid.iter().enumerate() {
        fixture
            .telegram_api
            .reply_once("sendMessage", Reply::ok(body.clone()));
        assert_eq!(
            send_callback(&fixture, 81, TELEGRAM_OWNER_ID, &approve).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (decision, rows) = fixture.request_and_outbox(&user).await;
        assert_eq!(decision.state.as_str(), "approved");
        assert_eq!(rows.len(), 3);
        assert!(
            rows[..2]
                .iter()
                .all(|row| row.sent_at.is_some() && row.attempts == 1)
        );
        let notice = &rows[2];
        assert_eq!(notice.kind, "subscriber_decision");
        assert_eq!(*notice_id.get_or_insert(notice.id), notice.id);
        assert_eq!(notice.attempts, index as i64 + 1);
        assert!(notice.sent_at.is_none() && notice.lease_until.is_none());
        assert_eq!(
            notice.last_error.as_deref(),
            Some("invalid Telegram response (HTTP 200)")
        );
    }
    assert!(
        fixture
            .telegram_api
            .delivered("answerCallbackQuery")
            .is_empty()
    );
    assert_eq!(
        send_callback(&fixture, 81, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    let (decision, rows) = fixture.request_and_outbox(&user).await;
    assert_eq!(decision.state.as_str(), "approved");
    assert_eq!(rows.len(), 3);
    assert_eq!(Some(rows[2].id), notice_id);
    assert_eq!(rows[2].attempts, invalid.len() as i64 + 1);
    assert!(rows[2].sent_at.is_some() && rows[2].last_error.is_none());
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 2);
}

#[tokio::test]
async fn callback_answer_requires_true_and_replay_keeps_the_committed_decision() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());
    assert_eq!(start_chat(&fixture, 90, 555, &code).await, StatusCode::OK);
    let card = owner_cards(&fixture.telegram_api).pop().unwrap();
    let deny = callback_by(&card, "deny");
    fixture.telegram_api.reply_once(
        "answerCallbackQuery",
        Reply::ok(json!({"ok": true, "result": false})),
    );
    assert_eq!(
        send_callback(&fixture, 91, TELEGRAM_OWNER_ID, &deny).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (decision, rows) = fixture.request_and_outbox(&user).await;
    assert_eq!(decision.state.as_str(), "denied");
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|row| row.sent_at.is_some() && row.attempts == 1)
    );
    let committed = (decision, rows);
    for bad in [
        json!({"ok": true}),
        json!({"ok": true, "result": "true"}),
        json!({"ok": true, "result": {"message_id": 41}}),
        json!({"ok": false, "result": true, "error_code": 400}),
    ] {
        fixture
            .telegram_api
            .reply_once("answerCallbackQuery", Reply::ok(bad));
        assert_eq!(
            send_callback(&fixture, 91, TELEGRAM_OWNER_ID, &deny).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(fixture.request_and_outbox(&user).await, committed);
    }
    assert_eq!(
        send_callback(&fixture, 91, TELEGRAM_OWNER_ID, &deny).await,
        StatusCode::OK
    );
    assert_eq!(fixture.request_and_outbox(&user).await, committed);
    assert_eq!(fixture.telegram_api.delivered("sendMessage").len(), 3);
    let answers = fixture.telegram_api.delivered("answerCallbackQuery");
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0]["callback_query_id"], "callback-91");
}

#[tokio::test]
async fn start_replay_retries_a_leased_notice_only_after_release() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());
    assert_eq!(start_chat(&fixture, 60, 555, &code).await, StatusCode::OK);

    // Leave just the refusal for the second chat pending, then simulate an
    // interrupted sender whose row lease outlives the request lease.
    fixture
        .telegram_api
        .reply_once("sendMessage", Reply::ok(json!({"ok": false})));
    assert_eq!(
        start_chat(&fixture, 61, 556, &code).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (claimed, _) = fixture.request_and_outbox(&user).await;
    let held = fixture
        .inventory
        .suflyor_p100_claim_outbox(&claimed.id, chrono::Utc::now(), 60)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.chat_id, 556);
    let calls = fixture.telegram_api.all_calls();
    assert_eq!(
        start_chat(&fixture, 61, 556, &code).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(fixture.telegram_api.all_calls(), calls);

    fixture
        .inventory
        .suflyor_p100_mark_outbox_failed(held.id, chrono::Utc::now(), "synthetic interruption")
        .await
        .unwrap();
    assert_eq!(start_chat(&fixture, 61, 556, &code).await, StatusCode::OK);
    assert_eq!(fixture.telegram_api.all_calls(), calls + 1);
    assert_eq!(chat_messages(&fixture.telegram_api, 556).len(), 1);
    assert_eq!(owner_cards(&fixture.telegram_api).len(), 1);
}

#[tokio::test]
async fn concurrent_start_updates_bind_one_chat_and_produce_one_owner_card() {
    let fixture = Fixture::new(StrataConfig::available()).await;
    let user = fixture.user(1, false).await;
    let request = request_body(&fixture, &user).await;
    let code = telegram_code(request["telegram_url"].as_str().unwrap());

    let first = fixture.webhook(webhook_request(
        Some(TELEGRAM_SECRET),
        &start_update(60, 555, &code),
    ));
    let second = fixture.webhook(webhook_request(
        Some(TELEGRAM_SECRET),
        &start_update(61, 556, &code),
    ));
    let (first, second) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(first, second)
    })
    .await
    .expect("concurrent /start updates did not settle");
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);
    let cards = owner_cards(&fixture.telegram_api);
    assert_eq!(cards.len(), 1, "{cards:?}");
    assert_eq!(chat_messages(&fixture.telegram_api, 555).len(), 1);
    assert_eq!(chat_messages(&fixture.telegram_api, 556).len(), 1);
    for (update_id, chat_id) in [(60, 555), (61, 556)] {
        assert_eq!(
            start_chat(&fixture, update_id, chat_id, &code).await,
            StatusCode::OK
        );
    }
    let (_, rows) = fixture.request_and_outbox(&user).await;
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|row| row.sent_at.is_some() && row.attempts == 1 && row.lease_until.is_none())
    );
    assert_eq!(fixture.telegram_api.delivered("sendMessage").len(), 3);
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "pending"
    );

    let approve = callback_by(&cards[0], "approve");
    assert_eq!(
        send_callback(&fixture, 62, TELEGRAM_OWNER_ID, &approve).await,
        StatusCode::OK
    );
    assert_eq!(
        status_body(&fixture, &user).await["request_state"],
        "approved"
    );
    let after = [
        chat_messages(&fixture.telegram_api, 555).len(),
        chat_messages(&fixture.telegram_api, 556).len(),
    ];
    assert_eq!(after.iter().sum::<usize>(), 3);
    assert!(after.contains(&2) && after.contains(&1));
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
    discovery_offline: Mutex<bool>,
    delay_running: Mutex<Option<Arc<tokio::sync::Barrier>>>,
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
            discovery_offline: Mutex::new(false),
            delay_running: Mutex::new(None),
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

    fn set_running(&self, running: &[(&str, &str)]) {
        for (id, worker) in self.inner.workers.lock().unwrap().iter_mut() {
            worker.running_state = running
                .iter()
                .find(|(name, _)| *name == id.as_str())
                .map(|(_, state)| (*state).to_owned());
        }
    }

    fn set_stream_chat(&self, stream: bool) {
        *self.inner.stream_chat.lock().unwrap() = stream;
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

    fn clear_calls(&self) {
        self.inner.calls.lock().unwrap().clear();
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
    if *inner.discovery_offline.lock().unwrap() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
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
    let delay = inner.delay_running.lock().unwrap().take();
    if let Some(barrier) = delay {
        barrier.wait().await;
        barrier.wait().await;
    }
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
async fn router_mode_remaps_alias_and_legacy_models_and_follows_model_switches() {
    const MODEL_A: &str = "Qwen4-35B-A3B-GSQ-RCO-Q3_K";
    const MODEL_B: &str = "NemoChonk-Nano-95B-A7B-GSQ-RCO-IQ3_S";
    const MODEL_C: &str = "Fallback-Single-Model";
    const ALIAS: &str = "ninitux-ai";
    const LEGACY_QWEN: &str = "Qwen3.8-Flash-Next-UD-IQ2_XS";

    let router = MockLlamaSwap::start(vec![(
        MODEL_A.to_owned(),
        router_worker(
            &[ALIAS, "Qwen4-35B-A3B-UD-Q4_K_XL-Heretic-v2-Pi-Agent-v3"],
            Some("ready"),
            json!([{"id": 0, "is_processing": false}]),
        ),
    )])
    .await;
    let router_base = router.base().to_owned();
    let fixture = Fixture::with_p100(StrataConfig::offline(), |_| {
        P100::router_for_tests(&router_base, Some(ALIAS))
    })
    .await;
    let user = fixture.user(1, false).await;
    let [(identity, credential), _] = credentials(&user);

    // Legacy POST /status {} returns ONLY the 3 wire fields required by clients
    // using #[serde(deny_unknown_fields)].
    let status = status_body(&fixture, &user).await;
    assert_eq!(status.as_object().unwrap().len(), 3, "{status}");
    assert_eq!(status["state"], "available");
    assert_eq!(status["model"], MODEL_A);
    assert_eq!(status["request_state"], "none");

    // Connect issues one stable token and returns the active model.
    let connect = fixture
        .gateway(p100_request(CONNECT_PATH, identity, credential))
        .await;
    assert_eq!(connect.status(), StatusCode::OK);
    let connect_json = response_json(connect).await;
    assert_eq!(connect_json["model"], MODEL_A);
    let token = connect_json["access_token"].as_str().unwrap().to_owned();
    assert_p100_token(&token);

    // /v1/models lists the active model first and also advertises the stable server alias.
    let models = fixture
        .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
        .await;
    assert_eq!(models.status(), StatusCode::OK);
    let models_json = response_json(models).await;
    let model_ids: Vec<&str> = models_json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| card["id"].as_str().unwrap())
        .collect();
    assert_eq!(model_ids, vec![MODEL_A, ALIAS]);

    // Legacy client model name, stable alias, active model, and omitted model all remap to MODEL_A.
    for client_model in [Some(LEGACY_QWEN), Some(ALIAS), Some(MODEL_A), None] {
        let mut body = json!({
            "messages": [{"role": "user", "content": "ping"}],
            "stream": false,
        });
        if let Some(model) = client_model {
            body["model"] = json!(model);
        }
        let chat = fixture
            .gateway(token_request(Method::POST, CHAT_PATH, &token, Some(body)))
            .await;
        assert_eq!(chat.status(), StatusCode::OK, "model={client_model:?}");
        let chat_json = response_json(chat).await;
        assert_eq!(chat_json["model"], MODEL_A);
        assert_eq!(
            chat_json["choices"][0]["message"]["content"],
            format!("answered by {MODEL_A}")
        );
    }
    let sent = router.chat_calls();
    assert_eq!(sent.len(), 4);
    for (_, payload) in &sent {
        assert_eq!(payload["model"], MODEL_A);
        // Verified Qwen4 profile forces fast non-thinking answers for Suflyor.
        assert_eq!(payload["reasoning_effort"], "none");
        assert_eq!(
            payload["chat_template_kwargs"],
            json!({"enable_thinking": false})
        );
        assert_eq!(payload["reasoning_budget_tokens"], 0);
    }

    // Forbidden routing fields are still rejected with 400.
    let forbidden = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": ALIAS,
                "messages": [{"role": "user", "content": "hi"}],
                "url": "http://127.0.0.1:9/bad",
            })),
        ))
        .await;
    assert_eq!(forbidden.status(), StatusCode::BAD_REQUEST);
    assert_eq!(router.chat_calls().len(), 4);

    // Streaming chat with a legacy client model works end-to-end and releases admission.
    router.set_stream_chat(true);
    let stream_resp = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": LEGACY_QWEN,
                "messages": [{"role": "user", "content": "stream"}],
                "stream": true,
            })),
        ))
        .await;
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let stream_body = response_text(stream_resp).await;
    assert!(stream_body.contains(MODEL_A), "{stream_body}");
    assert!(stream_body.contains("[DONE]"), "{stream_body}");
    wait_for_admission(&fixture, 0).await;
    router.set_stream_chat(false);

    // Live model switch on Strata (MODEL_A -> MODEL_B with ninitux-ai moved to MODEL_B):
    // no vpnctld restart, same token, old cached client model names keep working.
    router.set_workers(vec![(
        MODEL_B.to_owned(),
        router_worker(
            &[ALIAS],
            Some("ready"),
            json!([
                {"id": 0, "is_processing": false},
                {"id": 1, "is_processing": false}
            ]),
        ),
    )]);
    let status = status_body(&fixture, &user).await;
    assert_eq!(status["state"], "available");
    assert_eq!(status["model"], MODEL_B);
    let connect = fixture
        .gateway(p100_request(CONNECT_PATH, identity, credential))
        .await;
    assert_eq!(connect.status(), StatusCode::OK);
    assert_eq!(
        response_json(connect).await,
        json!({"model": MODEL_B, "access_token": token})
    );
    let chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": MODEL_A,
                "messages": [{"role": "user", "content": "after switch"}],
                "reasoning_effort": "high",
                "stream": false,
            })),
        ))
        .await;
    assert_eq!(chat.status(), StatusCode::OK);
    assert_eq!(response_json(chat).await["model"], MODEL_B);
    let chat_calls = router.chat_calls();
    let nemochonk_payload = &chat_calls.last().unwrap().1;
    assert_eq!(nemochonk_payload["model"], MODEL_B);
    assert_eq!(nemochonk_payload["reasoning_effort"], "none");
    assert_eq!(nemochonk_payload["reasoning_budget_tokens"], 0);
    assert!(nemochonk_payload.get("chat_template_kwargs").is_none());

    // Model switch where operator forgot to add the alias on the new sole model:
    // gateway still falls back cleanly to the single ready model instead of returning offline.
    router.set_workers(vec![(
        MODEL_C.to_owned(),
        router_worker(
            &[],
            Some("ready"),
            json!([{"id": 0, "is_processing": false}]),
        ),
    )]);
    let status = status_body(&fixture, &user).await;
    assert_eq!(status["state"], "available");
    assert_eq!(status["model"], MODEL_C);
    let chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": LEGACY_QWEN,
                "messages": [{"role": "user", "content": "after unaliased switch"}],
                "stream": false,
            })),
        ))
        .await;
    assert_eq!(chat.status(), StatusCode::OK);
    assert_eq!(response_json(chat).await["model"], MODEL_C);
    let chat_calls = router.chat_calls();
    let unverified_payload = &chat_calls.last().unwrap().1;
    assert_eq!(unverified_payload["model"], MODEL_C);
    // Legacy Qwen3.8 name from the client must NOT leak reasoning controls onto an unverified model.
    assert!(unverified_payload.get("chat_template_kwargs").is_none());
    assert!(unverified_payload.get("reasoning_budget_tokens").is_none());
    assert!(unverified_payload.get("reasoning_effort").is_none());
}

#[tokio::test]
async fn router_mode_never_wakes_unloaded_models_and_enforces_honest_capacity() {
    const MODEL_A: &str = "Qwen4-35B-A3B-GSQ-RCO-Q3_K";
    const AUX_MODEL: &str = "Aux-Embed-Model";
    const ALIAS: &str = "ninitux-ai";

    // Start with zero running models: status must report offline and NEVER call /upstream/*.
    let router = MockLlamaSwap::start(vec![(
        MODEL_A.to_owned(),
        router_worker(&[ALIAS], None, json!([{"id": 0, "is_processing": false}])),
    )])
    .await;
    let router_base = router.base().to_owned();
    let fixture = Fixture::with_p100(StrataConfig::offline(), |_| {
        P100::router_for_tests(&router_base, Some(ALIAS))
    })
    .await;
    let user = fixture.user(1, false).await;
    let [(identity, credential), _] = credentials(&user);
    let token = fixture.inventory.issue_p100_token(&user.id).await.unwrap();

    let status = status_body(&fixture, &user).await;
    assert_eq!(status["state"], "offline");
    assert_eq!(status["model"], "");
    assert_eq!(
        fixture
            .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        fixture
            .gateway(token_request(
                Method::POST,
                CHAT_PATH,
                &token,
                Some(chat_body(false)),
            ))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(
        router
            .calls()
            .iter()
            .all(|call| !call.starts_with("GET /upstream/") && !call.starts_with("POST ")),
        "unloaded router must never call /upstream/* or chat: {:?}",
        router.calls()
    );

    // A single allowed "starting" model with no eligible ready model reports
    // loading with the target id on every status surface, while never probing
    // /upstream/* for the starting worker.
    router.clear_calls();
    router.set_workers(vec![(
        MODEL_A.to_owned(),
        router_worker(
            &[ALIAS],
            Some("starting"),
            json!([{"id": 0, "is_processing": false}]),
        ),
    )]);
    assert_loading_views(&fixture, &user, MODEL_A).await;
    assert!(
        router
            .calls()
            .iter()
            .all(|call| !call.starts_with("GET /upstream/")),
        "starting model must never be probed on /upstream/*: {:?}",
        router.calls()
    );

    // A ready model without a swap wins over another eligible model still
    // starting in the background; the starting model stays loading in the catalog.
    router.clear_calls();
    router.set_workers(vec![
        (
            MODEL_A.to_owned(),
            router_worker(
                &[ALIAS],
                Some("ready"),
                json!([{"id": 0, "is_processing": false}]),
            ),
        ),
        (
            AUX_MODEL.to_owned(),
            router_worker(
                &[],
                Some("starting"),
                json!([{"id": 0, "is_processing": false}]),
            ),
        ),
    ]);
    let ready_status = status_body(&fixture, &user).await;
    assert_eq!(ready_status["state"], "available");
    assert_eq!(ready_status["model"], MODEL_A);
    for body in [
        meta_response(
            &fixture,
            STATUS_PATH,
            &user,
            r#"{"include_models":true}"#,
            None,
        )
        .await,
        catalog_body(&fixture, &user).await,
    ] {
        assert_eq!(body["state"], "available");
        assert_eq!(body["model"], MODEL_A);
        let starting_entry = body["models"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == AUX_MODEL)
            .unwrap();
        assert_eq!(starting_entry["state"], "loading");
    }
    let aux_upstream = format!("GET /upstream/{AUX_MODEL}/");
    assert!(
        router
            .calls()
            .iter()
            .all(|call| !call.starts_with(aux_upstream.as_str())),
        "background starting model must never be probed on /upstream/*: {:?}",
        router.calls()
    );

    // Both MODEL_A (aliased to ninitux-ai) and AUX_MODEL running: alias selects MODEL_A cleanly.
    router.clear_calls();
    router.set_workers(vec![
        (
            MODEL_A.to_owned(),
            router_worker(
                &[ALIAS],
                Some("ready"),
                json!([{"id": 0, "is_processing": false}]),
            ),
        ),
        (
            AUX_MODEL.to_owned(),
            router_worker(
                &[],
                Some("ready"),
                json!([{"id": 0, "is_processing": false}]),
            ),
        ),
    ]);
    let status = status_body(&fixture, &user).await;
    assert_eq!(status["state"], "available");
    assert_eq!(status["model"], MODEL_A);
    assert!(
        router
            .calls()
            .iter()
            .any(|call| call == &format!("GET /upstream/{MODEL_A}/slots"))
    );

    // Without an alias, two simultaneously ready models are ambiguous (unknown).
    let unaliased_base = router.base().to_owned();
    let unaliased = Fixture::with_p100(StrataConfig::offline(), |_| {
        P100::router_for_tests(&unaliased_base, None)
    })
    .await;
    let unaliased_user = unaliased.user(2, false).await;
    let ambiguous = status_body(&unaliased, &unaliased_user).await;
    assert_eq!(ambiguous["state"], "unknown");
    assert_eq!(ambiguous["model"], "");

    // Busy single-slot worker returns busy on status and 409 p100_busy on connect.
    router.set_workers(vec![(
        MODEL_A.to_owned(),
        router_worker(
            &[ALIAS],
            Some("ready"),
            json!([{"id": 0, "is_processing": true}]),
        ),
    )]);
    let busy_status = status_body(&fixture, &user).await;
    assert_eq!(busy_status["state"], "busy");
    assert_eq!(busy_status["model"], MODEL_A);
    let busy_connect = fixture
        .gateway(p100_request(CONNECT_PATH, identity, credential))
        .await;
    assert_eq!(busy_connect.status(), StatusCode::CONFLICT);
    assert_eq!(busy_connect.headers()["retry-after"].to_str().unwrap(), "5");

    // Missing/empty slots on an otherwise healthy ready model report unknown in status,
    // keep /v1/models working, and reject connect/chat with 503 p100_unknown.
    router.set_workers(vec![(
        MODEL_A.to_owned(),
        router_worker(&[ALIAS], Some("ready"), json!([])),
    )]);
    let unknown_status = status_body(&fixture, &user).await;
    assert_eq!(unknown_status["state"], "unknown");
    assert_eq!(unknown_status["model"], MODEL_A);
    let models = fixture
        .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
        .await;
    assert_eq!(models.status(), StatusCode::OK);
    let models_json = response_json(models).await;
    assert_eq!(models_json["data"][0]["id"], MODEL_A);
    assert_eq!(models_json["data"][1]["id"], ALIAS);
    assert_eq!(
        fixture
            .gateway(p100_request(CONNECT_PATH, identity, credential))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        fixture
            .gateway(token_request(
                Method::POST,
                CHAT_PATH,
                &token,
                Some(chat_body(false)),
            ))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn router_multi_model_catalog_excludes_glimmer_and_respects_deny_swap_policy() {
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
    ])
    .await;
    let router_base = router.base().to_owned();
    let fixture = Fixture::with_p100(StrataConfig::offline(), |_| {
        P100::router_with_options_for_tests(
            &router_base,
            RouterTestOptions {
                alias: Some(ALIAS),
                allowed_models: &[QWEN4, NEMOCHONK],
                excluded_models: &[GLIMMER],
                swap_policy: SwapPolicy::Deny,
                swap_cooldown: Duration::from_secs(180),
                swap_timeout: Duration::from_secs(120),
            },
        )
    })
    .await;
    let user = fixture.user(1, false).await;
    let [(identity, credential), _] = credentials(&user);
    let token = fixture.connect(identity, credential).await;

    // Default POST /status {} keeps the exact 3-field legacy shape.
    let legacy_status = status_body(&fixture, &user).await;
    assert_eq!(legacy_status.as_object().unwrap().len(), 3);
    assert_eq!(legacy_status["state"], "available");
    assert_eq!(legacy_status["model"], QWEN4);

    // Opt-in status and /catalog expose Qwen4 (loaded, 4 slots) and NemoChonk (unloaded, 1 slot),
    // and never expose Glimmer.
    for (path, body) in [
        (STATUS_PATH, r#"{"include_models":true}"#.to_owned()),
        (CATALOG_PATH, "{}".to_owned()),
    ] {
        let resp = fixture
            .gateway(p100_body_request(path, identity, credential, body))
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let json = response_json(resp).await;
        assert_eq!(json["state"], "available");
        assert_eq!(json["model"], QWEN4);
        assert_eq!(json["swap_policy"], "deny");
        assert_eq!(json["swap_cooldown_remaining_secs"], 0);
        let models = json["models"].as_array().unwrap();
        assert_eq!(models.len(), 2, "{models:?}");
        assert_eq!(
            models[0],
            json!({
                "id": QWEN4,
                "loaded": true,
                "state": "available",
                "slots": 4,
                "idle_slots": 4,
            })
        );
        assert_eq!(
            models[1],
            json!({
                "id": NEMOCHONK,
                "loaded": false,
                "state": "unloaded",
                "slots": 1,
                "idle_slots": null,
            })
        );
    }

    // /v1/models lists Qwen4, NemoChonk, and ninitux-ai — never Glimmer.
    let models_resp = fixture
        .gateway(token_request(Method::GET, MODELS_PATH, &token, None))
        .await;
    assert_eq!(models_resp.status(), StatusCode::OK);
    let models_json = response_json(models_resp).await;
    let ids: Vec<&str> = models_json["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![QWEN4, NEMOCHONK, ALIAS]);
    assert_eq!(models_json["data"][0]["slots"], 4);
    assert_eq!(models_json["data"][1]["slots"], 1);
    assert_eq!(models_json["data"][1]["loaded"], false);

    // Explicit Glimmer request is rejected with 400 model_not_available on both connect and chat.
    let glimmer_connect = fixture
        .gateway(p100_body_request(
            CONNECT_PATH,
            identity,
            credential,
            json!({"model": GLIMMER}).to_string(),
        ))
        .await;
    assert_eq!(glimmer_connect.status(), StatusCode::BAD_REQUEST);
    let glimmer_chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": GLIMMER,
                "messages": [{"role": "user", "content": "hi"}],
            })),
        ))
        .await;
    assert_eq!(glimmer_chat.status(), StatusCode::BAD_REQUEST);

    // Under swap_policy = deny, explicit NemoChonk (unloaded) is NEVER silently collapsed
    // into Qwen4 and NEVER wakes NemoChonk: returns 409 model_not_loaded.
    let unloaded_connect = fixture
        .gateway(p100_body_request(
            CONNECT_PATH,
            identity,
            credential,
            json!({"model": NEMOCHONK}).to_string(),
        ))
        .await;
    assert_eq!(unloaded_connect.status(), StatusCode::CONFLICT);
    assert_eq!(
        response_json(unloaded_connect).await["error"],
        "model_not_loaded"
    );

    let unloaded_chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": NEMOCHONK,
                "messages": [{"role": "user", "content": "need nemochonk"}],
            })),
        ))
        .await;
    assert_eq!(unloaded_chat.status(), StatusCode::CONFLICT);
    assert_eq!(
        response_json(unloaded_chat).await["error"]["code"],
        "model_not_loaded"
    );
    assert!(router.chat_calls().is_empty());

    // Alias and legacy unknown names still remap transparently to loaded Qwen4.
    for legacy in [ALIAS, "Qwen3.8-Flash-Next-UD-IQ2_XS"] {
        let chat = fixture
            .gateway(token_request(
                Method::POST,
                CHAT_PATH,
                &token,
                Some(json!({
                    "model": legacy,
                    "messages": [{"role": "user", "content": "compat"}],
                })),
            ))
            .await;
        assert_eq!(chat.status(), StatusCode::OK, "{legacy}");
        assert_eq!(response_json(chat).await["model"], QWEN4);
    }

    // If ONLY excluded Glimmer is running (ready or starting), Suflyor sees offline
    // and an empty model: excluded workers cannot signal loading.
    for glimmer_state in ["ready", "starting"] {
        router.set_running(&[(GLIMMER, glimmer_state)]);
        let offline = status_body(&fixture, &user).await;
        assert_eq!(offline["state"], "offline", "{glimmer_state}");
        assert_eq!(offline["model"], "", "{glimmer_state}");
        let catalog = catalog_body(&fixture, &user).await;
        assert_eq!(catalog["state"], "offline", "{glimmer_state}");
        assert_eq!(catalog["model"], "", "{glimmer_state}");
        assert!(
            catalog["models"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["id"] != GLIMMER),
            "excluded Glimmer must never appear in the catalog"
        );
    }
    let offline_chat = fixture
        .gateway(token_request(
            Method::POST,
            CHAT_PATH,
            &token,
            Some(json!({
                "model": ALIAS,
                "messages": [{"role": "user", "content": "do not hit glimmer"}],
            })),
        ))
        .await;
    assert_eq!(offline_chat.status(), StatusCode::SERVICE_UNAVAILABLE);

    // An excluded ready worker cannot mask an eligible startup.
    router.clear_calls();
    router.set_running(&[(NEMOCHONK, "starting"), (GLIMMER, "ready")]);
    assert_loading_views(&fixture, &user, NEMOCHONK).await;
    let nemo_upstream = format!("GET /upstream/{NEMOCHONK}/");
    assert!(
        router
            .calls()
            .iter()
            .all(|call| !call.starts_with(nemo_upstream.as_str())),
        "starting NemoChonk must never be probed on /upstream/*: {:?}",
        router.calls()
    );
}

#[tokio::test]
async fn router_on_demand_swap_prevents_preemption_tug_of_war_and_honors_cooldown() {
    const QWEN4: &str = "Qwen4-35B-A3B-GSQ-RCO-Q3_K";
    const NEMOCHONK: &str = "NemoChonk-Nano-95B-A7B-GSQ-RCO-IQ3_S";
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
    let fixture = Fixture::with_p100(StrataConfig::offline(), |_| {
        P100::router_with_options_for_tests(
            &router_base,
            RouterTestOptions {
                alias: Some(ALIAS),
                allowed_models: &[QWEN4, NEMOCHONK, GLIMMER],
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

    // During the swap, every status surface reports top-level loading with the
    // target id even while the old Qwen4 worker is still ready (legacy compact
    // status keeps its 3-field shape; Suflyor/0.1.0 maps loading to busy).
    router.clear_calls();
    assert_loading_views(&fixture, &user, NEMOCHONK).await;
    // Even if the router's running list is momentarily empty during the local
    // swap, both status formats and the catalog keep reporting the target.
    router.set_running(&[]);
    assert_loading_views(&fixture, &user, NEMOCHONK).await;

    // Discovery may also briefly return an empty model list. The admitted
    // target and its last configured capacity remain known until headers.
    let saved = std::mem::take(&mut *router.inner.workers.lock().unwrap());
    for offline in [false, true] {
        *router.inner.discovery_offline.lock().unwrap() = offline;
        let catalog = catalog_body(&fixture, &user).await;
        assert_eq!(catalog["state"], "loading");
        assert_eq!(catalog["model"], NEMOCHONK);
        assert_eq!(
            catalog["models"],
            json!([{
                "id": NEMOCHONK, "state": "loading", "loaded": false, "slots": 1, "idle_slots": null
            }])
        );
    }
    let calls_before_connect = router.calls();
    for body in [
        json!({}),
        json!({"model": ALIAS}),
        json!({"model": NEMOCHONK}),
    ] {
        let response = fixture
            .gateway(p100_body_request(
                CONNECT_PATH,
                identity,
                credential,
                body.to_string(),
            ))
            .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.headers()["retry-after"], "15");
        assert_eq!(response_json(response).await["error"], "p100_busy");
    }

    assert_eq!(router.calls(), calls_before_connect);
    for (model, expected) in [
        (QWEN4, StatusCode::CONFLICT),
        (GLIMMER, StatusCode::BAD_REQUEST),
        ("outside-allowlist", StatusCode::BAD_REQUEST),
    ] {
        let response = fixture
            .gateway(p100_body_request(
                CONNECT_PATH,
                identity,
                credential,
                json!({"model": model}).to_string(),
            ))
            .await;
        assert_eq!(response.status(), expected, "{model}");
        if expected == StatusCode::CONFLICT {
            assert_eq!(response.headers()["retry-after"], "15");
            assert_eq!(response_json(response).await["error"], "p100_busy");
        } else {
            assert_eq!(
                response_json(response).await["error"],
                "model_not_available"
            );
        }
    }
    *router.inner.discovery_offline.lock().unwrap() = false;
    router.set_workers(saved);

    // An early ready signal must not override the loading card or allow probes
    // to wake a worker while the original request is still waiting for headers.
    router.set_running(&[(NEMOCHONK, "ready")]);
    assert_loading_views(&fixture, &user, NEMOCHONK).await;
    assert!(
        router
            .calls()
            .iter()
            .all(|call| !call.starts_with("GET /upstream/")),
        "no worker may be probed through /upstream/* during a swap: {:?}",
        router.calls()
    );

    // Deliver the old /running response only after the swap completes. A
    // request spanning this transition must neither probe Qwen4 nor return
    // stale loading status. Both sides rendezvous without timing sleeps.
    router.set_running(&[(QWEN4, "ready")]);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *router.inner.delay_running.lock().unwrap() = Some(Arc::clone(&barrier));
    let finish_swap = async {
        barrier.wait().await;
        swap_release.add_permits(1);
        let response = swap_task.await.unwrap();
        wait_for_admission(&fixture, 0).await;
        barrier.wait().await;
        response
    };
    let (settled_status, swap_resp) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(status_body(&fixture, &user), finish_swap)
    })
    .await
    .expect("swap and overlapping status timed out");
    let stale_worker = format!("GET /upstream/{QWEN4}/");
    assert!(
        router
            .calls()
            .iter()
            .all(|call| !call.starts_with(&stale_worker)),
        "late discovery probed an unloaded worker"
    );
    assert_eq!(swap_resp.status(), StatusCode::OK);
    assert_eq!(response_json(swap_resp).await["model"], NEMOCHONK);

    // The overlapping status already reports the ready model.
    assert_eq!(
        settled_status.as_object().unwrap().len(),
        3,
        "{settled_status}"
    );
    assert_eq!(settled_status["state"], "available");
    assert_eq!(settled_status["model"], NEMOCHONK);
    let settled_catalog = catalog_body(&fixture, &user).await;
    assert_eq!(settled_catalog["state"], "available");
    assert_eq!(settled_catalog["model"], NEMOCHONK);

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
