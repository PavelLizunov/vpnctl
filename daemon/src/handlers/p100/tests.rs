#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::upstream::{ChatOutcome, P100, is_safe_router_model, prepare_chat};

const MOCK_MODEL: &str = "synthetic-p100-model";

fn messages() -> Value {
    json!([{"role": "user", "content": "hello"}])
}

#[test]
fn backend_routing_fields_are_rejected() {
    for field in [
        "api_base",
        "api_key",
        "api-key",
        "authorization",
        "backend",
        "base_url",
        "endpoint",
        "headers",
        "host",
        "key",
        "proxy",
        "url",
    ] {
        let mut body = Map::new();
        body.insert(field.to_owned(), json!("http://example.invalid"));
        body.insert("messages".to_owned(), messages());
        body.insert("model".to_owned(), json!("model-a"));
        assert!(
            prepare_chat(Value::Object(body), "model-a").is_err(),
            "field {field} must be rejected"
        );
    }
}

#[derive(Clone, Copy)]
enum ChatMode {
    SseBackpressure,
}

#[derive(Clone)]
struct MockState {
    mode: ChatMode,
    chats: Arc<AtomicUsize>,
}

struct MockUpstream {
    base: String,
    server: JoinHandle<()>,
    chats: Arc<AtomicUsize>,
}

impl MockUpstream {
    async fn start(mode: ChatMode) -> Self {
        let chats = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/health", get(mock_health))
            .route("/slots", get(mock_slots))
            .route("/v1/chat/completions", post(mock_chat))
            .with_state(MockState {
                mode,
                chats: Arc::clone(&chats),
            });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base,
            server,
            chats,
        }
    }

    fn base(&self) -> &str {
        &self.base
    }

    fn chats(&self) -> usize {
        self.chats.load(Ordering::SeqCst)
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn mock_health(State(_): State<MockState>) -> Json<Value> {
    Json(json!({"status": "ok", "model": MOCK_MODEL, "loaded": true}))
}

async fn mock_slots(State(_): State<MockState>) -> Json<Value> {
    Json(json!([{"is_processing": false}]))
}

async fn mock_chat(State(state): State<MockState>) -> Response {
    state.chats.fetch_add(1, Ordering::SeqCst);
    match state.mode {
        ChatMode::SseBackpressure => {
            let frame = Bytes::from(format!("data: {}\n\n", "x".repeat(32 * 1024)));
            let frames = (0..64).map(move |_| Ok::<_, std::io::Error>(frame.clone()));
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(tokio_stream::iter(frames)))
                .unwrap()
        }
    }
}

async fn wait_available(p100: &P100) {
    for _ in 0..100 {
        if p100.active_streams_for_tests() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(p100.active_streams_for_tests(), 0);
}

#[tokio::test]
async fn sse_backpressure_releases_admission_while_the_client_keeps_the_body_open() {
    let mock = MockUpstream::start(ChatMode::SseBackpressure).await;
    let p100 = P100::for_tests_with_timeouts(
        mock.base(),
        MOCK_MODEL,
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(100),
    );
    let outcome = p100
        .chat(json!({"messages": messages(), "stream": true}))
        .await
        .unwrap();
    let ChatOutcome::Stream {
        response,
        admission,
    } = outcome
    else {
        panic!("expected a stream");
    };
    let body = super::stream_response(response, admission, p100.sse_idle_timeout()).into_body();
    assert_eq!(p100.active_streams_for_tests(), 1);
    wait_available(&p100).await;

    assert!(
        axum::body::to_bytes(body, 1024 * 1024).await.is_err(),
        "downstream timeout must terminate with a stream error instead of clean EOF"
    );
    assert_eq!(mock.chats(), 1);
}

#[test]
fn router_model_segment_validation_rejects_traversal_and_special_chars() {
    for valid in [
        "Muse-Glimmer-1.5-30B-INT4-Projection",
        "ninitux-ai",
        "org/model-v1.5:q4",
    ] {
        assert!(is_safe_router_model(valid), "expected valid: {valid}");
    }
    for invalid in [
        "",
        " ",
        ".",
        "..",
        "../admin",
        "org/../secret",
        "org/./model",
        "/leading",
        "trailing/",
        "double//slash",
        "model?query=1",
        "model#frag",
        "model%2fescaped",
        "back\\slash",
        "bad\nline",
        &"a".repeat(129),
    ] {
        assert!(
            !is_safe_router_model(invalid),
            "expected invalid: {invalid}"
        );
    }
}
