#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use super::upstream::{
    CapacityState, ChatOutcome, DEFAULT_MAX_OUTPUT_TOKENS, EnvConfig, FetchError, LlamaSwapMeta,
    MAX_OUTPUT_TOKENS, P100, RouterModelEntry, RouterModelMeta, RouterModelsPayload,
    RouterSelection, RunningEntry, RunningPayload, is_safe_router_model, prepare_chat,
    select_router_model,
};

const MOCK_MODEL: &str = "synthetic-p100-model";

fn messages() -> Value {
    json!([{"role": "user", "content": "hello"}])
}

#[tokio::test(start_paused = true)]
async fn telegram_upload_deadline_does_not_reset_after_a_chunk() {
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let body = Body::from_stream(ReceiverStream::new(receiver));
    let mut upload = super::TimedTelegramUpload {
        body: body.into_data_stream(),
        deadline: Some(Box::pin(tokio::time::sleep(Duration::from_secs(15)))),
    };
    tokio::time::advance(Duration::from_secs(10)).await;
    sender.send(Ok(Bytes::from_static(b"{"))).await.unwrap();
    assert_eq!(
        upload.next().await.unwrap().unwrap(),
        Bytes::from_static(b"{")
    );

    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(upload.next().await.unwrap().is_err());
    assert!(upload.next().await.is_none());
}

#[test]
fn chat_body_is_rebuilt_from_allowed_fields() {
    let prepared = prepare_chat(
        json!({
            "model": "model-a",
            "messages": messages(),
            "temperature": 0.2,
            "client_hint": "must be dropped",
        }),
        "model-a",
    )
    .unwrap();
    let body = prepared.body;
    assert_eq!(body["model"], "model-a");
    assert_eq!(body["messages"], messages());
    assert_eq!(body["temperature"], 0.2);
    assert_eq!(body["stream"], false);
    assert_eq!(body["max_tokens"], DEFAULT_MAX_OUTPUT_TOKENS);
    assert!(body.get("client_hint").is_none());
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

#[test]
fn model_stream_and_output_limits_are_enforced() {
    assert!(prepare_chat(json!({"messages": messages(), "model": "other"}), "model-a").is_err());
    assert!(prepare_chat(json!({"messages": messages(), "stream": "yes"}), "model-a").is_err());
    assert!(prepare_chat(json!({"messages": messages(), "max_tokens": 0}), "model-a").is_err());
    assert!(
        prepare_chat(
            json!({"messages": messages(), "max_completion_tokens": 0}),
            "model-a"
        )
        .is_err()
    );
    let prepared = prepare_chat(
        json!({"messages": messages(), "max_tokens": MAX_OUTPUT_TOKENS + 1}),
        "model-a",
    )
    .unwrap();
    assert_eq!(prepared.body["max_tokens"], MAX_OUTPUT_TOKENS);
    assert!(!prepared.stream);
}

#[test]
fn both_token_limit_fields_normalize_to_one_max_tokens() {
    let prepared = prepare_chat(
        json!({
            "messages": messages(),
            "max_tokens": 5000,
            "max_completion_tokens": 3000,
        }),
        "model-a",
    )
    .unwrap();
    assert_eq!(prepared.body["max_tokens"], 3000);
    assert!(prepared.body.get("max_completion_tokens").is_none());

    let prepared = prepare_chat(
        json!({"messages": messages(), "max_completion_tokens": 123}),
        "model-a",
    )
    .unwrap();
    assert_eq!(prepared.body["max_tokens"], 123);
    assert!(prepared.body.get("max_completion_tokens").is_none());
}

#[test]
fn n_is_forced_to_one_and_omitted_when_absent() {
    let prepared = prepare_chat(json!({"messages": messages(), "n": 7}), "model-a").unwrap();
    assert_eq!(prepared.body["n"], 1);
    let prepared = prepare_chat(json!({"messages": messages()}), "model-a").unwrap();
    assert!(prepared.body.get("n").is_none());
    assert!(prepare_chat(json!({"messages": messages(), "n": "two"}), "model-a").is_err());
}

#[test]
fn verified_qwen_flash_always_disables_reasoning() {
    const VERIFIED: &str = "Qwen3.8-Flash-Next-UD-IQ2_XS";
    let prepared = prepare_chat(
        json!({
            "messages": messages(),
            "chat_template_kwargs": {"enable_thinking": true},
            "reasoning_budget_tokens": 999,
        }),
        VERIFIED,
    )
    .unwrap();
    assert_eq!(
        prepared.body["chat_template_kwargs"],
        json!({"enable_thinking": false})
    );
    assert_eq!(prepared.body["reasoning_budget_tokens"], 0);
    assert!(prepared.body.get("reasoning_effort").is_none());

    let other = prepare_chat(json!({"messages": messages()}), "other-model").unwrap();
    assert!(other.body.get("chat_template_kwargs").is_none());
    assert!(other.body.get("reasoning_budget_tokens").is_none());
    assert!(other.body.get("reasoning_effort").is_none());
}

#[test]
fn verified_strata_models_force_reasoning_effort_none() {
    const NEMOCHONK: &str = "NemoChonk-Nano-95B-A7B-GSQ-RCO-IQ3_S";
    const QWEN4: &str = "Qwen4-35B-A3B-GSQ-RCO-Q3_K";

    let nemochonk = prepare_chat(
        json!({
            "messages": messages(),
            "reasoning_effort": "high",
            "chat_template_kwargs": {"enable_thinking": true},
            "reasoning_budget_tokens": 999,
        }),
        NEMOCHONK,
    )
    .unwrap();
    assert_eq!(nemochonk.body["reasoning_effort"], "none");
    assert_eq!(nemochonk.body["reasoning_budget_tokens"], 0);
    assert!(nemochonk.body.get("chat_template_kwargs").is_none());

    let qwen4 = prepare_chat(
        json!({
            "messages": messages(),
            "reasoning_effort": "low",
            "chat_template_kwargs": {"enable_thinking": true},
            "reasoning_budget_tokens": 3072,
        }),
        QWEN4,
    )
    .unwrap();
    assert_eq!(qwen4.body["reasoning_effort"], "none");
    assert_eq!(
        qwen4.body["chat_template_kwargs"],
        json!({"enable_thinking": false})
    );
    assert_eq!(qwen4.body["reasoning_budget_tokens"], 0);
}

#[derive(Clone, Copy)]
enum ChatMode {
    HeadersDelay,
    BodyDelay,
    SseIdle,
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
        ChatMode::HeadersDelay => {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Json(json!({"model": MOCK_MODEL, "choices": []})).into_response()
        }
        ChatMode::BodyDelay => {
            let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = sender
                    .send(Ok(Bytes::from_static(
                        b"{\"model\":\"synthetic-p100-model\",\"choices\":[]}",
                    )))
                    .await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from_stream(ReceiverStream::new(receiver)))
                .unwrap()
        }
        ChatMode::SseIdle => {
            let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                let _ = sender
                    .send(Ok(Bytes::from_static(
                        b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n",
                    )))
                    .await;
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = sender
                    .send(Ok(Bytes::from_static(b"data: [DONE]\n\n")))
                    .await;
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(ReceiverStream::new(receiver)))
                .unwrap()
        }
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
async fn response_header_timeout_returns_504_and_releases_admission() {
    let mock = MockUpstream::start(ChatMode::HeadersDelay).await;
    let p100 = P100::for_tests_with_timeouts(
        mock.base(),
        MOCK_MODEL,
        Duration::from_millis(50),
        Duration::from_secs(1),
        Duration::from_secs(1),
    );
    let result = p100
        .chat(json!({"messages": messages(), "stream": false}))
        .await;
    assert!(matches!(result, Err(super::P100Error::Timeout)));
    assert_eq!(p100.active_streams_for_tests(), 0);
    assert!(
        mock.chats() <= 1,
        "a headers timeout must not retry inference"
    );
    assert_eq!(
        super::openai_error(&super::P100Error::Timeout).status(),
        StatusCode::GATEWAY_TIMEOUT
    );
}

#[tokio::test]
async fn nonstream_body_timeout_returns_504_and_releases_admission() {
    let mock = MockUpstream::start(ChatMode::BodyDelay).await;
    let p100 = P100::for_tests_with_timeouts(
        mock.base(),
        MOCK_MODEL,
        Duration::from_secs(1),
        Duration::from_millis(50),
        Duration::from_secs(1),
    );
    let result = p100
        .chat(json!({"messages": messages(), "stream": false}))
        .await;
    assert!(matches!(result, Err(super::P100Error::Timeout)));
    assert_eq!(p100.active_streams_for_tests(), 0);
    assert_eq!(mock.chats(), 1, "a timeout must not retry inference");
}

#[tokio::test]
async fn sse_idle_timeout_ends_body_and_releases_admission() {
    let mock = MockUpstream::start(ChatMode::SseIdle).await;
    let p100 = P100::for_tests_with_timeouts(
        mock.base(),
        MOCK_MODEL,
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(50),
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
    let response = super::stream_response(response, admission, p100.sse_idle_timeout());
    let body = response.into_body();
    let bytes = match tokio::time::timeout(
        Duration::from_millis(150),
        axum::body::to_bytes(body, 64 * 1024),
    )
    .await
    {
        Ok(bytes) => bytes.unwrap(),
        Err(_) => panic!("SSE idle timeout must end the body before the mock closes"),
    };
    assert!(String::from_utf8_lossy(&bytes).contains("upstream_timeout"));
    wait_available(&p100).await;
    assert_eq!(mock.chats(), 1, "a timeout must not retry inference");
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

fn router_models(entries: &[(&str, &[&str])]) -> RouterModelsPayload {
    RouterModelsPayload {
        data: entries
            .iter()
            .map(|(id, aliases)| RouterModelEntry {
                id: (*id).to_owned(),
                meta: (!aliases.is_empty()).then(|| RouterModelMeta {
                    llamaswap: Some(LlamaSwapMeta {
                        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
                        kind: Some("model".to_owned()),
                        slots: None,
                    }),
                    slots: None,
                }),
            })
            .collect(),
    }
}

fn running_models(entries: &[(&str, &str)]) -> RunningPayload {
    RunningPayload {
        running: entries
            .iter()
            .map(|(model, state)| RunningEntry {
                model: (*model).to_owned(),
                state: (*state).to_owned(),
            })
            .collect(),
    }
}

#[test]
fn router_model_selection_handles_alias_fallback_and_multi_model_states() {
    let empty: Vec<String> = Vec::new();
    // Empty or non-ready states are always offline.
    assert_eq!(
        select_router_model(
            &running_models(&[]),
            None,
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Offline
    );
    assert_eq!(
        select_router_model(
            &running_models(&[("ModelA", "starting"), ("ModelB", "stopping")]),
            None,
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Offline
    );

    // Unsafe ready model segment fails closed to unknown.
    assert_eq!(
        select_router_model(
            &running_models(&[("../evil", "ready")]),
            None,
            None,
            &empty,
            &empty,
        ),
        RouterSelection::Unknown
    );

    // Single ready model without alias.
    assert_eq!(
        select_router_model(
            &running_models(&[("ModelA", "ready")]),
            None,
            None,
            &empty,
            &empty,
        ),
        RouterSelection::Selected("ModelA".to_owned())
    );

    // Multiple ready models without alias is ambiguous.
    assert_eq!(
        select_router_model(
            &running_models(&[("ModelA", "ready"), ("Embed", "ready")]),
            None,
            None,
            &empty,
            &empty,
        ),
        RouterSelection::Unknown
    );

    // Alias disambiguates among multiple ready models, including when
    // includeAliasesInList exposes a separate entry for the alias itself.
    let models = router_models(&[
        ("ModelA", &["ninitux-ai", "legacy-model"]),
        ("ninitux-ai", &[]),
        ("Embed", &[]),
    ]);
    assert_eq!(
        select_router_model(
            &running_models(&[("ModelA", "ready"), ("Embed", "ready")]),
            Some(Ok(&models)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Selected("ModelA".to_owned())
    );

    // Excluded model (e.g. Glimmer) is ignored even when running; when another
    // eligible model is running, it becomes the active model cleanly.
    let excluded = vec!["Muse-Glimmer-1.5-30B-INT4-Projection".to_owned()];
    let with_glimmer = router_models(&[
        ("Qwen4-35B-A3B-GSQ-RCO-Q3_K", &["ninitux-ai"]),
        ("NemoChonk-Nano-95B-IQ3_S", &[]),
        ("Muse-Glimmer-1.5-30B-INT4-Projection", &[]),
    ]);
    assert_eq!(
        select_router_model(
            &running_models(&[("Muse-Glimmer-1.5-30B-INT4-Projection", "ready")]),
            Some(Ok(&with_glimmer)),
            Some("ninitux-ai"),
            &empty,
            &excluded,
        ),
        RouterSelection::Offline
    );
    assert_eq!(
        select_router_model(
            &running_models(&[("NemoChonk-Nano-95B-IQ3_S", "ready")]),
            Some(Ok(&with_glimmer)),
            Some("ninitux-ai"),
            &empty,
            &excluded,
        ),
        RouterSelection::Selected("NemoChonk-Nano-95B-IQ3_S".to_owned())
    );

    // Literal model ID equal to the alias also works without meta.llamaswap.aliases.
    let direct = router_models(&[("ninitux-ai", &[])]);
    assert_eq!(
        select_router_model(
            &running_models(&[("ninitux-ai", "ready")]),
            Some(Ok(&direct)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Selected("ninitux-ai".to_owned())
    );

    // When the alias is absent on the router, fall back to a unique ready model.
    let without_alias = router_models(&[("NewModel", &[])]);
    assert_eq!(
        select_router_model(
            &running_models(&[("NewModel", "ready")]),
            Some(Ok(&without_alias)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Selected("NewModel".to_owned())
    );
    assert_eq!(
        select_router_model(
            &running_models(&[("NewModel", "ready"), ("Embed", "ready")]),
            Some(Ok(&without_alias)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Unknown
    );

    // Duplicate alias mapping across two simultaneously ready models is ambiguous.
    let duplicate_alias =
        router_models(&[("ModelA", &["ninitux-ai"]), ("ModelB", &["ninitux-ai"])]);
    assert_eq!(
        select_router_model(
            &running_models(&[("ModelA", "ready"), ("ModelB", "ready")]),
            Some(Ok(&duplicate_alias)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Unknown
    );

    // Failed /v1/models lookup fails closed unless the single ready model literally equals the alias.
    assert_eq!(
        select_router_model(
            &running_models(&[("ModelA", "ready")]),
            Some(Err(FetchError::Transport)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Unknown
    );
    assert_eq!(
        select_router_model(
            &running_models(&[("ninitux-ai", "ready")]),
            Some(Err(FetchError::Transport)),
            Some("ninitux-ai"),
            &empty,
            &empty,
        ),
        RouterSelection::Selected("ninitux-ai".to_owned())
    );
}

#[tokio::test]
async fn router_env_config_rejects_conflicts_and_dangling_alias() {
    let cases = [
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            active_urls: Some("http://127.0.0.1:18090".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            pinned_model: Some("legacy-model".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            active_urls: Some("http://127.0.0.1:18090".to_owned()),
            model_alias: Some("ninitux-ai".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            model_alias: Some("bad alias with spaces".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            allowed_models: Some("../escape".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            excluded_models: Some("bad?query".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            swap_policy: Some("always".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            swap_cooldown_secs: Some("99999".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            router_url: Some("http://127.0.0.1:18080".to_owned()),
            swap_timeout_secs: Some("5".to_owned()),
            ..EnvConfig::default()
        },
        EnvConfig {
            active_urls: Some("http://127.0.0.1:18090".to_owned()),
            swap_policy: Some("on_demand".to_owned()),
            ..EnvConfig::default()
        },
    ];
    for cfg in cases {
        let p100 = P100::from_config(cfg);
        assert_eq!(p100.capacity().await.state, CapacityState::Offline);
        assert!(p100.models().await.is_err());
    }
}
