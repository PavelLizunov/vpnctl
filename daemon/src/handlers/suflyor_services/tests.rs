#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::Request as HttpRequest;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tower::ServiceExt;
use vpnctl_core::User;
use vpnctl_inventory::SqliteInventory;

use super::*;

const PREFIX: &str = "/api/v1/suflyor/subscription";
const ACCOUNT: &str = "synthetic-subscriber";
const SUBSCRIPTION: &str = "synthetic-vpn-identity";
const DEVICE: &str = "99999999999999999999999999999999";
const PROVIDER_KEY: &str = "synthetic-provider-only";

struct Record {
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Default)]
struct PendingAnswer {
    received: Notify,
    release: Notify,
}

#[derive(Clone)]
struct FakeUpstream {
    calls: Arc<Mutex<Vec<Record>>>,
    pending: Arc<PendingAnswer>,
}

struct Fixture {
    state: AppState,
    app: Router,
    calls: Arc<Mutex<Vec<Record>>>,
    pending: Arc<PendingAnswer>,
    jobs: [JoinHandle<()>; 2],
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_alternate_answer(false).await
    }

    async fn with_alternate_answer(alternate: bool) -> Self {
        Self::with_answers(alternate, false).await
    }

    async fn with_answers(alternate: bool, active_boosty: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
            .await
            .unwrap();
        for account in [ACCOUNT, "another-subscriber"] {
            let allowed = account == ACCOUNT;
            inv.add_user(&User {
                id: UserId(account.to_owned()),
                uuid: vpnctl_crypto::gen_uuid(),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: Some(
                    if allowed {
                        SUBSCRIPTION
                    } else {
                        "synthetic-other-identity"
                    }
                    .to_owned(),
                ),
                vpn_router_device_id: allowed.then(|| DEVICE.to_owned()),
                disabled: false,
            })
            .await
            .unwrap();
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let pending = Arc::new(PendingAnswer::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fake = Router::new().fallback(provider).with_state(FakeUpstream {
            calls: Arc::clone(&calls),
            pending: Arc::clone(&pending),
        });
        let provider_job = tokio::spawn(async move { axum::serve(listener, fake).await.unwrap() });
        let registry = Arc::new(crate::app::build_registry().unwrap());
        let (mut state, writer_job) = crate::app::make_app_state_for_tests(inv, registry);
        let mut services = Services::default();
        let mut aliases = vec![
            (Operation::Answers, "sample-answer", "/chat/completions"),
            (Operation::Stt, "sample-stt", "/audio/transcriptions"),
            (Operation::Tts, "sample-tts", "/audio/speech"),
        ];
        if alternate {
            aliases.push((Operation::Answers, "alternate-answer", "/chat/completions"));
        }
        for (operation, id, suffix) in aliases {
            let mut item = setting(operation, id, format!("http://{address}/v1{suffix}"));
            if operation == Operation::Answers && active_boosty {
                item.active_boosty = true;
                item.accounts.clear();
            }
            if id == "alternate-answer" {
                item.model = "synthetic-second-model".into();
            }
            let upstream = Upstream::build(&item, PROVIDER_KEY, true).unwrap();
            services.aliases.push(Alias {
                operation,
                id: item.id,
                name: item.name,
                processor: item.processor,
                active_boosty: item.active_boosty,
                accounts: item.accounts.into_iter().collect(),
                upstream,
            });
        }
        state.suflyor_services = Arc::new(services);
        let app = crate::app::router(state.clone());
        Self {
            state,
            app,
            calls,
            pending,
            jobs: [provider_job, writer_job],
            _dir: dir,
        }
    }

    async fn request(
        &self,
        path: &str,
        bearer: &str,
        kind: Option<&str>,
        media: &str,
        body: impl Into<Body>,
    ) -> Response {
        call(&self.app, path, bearer, kind, media, body).await
    }

    async fn connect(&self, operation: &str, id: &str, kind: &str, identity: &str) -> String {
        let response = self
            .request(
                "connect",
                identity,
                Some(kind),
                JSON,
                json!({"version": 1, "operation": operation, "id": id}).to_string(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let response = json_body(response).await;
        assert_eq!(response["version"], 1);
        assert_eq!(response["operation"], operation);
        assert_eq!(response["id"], id);
        let fields = response.as_object().unwrap();
        match operation {
            "answers" => {
                assert_eq!(fields.len(), 5);
                assert!(!fields.contains_key("processor"));
            }
            "stt" => {
                assert_eq!(fields.len(), 6);
                assert_eq!(response["processor"], "Synthetic transcription processor");
            }
            "tts" => {
                assert_eq!(fields.len(), 6);
                assert_eq!(response["processor"], "Synthetic synthesis processor");
            }
            _ => panic!("unexpected fixture operation"),
        }
        assert!(
            (1..=90)
                .contains(&(response["expires_at"].as_u64().unwrap() - unix_now().ok().unwrap()))
        );
        let token = response["access_token"].as_str().unwrap();
        assert!(valid_scope_token(token));
        assert!(!token.contains(identity));
        token.to_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for job in &self.jobs {
            job.abort();
        }
    }
}

fn setting(operation: Operation, id: &str, endpoint: String) -> Setting {
    Setting {
        operation,
        id: id.to_owned(),
        name: "Synthetic service".into(),
        processor: match operation {
            Operation::Answers => None,
            Operation::Stt => Some("Synthetic transcription processor".into()),
            Operation::Tts => Some("Synthetic synthesis processor".into()),
        },
        endpoint,
        model: "synthetic-provider-model".into(),
        key_file: Default::default(),
        voice: (operation == Operation::Tts).then(|| "synthetic-voice".into()),
        active_boosty: false,
        accounts: vec![ACCOUNT.into()],
    }
}

#[test]
fn boosty_flash_answers_use_the_verified_no_thinking_endpoint() {
    use super::super::nina_assistant::OPENCODE_GO;

    for (id, model) in [("deepseek", "deepseek-v4.1-flash"), ("hy", "hy4-flash")] {
        let mut item = setting(Operation::Answers, id, OPENCODE_GO.into());
        item.active_boosty = true;
        item.accounts.clear();
        item.model = model.into();
        let upstream = Upstream::build(&item, PROVIDER_KEY, false).unwrap();
        let request = upstream
            .answer_request("synthetic question", AnswerThinking::Disabled)
            .unwrap()
            .build()
            .unwrap();
        let next = upstream
            .answer_request("second question", AnswerThinking::Default)
            .unwrap()
            .build()
            .unwrap();
        let second_off = upstream
            .answer_request("third question", AnswerThinking::Disabled)
            .unwrap()
            .build()
            .unwrap();
        let legacy =
            serde_json::from_slice::<Value>(next.body().unwrap().as_bytes().unwrap()).unwrap();
        assert_eq!(
            legacy,
            json!({"model":model,"messages":[{"role":"user","content":"second question"}],
                "stream":false,"max_tokens":4096})
        );
        assert!(!next.headers().contains_key(header::USER_AGENT));
        assert!(!next.headers().contains_key("x-opencode-session"));
        assert_eq!(request.url().as_str(), OPENCODE_GO);
        assert_eq!(
            request.headers()[header::USER_AGENT],
            "Suflyor-Subscription/1.0"
        );
        assert_ne!(
            request.headers()["x-opencode-session"],
            second_off.headers()["x-opencode-session"]
        );
        assert_eq!(
            serde_json::from_slice::<Value>(request.body().unwrap().as_bytes().unwrap()).unwrap(),
            json!({"model": model, "messages": [{"role": "user", "content": "synthetic question"}],
                "stream": false, "max_tokens": 4096, "thinking": {"type": "disabled"}})
        );

        let response = |model, tokens, message| {
            json!({"model": model, "usage": {"completion_tokens_details": {"reasoning_tokens": tokens}},
                "choices": [{"message": message}]}).to_string()
        };
        let answer = json!({"content":"synthetic answer", "reasoning_content":null});
        let body = response(model, Some(0), answer.clone());
        assert_eq!(
            upstream
                .decode_answer(body.as_bytes(), AnswerThinking::Disabled)
                .unwrap()
                .bytes(),
            b"synthetic answer"
        );
        let default_body = response(model, Some(1), answer.clone());
        assert!(
            upstream
                .decode_answer(default_body.as_bytes(), AnswerThinking::Default)
                .is_ok()
        );
        let object_body: Value = serde_json::from_str(&body).unwrap();
        for (path, positional) in [
            ("/usage/completion_tokens_details", json!([0])),
            (
                "/choices/0/message",
                json!(["synthetic answer", null, null, null, null]),
            ),
        ] {
            let mut malformed = object_body.clone();
            *malformed.pointer_mut(path).unwrap() = positional;
            assert!(
                upstream
                    .decode_answer(malformed.to_string().as_bytes(), AnswerThinking::Disabled)
                    .is_err(),
                "{path}"
            );
        }
        for details in [Value::Null, json!([])] {
            let body = response(
                model,
                Some(0),
                json!({"content":"synthetic answer", "reasoning_details":details}),
            );
            assert!(
                upstream
                    .decode_answer(body.as_bytes(), AnswerThinking::Disabled)
                    .is_ok()
            );
        }
        for body in [
            response(model, Some(1), answer.clone()),
            response(model, None, answer.clone()),
            response("wrong-model", Some(0), answer),
            response(
                model,
                Some(0),
                json!({"content":"synthetic answer", "reasoning_content":"ignored off setting"}),
            ),
            response(
                model,
                Some(0),
                json!({"content":"synthetic answer", "reasoning":"ignored off setting"}),
            ),
            response(
                model,
                Some(0),
                json!({"content":"synthetic answer", "reasoning_text":"ignored off setting"}),
            ),
            response(
                model,
                Some(0),
                json!({"content":"synthetic answer", "reasoning_details":[{"type":"reasoning.text", "text":"ignored off setting"}]}),
            ),
            response(
                model,
                Some(0),
                json!({"content":"synthetic answer", "reasoning_details":{}}),
            ),
            body.replacen(
                "\"reasoning_content\":null",
                "\"reasoning_details\":[],\"reasoning_details\":null",
                1,
            ),
            body.replacen("\"model\":", "\"model\":\"wrong-model\",\"model\":", 1),
            body.replacen(
                "\"reasoning_tokens\":0",
                "\"reasoning_tokens\":1,\"reasoning_tokens\":0",
                1,
            ),
            body.replacen(
                "\"reasoning_content\":null",
                "\"reasoning_content\":\"ignored off setting\",\"reasoning_content\":null",
                1,
            ),
        ] {
            assert!(
                upstream
                    .decode_answer(body.as_bytes(), AnswerThinking::Disabled)
                    .is_err()
            );
        }

        item.active_boosty = false;
        item.accounts.push(ACCOUNT.into());
        let account_only = Upstream::build(&item, PROVIDER_KEY, false).unwrap();
        assert!(matches!(
            account_only.answer_request("synthetic question", AnswerThinking::Disabled),
            Err(P100Error::Unavailable)
        ));
        assert!(
            account_only
                .answer_request("synthetic question", AnswerThinking::Default)
                .is_ok()
        );
        item.active_boosty = true;
        item.accounts.clear();
        item.endpoint = "https://other-provider.invalid/v1/chat/completions".into();
        let external = Upstream::build(&item, PROVIDER_KEY, false).unwrap();
        assert!(
            external
                .answer_request("synthetic question", AnswerThinking::Disabled)
                .is_err()
        );
        assert!(
            external
                .answer_request("synthetic question", AnswerThinking::Default)
                .is_ok()
        );
        item.endpoint = OPENCODE_GO.into();
        item.model = "different-model".into();
        let unknown = Upstream::build(&item, PROVIDER_KEY, false).unwrap();
        assert!(
            unknown
                .answer_request("synthetic question", AnswerThinking::Disabled)
                .is_err()
        );
    }
}

#[tokio::test]
async fn answer_wire_disables_thinking_only_when_requested() {
    for (body, expected) in [
        (
            r#"{"version":1,"prompt":"synthetic question"}"#,
            AnswerThinking::Default,
        ),
        (
            r#"{"version":1,"prompt":"synthetic question","thinking":"disabled"}"#,
            AnswerThinking::Disabled,
        ),
    ] {
        let request = HttpRequest::builder()
            .header(header::CONTENT_TYPE, JSON)
            .body(Body::from(body))
            .unwrap();
        assert!(matches!(read_input(Operation::Answers, request).await,
                Ok(Input::Answer(prompt, thinking, None)) if prompt == "synthetic question" && thinking == expected));
    }
    let fixture = Fixture::new().await;
    let grant = fixture
        .connect("answers", "sample-answer", "subscription", SUBSCRIPTION)
        .await;
    for thinking in ["disabled", "enabled"] {
        let body = json!({"version":1,"prompt":"synthetic question","thinking":thinking});
        let response = fixture
            .request("answers", &grant, None, JSON, body.to_string())
            .await;
        assert_eq!(
            response.status(),
            if thinking == "disabled" {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_REQUEST
            }
        );
    }
    assert!(fixture.calls.lock().unwrap().is_empty());
}

async fn provider(State(fake): State<FakeUpstream>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 2 * 1024 * 1024).await.unwrap().to_vec();
    let path = parts.uri.path().to_owned();
    let result = match path.as_str() {
        "/v1/chat/completions" => {
            let body: Value = serde_json::from_slice(&body).unwrap();
            match body["messages"][0]["content"].as_str().unwrap() {
                "synthetic redirect" => (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, "/redirect-destination")],
                    PROVIDER_KEY,
                )
                    .into_response(),
                "synthetic provider error" => {
                    (StatusCode::BAD_REQUEST, PROVIDER_KEY).into_response()
                }
                "synthetic provider echo" => {
                    Json(json!({"choices": [{"message": {"content": PROVIDER_KEY}}]}))
                        .into_response()
                }
                "synthetic too large" => {
                    Json(json!({"choices": [{"message": {"content": "A".repeat(300_000)}}]}))
                        .into_response()
                }
                "synthetic pause" => {
                    fake.pending.received.notify_one();
                    fake.pending.release.notified().await;
                    Json(json!({"choices": [{"message": {"content": "synthetic held answer"}}]}))
                        .into_response()
                }
                _ => Json(json!({"choices": [{"message": {"content": "synthetic answer"}}]}))
                    .into_response(),
            }
        }
        "/v1/audio/transcriptions" => Json(json!({"text": "synthetic transcript"})).into_response(),
        "/v1/audio/speech" => ([(header::CONTENT_TYPE, WAV)], wave(24_000)).into_response(),
        _ => (StatusCode::BAD_REQUEST, PROVIDER_KEY).into_response(),
    };
    fake.calls.lock().unwrap().push(Record {
        path,
        headers: parts.headers,
        body,
    });
    result
}

fn wave(rate: u32) -> Vec<u8> {
    [upstream::wav_header(rate, 4).as_slice(), &[5, 0, 6, 0]].concat()
}

async fn call(
    app: &Router,
    path: &str,
    bearer: &str,
    kind: Option<&str>,
    media: &str,
    body: impl Into<Body>,
) -> Response {
    let mut builder = HttpRequest::builder()
        .method("POST")
        .uri(format!("{PREFIX}/{path}"))
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, media)
        .header("x-client-secret", "never-forward");
    if let Some(kind) = kind {
        builder = builder.header("x-vpnctl-identity", kind);
    }
    app.clone()
        .oneshot(builder.body(body.into()).unwrap())
        .await
        .unwrap()
}

async fn json_body(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 256 * 1024).await.unwrap()).unwrap()
}

#[tokio::test]
async fn configured_catalogue_and_all_data_routes_match_the_wire_without_p100() {
    let fixture = Fixture::new().await;
    let response = fixture
        .request(
            "capabilities",
            SUBSCRIPTION,
            Some("subscription"),
            JSON,
            "{}",
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        json_body(response).await,
        json!({"version": 1,
        "answers": [{"id": "sample-answer", "name": "Synthetic service"}],
        "stt": [{"id": "sample-stt", "name": "Synthetic service", "processor": "Synthetic transcription processor"}],
        "tts": [{"id": "sample-tts", "name": "Synthetic service", "processor": "Synthetic synthesis processor"}]})
    );
    let denied = fixture
        .request(
            "capabilities",
            "synthetic-other-identity",
            Some("subscription"),
            JSON,
            "{}",
        )
        .await;
    assert_eq!(
        json_body(denied).await,
        json!({"version": 1, "answers": [], "stt": [], "tts": []})
    );
    let default_off = {
        let mut state = fixture.state.clone();
        state.suflyor_services = Arc::default();
        crate::app::router(state)
    };
    let connect = r#"{"version":1,"operation":"stt","id":"sample-stt"}"#;
    let response = call(
        &default_off,
        "connect",
        SUBSCRIPTION,
        Some("subscription"),
        JSON,
        connect,
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = fixture
        .request(
            "connect",
            "synthetic-other-identity",
            Some("subscription"),
            JSON,
            connect,
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let answer = fixture
        .connect("answers", "sample-answer", "subscription", SUBSCRIPTION)
        .await;
    let result = fixture
        .request(
            "answers",
            &answer,
            None,
            JSON,
            r#"{"version":1,"prompt":"synthetic question"}"#,
        )
        .await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(result.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        json_body(result).await,
        json!({"version": 1, "text": "synthetic answer"})
    );

    let stt = fixture.connect("stt", "sample-stt", "device", DEVICE).await;
    let result = fixture.request("stt", &stt, None, WAV, wave(16_000)).await;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(
        json_body(result).await,
        json!({"version": 1, "text": "synthetic transcript"})
    );

    let tts = fixture
        .connect("tts", "sample-tts", "subscription", SUBSCRIPTION)
        .await;
    let result = fixture
        .request(
            "tts",
            &tts,
            None,
            JSON,
            r#"{"version":1,"text":"synthetic words"}"#,
        )
        .await;
    assert_eq!(result.headers()[header::CONTENT_TYPE], WAV);
    assert_eq!(result.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        to_bytes(result.into_body(), 1024).await.unwrap().as_ref(),
        wave(24_000)
    );

    let calls = fixture.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    for record in &*calls {
        assert_eq!(
            record.headers[header::AUTHORIZATION],
            format!("Bearer {PROVIDER_KEY}")
        );
        assert!(!record.headers.contains_key("x-vpnctl-identity"));
        assert!(!record.headers.contains_key("x-client-secret"));
        for secret in [
            SUBSCRIPTION,
            DEVICE,
            answer.as_str(),
            stt.as_str(),
            tts.as_str(),
        ] {
            assert!(!contains_bytes(&record.body, secret.as_bytes()));
        }
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&calls[0].body).unwrap(),
        json!({"model": "synthetic-provider-model",
        "messages": [{"role": "user", "content": "synthetic question"}], "stream": false, "max_tokens": 4096})
    );
    assert!(
        calls[1].headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("multipart/form-data; boundary=")
    );
    assert!(contains_bytes(
        &calls[1].body,
        b"name=\"file\"; filename=\"audio.wav\""
    ));
    assert!(contains_bytes(&calls[1].body, &wave(16_000)));
    assert_eq!(
        serde_json::from_slice::<Value>(&calls[2].body).unwrap(),
        json!({"model": "synthetic-provider-model",
        "input": "synthetic words", "voice": "synthetic-voice", "response_format": "wav"})
    );
}

#[tokio::test]
async fn two_answer_aliases_share_a_provider_without_sharing_model_selection() {
    let fixture = Fixture::with_alternate_answer(true).await;
    let response = fixture
        .request(
            "capabilities",
            SUBSCRIPTION,
            Some("subscription"),
            JSON,
            "{}",
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await["answers"],
        json!([
            {"id": "sample-answer", "name": "Synthetic service"},
            {"id": "alternate-answer", "name": "Synthetic service"}
        ])
    );
    for id in ["alternate-answer", "sample-answer"] {
        let token = fixture
            .connect("answers", id, "subscription", SUBSCRIPTION)
            .await;
        let response = fixture
            .request(
                "answers",
                &token,
                None,
                JSON,
                r#"{"version":1,"prompt":"synthetic question"}"#,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let calls = fixture.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    for (call, expected_model) in calls
        .iter()
        .zip(["synthetic-second-model", "synthetic-provider-model"])
    {
        assert_eq!(call.path, "/v1/chat/completions");
        let body: Value = serde_json::from_slice(&call.body).unwrap();
        assert_eq!(body["model"], expected_model);
    }
}

#[tokio::test]
async fn wrong_scope_malformed_bodies_and_revoked_accounts_never_reach_the_provider() {
    let fixture = Fixture::new().await;
    let token = fixture
        .connect("answers", "sample-answer", "device", DEVICE)
        .await;
    let stt_token = fixture
        .connect("stt", "sample-stt", "subscription", SUBSCRIPTION)
        .await;
    let prompt = r#"{"version":1,"prompt":"synthetic request"}"#;
    let user = UserId(ACCOUNT.into());
    let inv = &fixture.state.inv;

    for (path, bearer, media, body, expected) in [
        (
            "answers",
            SUBSCRIPTION,
            JSON,
            prompt,
            StatusCode::UNAUTHORIZED,
        ),
        ("tts", token.as_str(), JSON, prompt, StatusCode::FORBIDDEN),
        (
            "answers",
            token.as_str(),
            JSON,
            r#"{"version":1,"prompt":"text","model":"override"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "answers",
            token.as_str(),
            JSON,
            r#"{"version":1,"prompt":"synthetic-vpn-identity"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            "stt",
            stt_token.as_str(),
            WAV,
            "not a WAV",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = fixture.request(path, bearer, None, media, body).await;
        assert_eq!(response.status(), expected);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    inv.set_user_disabled(&user, true).await.unwrap();
    let result = fixture.request("answers", &token, None, JSON, prompt).await;
    assert_eq!(result.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(result).await,
        json!({"error": "subscription_disabled"})
    );
    inv.set_user_disabled(&user, false).await.unwrap();
    inv.link_boosty_subscriber(&user, 123).await.unwrap();
    inv.observe_boosty_lapse(&user, Some(1)).await.unwrap();
    let result = fixture.request("answers", &token, None, JSON, prompt).await;
    assert_eq!(result.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(result).await,
        json!({"error": "subscription_lapsed"})
    );
    inv.observe_boosty_lapse(&user, None).await.unwrap();

    let key: [u8; 32] = Sha256::digest(stt_token.as_bytes()).into();
    fixture
        .state
        .suflyor_services
        .scopes
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .deadline = Instant::now();
    let result = fixture
        .request("stt", &stt_token, None, WAV, wave(16_000))
        .await;
    assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
    inv.regenerate_sub_token(&user).await.unwrap();
    let result = fixture.request("answers", &token, None, JSON, prompt).await;
    assert_eq!(result.status(), StatusCode::UNAUTHORIZED);
    assert!(fixture.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn upstream_errors_redirects_and_credential_echoes_are_not_forwarded() {
    let fixture = Fixture::new().await;
    let token = fixture
        .connect("answers", "sample-answer", "subscription", SUBSCRIPTION)
        .await;
    for prompt in [
        "synthetic redirect",
        "synthetic provider error",
        "synthetic provider echo",
        "synthetic too large",
    ] {
        let result = fixture
            .request(
                "answers",
                &token,
                None,
                JSON,
                json!({"version": 1, "prompt": prompt}).to_string(),
            )
            .await;
        assert_eq!(result.status(), StatusCode::BAD_GATEWAY);
        assert!(!result.headers().contains_key(header::LOCATION));
        assert_eq!(json_body(result).await, json!({"error": "upstream_error"}));
    }
    let calls = fixture.calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    assert!(calls.iter().all(|call| call.path == "/v1/chat/completions"));
}

#[tokio::test]
async fn disabled_account_cannot_receive_an_answer_already_in_flight() {
    let fixture = Fixture::new().await;
    let answer = fixture
        .connect("answers", "sample-answer", "subscription", SUBSCRIPTION)
        .await;
    let app = fixture.app.clone();
    let in_flight = tokio::spawn(async move {
        call(
            &app,
            "answers",
            &answer,
            None,
            JSON,
            r#"{"version":1,"prompt":"synthetic pause"}"#,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), fixture.pending.received.notified())
        .await
        .unwrap();
    fixture
        .state
        .inv
        .set_user_disabled(&UserId(ACCOUNT.into()), true)
        .await
        .unwrap();
    fixture.pending.release.notify_one();

    let response = in_flight.await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(response).await,
        json!({"error": "subscription_disabled"})
    );
    assert_eq!(fixture.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn exhausting_stt_connect_and_data_does_not_consume_answer_or_tts_quotas() {
    let fixture = Fixture::new().await;
    let mut transcript = fixture.connect("stt", "sample-stt", "device", DEVICE).await;
    for chunk in 0..60 {
        if chunk > 0 {
            transcript = fixture.connect("stt", "sample-stt", "device", DEVICE).await;
        }
        let result = fixture
            .request("stt", &transcript, None, WAV, wave(16_000))
            .await;
        assert_eq!(result.status(), StatusCode::OK, "chunk {chunk}");
    }
    for denied in [
        fixture
            .request("stt", &transcript, None, WAV, wave(16_000))
            .await,
        fixture
            .request(
                "connect",
                SUBSCRIPTION,
                Some("subscription"),
                JSON,
                r#"{"version":1,"operation":"stt","id":"sample-stt"}"#,
            )
            .await,
    ] {
        assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(denied.headers().contains_key(header::RETRY_AFTER));
    }

    for (operation, alias, body) in [
        (
            "answers",
            "sample-answer",
            r#"{"version":1,"prompt":"synthetic question"}"#,
        ),
        (
            "tts",
            "sample-tts",
            r#"{"version":1,"text":"synthetic text"}"#,
        ),
    ] {
        let access = fixture
            .connect(operation, alias, "subscription", SUBSCRIPTION)
            .await;
        let result = fixture.request(operation, &access, None, JSON, body).await;
        assert_eq!(result.status(), StatusCode::OK, "{operation}");
    }
    assert_eq!(fixture.calls.lock().unwrap().len(), 62);
}

#[tokio::test]
async fn supplemental_routes_preserve_the_p100_grant_and_legacy_route_guards() {
    let fixture = Fixture::with_alternate_answer(true).await;
    let mut state = fixture.state.clone();
    state.p100 = super::super::p100::P100::for_tests("http://127.0.0.1:1", "synthetic-p100-model");
    let app = crate::app::router(state);
    let catalogue = call(
        &app,
        "capabilities",
        SUBSCRIPTION,
        Some("subscription"),
        JSON,
        "{}",
    )
    .await;
    assert_eq!(catalogue.status(), StatusCode::OK);
    assert_eq!(
        json_body(catalogue).await["answers"],
        json!([
            {"id": "p100", "name": "P100"},
            {"id": "sample-answer", "name": "Synthetic service"},
            {"id": "alternate-answer", "name": "Synthetic service"}
        ])
    );
    let p100_only = call(
        &app,
        "capabilities",
        "synthetic-other-identity",
        Some("subscription"),
        JSON,
        "{}",
    )
    .await;
    assert_eq!(p100_only.status(), StatusCode::OK);
    assert_eq!(
        json_body(p100_only).await["answers"],
        json!([{"id": "p100", "name": "P100"}])
    );
    for path in ["status", "connect", "request"] {
        let request = HttpRequest::builder()
            .method("POST")
            .uri(format!("/api/v1/suflyor/p100/{path}"))
            .header(header::CONTENT_TYPE, JSON)
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let request = HttpRequest::builder()
        .uri("/api/v1/health")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
    assert!(fixture.calls.lock().unwrap().is_empty());
}

#[test]
fn configuration_is_explicit_atomic_and_https_only() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("fake.key");
    std::fs::write(&key, PROVIDER_KEY).unwrap();
    let valid = json!({"operation": "stt", "id": "synthetic-stt", "name": "Synthetic STT",
        "processor": "Synthetic processor", "endpoint": "https://upstream.example/v1/audio/transcriptions",
        "model": "synthetic-model", "key_file": key, "accounts": [ACCOUNT]});
    assert!(
        Services::parse(&json!([valid.clone()]).to_string())
            .unwrap()
            .is_configured()
    );
    assert!(!Services::parse("[]").unwrap().is_configured());
    for (field, value) in [
        ("processor", Value::Null),
        ("id", json!("p100")),
        ("accounts", json!([])),
        ("key_file", json!(dir.path().join("missing.key"))),
        ("operation", json!("typo")),
        (
            "endpoint",
            json!("http://127.0.0.1/v1/audio/transcriptions"),
        ),
        (
            "endpoint",
            json!("https://upstream.example/v1/audio/transcriptions?key=synthetic"),
        ),
        ("name", json!(PROVIDER_KEY)),
        ("unknown", json!(true)),
    ] {
        let mut invalid = valid.clone();
        invalid["id"] = json!("another-stt");
        invalid[field] = value;
        assert!(
            Services::parse(&json!([valid.clone(), invalid]).to_string()).is_none(),
            "{field}"
        );
    }
    assert!(Services::parse(&json!([valid.clone(), valid]).to_string()).is_none());
}

#[test]
fn paid_boosty_audience_is_opt_in_and_answers_only() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("synthetic-provider.key");
    std::fs::write(&key, PROVIDER_KEY).unwrap();
    let valid = json!({"operation": "answers", "id": "sample-answer", "name": "Synthetic model",
        "endpoint": "https://upstream.example/v1/chat/completions", "model": "synthetic-model",
        "key_file": key, "active_boosty": true});
    assert!(Services::parse(&json!([valid.clone()]).to_string()).is_some());
    let mut dual_audience = valid.clone();
    dual_audience["accounts"] = json!([ACCOUNT]);
    assert!(Services::parse(&json!([dual_audience]).to_string()).is_none());
    let mut no_audience = valid.clone();
    no_audience["active_boosty"] = json!(false);
    assert!(Services::parse(&json!([no_audience]).to_string()).is_none());
    let mut speech = valid;
    speech["operation"] = json!("stt");
    speech["processor"] = json!("Synthetic processor");
    speech["endpoint"] = json!("https://upstream.example/v1/audio/transcriptions");
    assert!(Services::parse(&json!([speech]).to_string()).is_none());
}

#[tokio::test]
async fn paid_bundle_for_two_models_revalidates_existing_grants() {
    let fixture = Fixture::with_answers(true, true).await;
    let inventory = &fixture.state.inv;
    let account = UserId(ACCOUNT.into());
    let settings = vpnctl_inventory::BoostySettings {
        enabled: true,
        blog_url: Some("synthetic-blog".into()),
        ..Default::default()
    };
    inventory.set_boosty_settings(&settings).await.unwrap();
    inventory
        .link_boosty_subscriber(&account, 42)
        .await
        .unwrap();
    let mut state = fixture.state.clone();
    state.p100 = super::super::p100::P100::for_tests("http://127.0.0.1:1", "synthetic-p100-model");
    let app = crate::app::router(state);
    let catalogue = |identity| {
        call(
            &app,
            "capabilities",
            identity,
            Some("subscription"),
            JSON,
            "{}",
        )
    };
    let p100_only = json!([{"id": "p100", "name": "P100"}]);
    assert_eq!(
        json_body(catalogue(SUBSCRIPTION).await).await["answers"],
        p100_only
    );

    let generation = inventory
        .boosty_bundle_generation_for(&settings)
        .await
        .unwrap()
        .unwrap();
    assert!(
        inventory
            .publish_boosty_bundle_report(
                generation,
                &json!({"observed_at": unix_now().ok().unwrap(), "suflyor_paid_subscribers": [42]})
                    .to_string(),
                &[]
            )
            .await
            .unwrap()
    );
    assert_eq!(
        json_body(catalogue(SUBSCRIPTION).await).await["answers"],
        json!([
            {"id": "p100", "name": "P100"},
            {"id": "sample-answer", "name": "Synthetic service"},
            {"id": "alternate-answer", "name": "Synthetic service"}
        ])
    );
    assert_eq!(
        json_body(catalogue("synthetic-other-identity").await).await["answers"],
        p100_only
    );
    let body = r#"{"version":1,"prompt":"synthetic question"}"#;
    let mut scoped = Vec::new();
    for id in ["sample-answer", "alternate-answer"] {
        let denied = fixture
            .request(
                "connect",
                "synthetic-other-identity",
                Some("subscription"),
                JSON,
                json!({"version": 1, "operation": "answers", "id": id}).to_string(),
            )
            .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(denied).await, json!({"error": "not_granted"}));
        let token = fixture
            .connect("answers", id, "subscription", SUBSCRIPTION)
            .await;
        assert_eq!(
            fixture
                .request("answers", &token, None, JSON, body)
                .await
                .status(),
            StatusCode::OK
        );
        scoped.push(token);
    }
    assert_ne!(scoped[0], scoped[1]);
    inventory.unlink_boosty_subscriber(&account).await.unwrap();
    for token in scoped {
        assert_eq!(
            fixture
                .request("answers", &token, None, JSON, body)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(fixture.calls.lock().unwrap().len(), 2);
}

#[test]
fn answer_max_tokens_and_finish_reason_are_forwarded_only_when_requested() {
    use super::super::nina_assistant::{DEEPSEEK_FLASH, OPENCODE_GO};
    let item = Setting {
        operation: Operation::Answers,
        id: "deepseek".into(),
        name: "DeepSeek Flash".into(),
        processor: None,
        endpoint: OPENCODE_GO.into(),
        model: DEEPSEEK_FLASH.into(),
        key_file: std::path::PathBuf::from("/dev/null"),
        voice: None,
        active_boosty: true,
        accounts: Vec::new(),
    };
    let upstream = Upstream::build(&item, PROVIDER_KEY, false).unwrap();
    let bounded = upstream
        .answer_request_with_limit("synthetic question", AnswerThinking::Disabled, Some(512))
        .unwrap()
        .build()
        .unwrap();
    let payload: Value =
        serde_json::from_slice(bounded.body().unwrap().as_bytes().unwrap()).unwrap();
    assert_eq!(payload["max_tokens"], 512);
    assert_eq!(payload["thinking"], json!({"type": "disabled"}));

    let body = json!({
        "model": DEEPSEEK_FLASH,
        "choices": [{
            "message": {"content": "partial answer"},
            "finish_reason": "length"
        }],
        "usage": {"completion_tokens_details": {"reasoning_tokens": 0}}
    })
    .to_string();
    let with_reason = upstream
        .decode_answer_with_reason(body.as_bytes(), AnswerThinking::Disabled, true)
        .unwrap();
    assert!(matches!(
        with_reason,
        upstream::Output::Text(ref text, Some(ref reason))
            if text == "partial answer" && reason == "length"
    ));
    let legacy = upstream
        .decode_answer_with_reason(body.as_bytes(), AnswerThinking::Disabled, false)
        .unwrap();
    assert!(matches!(
        legacy,
        upstream::Output::Text(ref text, None) if text == "partial answer"
    ));
}
