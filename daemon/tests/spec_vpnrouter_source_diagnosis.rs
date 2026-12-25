//! Independent HTTP contract tests for
//! `POST /api/v1/assistant/vpnrouter/source-diagnosis`.
//!
//! Derived only from `docs/specs/vpnrouter-source-diagnosis.md` and the public
//! NINA/VPNRouter transport contract. The tests drive the public daemon router
//! over HTTP and never inspect the handler implementation.
//!
//! Each test runs in a child copy of this test binary so gateway configuration
//! is process-local. The child removes every inherited `VPNCTLD_*` setting
//! before the router is built, so ambient deployment configuration cannot
//! change the contract under test.
//!
//! CI also provisions a root-owned synthetic catalog for the registered-build test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::Response;
use axum::routing::post;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

const PATH: &str = "/api/v1/assistant/vpnrouter/source-diagnosis";

const IDENTITY: &str = "x-vpnctl-identity";

const CHILD_ENV: &str = "VPNCTL_SOURCE_DIAGNOSIS_SPEC_CHILD";
const SENTINEL_ENV: &str = "VPNCTL_SOURCE_DIAGNOSIS_SPEC_SENTINEL";
const GATEWAY_URL_ENV: &str = "VPNCTLD_VPNROUTER_GATEWAY_URL";
const GATEWAY_MODEL_ENV: &str = "VPNCTLD_VPNROUTER_GATEWAY_MODEL";
const GATEWAY_KEY_ENV: &str = "VPNCTLD_VPNROUTER_GATEWAY_KEY_FILE";
const MODEL: &str = "synthetic-source-diagnosis-model";
const GATEWAY_KEY: &str = "synthetic-source-diagnosis-gateway-key";

const COMMIT_A: &str = "0123456789abcdef0123456789abcdef01234567";

async fn isolate_with_catalog(
    test: &'static str,
    gateway: Gateway,
    catalog: Option<&std::ffi::OsStr>,
) -> Option<ParentRun> {
    if std::env::var_os(CHILD_ENV).is_some() {
        if let Some(path) = std::env::var_os(SENTINEL_ENV) {
            std::fs::write(path, b"ran").expect("write child sentinel");
        }
        return None;
    }

    let sentinel_directory = tempfile::tempdir().expect("sentinel directory");
    let sentinel = sentinel_directory.path().join("ran");
    let mut command = Command::new(std::env::current_exe().expect("current test binary"));
    command.args(["--include-ignored", "--exact", test, "--nocapture"]);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("VPNCTLD_") {
            command.env_remove(key);
        }
    }
    if let Some(catalog) = catalog {
        command.env("VPNCTLD_VPNROUTER_SOURCE_CATALOG", catalog);
    }
    command.env(CHILD_ENV, "1");
    command.env(SENTINEL_ENV, &sentinel);

    let mut key_directory = None;
    let upstream = match gateway {
        Gateway::Missing => None,
        Gateway::Fixture(responses) => {
            let upstream = Upstream::start(responses).await;
            command.env(
                GATEWAY_URL_ENV,
                format!("{}/synthetic/chat/completions", upstream.base_url),
            );
            write_key(&mut command, &mut key_directory);
            Some(upstream)
        }
    };

    let status = tokio::task::spawn_blocking(move || {
        let _key_directory = key_directory;
        command.status()
    })
    .await
    .expect("join isolated contract test")
    .expect("run isolated contract test");
    assert!(status.success(), "isolated contract test {test} failed");
    assert!(
        sentinel.exists(),
        "isolated contract test {test} did not run"
    );
    Some(ParentRun { upstream })
}

fn write_key(command: &mut Command, directory: &mut Option<TempDir>) {
    let dir = tempfile::tempdir().expect("gateway key directory");
    let path = dir.path().join("gateway.key");
    std::fs::write(&path, GATEWAY_KEY).expect("write gateway key");
    command.env(GATEWAY_MODEL_ENV, MODEL);
    command.env(GATEWAY_KEY_ENV, path);
    *directory = Some(dir);
}

enum Gateway {
    Missing,
    Fixture(Vec<(StatusCode, Value)>),
}

struct ParentRun {
    upstream: Option<Upstream>,
}

struct Upstream {
    base_url: String,
    requests: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Upstream {
    async fn start(responses: Vec<(StatusCode, Value)>) -> Self {
        assert!(!responses.is_empty());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let index = Arc::new(AtomicUsize::new(0));
        let app = Router::new().route(
            "/synthetic/chat/completions",
            post({
                let requests = Arc::clone(&requests);
                let responses = responses.clone();
                let index = Arc::clone(&index);
                move |headers: HeaderMap, Json(payload): Json<Value>| {
                    let requests = Arc::clone(&requests);
                    let responses = responses.clone();
                    let index = Arc::clone(&index);
                    async move {
                        let position = index.fetch_add(1, Ordering::SeqCst);
                        let (status, body) = responses[position.min(responses.len() - 1)].clone();
                        requests.lock().unwrap().push((headers, payload));
                        (status, Json(body))
                    }
                }
            }),
        );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            base_url,
            requests,
            server,
        }
    }

    fn requests(&self) -> Vec<(HeaderMap, Value)> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.server.abort();
    }
}

struct Fixture {
    app: Router,
    inventory: SqliteInventory,
    writer: tokio::task::JoinHandle<()>,
    _directory: TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let inventory = SqliteInventory::open(&directory.path().join("inventory.db"))
            .await
            .unwrap();
        let registry = Arc::new(vpnctl_kernels::build_registry().unwrap());
        let (state, writer) = vpnctld::make_app_state_for_tests(inventory.clone(), registry);
        Self {
            app: vpnctld::router(state),
            inventory,
            writer,
            _directory: directory,
        }
    }

    async fn user(&self, number: u32, disabled: bool) -> User {
        let user = User {
            id: UserId(format!("source-spec-{number}")),
            uuid: format!("00000000-0000-4000-8000-{number:012}"),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some(format!("synthetic-source-subscription-{number}")),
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

fn credentials(user: &User) -> [(&'static str, &str); 2] {
    [
        ("subscription", user.sub_token.as_deref().unwrap()),
        ("device", user.vpn_router_device_id.as_deref().unwrap()),
    ]
}

fn request_at(path: &str, identity: &str, credential: &str, body: String) -> Request<Body> {
    Request::post(path)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {credential}"))
        .header(IDENTITY, identity)
        .body(Body::from(body))
        .unwrap()
}

fn request(identity: &str, credential: &str, body: String) -> Request<Body> {
    request_at(PATH, identity, credential, body)
}

async fn send(fixture: &Fixture, request: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let response = fixture.send(request).await;
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}

fn assert_no_store(headers: &HeaderMap) {
    let value = headers.get(CACHE_CONTROL).expect("Cache-Control header");
    assert!(
        value
            .to_str()
            .unwrap()
            .split(',')
            .any(|part| part.trim() == "no-store"),
        "Cache-Control: {value:?}"
    );
}

fn assert_json(text: &str, expected: &Value) {
    assert_eq!(
        &serde_json::from_str::<Value>(text).unwrap(),
        expected,
        "body: {text}"
    );
}

fn valid_body() -> Value {
    json!({
        "schema": 1,
        "locale": "ru",
        "version": "2.51.0-r2",
        "commit": COMMIT_A,
        "platform": "windows",
        "arch": "x64",
        "crash": {
            "fatal": true,
            "fault": "io",
            "area": "settings",
            "signal": "none"
        }
    })
}

fn source_reply() -> Value {
    json!({
        "operation": "source_diagnosis",
        "hypothesis": "The settings screen failed while reading the connection configuration.",
        "basis": "The classified evidence points at the settings area with an I/O fault.",
        "confidence": "low",
        "check": "review_settings",
        "citations": [{
            "path": "VPNRouter.Core/Services/Settings.cs",
            "first": 15,
            "last": 15
        }]
    })
}

fn completion(content: &Value) -> Value {
    json!({"choices": [{"message": {"content": content.to_string()}}]})
}

fn completion_response(content: &Value) -> (StatusCode, Value) {
    (StatusCode::OK, completion(content))
}

#[tokio::test]
#[ignore = "CI provisions a root-owned catalog under /run"]
async fn registered_build_uses_trusted_catalog_from_env() {
    let catalog = std::env::var_os("VPNCTL_TEST_TRUSTED_SOURCE_CATALOG")
        .expect("set the provisioned test catalog path");
    let model = source_reply();
    if let Some(run) = isolate_with_catalog(
        "registered_build_uses_trusted_catalog_from_env",
        Gateway::Fixture(vec![completion_response(&model)]),
        Some(&catalog),
    )
    .await
    {
        let requests = run.upstream.unwrap().requests();
        assert_eq!(requests.len(), 1);
        let prompt: Value =
            serde_json::from_str(requests[0].1["messages"][1]["content"].as_str().unwrap())
                .unwrap();
        assert_eq!(
            prompt["sources"],
            json!([{
                "path": "VPNRouter.Core/Services/Settings.cs",
                "first": 15, "last": 15, "text": "return ReadSettings();"
            }])
        );
        return;
    }
    let fixture = Fixture::new().await;
    let user = fixture.user(0x701, false).await;
    let [(kind, credential), _] = credentials(&user);
    let (status, headers, text) = send(
        &fixture,
        request(kind, credential, valid_body().to_string()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_no_store(&headers);
    let mut expected = model;
    expected["citations"][0]["commit"] = json!(COMMIT_A);
    assert_json(&text, &json!({"schema": 1, "result": expected}));
}
