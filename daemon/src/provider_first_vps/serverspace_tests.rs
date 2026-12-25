#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::os::unix::fs::symlink;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::response::Response as FixtureResponse;
use tokio::net::TcpListener;

use super::*;

const TOKEN: &str = "fixture-only-project-key";

const PROJECT: &str = r#"{"project":{"id":17,"state":"Active","currency":"EUR","balance":25.500}}"#;
const LOCATIONS: &str = r#"{"locations":[
    {"id":"am2","allow_creating_servers":true,"allow_public_network":true,
     "cpu_quantity_options":[1,2],"ram_size_options":[1024,2048],"system_volume_min":10240,
     "volume_max":102400,"bandwidth_min":10,"bandwidth_max":100},
    {"id":"us1","allow_creating_servers":true,"allow_public_network":false},
    {"id":"ru1","allow_creating_servers":false,"allow_public_network":true}
]}"#;
const IMAGES: &str = r#"{"images":[
    {"id":"Debian-12-X64","location_id":"am2","type":"Debian","architecture":"X64","os_version":"12.0","allow_ssh_keys":true},
    {"id":"Debian-11-X64","location_id":"am2","type":"Debian","architecture":"X64","os_version":"11","allow_ssh_keys":true},
    {"id":"Debian-13-X64","location_id":"am2","type":"Debian","architecture":"X64","os_version":"13","allow_ssh_keys":false},
    {"id":"Debian-12-X32","location_id":"am2","type":"Debian","architecture":"X32","os_version":"12","allow_ssh_keys":true},
    {"id":"other-region","location_id":"us1","type":"Debian","architecture":"X64","os_version":"12","allow_ssh_keys":true},
    {"id":"Ubuntu-24.04-X64","location_id":"am2","type":"Ubuntu","architecture":"X64","os_version":"24.04","allow_ssh_keys":true}
]}"#;

struct Step {
    method: Method,
    path: &'static str,
    request: Option<Value>,
    status: StatusCode,
    body: String,
    response_header: Option<(&'static str, &'static str)>,
}

impl Step {
    fn get(path: &'static str, body: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            path,
            request: None,
            status: StatusCode::OK,
            body: body.into(),
            response_header: None,
        }
    }

    fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    fn with_header(mut self, name: &'static str, value: &'static str) -> Self {
        self.response_header = Some((name, value));
        self
    }

    fn delete(path: &'static str, status: StatusCode, body: impl Into<String>) -> Self {
        Self {
            method: Method::DELETE,
            ..Self::get(path, body).with_status(status)
        }
    }

    fn post(
        path: &'static str,
        request: Value,
        status: StatusCode,
        body: impl Into<String>,
    ) -> Self {
        Self {
            method: Method::POST,
            path,
            request: Some(request),
            status,
            body: body.into(),
            response_header: None,
        }
    }
}

struct Fixture {
    base: Url,
    script: Arc<Mutex<VecDeque<Step>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn start(steps: impl IntoIterator<Item = Step>) -> Self {
        async fn reply(
            State(steps): State<Arc<Mutex<VecDeque<Step>>>>,
            request: Request,
        ) -> FixtureResponse {
            let step = steps.lock().unwrap().pop_front().unwrap();
            assert_eq!(request.method(), &step.method);
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), step.path);
            assert_eq!(request.headers()["x-api-key"], TOKEN);
            if let Some(expected) = step.request {
                assert_eq!(request.headers()[CONTENT_TYPE], "application/json");
                let request = to_bytes(request.into_body(), 4096).await.unwrap();
                assert_eq!(serde_json::from_slice::<Value>(&request).unwrap(), expected);
            } else {
                assert!(
                    to_bytes(request.into_body(), 4096)
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
            let mut response = FixtureResponse::builder().status(step.status);
            if let Some((name, value)) = step.response_header {
                response = response.header(name, value);
            }
            response.body(Body::from(step.body)).unwrap()
        }

        let script = Arc::new(Mutex::new(steps.into_iter().collect()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!(
            "http://{}/api/v1/",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let app = Router::new()
            .fallback(reply)
            .with_state(Arc::clone(&script));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base,
            script,
            server,
        }
    }

    async fn api(&self) -> Api {
        Api::fixture(self.base.clone(), TOKEN, 17).await.unwrap()
    }

    fn done(&self) {
        assert!(self.script.lock().unwrap().is_empty());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn profile() -> Profile {
    Profile {
        location_id: "am2".into(),
        image_id: "Debian-12-X64".into(),
        cpu: 1,
        ram_mb: 1024,
        boot_mb: 10240,
        bandwidth_mbps: 10,
    }
}

fn catalog() -> [Step; 2] {
    [
        Step::get("/api/v1/locations", LOCATIONS),
        Step::get("/api/v1/images?location_id=am2", IMAGES),
    ]
}

fn create_request() -> Value {
    json!({
        "location_id": "am2",
        "image_id": "Debian-12-X64",
        "cpu": 1,
        "ram_mb": 1024,
        "volumes": [{"name": "boot", "size_mb": 10240}],
        "networks": [{"bandwidth_mbps": 10}],
        "name": "vpnctl-attempt-123",
        "ssh_key_ids": [4],
        "applications": [],
        "tags": [],
        "backup": null
    })
}

#[tokio::test]
async fn mismatch_stops_at_project_read() {
    let fixture = Fixture::start([Step::get("/api/v1/project", PROJECT)]).await;
    let result = Api::fixture(fixture.base.clone(), TOKEN, 18).await;
    assert!(matches!(result, Err(Error::ProjectMismatch)));
    fixture.done();
}

#[tokio::test]
async fn create_redirect_is_ambiguous_and_never_followed() {
    let redirect = Step::post(
        "/api/v1/servers",
        create_request(),
        StatusCode::TEMPORARY_REDIRECT,
        "",
    )
    .with_header("location", "/api/v1/unexpected-retry");
    let fixture = Fixture::start(
        [
            Step::get("/api/v1/project", PROJECT),
            Step::get("/api/v1/project", PROJECT),
        ]
        .into_iter()
        .chain(catalog())
        .chain([
            redirect,
            Step::post(
                "/api/v1/unexpected-retry",
                create_request(),
                StatusCode::CREATED,
                r#"{"task_id":"unexpected"}"#,
            ),
        ]),
    )
    .await;
    assert_eq!(
        fixture
            .api()
            .await
            .create(&profile(), "vpnctl-attempt-123", 4)
            .await,
        Err(CreateError::Ambiguous)
    );
    assert_eq!(fixture.script.lock().unwrap().len(), 1);
}

#[test]
fn token_reader_requires_an_absolute_owned_private_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider-token");
    std::fs::write(&path, TOKEN).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_token(&path).unwrap().as_str(), TOKEN);

    let link = dir.path().join("provider-token-link");
    symlink(&path, &link).unwrap();
    for invalid in [link.as_path(), Path::new("provider-token"), dir.path()] {
        assert!(matches!(read_token(invalid), Err(Error::CredentialFile)));
    }

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(read_token(&path), Err(Error::CredentialFile)));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, "x".repeat(MAX_TOKEN_BYTES + 1)).unwrap();
    assert!(matches!(read_token(&path), Err(Error::InvalidCredential)));
}
