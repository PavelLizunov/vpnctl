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
use crate::provider_first_vps::order::{
    AccountIdentity, Observation, OrderApproval, OrderProvider, OrderQuote, OrderRequest,
    ProviderIds, ProviderKind, StepError,
};

const ATTEMPT: &str = "vpnctl-attempt-123";
const TOKEN: &str = "fixture-only-project-key";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA vpnctl";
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

fn price_request() -> Value {
    json!({
        "location_id": "am2",
        "image_id": "Debian-12-X64",
        "cpu": 1,
        "ram_mb": 1024,
        "volumes": [{"size_mb": 10240}],
        "networks": [{"bandwidth_mbps": 10}]
    })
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
async fn exact_project_and_eligible_catalog_back_a_read_only_quote() {
    let fixture = Fixture::start(
        [Step::get("/api/v1/project", PROJECT)]
            .into_iter()
            .chain(catalog())
            .chain([Step::get("/api/v1/project", PROJECT)])
            .chain(catalog())
            .chain([Step::post(
                "/api/v1/servers/price",
                price_request(),
                StatusCode::OK,
                r#"{"price":5.00000000000000000013}"#,
            )]),
    )
    .await;
    let api = fixture.api().await;
    let locations = api.locations().await.unwrap();
    assert_eq!(
        locations
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["am2"]
    );
    let images = api.images("am2").await.unwrap();
    assert_eq!(
        images
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["Debian-12-X64"]
    );
    assert_eq!(
        api.quote(&profile()).await.unwrap(),
        Quote {
            month_equivalent: "5.00000000000000000013".into(),
            currency: "EUR".into(),
            charge_interval_minutes: 10,
        },
    );
    fixture.done();
}

#[tokio::test]
async fn positive_quote_with_zero_balance_reports_insufficient_funds() {
    let empty_project = r#"{"project":{"id":17,"state":"Active","currency":"EUR","balance":0}}"#;
    let fixture = Fixture::start(
        [
            Step::get("/api/v1/project", PROJECT),
            Step::get("/api/v1/project", empty_project),
        ]
        .into_iter()
        .chain(catalog())
        .chain([Step::post(
            "/api/v1/servers/price",
            price_request(),
            StatusCode::OK,
            r#"{"price":5}"#,
        )]),
    )
    .await;
    assert_eq!(
        fixture.api().await.quote(&profile()).await,
        Err(Error::InsufficientFunds),
    );
    fixture.done();
}

#[tokio::test]
async fn mismatch_stops_at_project_read() {
    let fixture = Fixture::start([Step::get("/api/v1/project", PROJECT)]).await;
    let result = Api::fixture(fixture.base.clone(), TOKEN, 18).await;
    assert!(matches!(result, Err(Error::ProjectMismatch)));
    fixture.done();
}

#[tokio::test]
async fn ssh_key_import_uses_exact_public_bytes_and_checks_the_echo() {
    let different_comment = KEY.replace("vpnctl", "other");
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get(
            "/api/v1/ssh-keys",
            json!({"ssh_keys":[{"id":4,"name":"vpnctl","public_key":different_comment}]})
                .to_string(),
        ),
        Step::post(
            "/api/v1/ssh-keys",
            json!({"name":"vpnctl","public_key":KEY}),
            StatusCode::CREATED,
            r#"{"id":5,"name":"vpnctl"}"#,
        ),
        Step::get(
            "/api/v1/ssh-keys/5",
            json!({"ssh_key":{"id":5,"name":"vpnctl","public_key":KEY}}).to_string(),
        ),
        Step::get(
            "/api/v1/ssh-keys",
            json!({"ssh_keys":[{"id":5,"name":"vpnctl","public_key":KEY}]}).to_string(),
        ),
    ])
    .await;
    let api = fixture.api().await;
    assert_eq!(api.ensure_ssh_key("vpnctl", KEY).await, Ok(5));
    assert_eq!(api.ensure_ssh_key("vpnctl-2", KEY).await, Ok(5));
    fixture.done();
}

fn ready_server() -> Value {
    json!({
        "id":"server-1","name":ATTEMPT,"location_id":"am2",
        "image_id":"Debian-12-X64","cpu":1,"ram_mb":1024,"state":"Active","login":"root",
        "is_power_on":true,"password":"fixture-password-do-not-retain","ssh_key_ids":[4],
        "application_ids":[],
        "application_installations":[{"app_password":"fixture-app-password-do-not-retain"}],
        "volumes":[{"name":"boot","size_mb":10240}],
        "nics":[{"network_type":"PublicShared","ip_address":"93.184.216.34","bandwidth_mbps":10}],
    })
}

#[test]
fn replacement_profile_requires_the_exact_supported_shape() {
    let mut wire = ready_server();
    wire["volumes"][0]["sector_size"] = json!(512);
    wire["application_installations"] = json!([]);
    wire["tags"] = Value::Null;
    wire["affinity_group_id"] = Value::Null;
    let parse = |wire: &Value| serde_json::from_str::<Server>(&wire.to_string()).unwrap();
    assert_eq!(parse(&wire).replacement_profile(), Some(profile()));

    for (pointer, changed) in [
        ("/id", json!("../server-1")),
        ("/location_id", json!("")),
        ("/image_id", json!("Debian/12")),
        ("/cpu", json!(0)),
        ("/ram_mb", json!(-1)),
        ("/volumes", json!([{}, {}])),
        ("/volumes/0/name", json!("data")),
        ("/volumes/0/size_mb", json!(0)),
        ("/volumes/0/sector_size", json!(4096)),
        ("/volumes/0/sector_size", Value::Null),
        ("/nics", json!([{}, {}])),
        ("/nics/0/network_type", json!("Private")),
        ("/nics/0/bandwidth_mbps", json!(0)),
        ("/tags", json!(["managed-elsewhere"])),
        ("/affinity_group_id", json!("group-1")),
        ("/application_ids", json!(["example"])),
        ("/application_installations", json!([{}])),
    ] {
        let mut unsupported = wire.clone();
        *unsupported.pointer_mut(pointer).unwrap() = changed;
        assert!(
            parse(&unsupported).replacement_profile().is_none(),
            "{pointer}"
        );
    }
}

#[test]
fn first_order_readback_tolerates_fields_used_only_for_replacement() {
    let mut wire = ready_server();
    wire["volumes"][0]["sector_size"] = json!("unexpected");
    wire["tags"] = json!({"unexpected":"shape"});
    wire["affinity_group_id"] = json!("group-1");
    let server: Server = serde_json::from_str(&wire.to_string()).unwrap();
    assert_eq!(server.matches_order(&profile(), ATTEMPT, 4), Some(true));
    assert_eq!(server.replacement_profile(), None);
    assert!(!format!("{server:?}").contains("do-not-retain"));
}

const RECOVERY_PATHS: [&str; 3] = [
    "/api/v1/servers/server-1/backup",
    "/api/v1/servers/server-1/backup/restore-points",
    "/api/v1/servers/server-1/snapshots",
];
const NO_RECOVERY: [&str; 3] = [
    r#"{"enabled":false}"#,
    r#"{"restore_points":[]}"#,
    r#"{"snapshots":[]}"#,
];

#[tokio::test]
async fn recovery_checks_accept_explicit_empty_or_null_lists() {
    for responses in [
        NO_RECOVERY,
        [
            r#"{"enabled":false,"schedule":null}"#,
            r#"{"restore_points":null}"#,
            r#"{"snapshots":null}"#,
        ],
    ] {
        let steps = RECOVERY_PATHS
            .into_iter()
            .zip(responses)
            .map(|(path, body)| Step::get(path, body));
        let fixture = Fixture::start(
            [Step::get("/api/v1/project", PROJECT)]
                .into_iter()
                .chain(steps),
        )
        .await;
        let api = fixture.api().await;
        assert_eq!(
            api.verify_no_recovery_data("../server-1").await,
            Err(Error::InvalidId)
        );
        assert_eq!(api.verify_no_recovery_data("server-1").await, Ok(()));
        fixture.done();
    }
}

#[tokio::test]
async fn recovery_checks_reject_data_and_ambiguous_responses() {
    for (index, body, status, header, expected) in [
        (
            0,
            r#"{"enabled":true}"#,
            StatusCode::OK,
            None,
            Error::RecoveryData,
        ),
        (
            0,
            r#"{"enabled":false,"schedule":{}}"#,
            StatusCode::OK,
            None,
            Error::RecoveryData,
        ),
        (
            0,
            r#"{"enabled":"false"}"#,
            StatusCode::OK,
            None,
            Error::Response,
        ),
        (0, "[false,null]", StatusCode::OK, None, Error::Response),
        (
            0,
            NO_RECOVERY[0],
            StatusCode::NOT_FOUND,
            None,
            Error::Http(StatusCode::NOT_FOUND),
        ),
        (
            1,
            r#"{"restore_points":[{}]}"#,
            StatusCode::OK,
            None,
            Error::RecoveryData,
        ),
        (
            1,
            r#"{"restore_points":[],"next":"page-2"}"#,
            StatusCode::OK,
            None,
            Error::Response,
        ),
        (1, "{}", StatusCode::OK, None, Error::Response),
        (
            1,
            NO_RECOVERY[1],
            StatusCode::OK,
            Some(("link", "<page-2>; rel=next")),
            Error::Response,
        ),
        (
            2,
            r#"{"snapshots":[null]}"#,
            StatusCode::OK,
            None,
            Error::RecoveryData,
        ),
        (
            2,
            r#"{"snapshots":{}}"#,
            StatusCode::OK,
            None,
            Error::Response,
        ),
        (2, r#"{"items":[]}"#, StatusCode::OK, None, Error::Response),
        (2, "[null]", StatusCode::OK, None, Error::Response),
        (
            2,
            NO_RECOVERY[2],
            StatusCode::PARTIAL_CONTENT,
            None,
            Error::Http(StatusCode::PARTIAL_CONTENT),
        ),
        (
            2,
            NO_RECOVERY[2],
            StatusCode::OK,
            Some(("content-range", "items 0-0/2")),
            Error::Response,
        ),
    ] {
        let mut rejected = Step::get(RECOVERY_PATHS[index], body).with_status(status);
        if let Some((name, value)) = header {
            rejected = rejected.with_header(name, value);
        }
        let prior = RECOVERY_PATHS
            .into_iter()
            .zip(NO_RECOVERY)
            .take(index)
            .map(|(path, body)| Step::get(path, body));
        let fixture = Fixture::start(
            [Step::get("/api/v1/project", PROJECT)]
                .into_iter()
                .chain(prior)
                .chain([rejected]),
        )
        .await;
        assert_eq!(
            fixture
                .api()
                .await
                .verify_no_recovery_data("server-1")
                .await,
            Err(expected)
        );
        fixture.done();
    }
}

const SERVER_DELETE: &str = "/api/v1/servers/server-1?return_task=true";

#[tokio::test]
async fn delete_requests_a_task_and_surfaces_not_found_for_readback() {
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::delete(SERVER_DELETE, StatusCode::OK, r#"{"task_id":"task-1"}"#),
        Step::get(
            "/api/v1/tasks/task-1",
            r#"{"task":{"id":"task-1","type":"DeleteServer","is_completed":"Completed",
                        "resources":[{"type":"Server","id":"server-1"}]}}"#,
        ),
        Step::delete(SERVER_DELETE, StatusCode::NOT_FOUND, ""),
    ])
    .await;
    let api = fixture.api().await;
    assert_eq!(api.delete("../server-1").await, Err(Error::InvalidId));
    let receipt = api.delete("server-1").await.unwrap().unwrap();
    assert_eq!(receipt, "task-1");
    let task = api.task(&receipt).await.unwrap().unwrap();
    assert_eq!(task.id, receipt);
    assert_eq!(task.server_id.as_deref(), Some("server-1"));
    assert_eq!(task.state, TaskState::Completed);
    assert_eq!(api.delete("server-1").await, Ok(None));
    fixture.done();
}

#[tokio::test]
async fn delete_rejects_malformed_receipts_and_does_not_retry() {
    for (status, body, expected) in [
        (StatusCode::OK, "{}", Error::Response),
        (
            StatusCode::OK,
            r#"{"task":{"id":"task-1"}}"#,
            Error::Response,
        ),
        (StatusCode::OK, r#"{"task_id":null}"#, Error::Response),
        (StatusCode::OK, r#"{"task_id":".."}"#, Error::Response),
        (StatusCode::OK, r#"["task-1"]"#, Error::Response),
        (
            StatusCode::NO_CONTENT,
            "",
            Error::Http(StatusCode::NO_CONTENT),
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "",
            Error::Http(StatusCode::SERVICE_UNAVAILABLE),
        ),
        (
            StatusCode::TEMPORARY_REDIRECT,
            "",
            Error::Http(StatusCode::TEMPORARY_REDIRECT),
        ),
    ] {
        let fixture = Fixture::start([
            Step::get("/api/v1/project", PROJECT),
            Step::delete(SERVER_DELETE, status, body).with_header("location", SERVER_DELETE),
            Step::delete(SERVER_DELETE, StatusCode::OK, r#"{"task_id":"unexpected"}"#),
        ])
        .await;
        assert_eq!(fixture.api().await.delete("server-1").await, Err(expected));
        assert_eq!(fixture.script.lock().unwrap().len(), 1);
    }
}

fn approval(api: &Api) -> OrderApproval {
    OrderApproval {
        nonce: "10000000-0000-4000-8000-000000000001".into(),
        provider: ProviderKind::Serverspace,
        identity: AccountIdentity {
            account: "17".into(),
            credential_fingerprint: api.credential_id().into(),
        },
        request: OrderRequest {
            location: "am2".into(),
            image: "Debian-12-X64".into(),
            vcpu_millis: 1000,
            ram_mib: 1024,
            boot_mib: 10240,
            bandwidth_mbps: Some(10),
            clouding_firewall: None,
            ssh_key_id: "4".into(),
        },
        quote: OrderQuote {
            amount: "5".into(),
            currency: "EUR".into(),
            interval: "monthly_equivalent_billed_per_10_minutes".into(),
        },
        ssh_key_fingerprint: "fixture".into(),
        ssh_jump: None,
    }
}

#[tokio::test]
async fn single_create_is_followed_by_exact_task_and_server_readback() {
    let server = ready_server();
    let fixture = Fixture::start(
        [
            Step::get("/api/v1/project", PROJECT),
            Step::get("/api/v1/project", PROJECT),
        ]
        .into_iter()
        .chain(catalog())
        .chain([
            Step::post(
                "/api/v1/servers",
                create_request(),
                StatusCode::CREATED,
                r#"{"task_id":"task-1"}"#,
            ),
            Step::get(
                "/api/v1/tasks/task-1",
                r#"{"task":{
                "id":"task-1","location_id":"am2","type":"CreateServer","is_completed":"Completed",
                "resources":[{"type":"Server","id":"server-1"}]
            }}"#,
            ),
            Step::get("/api/v1/servers", json!({"servers":[&server]}).to_string()),
            Step::get(
                "/api/v1/servers/server-1",
                json!({"server":server}).to_string(),
            ),
        ]),
    )
    .await;
    let api = fixture.api().await;
    let receipt = api
        .create(&profile(), "vpnctl-attempt-123", 4)
        .await
        .unwrap();
    assert_eq!(receipt.task_id, "task-1");
    let task = api.task(&receipt.task_id).await.unwrap().unwrap();
    assert_eq!(task.state, TaskState::Completed);
    let id = task.server_id.unwrap();
    let servers = api.servers().await.unwrap();
    assert!(servers.complete);
    assert_eq!(servers.servers.len(), 1);
    assert_eq!(
        servers.servers[0].matches_order(&profile(), ATTEMPT, 4),
        Some(true)
    );
    let server = api.server(&id).await.unwrap().unwrap();
    assert_eq!(server.id, id);
    assert_eq!(server.public_ipv4(), Some(Ipv4Addr::new(93, 184, 216, 34)));
    assert!(!format!("{server:?}").contains("do-not-retain"));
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

#[tokio::test]
async fn malformed_identity_and_oversize_responses_are_rejected() {
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get(
            "/api/v1/tasks/task-1",
            r#"{"task":{
            "id":"task-1","type":"CreateServer","is_completed":"Completed",
            "resources":[{"type":"Server","id":"server-1"},{"type":"Server","id":"server-2"}]
        }}"#,
        ),
        Step::get(
            "/api/v1/servers/server-1",
            r#"{"server":{"id":"server-2","state":"Active"}}"#,
        ),
        Step::get("/api/v1/servers", " ".repeat(MAX_BODY_BYTES + 1)),
    ])
    .await;
    let api = fixture.api().await;
    assert_eq!(api.task("task-1").await, Err(Error::ResourceMismatch));
    assert!(matches!(
        api.server("server-1").await,
        Err(Error::ResourceMismatch)
    ));
    assert!(matches!(api.servers().await, Err(Error::BodyLimit)));
    fixture.done();
}

#[tokio::test]
async fn create_task_state_gates_unlisted_evidence_and_retains_ids() {
    for state in ["InProgress", "Completed", "Failed", "Canceled"] {
        let mut steps = vec![
            Step::get("/api/v1/project", PROJECT),
            Step::get(
                "/api/v1/tasks/task-1",
                json!({"task":{
                    "id":"task-1","type":"ServerCreate","is_completed":state,
                    "resources":[{"type":"Server","id":"server-1"}]
                }})
                .to_string(),
            ),
        ];
        if state != "InProgress" {
            steps.extend([
                Step::get("/api/v1/servers/server-1", "").with_status(StatusCode::NOT_FOUND),
                Step::get("/api/v1/servers", r#"{"servers":[]}"#),
            ]);
        }
        let fixture = Fixture::start(steps).await;
        let api = fixture.api().await;
        let prior = ProviderIds {
            resource_id: None,
            action_id: Some("task-1".into()),
        };
        let expected = ProviderIds {
            resource_id: Some("server-1".into()),
            ..prior.clone()
        };
        let observed = api.observe(&approval(&api), ATTEMPT, &prior).await;
        match state {
            "Failed" | "Canceled" => {
                assert!(matches!(observed, Ok(Observation::NotListed(ids)) if ids == expected));
            }
            _ => assert!(matches!(observed, Ok(Observation::Present(ids)) if ids == expected)),
        }
        fixture.done();
    }
}

#[tokio::test]
async fn failed_task_resource_id_survives_unavailable_server_reads() {
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get(
            "/api/v1/tasks/task-1",
            r#"{"task":{"id":"task-1","type":"CreateServer","is_completed":"Failed",
                       "resources":[{"type":"Server","id":"server-1"}]}}"#,
        ),
        Step::get("/api/v1/servers/server-1", "").with_status(StatusCode::SERVICE_UNAVAILABLE),
        Step::get("/api/v1/servers", "").with_status(StatusCode::SERVICE_UNAVAILABLE),
    ])
    .await;
    let api = fixture.api().await;
    let ids = ProviderIds {
        resource_id: None,
        action_id: Some("task-1".into()),
    };
    assert!(matches!(
        api.observe(&approval(&api), ATTEMPT, &ids).await,
        Ok(Observation::ReadFailed { ids, present: true, issue: StepError::Unavailable })
            if ids.resource_id.as_deref() == Some("server-1")
    ));
    fixture.done();
}

#[tokio::test]
async fn failed_create_can_still_have_an_exact_observed_server() {
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get(
            "/api/v1/tasks/task-1",
            r#"{"task":{"id":"task-1","type":"CreateServer","is_completed":"Failed"}}"#,
        ),
        Step::get(
            "/api/v1/servers",
            r#"{"servers":[{"id":"server-1","name":"vpnctl-attempt-123","state":"Active"}]}"#,
        ),
        Step::get(
            "/api/v1/servers/server-1",
            json!({"server":ready_server()}).to_string(),
        ),
    ])
    .await;
    let api = fixture.api().await;
    let ids = ProviderIds {
        resource_id: None,
        action_id: Some("task-1".into()),
    };
    assert!(matches!(
        api.observe(&approval(&api), ATTEMPT, &ids).await,
        Ok(Observation::Found(resource)) if resource.id == "server-1"
    ));
    fixture.done();
}

#[tokio::test]
async fn a_matching_incomplete_server_confirms_presence() {
    let mut incomplete = ready_server();
    incomplete.as_object_mut().unwrap().remove("ssh_key_ids");
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get("/api/v1/servers/server-1", "").with_status(StatusCode::NOT_FOUND),
        Step::get(
            "/api/v1/servers",
            r#"{"servers":[{"id":"server-1","state":"New"}]}"#,
        ),
        Step::get(
            "/api/v1/servers/server-1",
            json!({"server":incomplete}).to_string(),
        ),
    ])
    .await;
    let api = fixture.api().await;
    let ids = ProviderIds {
        resource_id: Some("server-1".into()),
        action_id: None,
    };
    for _ in 0..2 {
        assert!(matches!(
            api.observe(&approval(&api), ATTEMPT, &ids).await,
            Ok(Observation::Present(actual)) if actual == ids
        ));
    }
    fixture.done();
}

#[tokio::test]
async fn a_partial_serverspace_listing_retains_exact_name_evidence() {
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get("/api/v1/tasks/task-1", "").with_status(StatusCode::SERVICE_UNAVAILABLE),
        Step::get(
            "/api/v1/servers",
            r#"{"servers":[{"id":"server-1","name":"vpnctl-attempt-123"}],"next":"page-2"}"#,
        ),
        Step::get("/api/v1/servers/server-1", "").with_status(StatusCode::NOT_FOUND),
    ])
    .await;
    let api = fixture.api().await;
    let ids = ProviderIds {
        action_id: Some("task-1".into()),
        resource_id: None,
    };
    assert!(matches!(
        api.observe(&approval(&api), ATTEMPT, &ids).await,
        Ok(Observation::Present(ids)) if ids.resource_id.as_deref() == Some("server-1")
            && ids.action_id.as_deref() == Some("task-1")
    ));
    fixture.done();
}

#[tokio::test]
async fn mismatched_and_incomplete_listings_cannot_confirm_unlisted() {
    let fixture = Fixture::start([
        Step::get("/api/v1/project", PROJECT),
        Step::get("/api/v1/servers/server-1", "").with_status(StatusCode::NOT_FOUND),
        Step::get(
            "/api/v1/servers",
            r#"{"servers":[{"id":"server-2","name":"vpnctl-attempt-123","state":"Active"}]}"#,
        ),
        Step::get(
            "/api/v1/servers",
            r#"{"servers":[{"id":"server-1","name":"vpnctl-attempt-123","state":"New"},{"id":"server-2","name":"vpnctl-attempt-123","state":"New"}]}"#,
        ),
        Step::get("/api/v1/servers", r#"{"servers":[],"next":"page-2"}"#),
        Step::get("/api/v1/servers", r#"{"servers":[{"id":"server-2","state":"New"}]}"#),
        Step::get("/api/v1/servers", r#"{"servers":[]}"#),
    ])
    .await;
    let api = fixture.api().await;
    let approval = approval(&api);
    let known = ProviderIds {
        resource_id: Some("server-1".into()),
        action_id: None,
    };
    assert!(matches!(
        api.observe(&approval, ATTEMPT, &known).await,
        Err(StepError::ResourceMismatch)
    ));
    assert!(matches!(
        api.observe(&approval, ATTEMPT, &ProviderIds::default())
            .await,
        Err(StepError::ResourceMismatch)
    ));
    assert!(matches!(
        api.observe(&approval, ATTEMPT, &ProviderIds::default())
            .await,
        Ok(Observation::Pending(ids)) if ids == ProviderIds::default()
    ));
    let no_receipt = ProviderIds::default();
    assert!(matches!(
        api.observe(&approval, ATTEMPT, &no_receipt).await,
        Ok(Observation::Pending(ids)) if ids == no_receipt
    ));
    assert!(matches!(
        api.observe(&approval, ATTEMPT, &no_receipt).await,
        Ok(Observation::NotListed(ids)) if ids == no_receipt
    ));
    fixture.done();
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

#[test]
fn decimal_normalization_preserves_value() {
    for (number, expected) in [
        ("25.500", "25.5"),
        ("255e-1", "25.5"),
        ("0.02550E+3", "25.5"),
        ("1.25e-4", "0.000125"),
        ("-0.00", "0"),
        ("-2.4200", "-2.42"),
        ("1.00000000000000000001", "1.00000000000000000001"),
    ] {
        let raw: Box<RawValue> = serde_json::from_str(number).unwrap();
        assert_eq!(decimal(&raw).unwrap(), expected);
    }
    let raw: Box<RawValue> = serde_json::from_str(r#""12""#).unwrap();
    assert_eq!(decimal(&raw), Err(Error::Response));
}
