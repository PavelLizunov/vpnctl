#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::tempdir;

use super::super::tests::job_state;
use super::*;

fn job() -> Job {
    let mut job = super::super::tests::queued_job();
    job.source.hoster = "Serverspace".into();
    job.source_vps = "sv-original".into();
    job.plan = "am2".into();
    job.image = "Debian-12-X64".into();
    job.serverspace_profile = Some(Profile {
        location_id: job.plan.clone(),
        image_id: job.image.clone(),
        cpu: 1,
        ram_mb: 1024,
        boot_mb: 20480,
        bandwidth_mbps: 50,
    });
    job.serverspace_monthly = Some("2.5001".into());
    job.ssh_key = Some(SshKeyId::Serverspace { serverspace: 42 });
    job
}

#[test]
fn task_only_submission_and_learned_resource_survive_restart() {
    let mut job = job();
    record_submission(
        &mut job,
        vstack::Submission {
            task_id: "t-create".into(),
            server_id: None,
        },
    );
    let mut job: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
    assert_eq!(job.create_action_id.as_deref(), Some("t-create"));
    assert_eq!(job.serverspace_monthly.as_deref(), Some("2.5001"));
    assert_eq!(imported_key(&job).unwrap(), 42);
    assert!(job.phase == Phase::Create && known_create_vps(&job).unwrap().is_none());

    let mut task = Task {
        id: "t-create".into(),
        server_id: Some("sv-candidate".into()),
        location_id: Some("am2".into()),
        kind: "ServerCreate".into(),
        state: TaskState::InProgress,
    };
    let kinds = ["ServerCreate", "CreateServer"];
    check_task(
        &task,
        "t-create",
        kinds,
        "am2",
        known_create_vps(&job).unwrap(),
    )
    .unwrap();
    assert!(record_task_resource(&mut job, &task));
    let job: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
    assert_eq!(known_create_vps(&job).unwrap(), Some("sv-candidate"));
    assert!(job.phase == Phase::Create && job.candidate_vps.is_none());

    task.server_id = Some("sv-unrelated".into());
    assert!(
        check_task(
            &task,
            "t-create",
            kinds,
            "am2",
            known_create_vps(&job).unwrap()
        )
        .is_err()
    );
}

#[test]
fn delete_task_requires_identity_and_explicit_single_retry() {
    let mut job = job();
    let mut task = Task {
        id: "t-delete".into(),
        server_id: Some("sv-original".into()),
        location_id: Some("am2".into()),
        kind: "DeleteServer".into(),
        state: TaskState::Failed,
    };
    let kinds = ["ServerDelete", "DeleteServer"];
    check_task(&task, "t-delete", kinds, "am2", Some(&job.source_vps)).unwrap();
    assert!(
        check_task(
            &task,
            "t-delete",
            kinds,
            "wrong-location",
            Some(&job.source_vps)
        )
        .is_err()
    );
    assert!(check_task(&task, "wrong-task", kinds, "am2", Some(&job.source_vps)).is_err());
    assert!(check_task(&task, "t-delete", kinds, "am2", Some("sv-candidate")).is_err());

    task.kind = "ServerCreate".into();
    assert!(check_task(&task, "t-delete", kinds, "am2", Some(&job.source_vps)).is_err());
    job.retire_action_id = Some("t-delete".into());
    assert!(!delete_retry_allowed(&job, Some(&TaskState::Failed)));
    job.retire_retry = RetireRetry::Requested;
    assert!(!delete_retry_allowed(&job, Some(&TaskState::InProgress)));
    assert!(!delete_retry_allowed(&job, Some(&TaskState::Canceled)));
    assert!(!delete_retry_allowed(&job, None));
    assert!(delete_retry_allowed(&job, Some(&TaskState::Failed)));
    job.retire_failed_actions.push("t-before-retry".into());
    let job: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
    assert!(!delete_retry_allowed(&job, Some(&TaskState::Failed)));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    Present,
    ConflictingTask,
    Pending,
    Listed,
    Absent,
}

struct ProviderFixture {
    state: AppState,
    server_id: vpnctl_core::ServerId,
    name: String,
    create_status: StatusCode,
    create_ready: AtomicBool,
    create_count: AtomicUsize,
    delete_count: AtomicUsize,
    removal: Mutex<Removal>,
}

impl ProviderFixture {
    async fn serve(self: &Arc<Self>) -> (Api, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = reqwest::Url::parse(&format!(
            "http://{}/api/v1/",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let router = Router::new()
            .fallback(provider_reply)
            .with_state(Arc::clone(self));
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let api = Api::from_serverspace(
            vstack::Api::fixture(base, "fixture-only-token", 17)
                .await
                .unwrap(),
        );
        (api, server)
    }

    fn candidate(&self) -> Value {
        json!({
            "id": "sv-candidate",
            "name": self.name,
            "location_id": "am2",
            "image_id": "Debian-12-X64",
            "cpu": 1,
            "ram_mb": 1024,
            "login": "root",
            "state": "Active",
            "is_power_on": true,
            "ssh_key_ids": [42],
            "volumes": [{"name": "boot", "size_mb": 20480, "sector_size": 512}],
            "nics": [{"network_type": "PublicShared", "ip_address": "93.184.216.35", "bandwidth_mbps": 50}]
        })
    }

    async fn persisted(&self) -> Job {
        let row = self
            .state
            .inv
            .serverscamp_job(&self.server_id)
            .await
            .unwrap()
            .unwrap();
        assert!(row.active && !row.held);
        super::super::decode(&row).unwrap()
    }
}

async fn provider_reply(
    State(provider): State<Arc<ProviderFixture>>,
    request: Request,
) -> Response {
    let removal = *provider.removal.lock().unwrap();
    let path = request.uri().path().to_owned();
    let data = match (request.method().clone(), path.as_str()) {
        (Method::GET, "/api/v1/project") => {
            json!({"project": {"id": 17, "state": "Active", "currency": "EUR", "balance": 25}})
        }
        (Method::POST, "/api/v1/servers") => {
            let intent = provider.persisted().await;
            assert!(intent.phase == Phase::Create && intent.first_request.is_some());
            assert!(intent.candidate_vps.is_none() && intent.create_action_id.is_none());
            let bytes = axum::body::to_bytes(request.into_body(), 4096)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["name"], intent.name);
            assert_eq!(body["location_id"], "am2");
            assert_eq!(body["ssh_key_ids"], json!([42]));
            provider.create_count.fetch_add(1, Ordering::SeqCst);
            return (provider.create_status, Json(json!({"task_id": "t-create"}))).into_response();
        }
        (Method::GET, "/api/v1/tasks/t-create") => {
            let state = if provider.create_ready.load(Ordering::SeqCst) {
                "Completed"
            } else {
                "InProgress"
            };
            json!({"task": {"id": "t-create", "location_id": "am2", "server_id": "sv-candidate",
                "type": "CreateServer", "is_completed": state}})
        }
        (Method::GET, "/api/v1/servers") => {
            let list = if matches!(removal, Removal::Present | Removal::Listed) {
                vec![provider.candidate()]
            } else {
                vec![]
            };
            json!({"servers": list})
        }
        (Method::GET, "/api/v1/servers/sv-candidate") if removal == Removal::Present => {
            json!({"server": provider.candidate()})
        }
        (Method::GET, "/api/v1/servers/sv-candidate") => {
            return StatusCode::NOT_FOUND.into_response();
        }
        (Method::GET, "/api/v1/servers/sv-candidate/backup") => json!({"enabled": false}),
        (Method::GET, "/api/v1/servers/sv-candidate/backup/restore-points") => {
            json!({"restore_points": []})
        }
        (Method::GET, "/api/v1/servers/sv-candidate/snapshots") => json!({"snapshots": []}),
        (Method::DELETE, "/api/v1/servers/sv-candidate") => {
            assert_eq!(request.uri().query(), Some("return_task=true"));
            let intent = provider.persisted().await;
            assert!(intent.phase == Phase::Discard && intent.retire_requested_at.is_some());
            assert!(intent.retire_action_id.is_none());
            provider.delete_count.fetch_add(1, Ordering::SeqCst);
            json!({"task_id": "t-delete"})
        }
        (Method::GET, "/api/v1/tasks/t-delete") => {
            let id = if removal == Removal::ConflictingTask {
                "sv-original"
            } else {
                "sv-candidate"
            };
            let status = if removal == Removal::Pending {
                "InProgress"
            } else {
                "Completed"
            };
            json!({"task": {"id": "t-delete", "server_id": id, "location_id": "am2",
                "type": "ServerDelete", "is_completed": status}})
        }
        _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
    };
    Json(data).into_response()
}

#[tokio::test]
async fn task_only_order_and_accepted_discard_require_bound_read_back() {
    let dir = tempdir().unwrap();
    let mut job = job();
    job.first_request = None;
    let (state, mut row, writer) = job_state(&dir.path().join("test.db"), &job).await;
    let provider = Arc::new(ProviderFixture {
        state: state.clone(),
        server_id: job.source.id.clone(),
        name: job.name.clone(),
        create_status: StatusCode::CREATED,
        create_ready: AtomicBool::new(false),
        create_count: AtomicUsize::new(0),
        delete_count: AtomicUsize::new(0),
        removal: Mutex::new(Removal::Present),
    });
    let (api, server) = provider.serve().await;

    submit_order(&state, &mut row, &api, &mut job, 42)
        .await
        .unwrap();
    assert_eq!(job.create_action_id.as_deref(), Some("t-create"));
    assert!(job.candidate_vps.is_none() && job.serverspace_create_vps.is_none());
    assert!(
        submit_order(&state, &mut row, &api, &mut job, 42)
            .await
            .is_err()
    );

    assert!(reconcile_order(&mut job, &api).await.unwrap());
    assert_eq!(known_create_vps(&job).unwrap(), Some("sv-candidate"));
    row = persist(&state, &row, &job, false).await.unwrap();
    job = super::super::decode(&row).unwrap();
    assert!(!reconcile_order(&mut job, &api).await.unwrap());
    assert!(job.phase == Phase::Create && job.candidate_vps.is_none());
    provider.create_ready.store(true, Ordering::SeqCst);
    assert!(reconcile_order(&mut job, &api).await.unwrap());
    assert!(job.phase == Phase::Wait);
    assert_eq!(job.candidate_vps.as_deref(), Some("sv-candidate"));

    job.phase = Phase::Discard;
    row = persist(&state, &row, &job, false).await.unwrap();
    let mut other = job.source.clone();
    other.id = vpnctl_core::ServerId("other-node".into());
    other.address = "93.184.216.35".into();
    state.inv.add_server(&other).await.unwrap();
    let error = remove_vps(&state, &mut row, &api, &mut job)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("belongs to a node in the inventory")
    );
    assert_eq!(provider.delete_count.load(Ordering::SeqCst), 0);
    state.inv.remove_server(&other.id).await.unwrap();
    assert!(!remove_vps(&state, &mut row, &api, &mut job).await.unwrap());
    assert_eq!(job.retire_action_id.as_deref(), Some("t-delete"));
    *provider.removal.lock().unwrap() = Removal::ConflictingTask;
    assert!(remove_vps(&state, &mut row, &api, &mut job).await.is_err());
    *provider.removal.lock().unwrap() = Removal::Pending;
    assert!(!remove_vps(&state, &mut row, &api, &mut job).await.unwrap());
    *provider.removal.lock().unwrap() = Removal::Listed;
    assert!(!remove_vps(&state, &mut row, &api, &mut job).await.unwrap());
    *provider.removal.lock().unwrap() = Removal::Absent;
    assert!(remove_vps(&state, &mut row, &api, &mut job).await.unwrap());
    assert_eq!(provider.create_count.load(Ordering::SeqCst), 1);
    assert_eq!(provider.delete_count.load(Ordering::SeqCst), 1);

    server.abort();
    writer.abort();
}

#[tokio::test]
async fn rejected_order_is_saved_and_can_be_closed_after_complete_absence_read_back() {
    let dir = tempdir().unwrap();
    let mut job = job();
    job.first_request = None;
    let (state, row, writer) = job_state(&dir.path().join("test.db"), &job).await;
    let provider = Arc::new(ProviderFixture {
        state: state.clone(),
        server_id: job.source.id.clone(),
        name: job.name.clone(),
        create_status: StatusCode::BAD_REQUEST,
        create_ready: AtomicBool::new(false),
        create_count: AtomicUsize::new(0),
        delete_count: AtomicUsize::new(0),
        removal: Mutex::new(Removal::Listed),
    });
    let (api, server) = provider.serve().await;
    job.credential_id = api.credential_id().into();
    let mut row = persist(&state, &row, &job, false).await.unwrap();

    assert!(
        submit_order(&state, &mut row, &api, &mut job, 42)
            .await
            .is_err()
    );
    let saved = provider.persisted().await;
    assert!(saved.serverspace_create_rejected && saved.create_action_id.is_none());
    assert!(!order_expired(&saved));
    assert!(
        !serverspace_order_may_be_abandoned(&saved, &api)
            .await
            .unwrap()
    );
    let mut reconciled = saved.clone();
    assert!(!reconcile_order(&mut reconciled, &api).await.unwrap());
    *provider.removal.lock().unwrap() = Removal::Present;
    assert!(reconcile_order(&mut reconciled, &api).await.unwrap());
    assert!(reconciled.phase == Phase::Wait);
    assert_eq!(reconciled.candidate_vps.as_deref(), Some("sv-candidate"));
    assert!(create_completed(&api, &reconciled).await.is_err());

    *provider.removal.lock().unwrap() = Removal::Absent;
    assert!(
        serverspace_order_may_be_abandoned(&saved, &api)
            .await
            .unwrap()
    );
    assert_eq!(provider.create_count.load(Ordering::SeqCst), 1);

    server.abort();
    writer.abort();
}
