#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::tempdir;
use vpnctl_core::Registry;
use vpnctl_inventory::SqliteInventory;

use super::*;

const SOURCE: &str = "12345678-1234-4234-8234-123456789abc";
const CANDIDATE: &str = "22345678-1234-4234-8234-123456789abc";

#[tokio::test]
async fn replacement_recovery_keeps_one_verified_snapshot_in_the_configured_directory() {
    let dir = tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let recovery = tempdir().unwrap();
    std::fs::set_permissions(recovery.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let pinned = recovery.path().join("last-verified.db");
    let link = dir.path().join("recovery-link");
    std::os::unix::fs::symlink(recovery.path(), &link).unwrap();
    assert!(prepare_inventory_recovery(&inv, Some(link)).await.is_err());
    prepare_inventory_recovery(&inv, Some(recovery.path().to_path_buf()))
        .await
        .unwrap();
    prepare_inventory_recovery(&inv, Some(recovery.path().to_path_buf()))
        .await
        .unwrap();

    assert_eq!(
        pinned.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(recovery.path().read_dir().unwrap().count(), 1);
    verify_inventory_snapshot(&pinned).await.unwrap();
}

#[derive(Default)]
struct Provider {
    orders: Mutex<Vec<(String, Value)>>,
    visible_after_order: bool,
}

async fn provider_list(State(provider): State<Arc<Provider>>) -> Json<Value> {
    let orders = provider.orders.lock().unwrap();
    let items = if provider.visible_after_order && !orders.is_empty() {
        json!([{
            "vps_uuid": CANDIDATE,
            "name": orders[0].1["name"],
            "plan_id": "fixture-plan",
            "image": "fixture-image",
            "status": "creating",
            "ipv4": null
        }])
    } else {
        json!([])
    };
    Json(json!({"items": items}))
}

async fn provider_create(
    State(provider): State<Arc<Provider>>,
    headers: HeaderMap,
    Json(order): Json<Value>,
) -> Response {
    let key = headers["idempotency-key"].to_str().unwrap().to_owned();
    let mut orders = provider.orders.lock().unwrap();
    orders.push((key, order));
    if orders.len() == 1 {
        return StatusCode::GATEWAY_TIMEOUT.into_response();
    }
    Json(json!({"vps_uuid": CANDIDATE})).into_response()
}

async fn fixture_provider(visible_after_order: bool) -> (Api, Arc<Provider>) {
    let provider = Arc::new(Provider {
        visible_after_order,
        ..Default::default()
    });
    let router = Router::new()
        .route("/vps", get(provider_list).post(provider_create))
        .with_state(Arc::clone(&provider));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Api::fixture(listener.local_addr().unwrap()).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (api, provider)
}

fn queued_job() -> Job {
    let mut job = Job {
        automatic_route: None,
        source: Server {
            id: ServerId("fixture-edge".into()),
            address: "192.0.2.10".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "serverscamp".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        },
        source_vps: SOURCE.into(),
        credential_id: "fixture-credential".into(),
        source_confirmed: true,
        source_delete_intent: false,
        plan: "fixture-plan".into(),
        image: "fixture-image".into(),
        monthly_eur: 1.50,
        name: String::new(),
        create_key: String::new(),
        first_request: None,
        wait_until: 0,
        candidate_vps: None,
        candidate_ip: None,
        candidate_pin: None,
        prepared_revision: None,
        delete_first: false,
        ssh_key: Some(42),
        phase: Phase::Create,
        error: None,
        quota_blocked: false,
        ws_domain: None,
        dns_intent: false,
        suspended_record: None,
        dns_absent: false,
        probe_pending: false,
        withdraw_candidate_dns_pending: false,
    };
    reset_order(&mut job);
    job.first_request = Some(Utc::now().timestamp());
    job
}

#[tokio::test]
async fn lost_order_response_reconciles_after_restart_or_replays_identical_request() {
    for visible_after_order in [true, false] {
        let (api, provider) = fixture_provider(visible_after_order).await;
        let dir = tempdir().unwrap();
        let path = dir.path().join("inventory.db");
        let inv = SqliteInventory::open(&path).await.unwrap();
        let mut job = queued_job();
        let id = job.source.id.clone();
        inv.add_server(&job.source).await.unwrap();
        let row = ServersCampJob {
            server_id: id.clone(),
            data: serde_json::to_string(&job).unwrap(),
            active: true,
            held: false,
        };
        assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
        let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
        create(&state, &row, &mut job, &api).await.unwrap();
        assert_eq!(provider.orders.lock().unwrap().len(), 1);
        drop(state);
        writer.abort();

        let inv = SqliteInventory::open(&path).await.unwrap();
        let row = inv.active_serverscamp_job().await.unwrap().unwrap();
        let mut resumed = decode(&row).unwrap();
        assert!(resumed.candidate_vps.is_none());
        assert_eq!(job.create_key, resumed.create_key);
        let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
        create(&state, &row, &mut resumed, &api).await.unwrap();
        let persisted = decode(&state.inv.serverscamp_job(&id).await.unwrap().unwrap()).unwrap();
        assert!(persisted.phase == Phase::Wait);
        assert_eq!(persisted.candidate_vps.as_deref(), Some(CANDIDATE));
        let orders = provider.orders.lock().unwrap();
        if visible_after_order {
            assert_eq!(orders.len(), 1);
        } else {
            assert_eq!(orders.len(), 2);
            assert_eq!(orders[0], orders[1]);
        }
        assert_eq!(orders[0].0, job.create_key);
        writer.abort();
    }
}

#[tokio::test]
async fn automatic_one_slot_order_uses_confirmed_removal_instead_of_rechecking_the_old_vps() {
    let (api, provider) = fixture_provider(false).await;
    let dir = tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let mut job = queued_job();
    job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
    job.delete_first = true;
    job.source_delete_intent = true;
    inv.add_server(&job.source).await.unwrap();
    let row = ServersCampJob {
        server_id: job.source.id.clone(),
        data: serde_json::to_string(&job).unwrap(),
        active: true,
        held: true,
    };
    assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    create(&state, &row, &mut job, &api).await.unwrap();
    assert_eq!(provider.orders.lock().unwrap().len(), 1);
    assert!(job.phase == Phase::Create);
    writer.abort();
}

#[tokio::test]
async fn expired_order_requires_reconciliation_before_a_new_paid_request() {
    let (api, provider) = fixture_provider(false).await;
    let dir = tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let mut job = queued_job();
    job.first_request = Some(Utc::now().timestamp() - CREATE_WINDOW);
    let row = ServersCampJob {
        server_id: job.source.id.clone(),
        data: serde_json::to_string(&job).unwrap(),
        active: true,
        held: true,
    };
    inv.add_server(&job.source).await.unwrap();
    assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    let error = create(&state, &row, &mut job, &api).await.unwrap_err();
    assert!(error.to_string().contains("retry window expired"));
    assert!(provider.orders.lock().unwrap().is_empty());
    assert!(
        state
            .inv
            .active_serverscamp_job()
            .await
            .unwrap()
            .unwrap()
            .held
    );
    writer.abort();
}

#[tokio::test]
async fn changed_credential_does_not_replay_an_ambiguous_order() {
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    job.credential_id = "previous-fixture-credential".into();
    assert!(reconcile_order(&mut job, &api).await.is_err());
    assert!(job.candidate_vps.is_none());
    assert!(provider.orders.lock().unwrap().is_empty());
}

#[test]
fn reused_source_address_cannot_authorize_deletion_of_another_vps() {
    let job = queued_job();
    let mut vm = api::Vps {
        id: CANDIDATE.into(),
        name: "fixture-source".into(),
        plan_id: job.plan.clone(),
        image: job.image.clone(),
        status: "running".into(),
        ipv4: Some(job.source.address.parse().unwrap()),
    };
    assert!(!source_matches_vps(&job, &vm));
    vm.id = SOURCE.into();
    assert!(source_matches_vps(&job, &vm));
}

#[tokio::test]
async fn recovered_one_slot_job_restores_dns_only_before_committing_deletion() {
    let dir = tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let mut job = queued_job();
    inv.add_server(&job.source).await.unwrap();
    job.first_request = None;
    job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
    job.ws_domain = Some("edge.example.test".into());
    job.suspended_record = Some(
        serde_json::from_value(json!({
            "id": "00000000000000000000000000000001",
            "ip": job.source.address,
            "ttl": 60,
            "tags": [],
        }))
        .unwrap(),
    );
    assert!(cancellation_phase(&job) == Phase::Cancelled);
    job.delete_first = true;
    job.phase = Phase::DeleteSource;
    let mut row = ServersCampJob {
        server_id: job.source.id.clone(),
        data: serde_json::to_string(&job).unwrap(),
        active: true,
        held: true,
    };
    assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    job.source_delete_intent = true;
    row = persist(&state, &row, &job, true).await.unwrap();
    assert!(
        cancel_before_provider_mutation(&state, &row, &mut job)
            .await
            .is_err()
    );
    assert!(decode(&row).unwrap().phase == Phase::DeleteSource);

    job.source_delete_intent = false;
    row = persist(&state, &row, &job, true).await.unwrap();
    cancel_before_provider_mutation(&state, &row, &mut job)
        .await
        .unwrap();
    let stored = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    assert!(stored.held && decode(&stored).unwrap().phase == Phase::RestoreDns);
    writer.abort();
}
