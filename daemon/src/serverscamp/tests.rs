#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State};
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
struct ServersCampFixture {
    orders: Mutex<Vec<(String, Value)>>,
    details: Mutex<HashMap<String, Value>>,
    deletions: Mutex<Vec<String>>,
    monthly_eur: Mutex<f64>,
    paid_balance: Mutex<f64>,
    stock: Mutex<&'static str>,
    visible_after_order: bool,
    create_status: Option<StatusCode>,
    delete_status: Mutex<Option<StatusCode>>,
}

async fn provider_detail(
    State(provider): State<Arc<ServersCampFixture>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    fixture_resource(provider.details.lock().unwrap().get(&id))
}

async fn provider_delete(
    State(provider): State<Arc<ServersCampFixture>>,
    Path(id): Path<String>,
) -> StatusCode {
    provider.deletions.lock().unwrap().push(id);
    provider
        .delete_status
        .lock()
        .unwrap()
        .unwrap_or(StatusCode::NO_CONTENT)
}

async fn provider_list(State(provider): State<Arc<ServersCampFixture>>) -> Json<Value> {
    let orders = provider.orders.lock().unwrap();
    let items = if provider.visible_after_order && !orders.is_empty() {
        let name = orders[0].1["name"].as_str().unwrap();
        let name = if provider.create_status == Some(StatusCode::BAD_REQUEST) {
            name.get(..ATTEMPT_NAME_LIMIT).unwrap_or(name)
        } else {
            name
        };
        json!([{
            "vps_uuid": CANDIDATE,
            "name": name,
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

async fn provider_plans(State(provider): State<Arc<ServersCampFixture>>) -> Json<Value> {
    Json(json!([{
        "id": "fixture-plan",
        "price_monthly": *provider.monthly_eur.lock().unwrap(),
    }]))
}

async fn provider_stock(State(provider): State<Arc<ServersCampFixture>>) -> Json<Value> {
    Json(json!({"items": {"fixture-plan": *provider.stock.lock().unwrap()}}))
}

async fn provider_summary(State(provider): State<Arc<ServersCampFixture>>) -> Json<Value> {
    Json(json!({"paid_balance_eur": *provider.paid_balance.lock().unwrap()}))
}

fn serverscamp_source(job: &Job) -> Value {
    json!({
        "vps_uuid": SOURCE,
        "name": "fixture-source",
        "plan_id": job.plan,
        "image": job.image,
        "status": "running",
        "ipv4": job.source.address,
    })
}

fn record_original_dns(job: &mut Job) {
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
}

async fn provider_create(
    State(provider): State<Arc<ServersCampFixture>>,
    headers: HeaderMap,
    Json(order): Json<Value>,
) -> Response {
    let key = headers["idempotency-key"].to_str().unwrap().to_owned();
    let mut orders = provider.orders.lock().unwrap();
    orders.push((key, order));
    if let Some(status) = provider.create_status {
        let detail = "Name: 3 to 24 lowercase letters, digits and hyphens, starting with a letter.";
        return (status, Json(json!({"detail": detail}))).into_response();
    }
    if orders.len() == 1 {
        return StatusCode::GATEWAY_TIMEOUT.into_response();
    }
    Json(json!({"vps_uuid": CANDIDATE})).into_response()
}

async fn fixture_provider(visible_after_order: bool) -> (Api, Arc<ServersCampFixture>) {
    fixture_provider_with(visible_after_order, None).await
}

async fn fixture_provider_with(
    visible_after_order: bool,
    create_status: Option<StatusCode>,
) -> (Api, Arc<ServersCampFixture>) {
    let provider = Arc::new(ServersCampFixture {
        visible_after_order,
        create_status,
        monthly_eur: Mutex::new(1.50),
        paid_balance: Mutex::new(10.0),
        stock: Mutex::new("in"),
        ..Default::default()
    });
    let router = Router::new()
        .route("/vps", get(provider_list).post(provider_create))
        .route("/vps/plans", get(provider_plans))
        .route(
            "/vps/images",
            get(|| async { Json(json!([{"id": "fixture-image"}])) }),
        )
        .route("/vps/stock", get(provider_stock))
        .route("/vps/summary", get(provider_summary))
        .route("/vps/{id}", get(provider_detail).delete(provider_delete))
        .with_state(Arc::clone(&provider));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Api::fixture(listener.local_addr().unwrap()).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (api, provider)
}

pub(super) fn queued_job() -> Job {
    let mut job = Job {
        automatic_route: None,
        automatic_ports: Vec::new(),
        automatic_traffic_revision: None,
        source_jump: None,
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
        required_gateway_dependents: Vec::new(),
        plan: "fixture-plan".into(),
        image: "fixture-image".into(),
        monthly_eur: 1.50,
        hourly_eur: None,
        clouding: None,
        serverspace_profile: None,
        serverspace_monthly: None,
        serverspace_source: None,
        serverspace_create_vps: None,
        serverspace_create_rejected: false,
        bootstrap_key_fingerprint: None,
        name: String::new(),
        create_key: String::new(),
        approved_purchase_key: None,
        first_request: None,
        wait_until: 0,
        candidate_vps: None,
        create_action_id: None,
        retire_action_id: None,
        retire_requested_at: None,
        retire_retry: RetireRetry::Available,
        retire_failed_actions: Vec::new(),
        candidate_ip: None,
        candidate_pin: None,
        stage_pin_deadline: None,
        prepared_revision: None,
        delete_first: false,
        ssh_key: Some(SshKeyId::ServersCamp(42)),
        phase: Phase::Create,
        error: None,
        restore_error: None,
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
        job.first_request = None;
        let source = serverscamp_source(&job);
        provider
            .details
            .lock()
            .unwrap()
            .insert(SOURCE.into(), source.clone());
        let id = job.source.id.clone();
        inv.add_server(&job.source).await.unwrap();
        let mut row = ServersCampJob {
            server_id: id.clone(),
            data: serde_json::to_string(&job).unwrap(),
            active: true,
            held: false,
        };
        assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
        let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
        create(&state, &mut row, &mut job, &api).await.unwrap();
        assert_eq!(provider.orders.lock().unwrap().len(), 1);
        drop(state);
        writer.abort();

        let inv = SqliteInventory::open(&path).await.unwrap();
        let mut row = inv.active_serverscamp_job().await.unwrap().unwrap();
        let mut resumed = decode(&row).unwrap();
        assert!(resumed.candidate_vps.is_none());
        assert_eq!(job.create_key, resumed.create_key);
        let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
        *provider.monthly_eur.lock().unwrap() = 2.50;
        if !visible_after_order {
            let error = create(&state, &mut row, &mut resumed, &api)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("price changed"));
            *provider.monthly_eur.lock().unwrap() = 1.50;

            let mut unrelated = source.clone();
            unrelated["image"] = json!("other-image");
            provider
                .details
                .lock()
                .unwrap()
                .insert(SOURCE.into(), unrelated);
            let error = create(&state, &mut row, &mut resumed, &api)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("confirm the original VPS"));
            assert_eq!(provider.orders.lock().unwrap().len(), 1);
            provider
                .details
                .lock()
                .unwrap()
                .insert(SOURCE.into(), source);
        }
        create(&state, &mut row, &mut resumed, &api).await.unwrap();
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

#[test]
fn names_obey_the_provider_limit_and_recognize_the_legacy_shape() {
    let name = attempt_name("d4f7c0d0-9a1e-4a2a-b7f0-112233445566");
    assert_eq!(name, "vpnctl-mini-d4f7c0d09a1e");
    assert_eq!(name.len(), ATTEMPT_NAME_LIMIT);
    assert!(!legacy_attempt_name(&name));
    assert!(legacy_attempt_name("vpnctl-mini-0123456789abcdef"));
    assert!(!legacy_attempt_name("vpnctl-mini-0123456789abcdef0"));
    assert!(!legacy_attempt_name("vpnctl-mini-0123456789abcdeg"));
}

#[tokio::test]
async fn over_limit_legacy_attempt_recovers_through_admin_resume() {
    for visible_after_order in [false, true] {
        check_resumed_legacy_attempt(visible_after_order).await;
    }
}

async fn check_resumed_legacy_attempt(visible_after_order: bool) {
    let (api, provider) =
        fixture_provider_with(visible_after_order, Some(StatusCode::BAD_REQUEST)).await;
    let dir = tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let mut job = queued_job();
    job.source.id = ServerId("fixture-legacy-name".into());
    job.delete_first = true;
    job.name = format!("vpnctl-mini-{}", "0123456789abcdef");
    job.create_key = vpnctl_crypto::gen_uuid();
    job.source_delete_intent = true;
    // The live paused state: durable old name/key, recorded request time and a
    // definitive rejection from the provider.
    job.error = Some("The provider rejected the order. Check the API access and plan.".into());
    let legacy_key = job.create_key.clone();
    let legacy_name = job.name.clone();
    inv.add_server(&job.source).await.unwrap();
    let row = ServersCampJob {
        server_id: job.source.id.clone(),
        data: serde_json::to_string(&job).unwrap(),
        active: true,
        held: true,
    };
    assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));

    // Admin Resume clears the pause and keeps the durable order intent.
    let response = web::submit(
        State(state.clone()),
        Path(job.source.id.0.clone()),
        HeaderMap::new(),
        format!("action=resume&attempt={legacy_key}"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(provider.orders.lock().unwrap().is_empty());
    let after_resume = decode(&state.inv.active_serverscamp_job().await.unwrap().unwrap()).unwrap();
    assert!(
        after_resume.error.is_none(),
        "Admin Resume cleared the pause"
    );
    assert_eq!(after_resume.create_key, legacy_key);
    assert_eq!(after_resume.name, legacy_name);

    // The resumed job replays the recorded attempt, which the provider rejects
    // because of the name length, so only then is the order durably replaced.
    let mut row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut resumed = decode(&row).unwrap();
    let result = create(&state, &mut row, &mut resumed, &api).await;
    {
        let orders = provider.orders.lock().unwrap();
        assert_eq!(orders.len(), 1);
        assert_eq!(orders[0].0, legacy_key);
        assert_eq!(orders[0].1["name"], json!(legacy_name));
    }
    let stored = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let reset = decode(&stored).unwrap();
    assert!(stored.held && stored.active);
    assert!(reset.phase == Phase::Create);
    assert!(reset.source_delete_intent);
    if visible_after_order {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("lists a possible VPS")
        );
        assert_eq!(reset.create_key, legacy_key);
        assert_eq!(reset.name, legacy_name);
        assert!(reset.first_request.is_some());
        let mut reopened = reset.clone();
        let error = reconcile_order(&mut reopened, &api).await.unwrap_err();
        assert!(error.to_string().contains("truncated attempt name"));
        assert!(reopened.candidate_vps.is_none());
    } else {
        result.unwrap();
        assert_ne!(reset.create_key, legacy_key);
        assert_eq!(reset.name, attempt_name(&reset.create_key));
        assert!(reset.first_request.is_none() && reset.error.is_none());
    }
    assert!(!reset.quota_blocked);
    writer.abort();
}

#[test]
fn websocket_rollback_protects_an_intact_original_and_refuses_unrelated_dns() {
    let original = Ipv4Addr::new(192, 0, 2, 10);
    let candidate = Ipv4Addr::new(192, 0, 2, 11);
    let unrelated = Ipv4Addr::new(192, 0, 2, 12);
    assert!(original_dns_intact(Some(original), original, candidate, false).unwrap());
    assert!(original_dns_intact(Some(original), original, candidate, true).is_err());
    for delete_first in [false, true] {
        assert!(!original_dns_intact(Some(candidate), original, candidate, delete_first).unwrap());
        assert!(!original_dns_intact(None, original, candidate, delete_first).unwrap());
        assert!(original_dns_intact(Some(unrelated), original, candidate, delete_first).is_err());
    }
}

#[tokio::test]
async fn legacy_automatic_jobs_without_saved_ports_cancel_before_the_first_provider_intent() {
    let (api, provider) = fixture_provider(false).await;
    for phase in [Phase::Preflight, Phase::Create, Phase::DeleteSource] {
        let dir = tempdir().unwrap();
        let mut job = queued_job();
        job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
        job.phase = phase;
        job.delete_first = phase != Phase::Create;
        job.first_request = None;
        let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
        if phase == Phase::DeleteSource {
            row = persist(&state, &row, &job, true).await.unwrap();
        }
        assert!(!row.data.contains("automatic_ports"));
        let mut resumed = decode(&row).unwrap();
        advance(&state, &mut row, &mut resumed, &api).await.unwrap();
        let saved = state
            .inv
            .serverscamp_job(&job.source.id)
            .await
            .unwrap()
            .unwrap();
        let cancelled = decode(&saved).unwrap();
        assert!(cancelled.phase == Phase::Cancelled && !saved.active && !saved.held);
        assert!(cancelled.first_request.is_none() && !cancelled.source_delete_intent);
        assert!(cancelled.error.unwrap().contains("Fresh outage checks"));
        assert!(provider.orders.lock().unwrap().is_empty());
        assert!(provider.deletions.lock().unwrap().is_empty());
        writer.abort();
    }
}

#[tokio::test]
async fn tick_releases_a_paused_legacy_start_for_fresh_outage_checks() {
    let dir = tempdir().unwrap();
    let mut job = queued_job();
    job.source.id = ServerId("fixture-legacy-auto-start".into());
    job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
    job.first_request = None;
    job.error = Some("Previous pre-order check failed.".into());
    let (state, _, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    tick(&state).await.unwrap();
    let stored = state
        .inv
        .serverscamp_job(&job.source.id)
        .await
        .unwrap()
        .unwrap();
    let saved = decode(&stored).unwrap();
    assert!(!stored.active && !stored.held && saved.phase == Phase::Cancelled);
    assert!(saved.error.unwrap().contains("Fresh outage checks"));
    writer.abort();
}

#[tokio::test]
async fn legacy_automatic_order_can_still_reconcile_a_committed_attempt_without_ports() {
    let (api, provider) = fixture_provider(true).await;
    let dir = tempdir().unwrap();
    let mut job = queued_job();
    job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
    provider
        .orders
        .lock()
        .unwrap()
        .push((job.create_key.clone(), json!({"name": job.name})));
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let mut resumed = decode(&row).unwrap();
    advance(&state, &mut row, &mut resumed, &api).await.unwrap();
    let stored = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let saved = decode(&stored).unwrap();
    assert!(saved.phase == Phase::Wait && saved.first_request == job.first_request);
    assert_eq!(saved.candidate_vps.as_deref(), Some(CANDIDATE));
    assert_eq!(provider.orders.lock().unwrap().len(), 1);
    writer.abort();
}

#[tokio::test]
async fn automatic_one_slot_order_uses_confirmed_removal_instead_of_rechecking_the_old_vps() {
    let (api, provider) = fixture_provider(false).await;
    let dir = tempdir().unwrap();
    let mut job = queued_job();
    job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
    job.automatic_ports = vec![443, 8443];
    job.delete_first = true;
    job.source_delete_intent = true;
    job.first_request = None;
    job.phase = Phase::DeleteSource;
    let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let mut row = persist(&state, &row, &job, true).await.unwrap();
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert!(provider.deletions.lock().unwrap().is_empty());
    job.phase = Phase::Create;
    row = persist(&state, &row, &job, true).await.unwrap();
    create(&state, &mut row, &mut job, &api).await.unwrap();
    assert_eq!(provider.orders.lock().unwrap().len(), 1);
    assert!(job.phase == Phase::Create && job.first_request.is_some());

    // Reproduce a persisted order from before automatic_ports was recorded.
    // The provider still has no listing, so only the original key may replay.
    let mut legacy = decode(&row).unwrap();
    legacy.automatic_ports.clear();
    row = persist(&state, &row, &legacy, true).await.unwrap();
    let mut resumed = decode(&row).unwrap();
    assert!(resumed.automatic_ports.is_empty() && !resumed.needs_purchase_approval());
    create(&state, &mut row, &mut resumed, &api).await.unwrap();
    let orders = provider.orders.lock().unwrap();
    assert_eq!(orders.len(), 2);
    assert_eq!(orders[0].0, job.create_key);
    assert_eq!(orders[0], orders[1]);
    assert!(resumed.phase == Phase::Wait && resumed.source_delete_intent && row.held);
    writer.abort();
}

#[tokio::test]
async fn missing_ports_after_removal_require_a_deliberate_order_for_the_saved_attempt() {
    let (api, provider) = fixture_provider(true).await;
    let dir = tempdir().unwrap();
    let mut job = queued_job();
    job.source.id = ServerId("fixture-held-approval".into());
    job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
    job.delete_first = true;
    job.source_delete_intent = true;
    job.first_request = None;
    job.phase = Phase::DeleteSource;
    let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let mut row = persist(&state, &row, &job, true).await.unwrap();
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert!(provider.deletions.lock().unwrap().is_empty());
    job.phase = Phase::Create;
    row = persist(&state, &row, &job, true).await.unwrap();
    assert!(!row.data.contains("automatic_ports") && !row.data.contains("approved_purchase_key"));

    // Reload the legacy row, then run the same checks as the order worker.
    let mut resumed = decode(&row).unwrap();
    advance(&state, &mut row, &mut resumed, &api).await.unwrap();
    tick(&state).await.unwrap();
    let paused = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let saved = decode(&paused).unwrap();
    assert!(paused.held && saved.source_delete_intent && saved.phase == Phase::Create);
    assert!(saved.first_request.is_none() && saved.needs_purchase_approval());
    assert_eq!(saved.error.as_deref(), Some(PURCHASE_APPROVAL_REQUIRED));
    assert!(provider.orders.lock().unwrap().is_empty());

    let mut headers = HeaderMap::new();
    headers.insert("cookie", "vpnctl_lang=ru".parse().unwrap());
    let response = web::view(
        State(state.clone()),
        Path(job.source.id.0.clone()),
        axum::extract::RawQuery(None),
        headers,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .unwrap();
    let page = std::str::from_utf8(&bytes).unwrap();
    assert!(page.contains("Подтвердить платную замену"));
    assert!(page.contains("Я разрешаю один платный заказ") && page.contains("€1.50"));
    assert!(!page.contains(PURCHASE_APPROVAL_REQUIRED));
    assert!(!page.contains("value=\"resume\"") && !page.contains("value=\"cancel\""));
    let (_, form) = page.split_once("value=\"authorize-held-order\"").unwrap();
    let (form, _) = form.split_once("</form>").unwrap();
    assert!(form.contains(&job.create_key) && form.contains(&job.name));
    assert!(
        form.contains("type=\"checkbox\" name=\"resolution\" value=\"approve-purchase\" required")
    );
    assert!(!form.contains(" checked"));
    let (_, fingerprint) = form
        .split_once("name=\"plan_fingerprint\" value=\"")
        .unwrap();
    let (fingerprint, _) = fingerprint.split_once('"').unwrap();
    let base = format!(
        "action=authorize-held-order&attempt={}&attempt_name={}&plan_fingerprint={fingerprint}",
        job.create_key, job.name,
    );
    let approval = format!("{base}&resolution=approve-purchase");
    for body in [
        format!("action=resume&attempt={}", job.create_key),
        base.clone(),
        format!("{base}&resolution=retry-expired"),
        format!("{approval}&%72esolution=close-expired"),
        format!("{approval}&resolution=approve-purchase"),
        approval.replace(&job.create_key, "stale-attempt"),
        approval.replace(&job.name, "different-name"),
        approval.replace(fingerprint, "stale-quote"),
    ] {
        let response = web::submit(
            State(state.clone()),
            Path(job.source.id.0.clone()),
            HeaderMap::new(),
            body,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let unchanged = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    assert!(unchanged.held && unchanged.data == paused.data);
    assert!(provider.orders.lock().unwrap().is_empty());

    for expected in [StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST] {
        let response = web::submit(
            State(state.clone()),
            Path(job.source.id.0.clone()),
            HeaderMap::new(),
            approval.clone(),
        )
        .await;
        assert_eq!(response.status(), expected);
    }
    let mut approved = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut order = decode(&approved).unwrap();
    assert!(approved.held && order.error.is_none() && order.first_request.is_none());
    assert_eq!(
        order.approved_purchase_key.as_deref(),
        Some(job.create_key.as_str())
    );
    assert!(order.automatic_route.is_some() && order.automatic_ports.is_empty());
    assert!(provider.orders.lock().unwrap().is_empty());
    let mut different = order.clone();
    reset_order(&mut different);
    assert!(different.approved_purchase_key.is_none());
    different
        .approved_purchase_key
        .clone_from(&order.approved_purchase_key);
    assert!(different.needs_purchase_approval());

    // Approval does not waive the live price, availability or binding checks.
    *provider.monthly_eur.lock().unwrap() = 2.50;
    let error = create(&state, &mut approved, &mut order, &api)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("price changed"));
    *provider.monthly_eur.lock().unwrap() = 1.50;
    *provider.stock.lock().unwrap() = "out";
    let error = create(&state, &mut approved, &mut order, &api)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("out of stock"));
    *provider.stock.lock().unwrap() = "in";
    *provider.paid_balance.lock().unwrap() = 0.50;
    let error = create(&state, &mut approved, &mut order, &api)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("enough balance"));
    *provider.paid_balance.lock().unwrap() = 10.0;
    let mut wrong_account = order.clone();
    wrong_account.credential_id = "previous-fixture-credential".into();
    let error = create(&state, &mut approved, &mut wrong_account, &api)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("provider credential changed"));
    let mut drifted = order.clone();
    drifted.source.address = "192.0.2.12".into();
    let error = create(&state, &mut approved, &mut drifted, &api)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("original SSH endpoint changed"));
    assert!(provider.orders.lock().unwrap().is_empty());
    assert!(approved.held && order.first_request.is_none());

    create(&state, &mut approved, &mut order, &api)
        .await
        .unwrap();
    assert!(order.first_request.is_some() && order.approved_purchase_key.is_none());
    assert_eq!(provider.orders.lock().unwrap().len(), 1);
    // The provider accepted the request but its reply was lost. Reconcile
    // from the saved order intent even though the old port set is unavailable.
    let mut restarted = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut pending = decode(&restarted).unwrap();
    create(&state, &mut restarted, &mut pending, &api)
        .await
        .unwrap();
    assert!(pending.phase == Phase::Wait && restarted.held);
    assert_eq!(pending.candidate_vps.as_deref(), Some(CANDIDATE));
    let orders = provider.orders.lock().unwrap();
    assert_eq!(orders.len(), 1);
    assert_eq!(orders[0].0, job.create_key);
    assert_eq!(orders[0].1["name"], job.name);
    writer.abort();
}

#[tokio::test]
async fn automatic_one_slot_stops_at_preflight_and_before_deletion_without_traffic_samples() {
    let (api, provider) = fixture_provider(false).await;
    for phase in [Phase::Preflight, Phase::DeleteSource] {
        let dir = tempdir().unwrap();
        let mut job = queued_job();
        job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
        job.automatic_ports = vec![443];
        job.delete_first = true;
        job.first_request = None;
        job.phase = phase;
        provider.details.lock().unwrap().insert(
            SOURCE.into(),
            json!({
                "vps_uuid": SOURCE,
                "name": "fixture-source",
                "plan_id": job.plan,
                "image": job.image,
                "status": "running",
                "ipv4": job.source.address,
            }),
        );
        let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
        if phase == Phase::DeleteSource {
            row = persist(&state, &row, &job, true).await.unwrap();
        }
        advance(&state, &mut row, &mut job, &api).await.unwrap();
        let stored = state
            .inv
            .serverscamp_job(&job.source.id)
            .await
            .unwrap()
            .unwrap();
        let saved = decode(&stored).unwrap();
        assert!(!stored.active && !stored.held);
        assert!(saved.phase == Phase::Cancelled && !saved.source_delete_intent);
        assert!(
            saved
                .error
                .unwrap()
                .contains("traffic telemetry is unavailable")
        );
        assert!(provider.deletions.lock().unwrap().is_empty());
        writer.abort();
    }
}

#[tokio::test]
async fn automatic_first_delete_rechecks_provider_before_saving_the_intent() {
    for (case, reason) in [
        ("price", Some("price changed")),
        ("stock", Some("out of stock")),
        ("balance", Some("enough balance")),
        ("identity", Some("source identity changed")),
        ("stopped", Some("no longer running")),
        ("revision", None),
        ("current", None),
        ("ambiguous", None),
    ] {
        let dir = tempdir().unwrap();
        let (api, provider) = fixture_provider(false).await;
        let mut job = queued_job();
        job.phase = Phase::DeleteSource;
        job.delete_first = true;
        job.first_request = None;
        job.automatic_route = Some(Ipv4Addr::new(198, 51, 100, 2));
        job.automatic_ports = vec![443];
        if case == "price" {
            record_original_dns(&mut job);
        }
        let mut source = serverscamp_source(&job);
        provider
            .details
            .lock()
            .unwrap()
            .insert(SOURCE.into(), source.clone());
        let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
        let mut row = persist(&state, &row, &job, true).await.unwrap();
        let mut revision = state
            .inv
            .deploy_input_revision(&job.source.id)
            .await
            .unwrap();
        check_source_ready_to_delete(&api, &job).await.unwrap();

        // Change the wire response after the early check and before the final
        // gate reached by the worker after probing the outage and dependents.
        match case {
            "price" => *provider.monthly_eur.lock().unwrap() = 2.50,
            "stock" => *provider.stock.lock().unwrap() = "out",
            "balance" => *provider.paid_balance.lock().unwrap() = 0.50,
            "identity" => source["ipv4"] = json!("192.0.2.99"),
            "stopped" => source["status"] = json!("stopped"),
            "revision" => revision = "stale revision".into(),
            "ambiguous" => {
                *provider.delete_status.lock().unwrap() = Some(StatusCode::GATEWAY_TIMEOUT)
            }
            _ => {}
        }
        provider
            .details
            .lock()
            .unwrap()
            .insert(SOURCE.into(), source);
        let result =
            begin_source_deletion(&state, &mut row, &api, &mut job, &revision, vec![]).await;
        if case == "ambiguous" {
            assert!(result.unwrap_err().to_string().contains("HTTP 504"));
            assert!(
                begin_source_deletion(&state, &mut row, &api, &mut job, &revision, vec![])
                    .await
                    .is_err()
            );
        } else {
            result.unwrap();
        }
        let saved_row = state
            .inv
            .serverscamp_job(&job.source.id)
            .await
            .unwrap()
            .unwrap();
        let saved = decode(&saved_row).unwrap();
        if reason.is_some() || case == "revision" {
            assert!(provider.deletions.lock().unwrap().is_empty(), "{case}");
            if let Some(reason) = reason {
                assert!(
                    saved
                        .error
                        .as_deref()
                        .is_some_and(|error| error.contains(reason)),
                    "{case}"
                );
            }
            assert!(!saved.source_delete_intent, "{case}");
            if case == "price" {
                assert!(saved.phase == Phase::RestoreDns && saved_row.held);
            } else {
                assert!(saved.phase == Phase::Cancelled && !saved_row.held);
            }
        } else {
            assert_eq!(*provider.deletions.lock().unwrap(), [SOURCE], "{case}");
            assert!(saved.source_delete_intent && saved_row.held);
            assert!(saved.phase == Phase::DeleteSource);
        }
        writer.abort();
    }
}

#[tokio::test]
async fn manual_quote_drift_after_dns_suspension_only_restores_before_deletion_intent() {
    for concurrent_intent in [false, true] {
        let dir = tempdir().unwrap();
        let (api, provider) = fixture_provider(false).await;
        let mut job = queued_job();
        job.phase = Phase::DeleteSource;
        job.delete_first = true;
        job.first_request = None;
        record_original_dns(&mut job);
        provider
            .details
            .lock()
            .unwrap()
            .insert(SOURCE.into(), serverscamp_source(&job));
        let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
        let mut row = persist(&state, &row, &job, true).await.unwrap();
        let revision = state
            .inv
            .deploy_input_revision(&job.source.id)
            .await
            .unwrap();
        check_source_ready_to_delete(&api, &job).await.unwrap();

        // The final provider check runs after DNS withdrawal. A different
        // worker may have committed deletion since we loaded this row.
        if concurrent_intent {
            let mut committed = job.clone();
            committed.source_delete_intent = true;
            save(&state, &row, &committed, true).await.unwrap();
        }
        *provider.monthly_eur.lock().unwrap() = 2.50;
        let result =
            begin_source_deletion(&state, &mut row, &api, &mut job, &revision, vec![]).await;
        let mut stored = state.inv.active_serverscamp_job().await.unwrap().unwrap();
        let mut saved = decode(&stored).unwrap();
        assert!(stored.held);
        if concurrent_intent {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("changed by another operation")
            );
            assert!(saved.source_delete_intent && saved.phase == Phase::DeleteSource);
            assert!(saved.error.is_none());
            let error = delete_source(&state, &mut stored, &api, &mut saved)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("price changed"));
            assert!(saved.source_delete_intent && saved.phase == Phase::DeleteSource);
            assert!(
                cancel_before_provider_mutation(&state, &stored, &mut saved)
                    .await
                    .is_err()
            );
        } else {
            result.unwrap();
            assert!(!saved.source_delete_intent && saved.phase == Phase::RestoreDns);
            assert!(saved.error.unwrap().contains("price changed"));
            assert!(saved.suspended_record.is_some());
        }
        assert!(provider.deletions.lock().unwrap().is_empty());
        assert!(provider.orders.lock().unwrap().is_empty());
        writer.abort();
    }
}

#[tokio::test]
async fn tick_recovers_a_paused_manual_dns_withdrawal_and_retries_despite_the_saved_error() {
    let dir = tempdir().unwrap();
    let mut job = queued_job();
    job.source.id = ServerId("fixture-manual-dns-retry".into());
    // Force a deterministic failure before any credential or network access.
    job.source.hoster = "unsupported-fixture".into();
    job.phase = Phase::DeleteSource;
    job.delete_first = true;
    job.first_request = None;
    job.error = Some("The VPS price changed.".into());
    record_original_dns(&mut job);
    let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    save(&state, &row, &job, true).await.unwrap();
    tick(&state).await.unwrap();
    let row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let restore = decode(&row).unwrap();
    assert!(row.held && restore.phase == Phase::RestoreDns && restore.restore_error.is_none());
    tick(&state).await.unwrap();
    let row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let retried = decode(&row).unwrap();
    assert!(row.held && retried.phase == Phase::RestoreDns && !retried.source_delete_intent);
    assert_eq!(retried.error, job.error);
    assert!(
        retried
            .restore_error
            .unwrap()
            .contains("provider is unsupported")
    );
    writer.abort();
}

#[tokio::test]
async fn resumed_manual_one_slot_delete_rechecks_the_quote_only_before_a_write() {
    let dir = tempdir().unwrap();
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    job.phase = Phase::DeleteSource;
    job.delete_first = true;
    job.source_delete_intent = true;
    job.first_request = None;
    let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let mut row = persist(&state, &row, &job, true).await.unwrap();

    for (status, price, stock, expected, writes) in [
        (Some("running"), 2.50, "in", Err("price changed"), 0),
        (Some("running"), 1.50, "out", Err("out of stock"), 0),
        (Some("running"), 1.50, "in", Ok(false), 1),
        (Some("stopped"), 1.50, "in", Ok(false), 1),
        (Some("unpaid"), 1.50, "in", Err("One-slot deletion"), 0),
        (Some("deleting"), 2.50, "out", Ok(false), 0),
        (None, 2.50, "out", Ok(true), 0),
    ] {
        provider.deletions.lock().unwrap().clear();
        *provider.monthly_eur.lock().unwrap() = price;
        *provider.stock.lock().unwrap() = stock;
        {
            let mut details = provider.details.lock().unwrap();
            if let Some(status) = status {
                let mut source = serverscamp_source(&job);
                source["status"] = json!(status);
                details.insert(SOURCE.into(), source);
            } else {
                details.remove(SOURCE);
            }
        }
        let mut resumed = decode(&row).unwrap();
        let result = delete_source(&state, &mut row, &api, &mut resumed).await;
        match expected {
            Ok(removed) => assert_eq!(result.unwrap(), removed, "{status:?}"),
            Err(message) => assert!(
                result.unwrap_err().to_string().contains(message),
                "{status:?}"
            ),
        }
        let deletions = provider.deletions.lock().unwrap();
        assert_eq!(deletions.len(), writes, "{status:?}");
        assert!(deletions.iter().all(|id| id.as_str() == SOURCE));
        assert!(row.held && decode(&row).unwrap().source_delete_intent);
    }
    writer.abort();
}

#[tokio::test]
async fn serverscamp_parallel_retirement_does_not_need_a_purchase_quote() {
    let dir = tempdir().unwrap();
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    job.phase = Phase::Retire;
    *provider.monthly_eur.lock().unwrap() = 2.50;
    *provider.stock.lock().unwrap() = "out";
    provider
        .details
        .lock()
        .unwrap()
        .insert(SOURCE.into(), serverscamp_source(&job));
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert_eq!(*provider.deletions.lock().unwrap(), [SOURCE]);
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
    let mut row = ServersCampJob {
        server_id: job.source.id.clone(),
        data: serde_json::to_string(&job).unwrap(),
        active: true,
        held: true,
    };
    inv.add_server(&job.source).await.unwrap();
    assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    let error = create(&state, &mut row, &mut job, &api).await.unwrap_err();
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
async fn expired_order_actions_require_the_exact_attempt_and_absence_confirmation() {
    for held in [false, true] {
        let dir = tempdir().unwrap();
        let mut job = queued_job();
        job.source.id = ServerId("fixture-expired-resolution".into());
        job.first_request = Some(Utc::now().timestamp() - CREATE_WINDOW - 1);
        job.error = Some("Fixture needs reconciliation.".into());
        job.delete_first = held;
        job.source_delete_intent = held;
        job.quota_blocked = true;
        let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
        let row = persist(&state, &row, &job, held).await.unwrap();
        let attempt = format!("attempt={}", job.create_key);
        let name = format!("attempt_name={}", job.name);
        let confirmation = format!("{attempt}&{name}&confirmed_absent=1");
        let resolve = format!("action=resolve-expired&{confirmation}");
        let mut cases = vec![
            (resolve.clone(), "Choose an action"),
            (format!("{resolve}&resolution=unknown"), "Choose an action"),
            (
                format!("{resolve}&resolution=retry-expired&resolution=close-expired"),
                "Choose an action",
            ),
            (
                format!("{resolve}&resolution=retry-expired&%72esolution=close-expired"),
                "Choose an action",
            ),
            (
                format!("action=retry-expired&{confirmation}"),
                "Choose a replacement action",
            ),
            (
                format!(
                    "action=resolve-expired&attempt=stale&{name}&confirmed_absent=1&resolution=retry-expired"
                ),
                "attempt changed",
            ),
            (
                format!(
                    "action=resolve-expired&{attempt}&attempt_name=wrong&confirmed_absent=1&resolution=retry-expired"
                ),
                "exact saved order attempt name",
            ),
            (
                format!("action=resolve-expired&{attempt}&{name}&resolution=retry-expired"),
                "Confirm that the VPS is absent",
            ),
            (format!("action=one-slot&{attempt}"), "unavailable"),
            (format!("action=resume&{attempt}"), "unavailable"),
            (format!("action=cancel&{attempt}"), "unavailable"),
        ];
        if held {
            cases.push((
                format!("{resolve}&resolution=close-expired"),
                "Choose an action",
            ));
        }
        for (body, message) in cases {
            let response = web::submit(
                State(state.clone()),
                Path(job.source.id.0.clone()),
                HeaderMap::new(),
                body,
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let text = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            assert!(
                std::str::from_utf8(&text).unwrap().contains(message),
                "{message}"
            );
        }
        let saved = state.inv.active_serverscamp_job().await.unwrap().unwrap();
        assert_eq!(saved.data, row.data);
        assert_eq!(saved.held, held);
        writer.abort();
    }
}

#[tokio::test]
async fn absence_errors_use_the_request_language_for_each_provider() {
    for (provider, action) in [
        ("serverscamp", "resolve-expired"),
        ("clouding", "abandon-clouding"),
        ("serverspace", "abandon-serverspace"),
    ] {
        let dir = tempdir().unwrap();
        let mut job = queued_job();
        job.source.id = ServerId(format!("fixture-{provider}-absence"));
        job.source.hoster = provider.into();
        job.first_request = Some(Utc::now().timestamp() - CREATE_WINDOW - 1);
        let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
        let mut headers = HeaderMap::new();
        headers.insert("cookie", "vpnctl_lang=ru".parse().unwrap());
        let response = web::submit(
            State(state.clone()),
            Path(job.source.id.0.clone()),
            headers,
            format!("action={action}&attempt={}", job.create_key),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let text = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let text = std::str::from_utf8(&text).unwrap();
        assert!(text.contains("Подтвердите отсутствие VPS"));
        assert!(!text.contains("Serverspace"));
        assert_eq!(
            state
                .inv
                .active_serverscamp_job()
                .await
                .unwrap()
                .unwrap()
                .data,
            row.data
        );
        writer.abort();
    }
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
        disk_gb: None,
        clouding: None,
        serverspace: None,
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
    record_original_dns(&mut job);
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

const CLOUDING_SOURCE: &str = "fixtureSource";
const CLOUDING_CANDIDATE: &str = "fixtureCandidate";
const CLOUDING_CREATE_ACTION: &str = "fixtureCreateAction";
const CLOUDING_DELETE_ACTION: &str = "fixtureDeleteAction";

#[tokio::test]
async fn serverscamp_discard_checks_live_and_recorded_ipv4_ownership_and_requires_an_active_ip() {
    let dir = tempdir().unwrap();
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    record_candidate(&mut job, CANDIDATE.into());
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let owned_ip = Ipv4Addr::new(93, 184, 216, 34);
    let free_ip = Ipv4Addr::new(93, 184, 216, 35);
    let mut other = job.source.clone();
    other.id = ServerId("other-node".into());
    other.address = owned_ip.to_string();
    state.inv.add_server(&other).await.unwrap();

    let mut vm = json!({
        "vps_uuid": CANDIDATE,
        "name": job.name,
        "plan_id": job.plan,
        "image": job.image,
        "status": "running",
        "ipv4": owned_ip,
    });
    provider
        .details
        .lock()
        .unwrap()
        .insert(CANDIDATE.into(), vm.clone());
    let error = wait_for_candidate(&state, &row, &mut job, &api)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("already belongs to a node in the inventory")
    );
    assert!(job.candidate_ip.is_none());

    job.phase = Phase::Discard;
    for (recorded, reported, message) in [
        (None, Some(owned_ip), "belongs to a node in the inventory"),
        (
            Some(owned_ip),
            Some(free_ip),
            "belongs to a node in the inventory",
        ),
        (None, None, "did not confirm the candidate IPv4"),
    ] {
        job.candidate_ip = recorded;
        vm["ipv4"] = json!(reported);
        provider
            .details
            .lock()
            .unwrap()
            .insert(CANDIDATE.into(), vm.clone());
        let error = discard_candidate(&state, &mut row, &api, &mut job)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        assert!(provider.deletions.lock().unwrap().is_empty());
    }

    vm["status"] = json!("stopped");
    provider
        .details
        .lock()
        .unwrap()
        .insert(CANDIDATE.into(), vm);
    discard_candidate(&state, &mut row, &api, &mut job)
        .await
        .unwrap();
    assert_eq!(*provider.deletions.lock().unwrap(), [CANDIDATE]);
    writer.abort();
}

fn clouding_job() -> Job {
    let mut job = queued_job();
    job.source.hoster = "clouding".into();
    job.source_vps = CLOUDING_SOURCE.into();
    job.clouding = Some(
        serde_json::from_value(json!({
            "disk_gb": 15, "hostname": "edge.example.test", "firewall_ids": ["fixtureFirewall"],
            "strict_ddos": false, "backups": null,
        }))
        .unwrap(),
    );
    job.hourly_eur = Some(0.002);
    job.ssh_key = Some(SshKeyId::Clouding("fixtureKey".into()));
    job.first_request = None;
    job
}

#[test]
fn manual_clouding_route_verifier_override_does_not_affect_shared_checks() {
    let settings = |name: &str| match name {
        "VPNCTLD_CLOUDING_REPLACEMENT_HELPER" => Some("/fixture/local-probe".into()),
        "VPNCTLD_SERVERSCAMP_HELPER" => Some("/fixture/shared-probe".into()),
        _ => None,
    };
    let mut job = clouding_job();
    let shared = PathBuf::from("/fixture/shared-probe");
    let manual = PathBuf::from("/fixture/local-probe");
    assert_eq!(probe::runner_path(Some(&job), settings), manual);
    job.source.jump_via = Some(ServerId("fixture-gateway".into()));
    assert_eq!(probe::runner_path(Some(&job), settings), manual);
    assert_eq!(probe::runner_path(None, settings), shared);

    let shared_only =
        |name: &str| (name == "VPNCTLD_SERVERSCAMP_HELPER").then(|| shared.as_os_str().to_owned());
    assert_eq!(probe::runner_path(Some(&job), shared_only), shared);
    job.source.jump_via = None;
    job.automatic_route = Some(Ipv4Addr::new(192, 0, 2, 10));
    assert_eq!(probe::runner_path(Some(&job), settings), shared);
    assert_eq!(probe::runner_path(Some(&queued_job()), settings), shared);
}

fn clouding_server(job: &Job, id: &str, ip: &str) -> Value {
    json!({
        "id": id, "name": job.name, "flavor": job.plan, "image": {"id": job.image},
        "status": "Active", "powerState": "Running", "volumeSizeGb": 15,
        "hostname": "edge.example.test", "features": [], "vpcPorts": [],
        "publicPorts": [{"ipAddress": ip, "firewalls": [{"id": "fixtureFirewall"}]}],
    })
}

fn clouding_action(id: &str, kind: &str, status: &str, resource: &str) -> Value {
    json!({"id": id, "status": status, "type": kind, "resourceId": resource, "resourceType": "server"})
}

fn listed_delete(id: &str, status: &str, requested_at: i64) -> Value {
    let mut action = clouding_action(id, "delete", status, CLOUDING_SOURCE);
    let started = chrono::DateTime::from_timestamp(requested_at, 0).unwrap();
    action["startedAt"] = json!(started.to_rfc3339());
    if matches!(status, "errored" | "completed") {
        action["completedAt"] = json!(started.to_rfc3339());
    }
    action
}

struct CloudingFixture {
    orders: Vec<(Option<String>, Value)>,
    deletions: Vec<String>,
    list: Vec<Value>,
    source: Option<Value>,
    candidate: Option<Value>,
    create_response: (StatusCode, Value),
    create_action: Option<Value>,
    delete_action: Option<Value>,
    delete_status: StatusCode,
    delete_body: Option<Value>,
    disconnect_delete: bool,
    action_pages: Vec<Vec<Value>>,
    action_history_total: Option<usize>,
    action_reads: Vec<(String, usize)>,
    quote_hourly: f64,
}

impl Default for CloudingFixture {
    fn default() -> Self {
        Self {
            orders: vec![],
            deletions: vec![],
            list: vec![],
            source: None,
            candidate: None,
            create_response: (StatusCode::GATEWAY_TIMEOUT, Value::Null),
            create_action: None,
            delete_action: None,
            delete_status: StatusCode::ACCEPTED,
            delete_body: None,
            disconnect_delete: false,
            action_pages: vec![vec![]],
            action_history_total: None,
            action_reads: vec![],
            quote_hourly: 0.002,
        }
    }
}

async fn clouding_fixture(fixture: CloudingFixture) -> (Api, Arc<Mutex<CloudingFixture>>) {
    use axum::routing::post;

    type Fixture = Arc<Mutex<CloudingFixture>>;
    let provider = Arc::new(Mutex::new(fixture));
    let router = Router::new()
        .route(
            "/v1/servers",
            get(|State(provider): State<Fixture>| async move {
                let provider = provider.lock().unwrap();
                Json(json!({"values": provider.list, "links": {"next": null}, "meta": {"total": provider.list.len()}}))
            })
            .post(|State(provider): State<Fixture>, headers: HeaderMap, Json(order): Json<Value>| async move {
                let mut provider = provider.lock().unwrap();
                let key = headers.get("idempotency-key").map(|key| key.to_str().unwrap().to_owned());
                provider.orders.push((key, order));
                (provider.create_response.0, Json(provider.create_response.1.clone()))
            }),
        )
        .route(
            "/v1/servers/{id}",
            get(|State(provider): State<Fixture>, Path(id): Path<String>| async move {
                let provider = provider.lock().unwrap();
                let vm = match id.as_str() {
                    CLOUDING_SOURCE => provider.source.as_ref(),
                    CLOUDING_CANDIDATE => provider.candidate.as_ref(),
                    _ => None,
                };
                fixture_resource(vm)
            })
            .delete(|State(provider): State<Fixture>, Path(id): Path<String>| async move {
                let mut provider = provider.lock().unwrap();
                let status = provider.delete_status;
                provider.deletions.push(id.clone());
                if provider.disconnect_delete {
                    let error = std::io::Error::other("fixture interrupted the response");
                    let body = axum::body::Body::from_stream(tokio_stream::iter([
                        Err::<axum::body::Bytes, _>(error),
                    ]));
                    return (status, body).into_response();
                }
                let body = provider.delete_body.clone().unwrap_or_else(|| {
                    clouding_action(CLOUDING_DELETE_ACTION, "delete", "inProgress", &id)
                });
                (status, Json(body)).into_response()
            }),
        )
        .route("/v1/servers/{id}/actions", get(|State(provider): State<Fixture>, Path(id): Path<String>,
            Query(query): Query<std::collections::HashMap<String, usize>>| async move {
            let mut provider = provider.lock().unwrap();
            let page = query["page"];
            assert_eq!(query["pageSize"], 200);
            provider.action_reads.push((id, page));
            let actions = &provider.action_pages[page - 1];
            let total = provider.action_history_total.unwrap_or_else(|| {
                provider.action_pages.iter().map(Vec::len).sum()
            });
            let next = (page < provider.action_pages.len()).then_some("https://example.invalid/do-not-follow");
            Json(json!({"actions": actions, "links": {"next": next}, "meta": {"total": total}}))
        }))
        .route("/v1/actions/{id}", get(|State(provider): State<Fixture>, Path(id): Path<String>| async move {
            let provider = provider.lock().unwrap();
            let action = match id.as_str() {
                CLOUDING_CREATE_ACTION => provider.create_action.as_ref(),
                CLOUDING_DELETE_ACTION => provider.delete_action.as_ref(),
                _ => None,
            };
            fixture_resource(action)
        }))
        .route("/v1/images/{id}", get(|Path(id): Path<String>| async move {
            Json(json!({"id": id, "minimumSizeGb": 10, "accessMethods": {"sshKey": "optional", "password": "optional"}}))
        }))
        .route("/v1/account/limits/server", get(|| async { Json(json!({"name": "server", "usage": 1, "limit": 2})) }))
        .route("/v1/servers/cost", post(|State(provider): State<Fixture>| async move {
            Json(json!({"pricePerHour": provider.lock().unwrap().quote_hourly, "pricePerMonthApprox": 1.50}))
        }))
        .with_state(Arc::clone(&provider));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Api::fixture_for(Provider::Clouding, listener.local_addr().unwrap()).unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (api, provider)
}

fn fixture_resource(resource: Option<&Value>) -> (StatusCode, Json<Value>) {
    resource.map_or((StatusCode::NOT_FOUND, Json(Value::Null)), |resource| {
        (StatusCode::OK, Json(resource.clone()))
    })
}

pub(super) async fn job_state(
    path: &FsPath,
    job: &Job,
) -> (AppState, ServersCampJob, tokio::task::JoinHandle<()>) {
    let inv = SqliteInventory::open(path).await.unwrap();
    inv.add_server(&job.source).await.unwrap();
    let row = ServersCampJob {
        server_id: job.source.id.clone(),
        data: serde_json::to_string(job).unwrap(),
        active: true,
        held: false,
    };
    assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    (state, row, writer)
}

async fn resume_clouding_removal(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
) -> ServersCampJob {
    job.error = Some("Fixture paused removal.".into());
    save(state, row, job, row.held).await.unwrap();
    let response = web::submit(
        State(state.clone()),
        Path(job.source.id.0.clone()),
        HeaderMap::new(),
        format!("action=resume&attempt={}", job.create_key),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    *job = decode(&row).unwrap();
    row
}

#[tokio::test]
async fn clouding_gateway_and_source_pin_drift_block_paid_intent_for_a_confirmed_source() {
    for automatic_route in [None, Some(Ipv4Addr::new(198, 51, 100, 2))] {
        for source_drift in [false, true] {
            let dir = tempdir().unwrap();
            let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
                .await
                .unwrap();
            let fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            let mut job = clouding_job();
            job.automatic_route = automatic_route;
            job.source.address = "93.184.216.34".into();
            job.source.trusted_host_fingerprint = Some(fingerprint.into());
            let mut gateway = job.source.clone();
            gateway.id = ServerId("fixture-gateway".into());
            gateway.address = "10.0.0.9".into();
            inv.add_server(&gateway).await.unwrap();
            job.source.jump_via = Some(gateway.id.clone());
            inv.add_server(&job.source).await.unwrap();
            job.source_jump = inv.resolve_jump_host(&job.source).await.unwrap();
            assert!(job.source_confirmed && job.source_jump.is_some());
            let mut row = ServersCampJob {
                server_id: job.source.id.clone(),
                data: serde_json::to_string(&job).unwrap(),
                active: true,
                held: false,
            };
            assert!(inv.save_serverscamp_job(&row, None).await.unwrap());
            let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
            original_source(&state, &job).await.unwrap();
            let changed = if source_drift {
                &job.source.id
            } else {
                &gateway.id
            };
            state
                .inv
                .update_trusted_fingerprint(
                    changed,
                    "SHA256:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
                .await
                .unwrap();
            let (api, provider) = clouding_fixture(CloudingFixture::default()).await;

            let error = submit_order(&state, &mut row, &mut job, &api)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                if source_drift {
                    "The original SSH endpoint changed."
                } else {
                    "The original SSH gateway changed."
                }
            );
            assert!(provider.lock().unwrap().orders.is_empty());
            let stored = state.inv.active_serverscamp_job().await.unwrap().unwrap();
            assert!(decode(&stored).unwrap().first_request.is_none() && !stored.held);
            let source = state.inv.get_server(&job.source.id).await.unwrap().unwrap();
            assert_eq!(source.jump_via, Some(gateway.id));
            writer.abort();
        }
    }
}

#[tokio::test]
async fn clouding_lost_response_and_delayed_listing_do_not_repeat_paid_post_after_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inventory.db");
    let mut job = clouding_job();
    let (api, provider) = clouding_fixture(CloudingFixture::default()).await;
    let (state, mut row, writer) = job_state(&path, &job).await;
    let mut stale_row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut stale_job = job.clone();
    submit_order(&state, &mut row, &mut job, &api)
        .await
        .unwrap();
    assert!(
        submit_order(&state, &mut stale_row, &mut stale_job, &api)
            .await
            .is_err()
    );
    drop(state);
    writer.abort();
    let _ = writer.await;

    let inv = SqliteInventory::open(&path).await.unwrap();
    let mut row = inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut job = decode(&row).unwrap();
    let first_request = job.first_request.unwrap();
    assert!(job.candidate_vps.is_none());
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    create(&state, &mut row, &mut job, &api).await.unwrap();
    assert!(job.phase == Phase::Create);
    assert_eq!(job.first_request, Some(first_request));

    let mut listed = clouding_server(&job, CLOUDING_CANDIDATE, "192.0.2.11");
    let mut unnamed = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    unnamed["name"] = json!("");
    provider.lock().unwrap().list = vec![unnamed];
    let error = create(&state, &mut row, &mut job, &api).await.unwrap_err();
    assert!(error.to_string().contains("names of all listed VPS"));
    assert!(job.candidate_vps.is_none());
    listed["volumeSizeGb"] = json!(10);
    provider.lock().unwrap().list = vec![listed.clone()];
    assert!(create(&state, &mut row, &mut job, &api).await.is_err());
    assert!(job.candidate_vps.is_none());
    listed["volumeSizeGb"] = json!(15);
    provider.lock().unwrap().list = vec![listed];
    create(&state, &mut row, &mut job, &api).await.unwrap();
    let persisted = decode(&state.inv.active_serverscamp_job().await.unwrap().unwrap()).unwrap();
    assert!(persisted.phase == Phase::Wait);
    assert_eq!(persisted.first_request, Some(first_request));
    assert_eq!(persisted.candidate_vps.as_deref(), Some(CLOUDING_CANDIDATE));
    let provider = provider.lock().unwrap();
    assert_eq!(provider.orders.len(), 1);
    assert_eq!(provider.orders[0].0, None);
    assert_eq!(provider.orders[0].1["name"], json!(job.name));
    writer.abort();
}

#[tokio::test]
async fn clouding_accepted_order_waits_for_detail_and_rejects_wrong_action_or_candidate() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    let mut candidate = clouding_server(&job, CLOUDING_CANDIDATE, "192.0.2.11");
    let mut accepted = candidate.clone();
    accepted["action"] = clouding_action(
        CLOUDING_CREATE_ACTION,
        "create",
        "inProgress",
        CLOUDING_CANDIDATE,
    );
    let (api, provider) = clouding_fixture(CloudingFixture {
        create_response: (StatusCode::ACCEPTED, accepted),
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    submit_order(&state, &mut row, &mut job, &api)
        .await
        .unwrap();
    let row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut job = decode(&row).unwrap();
    assert_eq!(
        job.create_action_id.as_deref(),
        Some(CLOUDING_CREATE_ACTION)
    );
    wait_for_candidate(&state, &row, &mut job, &api)
        .await
        .unwrap();
    assert!(job.phase == Phase::Wait);
    job.wait_until = Utc::now().timestamp() - 1;
    assert!(
        wait_for_candidate(&state, &row, &mut job, &api)
            .await
            .unwrap_err()
            .to_string()
            .contains("still provisioning")
    );
    job.wait_until = Utc::now().timestamp() + POLL_LIMIT;
    for (status, resource) in [
        ("completed", CLOUDING_SOURCE),
        ("errored", CLOUDING_CANDIDATE),
    ] {
        provider.lock().unwrap().create_action = Some(clouding_action(
            CLOUDING_CREATE_ACTION,
            "create",
            status,
            resource,
        ));
        assert!(
            wait_for_candidate(&state, &row, &mut job, &api)
                .await
                .is_err()
        );
        assert!(job.phase == Phase::Wait);
    }
    provider.lock().unwrap().create_action = Some(clouding_action(
        CLOUDING_CREATE_ACTION,
        "create",
        "completed",
        CLOUDING_CANDIDATE,
    ));
    wait_for_candidate(&state, &row, &mut job, &api)
        .await
        .unwrap();
    assert!(job.phase == Phase::Wait);

    candidate["name"] = json!("other-attempt");
    provider.lock().unwrap().candidate = Some(candidate.clone());
    assert!(
        wait_for_candidate(&state, &row, &mut job, &api)
            .await
            .unwrap_err()
            .to_string()
            .contains("candidate identity changed")
    );
    candidate["name"] = json!(job.name);
    candidate["publicPorts"][0]["firewalls"][0]["id"] = json!("differentFirewall");
    provider.lock().unwrap().candidate = Some(candidate.clone());
    assert!(
        wait_for_candidate(&state, &row, &mut job, &api)
            .await
            .unwrap_err()
            .to_string()
            .contains("candidate settings changed")
    );
    candidate["publicPorts"][0]["firewalls"][0]["id"] = json!("fixtureFirewall");
    provider.lock().unwrap().candidate = Some(candidate.clone());
    assert!(
        wait_for_candidate(&state, &row, &mut job, &api)
            .await
            .unwrap_err()
            .to_string()
            .contains("requires a public IPv4")
    );
    candidate["publicPorts"][0]["ipAddress"] = json!("93.184.216.35");
    provider.lock().unwrap().candidate = Some(candidate);
    wait_for_candidate(&state, &row, &mut job, &api)
        .await
        .unwrap();
    assert!(job.phase == Phase::Stage);
    assert_eq!(job.candidate_ip, Some(Ipv4Addr::new(93, 184, 216, 35)));
    assert_eq!(provider.lock().unwrap().orders.len(), 1);
    writer.abort();
}

#[tokio::test]
async fn clouding_quote_and_source_profile_drift_stop_before_ordering() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    let mut source = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    source["publicPorts"][0]["firewalls"][0]["id"] = json!("changedFirewall");
    let (api, provider) = clouding_fixture(CloudingFixture {
        quote_hourly: 0.003,
        source: Some(source),
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let (wrong_provider, wrong_fixture) = fixture_provider(false).await;
    assert!(
        create(&state, &mut row, &mut job, &wrong_provider)
            .await
            .is_err()
    );
    assert!(wrong_fixture.orders.lock().unwrap().is_empty());
    job.credential_id = "different-fixture-credential".into();
    assert!(create(&state, &mut row, &mut job, &api).await.is_err());
    job.credential_id = api.credential_id().into();
    let error = create(&state, &mut row, &mut job, &api).await.unwrap_err();
    assert!(error.to_string().contains("price changed"));
    provider.lock().unwrap().quote_hourly = 0.002;
    let error = create(&state, &mut row, &mut job, &api).await.unwrap_err();
    assert!(error.to_string().contains("confirm the original VPS"));
    assert!(job.first_request.is_none());
    assert!(provider.lock().unwrap().orders.is_empty());
    writer.abort();
}

#[tokio::test]
async fn clouding_retirement_restarts_with_readback_until_the_original_is_removed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inventory.db");
    let mut job = clouding_job();
    job.phase = Phase::Retire;
    let source = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    let (api, provider) = clouding_fixture(CloudingFixture {
        source: Some(source.clone()),
        list: vec![source],
        delete_action: Some(clouding_action(
            CLOUDING_DELETE_ACTION,
            "delete",
            "inProgress",
            CLOUDING_SOURCE,
        )),
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&path, &job).await;
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert_eq!(
        job.retire_action_id.as_deref(),
        Some(CLOUDING_DELETE_ACTION)
    );
    drop(state);
    writer.abort();
    let _ = writer.await;

    let inv = SqliteInventory::open(&path).await.unwrap();
    let mut row = inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut job = decode(&row).unwrap();
    assert!(job.retire_requested_at.is_some());
    assert_eq!(
        job.retire_action_id.as_deref(),
        Some(CLOUDING_DELETE_ACTION)
    );
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    provider.lock().unwrap().delete_action = Some(clouding_action(
        CLOUDING_DELETE_ACTION,
        "delete",
        "completed",
        CLOUDING_SOURCE,
    ));
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    provider.lock().unwrap().delete_action = Some(clouding_action(
        CLOUDING_DELETE_ACTION,
        "delete",
        "errored",
        CLOUDING_SOURCE,
    ));
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    provider.lock().unwrap().delete_action = None;
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    provider.lock().unwrap().source = None;
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    provider.lock().unwrap().list.clear();
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);
    writer.abort();
}

#[tokio::test]
async fn clouding_delete_error_keeps_the_intent_without_sending_another_delete() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    job.phase = Phase::Retire;
    let source = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    let (api, provider) = clouding_fixture(CloudingFixture {
        source: Some(source),
        delete_status: StatusCode::GATEWAY_TIMEOUT,
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    let mut row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut job = decode(&row).unwrap();
    assert!(job.retire_requested_at.is_some());
    assert!(job.retire_action_id.is_none());
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);
    writer.abort();
}

#[tokio::test]
async fn clouding_lost_delete_reply_recovers_the_action_after_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inventory.db");
    let mut job = clouding_job();
    job.phase = Phase::Retire;
    let source = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    let (api, provider) = clouding_fixture(CloudingFixture {
        source: Some(source.clone()),
        list: vec![source],
        delete_body: Some(Value::Null),
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&path, &job).await;
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    let requested_at = job.retire_requested_at.unwrap();
    assert!(job.retire_action_id.is_none());
    drop(state);
    writer.abort();
    let _ = writer.await;

    let inv = SqliteInventory::open(&path).await.unwrap();
    let mut row = inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut job = decode(&row).unwrap();
    let (state, writer) = crate::make_app_state_for_tests(inv, Arc::new(Registry::new()));
    let action = listed_delete(CLOUDING_DELETE_ACTION, "inProgress", requested_at - 2);
    {
        let mut provider = provider.lock().unwrap();
        provider.action_pages = vec![
            vec![listed_delete(
                "fixtureOldAction",
                "errored",
                requested_at - 60,
            )],
            vec![action.clone()],
        ];
        provider.delete_action = Some(action);
    }
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    let row_on_disk = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let persisted = decode(&row_on_disk).unwrap();
    assert_eq!(persisted.retire_requested_at, Some(requested_at));
    assert_eq!(
        persisted.retire_action_id.as_deref(),
        Some(CLOUDING_DELETE_ACTION)
    );
    {
        let mut provider = provider.lock().unwrap();
        assert_eq!(
            provider.action_reads,
            [
                (String::from(CLOUDING_SOURCE), 1),
                (String::from(CLOUDING_SOURCE), 2)
            ]
        );
        provider.delete_action = Some(listed_delete(
            CLOUDING_DELETE_ACTION,
            "completed",
            requested_at,
        ));
    }
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    {
        let mut provider = provider.lock().unwrap();
        provider.source = None;
        provider.list.clear();
    }
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);
    writer.abort();
}

#[tokio::test]
async fn clouding_transport_error_requires_a_complete_history_and_resume_to_retry_once() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    job.source.id = ServerId("fixture-clouding-timeout".into());
    job.phase = Phase::Retire;
    let source = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    let (api, provider) = clouding_fixture(CloudingFixture {
        source: Some(source),
        disconnect_delete: true,
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    let err = delete_source(&state, &mut row, &api, &mut job)
        .await
        .unwrap_err();
    assert!(matches!(
        err.to_string().as_str(),
        "Clouding API connection failed." | "Clouding API response was interrupted."
    ));
    row = resume_clouding_removal(&state, &row, &mut job).await;
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert!(job.retire_retry == RetireRetry::Available);
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);

    let expired = Utc::now().timestamp() - POLL_LIMIT - 1;
    job.retire_requested_at = Some(expired);
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);
    row = resume_clouding_removal(&state, &row, &mut job).await;
    provider.lock().unwrap().action_history_total = Some(1);
    let err = delete_source(&state, &mut row, &api, &mut job)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("inconsistent listing"));
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);
    provider.lock().unwrap().action_history_total = None;
    row = resume_clouding_removal(&state, &row, &mut job).await;
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    assert_eq!(
        provider.lock().unwrap().deletions,
        [CLOUDING_SOURCE, CLOUDING_SOURCE]
    );
    let mut row = state.inv.active_serverscamp_job().await.unwrap().unwrap();
    let mut job = decode(&row).unwrap();
    assert!(job.retire_retry == RetireRetry::Used);
    assert!(job.retire_requested_at.unwrap() > expired);
    assert!(job.retire_action_id.is_none());

    job.retire_requested_at = Some(expired);
    row = persist(&state, &row, &job, row.held).await.unwrap();
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    assert_eq!(
        provider.lock().unwrap().deletions,
        [CLOUDING_SOURCE, CLOUDING_SOURCE]
    );
    row = resume_clouding_removal(&state, &row, &mut job).await;
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    assert_eq!(
        provider.lock().unwrap().deletions,
        [CLOUDING_SOURCE, CLOUDING_SOURCE, CLOUDING_SOURCE]
    );
    writer.abort();
}

#[tokio::test]
async fn clouding_confirmed_failed_delete_can_retry_only_with_the_saved_credential_and_vps() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    job.source.id = ServerId("fixture-clouding-failed".into());
    job.phase = Phase::Retire;
    let requested_at = Utc::now().timestamp() - 10;
    job.retire_requested_at = Some(requested_at);
    job.retire_action_id = Some(CLOUDING_DELETE_ACTION.into());
    let action = listed_delete(CLOUDING_DELETE_ACTION, "errored", requested_at);
    let source = clouding_server(&job, CLOUDING_SOURCE, &job.source.address);
    let changed_source = clouding_server(&job, CLOUDING_SOURCE, "192.0.2.12");
    let (api, provider) = clouding_fixture(CloudingFixture {
        source: Some(changed_source),
        delete_action: Some(action.clone()),
        action_pages: vec![vec![action]],
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    assert!(
        delete_source(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    row = resume_clouding_removal(&state, &row, &mut job).await;
    job.credential_id = "different-fixture-credential".into();
    let err = delete_source(&state, &mut row, &api, &mut job)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("credential changed"));
    assert!(provider.lock().unwrap().action_reads.is_empty());
    job.credential_id = api.credential_id().into();
    let err = delete_source(&state, &mut row, &api, &mut job)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("source identity changed"));
    assert!(provider.lock().unwrap().deletions.is_empty());

    {
        let mut provider = provider.lock().unwrap();
        provider.source = Some(source);
        provider.delete_body = Some(clouding_action(
            "fixtureRetryAction",
            "delete",
            "pending",
            CLOUDING_SOURCE,
        ));
    }
    row = resume_clouding_removal(&state, &row, &mut job).await;
    assert!(
        !delete_source(&state, &mut row, &api, &mut job)
            .await
            .unwrap()
    );
    assert_eq!(job.retire_action_id.as_deref(), Some("fixtureRetryAction"));
    assert_eq!(provider.lock().unwrap().deletions, [CLOUDING_SOURCE]);
    writer.abort();
}

#[tokio::test]
async fn clouding_discard_deletes_only_the_unpublished_candidate_and_closes_the_attempt() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    job.first_request = Some(Utc::now().timestamp());
    record_candidate(&mut job, CLOUDING_CANDIDATE.into());
    job.phase = Phase::Discard;
    job.probe_pending = true;
    let mut vm = clouding_server(&job, CLOUDING_CANDIDATE, "192.0.2.11");
    vm["name"] = json!("other-attempt");
    let (api, provider) = clouding_fixture(CloudingFixture {
        candidate: Some(vm.clone()),
        ..Default::default()
    })
    .await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    job.dns_intent = true;
    assert!(
        discard_candidate(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    job.dns_intent = false;
    assert!(
        discard_candidate(&state, &mut row, &api, &mut job)
            .await
            .is_err()
    );
    assert!(provider.lock().unwrap().deletions.is_empty());
    provider.lock().unwrap().candidate = None;
    discard_candidate(&state, &mut row, &api, &mut job)
        .await
        .unwrap();
    assert!(job.phase == Phase::Discard);
    vm["name"] = json!(job.name);
    provider.lock().unwrap().candidate = Some(vm);
    let mut other = job.source.clone();
    other.id = ServerId("other-node".into());
    other.address = "192.0.2.11".into();
    state.inv.add_server(&other).await.unwrap();
    let error = discard_candidate(&state, &mut row, &api, &mut job)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("belongs to a node in the inventory")
    );
    assert!(provider.lock().unwrap().deletions.is_empty());
    state.inv.remove_server(&other.id).await.unwrap();
    discard_candidate(&state, &mut row, &api, &mut job)
        .await
        .unwrap();
    assert!(job.phase == Phase::Discard);
    assert!(job.retire_action_id.is_some());
    discard_candidate(&state, &mut row, &api, &mut job)
        .await
        .unwrap();
    provider.lock().unwrap().candidate = None;
    discard_candidate(&state, &mut row, &api, &mut job)
        .await
        .unwrap();
    let stored = state
        .inv
        .serverscamp_job(&job.source.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.active && !stored.held);
    let persisted = decode(&stored).unwrap();
    assert!(persisted.phase == Phase::Cancelled && !persisted.probe_pending);
    assert_eq!(persisted.create_key, job.create_key);
    let provider = provider.lock().unwrap();
    assert_eq!(provider.deletions, [CLOUDING_CANDIDATE]);
    assert!(provider.orders.is_empty());
    writer.abort();
}

#[tokio::test]
async fn clouding_automatic_start_cancels_if_the_outage_cannot_be_confirmed() {
    let dir = tempdir().unwrap();
    let mut job = clouding_job();
    job.automatic_route = Some(Ipv4Addr::new(192, 0, 2, 10));
    job.automatic_ports = vec![443];
    let (api, provider) = clouding_fixture(CloudingFixture::default()).await;
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    state
        .inv
        .record_vpn_stats(
            &job.source.id,
            &[vpnctl_inventory::VpnStatsDelta {
                user_id: None,
                upload_bytes: 0,
                download_bytes: 0,
                active_connections: 0,
            }],
        )
        .await
        .unwrap();
    create(&state, &mut row, &mut job, &api).await.unwrap();
    let stored = state
        .inv
        .serverscamp_job(&job.source.id)
        .await
        .unwrap()
        .unwrap();
    let persisted = decode(&stored).unwrap();
    assert!(persisted.phase == Phase::Cancelled && persisted.first_request.is_none());
    assert_eq!(
        persisted.error.as_deref(),
        Some("No VPN ports could be verified.")
    );
    assert!(!stored.active && !stored.held);
    assert!(provider.lock().unwrap().orders.is_empty());
    writer.abort();
}

fn running_candidate(job: &mut Job, provider: &ServersCampFixture) -> Ipv4Addr {
    let ip = Ipv4Addr::new(93, 184, 216, 35);
    job.candidate_vps = Some(CANDIDATE.into());
    provider.details.lock().unwrap().insert(
        CANDIDATE.into(),
        json!({
            "vps_uuid": CANDIDATE, "name": job.name, "plan_id": job.plan,
            "image": job.image, "status": "running", "ipv4": ip,
        }),
    );
    ip
}

#[tokio::test]
async fn stage_entry_persists_the_first_key_deadline_across_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inventory.db");
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    job.phase = Phase::Wait;
    job.wait_until = Utc::now().timestamp() + POLL_LIMIT;
    let ip = running_candidate(&mut job, &provider);
    let (state, row, writer) = job_state(&path, &job).await;
    let before = Utc::now().timestamp();
    wait_for_candidate(&state, &row, &mut job, &api)
        .await
        .unwrap();
    let deadline = job.stage_pin_deadline.unwrap();
    assert!((before + 120..=Utc::now().timestamp() + 120).contains(&deadline));
    drop(state);
    writer.abort();
    let _ = writer.await;
    let inv = SqliteInventory::open(&path).await.unwrap();
    let saved = decode(&inv.active_serverscamp_job().await.unwrap().unwrap()).unwrap();
    assert!(saved.phase == Phase::Stage);
    assert_eq!(saved.candidate_ip, Some(ip));
    assert!(saved.candidate_pin.is_none());
    assert_eq!(saved.stage_pin_deadline, Some(deadline));
    assert_eq!(saved.wait_until, job.wait_until);
    assert_eq!(saved.create_key, job.create_key);
    assert!(provider.orders.lock().unwrap().is_empty());
}

#[test]
fn only_an_unavailable_first_key_can_wait_until_the_deadline() {
    use stage::PinError::{Fatal, Unavailable};
    use vpnctl_host_fingerprint::Error;
    assert_eq!(
        stage::PinError::from(Error::KeyscanEmpty {
            host: "fixture".into(),
            port: 22
        }),
        Unavailable
    );
    assert_eq!(
        stage::PinError::from(Error::KeyscanFailed {
            host: "fixture".into(),
            port: 22,
            code: Some(1),
            stderr: String::new(),
        }),
        Unavailable
    );
    assert_eq!(stage::PinError::from(Error::KeygenFailed(Some(1))), Fatal);
    let mut job = queued_job();
    job.phase = Phase::Stage;
    let mut legacy: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
    assert!(apply_initial_pin(&mut legacy, 0, Err(Unavailable)).is_err());
    job.stage_pin_deadline = Some(1_000);
    assert!(!apply_initial_pin(&mut job, 910, Err(Unavailable)).unwrap());
    assert!(!apply_initial_pin(&mut job, 999, Err(Unavailable)).unwrap());
    assert_eq!(job.stage_pin_deadline, Some(1_000));
    assert!(apply_initial_pin(&mut job, 999, Err(Fatal)).is_err());
    assert!(apply_initial_pin(&mut job, 1_000, Err(Unavailable)).is_err());
    assert!(job.candidate_pin.is_none());
    assert!(apply_initial_pin(&mut job, 1_001, Ok("first".into())).unwrap());
    assert!(job.stage_pin_deadline.is_none());
    assert!(apply_initial_pin(&mut job, 1_002, Ok("other".into())).is_err());
    assert_eq!(job.candidate_pin.as_deref(), Some("first"));
}

#[tokio::test]
async fn first_key_retry_does_not_mask_provider_or_inventory_conflicts() {
    let dir = tempdir().unwrap();
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    job.phase = Phase::Stage;
    let ip = running_candidate(&mut job, &provider);
    job.candidate_ip = Some(ip);
    job.stage_pin_deadline = Some(Utc::now().timestamp() + STAGE_PIN_WINDOW);
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    provider.details.lock().unwrap().get_mut(CANDIDATE).unwrap()["name"] = json!("other-attempt");
    let error = advance(&state, &mut row, &mut job, &api).await.unwrap_err();
    assert!(error.to_string().contains("candidate identity changed"));
    running_candidate(&mut job, &provider);
    let mut other = job.source.clone();
    other.id = ServerId("other-node".into());
    other.address = ip.to_string();
    state.inv.add_server(&other).await.unwrap();
    let error = advance(&state, &mut row, &mut job, &api).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("already belongs to a node in the inventory")
    );
    assert!(job.candidate_pin.is_none());
    assert!(provider.orders.lock().unwrap().is_empty());
    writer.abort();
}

#[tokio::test]
async fn stage_keeps_an_existing_pin_without_restarting_the_host_key_window() {
    let dir = tempdir().unwrap();
    let (api, provider) = fixture_provider(false).await;
    let mut job = queued_job();
    job.phase = Phase::Stage;
    let ip = running_candidate(&mut job, &provider);
    job.candidate_ip = Some(ip);
    let pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    job.candidate_pin = Some(pin.into());
    let (state, mut row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
    advance(&state, &mut row, &mut job, &api).await.unwrap();
    let saved = decode(&state.inv.active_serverscamp_job().await.unwrap().unwrap()).unwrap();
    assert_eq!(saved.candidate_pin.as_deref(), Some(pin));
    assert!(saved.stage_pin_deadline.is_none());
    assert!(saved.probe_pending);
    assert!(provider.orders.lock().unwrap().is_empty());
    writer.abort();
}

#[test]
fn legacy_serverscamp_job_keeps_its_numeric_key_and_retry_state() {
    let mut job = serde_json::to_value(queued_job()).unwrap();
    let fields = job.as_object_mut().unwrap();
    for field in [
        "hourly_eur",
        "clouding",
        "serverspace_profile",
        "serverspace_monthly",
        "serverspace_source",
        "serverspace_create_vps",
        "serverspace_create_rejected",
        "bootstrap_key_fingerprint",
        "create_action_id",
        "retire_action_id",
        "retire_requested_at",
        "retire_retry",
    ] {
        fields.remove(field);
    }
    let row = ServersCampJob {
        server_id: ServerId("fixture-edge".into()),
        data: job.to_string(),
        active: true,
        held: false,
    };
    let job = decode(&row).unwrap();
    assert!(matches!(job.ssh_key, Some(SshKeyId::ServersCamp(42))));
    assert!(job.first_request.is_some() && job.phase == Phase::Create);
    assert!(job.clouding.is_none() && job.hourly_eur.is_none() && job.source_jump.is_none());
    assert!(job.retire_retry == RetireRetry::Available);
    assert!(job.serverspace_profile.is_none() && job.serverspace_monthly.is_none());
}

#[test]
fn replacement_can_verify_source_through_another_pinned_single_hop() {
    let pin = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut source = queued_job().source;
    source.trusted_host_fingerprint = Some(pin.into());
    source.jump_via = Some(ServerId("old-gateway".into()));
    let gateway = Server {
        id: ServerId("healthy-gateway".into()),
        address: "192.0.2.11".into(),
        jump_via: None,
        ..source.clone()
    };

    let route = replacement_jump_route(&source, &gateway).unwrap();
    assert_eq!(route.host, gateway.address);
    assert_eq!(route.jump_fingerprint, pin);
    assert_eq!(route.target_fingerprint, pin);
    assert_eq!(source.jump_via, Some(ServerId("old-gateway".into())));

    for invalid in [
        source.clone(),
        Server {
            address: source.address.clone(),
            ..gateway.clone()
        },
        Server {
            trusted_host_fingerprint: None,
            ..gateway.clone()
        },
        Server {
            jump_via: Some(ServerId("nested".into())),
            ..gateway
        },
    ] {
        assert!(replacement_jump_route(&source, &invalid).is_none());
    }
}

#[test]
fn serverscamp_approval_can_outlive_a_gateway_change_without_accepting_a_new_host() {
    let approved = queued_job().source;
    let mut current = approved.clone();
    current.jump_via = Some(ServerId("gateway".into()));
    assert!(same_source_identity(&current, &approved));
    assert!(!same_source(&current, &approved));

    current.trusted_host_fingerprint =
        Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
    assert!(!same_source_identity(&current, &approved));
}

#[test]
fn automatic_source_recovery_needs_previous_proof_when_ssh_is_unreachable() {
    for previously_verified in [false, true] {
        let mut failures = SourceSshFailures::default();
        failures.record(SshAccessFailure::Timeout).unwrap();
        failures.record(SshAccessFailure::Connection).unwrap();
        assert_eq!(
            failures.finish(previously_verified).is_ok(),
            previously_verified
        );
    }

    let mut failures = SourceSshFailures::default();
    failures.record(SshAccessFailure::Authentication).unwrap();
    assert!(failures.finish(true).is_err());
    assert!(
        SourceSshFailures::default()
            .record(SshAccessFailure::HostKey)
            .is_err()
    );
}

#[test]
fn an_alternate_gateway_login_failure_is_not_a_source_credential_failure() {
    let gateway = PinnedJumpRoute {
        host: "192.0.2.11".into(),
        user: "root".into(),
        port: 22,
        jump_fingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        target_fingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA".into(),
    };
    assert_eq!(
        source_ssh_failure(
            "pinned jump scan via 192.0.2.11:22 failed: Permission denied (publickey)",
            Some(&gateway),
        ),
        SshAccessFailure::Connection
    );
    assert_eq!(
        source_ssh_failure(
            "root@192.0.2.10: Permission denied (publickey)",
            Some(&gateway)
        ),
        SshAccessFailure::Authentication
    );
    assert_eq!(
        source_ssh_failure(
            "target host 192.0.2.10:22 did not present its pinned host key",
            Some(&gateway)
        ),
        SshAccessFailure::HostKey
    );
}
