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
const CLOUDING_CREATE_ACTION: &str = "fixtureCreateAction";
const CLOUDING_DELETE_ACTION: &str = "fixtureDeleteAction";
const CLOUDING_CANDIDATE: &str = "fixtureCandidate";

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
