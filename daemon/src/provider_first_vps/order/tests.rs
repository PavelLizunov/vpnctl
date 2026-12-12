#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::pending;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

use tempfile::TempDir;
use tokio::sync::Notify;
use vpnctl_core::Server;

use super::*;

const KEY: &str = "SHA256:fixture-controller-key";
const HOST_KEY: &str = "SHA256:fixture-server-host-key";

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap()
}

async fn enqueue(
    inventory: &SqliteInventory,
    approval: OrderApproval,
) -> Result<OrderState, OrderError> {
    approve(inventory, approval, Utc::now().timestamp() + 600).await
}

fn approval(provider: ProviderKind) -> OrderApproval {
    OrderApproval {
        nonce: vpnctl_crypto::gen_uuid(),
        provider,
        identity: AccountIdentity {
            account: "fixture-account".into(),
            credential_fingerprint: "fixture-credential-fingerprint".into(),
        },
        request: OrderRequest {
            location: "fixture-location".into(),
            image: "debian-12".into(),
            vcpu_millis: if provider == ProviderKind::Clouding {
                500
            } else {
                1000
            },
            ram_mib: 1024,
            boot_mib: 20_480,
            bandwidth_mbps: (provider == ProviderKind::Serverspace).then_some(100),
            clouding_firewall: (provider == ProviderKind::Clouding).then(|| CloudingFirewall {
                id: "fixture-firewall".into(),
                revision: "fixture-firewall-revision".into(),
            }),
            ssh_key_id: "fixture-ssh-key-id".into(),
        },
        quote: OrderQuote {
            amount: "4.50".into(),
            currency: "EUR".into(),
            interval: match provider {
                ProviderKind::Clouding => "hourly",
                ProviderKind::Serverspace => "monthly_equivalent_billed_per_10_minutes",
            }
            .into(),
        },
        ssh_key_fingerprint: KEY.into(),
        ssh_jump: None,
    }
}

fn receipt() -> ProviderIds {
    ProviderIds {
        resource_id: Some("resource-1".into()),
        action_id: Some("action-1".into()),
    }
}

fn observed(state: &OrderState) -> ProviderResource {
    ProviderResource {
        id: "resource-1".into(),
        name: state.attempt.as_ref().unwrap().name.clone(),
        request: state.approval.request.clone(),
        public_ipv4: Some(Ipv4Addr::new(8, 8, 4, 4)),
    }
}

enum SendMode {
    Accepted,
    Ambiguous,
    Interrupted,
}

struct FakeProvider<'a> {
    db: &'a SqliteInventory,
    approval: OrderApproval,
    quotes: AtomicUsize,
    sends: AtomicUsize,
    reads: AtomicUsize,
    send_mode: SendMode,
    entered: Notify,
    quote_error: Mutex<Option<StepError>>,
    read_back: Mutex<Result<Observation, StepError>>,
}

impl<'a> FakeProvider<'a> {
    fn new(db: &'a SqliteInventory, approval: &OrderApproval, send_mode: SendMode) -> Self {
        Self {
            db,
            approval: approval.clone(),
            quotes: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            send_mode,
            entered: Notify::new(),
            quote_error: Mutex::new(None),
            read_back: Mutex::new(Ok(Observation::Pending(ProviderIds::default()))),
        }
    }

    fn returns(&self, outcome: Observation) {
        *self.read_back.lock().unwrap() = Ok(outcome);
    }
}

#[async_trait]
impl OrderProvider for FakeProvider<'_> {
    fn kind(&self) -> ProviderKind {
        self.approval.provider
    }

    async fn identity(&self) -> Result<AccountIdentity, StepError> {
        Ok(self.approval.identity.clone())
    }

    async fn quote(&self, request: &OrderRequest) -> Result<OrderQuote, StepError> {
        self.quotes.fetch_add(1, Relaxed);
        assert_eq!(request, &self.approval.request);
        self.quote_error
            .lock()
            .unwrap()
            .map_or_else(|| Ok(self.approval.quote.clone()), Err)
    }

    async fn submit(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
    ) -> Result<ProviderIds, SubmitError> {
        self.sends.fetch_add(1, Relaxed);
        let intent = load(self.db, &approval.nonce).await.unwrap().unwrap();
        assert_eq!(intent.phase, OrderPhase::Submitting);
        assert_eq!(&intent.approval, approval);
        assert_eq!(intent.attempt.unwrap().name, attempt_name);
        self.entered.notify_one();
        match self.send_mode {
            SendMode::Accepted => Ok(receipt()),
            SendMode::Ambiguous => Err(SubmitError::Ambiguous),
            SendMode::Interrupted => pending().await,
        }
    }

    async fn observe(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
        ids: &ProviderIds,
    ) -> Result<Observation, StepError> {
        self.reads.fetch_add(1, Relaxed);
        let state = load(self.db, &approval.nonce).await.unwrap().unwrap();
        let attempt = state.attempt.unwrap();
        assert_eq!(attempt_name, attempt.name);
        assert_eq!(ids, &attempt.ids);
        self.read_back.lock().unwrap().clone()
    }
}

struct FakePlatform<'a> {
    db: &'a SqliteInventory,
    fingerprint: &'static str,
    reject_jump: bool,
    ssh_ready: AtomicBool,
    interrupt_registration: AtomicBool,
    fail_deploy: AtomicBool,
    deploy_ids: Mutex<Vec<ServerId>>,
}

impl<'a> FakePlatform<'a> {
    fn new(db: &'a SqliteInventory) -> Self {
        Self {
            db,
            fingerprint: KEY,
            reject_jump: false,
            ssh_ready: AtomicBool::new(true),
            interrupt_registration: AtomicBool::new(false),
            fail_deploy: AtomicBool::new(false),
            deploy_ids: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl OrderPlatform for FakePlatform<'_> {
    async fn ssh_key_fingerprint(&self) -> Result<String, StepError> {
        Ok(self.fingerprint.into())
    }

    async fn verify_approval(&self, approval: &OrderApproval) -> Result<(), StepError> {
        if self.reject_jump {
            assert_eq!(approval.ssh_jump, Some(ServerId("approved-jump".into())));
            Err(StepError::SshUnavailable)
        } else {
            Ok(())
        }
    }

    async fn verify_ssh(
        &self,
        approval: &OrderApproval,
        resource: &ProviderResource,
    ) -> Result<SshReady, StepError> {
        assert_eq!(approval.ssh_key_fingerprint, KEY);
        assert_eq!(resource.id, "resource-1");
        if self.ssh_ready.load(Relaxed) {
            Ok(SshReady {
                host_key: HOST_KEY.into(),
                route: None,
            })
        } else {
            Err(StepError::SshUnavailable)
        }
    }

    async fn register(
        &self,
        id: &ServerId,
        approval: &OrderApproval,
        resource: &ProviderResource,
        ssh: &SshReady,
    ) -> Result<(), StepError> {
        let state = load(self.db, &approval.nonce).await.unwrap().unwrap();
        assert_eq!(state.selected_server_id.as_ref(), Some(id));
        assert_eq!(state.phase, OrderPhase::Registering);
        let address = resource.public_ipv4.unwrap().to_string();
        match self.db.get_server(id).await.unwrap() {
            None => {
                self.db
                    .add_server(&Server {
                        id: id.clone(),
                        address,
                        ssh_port: 22,
                        ssh_user: "root".into(),
                        enabled_protocols: vec![],
                        kernels: vec![],
                        trusted_host_fingerprint: Some(ssh.host_key.clone()),
                        hoster: "generic".into(),
                        jump_via: approval.ssh_jump.clone(),
                        usage_coefficient: 1.0,
                    })
                    .await
                    .unwrap();
            }
            Some(existing) => {
                assert_eq!(existing.address, address);
                assert_eq!(
                    existing.trusted_host_fingerprint.as_ref(),
                    Some(&ssh.host_key)
                );
                assert!(existing.enabled_protocols.is_empty());
            }
        }
        if self.interrupt_registration.load(Relaxed) {
            Err(StepError::RegistrationFailed)
        } else {
            Ok(())
        }
    }

    async fn deploy(
        &self,
        id: &ServerId,
        _approval: &OrderApproval,
        _resource: &ProviderResource,
        _ssh: &SshReady,
    ) -> Result<(), StepError> {
        assert!(self.db.get_server(id).await.unwrap().is_some());
        self.deploy_ids.lock().unwrap().push(id.clone());
        if self.fail_deploy.load(Relaxed) {
            Err(StepError::DeploymentFailed)
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn approval_and_intent_are_durable_before_the_single_paid_send() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let other_connection = open(&dir).await;
    let approval = approval(ProviderKind::Clouding);
    let provider = FakeProvider::new(&other_connection, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    let order_id = &approval.nonce;
    let queued = enqueue(&db, approval.clone()).await.unwrap();

    assert_eq!(queued.phase, OrderPhase::Queued);
    assert_eq!(
        enqueue(&other_connection, approval.clone()).await.unwrap(),
        queued
    );
    let (left, left_row) = stored(&db, order_id).await.unwrap();
    let (right, right_row) = stored(&other_connection, order_id).await.unwrap();
    // Exercise the SQLite CAS independently of the same-process run guard.
    let now = Utc::now().timestamp();
    let (first, second) = tokio::join!(
        submit(&db, &left_row, left, &provider, &platform, || now),
        submit(
            &other_connection,
            &right_row,
            right,
            &provider,
            &platform,
            || now
        )
    );
    assert_ne!(first.is_ok(), second.is_ok());
    assert!(
        matches!(first, Err(OrderError::Conflict)) || matches!(second, Err(OrderError::Conflict))
    );
    assert_eq!(provider.sends.load(Relaxed), 1);

    let state = load(&db, order_id).await.unwrap().unwrap();
    assert_eq!(state.phase, OrderPhase::Reconciling);
    assert_eq!(state.attempt.as_ref().unwrap().ids, receipt());
    let row = db.provider_vps_order(order_id).await.unwrap().unwrap();
    assert_eq!(row.provider_vps_id.as_deref(), Some("resource-1"));
    assert!(row.server_id.is_none());
    assert_eq!(enqueue(&db, approval.clone()).await.unwrap(), state);

    let mut changed = approval;
    changed.quote.amount = "9.00".into();
    assert!(matches!(
        enqueue(&db, changed).await,
        Err(OrderError::Conflict)
    ));
}

#[tokio::test]
async fn price_credential_key_and_jump_checks_stop_before_the_intent() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    for expected in [
        StepError::AccountChanged,
        StepError::QuoteChanged,
        StepError::SshKeyChanged,
        StepError::SshUnavailable,
        StepError::CredentialUnavailable,
        StepError::ProfileUnavailable,
        StepError::InsufficientFunds,
    ] {
        let mut approval = approval(ProviderKind::Serverspace);
        if expected == StepError::SshUnavailable {
            approval.ssh_jump = Some(ServerId("approved-jump".into()));
        }
        let mut provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
        let mut platform = FakePlatform::new(&db);
        match expected {
            StepError::AccountChanged => {
                provider.approval.identity.credential_fingerprint = "rotated".into();
            }
            StepError::QuoteChanged => provider.approval.quote.amount = "20.00".into(),
            StepError::SshKeyChanged => platform.fingerprint = "different key",
            StepError::SshUnavailable => platform.reject_jump = true,
            _ => *provider.quote_error.lock().unwrap() = Some(expected),
        }

        enqueue(&db, approval.clone()).await.unwrap();
        let state = advance(&db, &approval.nonce, &provider, &platform)
            .await
            .unwrap();
        assert_eq!(state.phase, OrderPhase::PreflightFailed);
        assert_eq!(state.issue, Some(expected));
        assert!(state.attempt.is_none());
        assert_eq!(provider.sends.load(Relaxed), 0);
    }
}

#[tokio::test]
async fn transient_preflight_retry_survives_restart_and_sends_once() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Clouding);
    let id = &approval.nonce;
    let deadline = Utc::now().timestamp() + 300;
    approve(&db, approval.clone(), deadline).await.unwrap();
    let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    *provider.quote_error.lock().unwrap() = Some(StepError::Unavailable);

    let resume = resume_setup(&db, id, &provider, &platform).await.unwrap();
    assert_eq!(resume.phase, OrderPhase::Queued);
    assert_eq!(provider.quotes.load(Relaxed), 0);
    let queued = advance(&db, id, &provider, &platform).await.unwrap();
    assert_eq!(queued.phase, OrderPhase::Queued);
    assert_eq!(queued.preflight_retries, 1);
    assert_eq!(queued.issue, Some(StepError::Unavailable));
    assert!(queued.attempt.is_none());
    assert_eq!(provider.sends.load(Relaxed), 0);

    let restarted = open(&dir).await;
    assert_eq!(
        approve(&restarted, approval.clone(), deadline + 120)
            .await
            .unwrap(),
        queued
    );
    let provider = FakeProvider::new(&restarted, &approval, SendMode::Accepted);
    let sent = advance(&restarted, id, &provider, &platform).await.unwrap();
    assert_eq!(sent.phase, OrderPhase::Reconciling);
    assert_eq!(sent.quote_expires_at, Some(deadline));
    assert_eq!(sent.preflight_retries, 1);
    assert_eq!(sent.issue, None);
    assert_eq!(provider.sends.load(Relaxed), 1);
    resume_setup(&restarted, id, &provider, &platform)
        .await
        .unwrap();
    assert_eq!(provider.sends.load(Relaxed), 1);
    assert_eq!(provider.reads.load(Relaxed), 0);
}

#[tokio::test]
async fn transient_preflight_stops_at_retry_limit_or_expired_quote() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    for expires_during_retry in [false, true] {
        let approval = approval(ProviderKind::Serverspace);
        let id = &approval.nonce;
        let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
        let platform = FakePlatform::new(&db);
        *provider.quote_error.lock().unwrap() = Some(StepError::TimedOut);
        enqueue(&db, approval.clone()).await.unwrap();
        let retries = if expires_during_retry {
            1
        } else {
            MAX_PREFLIGHT_RETRIES
        };
        for count in 1..=retries {
            let queued = advance(&db, id, &provider, &platform).await.unwrap();
            assert_eq!(queued.phase, OrderPhase::Queued);
            assert_eq!(queued.preflight_retries, count);
            assert!(queued.attempt.is_none());
        }
        let (issue, quotes) = if expires_during_retry {
            let (mut state, row) = stored(&db, id).await.unwrap();
            state.quote_expires_at = Some(Utc::now().timestamp());
            save(&db, &row, state).await.unwrap();
            *provider.quote_error.lock().unwrap() = None;
            (StepError::QuoteExpired, retries)
        } else {
            (StepError::TimedOut, retries + 1)
        };
        let failed = advance(&db, id, &provider, &platform).await.unwrap();
        assert_eq!(failed.phase, OrderPhase::PreflightFailed);
        assert_eq!(failed.issue, Some(issue));
        assert!(failed.attempt.is_none());
        assert_eq!(
            advance(&db, id, &provider, &platform).await.unwrap(),
            failed
        );
        assert_eq!(provider.quotes.load(Relaxed), usize::from(quotes));
        assert_eq!(provider.sends.load(Relaxed), 0);
    }
}

#[tokio::test]
async fn quote_expiry_or_short_send_window_after_intent_save_fails_without_sending() {
    for (intent_lead, save_delay, issue) in [
        (1, 1, StepError::QuoteExpired),
        (
            100,
            SUBMISSION_WINDOW_SECONDS - STEP_TIMEOUT.as_secs() as i64,
            StepError::SendWindowElapsed,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let db = open(&dir).await;
        let approval = approval(ProviderKind::Clouding);
        let id = &approval.nonce;
        let deadline = 1_800_000_000;
        approve(&db, approval.clone(), deadline).await.unwrap();
        let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
        let platform = FakePlatform::new(&db);
        let (queued, row) = stored(&db, id).await.unwrap();
        let started = deadline - intent_lead;
        let mut times = [started, started, started + save_delay].into_iter();

        let failed = submit(&db, &row, queued, &provider, &platform, || {
            times.next().unwrap()
        })
        .await
        .unwrap();

        assert_eq!(failed.phase, OrderPhase::PreflightFailed);
        assert_eq!(failed.issue, Some(issue));
        assert_eq!(failed.quote_expires_at, Some(deadline));
        assert!(failed.attempt.is_none());
        assert_eq!(load(&db, id).await.unwrap(), Some(failed));
        assert!(db.active_provider_vps_orders().await.unwrap().is_empty());
        assert_eq!(provider.quotes.load(Relaxed), 1);
        assert_eq!(provider.sends.load(Relaxed), 0);
        let writes: Vec<_> = db
            .recent_audit(100)
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| {
                entry.action == "server.provider_vps.order"
                    && entry.target.as_deref() == Some(id.as_str())
            })
            .map(|entry| entry.payload.unwrap()["active"].as_bool().unwrap())
            .collect();
        assert_eq!(writes, [false, true, true]);
    }
}

#[tokio::test]
async fn legacy_queued_order_without_quote_deadline_requires_a_new_quote() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Clouding);
    let id = &approval.nonce;
    enqueue(&db, approval.clone()).await.unwrap();
    let (_, mut row) = stored(&db, id).await.unwrap();
    let mut data: serde_json::Value = serde_json::from_str(&row.data).unwrap();
    let fields = data.as_object_mut().unwrap();
    fields.remove("quote_expires_at").unwrap();
    fields.remove("preflight_retries").unwrap();
    let prior = std::mem::replace(&mut row.data, data.to_string());
    assert!(
        db.save_provider_vps_order(&row, Some(&prior))
            .await
            .unwrap()
    );
    let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    let state = advance(&db, id, &provider, &platform).await.unwrap();
    assert_eq!(state.phase, OrderPhase::PreflightFailed);
    assert_eq!(state.issue, Some(StepError::QuoteExpired));
    assert_eq!(state.preflight_retries, 0);
    assert_eq!(provider.quotes.load(Relaxed), 0);
    assert_eq!(provider.sends.load(Relaxed), 0);
}

#[tokio::test]
async fn ambiguous_restart_requires_the_exact_name_profile_and_pinned_login() {
    let dir = TempDir::new().unwrap();
    let original = open(&dir).await;
    let approval = approval(ProviderKind::Serverspace);
    let id = &approval.nonce;
    enqueue(&original, approval.clone()).await.unwrap();
    let provider = FakeProvider::new(&original, &approval, SendMode::Ambiguous);
    let platform = FakePlatform::new(&original);
    let ambiguous = advance(&original, id, &provider, &platform).await.unwrap();
    assert_eq!(ambiguous.phase, OrderPhase::Reconciling);
    assert_eq!(provider.sends.load(Relaxed), 1);
    assert_eq!(
        ambiguous.attempt.as_ref().unwrap().ids,
        ProviderIds::default()
    );

    let db = open(&dir).await;
    let recovered = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    let pending = advance(&db, id, &recovered, &platform).await.unwrap();
    assert_eq!(pending.phase, OrderPhase::Reconciling);

    let exact = observed(&ambiguous);
    let mut wrong = exact.clone();
    wrong.request.boot_mib += 1024;
    recovered.returns(Observation::Found(wrong));
    let mismatch = advance(&db, id, &recovered, &platform).await.unwrap();
    assert_eq!(mismatch.phase, OrderPhase::NeedsReconciliation);
    assert_eq!(mismatch.issue, Some(StepError::ResourceMismatch));
    assert!(mismatch.resource_id().is_none());

    let mut wrong = exact.clone();
    wrong.name.push_str("-other");
    recovered.returns(Observation::Found(wrong));
    let mismatch = reconcile(&db, id, &recovered).await.unwrap();
    assert_eq!(mismatch.issue, Some(StepError::ResourceMismatch));

    recovered.returns(Observation::Found(exact.clone()));
    let ready = reconcile(&db, id, &recovered).await.unwrap();
    assert_eq!(ready.phase, OrderPhase::AwaitingSsh);
    assert_eq!(ready.resource_id(), Some("resource-1"));
    platform.ssh_ready.store(false, Relaxed);
    let failed = advance(&db, id, &recovered, &platform).await.unwrap();
    assert_eq!(failed.phase, OrderPhase::AwaitingSsh);
    assert_eq!(failed.issue, Some(StepError::SshUnavailable));
    assert!(failed.selected_server_id.is_none());

    for _ in 1..MAX_SSH_POLLS {
        advance(&db, id, &recovered, &platform).await.unwrap();
    }
    let prior_reads = recovered.reads.load(Relaxed);
    advance(&db, id, &recovered, &platform).await.unwrap();
    assert_eq!(recovered.reads.load(Relaxed), prior_reads);

    let mut wrong_id = exact.clone();
    wrong_id.id = "another-resource".into();
    let mut wrong_profile = exact.clone();
    wrong_profile.request.boot_mib += 1024;
    for (outcome, issue) in [
        (Observation::NotListed(receipt()), StepError::Unavailable),
        (Observation::Found(wrong_id), StepError::ResourceMismatch),
        (
            Observation::Found(wrong_profile),
            StepError::ResourceMismatch,
        ),
    ] {
        recovered.returns(outcome);
        let refused = reconcile(&db, id, &recovered).await.unwrap();
        assert_eq!(refused.phase, OrderPhase::AwaitingSsh);
        assert_eq!(refused.ssh_polls, MAX_SSH_POLLS);
        assert_eq!(refused.issue, Some(issue));
    }

    recovered.returns(Observation::Found(exact));
    assert_eq!(reconcile(&db, id, &recovered).await.unwrap().ssh_polls, 0);
    platform.ssh_ready.store(true, Relaxed);
    let registering = advance(&db, id, &recovered, &platform).await.unwrap();
    assert_eq!(registering.phase, OrderPhase::Registering);
    let selected = registering.selected_server_id.unwrap();
    assert!(db.get_server(&selected).await.unwrap().is_none());

    platform.interrupt_registration.store(true, Relaxed);
    let interrupted = advance(&db, id, &recovered, &platform).await.unwrap();
    assert_eq!(interrupted.phase, OrderPhase::Registering);
    assert!(db.get_server(&selected).await.unwrap().is_some());
    assert!(
        db.provider_vps_order(id)
            .await
            .unwrap()
            .unwrap()
            .server_id
            .is_none()
    );

    let restarted_db = open(&dir).await;
    let restarted = FakePlatform::new(&restarted_db);
    let deploying = advance(&restarted_db, id, &recovered, &restarted)
        .await
        .unwrap();
    assert_eq!(deploying.phase, OrderPhase::Deploying);
    assert_eq!(deploying.selected_server_id.as_ref(), Some(&selected));
    assert_eq!(
        restarted_db
            .provider_vps_order(id)
            .await
            .unwrap()
            .unwrap()
            .server_id
            .as_ref(),
        Some(&selected)
    );
    restarted.fail_deploy.store(true, Relaxed);
    let failed = advance(&restarted_db, id, &recovered, &restarted)
        .await
        .unwrap();
    assert_eq!(failed.issue, Some(StepError::DeploymentFailed));
    assert_eq!(failed.phase, OrderPhase::Deploying);
    restarted.fail_deploy.store(false, Relaxed);
    let complete = advance(&restarted_db, id, &recovered, &restarted)
        .await
        .unwrap();
    assert_eq!(complete.phase, OrderPhase::Complete);
    assert_eq!(complete.selected_server_id.as_ref(), Some(&selected));
    assert_eq!(
        restarted.deploy_ids.lock().unwrap().as_slice(),
        &[selected.clone(), selected]
    );
    assert_eq!(recovered.sends.load(Relaxed), 0);
    assert!(
        restarted_db
            .active_provider_vps_orders()
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn interrupted_post_is_never_replayed_and_absence_requires_confirmation() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Clouding);
    let id = &approval.nonce;
    enqueue(&db, approval.clone()).await.unwrap();
    let provider = FakeProvider::new(&db, &approval, SendMode::Interrupted);
    let platform = FakePlatform::new(&db);
    {
        let worker = advance(&db, id, &provider, &platform);
        tokio::pin!(worker);
        tokio::select! {
            _ = provider.entered.notified() => {}
            result = &mut worker => panic!("the request unexpectedly completed: {result:?}"),
        }
    }
    let restarted_db = open(&dir).await;
    let restarted = FakeProvider::new(&restarted_db, &approval, SendMode::Accepted);
    let (mut state, row) = stored(&restarted_db, id).await.unwrap();
    assert_eq!(state.phase, OrderPhase::Submitting);
    let name = state.attempt().unwrap().name.clone();
    assert!(matches!(
        confirm_absent(&restarted_db, id, &restarted, &name).await,
        Err(OrderError::AbandonUnavailable)
    ));
    assert_eq!(restarted.reads.load(Relaxed), 0);

    // Simulate expiry of the durable send window without waiting on wall time.
    state.attempt.as_mut().unwrap().submit_until = 0;
    save(&restarted_db, &row, state).await.unwrap();
    for _ in 0..MAX_PROVIDER_POLLS {
        advance(&restarted_db, id, &restarted, &platform)
            .await
            .unwrap();
    }
    let unresolved = advance(&restarted_db, id, &restarted, &platform)
        .await
        .unwrap();
    assert_eq!(unresolved.phase, OrderPhase::NeedsReconciliation);
    assert_eq!(
        restarted.reads.load(Relaxed),
        usize::from(MAX_PROVIDER_POLLS)
    );

    assert_eq!(
        confirm_absent(&restarted_db, id, &restarted, &name)
            .await
            .unwrap()
            .phase,
        OrderPhase::NeedsReconciliation
    );
    restarted.returns(Observation::Absent);
    let found_absent = reconcile(&restarted_db, id, &restarted).await.unwrap();
    assert_eq!(found_absent.phase, OrderPhase::NeedsReconciliation);
    let closed = confirm_absent(&restarted_db, id, &restarted, &name)
        .await
        .unwrap();
    assert_eq!(closed.phase, OrderPhase::ConfirmedAbsent);
    assert_eq!(
        enqueue(&restarted_db, approval.clone()).await.unwrap(),
        closed
    );
    assert_eq!(provider.sends.load(Relaxed), 1);
    assert_eq!(restarted.sends.load(Relaxed), 0);

    let mut fresh = approval;
    fresh.nonce = vpnctl_crypto::gen_uuid();
    assert_eq!(
        enqueue(&restarted_db, fresh).await.unwrap().phase,
        OrderPhase::Queued
    );
}

#[tokio::test]
async fn not_listed_closes_only_once_after_explicit_confirmation_and_fresh_read() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Clouding);
    let id = &approval.nonce;
    let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    enqueue(&db, approval.clone()).await.unwrap();
    let sent = advance(&db, id, &provider, &platform).await.unwrap();
    let name = sent.attempt().unwrap().name.clone();
    provider.returns(Observation::NotListed(receipt()));
    for _ in 0..MAX_PROVIDER_POLLS {
        advance(&db, id, &provider, &platform).await.unwrap();
    }
    let (mut state, row) = stored(&db, id).await.unwrap();
    assert_eq!(state.phase, OrderPhase::NeedsReconciliation);
    assert!(row.active);
    let eligible_at = state.attempt().unwrap().submit_until + ABANDON_DELAY_SECONDS;
    assert!(!state.can_confirm_absence(eligible_at - 1));
    assert!(state.can_confirm_absence(eligible_at));
    let reads = provider.reads.load(Relaxed);
    assert!(matches!(
        confirm_absent(&db, id, &provider, &name).await,
        Err(OrderError::AbandonUnavailable)
    ));
    assert_eq!(provider.reads.load(Relaxed), reads);

    state.attempt.as_mut().unwrap().submit_until = Utc::now().timestamp() - ABANDON_DELAY_SECONDS;
    save(&db, &row, state).await.unwrap();
    assert!(matches!(
        confirm_absent(&db, id, &provider, &format!("{name} ")).await,
        Err(OrderError::AttemptNameMismatch)
    ));
    assert_eq!(provider.reads.load(Relaxed), reads);
    assert_eq!(
        reconcile(&db, id, &provider).await.unwrap().phase,
        OrderPhase::NeedsReconciliation
    );

    let mut wrong_account = FakeProvider::new(&db, &approval, SendMode::Accepted);
    wrong_account.approval.identity.credential_fingerprint = "rotated".into();
    let state = confirm_absent(&db, id, &wrong_account, &name)
        .await
        .unwrap();
    assert_eq!(state.issue, Some(StepError::AccountChanged));
    assert_eq!(state.phase, OrderPhase::NeedsReconciliation);
    assert_eq!(wrong_account.reads.load(Relaxed), 0);

    for (outcome, issue) in [
        (
            Ok(Observation::Pending(receipt())),
            StepError::ReconciliationRequired,
        ),
        (Err(StepError::Unavailable), StepError::Unavailable),
        (Ok(Observation::Rejected), StepError::ReconciliationRequired),
        (
            Ok(Observation::NotListed(ProviderIds {
                resource_id: Some("another-resource".into()),
                action_id: None,
            })),
            StepError::ResourceMismatch,
        ),
    ] {
        *provider.read_back.lock().unwrap() = outcome;
        let state = confirm_absent(&db, id, &provider, &name).await.unwrap();
        assert_eq!(state.phase, OrderPhase::NeedsReconciliation);
        assert_eq!(state.issue, Some(issue));
        assert_eq!(state.resource_id(), Some("resource-1"));
    }

    provider.returns(Observation::NotListed(receipt()));
    let other_db = open(&dir).await;
    let (first, second) = tokio::join!(
        confirm_absent(&db, id, &provider, &name),
        confirm_absent(&other_db, id, &provider, &name),
    );
    assert_ne!(first.is_ok(), second.is_ok());
    assert_eq!(first.or(second).unwrap().phase, OrderPhase::ConfirmedAbsent);
    assert!(db.active_provider_vps_orders().await.unwrap().is_empty());
    let audit = db.recent_audit(100).await.unwrap();
    let close_entries = audit
        .iter()
        .filter(|entry| {
            entry.action == "server.provider_vps.order"
                && entry.target.as_deref() == Some(id.as_str())
                && entry
                    .payload
                    .as_ref()
                    .and_then(|payload| payload["active"].as_bool())
                    == Some(false)
        })
        .count();
    assert_eq!(close_entries, 1);
    assert_eq!(provider.sends.load(Relaxed), 1);
}

#[tokio::test]
async fn explicit_close_resumes_the_saved_vps_when_the_fresh_read_finds_it() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Serverspace);
    let id = &approval.nonce;
    let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    enqueue(&db, approval.clone()).await.unwrap();
    advance(&db, id, &provider, &platform).await.unwrap();
    let (mut state, row) = stored(&db, id).await.unwrap();
    state.phase = OrderPhase::NeedsReconciliation;
    state.attempt.as_mut().unwrap().submit_until = Utc::now().timestamp() - ABANDON_DELAY_SECONDS;
    let attempt = state.attempt().unwrap().clone();
    let exact = observed(&state);
    save(&db, &row, state).await.unwrap();
    provider.returns(Observation::Found(exact.clone()));

    let resumed = confirm_absent(&db, id, &provider, &attempt.name)
        .await
        .unwrap();
    assert_eq!(resumed.phase, OrderPhase::AwaitingSsh);
    assert_eq!(resumed.attempt, Some(attempt));
    assert_eq!(resumed.resource, Some(exact));
    assert_eq!(provider.sends.load(Relaxed), 1);
}

async fn age_attempt(db: &SqliteInventory, id: &str) -> OrderState {
    let (mut state, row) = stored(db, id).await.unwrap();
    state.phase = OrderPhase::NeedsReconciliation;
    state.attempt.as_mut().unwrap().submit_until = Utc::now().timestamp() - ABANDON_DELAY_SECONDS;
    save(db, &row, state).await.unwrap()
}

#[tokio::test]
async fn conflicting_submit_receipt_preserves_the_action_and_blocks_operator_closure() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let platform = FakePlatform::new(&db);
    let original = approval(ProviderKind::Serverspace);
    let provider = FakeProvider::new(&db, &original, SendMode::Accepted);
    enqueue(&db, original.clone()).await.unwrap();
    advance(&db, &original.nonce, &provider, &platform)
        .await
        .unwrap();
    let previous = age_attempt(&db, &original.nonce).await;
    provider.returns(Observation::NotListed(receipt()));
    let closed = confirm_absent(
        &db,
        &original.nonce,
        &provider,
        &previous.attempt().unwrap().name,
    )
    .await
    .unwrap();
    assert_eq!(closed.phase, OrderPhase::ConfirmedAbsent);

    let mut next = original.clone();
    next.nonce = vpnctl_crypto::gen_uuid();
    let provider = FakeProvider::new(&db, &next, SendMode::Accepted);
    enqueue(&db, next.clone()).await.unwrap();
    let state = advance(&db, &next.nonce, &provider, &platform)
        .await
        .unwrap();
    assert_eq!(state.phase, OrderPhase::NeedsReconciliation);
    assert_eq!(state.issue, Some(StepError::ResourceMismatch));
    assert_eq!(state.resource_id(), None);
    assert_eq!(
        state.attempt().unwrap().ids.action_id.as_deref(),
        Some("action-1")
    );

    let reopened = open(&dir).await;
    let aged = age_attempt(&reopened, &next.nonce).await;
    *provider.read_back.lock().unwrap() = Err(StepError::Unavailable);
    let state = close_by_operator(
        &reopened,
        &next.nonce,
        &provider,
        &aged.attempt().unwrap().name,
        true,
    )
    .await
    .unwrap();
    assert_eq!(state.phase, OrderPhase::NeedsReconciliation);
    assert!(state.operator_closure_blocked());
    assert_eq!(
        load(&reopened, &original.nonce).await.unwrap().unwrap(),
        closed
    );
    assert_eq!(provider.sends.load(Relaxed), 1);
}

#[tokio::test]
async fn operator_closure_requires_old_exact_attested_attempt_and_is_audited_once() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Clouding);
    let id = &approval.nonce;
    let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    enqueue(&db, approval.clone()).await.unwrap();
    advance(&db, id, &provider, &platform).await.unwrap();
    let (mut recent, row) = stored(&db, id).await.unwrap();
    recent.phase = OrderPhase::NeedsReconciliation;
    let name = recent.attempt().unwrap().name.clone();
    save(&db, &row, recent).await.unwrap();
    assert!(matches!(
        close_by_operator(&db, id, &provider, &name, true).await,
        Err(OrderError::AbandonUnavailable)
    ));

    let old = age_attempt(&db, id).await;
    assert!(matches!(
        close_by_operator(&db, id, &provider, &format!("{name} "), true).await,
        Err(OrderError::AttemptNameMismatch)
    ));
    assert!(matches!(
        close_by_operator(&db, id, &provider, &name, false).await,
        Err(OrderError::AttestationRequired)
    ));
    assert_eq!(provider.reads.load(Relaxed), 0);
    assert_eq!(load(&db, id).await.unwrap(), Some(old.clone()));

    let mut rotated = FakeProvider::new(&db, &approval, SendMode::Accepted);
    rotated.approval.identity.account = "clouding:rotated-account-scope".into();
    rotated.approval.identity.credential_fingerprint = "rotated".into();
    let mut fresh = rotated.approval.clone();
    fresh.nonce = vpnctl_crypto::gen_uuid();
    assert!(matches!(
        enqueue(&db, fresh.clone()).await,
        Err(OrderError::Conflict)
    ));

    // A different credential cannot attest via the provider API.
    rotated.returns(Observation::NotListed(receipt()));
    let api_only = confirm_absent(&db, id, &rotated, &name).await.unwrap();
    assert_eq!(api_only.phase, OrderPhase::NeedsReconciliation);
    assert_eq!(api_only.issue, Some(StepError::AccountChanged));

    let other_db = open(&dir).await;
    let (left, left_row) = stored(&db, id).await.unwrap();
    let (right, right_row) = stored(&other_db, id).await.unwrap();
    let (first, second) = tokio::join!(
        read_back(&db, &left_row, left, &rotated, Some(Closure::Operator)),
        read_back(
            &other_db,
            &right_row,
            right,
            &rotated,
            Some(Closure::Operator)
        ),
    );
    assert_ne!(first.is_ok(), second.is_ok());
    let closed = first.or(second).unwrap();
    assert_eq!(closed.phase, OrderPhase::OperatorClosed);
    assert_eq!(closed.approval, approval);
    assert_eq!(closed.attempt, old.attempt);
    assert_eq!(closed.quote_expires_at, old.quote_expires_at);
    assert_eq!(load(&other_db, id).await.unwrap(), Some(closed));
    assert!(matches!(
        close_by_operator(&db, id, &rotated, &name, true).await,
        Err(OrderError::AbandonUnavailable)
    ));
    assert_eq!(rotated.reads.load(Relaxed), 0);
    assert_eq!(rotated.sends.load(Relaxed), 0);
    let audit = db.recent_audit(100).await.unwrap();
    let closure = audit
        .iter()
        .filter(|entry| {
            entry.target.as_deref() == Some(id.as_str())
                && entry
                    .payload
                    .as_ref()
                    .and_then(|payload| payload["active"].as_bool())
                    == Some(false)
        })
        .collect::<Vec<_>>();
    assert_eq!(closure.len(), 1);
    assert_eq!(
        closure[0].action,
        "server.provider_vps.order.operator_closed"
    );
    assert_eq!(enqueue(&db, fresh).await.unwrap().phase, OrderPhase::Queued);
}

#[tokio::test]
async fn operator_closure_preserves_new_ids_from_an_inconclusive_read() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Serverspace);
    let id = &approval.nonce;
    let provider = FakeProvider::new(&db, &approval, SendMode::Ambiguous);
    let platform = FakePlatform::new(&db);
    enqueue(&db, approval.clone()).await.unwrap();
    advance(&db, id, &provider, &platform).await.unwrap();
    let job = age_attempt(&db, id).await;
    provider.returns(Observation::ReadFailed {
        ids: receipt(),
        present: false,
        issue: StepError::Unavailable,
    });
    let closed = close_by_operator(&db, id, &provider, &job.attempt().unwrap().name, true)
        .await
        .unwrap();
    assert_eq!(closed.phase, OrderPhase::OperatorClosed);
    assert_eq!(closed.attempt().unwrap().ids, receipt());
    assert_eq!(provider.reads.load(Relaxed), 1);
    assert_eq!(provider.sends.load(Relaxed), 1);
}

#[tokio::test]
async fn operator_closure_veto_survives_later_unavailable_api_reads() {
    for expected_issue in [
        StepError::ResourceMismatch,
        StepError::ProviderPresence,
        StepError::Unavailable,
    ] {
        let dir = TempDir::new().unwrap();
        let db = open(&dir).await;
        let approval = approval(ProviderKind::Serverspace);
        let id = &approval.nonce;
        let provider = FakeProvider::new(&db, &approval, SendMode::Ambiguous);
        let platform = FakePlatform::new(&db);
        enqueue(&db, approval.clone()).await.unwrap();
        advance(&db, id, &provider, &platform).await.unwrap();
        let job = age_attempt(&db, id).await;
        let name = &job.attempt().unwrap().name;
        let mut incomplete = observed(&job);
        incomplete.public_ipv4 = None;
        let (outcome, expected_id) = match expected_issue {
            StepError::ResourceMismatch => (Err(StepError::ResourceMismatch), None),
            StepError::ProviderPresence => (Ok(Observation::Found(incomplete)), Some("resource-1")),
            _ => (
                Ok(Observation::ReadFailed {
                    ids: receipt(),
                    present: true,
                    issue: StepError::Unavailable,
                }),
                Some("resource-1"),
            ),
        };
        *provider.read_back.lock().unwrap() = outcome;
        let vetoed = close_by_operator(&db, id, &provider, name, true)
            .await
            .unwrap();
        assert_eq!(vetoed.phase, OrderPhase::NeedsReconciliation);
        assert_eq!(vetoed.issue, Some(expected_issue));
        assert_eq!(vetoed.resource_id(), expected_id);
        assert!(vetoed.operator_closure_blocked());

        let reopened = open(&dir).await;
        *provider.read_back.lock().unwrap() = Err(StepError::Unavailable);
        let still_open = close_by_operator(&reopened, id, &provider, name, true)
            .await
            .unwrap();
        assert_eq!(still_open.phase, OrderPhase::NeedsReconciliation);
        assert!(still_open.operator_closure_blocked());
        assert_eq!(still_open.resource_id(), expected_id);

        provider.returns(Observation::NotListed(receipt()));
        let closed = close_by_operator(&reopened, id, &provider, name, true)
            .await
            .unwrap();
        assert_eq!(closed.phase, OrderPhase::ConfirmedAbsent);
    }
}

#[tokio::test]
async fn rotated_serverspace_key_reads_only_the_recorded_project_and_resumes_the_same_vps() {
    let dir = TempDir::new().unwrap();
    let db = open(&dir).await;
    let approval = approval(ProviderKind::Serverspace);
    let id = &approval.nonce;
    let provider = FakeProvider::new(&db, &approval, SendMode::Accepted);
    let platform = FakePlatform::new(&db);
    enqueue(&db, approval.clone()).await.unwrap();
    advance(&db, id, &provider, &platform).await.unwrap();
    let job = age_attempt(&db, id).await;
    let name = &job.attempt().unwrap().name;

    let mut rotated = FakeProvider::new(&db, &approval, SendMode::Accepted);
    rotated.approval.identity.credential_fingerprint = "rotated".into();
    rotated.approval.identity.account = "different-project".into();
    rotated.returns(Observation::NotListed(receipt()));
    let mismatch = confirm_absent(&db, id, &rotated, name).await.unwrap();
    assert_eq!(mismatch.issue, Some(StepError::AccountChanged));
    assert_eq!(mismatch.phase, OrderPhase::NeedsReconciliation);
    assert_eq!(rotated.reads.load(Relaxed), 0);

    rotated.approval.identity.account = approval.identity.account.clone();
    let exact = observed(&job);
    rotated.returns(Observation::Found(exact.clone()));
    let resumed = close_by_operator(&db, id, &rotated, name, true)
        .await
        .unwrap();
    assert_eq!(resumed.phase, OrderPhase::AwaitingSsh);
    assert_eq!(resumed.approval, approval);
    assert_eq!(resumed.resource, Some(exact));
    assert_eq!(resumed.attempt, job.attempt);
    assert_eq!(rotated.sends.load(Relaxed), 0);
    assert_eq!(rotated.reads.load(Relaxed), 1);
}
