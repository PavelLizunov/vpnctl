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

async fn age_attempt(db: &SqliteInventory, id: &str) -> OrderState {
    let (mut state, row) = stored(db, id).await.unwrap();
    state.phase = OrderPhase::NeedsReconciliation;
    state.attempt.as_mut().unwrap().submit_until = Utc::now().timestamp() - ABANDON_DELAY_SECONDS;
    save(db, &row, state).await.unwrap()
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
