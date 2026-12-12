use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use vpnctl_core::{PinnedJumpRoute, ServerId};
use vpnctl_inventory::{ProviderVpsOrder, SqliteInventory, SqliteInventoryError};

const VERSION: u8 = 1;
const MAX_PREFLIGHT_RETRIES: u8 = 3;
const MAX_PROVIDER_POLLS: u8 = 20;
const MAX_SSH_POLLS: u8 = 20;
const STEP_TIMEOUT: Duration = Duration::from_secs(30);
const SUBMISSION_WINDOW_SECONDS: i64 = 60;
const ABANDON_DELAY_SECONDS: i64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProviderKind {
    Clouding,
    Serverspace,
}

impl ProviderKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Clouding => "clouding",
            Self::Serverspace => "serverspace",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AccountIdentity {
    pub(crate) account: String,
    pub(crate) credential_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderRequest {
    pub(crate) location: String,
    pub(crate) image: String,
    pub(crate) vcpu_millis: u32,
    pub(crate) ram_mib: u32,
    pub(crate) boot_mib: u32,
    pub(crate) bandwidth_mbps: Option<u32>,
    #[serde(default)]
    pub(crate) clouding_firewall: Option<CloudingFirewall>,
    pub(crate) ssh_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CloudingFirewall {
    pub(crate) id: String,
    pub(crate) revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderQuote {
    pub(crate) amount: String,
    pub(crate) currency: String,
    pub(crate) interval: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderApproval {
    pub(crate) nonce: String,
    pub(crate) provider: ProviderKind,
    pub(crate) identity: AccountIdentity,
    pub(crate) request: OrderRequest,
    pub(crate) quote: OrderQuote,
    pub(crate) ssh_key_fingerprint: String,
    pub(crate) ssh_jump: Option<ServerId>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProviderIds {
    pub(crate) resource_id: Option<String>,
    pub(crate) action_id: Option<String>,
}

impl ProviderIds {
    fn merged(&self, other: Self) -> Result<Self, StepError> {
        fn merge_id(
            old: &Option<String>,
            new: Option<String>,
        ) -> Result<Option<String>, StepError> {
            match (old.as_deref(), new.as_deref()) {
                (_, Some(id)) if id.trim().is_empty() => Err(StepError::ResourceMismatch),
                (Some(old), Some(new)) if old != new => Err(StepError::ResourceMismatch),
                _ => Ok(new.or_else(|| old.clone())),
            }
        }
        Ok(Self {
            resource_id: merge_id(&self.resource_id, other.resource_id)?,
            action_id: merge_id(&self.action_id, other.action_id)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProviderResource {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) request: OrderRequest,
    pub(crate) public_ipv4: Option<Ipv4Addr>,
}

#[derive(Debug, Clone)]
pub(crate) enum Observation {
    /// The read could not confirm absence or a live task or resource.
    Pending(ProviderIds),
    /// An exact candidate or a live or successful create was observed.
    Present(ProviderIds),
    /// Preserve evidence learned before a later read failed.
    ReadFailed {
        ids: ProviderIds,
        present: bool,
        issue: StepError,
    },
    Found(ProviderResource),
    /// A complete, same-account inventory read found neither the exact
    /// attempt name nor the known resource, with no active or successful task.
    NotListed(ProviderIds),
    /// Authoritative absence of the attempt, including any known task and ID.
    #[allow(dead_code, reason = "Current adapters provide inventory evidence only")]
    Absent,
    /// Definitive provider rejection without a created VPS.
    #[allow(
        dead_code,
        reason = "Current adapters report rejection during submission"
    )]
    Rejected,
}

impl Observation {
    pub(crate) fn unresolved(ids: ProviderIds, present: bool) -> Self {
        if present {
            Self::Present(ids)
        } else {
            Self::Pending(ids)
        }
    }

    pub(crate) fn try_other_reads<T>(
        read: Result<Option<T>, StepError>,
        read_issue: &mut Option<StepError>,
    ) -> Result<Option<T>, StepError> {
        match read {
            Err(issue) if inconclusive_read_issue(issue) => {
                *read_issue = Some(issue);
                Ok(None)
            }
            read => read,
        }
    }

    pub(crate) fn retain_evidence(
        result: Result<Self, StepError>,
        prior: &ProviderIds,
        ids: ProviderIds,
        present: bool,
    ) -> Result<Self, StepError> {
        match result {
            Err(issue) if present || ids != *prior => Ok(Self::ReadFailed {
                ids,
                present,
                issue,
            }),
            result => result,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SshReady {
    pub(crate) host_key: String,
    #[serde(default)]
    pub(crate) route: Option<PinnedJumpRoute>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StepError {
    #[error("The provider is temporarily unavailable.")]
    Unavailable,
    #[error("The provider credentials are missing or lack permission.")]
    CredentialUnavailable,
    #[error("The provider account or credential changed since approval.")]
    AccountChanged,
    #[error("The provider quote changed since approval.")]
    QuoteChanged,
    #[error("The approved provider quote expired.")]
    QuoteExpired,
    #[error("The order send window elapsed before the paid request started.")]
    SendWindowElapsed,
    #[error("The controller SSH key changed since approval.")]
    SshKeyChanged,
    #[error("The provider reports insufficient funds.")]
    InsufficientFunds,
    #[error("The approved provider configuration is unavailable.")]
    ProfileUnavailable,
    #[error("The configured provider differs from the approved provider.")]
    ProviderMismatch,
    #[error("Provider read-back did not match the approved resource.")]
    ResourceMismatch,
    #[error("The paid attempt needs reconciliation.")]
    ReconciliationRequired,
    #[error("The provider reports a VPS or a live or successful create task.")]
    ProviderPresence,
    #[error("Pinned deploy-key login is pending or failed.")]
    SshUnavailable,
    #[error("The inventory server could not be registered.")]
    RegistrationFailed,
    #[error("The recorded server configuration differs from the order.")]
    InventoryConfigurationConflict,
    #[error("Deployment failed. The registered server can be retried.")]
    DeploymentFailed,
    #[error("The provider rejected the paid request.")]
    Rejected,
    #[error("The operation timed out.")]
    TimedOut,
}

#[derive(Debug)]
pub(crate) enum SubmitError {
    Rejected(StepError),
    Ambiguous,
}

/// All operations use the same credential snapshot. Only `submit` creates a VPS,
/// and the adapter must disable automatic POST retries and redirects.
#[async_trait]
pub(crate) trait OrderProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;
    async fn identity(&self) -> Result<AccountIdentity, StepError>;
    /// Rechecks availability, permissions, known funds and the exact SSH key.
    async fn quote(&self, request: &OrderRequest) -> Result<OrderQuote, StepError>;
    async fn submit(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
    ) -> Result<ProviderIds, SubmitError>;
    /// Incomplete inventory or inconclusive task evidence stays pending or
    /// returns an error. A found VPS must come from the exact account with its
    /// complete profile observed.
    async fn observe(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
        ids: &ProviderIds,
    ) -> Result<Observation, StepError>;
}

#[async_trait]
pub(crate) trait OrderPlatform: Send + Sync {
    async fn ssh_key_fingerprint(&self) -> Result<String, StepError>;
    /// Rechecks the approved management route before the paid request.
    async fn verify_approval(&self, _approval: &OrderApproval) -> Result<(), StepError> {
        Ok(())
    }
    /// Verifies pinned login with the approved key and route.
    async fn verify_ssh(
        &self,
        approval: &OrderApproval,
        resource: &ProviderResource,
    ) -> Result<SshReady, StepError>;
    /// Idempotently verifies or initializes the selected server with hidden
    /// protocols and zero grants. Rejects a conflicting existing server.
    async fn register(
        &self,
        server_id: &ServerId,
        approval: &OrderApproval,
        resource: &ProviderResource,
        ssh: &SshReady,
    ) -> Result<(), StepError>;
    /// Resumes deployment for the same registered server after interruption.
    async fn deploy(
        &self,
        server_id: &ServerId,
        approval: &OrderApproval,
        resource: &ProviderResource,
        ssh: &SshReady,
    ) -> Result<(), StepError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OrderPhase {
    Queued,
    Submitting,
    Reconciling,
    NeedsReconciliation,
    AwaitingSsh,
    Registering,
    Deploying,
    Complete,
    PreflightFailed,
    Rejected,
    ConfirmedAbsent,
    OperatorClosed,
}

impl OrderPhase {
    fn active(self) -> bool {
        !matches!(
            self,
            Self::Complete
                | Self::PreflightFailed
                | Self::Rejected
                | Self::ConfirmedAbsent
                | Self::OperatorClosed
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PaidAttempt {
    pub(crate) name: String,
    pub(crate) ids: ProviderIds,
    submit_until: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderState {
    version: u8,
    pub(crate) approval: OrderApproval,
    pub(crate) phase: OrderPhase,
    pub(crate) attempt: Option<PaidAttempt>,
    pub(crate) resource: Option<ProviderResource>,
    pub(crate) ssh: Option<SshReady>,
    pub(crate) selected_server_id: Option<ServerId>,
    pub(crate) issue: Option<StepError>,
    #[serde(default)]
    quote_expires_at: Option<i64>,
    #[serde(default)]
    preflight_retries: u8,
    #[serde(default)]
    operator_closure_blocked: bool,
    provider_polls: u8,
    ssh_polls: u8,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OrderError {
    #[error("The approved VPS order is invalid.")]
    InvalidApproval,
    #[error("The VPS order was not found.")]
    NotFound,
    #[error("Another active order, resource binding or approval conflicts with this order.")]
    Conflict,
    #[error("The VPS order is already being processed.")]
    Busy,
    #[error("The stored VPS order is invalid.")]
    InvalidState,
    #[error("Only an order that needs reconciliation can be closed after the 24-hour wait.")]
    AbandonUnavailable,
    #[error("Enter the exact saved provider attempt name.")]
    AttemptNameMismatch,
    #[error("Attest that no VPS exists and no pending create can still produce it.")]
    AttestationRequired,
    #[error("The VPS order storage operation failed.")]
    Storage(#[from] SqliteInventoryError),
}

impl OrderState {
    fn queued(approval: OrderApproval, quote_expires_at: i64) -> Self {
        Self {
            version: VERSION,
            approval,
            phase: OrderPhase::Queued,
            attempt: None,
            resource: None,
            ssh: None,
            selected_server_id: None,
            issue: None,
            quote_expires_at: Some(quote_expires_at),
            preflight_retries: 0,
            operator_closure_blocked: false,
            provider_polls: 0,
            ssh_polls: 0,
        }
    }

    fn decode(row: &ProviderVpsOrder) -> Result<Self, OrderError> {
        let state: Self = serde_json::from_str(&row.data).map_err(|_| OrderError::InvalidState)?;
        if state.version != VERSION
            || state.approval.nonce != row.id
            || !valid_approval(&state.approval)
            || state.approval.provider.as_str() != row.provider
            || state.approval.identity.account != row.account
            || state.phase.active() != row.active
            || state.resource_id() != row.provider_vps_id.as_deref()
            || !state.valid_phase()
            || row
                .server_id
                .as_ref()
                .is_some_and(|id| state.selected_server_id.as_ref() != Some(id))
        {
            return Err(OrderError::InvalidState);
        }
        Ok(state)
    }

    fn valid_phase(&self) -> bool {
        let Some(attempt) = &self.attempt else {
            return matches!(self.phase, OrderPhase::Queued | OrderPhase::PreflightFailed)
                && self.resource.is_none()
                && self.ssh.is_none()
                && self.selected_server_id.is_none();
        };
        if attempt.name != attempt_name(&self.approval.nonce) {
            return false;
        }
        match self.phase {
            OrderPhase::Queued | OrderPhase::PreflightFailed => false,
            OrderPhase::Submitting
            | OrderPhase::Reconciling
            | OrderPhase::NeedsReconciliation
            | OrderPhase::Rejected
            | OrderPhase::ConfirmedAbsent
            | OrderPhase::OperatorClosed => {
                self.resource.is_none() && self.ssh.is_none() && self.selected_server_id.is_none()
            }
            OrderPhase::AwaitingSsh
            | OrderPhase::Registering
            | OrderPhase::Deploying
            | OrderPhase::Complete => {
                let exact_resource = self.resource.as_ref().is_some_and(|resource| {
                    Some(resource.id.as_str()) == self.resource_id()
                        && resource.name == attempt.name
                        && resource.request == self.approval.request
                        && resource.public_ipv4.is_some_and(public_ipv4)
                });
                let valid_ssh = if self.phase == OrderPhase::AwaitingSsh {
                    self.ssh.is_none() && self.selected_server_id.is_none()
                } else {
                    self.ssh
                        .as_ref()
                        .is_some_and(|ssh| !ssh.host_key.trim().is_empty())
                        && self
                            .selected_server_id
                            .as_ref()
                            .is_some_and(|id| id.0 == attempt.name)
                };
                exact_resource && valid_ssh
            }
        }
    }

    fn resource_id(&self) -> Option<&str> {
        self.attempt.as_ref()?.ids.resource_id.as_deref()
    }

    fn encode(&self) -> Result<ProviderVpsOrder, OrderError> {
        let server_id = if matches!(self.phase, OrderPhase::Deploying | OrderPhase::Complete) {
            self.selected_server_id.clone()
        } else {
            None
        };
        Ok(ProviderVpsOrder {
            id: self.approval.nonce.clone(),
            provider: self.approval.provider.as_str().to_owned(),
            account: self.approval.identity.account.clone(),
            data: serde_json::to_string(self).map_err(|_| OrderError::InvalidState)?,
            active: self.phase.active(),
            server_id,
            provider_vps_id: self.resource_id().map(str::to_owned),
        })
    }

    fn attempt(&self) -> Result<&PaidAttempt, OrderError> {
        self.attempt.as_ref().ok_or(OrderError::InvalidState)
    }

    pub(crate) fn can_confirm_absence(&self, now: i64) -> bool {
        self.phase == OrderPhase::NeedsReconciliation
            && self.attempt.as_ref().is_some_and(|attempt| {
                // The send window ends after the intent was saved.
                now >= attempt.submit_until.saturating_add(ABANDON_DELAY_SECONDS)
            })
    }

    pub(crate) fn operator_closure_blocked(&self) -> bool {
        self.operator_closure_blocked
            || matches!(
                self.issue,
                Some(StepError::ResourceMismatch | StepError::ProviderPresence)
            )
    }

    fn merge_observed_ids(&mut self, ids: ProviderIds) -> Result<(), StepError> {
        let attempt = self.attempt.as_mut().ok_or(StepError::ResourceMismatch)?;
        attempt.ids = attempt.ids.merged(ids)?;
        Ok(())
    }
}

fn valid_approval(approval: &OrderApproval) -> bool {
    let nonce = approval.nonce.as_bytes();
    nonce.len() == 36
        && nonce[14] == b'4'
        && matches!(nonce[19], b'8' | b'9' | b'a' | b'b')
        && !nonce.iter().any(u8::is_ascii_uppercase)
        && vpnctl_crypto::is_valid_uuid(&approval.nonce)
        && [
            &approval.identity.account,
            &approval.identity.credential_fingerprint,
            &approval.request.location,
            &approval.request.image,
            &approval.request.ssh_key_id,
            &approval.quote.amount,
            &approval.quote.currency,
            &approval.quote.interval,
            &approval.ssh_key_fingerprint,
        ]
        .into_iter()
        .all(|value| !value.trim().is_empty() && value.trim() == value)
        && approval.request.vcpu_millis > 0
        && approval.request.ram_mib > 0
        && approval.request.boot_mib > 0
        && approval.request.bandwidth_mbps != Some(0)
}

pub(crate) async fn approve(
    inventory: &SqliteInventory,
    approval: OrderApproval,
    quote_expires_at: i64,
) -> Result<OrderState, OrderError> {
    if !valid_approval(&approval) {
        return Err(OrderError::InvalidApproval);
    }
    let state = OrderState::queued(approval, quote_expires_at);
    if inventory
        .save_provider_vps_order(&state.encode()?, None)
        .await?
    {
        return Ok(state);
    }
    match load(inventory, &state.approval.nonce).await? {
        Some(current) if current.approval == state.approval => Ok(current),
        _ => Err(OrderError::Conflict),
    }
}

pub(crate) async fn load(
    inventory: &SqliteInventory,
    order_id: &str,
) -> Result<Option<OrderState>, OrderError> {
    inventory
        .provider_vps_order(order_id)
        .await?
        .as_ref()
        .map(OrderState::decode)
        .transpose()
}

async fn stored(
    inventory: &SqliteInventory,
    order_id: &str,
) -> Result<(OrderState, ProviderVpsOrder), OrderError> {
    let row = inventory
        .provider_vps_order(order_id)
        .await?
        .ok_or(OrderError::NotFound)?;
    Ok((OrderState::decode(&row)?, row))
}

async fn save(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    state: OrderState,
) -> Result<OrderState, OrderError> {
    let mut updated = state.encode()?;
    if state.phase == OrderPhase::Deploying && state.issue.is_some() {
        // A removed inventory server clears the foreign key. Keep the selected
        // server ID in the order without recreating or re-linking it.
        updated.server_id = row.server_id.clone();
    }
    if inventory
        .save_provider_vps_order(&updated, Some(&row.data))
        .await?
    {
        Ok(state)
    } else {
        Err(OrderError::Conflict)
    }
}

async fn save_with_resource_evidence(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    mut state: OrderState,
) -> Result<OrderState, OrderError> {
    if state.resource_id() != row.provider_vps_id.as_deref() {
        match save(inventory, row, state.clone()).await {
            Err(OrderError::Conflict) => {
                // Preserve the action for read-back even when another order
                // already owns the returned VPS ID. The CAS also rejects this
                // fallback if the current order has changed.
                state
                    .attempt
                    .as_mut()
                    .ok_or(OrderError::InvalidState)?
                    .ids
                    .resource_id
                    .clone_from(&row.provider_vps_id);
                state.operator_closure_blocked = true;
                state.resource = None;
                state.phase = OrderPhase::NeedsReconciliation;
                state.issue = Some(StepError::ResourceMismatch);
            }
            result => return result,
        }
    }
    save(inventory, row, state).await
}

// Scheduler and Admin can both advance an order. Serialize local side effects
// while the SQLite CAS decides which process may send the paid request.
static RUNNING_ORDERS: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

struct RunGuard(String);

impl RunGuard {
    fn acquire(id: &str) -> Result<Self, OrderError> {
        RUNNING_ORDERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.to_owned())
            .then(|| Self(id.to_owned()))
            .ok_or(OrderError::Busy)
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING_ORDERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

pub(crate) async fn advance(
    inventory: &SqliteInventory,
    order_id: &str,
    provider: &(impl OrderProvider + ?Sized),
    platform: &(impl OrderPlatform + ?Sized),
) -> Result<OrderState, OrderError> {
    let _run = RunGuard::acquire(order_id)?;
    let (state, row) = stored(inventory, order_id).await?;
    match state.phase {
        OrderPhase::Queued => {
            submit(inventory, &row, state, provider, platform, || {
                Utc::now().timestamp()
            })
            .await
        }
        OrderPhase::Submitting if submission_open(state.attempt()?) => Ok(state),
        OrderPhase::Submitting | OrderPhase::Reconciling => {
            read_back(inventory, &row, state, provider, None).await
        }
        OrderPhase::AwaitingSsh if state.ssh_polls < MAX_SSH_POLLS => {
            ssh_ready(inventory, &row, state, provider, platform).await
        }
        OrderPhase::Registering => register(inventory, &row, state, provider, platform).await,
        OrderPhase::Deploying => deploy(inventory, &row, state, provider, platform).await,
        _ => Ok(state),
    }
}

pub(crate) async fn resume_setup(
    inventory: &SqliteInventory,
    order_id: &str,
    provider: &(impl OrderProvider + ?Sized),
    platform: &(impl OrderPlatform + ?Sized),
) -> Result<OrderState, OrderError> {
    let _run = RunGuard::acquire(order_id)?;
    let (state, row) = stored(inventory, order_id).await?;
    match state.phase {
        OrderPhase::Registering => register(inventory, &row, state, provider, platform).await,
        OrderPhase::Deploying => deploy(inventory, &row, state, provider, platform).await,
        _ => Ok(state),
    }
}

pub(crate) async fn reconcile(
    inventory: &SqliteInventory,
    order_id: &str,
    provider: &(impl OrderProvider + ?Sized),
) -> Result<OrderState, OrderError> {
    resolve_attempt(inventory, order_id, provider, None).await
}

pub(crate) async fn confirm_absent(
    inventory: &SqliteInventory,
    order_id: &str,
    provider: &(impl OrderProvider + ?Sized),
    attempt_name: &str,
) -> Result<OrderState, OrderError> {
    resolve_attempt(
        inventory,
        order_id,
        provider,
        Some((attempt_name, Closure::Verified)),
    )
    .await
}

pub(crate) async fn close_by_operator(
    inventory: &SqliteInventory,
    order_id: &str,
    provider: &(impl OrderProvider + ?Sized),
    attempt_name: &str,
    attested: bool,
) -> Result<OrderState, OrderError> {
    if !attested {
        return Err(OrderError::AttestationRequired);
    }
    resolve_attempt(
        inventory,
        order_id,
        provider,
        Some((attempt_name, Closure::Operator)),
    )
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Closure {
    Verified,
    Operator,
}

async fn resolve_attempt(
    inventory: &SqliteInventory,
    order_id: &str,
    provider: &(impl OrderProvider + ?Sized),
    closure: Option<(&str, Closure)>,
) -> Result<OrderState, OrderError> {
    let _run = RunGuard::acquire(order_id)?;
    let (mut state, row) = stored(inventory, order_id).await?;
    if let Some((name, closure)) = closure {
        if !state.can_confirm_absence(Utc::now().timestamp()) {
            return Err(OrderError::AbandonUnavailable);
        }
        if name != state.attempt()?.name {
            return Err(OrderError::AttemptNameMismatch);
        }
        return read_back(inventory, &row, state, provider, Some(closure)).await;
    }

    match state.phase {
        OrderPhase::Submitting if submission_open(state.attempt()?) => Ok(state),
        OrderPhase::Submitting | OrderPhase::Reconciling | OrderPhase::NeedsReconciliation => {
            read_back(inventory, &row, state, provider, None).await
        }
        OrderPhase::AwaitingSsh => {
            state.issue = match check_resource(&state, provider).await {
                Ok(()) => {
                    state.ssh_polls = 0;
                    None
                }
                Err(issue) => Some(issue),
            };
            save(inventory, &row, state).await
        }
        _ => Ok(state),
    }
}

fn submission_open(attempt: &PaidAttempt) -> bool {
    Utc::now().timestamp() < attempt.submit_until
}

fn attempt_name(nonce: &str) -> String {
    format!("vpnctl-{}", nonce.replace('-', ""))
}

async fn bounded<T>(operation: impl Future<Output = Result<T, StepError>>) -> Result<T, StepError> {
    tokio::time::timeout(STEP_TIMEOUT, operation)
        .await
        .map_err(|_| StepError::TimedOut)?
}

async fn check_identity(
    provider: &(impl OrderProvider + ?Sized),
    approval: &OrderApproval,
) -> Result<(), StepError> {
    if provider.kind() != approval.provider {
        return Err(StepError::ProviderMismatch);
    }
    if provider.identity().await? != approval.identity {
        return Err(StepError::AccountChanged);
    }
    Ok(())
}

async fn check_key(
    platform: &(impl OrderPlatform + ?Sized),
    approval: &OrderApproval,
) -> Result<(), StepError> {
    if platform.ssh_key_fingerprint().await? != approval.ssh_key_fingerprint {
        return Err(StepError::SshKeyChanged);
    }
    Ok(())
}

async fn submit(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    mut state: OrderState,
    provider: &(impl OrderProvider + ?Sized),
    platform: &(impl OrderPlatform + ?Sized),
    mut now: impl FnMut() -> i64,
) -> Result<OrderState, OrderError> {
    let quote_expires_at = state.quote_expires_at.unwrap_or(i64::MIN);
    if now() >= quote_expires_at {
        state.phase = OrderPhase::PreflightFailed;
        state.issue = Some(StepError::QuoteExpired);
        return save(inventory, row, state).await;
    }

    let preflight = bounded(async {
        check_identity(provider, &state.approval).await?;
        if provider.quote(&state.approval.request).await? != state.approval.quote {
            return Err(StepError::QuoteChanged);
        }
        check_key(platform, &state.approval).await?;
        platform.verify_approval(&state.approval).await
    })
    .await;
    if let Err(issue) = preflight {
        state.issue = Some(issue);
        if matches!(issue, StepError::Unavailable | StepError::TimedOut)
            && now() < quote_expires_at
            && state.preflight_retries < MAX_PREFLIGHT_RETRIES
        {
            state.preflight_retries += 1;
        } else {
            state.phase = OrderPhase::PreflightFailed;
        }
        return save(inventory, row, state).await;
    }

    let intent_started_at = now();
    if intent_started_at >= quote_expires_at {
        state.phase = OrderPhase::PreflightFailed;
        state.issue = Some(StepError::QuoteExpired);
        return save(inventory, row, state).await;
    }

    let name = attempt_name(&state.approval.nonce);
    let submit_until = intent_started_at + SUBMISSION_WINDOW_SECONDS;
    state.phase = OrderPhase::Submitting;
    state.issue = None;
    state.attempt = Some(PaidAttempt {
        name: name.clone(),
        ids: ProviderIds::default(),
        submit_until,
    });
    let intent = state.encode()?;
    if !inventory
        .save_provider_vps_order(&intent, Some(&row.data))
        .await?
    {
        return Err(OrderError::Conflict);
    }

    let intent_saved_at = now();
    // Pool waits, the transaction and scheduling spend time from the send window.
    // Allow the full POST timeout before another process may read back the attempt.
    let remaining = submit_until - intent_saved_at;
    let unsent_issue = if intent_saved_at >= quote_expires_at {
        Some(StepError::QuoteExpired)
    } else if remaining <= STEP_TIMEOUT.as_secs() as i64 {
        Some(StepError::SendWindowElapsed)
    } else {
        None
    };
    if let Some(issue) = unsent_issue {
        state.phase = OrderPhase::PreflightFailed;
        state.issue = Some(issue);
        state.attempt = None;
        return save(inventory, &intent, state).await;
    }

    let result = tokio::time::timeout(STEP_TIMEOUT, provider.submit(&state.approval, &name)).await;
    state.phase = OrderPhase::Reconciling;
    match result {
        Ok(Ok(ids)) => match ProviderIds::default().merged(ids) {
            Ok(ids) => {
                state.attempt.as_mut().ok_or(OrderError::InvalidState)?.ids = ids;
            }
            Err(issue) => {
                state.phase = OrderPhase::NeedsReconciliation;
                state.issue = Some(issue);
            }
        },
        Ok(Err(SubmitError::Rejected(issue))) => {
            state.phase = OrderPhase::Rejected;
            state.issue = Some(issue);
        }
        Ok(Err(SubmitError::Ambiguous)) | Err(_) => {
            state.issue = Some(StepError::ReconciliationRequired);
        }
    }
    save_with_resource_evidence(inventory, &intent, state).await
}

async fn observe(
    state: &OrderState,
    provider: &(impl OrderProvider + ?Sized),
) -> Result<Observation, StepError> {
    let attempt = state.attempt.as_ref().ok_or(StepError::ResourceMismatch)?;
    if provider.kind() != state.approval.provider {
        return Err(StepError::ProviderMismatch);
    }
    let identity = bounded(provider.identity()).await?;
    let approved = &state.approval.identity;
    // Serverspace authenticates a stable project ID. Clouding only
    // identifies the account by its credential.
    if identity.account != approved.account
        || (state.approval.provider == ProviderKind::Clouding && identity != *approved)
    {
        return Err(StepError::AccountChanged);
    }
    // The adapters bound each request and any pagination. Let them finish
    // collecting partial evidence when a later read reaches its deadline.
    provider
        .observe(&state.approval, &attempt.name, &attempt.ids)
        .await
}

async fn read_back(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    mut state: OrderState,
    provider: &(impl OrderProvider + ?Sized),
    closure: Option<Closure>,
) -> Result<OrderState, OrderError> {
    state.provider_polls = state.provider_polls.saturating_add(1);
    state.phase = if state.provider_polls >= MAX_PROVIDER_POLLS
        || state.phase == OrderPhase::NeedsReconciliation
    {
        OrderPhase::NeedsReconciliation
    } else {
        OrderPhase::Reconciling
    };
    state.operator_closure_blocked = state.operator_closure_blocked();

    let mut inconclusive = false;
    let result = match observe(&state, provider).await {
        Ok(Observation::Pending(ids)) => {
            inconclusive = true;
            state.merge_observed_ids(ids)
        }
        Ok(Observation::Present(ids)) => {
            state.operator_closure_blocked = true;
            state
                .merge_observed_ids(ids)
                .and(Err(StepError::ProviderPresence))
        }
        Ok(Observation::ReadFailed {
            ids,
            present,
            issue,
        }) => {
            state.operator_closure_blocked |= present;
            inconclusive = !present && inconclusive_read_issue(issue);
            state.merge_observed_ids(ids).and(Err(issue))
        }
        Ok(Observation::NotListed(ids)) => state.merge_observed_ids(ids).map(|()| {
            if closure.is_some() {
                state.phase = OrderPhase::ConfirmedAbsent;
            }
        }),
        Ok(Observation::Found(resource)) => {
            state.operator_closure_blocked = true;
            capture_resource(&mut state, resource).and_then(|()| {
                if state.phase == OrderPhase::AwaitingSsh {
                    Ok(())
                } else {
                    Err(StepError::ProviderPresence)
                }
            })
        }
        Ok(Observation::Absent) if closure.is_some() => {
            state.phase = OrderPhase::ConfirmedAbsent;
            Ok(())
        }
        Ok(Observation::Absent) => {
            state.phase = OrderPhase::NeedsReconciliation;
            Err(StepError::ReconciliationRequired)
        }
        Ok(Observation::Rejected) if closure.is_none() => {
            state.phase = OrderPhase::Rejected;
            Err(StepError::Rejected)
        }
        Ok(Observation::Rejected) => Err(StepError::ReconciliationRequired),
        Err(issue) => {
            inconclusive = inconclusive_read_issue(issue);
            Err(issue)
        }
    };
    if matches!(result, Err(StepError::ResourceMismatch)) {
        state.phase = OrderPhase::NeedsReconciliation;
        state.operator_closure_blocked = true;
    }
    if closure == Some(Closure::Operator) && inconclusive && !state.operator_closure_blocked {
        state.phase = OrderPhase::OperatorClosed;
        state.issue = None;
    } else {
        state.issue = result.err().or_else(|| {
            (state.phase == OrderPhase::NeedsReconciliation)
                .then_some(StepError::ReconciliationRequired)
        });
    }
    save_with_resource_evidence(inventory, row, state).await
}

fn inconclusive_read_issue(issue: StepError) -> bool {
    matches!(
        issue,
        StepError::Unavailable
            | StepError::CredentialUnavailable
            | StepError::AccountChanged
            | StepError::ProfileUnavailable
            | StepError::TimedOut
    )
}

fn capture_resource(state: &mut OrderState, resource: ProviderResource) -> Result<(), StepError> {
    let attempt = state.attempt.as_mut().ok_or(StepError::ResourceMismatch)?;
    if resource.name != attempt.name || resource.request != state.approval.request {
        return Err(StepError::ResourceMismatch);
    }
    attempt.ids = attempt.ids.merged(ProviderIds {
        resource_id: Some(resource.id.clone()),
        action_id: None,
    })?;
    if resource.public_ipv4.is_some_and(public_ipv4) {
        state.resource = Some(resource);
        state.phase = OrderPhase::AwaitingSsh;
    }
    Ok(())
}

pub(crate) fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    ) && !ip.is_private()
        && !ip.is_link_local()
}

async fn ssh_ready(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    mut state: OrderState,
    provider: &(impl OrderProvider + ?Sized),
    platform: &(impl OrderPlatform + ?Sized),
) -> Result<OrderState, OrderError> {
    let resource = state.resource.as_ref().ok_or(OrderError::InvalidState)?;
    state.ssh_polls += 1;
    let login = async {
        check_resource(&state, provider).await?;
        bounded(async {
            check_key(platform, &state.approval).await?;
            let ssh = platform.verify_ssh(&state.approval, resource).await?;
            if ssh.host_key.trim().is_empty() {
                return Err(StepError::SshUnavailable);
            }
            Ok(ssh)
        })
        .await
    }
    .await;
    state.issue = match login {
        Ok(ssh) => {
            state.selected_server_id = Some(ServerId(state.attempt()?.name.clone()));
            state.ssh = Some(ssh);
            state.phase = OrderPhase::Registering;
            None
        }
        Err(issue) => Some(issue),
    };
    save(inventory, row, state).await
}

async fn check_resource(
    state: &OrderState,
    provider: &(impl OrderProvider + ?Sized),
) -> Result<(), StepError> {
    match observe(state, provider).await? {
        Observation::Found(observed) if state.resource.as_ref() == Some(&observed) => Ok(()),
        Observation::Pending(_) | Observation::Present(_) | Observation::NotListed(_) => {
            Err(StepError::Unavailable)
        }
        Observation::ReadFailed { issue, .. } => Err(issue),
        _ => Err(StepError::ResourceMismatch),
    }
}

async fn register(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    mut state: OrderState,
    provider: &(impl OrderProvider + ?Sized),
    platform: &(impl OrderPlatform + ?Sized),
) -> Result<OrderState, OrderError> {
    let server_id = state
        .selected_server_id
        .as_ref()
        .ok_or(OrderError::InvalidState)?;
    let resource = state.resource.as_ref().ok_or(OrderError::InvalidState)?;
    let ssh = state.ssh.as_ref().ok_or(OrderError::InvalidState)?;
    let registered = async {
        check_resource(&state, provider).await?;
        bounded(check_key(platform, &state.approval)).await?;
        platform
            .register(server_id, &state.approval, resource, ssh)
            .await
    }
    .await;
    state.issue = match registered {
        Ok(()) => {
            state.phase = OrderPhase::Deploying;
            None
        }
        Err(issue) => Some(issue),
    };
    save(inventory, row, state).await
}

async fn deploy(
    inventory: &SqliteInventory,
    row: &ProviderVpsOrder,
    mut state: OrderState,
    provider: &(impl OrderProvider + ?Sized),
    platform: &(impl OrderPlatform + ?Sized),
) -> Result<OrderState, OrderError> {
    let server_id = state
        .selected_server_id
        .as_ref()
        .ok_or(OrderError::InvalidState)?;
    if row
        .server_id
        .as_ref()
        .is_some_and(|linked| linked != server_id)
    {
        return Err(OrderError::InvalidState);
    }
    let resource = state.resource.as_ref().ok_or(OrderError::InvalidState)?;
    let ssh = state.ssh.as_ref().ok_or(OrderError::InvalidState)?;
    let deployed = async {
        check_resource(&state, provider).await?;
        bounded(check_key(platform, &state.approval)).await?;
        platform
            .deploy(server_id, &state.approval, resource, ssh)
            .await
    }
    .await;
    state.issue = match deployed {
        Ok(()) => {
            state.phase = OrderPhase::Complete;
            None
        }
        Err(issue) => Some(issue),
    };
    save(inventory, row, state).await
}

#[cfg(test)]
mod tests;
