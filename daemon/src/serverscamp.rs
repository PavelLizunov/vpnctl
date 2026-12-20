pub(crate) mod api;
mod automatic;
mod probe;
mod serverspace;
mod stage;
pub(crate) mod web;

#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, anyhow, bail, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use vpnctl_core::{PinnedJumpRoute, Server, ServerId, SshTransport};
use vpnctl_inventory::{ServersCampCutover, ServersCampJob, SqliteInventory, SshAccessFailure};

use crate::AppState;
use crate::provider_first_vps::serverspace as vstack;
use crate::wizard_bootstrap::DeployGuard;
pub(crate) use api::Provider;
use api::{ActionStatus, Api, CloudingProfile, CreateError, SshKeyId};
use serverspace::serverspace_order_may_be_abandoned;

const TOKEN_FILE: &str = "VPNCTLD_SERVERSCAMP_TOKEN_FILE";
const CLOUDING_TOKEN_FILE: &str = "VPNCTLD_CLOUDING_TOKEN_FILE";
const CLOUDING_BOOTSTRAP_KEY: &str = "VPNCTLD_CLOUDING_BOOTSTRAP_KEY";
const SNAPSHOT_DIR: &str = "VPNCTLD_SERVERSCAMP_SNAPSHOT_DIR";
const CREATE_WINDOW: i64 = 24 * 60 * 60;
const POLL_LIMIT: i64 = 8 * 60;
const STAGE_PIN_WINDOW: i64 = 2 * 60;
const TICK: Duration = Duration::from_secs(5);
const PURCHASE_APPROVAL_REQUIRED: &str =
    "This automatic replacement has no saved VPN port evidence. Approve the paid order in Admin.";
/// ServersCamp rejects a VPS name longer than this with HTTP 400.
const ATTEMPT_NAME_LIMIT: usize = 24;
const ATTEMPT_NAME_PREFIX: &str = "vpnctl-mini-";
const ATTEMPT_NAME_SUFFIX_LEN: usize = ATTEMPT_NAME_LIMIT - ATTEMPT_NAME_PREFIX.len();

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Preflight,
    DeleteSource,
    RestoreDns,
    Create,
    Wait,
    Stage,
    Discard,
    Publish,
    Retire,
    Complete,
    Cancelled,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RetireRetry {
    #[default]
    Available,
    Requested,
    Used,
}

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    source: Server,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_jump: Option<PinnedJumpRoute>,
    #[serde(default)]
    automatic_route: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    automatic_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automatic_traffic_revision: Option<String>,
    credential_id: String,
    source_vps: String,
    #[serde(default)]
    source_confirmed: bool,
    #[serde(default)]
    source_delete_intent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    required_gateway_dependents: Vec<ServerId>,
    plan: String,
    image: String,
    monthly_eur: f64,
    #[serde(default)]
    hourly_eur: Option<f64>,
    #[serde(default)]
    clouding: Option<CloudingProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serverspace_profile: Option<vstack::Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serverspace_monthly: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serverspace_source: Option<serverspace::SourceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serverspace_create_vps: Option<String>,
    #[serde(default)]
    serverspace_create_rejected: bool,
    #[serde(default)]
    bootstrap_key_fingerprint: Option<String>,
    name: String,
    create_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved_purchase_key: Option<String>,
    first_request: Option<i64>,
    #[serde(default)]
    wait_until: i64,
    candidate_vps: Option<String>,
    #[serde(default)]
    create_action_id: Option<String>,
    #[serde(default)]
    retire_action_id: Option<String>,
    #[serde(default)]
    retire_requested_at: Option<i64>,
    #[serde(default)]
    retire_retry: RetireRetry,
    #[serde(default)]
    retire_failed_actions: Vec<String>,
    candidate_ip: Option<Ipv4Addr>,
    candidate_pin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stage_pin_deadline: Option<i64>,
    prepared_revision: Option<String>,
    delete_first: bool,
    ssh_key: Option<SshKeyId>,
    phase: Phase,
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restore_error: Option<String>,
    #[serde(default)]
    quota_blocked: bool,
    ws_domain: Option<String>,
    #[serde(default)]
    dns_intent: bool,
    #[serde(default)]
    suspended_record: Option<probe::DnsRecord>,
    #[serde(default)]
    dns_absent: bool,
    #[serde(default)]
    probe_pending: bool,
    #[serde(default)]
    withdraw_candidate_dns_pending: bool,
}

impl Job {
    fn needs_purchase_approval(&self) -> bool {
        self.phase == Phase::Create
            && self.delete_first
            && self.automatic_route.is_some()
            && self.automatic_ports.is_empty()
            && self.first_request.is_none()
            && self.approved_purchase_key.as_deref() != Some(self.create_key.as_str())
    }

    fn manual_clouding(&self) -> bool {
        self.automatic_route.is_none()
            && Provider::from_hoster(&self.source.hoster) == Some(Provider::Clouding)
    }
}

fn decode(row: &ServersCampJob) -> anyhow::Result<Job> {
    let job: Job = serde_json::from_str(&row.data).context("Replacement record is invalid.")?;
    ensure!(
        job.source.id == row.server_id,
        "Replacement record is inconsistent."
    );
    Ok(job)
}

async fn client(source: &Server) -> anyhow::Result<Api> {
    let provider =
        Provider::from_hoster(&source.hoster).context("The VPS provider is unsupported.")?;
    let setting = match provider {
        Provider::ServersCamp => TOKEN_FILE,
        Provider::Clouding => CLOUDING_TOKEN_FILE,
        Provider::Serverspace => return Ok(Api::from_serverspace(vstack::Api::from_env().await?)),
    };
    let path = std::env::var_os(setting)
        .with_context(|| format!("{} API access is not configured.", provider.name()))?;
    let token = std::fs::read_to_string(path)
        .with_context(|| format!("{} API token could not be read.", provider.name()))?;
    Api::new(provider, token.trim())
}

fn same_source_identity(current: &Server, original: &Server) -> bool {
    current.id == original.id
        && current.address == original.address
        && current.hoster == original.hoster
        && current.ssh_user == original.ssh_user
        && current.ssh_port == original.ssh_port
        && current.trusted_host_fingerprint == original.trusted_host_fingerprint
}

fn same_source(current: &Server, original: &Server) -> bool {
    same_source_identity(current, original) && current.jump_via == original.jump_via
}

fn attempt_name(key: &str) -> String {
    let suffix = key
        .replace('-', "")
        .chars()
        .take(ATTEMPT_NAME_SUFFIX_LEN)
        .collect::<String>();
    format!("{ATTEMPT_NAME_PREFIX}{suffix}")
}

/// An older vpnctl release recorded 16 hex characters, exceeding the current limit.
fn legacy_attempt_name(name: &str) -> bool {
    name.strip_prefix(ATTEMPT_NAME_PREFIX)
        .is_some_and(|suffix| {
            suffix.len() == 16
                && suffix
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

async fn source_for(
    state: &AppState,
    id: &ServerId,
    allow_clouding_jump: bool,
) -> anyhow::Result<(Server, Option<PinnedJumpRoute>)> {
    let source = state
        .inv
        .get_server(id)
        .await?
        .context("Server not found.")?;
    let provider = Provider::from_hoster(&source.hoster)
        .context("This VPS provider does not support managed replacement.")?;
    let ip = source
        .address
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|_| source.ssh_user == "root" && source.ssh_port == 22)
        .context("Replacement requires IPv4, root and SSH port 22.")?;
    if provider == Provider::Serverspace {
        ensure!(
            crate::provider_first_vps::order::public_ipv4(ip)
                && source.trusted_host_fingerprint.is_some(),
            "Serverspace replacement requires a public IPv4 and pinned SSH identity."
        );
    }
    if source.jump_via.is_some() {
        ensure!(
            provider.supports_auto_gateway()
                || (allow_clouding_jump && provider == Provider::Clouding),
            "This replacement requires direct SSH access."
        );
        ensure!(
            crate::provider_first_vps::order::public_ipv4(ip),
            "A source with an SSH gateway requires a public IPv4."
        );
    }
    ensure!(
        state.inv.get_server_role(id).await? == vpnctl_inventory::ServerRole::VpnExit,
        "Replacement requires a VPN exit node."
    );
    ensure!(
        source.jump_via.is_none() || state.inv.client_detour_via(id).await?.is_none(),
        "The source must use a direct client route."
    );
    let jump = state.inv.resolve_jump_host(&source).await.context(
        "The original SSH route requires a single inventory gateway with verified host pins.",
    )?;
    Ok((source, jump))
}

async fn original_source(state: &AppState, job: &Job) -> anyhow::Result<Server> {
    let (source, jump) = source_for(
        state,
        &job.source.id,
        job.automatic_route.is_none() && !job.delete_first,
    )
    .await?;
    ensure!(
        same_source(&source, &job.source),
        "The original SSH endpoint changed."
    );
    ensure!(jump == job.source_jump, "The original SSH gateway changed.");
    Ok(source)
}

fn candidate_endpoint(mut server: Server, ip: Ipv4Addr, pin: &str) -> Server {
    server.address = ip.to_string();
    server.trusted_host_fingerprint = Some(pin.into());
    server.jump_via = None;
    server
}

async fn active_candidate(
    state: &AppState,
    job: &Job,
    ip: Ipv4Addr,
    pin: &str,
) -> anyhow::Result<Server> {
    let (current, _) = source_for(state, &job.source.id, false).await?;
    ensure!(
        same_source(&current, &candidate_endpoint(job.source.clone(), ip, pin)),
        "The new endpoint is not active in vpnctl."
    );
    ensure!(
        job.source_jump.is_none() || state.inv.client_detour_via(&current.id).await?.is_none(),
        "The replacement must use a direct client route."
    );
    Ok(current)
}

async fn plan(
    state: &AppState,
    source: Server,
    source_jump: Option<PinnedJumpRoute>,
    delete_first: bool,
) -> anyhow::Result<Job> {
    let provider =
        Provider::from_hoster(&source.hoster).context("The VPS provider is unsupported.")?;
    ensure!(
        provider == Provider::ServersCamp || !delete_first,
        "{} replacement requires a free slot for parallel setup.",
        provider.name()
    );
    let api = client(&source).await?;
    let ip: Ipv4Addr = source.address.parse()?;
    let mut candidates = api.list().await?.into_iter().filter(|v| v.ipv4 == Some(ip));
    let listed = candidates
        .next()
        .context("The account does not contain the current VPS IPv4.")?;
    ensure!(
        candidates.next().is_none(),
        "More than one VPS matches the current IPv4."
    );
    let bound = check_binding(state, &source, &listed.id).await?;
    let old = match provider {
        Provider::ServersCamp => listed,
        Provider::Clouding => {
            let detail = api
                .get(&listed.id)
                .await?
                .context("The original Clouding VPS is absent.")?;
            ensure!(
                detail.id == listed.id && detail.ipv4 == Some(ip),
                "The Clouding VPS address changed during planning."
            );
            detail
        }
        Provider::Serverspace => serverspace::planning_source(&api, &listed, ip).await?,
    };
    ensure!(
        matches!(old.status.as_str(), "running" | "stopped"),
        "The provider must report the source VPS running or stopped."
    );
    let (monthly_eur, hourly_eur, serverspace_profile, serverspace_monthly, serverspace_source) =
        if let Some(detail) = &old.serverspace {
            let profile = detail
                .replacement_profile()
                .context("The original Serverspace VPS configuration is unsupported.")?;
            let monthly = serverspace::monthly_quote(&api, &profile).await?;
            let display_price: f64 = monthly.parse().context("The VPS price is invalid.")?;
            ensure!(display_price.is_finite(), "The VPS price is invalid.");
            (
                display_price,
                None,
                Some(profile),
                Some(monthly),
                Some(serverspace::SourceIdentity::from_server(detail)?),
            )
        } else {
            let quote = api
                .preflight(&old.plan_id, &old.image, old.clouding.as_ref())
                .await?;
            (quote.monthly_eur, quote.hourly_eur, None, None, None)
        };
    let bootstrap_key_fingerprint = match provider {
        Provider::ServersCamp => None,
        Provider::Clouding => {
            let (_, public) = stage::clouding_key().await?;
            Some(stage::digest(&public))
        }
        Provider::Serverspace => Some(stage::digest(&serverspace::deploy_public_key()?)),
    };
    let ws_domain = stage::validate_source(state, &source).await?;
    let create_key = vpnctl_crypto::gen_uuid();
    let name = attempt_name(&create_key);
    Ok(Job {
        source,
        source_jump,
        automatic_route: None,
        automatic_ports: Vec::new(),
        automatic_traffic_revision: None,
        credential_id: api.credential_id().into(),
        source_vps: old.id,
        source_confirmed: bound,
        source_delete_intent: false,
        required_gateway_dependents: Vec::new(),
        plan: old.plan_id,
        image: old.image,
        monthly_eur,
        hourly_eur,
        clouding: old.clouding,
        serverspace_profile,
        serverspace_monthly,
        serverspace_source,
        serverspace_create_vps: None,
        serverspace_create_rejected: false,
        bootstrap_key_fingerprint,
        name,
        create_key,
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
        delete_first,
        ssh_key: None,
        phase: Phase::Preflight,
        error: None,
        restore_error: None,
        quota_blocked: false,
        ws_domain,
        dns_intent: false,
        suspended_record: None,
        dns_absent: false,
        probe_pending: false,
        withdraw_candidate_dns_pending: false,
    })
}

fn check_credential(job: &Job, api: &Api) -> anyhow::Result<()> {
    ensure!(
        Provider::from_hoster(&job.source.hoster) == Some(api.provider)
            && job.credential_id == api.credential_id(),
        "The provider credential changed. Restore the credential that started this order before resuming."
    );
    Ok(())
}

async fn check_binding(state: &AppState, source: &Server, vps: &str) -> anyhow::Result<bool> {
    let provider =
        Provider::from_hoster(&source.hoster).context("The VPS provider is unsupported.")?;
    let id = &source.id;
    ensure!(
        provider.valid_id(vps),
        "The original provider VPS identifier is invalid."
    );
    let bound = state.inv.serverscamp_provider_vps_id(id).await?;
    ensure!(
        bound.as_deref().is_none_or(|bound| bound == vps),
        "The current IPv4 does not belong to the recorded provider VPS."
    );
    if bound.is_some() {
        let stored = state
            .inv
            .serverscamp_job(id)
            .await?
            .context("The stored provider binding has no replacement record.")?;
        ensure!(
            Provider::from_hoster(&decode(&stored)?.source.hoster) == Some(provider),
            "The recorded VPS belongs to a different provider."
        );
    }
    Ok(bound.is_some())
}

fn source_matches_vps(job: &Job, vm: &api::Vps) -> bool {
    vm.id == job.source_vps
        && vm.ipv4.map(|ip| ip.to_string()).as_deref() == Some(&job.source.address)
        && vm.plan_id == job.plan
        && vm.image == job.image
        && vm.clouding == job.clouding
        && (Provider::from_hoster(&job.source.hoster) != Some(Provider::Serverspace)
            || serverspace::source_matches(job, vm))
}

async fn verify_quote(api: &Api, job: &Job) -> anyhow::Result<()> {
    if api.provider == Provider::Serverspace {
        return serverspace::verify_quote(api, job).await;
    }
    let quote = api
        .preflight(&job.plan, &job.image, job.clouding.as_ref())
        .await?;
    ensure!(
        quote.monthly_eur == job.monthly_eur && quote.hourly_eur == job.hourly_eur,
        "The VPS price changed."
    );
    Ok(())
}

async fn check_source_key(
    source: &Server,
    jump: Option<PinnedJumpRoute>,
) -> Result<(), SshAccessFailure> {
    let fingerprint = source
        .trusted_host_fingerprint
        .as_deref()
        .and_then(vpnctl_host_fingerprint::canonicalize_sha256)
        .ok_or(SshAccessFailure::InvalidRoute)?;
    let key = crate::app::deploy_key_path();
    if !key.is_file() {
        return Err(SshAccessFailure::MissingKey);
    }
    crate::ssh_subprocess::SubprocessSshTransport::new(&source.address, &source.ssh_user, key)
        .port(source.ssh_port)
        .trusted_fingerprint(Some(fingerprint))
        .with_jump(jump.clone())
        .timeout(Duration::from_secs(20))
        .exec("true")
        .await
        .map(|_| ())
        .map_err(|error| source_ssh_failure(&error.to_string(), jump.as_ref()))
}

fn source_ssh_failure(message: &str, jump: Option<&PinnedJumpRoute>) -> SshAccessFailure {
    let failure = crate::ssh_access::failure_reason(message);
    if let Some(jump) = jump
        && ((failure == SshAccessFailure::HostKey && message.contains("jump host"))
            || (failure == SshAccessFailure::Authentication
                && (message.contains("pinned jump scan via")
                    || message
                        .contains(&format!("{}@{}: Permission denied", jump.user, jump.host)))))
    {
        // Reject this gateway without treating its login failure as the source's.
        return SshAccessFailure::Connection;
    }
    failure
}

async fn verify_source_key(source: &Server, jump: Option<PinnedJumpRoute>) -> anyhow::Result<()> {
    check_source_key(source, jump)
        .await
        .map_err(|_| anyhow!("Replacement requires deploy-key access to the pinned original VPS."))
}

fn replacement_jump_route(source: &Server, gateway: &Server) -> Option<PinnedJumpRoute> {
    let target = Server {
        jump_via: Some(gateway.id.clone()),
        ..source.clone()
    };
    vpnctl_inventory::resolve_jump_host(&target, Some(gateway))
        .ok()
        .flatten()
}

#[derive(Default)]
struct SourceSshFailures {
    access_denied: bool,
}

impl SourceSshFailures {
    fn record(&mut self, failure: SshAccessFailure) -> anyhow::Result<()> {
        ensure!(
            failure != SshAccessFailure::HostKey,
            "The source or gateway SSH host key differs from its trusted key."
        );
        self.access_denied |= !matches!(
            failure,
            SshAccessFailure::Connection | SshAccessFailure::Timeout
        );
        Ok(())
    }

    fn finish(self, previously_verified: bool) -> anyhow::Result<()> {
        ensure!(
            previously_verified && !self.access_denied,
            "No pinned SSH route could authenticate to the original VPS."
        );
        Ok(())
    }
}

async fn verify_replacement_source_key(
    state: &AppState,
    source: &Server,
    configured_jump: Option<PinnedJumpRoute>,
    previously_verified: bool,
) -> anyhow::Result<()> {
    if Provider::from_hoster(&source.hoster) != Some(Provider::ServersCamp) {
        return verify_source_key(source, configured_jump).await;
    }
    let mut failures = SourceSshFailures::default();
    for route in std::iter::once(None).chain(configured_jump.clone().map(Some)) {
        match check_source_key(source, route).await {
            Ok(()) => return Ok(()),
            Err(failure) => failures.record(failure)?,
        }
    }
    let servers = state.inv.list_servers().await?;
    let mut routes = servers
        .iter()
        .filter_map(|gateway| replacement_jump_route(source, gateway))
        .filter(|route| Some(route) != configured_jump.as_ref());
    // Each SSH attempt has a timeout. Try every route with bounded concurrency
    // so slow early gateways cannot starve a working route later in the fleet.
    let mut probes = tokio::task::JoinSet::new();
    loop {
        for route in routes.by_ref().take(4 - probes.len()) {
            let source = source.clone();
            probes.spawn(async move { check_source_key(&source, Some(route)).await });
        }
        match probes.join_next().await {
            Some(result) => match result? {
                Ok(()) => return Ok(()),
                Err(failure) => failures.record(failure)?,
            },
            None => return failures.finish(previously_verified),
        }
    }
}

async fn delete_source(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
) -> anyhow::Result<bool> {
    check_credential(job, api)?;
    match api.provider {
        Provider::Clouding | Provider::Serverspace => {
            ensure!(
                job.phase == Phase::Retire,
                "This provider uses parallel replacement."
            );
            return if api.provider == Provider::Clouding {
                remove_clouding_vps(state, row, api, job).await
            } else {
                serverspace::remove_vps(state, row, api, job).await
            };
        }
        Provider::ServersCamp => {}
    }
    if let Some(old) = api.get(&job.source_vps).await? {
        if old.status == "deleting" {
            return Ok(false);
        }
        ensure!(
            source_matches_vps(job, &old),
            "Provider source identity changed; deletion was stopped."
        );
        if job.phase == Phase::DeleteSource {
            ensure!(
                old.status == "running"
                    || (job.automatic_route.is_none() && old.status == "stopped"),
                "One-slot deletion requires the original VPS to be running, or stopped for a manual replacement."
            );
            verify_quote(api, job).await?;
            automatic::require_outage(state, job).await?;
        }
        api.delete(&job.source_vps).await?;
        if api.get(&job.source_vps).await?.is_some() {
            return Ok(false);
        }
    }
    Ok(!api.list().await?.iter().any(|vm| vm.id == job.source_vps))
}

async fn clouding_action_ready(
    api: &Api,
    id: Option<&str>,
    kind: &str,
    server_id: &str,
) -> anyhow::Result<bool> {
    let Some(id) = id else {
        return Ok(true);
    };
    match api.action_status(id, kind, server_id).await? {
        Some(ActionStatus::Pending | ActionStatus::InProgress) => Ok(false),
        Some(ActionStatus::Errored) => {
            bail!(
                "Clouding reported a failed {kind} action. Review the VPS in the provider console."
            )
        }
        // The resource read-back is required even when the action status is missing or unknown.
        Some(ActionStatus::Completed | ActionStatus::Unknown) | None => Ok(true),
    }
}

async fn remove_clouding_vps(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
) -> anyhow::Result<bool> {
    let discard = job.phase == Phase::Discard;
    let id = if discard {
        job.candidate_vps
            .clone()
            .context("Replacement VPS ID was not recorded.")?
    } else {
        job.source_vps.clone()
    };
    let mut vm = if discard {
        candidate_if_present(api, job).await?
    } else {
        api.get(&id).await?
    };
    let observing = job.retire_requested_at.is_some() || job.retire_action_id.is_some();
    if vm.as_ref().is_none_or(|vm| vm.status == "deleted")
        && api
            .list()
            .await?
            .iter()
            .all(|vm| vm.id != id || vm.status == "deleted")
    {
        if !discard || observing || vm.is_some() || job.candidate_ip.is_some() {
            return Ok(true);
        }
        // A newly accepted Clouding candidate can return 404 before it becomes visible.
        let action = if let Some(action_id) = job.create_action_id.as_deref() {
            api.action_status(action_id, "create", &id).await?
        } else {
            None
        };
        return match action {
            Some(ActionStatus::Errored) => Ok(true),
            Some(ActionStatus::Completed) if Utc::now().timestamp() >= job.wait_until => Ok(true),
            None if order_expired(job) => Ok(true),
            _ if Utc::now().timestamp() < job.wait_until => Ok(false),
            _ => bail!(
                "Clouding has not confirmed that the candidate is gone. Review it in the provider console and resume."
            ),
        };
    }
    if observing
        || vm
            .as_ref()
            .is_none_or(|vm| matches!(vm.status.as_str(), "deleting" | "deleted"))
    {
        if !clouding_delete_retry_ready(state, row, api, job, &id, discard).await? {
            return Ok(false);
        }
        // Recheck the same resource after reading its action history.
        vm = api.get(&id).await?;
        ensure!(
            vm.as_ref()
                .is_some_and(|vm| matches!(vm.status.as_str(), "running" | "stopped")),
            "Clouding did not confirm a stable VPS for the deletion retry."
        );
    }
    let vm = vm.context("Clouding did not confirm the VPS to delete.")?;
    if discard && matches!(vm.status.as_str(), "creating" | "unknown") {
        ensure!(
            Utc::now().timestamp() < job.wait_until,
            "Clouding has not finished creating the candidate. Review it in the provider console and resume."
        );
        return Ok(false);
    }
    if discard && observing {
        ensure!(
            candidate_matches(job, &id, &vm)
                && vm.clouding == job.clouding
                && job.candidate_ip.is_none_or(|ip| vm.ipv4 == Some(ip)),
            "Provider candidate identity changed; deletion was stopped."
        );
    }
    ensure!(
        discard || source_matches_vps(job, &vm),
        "Provider source identity changed; deletion was stopped."
    );
    if discard {
        ensure_candidate_discard_safe(state, job, &vm).await?;
    }
    if !discard && job.source_jump.is_some() {
        let ip = job
            .candidate_ip
            .context("Replacement IPv4 was not recorded.")?;
        let pin = job
            .candidate_pin
            .as_deref()
            .context("Replacement pin is missing.")?;
        let candidate_id = job
            .candidate_vps
            .as_deref()
            .context("Replacement VPS ID was not recorded.")?;
        let current = active_candidate(state, job, ip, pin).await?;
        ensure!(
            check_binding(state, &current, candidate_id).await?,
            "The replacement binding is missing from vpnctl."
        );
        stage::verify_direct_candidate(state, &current, ip, pin).await?;
        if !job.probe_pending {
            job.probe_pending = true;
            *row = persist(state, row, job, row.held).await?;
        }
        stage::prepare(state, job, ip, pin, true).await?;
        verify_candidate(api, job, ip).await?;
        if let Some(name) = job.ws_domain.as_deref() {
            ensure!(
                probe::dns_address(name).await? == Some(ip),
                "The WebSocket hostname no longer points to the active replacement."
            );
        }
        ensure!(
            api.get(&id)
                .await?
                .is_some_and(|vm| source_matches_vps(job, &vm)
                    && matches!(vm.status.as_str(), "running" | "stopped")),
            "Provider source identity changed while verifying the replacement."
        );
        job.probe_pending = false;
        *row = persist(state, row, job, row.held).await?;
    }
    request_parallel_delete(state, row, api, job, &id, observing).await
}

async fn request_parallel_delete(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
    id: &str,
    retry: bool,
) -> anyhow::Result<bool> {
    let mut committed = job.clone();
    if retry {
        committed.retire_retry = RetireRetry::Used;
        if let Some(failed) = committed.retire_action_id.take() {
            committed.retire_failed_actions.push(failed);
        }
    }
    committed.retire_action_id = None;
    committed.retire_requested_at = Some(Utc::now().timestamp());
    *row = persist(state, row, &committed, row.held).await?;
    *job = committed;
    job.retire_action_id = api.delete(id).await?;
    *row = persist(state, row, job, row.held).await?;
    Ok(false)
}

async fn clouding_delete_retry_ready(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
    id: &str,
    discard: bool,
) -> anyhow::Result<bool> {
    let mut status = if let Some(action_id) = job.retire_action_id.as_deref() {
        api.action_status(action_id, "delete", id).await?
    } else {
        None
    };
    let now = Utc::now().timestamp();
    let retry_requested = job.retire_retry == RetireRetry::Requested;
    if let Some(started) = job.retire_requested_at
        && (job.retire_action_id.is_none()
            || (retry_requested && matches!(status, None | Some(ActionStatus::Errored))))
    {
        let can_retry = if let Some((action_id, listed_status)) = api
            .delete_action_since(id, started, &job.retire_failed_actions)
            .await?
        {
            ensure!(
                job.retire_action_id
                    .as_ref()
                    .is_none_or(|saved| saved == &action_id),
                "Clouding listed a different deletion action from the saved request."
            );
            if job.retire_action_id.is_none() {
                job.retire_action_id = Some(action_id);
                *row = persist(state, row, job, row.held).await?;
            }
            status = Some(listed_status);
            listed_status == ActionStatus::Errored && now > started
        } else {
            // A previously acknowledged action cannot be ruled out by its absence.
            job.retire_action_id.is_none() && now >= started.saturating_add(POLL_LIMIT)
        };
        if retry_requested && can_retry {
            return Ok(true);
        }
    }
    if retry_requested {
        // Resume authorizes this check. A later failure or timeout needs another Resume.
        job.retire_retry = RetireRetry::Available;
        *row = persist(state, row, job, row.held).await?;
    }
    ensure!(
        status != Some(ActionStatus::Errored),
        "Clouding reported a failed delete action. Review the VPS in the provider console and resume."
    );
    ensure!(
        status != Some(ActionStatus::Unknown),
        "Clouding reported an unrecognized delete status. Review the exact VPS in the provider console and resume after its status is conclusive."
    );
    let deadline = job
        .retire_requested_at
        .map(|started| started.saturating_add(POLL_LIMIT))
        .or_else(|| discard.then_some(job.wait_until));
    ensure!(
        deadline.is_none_or(|until| now < until),
        "Clouding has not confirmed VPS removal. Review it in the provider console and resume."
    );
    Ok(false)
}

async fn check_source_ready_to_delete(api: &Api, job: &Job) -> anyhow::Result<()> {
    let old = api.get(&job.source_vps).await?;
    ensure!(
        old.as_ref()
            .map_or(job.automatic_route.is_none(), |vm| source_matches_vps(
                job, vm
            )),
        "Provider source identity changed; deletion was stopped."
    );
    if job.automatic_route.is_some() {
        ensure!(
            old.as_ref().is_some_and(|vm| vm.status == "running"),
            "The original VPS is no longer running."
        );
    }
    verify_quote(api, job).await
}

async fn confirm_source_ready_to_delete(
    state: &AppState,
    row: &ServersCampJob,
    api: &Api,
    job: &mut Job,
) -> anyhow::Result<bool> {
    match check_source_ready_to_delete(api, job).await {
        Ok(()) => Ok(true),
        Err(error)
            if job.automatic_route.is_some() || cancellation_phase(job) == Phase::RestoreDns =>
        {
            job.error = Some(error.to_string());
            cancel_before_provider_mutation(state, row, job).await?;
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

async fn begin_source_deletion(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
    revision: &str,
    required_gateway_dependents: Vec<ServerId>,
) -> anyhow::Result<()> {
    ensure!(
        !job.source_delete_intent,
        "Original VPS deletion may already be in progress."
    );
    if (job.automatic_route.is_some() || job.ws_domain.is_some())
        && !confirm_source_ready_to_delete(state, row, api, job).await?
    {
        return Ok(());
    }
    if state.inv.deploy_input_revision(&job.source.id).await? != revision {
        job.error = Some("The original server configuration changed before deletion.".into());
        return cancel_before_provider_mutation(state, row, job).await;
    }
    let mut committed = job.clone();
    committed.required_gateway_dependents = required_gateway_dependents;
    committed.source_delete_intent = true;
    *row = persist(state, row, &committed, true).await?;
    *job = committed;
    if job.automatic_route.is_some() {
        let _ = api.delete(&job.source_vps).await?;
    }
    Ok(())
}

async fn save(
    state: &AppState,
    prior: &ServersCampJob,
    job: &Job,
    held: bool,
) -> anyhow::Result<()> {
    persist(state, prior, job, held).await.map(|_| ())
}

async fn persist(
    state: &AppState,
    prior: &ServersCampJob,
    job: &Job,
    held: bool,
) -> anyhow::Result<ServersCampJob> {
    let row = ServersCampJob {
        server_id: prior.server_id.clone(),
        data: serde_json::to_string(job)?,
        active: !matches!(job.phase, Phase::Complete | Phase::Cancelled),
        held,
    };
    ensure!(
        state
            .inv
            .save_serverscamp_job(&row, Some(&prior.data))
            .await?,
        "Replacement was changed by another operation."
    );
    Ok(row)
}

async fn tick(state: &AppState) -> anyhow::Result<()> {
    let Some(row) = state.inv.active_serverscamp_job().await? else {
        return Ok(());
    };
    let Some(_guard) = DeployGuard::try_acquire(&row.server_id.0) else {
        return Ok(());
    };
    let Some(mut current) = state.inv.serverscamp_job(&row.server_id).await? else {
        return Ok(());
    };
    if !current.active || current.data != row.data {
        return Ok(());
    }
    let mut job = decode(&current)?;
    // Legacy starts cannot recover the original port set from a single probe.
    // Free even a paused job for fresh rounds, but keep existing intents for read-back.
    let before_first_intent = !job.source_delete_intent
        && job.first_request.is_none()
        && (matches!(job.phase, Phase::Preflight | Phase::DeleteSource)
            || (job.phase == Phase::Create && !job.delete_first));
    if before_first_intent && let Err(error) = automatic::require_saved_ports(&job) {
        job.error = Some(error.to_string());
        return cancel_before_provider_mutation(state, &current, &mut job).await;
    }
    if (job.error.is_some() && job.phase != Phase::RestoreDns) || job.withdraw_candidate_dns_pending
    {
        return resume_cleanup(state, &current, &mut job).await;
    }
    let result = async {
        let api = client(&job.source).await?;
        advance(state, &mut current, &mut job, &api).await
    }
    .await;
    if let Err(error) = result {
        // Error contexts in the provider/runner/deploy adapters are intentionally
        // independent of arbitrary response bodies and config values.
        if job.phase == Phase::RestoreDns {
            // Keep the reason for cancellation across transient recovery failures.
            job.restore_error = Some(error.to_string());
        } else {
            job.error = Some(error.to_string());
        }
        if job.phase == Phase::Retire && current.held && job.probe_pending {
            job.withdraw_candidate_dns_pending = job.ws_domain.is_some();
        }
        save(state, &current, &job, current.held).await?;
        automatic::notify_paused(state, &job).await;
    }
    Ok(())
}

async fn resume_cleanup(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
) -> anyhow::Result<()> {
    // A previous worker may have paused after withdrawing DNS but before
    // recording deletion intent. Restoration also verifies an intact record.
    if row.held
        && !job.source_delete_intent
        && job.first_request.is_none()
        && cancellation_phase(job) == Phase::RestoreDns
    {
        return cancel_before_provider_mutation(state, row, job).await;
    }
    if job.phase == Phase::Create && job.first_request.is_some() {
        let api = client(&job.source).await?;
        if reconcile_order(job, &api).await? {
            save(state, row, job, row.held).await?;
        }
        return Ok(());
    }
    if job.phase == Phase::DeleteSource && job.source_delete_intent {
        let api = client(&job.source).await?;
        check_credential(job, &api)?;
        if api.get(&job.source_vps).await?.is_none()
            && !api.list().await?.iter().any(|vm| vm.id == job.source_vps)
        {
            ensure_source_dns_absent(job).await?;
            job.error = None;
            job.phase = Phase::Create;
            save(state, row, job, true).await?;
        }
        return Ok(());
    }
    if !(job.probe_pending
        || job.withdraw_candidate_dns_pending
        || job.phase == Phase::Publish && job.dns_intent)
    {
        return Ok(());
    }
    let dns = async {
        if job.withdraw_candidate_dns_pending {
            let name = job
                .ws_domain
                .as_deref()
                .context("The WebSocket hostname was not recorded.")?;
            let ip = job
                .candidate_ip
                .context("Replacement IPv4 was not recorded.")?;
            probe::withdraw_candidate_dns(name, ip).await?;
            job.withdraw_candidate_dns_pending = false;
        } else if job.phase == Phase::Publish && job.dns_intent {
            let api = client(&job.source).await?;
            check_credential(job, &api)?;
            let ip = job
                .candidate_ip
                .context("Replacement IPv4 was not recorded.")?;
            restore_dns(job, &api, ip).await?;
            job.phase = Phase::Stage;
        }
        Ok(())
    }
    .await;
    let revoked = if job.probe_pending {
        revoke_pending_probe(&state.inv, &state.admin_session_secret, job).await
    } else {
        Ok(())
    };
    if revoked.is_ok() {
        job.probe_pending = false;
    }
    save(state, row, job, row.held).await?;
    dns.and(revoked)
}

pub(crate) fn spawn(state: AppState) {
    automatic::spawn(state.clone());
    tokio::spawn(async move {
        let mut clock = tokio::time::interval(TICK);
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            clock.tick().await;
            if tick(&state).await.is_err() {
                tracing::warn!("VPS replacement state could not be advanced");
            }
        }
    });
}

async fn revoke_pending_probe(
    inv: &vpnctl_inventory::SqliteInventory,
    secret: &str,
    job: &Job,
) -> anyhow::Result<()> {
    let api = client(&job.source).await?;
    check_credential(job, &api)?;
    let id = job
        .candidate_vps
        .as_deref()
        .context("Replacement VPS ID was not recorded.")?;
    let Some(vm) = api.get(id).await? else {
        return Ok(());
    };
    ensure!(vm.id == id, "The candidate VPS identity changed.");
    let current_ip = vm.ipv4.context("The candidate no longer has an IPv4.")?;
    ensure!(
        inv.get_server(&job.source.id).await?.is_some(),
        "The inventory node was removed."
    );
    stage::revoke_probe(secret, job, current_ip).await
}

async fn confirm_automatic_start(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
) -> anyhow::Result<bool> {
    if let Err(error) = automatic::require_outage(state, job).await {
        tracing::info!(%error, "Automatic VPS replacement stopped before provider mutation");
        job.error = Some(error.to_string());
        cancel_before_provider_mutation(state, row, job).await?;
        return Ok(false);
    }
    Ok(true)
}

fn cancellation_phase(job: &Job) -> Phase {
    if job.phase == Phase::DeleteSource && job.ws_domain.is_some() && job.suspended_record.is_some()
    {
        Phase::RestoreDns
    } else {
        Phase::Cancelled
    }
}

async fn ensure_source_dns_absent(job: &Job) -> anyhow::Result<()> {
    if let Some(name) = job.ws_domain.as_deref() {
        ensure!(
            probe::dns_address(name).await?.is_none(),
            "WebSocket DNS is still published. Review the record before resuming."
        );
    }
    Ok(())
}

async fn cancel_before_provider_mutation(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
) -> anyhow::Result<()> {
    ensure!(
        !job.source_delete_intent && job.first_request.is_none(),
        "A provider operation may already be in progress."
    );
    job.phase = cancellation_phase(job);
    save(state, row, job, job.phase == Phase::RestoreDns).await?;
    automatic::notify_paused(state, job).await;
    Ok(())
}

async fn verify_inventory_snapshot(path: &Path) -> anyhow::Result<()> {
    let verification = vpnctl_inventory::verify_snapshot(path)
        .await
        .context("The inventory snapshot could not be verified.")?;
    ensure!(
        verification.overall != vpnctl_inventory::CheckStatus::Fail,
        "The inventory restore self-test failed."
    );
    Ok(())
}

async fn prepare_inventory_recovery(
    inv: &SqliteInventory,
    dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let Some(dir) = dir else {
        let snapshot =
            vpnctl_inventory::snapshot_now(inv, &vpnctl_inventory::backup_dir_from_env())
                .await
                .context("A fresh inventory snapshot could not be created.")?;
        return verify_inventory_snapshot(&snapshot).await;
    };
    ensure!(
        dir.is_absolute(),
        "The replacement snapshot directory must be absolute."
    );
    let metadata = dir
        .symlink_metadata()
        .context("The replacement snapshot directory is unavailable.")?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.permissions().mode() & 0o777 == 0o700,
        "The replacement snapshot directory must be owned by the daemon and have mode 0700."
    );
    let staging =
        tempfile::tempdir_in(&dir).context("The replacement snapshot directory is unavailable.")?;
    let snapshot = staging.path().join("inventory.db");
    vpnctl_inventory::snapshot_to(inv, &snapshot)
        .await
        .context("A fresh inventory snapshot could not be created.")?;
    verify_inventory_snapshot(&snapshot).await?;
    tokio::task::spawn_blocking(move || {
        std::fs::File::open(&snapshot)?.sync_all()?;
        std::fs::rename(snapshot, dir.join("last-verified.db"))?;
        std::fs::File::open(dir)?.sync_all()
    })
    .await?
    .context("The verified replacement snapshot could not be saved.")
}

async fn advance(
    state: &AppState,
    row: &mut ServersCampJob,
    job: &mut Job,
    api: &Api,
) -> anyhow::Result<()> {
    check_credential(job, api)?;
    ensure!(
        api.provider != Provider::Serverspace || (!job.delete_first && !job.source_delete_intent),
        "Serverspace uses parallel replacement."
    );
    match job.phase {
        Phase::Preflight => {
            let source = original_source(state, job).await?;
            if !confirm_automatic_start(state, row, job).await? {
                return Ok(());
            }
            let old = api
                .get(&job.source_vps)
                .await?
                .context("The original VPS no longer exists.")?;
            ensure!(
                source_matches_vps(job, &old)
                    && matches!(old.status.as_str(), "running" | "stopped"),
                "The original VPS changed. Review the replacement plan."
            );
            let bound = check_binding(state, &source, &job.source_vps).await?;
            let automatic_serverscamp =
                api.provider == Provider::ServersCamp && job.automatic_route.is_some();
            if automatic_serverscamp
                || job.source_jump.is_some()
                || (!bound && !job.source_confirmed)
            {
                verify_replacement_source_key(
                    state,
                    &source,
                    job.source_jump.clone(),
                    automatic_serverscamp && job.source_confirmed,
                )
                .await?;
                let old = api.get(&job.source_vps).await?;
                ensure!(
                    old.as_ref().is_some_and(|vm| source_matches_vps(job, vm)
                        && (!automatic_serverscamp || vm.status == "running")),
                    "The provider binding changed while verifying the original VPS."
                );
            }
            job.source_confirmed = true;
            if api.provider == Provider::Serverspace {
                serverspace::verify_source(api, job).await?;
            }
            verify_quote(api, job).await?;
            ensure!(
                stage::validate_source(state, &source).await? == job.ws_domain,
                "The source protocol hostname changed."
            );
            let dns_record =
                probe::preflight(job, job.ws_domain.as_deref(), source.address.parse()?).await?;
            job.suspended_record = dns_record;
            prepare_inventory_recovery(
                &state.inv,
                std::env::var_os(SNAPSHOT_DIR)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from),
            )
            .await?;
            if let Some(host) = job.ws_domain.as_deref() {
                probe::stage_certificate(host).await?;
            }
            let public_key = match api.provider {
                Provider::ServersCamp => {
                    crate::ssh_subprocess::read_public_key(&crate::app::deploy_key_path())
                        .context("Controller deploy public key is unavailable.")?
                }
                Provider::Serverspace => serverspace::verify_deploy_key(job)?,
                Provider::Clouding => {
                    let (_, public) = stage::clouding_key().await?;
                    ensure!(
                        job.bootstrap_key_fingerprint.as_deref()
                            == Some(stage::digest(&public).as_str()),
                        "The Clouding bootstrap key changed since the quote."
                    );
                    public
                }
            };
            job.ssh_key = Some(api.ssh_key(&public_key).await?);
            job.phase = if job.delete_first {
                Phase::DeleteSource
            } else {
                Phase::Create
            };
            save(state, row, job, job.delete_first).await
        }
        Phase::DeleteSource => {
            ensure!(
                api.provider == Provider::ServersCamp,
                "Clouding uses parallel replacement."
            );
            ensure!(
                row.held,
                "The original endpoint is still visible in subscriptions."
            );
            ensure!(
                job.source_confirmed,
                "The original VPS identity was never verified."
            );
            check_binding(state, &job.source, &job.source_vps).await?;
            let source = original_source(state, job).await?;
            if !job.source_delete_intent && !confirm_automatic_start(state, row, job).await? {
                return Ok(());
            }
            ensure!(
                stage::validate_source(state, &source).await? == job.ws_domain,
                "The source protocol hostname changed."
            );
            if !job.source_delete_intent {
                if !confirm_source_ready_to_delete(state, row, api, job).await? {
                    return Ok(());
                }
                let revision = state.inv.deploy_input_revision(&source.id).await?;
                let required_gateway_dependents =
                    stage::reachable_gateway_dependents(state, &source, &revision).await?;
                if let Some(name) = job.ws_domain.as_deref() {
                    let record = job
                        .suspended_record
                        .as_ref()
                        .context("The original WebSocket DNS record was not recorded.")?;
                    let suspended = async {
                        probe::suspend_dns(name, record).await?;
                        ensure_source_dns_absent(job).await
                    }
                    .await;
                    if let Err(error) = suspended {
                        job.error = Some(error.to_string());
                        return cancel_before_provider_mutation(state, row, job).await;
                    }
                }
                if !confirm_automatic_start(state, row, job).await? {
                    return Ok(());
                }
                return begin_source_deletion(
                    state,
                    row,
                    api,
                    job,
                    &revision,
                    required_gateway_dependents,
                )
                .await;
            }
            ensure_source_dns_absent(job).await?;
            if !delete_source(state, row, api, job).await? {
                return Ok(());
            }
            job.phase = Phase::Create;
            save(state, row, job, true).await
        }
        Phase::RestoreDns => {
            ensure!(
                job.source_confirmed && !job.source_delete_intent,
                "Original VPS deletion may already be in progress."
            );
            let source = original_source(state, job).await?;
            check_binding(state, &source, &job.source_vps).await?;
            ensure!(
                api.get(&job.source_vps).await?.is_some_and(|old| {
                    source_matches_vps(job, &old)
                        && matches!(old.status.as_str(), "running" | "stopped")
                }),
                "The original VPS is no longer available to restore."
            );
            let name = job
                .ws_domain
                .as_deref()
                .context("The WebSocket hostname was not recorded.")?;
            probe::publish_dns(
                name,
                None,
                source.address.parse()?,
                job.suspended_record.as_ref(),
            )
            .await?;
            job.restore_error = None;
            job.phase = Phase::Cancelled;
            save(state, row, job, false).await
        }
        Phase::Create => create(state, row, job, api).await,
        Phase::Wait => wait_for_candidate(state, row, job, api).await,
        Phase::Stage => {
            if job.source_jump.is_some() {
                original_source(state, job).await?;
            }
            let ip = job
                .candidate_ip
                .context("Replacement IPv4 was not recorded.")?;
            verify_candidate(api, job, ip).await?;
            validate_candidate_address(state, job, ip).await?;
            if job.candidate_pin.is_none() {
                let result = stage::pin(ip).await;
                if !apply_initial_pin(job, Utc::now().timestamp(), result)? {
                    return Ok(());
                }
                return save(state, row, job, row.held).await;
            }
            let pin = job
                .candidate_pin
                .as_deref()
                .context("Replacement pin is missing.")?;
            if !job.probe_pending {
                if api.provider == Provider::Clouding {
                    stage::clouding_handoff(job, ip, pin).await?;
                }
                job.probe_pending = true;
                return save(state, row, job, row.held).await;
            }
            let digest = stage::prepare(state, job, ip, pin, false).await?;
            job.prepared_revision = Some(digest);
            job.probe_pending = false;
            job.phase = Phase::Publish;
            save(state, row, job, row.held).await
        }
        Phase::Discard => discard_candidate(state, row, api, job).await,
        Phase::Publish => publish(state, row, job, api).await,
        Phase::Retire => {
            let ip = job
                .candidate_ip
                .context("Replacement IPv4 was not recorded.")?;
            let id = job
                .candidate_vps
                .as_deref()
                .context("Replacement VPS ID was not recorded.")?;
            if !api.get(id).await?.is_some_and(|vm| {
                candidate_matches(job, id, &vm)
                    && vm.ipv4 == Some(ip)
                    && vm.status == "running"
                    && vm.clouding == job.clouding
            }) {
                if !row.held {
                    job.withdraw_candidate_dns_pending = job.ws_domain.is_some();
                    return save(state, row, job, true).await;
                }
                bail!("The active VPS lost its recorded IPv4 or stopped running.");
            }
            let pin = job
                .candidate_pin
                .as_deref()
                .context("Replacement pin is missing.")?;
            let current = active_candidate(state, job, ip, pin).await?;
            ensure!(
                check_binding(state, &current, id).await?,
                "The replacement binding is missing from vpnctl."
            );
            if row.held {
                if !job.probe_pending {
                    job.probe_pending = true;
                    return save(state, row, job, true).await;
                }
                if let Some(name) = job.ws_domain.as_deref() {
                    probe::publish_dns(name, None, ip, job.suspended_record.as_ref()).await?;
                    stage::finalize_websocket(state, job, ip).await?;
                }
                stage::prepare(state, job, ip, pin, true).await?;
                verify_candidate(api, job, ip).await?;
                if let Some(name) = job.ws_domain.as_deref() {
                    ensure!(
                        probe::dns_address(name).await? == Some(ip),
                        "WebSocket DNS changed during route recovery."
                    );
                }
                job.probe_pending = false;
                return save(state, row, job, false).await;
            }
            if let Some(name) = job.ws_domain.as_deref() {
                ensure!(
                    probe::dns_address(name).await? == Some(ip),
                    "The WebSocket hostname no longer points to the active replacement."
                );
            }
            if !delete_source(state, row, api, job).await? {
                return Ok(());
            }
            if job.probe_pending {
                revoke_pending_probe(&state.inv, &state.admin_session_secret, job).await?;
                job.probe_pending = false;
            }
            stage::remove_staged_certificate(job, ip).await?;
            job.phase = Phase::Complete;
            save(state, row, job, false).await
        }
        Phase::Complete | Phase::Cancelled => Ok(()),
    }
}

async fn ensure_unowned_candidate_ip(state: &AppState, ip: Option<Ipv4Addr>) -> anyhow::Result<()> {
    if let Some(ip) = ip {
        ensure!(
            state
                .inv
                .server_id_for_address(&ip.to_string())
                .await?
                .is_none(),
            "The candidate IPv4 belongs to a node in the inventory. Deletion was stopped."
        );
    }
    Ok(())
}

async fn ensure_candidate_discard_safe(
    state: &AppState,
    job: &Job,
    vm: &api::Vps,
) -> anyhow::Result<()> {
    ensure_unowned_candidate_ip(state, job.candidate_ip).await?;
    if vm.ipv4 != job.candidate_ip {
        ensure_unowned_candidate_ip(state, vm.ipv4).await?;
    }
    ensure!(
        vm.ipv4.is_some()
            || matches!(
                vm.status.as_str(),
                "deleting" | "error" | "unpaid" | "stopped"
            ),
        "The provider did not confirm the candidate IPv4. Deletion was stopped."
    );
    Ok(())
}

async fn discard_candidate(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
) -> anyhow::Result<()> {
    check_credential(job, api)?;
    ensure!(
        !job.dns_intent,
        "The candidate may serve the published DNS hostname. Resume cutover."
    );
    if let Some(name) = job.ws_domain.as_deref() {
        ensure!(
            probe::dns_address(name).await? == expected_unpublished_dns(job)?,
            "The WebSocket DNS record changed. Review it before discarding the candidate."
        );
    }
    let id = job
        .candidate_vps
        .as_deref()
        .context("Replacement VPS ID was not recorded.")?;
    ensure!(
        id != job.source_vps,
        "The original VPS cannot be discarded as a candidate."
    );
    if matches!(api.provider, Provider::Clouding | Provider::Serverspace) {
        original_source(state, job).await?;
        ensure!(
            !row.held && !job.delete_first,
            "The original endpoint is no longer active in vpnctl."
        );
        let removed = if api.provider == Provider::Clouding {
            remove_clouding_vps(state, row, api, job).await?
        } else {
            serverspace::remove_vps(state, row, api, job).await?
        };
        if !removed {
            return Ok(());
        }
        job.probe_pending = false;
        job.phase = Phase::Cancelled;
        return save(state, row, job, false).await;
    }
    if let Some(vm) = candidate_if_present(api, job).await? {
        ensure_candidate_discard_safe(state, job, &vm).await?;
        if vm.status != "deleting" {
            let _ = api.delete(id).await?;
        }
        if api.get(id).await?.is_some() {
            return Ok(());
        }
    }
    if api.list().await?.iter().any(|vm| vm.id == id) {
        return Ok(());
    }
    verify_quote(api, job).await?;
    reset_order(job);
    job.candidate_vps = None;
    job.candidate_ip = None;
    job.candidate_pin = None;
    job.stage_pin_deadline = None;
    job.prepared_revision = None;
    job.probe_pending = false;
    job.phase = Phase::Create;
    save(state, row, job, row.held).await
}

fn reset_order(job: &mut Job) {
    job.create_key = vpnctl_crypto::gen_uuid();
    job.name = attempt_name(&job.create_key);
    job.approved_purchase_key = None;
    job.first_request = None;
    job.create_action_id = None;
    job.serverspace_create_vps = None;
    job.serverspace_create_rejected = false;
    job.retire_action_id = None;
    job.retire_requested_at = None;
    job.retire_retry = RetireRetry::Available;
    job.retire_failed_actions.clear();
    job.quota_blocked = false;
}

fn order_expired(job: &Job) -> bool {
    job.first_request
        .is_some_and(|first| Utc::now().timestamp() - first >= CREATE_WINDOW)
}

fn match_order(job: &Job, vps: Vec<api::Vps>) -> anyhow::Result<Option<String>> {
    ensure!(
        vps.iter().all(|vm| !vm.name.trim().is_empty()),
        "The provider did not report the names of all listed VPS instances."
    );
    let provider =
        Provider::from_hoster(&job.source.hoster).context("The VPS provider is unsupported.")?;
    if provider == Provider::ServersCamp && legacy_attempt_name(&job.name) {
        ensure!(
            !vps.iter()
                .any(|vm| Some(vm.name.as_str()) == job.name.get(..ATTEMPT_NAME_LIMIT)),
            "ServersCamp lists a possible VPS with the truncated attempt name. Review it in the provider console before continuing."
        );
    }
    let mut seen = vps.into_iter().filter(|vm| vm.name == job.name);
    let Some(vm) = seen.next() else {
        return Ok(None);
    };
    ensure!(
        job.first_request.is_some()
            && seen.next().is_none()
            && vm.plan_id == job.plan
            && vm.image == job.image
            && job
                .clouding
                .as_ref()
                .is_none_or(|profile| vm.disk_gb == Some(profile.disk_gb))
            && vm.id != job.source_vps
            && provider.valid_id(&vm.id),
        "A VPS with the attempt name could not be attributed to this replacement."
    );
    Ok(Some(vm.id))
}

fn record_candidate(job: &mut Job, id: String) {
    job.candidate_vps = Some(id);
    job.phase = Phase::Wait;
    job.wait_until = Utc::now().timestamp() + POLL_LIMIT;
    job.quota_blocked = false;
    job.error = None;
}

async fn reconcile_order(job: &mut Job, api: &Api) -> anyhow::Result<bool> {
    check_credential(job, api)?;
    if api.provider == Provider::Serverspace {
        return serverspace::reconcile_order(job, api).await;
    }
    let Some(id) = match_order(job, api.list().await?)? else {
        return Ok(false);
    };
    record_candidate(job, id);
    Ok(true)
}

async fn create(
    state: &AppState,
    row: &mut ServersCampJob,
    job: &mut Job,
    api: &Api,
) -> anyhow::Result<()> {
    if api.provider == Provider::Serverspace {
        return serverspace::create(state, row, api, job).await;
    }
    let clouding = api.provider == Provider::Clouding;
    ensure!(
        !clouding || !job.delete_first,
        "Clouding uses parallel replacement."
    );
    let recheck_original = job.automatic_route.is_some() && !job.delete_first;
    ensure!(
        !job.delete_first || (row.held && job.source_delete_intent),
        "The one-slot replacement must confirm removal before ordering."
    );
    if reconcile_order(job, api).await? {
        return save(state, row, job, row.held).await;
    }
    if clouding && let Some(first_request) = job.first_request {
        ensure!(
            Utc::now().timestamp() - first_request < POLL_LIMIT,
            "Clouding has not confirmed this order. Verify the attempt in the provider console before retrying."
        );
        return Ok(());
    }
    if job.first_request.is_none()
        && recheck_original
        && !confirm_automatic_start(state, row, job).await?
    {
        return Ok(());
    }
    ensure!(
        !order_expired(job),
        "The create retry window expired. Verify the VPS list before authorizing another order."
    );
    verify_quote(api, job).await?;
    ensure!(
        job.ssh_key.is_some(),
        "The provider deploy SSH key was not recorded."
    );
    let source = original_source(state, job).await?;
    check_binding(state, &source, &job.source_vps).await?;
    if !job.delete_first {
        ensure!(
            api.get(&job.source_vps)
                .await?
                .is_some_and(|vm| source_matches_vps(job, &vm)
                    && (vm.status == "running" || (!recheck_original && vm.status == "stopped"))),
            "The provider did not confirm the original VPS."
        );
    }
    if clouding {
        let (_, public) = stage::clouding_key().await?;
        ensure!(
            job.bootstrap_key_fingerprint.as_deref() == Some(stage::digest(&public).as_str()),
            "The Clouding bootstrap key changed before ordering."
        );
    }
    if recheck_original {
        if job.first_request.is_none() {
            if !confirm_automatic_start(state, row, job).await? {
                return Ok(());
            }
        } else {
            automatic::require_outage(state, job).await?;
        }
    }
    submit_order(state, row, job, api).await
}

async fn submit_order(
    state: &AppState,
    row: &mut ServersCampJob,
    job: &mut Job,
    api: &Api,
) -> anyhow::Result<()> {
    check_credential(job, api)?;
    // Deleting the old VPS did not commit an order. A missing endpoint
    // cannot supply fresh evidence, so keep delivery held for Admin approval.
    if job.needs_purchase_approval() {
        job.error = Some(PURCHASE_APPROVAL_REQUIRED.into());
        save(state, row, job, row.held).await?;
        automatic::notify_paused(state, job).await;
        return Ok(());
    }
    if api.provider == Provider::Clouding {
        ensure!(
            job.first_request.is_none(),
            "The Clouding order was already submitted or may be in progress."
        );
        let source = original_source(state, job).await?;
        if job.source_jump.is_some() {
            verify_source_key(&source, job.source_jump.clone()).await?;
            original_source(state, job).await?;
        }
    }
    if job.first_request.is_none() {
        // Only the process that commits the intent sends the first POST.
        // Clouding has no documented idempotency key and never replays it.
        let mut committed = job.clone();
        committed.first_request = Some(Utc::now().timestamp());
        committed.approved_purchase_key = None;
        *row = persist(state, row, &committed, row.held).await?;
        *job = committed;
    }
    let first_request = job
        .first_request
        .context("The order intent was not saved.")?;
    ensure!(
        !order_expired(job),
        "The create retry window expired. Verify the VPS list before authorizing another order."
    );
    match api.create(job).await {
        Ok(order) => {
            ensure!(
                order.id != job.source_vps,
                "The provider returned the original VPS ID."
            );
            job.create_action_id = order.action_id;
            record_candidate(job, order.id);
            save(state, row, job, row.held).await
        }
        Err(CreateError::Ambiguous) if Utc::now().timestamp() - first_request < POLL_LIMIT => {
            Ok(())
        }
        Err(error) if api.provider == Provider::Clouding => Err(error.into()),
        Err(CreateError::InvalidName)
            if api.provider == Provider::ServersCamp && legacy_attempt_name(&job.name) =>
        {
            let truncated = job.name.get(..ATTEMPT_NAME_LIMIT);
            ensure!(
                !api.list()
                    .await?
                    .iter()
                    .any(|vm| { vm.name == job.name || Some(vm.name.as_str()) == truncated }),
                "ServersCamp lists a possible VPS for the rejected order. Review the provider list before resuming."
            );
            reset_order(job);
            save(state, row, job, row.held).await
        }
        Err(CreateError::Quota)
            if row.held && Utc::now().timestamp() - first_request < POLL_LIMIT =>
        {
            Ok(())
        }
        Err(error @ CreateError::Quota) => {
            job.quota_blocked = true;
            Err(error.into())
        }
        Err(error) => Err(error.into()),
    }
}

fn candidate_matches(job: &Job, id: &str, vm: &api::Vps) -> bool {
    id != job.source_vps
        && vm.id == id
        && vm.name == job.name
        && vm.plan_id == job.plan
        && vm.image == job.image
        && (Provider::from_hoster(&job.source.hoster) != Some(Provider::Serverspace)
            || serverspace::candidate_matches(job, vm))
        && job
            .clouding
            .as_ref()
            .is_none_or(|profile| vm.disk_gb == Some(profile.disk_gb))
}

async fn candidate_if_present(api: &Api, job: &Job) -> anyhow::Result<Option<api::Vps>> {
    let id = job
        .candidate_vps
        .as_deref()
        .context("Replacement VPS ID was not recorded.")?;
    let vm = api.get(id).await?;
    ensure!(
        vm.as_ref().is_none_or(|vm| candidate_matches(job, id, vm)),
        "Provider candidate identity changed."
    );
    Ok(vm)
}

async fn candidate(api: &Api, job: &Job) -> anyhow::Result<api::Vps> {
    candidate_if_present(api, job)
        .await?
        .context("The candidate VPS is absent in the provider account.")
}

async fn validate_candidate_address(
    state: &AppState,
    job: &Job,
    ip: Ipv4Addr,
) -> anyhow::Result<()> {
    ensure!(
        crate::provider_first_vps::order::public_ipv4(ip),
        "The replacement requires a public IPv4."
    );
    ensure!(
        ip.to_string() != job.source.address,
        "The provider assigned the original IPv4."
    );
    ensure!(
        state
            .inv
            .server_id_for_address(&ip.to_string())
            .await?
            .is_none(),
        "The replacement IPv4 already belongs to a node in the inventory."
    );
    Ok(())
}

fn apply_initial_pin(
    job: &mut Job,
    now: i64,
    result: Result<String, stage::PinError>,
) -> anyhow::Result<bool> {
    ensure!(
        job.candidate_pin.is_none(),
        "The candidate SSH identity is already recorded."
    );
    match result {
        Ok(pin) => {
            job.candidate_pin = Some(pin);
            job.stage_pin_deadline = None;
            Ok(true)
        }
        Err(stage::PinError::Unavailable)
            if job.stage_pin_deadline.is_some_and(|until| now < until) =>
        {
            Ok(false)
        }
        Err(_) => {
            bail!("The candidate SSH identity could not be retrieved. Check the VPS and resume.")
        }
    }
}

async fn wait_for_candidate(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
    api: &Api,
) -> anyhow::Result<()> {
    check_credential(job, api)?;
    let vm = if api.provider == Provider::Serverspace {
        if serverspace::create_completed(api, job).await? {
            candidate_if_present(api, job).await?
        } else {
            None
        }
    } else if api.provider == Provider::Clouding {
        let id = job
            .candidate_vps
            .as_deref()
            .context("Replacement VPS ID was not recorded.")?;
        if clouding_action_ready(api, job.create_action_id.as_deref(), "create", id).await? {
            candidate_if_present(api, job).await?
        } else {
            None
        }
    } else {
        Some(candidate(api, job).await?)
    };
    match vm {
        Some(vm) if vm.status == "running" => {
            ensure!(
                vm.clouding == job.clouding,
                "Provider candidate settings changed."
            );
            let ip = vm.ipv4.context("The replacement has no IPv4.")?;
            validate_candidate_address(state, job, ip).await?;
            job.candidate_ip = Some(ip);
            job.phase = Phase::Stage;
            job.stage_pin_deadline = Some(Utc::now().timestamp().saturating_add(STAGE_PIN_WINDOW));
            save(state, row, job, row.held).await
        }
        Some(vm)
            if matches!(
                vm.status.as_str(),
                "error" | "unpaid" | "deleting" | "deleted" | "stopped"
            ) =>
        {
            bail!("The replacement did not reach a running state.")
        }
        _ => {
            ensure!(
                Utc::now().timestamp() < job.wait_until,
                "The VPS is still provisioning. Check its state and resume."
            );
            Ok(())
        }
    }
}

async fn verify_candidate(api: &Api, job: &Job, expected_ip: Ipv4Addr) -> anyhow::Result<()> {
    ensure!(
        crate::provider_first_vps::order::public_ipv4(expected_ip),
        "The replacement requires a public IPv4."
    );
    let vm = candidate(api, job).await?;
    ensure!(
        vm.status == "running" && vm.ipv4 == Some(expected_ip) && vm.clouding == job.clouding,
        "Provider candidate address or running state changed."
    );
    Ok(())
}

async fn publish(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
    api: &Api,
) -> anyhow::Result<()> {
    let ip = job
        .candidate_ip
        .context("Replacement IPv4 was not recorded.")?;
    let pin = job
        .candidate_pin
        .as_deref()
        .context("Replacement pin is missing.")?;
    let source = original_source(state, job).await?;
    check_binding(state, &job.source, &job.source_vps).await?;
    let revision = state.inv.deploy_input_revision(&job.source.id).await?;
    if job.prepared_revision.as_deref() != Some(stage::digest(&revision).as_str()) {
        restore_dns(job, api, ip).await?;
        job.phase = Phase::Stage;
        bail!("Node settings changed during staging. Resume to reapply the current configuration.");
    }
    if let Err(error) = verify_candidate(api, job, ip).await {
        restore_dns(job, api, ip).await?;
        return Err(error);
    }
    if let Some(name) = job.ws_domain.as_deref() {
        let original_ip = expected_unpublished_dns(job)?;
        if !job.dns_intent {
            ensure!(
                probe::dns_address(name).await? == original_ip,
                "The WebSocket DNS record changed before cutover."
            );
            job.dns_intent = true;
            return save(state, row, job, row.held).await;
        }
        if !job.probe_pending {
            job.probe_pending = true;
            return save(state, row, job, row.held).await;
        }
        let result = async {
            probe::publish_dns(name, original_ip, ip, job.suspended_record.as_ref()).await?;
            stage::finalize_websocket(state, job, ip).await?;
            let checked = stage::prepare(state, job, ip, pin, true).await?;
            ensure!(
                Some(checked.as_str()) == job.prepared_revision.as_deref(),
                "Node settings changed before the published routes could be verified."
            );
            verify_candidate(api, job, ip).await?;
            ensure!(
                probe::dns_address(name).await? == Some(ip),
                "WebSocket DNS changed during published route verification."
            );
            Ok(())
        }
        .await;
        if let Err(error) = result {
            restore_dns(job, api, ip).await?;
            job.phase = Phase::Stage;
            return Err(error);
        }
    }
    let verified = async {
        if job.source_jump.is_some() {
            stage::verify_direct_candidate(state, &source, ip, pin).await?;
            original_source(state, job).await?;
        }
        stage::verify_gateway_candidate(state, job, &source, ip, pin, &revision).await
    }
    .await;
    let forwarding_verified = match verified {
        Ok(forwarding_verified) => forwarding_verified,
        Err(error) => {
            restore_dns(job, api, ip).await?;
            job.phase = Phase::Stage;
            return Err(error);
        }
    };
    let id = job
        .candidate_vps
        .as_deref()
        .context("Replacement VPS ID was not recorded.")?;
    let mut next = job.clone();
    next.phase = Phase::Retire;
    next.probe_pending = false;
    let update = ServersCampJob {
        server_id: row.server_id.clone(),
        data: serde_json::to_string(&next)?,
        active: true,
        held: false,
    };
    let committed = {
        let _cutover = crate::clash_poller::ENDPOINT_CUTOVER.write().await;
        let result = state
            .inv
            .commit_serverscamp_cutover(
                &update,
                &row.data,
                ServersCampCutover {
                    original: &job.source,
                    candidate_ipv4: ip,
                    fingerprint: pin,
                    deploy_revision: &revision,
                    provider_vps_id: id,
                    clear_jump_via: job.source_jump.is_some(),
                    forwarding_verified,
                },
            )
            .await;
        if matches!(result, Ok(true)) {
            state.snapshot_cache.forget(&row.server_id);
        }
        result
    };
    if !matches!(committed, Ok(true)) {
        let endpoint = state
            .inv
            .get_server(&row.server_id)
            .await?
            .context("The inventory endpoint could not be reconciled after cutover.")?;
        let persisted = state
            .inv
            .serverscamp_job(&row.server_id)
            .await?
            .context("The cutover state could not be reconciled.")?;
        if endpoint.address == job.source.address && persisted.data == row.data {
            restore_dns(job, api, ip).await?;
            job.phase = Phase::Stage;
            bail!("Node settings changed before cutover. Resume to stage again.");
        }
        ensure!(
            same_source(&endpoint, &candidate_endpoint(job.source.clone(), ip, pin))
                && persisted.data == update.data,
            "Cutover state is inconsistent. Review the provider and inventory before resuming."
        );
        let _cutover = crate::clash_poller::ENDPOINT_CUTOVER.write().await;
        state.snapshot_cache.forget(&row.server_id);
    }
    crate::ssh_access::start_check(
        state.inv.clone(),
        active_candidate(state, job, ip, pin).await?,
    );
    Ok(())
}

fn expected_unpublished_dns(job: &Job) -> anyhow::Result<Option<Ipv4Addr>> {
    if job.delete_first || job.dns_absent {
        ensure!(
            job.suspended_record.is_some(),
            "The original WebSocket DNS record was not recorded."
        );
        Ok(None)
    } else {
        Ok(Some(job.source.address.parse()?))
    }
}

async fn restore_dns(job: &mut Job, api: &Api, candidate_ip: Ipv4Addr) -> anyhow::Result<()> {
    let Some(name) = job.ws_domain.as_deref().filter(|_| job.dns_intent) else {
        return Ok(());
    };
    let original_ip = job.source.address.parse::<Ipv4Addr>()?;
    let current = probe::dns_address(name).await?;
    let original_intact =
        original_dns_intact(current, original_ip, candidate_ip, job.delete_first)?;
    if !job.delete_first
        && (original_intact
            || api
                .get(&job.source_vps)
                .await?
                .is_some_and(|old| old.status == "running" && source_matches_vps(job, &old)))
    {
        probe::publish_dns(name, current, original_ip, job.suspended_record.as_ref())
            .await
            .context("Could not restore WebSocket DNS to the original VPS.")?;
        job.dns_absent = false;
    } else {
        probe::withdraw_candidate_dns(name, candidate_ip).await?;
        job.dns_absent = true;
    }
    job.dns_intent = false;
    Ok(())
}

fn original_dns_intact(
    current: Option<Ipv4Addr>,
    original_ip: Ipv4Addr,
    candidate_ip: Ipv4Addr,
    delete_first: bool,
) -> anyhow::Result<bool> {
    ensure!(
        current.is_none_or(|ip| ip == candidate_ip || ip == original_ip),
        "WebSocket DNS points elsewhere. Restore the expected DNS record before resuming."
    );
    let original_intact = current == Some(original_ip);
    ensure!(
        !original_intact || !delete_first,
        "The original WebSocket DNS address reappeared after suspension. Review the record before resuming."
    );
    Ok(original_intact)
}
