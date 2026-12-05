mod api;
mod automatic;
mod probe;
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
use vpnctl_core::{Server, ServerId, SshTransport};
use vpnctl_inventory::{ServersCampCutover, ServersCampJob, SqliteInventory};

use crate::AppState;
use crate::wizard_bootstrap::DeployGuard;
use api::{Api, CreateError};

const TOKEN_FILE: &str = "VPNCTLD_SERVERSCAMP_TOKEN_FILE";
const SNAPSHOT_DIR: &str = "VPNCTLD_SERVERSCAMP_SNAPSHOT_DIR";
const CREATE_WINDOW: i64 = 24 * 60 * 60;
const POLL_LIMIT: i64 = 8 * 60;
const TICK: Duration = Duration::from_secs(5);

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

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    source: Server,
    #[serde(default)]
    automatic_route: Option<Ipv4Addr>,
    credential_id: String,
    source_vps: String,
    #[serde(default)]
    source_confirmed: bool,
    #[serde(default)]
    source_delete_intent: bool,
    plan: String,
    image: String,
    monthly_eur: f64,
    name: String,
    create_key: String,
    first_request: Option<i64>,
    #[serde(default)]
    wait_until: i64,
    candidate_vps: Option<String>,
    candidate_ip: Option<Ipv4Addr>,
    candidate_pin: Option<String>,
    prepared_revision: Option<String>,
    delete_first: bool,
    ssh_key: Option<u64>,
    phase: Phase,
    error: Option<String>,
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

fn decode(row: &ServersCampJob) -> anyhow::Result<Job> {
    let job: Job = serde_json::from_str(&row.data).context("Replacement record is invalid.")?;
    ensure!(
        job.source.id == row.server_id,
        "Replacement record is inconsistent."
    );
    Ok(job)
}

fn client() -> anyhow::Result<Api> {
    let path = std::env::var_os(TOKEN_FILE).context("ServersCamp API access is not configured.")?;
    let token =
        std::fs::read_to_string(path).context("ServersCamp API token could not be read.")?;
    Api::new(token.trim())
}

fn supported(server: &Server) -> bool {
    server.hoster.eq_ignore_ascii_case("serverscamp")
}

fn same_source(current: &Server, original: &Server) -> bool {
    current.id == original.id
        && current.address == original.address
        && current.hoster == original.hoster
        && current.ssh_user == original.ssh_user
        && current.ssh_port == original.ssh_port
        && current.jump_via == original.jump_via
        && current.trusted_host_fingerprint == original.trusted_host_fingerprint
}

fn attempt_name(key: &str) -> String {
    format!(
        "vpnctl-mini-{}",
        key.replace('-', "").chars().take(16).collect::<String>()
    )
}

async fn source_for(state: &AppState, id: &ServerId) -> anyhow::Result<Server> {
    let source = state
        .inv
        .get_server(id)
        .await?
        .context("Server not found.")?;
    ensure!(
        supported(&source),
        "This action is for ServersCamp Simple VPS."
    );
    ensure!(
        source.address.parse::<Ipv4Addr>().is_ok()
            && source.ssh_user == "root"
            && source.ssh_port == 22
            && source.jump_via.is_none(),
        "Replacement requires a direct IPv4, root and SSH port 22."
    );
    ensure!(
        state.inv.get_server_role(id).await? == vpnctl_inventory::ServerRole::VpnExit,
        "Replacement requires a VPN exit node."
    );
    Ok(source)
}

async fn plan(state: &AppState, source: Server, delete_first: bool) -> anyhow::Result<Job> {
    let api = client()?;
    let ip: Ipv4Addr = source.address.parse()?;
    let mut candidates = api.list().await?.into_iter().filter(|v| v.ipv4 == Some(ip));
    let old = candidates
        .next()
        .context("The account does not contain the current VPS IPv4.")?;
    ensure!(
        candidates.next().is_none(),
        "More than one VPS matches the current IPv4."
    );
    let bound = check_binding(state, &source.id, &old.id).await?;
    ensure!(
        matches!(old.status.as_str(), "running" | "stopped"),
        "ServersCamp must report the source VPS running or stopped."
    );
    let quote = api.preflight(&old.plan_id, &old.image).await?;
    let ws_domain = stage::validate_source(state, &source).await?;
    let create_key = vpnctl_crypto::gen_uuid();
    let name = attempt_name(&create_key);
    Ok(Job {
        source,
        automatic_route: None,
        credential_id: api.credential_id().into(),
        source_vps: old.id,
        source_confirmed: bound,
        source_delete_intent: false,
        plan: old.plan_id,
        image: old.image,
        monthly_eur: quote.monthly_eur,
        name,
        create_key,
        first_request: None,
        wait_until: 0,
        candidate_vps: None,
        candidate_ip: None,
        candidate_pin: None,
        prepared_revision: None,
        delete_first,
        ssh_key: None,
        phase: Phase::Preflight,
        error: None,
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
        job.credential_id == api.credential_id(),
        "The ServersCamp credential changed. Restore the credential that started this order before resuming."
    );
    Ok(())
}

async fn check_binding(state: &AppState, id: &ServerId, vps: &str) -> anyhow::Result<bool> {
    ensure!(
        vpnctl_crypto::is_valid_uuid(vps),
        "The original ServersCamp VPS identifier is invalid."
    );
    let bound = state.inv.serverscamp_provider_vps_id(id).await?;
    ensure!(
        bound.as_deref().is_none_or(|bound| bound == vps),
        "The current IPv4 does not belong to the recorded ServersCamp VPS."
    );
    Ok(bound.is_some())
}

fn source_matches_vps(job: &Job, vm: &api::Vps) -> bool {
    vm.id == job.source_vps
        && vm.ipv4.map(|ip| ip.to_string()).as_deref() == Some(&job.source.address)
        && vm.plan_id == job.plan
        && vm.image == job.image
}

async fn verify_source_key(source: &Server) -> anyhow::Result<()> {
    let fingerprint = source
        .trusted_host_fingerprint
        .as_deref()
        .context("The original node needs a verified SSH fingerprint for the first replacement.")?;
    crate::ssh_subprocess::SubprocessSshTransport::new(
        &source.address,
        &source.ssh_user,
        crate::app::deploy_key_path(),
    )
    .trusted_fingerprint(Some(fingerprint.to_owned()))
    .timeout(Duration::from_secs(20))
    .exec("true")
    .await
    .map_err(|_| {
        anyhow!("The first replacement requires deploy-key access to the pinned original VPS.")
    })?;
    Ok(())
}

async fn delete_source(state: &AppState, api: &Api, job: &Job) -> anyhow::Result<bool> {
    if let Some(old) = api.get(&job.source_vps).await? {
        if old.status == "deleting" {
            return Ok(false);
        }
        ensure!(
            source_matches_vps(job, &old),
            "Provider source identity changed; deletion was stopped."
        );
        if job.phase == Phase::DeleteSource && job.automatic_route.is_some() {
            ensure!(
                old.status == "running",
                "The original VPS is no longer running."
            );
            let quote = api.preflight(&job.plan, &job.image).await?;
            ensure!(
                quote.monthly_eur == job.monthly_eur,
                "The VPS price changed."
            );
            automatic::require_outage(state, job).await?;
        }
        api.delete(&job.source_vps).await?;
        if api.get(&job.source_vps).await?.is_some() {
            return Ok(false);
        }
    }
    Ok(!api.list().await?.iter().any(|vm| vm.id == job.source_vps))
}

async fn source_ready_to_delete(api: &Api, job: &Job) -> anyhow::Result<bool> {
    let old = api.get(&job.source_vps).await?;
    ensure!(
        old.as_ref()
            .map_or(job.automatic_route.is_none(), |vm| source_matches_vps(
                job, vm
            )),
        "Provider source identity changed; deletion was stopped."
    );
    if job.automatic_route.is_some() {
        if old.as_ref().is_some_and(|vm| vm.status == "stopped") {
            return Ok(false);
        }
        ensure!(
            old.as_ref().is_some_and(|vm| vm.status == "running"),
            "The original VPS is no longer running."
        );
    }
    let quote = api.preflight(&job.plan, &job.image).await?;
    ensure!(
        quote.monthly_eur == job.monthly_eur,
        "The VPS price changed."
    );
    Ok(true)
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
    let retrying_restore = job.phase == Phase::RestoreDns && job.automatic_route.is_some();
    if (job.error.is_some() && !retrying_restore) || job.withdraw_candidate_dns_pending {
        return resume_cleanup(state, &current, &mut job).await;
    }
    let result = advance(state, &mut current, &mut job).await;
    if let Err(error) = result {
        // Error contexts in the provider/runner/deploy adapters are intentionally
        // independent of arbitrary response bodies and config values.
        job.error = Some(error.to_string());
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
    if job.phase == Phase::DeleteSource && job.source_delete_intent && job.automatic_route.is_some()
    {
        let api = client()?;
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
            let api = client()?;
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
                tracing::warn!("ServersCamp replacement state could not be advanced");
            }
        }
    });
}

async fn revoke_pending_probe(
    inv: &vpnctl_inventory::SqliteInventory,
    secret: &str,
    job: &Job,
) -> anyhow::Result<()> {
    let api = client()?;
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
        tracing::info!(%error, "Automatic ServersCamp replacement stopped before provider mutation");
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

async fn advance(state: &AppState, row: &mut ServersCampJob, job: &mut Job) -> anyhow::Result<()> {
    let api = client()?;
    check_credential(job, &api)?;
    match job.phase {
        Phase::Preflight => {
            let source = source_for(state, &row.server_id).await?;
            ensure!(
                same_source(&source, &job.source),
                "The original SSH endpoint changed."
            );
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
            if !check_binding(state, &source.id, &job.source_vps).await? && !job.source_confirmed {
                verify_source_key(&source).await?;
                let old = api.get(&job.source_vps).await?;
                ensure!(
                    old.as_ref().is_some_and(|vm| source_matches_vps(job, vm)),
                    "The provider binding changed while verifying the original VPS."
                );
            }
            job.source_confirmed = true;
            let quote = api.preflight(&job.plan, &job.image).await?;
            ensure!(
                quote.monthly_eur == job.monthly_eur,
                "The VPS price changed."
            );
            ensure!(
                stage::validate_source(state, &source).await? == job.ws_domain,
                "The source protocol hostname changed."
            );
            let dns_record =
                probe::preflight(job.ws_domain.as_deref(), source.address.parse()?).await?;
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
            let public_key = crate::ssh_subprocess::read_public_key(&crate::app::deploy_key_path())
                .map_err(|_| anyhow!("Controller deploy public key is unavailable."))?;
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
                row.held,
                "The original endpoint is still visible in subscriptions."
            );
            ensure!(
                job.source_confirmed,
                "The original VPS identity was never verified."
            );
            check_binding(state, &row.server_id, &job.source_vps).await?;
            let source = source_for(state, &row.server_id).await?;
            ensure!(
                same_source(&source, &job.source),
                "The original SSH endpoint changed."
            );
            ensure!(
                stage::validate_source(state, &source).await? == job.ws_domain,
                "The source protocol hostname changed."
            );
            if !job.source_delete_intent {
                if !confirm_automatic_start(state, row, job).await? {
                    return Ok(());
                }
                if !source_ready_to_delete(&api, job).await? {
                    return cancel_before_provider_mutation(state, row, job).await;
                }
                if let Some(name) = job.ws_domain.as_deref() {
                    let record = job
                        .suspended_record
                        .as_ref()
                        .context("The original WebSocket DNS record was not recorded.")?;
                    let ready = async {
                        probe::suspend_dns(name, record).await?;
                        if job.automatic_route.is_some() {
                            ensure_source_dns_absent(job).await?;
                            source_ready_to_delete(&api, job).await
                        } else {
                            Ok(true)
                        }
                    }
                    .await;
                    match ready {
                        Ok(true) => {}
                        Ok(false) => return cancel_before_provider_mutation(state, row, job).await,
                        Err(error) if job.automatic_route.is_some() => {
                            tracing::info!(%error, "ServersCamp could not confirm readiness after DNS suspension");
                            return cancel_before_provider_mutation(state, row, job).await;
                        }
                        Err(error) => return Err(error),
                    }
                }
                if !confirm_automatic_start(state, row, job).await? {
                    return Ok(());
                }
                let mut committed = job.clone();
                committed.source_delete_intent = true;
                *row = persist(state, row, &committed, true).await?;
                *job = committed;
                if job.automatic_route.is_some() {
                    api.delete(&job.source_vps).await?;
                }
                return Ok(());
            }
            ensure_source_dns_absent(job).await?;
            if !delete_source(state, &api, job).await? {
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
            let source = source_for(state, &row.server_id).await?;
            ensure!(
                same_source(&source, &job.source),
                "The original SSH endpoint changed."
            );
            check_binding(state, &row.server_id, &job.source_vps).await?;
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
            job.error = None;
            job.phase = Phase::Cancelled;
            save(state, row, job, false).await
        }
        Phase::Create => create(state, row, job, &api).await,
        Phase::Wait => {
            let candidate = candidate(&api, job).await?;
            match candidate.status.as_str() {
                "running" => {
                    let ip = candidate.ipv4.context("The replacement has no IPv4.")?;
                    ensure!(
                        ip.to_string() != job.source.address,
                        "ServersCamp assigned the original IPv4."
                    );
                    ensure!(
                        state
                            .inv
                            .server_id_for_address(&ip.to_string())
                            .await?
                            .is_none(),
                        "The replacement IPv4 already belongs to a node in the inventory."
                    );
                    job.candidate_ip = Some(ip);
                    job.phase = Phase::Stage;
                    save(state, row, job, row.held).await
                }
                "error" | "unpaid" | "deleting" | "stopped" => {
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
        Phase::Stage => {
            let ip = job
                .candidate_ip
                .context("Replacement IPv4 was not recorded.")?;
            verify_candidate(&api, job, ip).await?;
            if job.candidate_pin.is_none() {
                job.candidate_pin = Some(stage::pin(ip).await?);
                return save(state, row, job, row.held).await;
            }
            let pin = job
                .candidate_pin
                .as_deref()
                .context("Replacement pin is missing.")?;
            if !job.probe_pending {
                job.probe_pending = true;
                return save(state, row, job, row.held).await;
            }
            let digest = stage::prepare(state, job, ip, pin, false).await?;
            job.prepared_revision = Some(digest);
            job.probe_pending = false;
            job.phase = Phase::Publish;
            save(state, row, job, row.held).await
        }
        Phase::Discard => {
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
            if api.get(id).await?.is_some() {
                if candidate(&api, job).await?.status != "deleting" {
                    api.delete(id).await?;
                }
                if api.get(id).await?.is_some() {
                    return Ok(());
                }
            }
            if api.list().await?.iter().any(|vm| vm.id == id) {
                return Ok(());
            }
            let quote = api.preflight(&job.plan, &job.image).await?;
            ensure!(
                quote.monthly_eur == job.monthly_eur,
                "The VPS price changed."
            );
            reset_order(job);
            job.candidate_vps = None;
            job.candidate_ip = None;
            job.candidate_pin = None;
            job.prepared_revision = None;
            job.probe_pending = false;
            job.phase = Phase::Create;
            save(state, row, job, row.held).await
        }
        Phase::Publish => publish(state, row, job, &api).await,
        Phase::Retire => {
            let ip = job
                .candidate_ip
                .context("Replacement IPv4 was not recorded.")?;
            let id = job
                .candidate_vps
                .as_deref()
                .context("Replacement VPS ID was not recorded.")?;
            if !api
                .get(id)
                .await?
                .is_some_and(|vm| vm.id == id && vm.ipv4 == Some(ip) && vm.status == "running")
            {
                if !row.held {
                    job.withdraw_candidate_dns_pending = job.ws_domain.is_some();
                    return save(state, row, job, true).await;
                }
                bail!("The active VPS lost its recorded IPv4 or stopped running.");
            }
            let current = source_for(state, &row.server_id).await?;
            ensure!(
                current.address == ip.to_string(),
                "The new endpoint is not active in vpnctl."
            );
            ensure!(
                check_binding(state, &row.server_id, id).await?,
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
                let pin = job
                    .candidate_pin
                    .as_deref()
                    .context("Replacement pin is missing.")?;
                stage::prepare(state, job, ip, pin, true).await?;
                verify_candidate(&api, job, ip).await?;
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
            if !delete_source(state, &api, job).await? {
                return Ok(());
            }
            stage::remove_staged_certificate(job, ip).await?;
            job.phase = Phase::Complete;
            save(state, row, job, false).await
        }
        Phase::Complete | Phase::Cancelled => Ok(()),
    }
}

fn reset_order(job: &mut Job) {
    job.create_key = vpnctl_crypto::gen_uuid();
    job.name = attempt_name(&job.create_key);
    job.first_request = None;
    job.quota_blocked = false;
}

fn order_expired(job: &Job) -> bool {
    job.first_request
        .is_some_and(|first| Utc::now().timestamp() - first >= CREATE_WINDOW)
}

fn match_order(job: &Job, vps: Vec<api::Vps>) -> anyhow::Result<Option<String>> {
    let mut seen = vps.into_iter().filter(|vm| vm.name == job.name);
    let Some(vm) = seen.next() else {
        return Ok(None);
    };
    ensure!(
        job.first_request.is_some()
            && seen.next().is_none()
            && vm.plan_id == job.plan
            && vm.image == job.image
            && vm.id != job.source_vps
            && vpnctl_crypto::is_valid_uuid(&vm.id),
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
    let Some(id) = match_order(job, api.list().await?)? else {
        return Ok(false);
    };
    record_candidate(job, id);
    Ok(true)
}

async fn create(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
    api: &Api,
) -> anyhow::Result<()> {
    let recheck_original = job.automatic_route.is_some() && !job.delete_first;
    ensure!(
        job.automatic_route.is_none()
            || !job.delete_first
            || (row.held && job.source_delete_intent),
        "The one-slot replacement must confirm removal before ordering."
    );
    if reconcile_order(job, api).await? {
        return save(state, row, job, row.held).await;
    }
    let Some(first_request) = job.first_request else {
        if recheck_original && !confirm_automatic_start(state, row, job).await? {
            return Ok(());
        }
        let quote = api.preflight(&job.plan, &job.image).await?;
        ensure!(
            quote.monthly_eur == job.monthly_eur,
            "The VPS price changed."
        );
        job.first_request = Some(Utc::now().timestamp());
        return save(state, row, job, row.held).await;
    };
    let ssh_key = job
        .ssh_key
        .context("The provider deploy SSH key was not recorded.")?;
    if recheck_original {
        let source = source_for(state, &job.source.id).await?;
        ensure!(
            same_source(&source, &job.source),
            "The original SSH endpoint changed."
        );
        check_binding(state, &source.id, &job.source_vps).await?;
        ensure!(
            api.get(&job.source_vps)
                .await?
                .is_some_and(|vm| { vm.status == "running" && source_matches_vps(job, &vm) }),
            "ServersCamp did not confirm the original running VPS."
        );
        automatic::require_outage(state, job).await?;
    }
    ensure!(
        !order_expired(job),
        "The create retry window expired. Verify the VPS list before authorizing another order."
    );
    match api
        .create(&job.name, &job.plan, &job.image, ssh_key, &job.create_key)
        .await
    {
        Ok(id) => {
            ensure!(
                id != job.source_vps,
                "ServersCamp returned the original VPS ID."
            );
            record_candidate(job, id);
            save(state, row, job, row.held).await
        }
        Err(CreateError::Ambiguous) if Utc::now().timestamp() - first_request < POLL_LIMIT => {
            Ok(())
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

async fn candidate(api: &Api, job: &Job) -> anyhow::Result<api::Vps> {
    let id = job
        .candidate_vps
        .as_deref()
        .context("Replacement VPS ID was not recorded.")?;
    let vm = api
        .get(id)
        .await?
        .context("The candidate VPS is absent in ServersCamp.")?;
    ensure!(
        vm.id == id && vm.name == job.name && vm.plan_id == job.plan && vm.image == job.image,
        "Provider candidate identity changed."
    );
    Ok(vm)
}

async fn verify_candidate(api: &Api, job: &Job, expected_ip: Ipv4Addr) -> anyhow::Result<()> {
    let vm = candidate(api, job).await?;
    ensure!(
        vm.status == "running" && vm.ipv4 == Some(expected_ip),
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
    let source = source_for(state, &row.server_id).await?;
    ensure!(
        same_source(&source, &job.source),
        "The original SSH endpoint changed."
    );
    check_binding(state, &row.server_id, &job.source_vps).await?;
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
    let committed = state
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
            },
        )
        .await;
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
            endpoint.address == ip.to_string() && persisted.data == update.data,
            "Cutover state is inconsistent. Review the provider and inventory before resuming."
        );
    }
    crate::ssh_access::start_check(state.inv.clone(), source_for(state, &row.server_id).await?);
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
    ensure!(
        current.is_none_or(|ip| ip == candidate_ip || ip == original_ip),
        "WebSocket DNS points elsewhere. Restore the expected DNS record before resuming."
    );
    if !job.delete_first
        && api
            .get(&job.source_vps)
            .await?
            .is_some_and(|old| old.status == "running" && source_matches_vps(job, &old))
    {
        probe::publish_dns(name, current, original_ip, job.suspended_record.as_ref())
            .await
            .context("Could not restore WebSocket DNS to the original VPS.")?;
        job.dns_absent = false;
    } else {
        probe::withdraw_candidate_dns(name, current.unwrap_or(candidate_ip)).await?;
        job.dns_absent = true;
    }
    job.dns_intent = false;
    Ok(())
}
