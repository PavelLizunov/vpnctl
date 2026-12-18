use std::net::Ipv4Addr;

use anyhow::{Context, bail, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use vpnctl_inventory::ServersCampJob;

use crate::AppState;
use crate::provider_first_vps::serverspace as vstack;
use vstack::{Profile, Task, TaskState};

use super::api::Vps;
use super::{
    Api, Job, POLL_LIMIT, Phase, RetireRetry, SshKeyId, active_candidate, check_binding,
    check_credential, confirm_automatic_start, ensure_candidate_discard_safe, order_expired,
    original_source, persist, record_candidate, request_parallel_delete, save, source_matches_vps,
    stage, verify_candidate,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct SourceIdentity {
    name: String,
    ssh_keys: Option<Vec<i32>>,
}

impl SourceIdentity {
    pub(super) fn from_server(server: &vstack::Server) -> anyhow::Result<Self> {
        let name = server
            .name
            .as_ref()
            .filter(|name| !name.trim().is_empty())
            .context("The provider VPS name is missing.")?;
        let mut ssh_keys = server.ssh_key_ids.clone();
        if let Some(keys) = &mut ssh_keys {
            keys.sort_unstable();
        }
        Ok(Self {
            name: name.clone(),
            ssh_keys,
        })
    }
}

fn profile(job: &Job) -> anyhow::Result<&Profile> {
    job.serverspace_profile
        .as_ref()
        .context("The Serverspace profile was not recorded.")
}

fn imported_key(job: &Job) -> anyhow::Result<i32> {
    match job.ssh_key.as_ref() {
        Some(SshKeyId::Serverspace { serverspace }) if *serverspace > 0 => Ok(*serverspace),
        _ => bail!("The Serverspace deploy SSH key was not recorded."),
    }
}

pub(super) fn deploy_public_key() -> anyhow::Result<String> {
    let public_key = crate::ssh_subprocess::read_public_key(&crate::app::deploy_key_path())
        .context("Controller deploy public key is unavailable.")?;
    let mut fields = public_key.split_ascii_whitespace();
    let (Some("ssh-ed25519"), Some(key)) = (fields.next(), fields.next()) else {
        bail!("The deploy public key is not Ed25519.");
    };
    Ok(format!("ssh-ed25519 {key}"))
}

pub(super) fn verify_deploy_key(job: &Job) -> anyhow::Result<String> {
    let public = deploy_public_key()?;
    ensure!(
        job.bootstrap_key_fingerprint.as_deref() == Some(stage::digest(&public).as_str()),
        "The Serverspace deploy public key changed since the quote."
    );
    Ok(public)
}

pub(super) async fn monthly_quote(api: &Api, profile: &Profile) -> anyhow::Result<String> {
    let quote = api.serverspace()?.quote(profile).await?;
    ensure!(
        quote.currency == "EUR" && quote.charge_interval_minutes == 10,
        "Serverspace replacement requires a EUR quote with ten-minute billing."
    );
    Ok(quote.month_equivalent)
}

pub(super) async fn verify_quote(api: &Api, job: &Job) -> anyhow::Result<()> {
    let monthly = monthly_quote(api, profile(job)?).await?;
    ensure!(
        job.serverspace_monthly.as_deref() == Some(monthly.as_str()),
        "The exact Serverspace VPS price changed."
    );
    Ok(())
}

fn names_known(list: &[Vps]) -> bool {
    list.iter().all(|vm| !vm.name.trim().is_empty())
}

async fn verify_unique_vps(api: &Api, vm: &Vps) -> anyhow::Result<()> {
    let list = api.list().await?;
    ensure!(
        names_known(&list),
        "Serverspace did not report the names of all listed VPS instances."
    );
    let mut matching = list.iter().filter(|entry| {
        entry.id == vm.id
            || entry.name == vm.name
            || entry.ipv4.is_some_and(|ip| Some(ip) == vm.ipv4)
    });
    ensure!(
        matching.next().is_some_and(|entry| entry.id == vm.id
            && entry.name == vm.name
            && entry.ipv4.is_none_or(|ip| Some(ip) == vm.ipv4))
            && matching.next().is_none(),
        "Serverspace did not confirm a unique VPS with the recorded name and IPv4."
    );
    Ok(())
}

pub(super) async fn planning_source(api: &Api, listed: &Vps, ip: Ipv4Addr) -> anyhow::Result<Vps> {
    let detail = api
        .get(&listed.id)
        .await?
        .context("The original Serverspace VPS is absent.")?;
    ensure!(
        detail.name == listed.name
            && !detail.name.trim().is_empty()
            && detail.ipv4 == Some(ip)
            && detail.status == "running"
            && detail
                .serverspace
                .as_ref()
                .is_some_and(|server| server.login.as_deref() == Some("root")),
        "Serverspace did not confirm the original running VPS and root login."
    );
    verify_unique_vps(api, &detail).await?;
    api.serverspace()?
        .verify_no_recovery_data(&detail.id)
        .await?;
    Ok(detail)
}

pub(super) fn source_matches(job: &Job, vm: &Vps) -> bool {
    let Some(server) = &vm.serverspace else {
        return false;
    };
    job.serverspace_profile
        .as_ref()
        .is_some_and(|profile| server.replacement_profile().as_ref() == Some(profile))
        && job.serverspace_source.as_ref().is_some_and(|identity| {
            SourceIdentity::from_server(server).is_ok_and(|current| &current == identity)
        })
        && server.login.as_deref() == Some("root")
}

pub(super) async fn verify_source(api: &Api, job: &Job) -> anyhow::Result<()> {
    let vm = api
        .get(&job.source_vps)
        .await?
        .context("The original Serverspace VPS is absent.")?;
    ensure!(
        vm.status == "running" && source_matches_vps(job, &vm),
        "The original Serverspace VPS changed or stopped running."
    );
    verify_unique_vps(api, &vm).await?;
    api.serverspace()?.verify_no_recovery_data(&vm.id).await?;
    Ok(())
}

fn check_task(
    task: &Task,
    task_id: &str,
    expected_kind: [&str; 2],
    location: &str,
    server_id: Option<&str>,
) -> anyhow::Result<()> {
    ensure!(
        task.id == task_id
            && expected_kind.contains(&task.kind.as_str())
            && task.location_id.as_deref().is_none_or(|id| id == location)
            && task
                .server_id
                .as_deref()
                .is_none_or(|id| server_id.is_none_or(|expected| id == expected)),
        "The Serverspace task does not match the saved VPS, location or operation."
    );
    Ok(())
}

fn known_create_vps(job: &Job) -> anyhow::Result<Option<&str>> {
    let observed = job.serverspace_create_vps.as_deref();
    let candidate = job.candidate_vps.as_deref();
    ensure!(
        !matches!((observed, candidate), (Some(a), Some(b)) if a != b)
            && observed.or(candidate) != Some(job.source_vps.as_str()),
        "The saved Serverspace order points to a different VPS."
    );
    Ok(observed.or(candidate))
}

fn record_task_resource(job: &mut Job, task: &Task) -> bool {
    if job.serverspace_create_vps.is_none()
        && let Some(id) = &task.server_id
    {
        job.serverspace_create_vps = Some(id.clone());
        return true;
    }
    false
}

async fn create_task(api: &Api, job: &Job) -> anyhow::Result<Option<Task>> {
    let Some(id) = job.create_action_id.as_deref() else {
        return Ok(None);
    };
    let task = api.serverspace()?.task(id).await?;
    if let Some(task) = &task {
        check_task(
            task,
            id,
            ["ServerCreate", "CreateServer"],
            &profile(job)?.location_id,
            known_create_vps(job)?,
        )?;
        ensure!(
            task.server_id.as_deref() != Some(&job.source_vps),
            "The Serverspace create task points to the original VPS."
        );
    }
    Ok(task)
}

pub(super) async fn create_completed(api: &Api, job: &Job) -> anyhow::Result<bool> {
    if job.create_action_id.is_none() {
        ensure!(
            !job.serverspace_create_rejected,
            "Serverspace rejected the request but lists an exact candidate. Review or discard it before any new order."
        );
        return Ok(known_create_vps(job)?.is_some());
    }
    match create_task(api, job).await?.map(|task| task.state) {
        Some(TaskState::Completed) => Ok(true),
        Some(TaskState::Failed | TaskState::Canceled) => {
            bail!(
                "Serverspace reported a failed create task. Inspect or discard the confirmed candidate from Admin."
            )
        }
        _ => Ok(false),
    }
}

pub(super) fn candidate_matches(job: &Job, vm: &Vps) -> bool {
    let Some(server) = &vm.serverspace else {
        return false;
    };
    let (Ok(profile), Ok(key)) = (profile(job), imported_key(job)) else {
        return false;
    };
    server.login.as_deref() == Some("root")
        && server.replacement_profile().as_ref() == Some(profile)
        && server.matches_order(profile, &job.name, key) == Some(true)
}

async fn listed_order(api: &Api, job: &Job, known: Option<&str>) -> anyhow::Result<Option<Vps>> {
    let list = api.list().await?;
    ensure!(
        names_known(&list),
        "Serverspace did not report the names of all listed VPS instances."
    );
    let mut matching = list
        .into_iter()
        .filter(|vm| vm.name == job.name || known == Some(vm.id.as_str()));
    let Some(vm) = matching.next() else {
        return Ok(None);
    };
    ensure!(
        matching.next().is_none()
            && vm.name == job.name
            && vm.id != job.source_vps
            && known.is_none_or(|id| id == vm.id),
        "Serverspace reported conflicting VPS identities for the saved order."
    );
    Ok(Some(vm))
}

pub(super) async fn reconcile_order(job: &mut Job, api: &Api) -> anyhow::Result<bool> {
    if job.first_request.is_none() {
        return Ok(false);
    }
    let task = create_task(api, job).await?;
    if let Some(task) = &task
        && record_task_resource(job, task)
    {
        // Persist the returned resource ID before further provider reads.
        return Ok(true);
    }
    if job.create_action_id.is_some()
        && task
            .as_ref()
            .is_none_or(|task| matches!(task.state, TaskState::New | TaskState::InProgress))
    {
        return Ok(false);
    }
    let Some(listed) = listed_order(api, job, known_create_vps(job)?).await? else {
        return Ok(false);
    };
    let Some(detail) = api.get(&listed.id).await? else {
        return Ok(false);
    };
    if matches!(detail.status.as_str(), "unknown" | "creating") {
        return Ok(false);
    }
    ensure!(
        candidate_matches(job, &detail),
        "The Serverspace candidate does not match the exact attempt, profile and imported SSH key."
    );
    job.serverspace_create_vps = Some(detail.id.clone());
    // A terminal failed task with a confirmed resource can reach Wait for
    // explicit discard. The wait transition requires successful creation.
    record_candidate(job, detail.id);
    Ok(true)
}

pub(super) async fn serverspace_order_may_be_abandoned(
    job: &Job,
    api: &Api,
) -> anyhow::Result<bool> {
    check_credential(job, api)?;
    if api.provider != super::Provider::Serverspace
        || job.phase != Phase::Create
        || !abandonment_window_open(job)
        || job.delete_first
        || job.source_delete_intent
        || job.candidate_vps.is_some()
    {
        return Ok(false);
    }
    let task = create_task(api, job).await?;
    let terminal_failure = task
        .as_ref()
        .is_some_and(|task| matches!(task.state, TaskState::Failed | TaskState::Canceled));
    let rejected = job.create_action_id.is_none() && job.serverspace_create_rejected;
    if !rejected && !terminal_failure {
        return Ok(false);
    }
    let known = known_create_vps(job)?.or_else(|| task.as_ref()?.server_id.as_deref());
    if let Some(id) = known
        && api.get(id).await?.is_some()
    {
        return Ok(false);
    }
    Ok(listed_order(api, job, known).await?.is_none())
}

pub(super) fn abandonment_window_open(job: &Job) -> bool {
    job.first_request.is_some()
        && ((job.create_action_id.is_none() && job.serverspace_create_rejected)
            || order_expired(job))
}

pub(super) async fn create(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
) -> anyhow::Result<()> {
    ensure!(
        !row.held && job.source_confirmed && !job.delete_first,
        "Serverspace replacement requires a verified original VPS still serving in vpnctl."
    );
    if let Some(started) = job.first_request {
        if reconcile_order(job, api).await? {
            return save(state, row, job, false).await;
        }
        ensure!(
            Utc::now().timestamp() < started.saturating_add(POLL_LIMIT),
            "Serverspace has not confirmed this order. Check the saved attempt in Admin."
        );
        return Ok(());
    }

    let public = verify_deploy_key(job)?;
    let key = imported_key(job)?;
    ensure!(
        api.serverspace()?
            .ensure_ssh_key("vpnctl-deploy", &public)
            .await?
            == key,
        "The imported Serverspace deploy key changed since preflight."
    );
    let source = original_source(state, job).await?;
    if job.source_jump.is_some() {
        super::verify_source_key(&source, job.source_jump.clone()).await?;
    }
    check_binding(state, &source, &job.source_vps).await?;
    verify_quote(api, job).await?;
    verify_source(api, job).await?;
    ensure!(
        listed_order(api, job, None).await?.is_none(),
        "A Serverspace VPS already uses this attempt name."
    );

    if !confirm_automatic_start(state, row, job).await? {
        return Ok(());
    }
    submit_order(state, row, api, job, key).await
}

async fn submit_order(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
    key: i32,
) -> anyhow::Result<()> {
    ensure!(
        job.first_request.is_none(),
        "The Serverspace order may already be in progress."
    );
    if job.source_jump.is_some() {
        original_source(state, job).await?;
    }
    let mut intent = job.clone();
    intent.first_request = Some(Utc::now().timestamp());
    *row = persist(state, row, &intent, false).await?;
    *job = intent;
    match api
        .serverspace()?
        .submit_confirmed_create(profile(job)?, &job.name, key)
        .await
    {
        Ok(submission) => {
            record_submission(job, submission);
            *row = persist(state, row, job, false).await?;
            known_create_vps(job)?;
            Ok(())
        }
        Err(vstack::CreateError::Rejected(error)) => {
            job.serverspace_create_rejected = true;
            *row = persist(state, row, job, false).await?;
            Err(error.into())
        }
        Err(vstack::CreateError::Ambiguous) => Ok(()),
    }
}

fn record_submission(job: &mut Job, submission: vstack::Submission) {
    job.create_action_id = Some(submission.task_id);
    job.serverspace_create_vps = submission.server_id;
}

async fn delete_task(api: &Api, job: &Job, id: &str) -> anyhow::Result<Option<TaskState>> {
    let Some(task_id) = job.retire_action_id.as_deref() else {
        return Ok(None);
    };
    ensure!(
        !job.retire_failed_actions
            .iter()
            .any(|failed| failed == task_id),
        "Serverspace returned a previously failed delete task."
    );
    let Some(task) = api.serverspace()?.task(task_id).await? else {
        return Ok(None);
    };
    check_task(
        &task,
        task_id,
        ["ServerDelete", "DeleteServer"],
        &profile(job)?.location_id,
        Some(id),
    )?;
    Ok(Some(task.state))
}

fn terminal(status: Option<&TaskState>) -> bool {
    matches!(
        status,
        Some(TaskState::Completed | TaskState::Failed | TaskState::Canceled)
    )
}

fn delete_retry_allowed(job: &Job, status: Option<&TaskState>) -> bool {
    job.retire_retry == RetireRetry::Requested
        && job.retire_failed_actions.is_empty()
        && job.retire_action_id.is_some()
        && status == Some(&TaskState::Failed)
}

pub(super) async fn remove_vps(
    state: &AppState,
    row: &mut ServersCampJob,
    api: &Api,
    job: &mut Job,
) -> anyhow::Result<bool> {
    ensure!(
        !row.held && !job.delete_first,
        "Serverspace uses parallel replacement."
    );
    let discard = job.phase == Phase::Discard;
    ensure!(
        discard || job.phase == Phase::Retire,
        "Serverspace removal requires cutover or an unpublished discard."
    );
    let id = if discard {
        known_create_vps(job)?
            .filter(|id| job.candidate_vps.as_deref() == Some(*id))
            .context("The Serverspace candidate ID was not confirmed by read-back.")?
    } else {
        &job.source_vps
    }
    .to_owned();
    let initial_vm = api.get(&id).await?;
    let status = delete_task(api, job, &id).await?;
    if discard && job.create_action_id.is_some() {
        ensure!(
            terminal(
                create_task(api, job)
                    .await?
                    .as_ref()
                    .map(|task| &task.state)
            ),
            "The Serverspace create task may still materialize the candidate."
        );
    }
    if initial_vm.is_none()
        && (job.retire_action_id.is_none() || terminal(status.as_ref()))
        && api.list().await?.iter().all(|listed| listed.id != id)
    {
        return Ok(true);
    }

    let observing = job.retire_requested_at.is_some() || job.retire_action_id.is_some();
    if observing && !delete_retry_allowed(job, status.as_ref()) {
        if job.retire_retry == RetireRetry::Requested {
            job.retire_retry = RetireRetry::Available;
            *row = persist(state, row, job, false).await?;
        }
        ensure!(
            !matches!(status, Some(TaskState::Failed | TaskState::Canceled)),
            "Serverspace reported a failed delete task. Review the VPS in the provider console and resume."
        );
        ensure!(
            job.retire_requested_at
                .is_some_and(|at| Utc::now().timestamp() < at.saturating_add(POLL_LIMIT)),
            "Serverspace has not confirmed VPS removal. Review the VPS and task in the provider console and resume."
        );
        return Ok(false);
    }
    if !discard {
        verify_cutover(state, api, job).await?;
    }
    let vm = api
        .get(&id)
        .await?
        .context("Serverspace did not confirm the VPS to delete.")?;
    ensure!(
        matches!(vm.status.as_str(), "running" | "stopped"),
        "Serverspace did not confirm a stable VPS to delete."
    );
    if discard {
        ensure!(
            candidate_matches(job, &vm) && job.candidate_ip.is_none_or(|ip| vm.ipv4 == Some(ip)),
            "The Serverspace candidate identity changed."
        );
    } else {
        ensure!(
            source_matches_vps(job, &vm),
            "The original Serverspace VPS identity changed."
        );
    }
    verify_unique_vps(api, &vm).await?;
    api.serverspace()?.verify_no_recovery_data(&id).await?;
    if discard {
        ensure_candidate_discard_safe(state, job, &vm).await?;
    }
    request_parallel_delete(state, row, api, job, &id, observing).await
}

async fn verify_cutover(state: &AppState, api: &Api, job: &Job) -> anyhow::Result<()> {
    let ip = job
        .candidate_ip
        .context("Replacement IPv4 was not recorded.")?;
    let pin = job
        .candidate_pin
        .as_deref()
        .context("Replacement pin is missing.")?;
    let candidate = job
        .candidate_vps
        .as_deref()
        .context("Replacement VPS ID was not recorded.")?;
    let current = active_candidate(state, job, ip, pin).await?;
    ensure!(
        check_binding(state, &current, candidate).await?,
        "The replacement binding is missing from vpnctl."
    );
    stage::verify_direct_candidate(state, &current, ip, pin).await?;
    verify_candidate(api, job, ip).await?;

    Ok(())
}

#[cfg(test)]
mod tests;
