use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, ensure};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, MissedTickBehavior};
use vpnctl_core::{Server, ServerId};
use vpnctl_inventory::{ServersCampAutoPolicy, ServersCampJob};

use crate::AppState;
use crate::node_probe_poller::{AlertSubject, push_alert};
use crate::wizard_bootstrap::DeployGuard;

use super::{CloudingProfile, Provider, serverspace, vstack};
use super::{
    Job, client, original_source, plan, probe, same_source, same_source_identity, source_for,
    source_matches_vps, verify_replacement_source_key,
};

const INTERVAL: Duration = Duration::from_secs(120);
const REQUIRED: u8 = 3;
const ALERT: &str = "server.serverscamp.auto_started";
const LIMIT_ALERT: &str = "server.serverscamp.auto_rate_limited";
const PAUSE_ALERT: &str = "server.serverscamp.auto_paused";

#[derive(Deserialize, Serialize)]
struct Policy {
    revision: String,
    initial_source: Server,
    initial_vps: String,
    plan: String,
    image: String,
    monthly: f64,
    #[serde(default)]
    hourly: Option<f64>,
    #[serde(default)]
    clouding: Option<CloudingProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serverspace_profile: Option<vstack::Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serverspace_monthly: Option<String>,
    #[serde(default)]
    bootstrap_key_fingerprint: Option<String>,
    credential: String,
    route_ipv4: Ipv4Addr,
    delete_first: bool,
}

#[derive(Default)]
struct Evidence {
    revision: String,
    previous: Option<Instant>,
    count: u8,
}

impl Evidence {
    fn record(&mut self, revision: &str, now: Instant, timeout: bool) -> bool {
        let consecutive = self.revision == revision
            && self.previous.is_some_and(|previous| {
                let elapsed = now.saturating_duration_since(previous);
                elapsed >= INTERVAL.saturating_sub(Duration::from_secs(15))
                    && elapsed <= INTERVAL.saturating_add(Duration::from_secs(60))
            });
        self.count = match (timeout, consecutive) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => self.count.saturating_add(1),
        };
        self.revision = revision.to_owned();
        self.previous = Some(now);
        self.count >= REQUIRED
    }
}

pub(super) async fn enable(state: &AppState, job: &Job) -> anyhow::Result<()> {
    let (source, jump) = source_for(state, &job.source.id, false).await?;
    ensure!(
        same_source(&source, &job.source) && jump == job.source_jump,
        "The original SSH endpoint changed."
    );
    verify_replacement_source_key(state, &source, jump, false).await?;
    let api = client(&job.source).await?;
    super::check_credential(job, &api)?;
    ensure!(
        api.get(&job.source_vps)
            .await?
            .is_some_and(|vm| { vm.status == "running" && source_matches_vps(job, &vm) }),
        "The provider must confirm the original running VPS after SSH verification."
    );
    if api.provider == Provider::Serverspace {
        serverspace::verify_source(&api, job).await?;
        serverspace::verify_quote(&api, job).await?;
        serverspace::verify_deploy_key(job)?;
    }
    let route = observe_route(state, &job.source).await?;
    let policy = Policy {
        revision: vpnctl_crypto::gen_uuid(),
        initial_source: job.source.clone(),
        initial_vps: job.source_vps.clone(),
        plan: job.plan.clone(),
        image: job.image.clone(),
        monthly: job.monthly_eur,
        hourly: job.hourly_eur,
        clouding: job.clouding.clone(),
        serverspace_profile: job.serverspace_profile.clone(),
        serverspace_monthly: job.serverspace_monthly.clone(),
        bootstrap_key_fingerprint: job.bootstrap_key_fingerprint.clone(),
        credential: job.credential_id.clone(),
        route_ipv4: route.route_ipv4,
        delete_first: job.delete_first,
    };
    state
        .inv
        .set_serverscamp_auto_policy(&job.source.id, Some(&serde_json::to_string(&policy)?))
        .await?;
    Ok(())
}

async fn observe_route(state: &AppState, source: &Server) -> anyhow::Result<probe::Outage> {
    let secrets = state.inv.list_server_secrets(&source.id).await?;
    let ports: Vec<_> =
        crate::quality_poller::declared_tcp_ports(&state.registry, source, &secrets)
            .into_iter()
            .collect();
    ensure!(!ports.is_empty(), "No VPN ports could be verified.");
    probe::outage(source.address.parse()?, source.ssh_port, &ports).await
}

async fn traffic(state: &AppState, id: &ServerId) -> anyhow::Result<Option<bool>> {
    let now = Utc::now();
    Ok(state
        .inv
        .serverscamp_recent_traffic(id, now - chrono::Duration::minutes(6), now)
        .await?)
}

pub(super) async fn require_outage(state: &AppState, job: &Job) -> anyhow::Result<()> {
    if let Some(approved_route) = job.automatic_route {
        let source = original_source(state, job).await?;
        let route = observe_route(state, &source).await?;
        ensure!(
            route.route_ipv4 == approved_route
                && route.all_timed_out
                && traffic(state, &job.source.id).await? != Some(true),
            "Automatic replacement paused because the outage is no longer confirmed."
        );
    }
    Ok(())
}

async fn notify_once(
    state: &AppState,
    id: &ServerId,
    provider: Provider,
    kind: &str,
    severity: &str,
    summary: &str,
) {
    let payload = serde_json::json!({"provider": provider.name()});
    match state
        .inv
        .insert_alert_if_no_unacked(
            kind,
            Some(id),
            severity,
            summary,
            Some(&payload.to_string()),
        )
        .await
    {
        Ok(Some(alert_id)) => {
            push_alert(
                &state.inv,
                kind,
                severity,
                AlertSubject::Server(id),
                &payload,
                Some(alert_id),
            )
            .await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, "Could not record automatic VPS replacement alert")
        }
    }
}

pub(super) async fn notify_paused(state: &AppState, job: &Job) {
    if job.automatic_route.is_some()
        && let Some(provider) = Provider::from_hoster(&job.source.hoster)
    {
        notify_once(
            state,
            &job.source.id,
            provider,
            PAUSE_ALERT,
            "warning",
            &format!(
                "Automatic {} replacement stopped. See the replacement status in Admin.",
                provider.name()
            ),
        )
        .await;
    }
}

async fn consider(
    state: &AppState,
    row: &ServersCampAutoPolicy,
    evidence: &mut Evidence,
) -> anyhow::Result<()> {
    let policy: Policy =
        serde_json::from_str(&row.data).context("Invalid automatic replacement policy.")?;
    let (source, jump) = source_for(state, &row.server_id, false).await?;
    let provider =
        Provider::from_hoster(&source.hoster).context("The VPS provider is unsupported.")?;
    ensure!(
        Provider::from_hoster(&policy.initial_source.hoster) == Some(provider),
        "The approved provider changed."
    );
    let bound = state
        .inv
        .serverscamp_provider_vps_id(&row.server_id)
        .await?;
    if bound.as_deref().is_none_or(|id| id == policy.initial_vps) {
        ensure!(
            if provider == Provider::ServersCamp {
                same_source_identity(&source, &policy.initial_source)
            } else {
                same_source(&source, &policy.initial_source)
            },
            "The approved original endpoint changed."
        );
    }
    let observed_traffic = traffic(state, &source.id).await?;
    let timeout = if observed_traffic == Some(true) {
        false
    } else {
        let route = observe_route(state, &source).await?;
        ensure!(
            route.route_ipv4 == policy.route_ipv4,
            "The approved client route changed."
        );
        route.all_timed_out
    };
    let endpoint = format!(
        "{}:{}:{}",
        policy.revision,
        source.address,
        bound.as_deref().unwrap_or(&policy.initial_vps)
    );
    if !evidence.record(&endpoint, Instant::now(), timeout) {
        return Ok(());
    }
    if row
        .rate_limited_until
        .is_some_and(|until| Utc::now().timestamp() < until)
    {
        notify_once(
            state,
            &row.server_id,
            provider,
            LIMIT_ALERT,
            "critical",
            &format!("{} reached the limit of three automatic starts per 24 hours. The client route is still timing out.", provider.name()),
        )
        .await;
        return Ok(());
    }
    let Some(_guard) = DeployGuard::try_acquire(&source.id.0) else {
        return Ok(());
    };
    let mut job = plan(state, source, jump, policy.delete_first).await?;
    ensure!(
        bound.as_deref().unwrap_or(&policy.initial_vps) == job.source_vps
            && policy.plan == job.plan
            && policy.image == job.image
            && policy.monthly == job.monthly_eur
            && policy.hourly == job.hourly_eur
            && policy.clouding == job.clouding
            && policy.serverspace_profile == job.serverspace_profile
            && policy.serverspace_monthly == job.serverspace_monthly
            && policy.bootstrap_key_fingerprint == job.bootstrap_key_fingerprint
            && policy.credential == job.credential_id,
        "The approved provider VPS, access or pricing changed. Review the automatic policy."
    );
    let api = client(&job.source).await?;
    super::check_credential(&job, &api)?;
    ensure!(
        api.get(&job.source_vps)
            .await?
            .is_some_and(|vm| { vm.status == "running" && source_matches_vps(&job, &vm) }),
        "The provider did not confirm the original running VPS."
    );
    job.source_confirmed = true;
    job.automatic_route = Some(policy.route_ipv4);
    original_source(state, &job).await?;
    let traffic_label = match observed_traffic {
        Some(false) => "zero",
        None => "missing",
        Some(true) => return Ok(()),
    };
    let traffic_reason = match observed_traffic {
        Some(false) => "Recent traffic samples show zero.",
        _ => "Recent traffic measurements are missing.",
    };
    let summary = format!(
        "Automatic {} replacement started after repeated SSH and VPN timeouts. {traffic_reason}",
        provider.name()
    );
    let payload = serde_json::json!({
        "provider": provider.name(),
        "rounds": REQUIRED,
        "traffic": traffic_label,
        "delete_first": job.delete_first,
    });
    let queued = ServersCampJob {
        server_id: row.server_id.clone(),
        data: serde_json::to_string(&job)?,
        active: true,
        held: false,
    };
    if let Some(alert_id) = state
        .inv
        .enqueue_serverscamp_auto_job(
            &queued,
            &row.data,
            Utc::now().timestamp(),
            &summary,
            &payload.to_string(),
        )
        .await?
    {
        evidence.count = 0;
        push_alert(
            &state.inv,
            ALERT,
            "warning",
            AlertSubject::Server(&row.server_id),
            &payload,
            Some(alert_id),
        )
        .await;
    }
    Ok(())
}

pub(super) fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut windows = HashMap::<ServerId, Evidence>::new();
        loop {
            ticker.tick().await;
            match state.inv.active_serverscamp_job().await {
                Ok(None) => {}
                _ => {
                    windows.clear();
                    continue;
                }
            }
            let Ok(policies) = state.inv.serverscamp_auto_policies().await else {
                windows.clear();
                continue;
            };
            windows.retain(|id, _| policies.iter().any(|policy| &policy.server_id == id));
            for policy in policies {
                let evidence = windows.entry(policy.server_id.clone()).or_default();
                if policy
                    .last_started_at
                    .is_some_and(|at| Utc::now().timestamp().saturating_sub(at) < 3600)
                {
                    *evidence = Evidence::default();
                    continue;
                }
                if let Err(error) = consider(&state, &policy, evidence).await {
                    *evidence = Evidence::default();
                    tracing::debug!(%error, "ServersCamp automatic replacement remained idle");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_timeouts_require_separate_fresh_checks_under_the_same_policy() {
        let start = Instant::now();
        let mut evidence = Evidence::default();
        assert!(!evidence.record("first", start, true));
        assert!(!evidence.record("first", start, true));
        assert!(!evidence.record("first", start + INTERVAL, true));
        assert!(!evidence.record("first", start + INTERVAL * 2, false));
        assert!(!evidence.record("first", start + INTERVAL * 3, true));
        assert!(!evidence.record("second", start + INTERVAL * 4, true));
        assert!(!evidence.record("second", start + INTERVAL * 5, true));
        assert!(evidence.record("second", start + INTERVAL * 6, true));
        assert!(!evidence.record("second", start + INTERVAL * 10, true));
    }
}
