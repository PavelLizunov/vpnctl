use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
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
    #[serde(default)]
    allow_background_traffic: bool,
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
    ports: Vec<u16>,
    previous: Option<Instant>,
    count: u8,
}

impl Evidence {
    fn record(&mut self, revision: &str, ports: &[u16], now: Instant, timeout: bool) -> bool {
        if ports.is_empty() {
            *self = Self::default();
            return false;
        }
        let consecutive = self.revision == revision
            && self.ports.as_slice() == ports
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
        self.ports.clear();
        self.ports.extend_from_slice(ports);
        self.previous = Some(now);
        self.count >= REQUIRED
    }
}

pub(super) async fn enable(
    state: &AppState,
    job: &Job,
    checked_route: Option<&str>,
) -> anyhow::Result<()> {
    let (source, jump) = source_for(state, &job.source.id).await?;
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
    match api.provider {
        Provider::Serverspace => {
            serverspace::verify_source(&api, job).await?;
            serverspace::verify_quote(&api, job).await?;
            serverspace::verify_deploy_key(job)?;
        }
        Provider::Clouding => {
            let (_, public) = super::stage::clouding_key().await?;
            ensure!(
                job.bootstrap_key_fingerprint.as_deref()
                    == Some(super::stage::digest(&public).as_str()),
                "The Clouding bootstrap key changed since the quote."
            );
            super::verify_quote(&api, job).await?;
        }
        Provider::ServersCamp => {}
    }
    let (route, _) = observe_route(state, &job.source).await?;
    let previous = state.inv.serverscamp_auto_policy(&job.source.id).await?;
    let keep_allowance = previous
        .as_ref()
        .and_then(|row| traffic_setting(row, api.provider))
        .is_some_and(|(_, allow)| allow);
    if let Some(expected) = checked_route {
        ensure!(
            expected == super::stage::digest(&route.route_ipv4.to_string()),
            "The client route changed again. Check it before approving automatic replacement."
        );
    } else if matches!(api.provider, Provider::Clouding | Provider::Serverspace)
        && let Some(previous) = previous
    {
        let previous: Policy = serde_json::from_str(&previous.data)?;
        ensure!(
            previous.route_ipv4 == route.route_ipv4,
            "Check the changed client route before approving automatic replacement."
        );
    }
    let policy = Policy {
        revision: vpnctl_crypto::gen_uuid(),
        allow_background_traffic: keep_allowance,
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

async fn observe_route(
    state: &AppState,
    source: &Server,
) -> anyhow::Result<(probe::Outage, Vec<u16>)> {
    let secrets = state.inv.list_server_secrets(&source.id).await?;
    let ports: Vec<_> =
        crate::quality_poller::declared_tcp_ports(&state.registry, source, &secrets)
            .into_iter()
            .collect();
    ensure!(!ports.is_empty(), "No VPN ports could be verified.");
    let route = probe::outage(source.address.parse()?, source.ssh_port, &ports).await?;
    Ok((route, ports))
}

pub(super) enum RouteCheck {
    Changed(String),
    TimedOut,
    Responding,
}

/// A manual observation never contributes to the scheduler's timeout window.
pub(super) async fn check_route(
    state: &AppState,
    source: &Server,
    row: &ServersCampAutoPolicy,
) -> anyhow::Result<RouteCheck> {
    let policy: Policy = serde_json::from_str(&row.data)?;
    let (route, _) = observe_route(state, source).await?;
    Ok(if route.route_ipv4 != policy.route_ipv4 {
        RouteCheck::Changed(super::stage::digest(&route.route_ipv4.to_string()))
    } else if route.all_timed_out {
        RouteCheck::TimedOut
    } else {
        RouteCheck::Responding
    })
}

const BACKGROUND_LIMIT: u64 = 256 * 1024;

impl Policy {
    fn supports_allowance(&self, id: &ServerId, provider: Provider) -> bool {
        // Clouding always requires zero VPN traffic before an automatic start.
        self.initial_source.id == *id
            && matches!(provider, Provider::ServersCamp | Provider::Serverspace)
            && Provider::from_hoster(&self.initial_source.hoster) == Some(provider)
    }
}

pub(super) fn traffic_setting(
    row: &ServersCampAutoPolicy,
    provider: Provider,
) -> Option<(String, bool)> {
    let policy = serde_json::from_str::<Policy>(&row.data).ok()?;
    policy
        .supports_allowance(&row.server_id, provider)
        .then_some((policy.revision, policy.allow_background_traffic))
}

pub(super) async fn change_traffic_setting(
    state: &AppState,
    id: &ServerId,
    revision: &str,
    allow: bool,
) -> anyhow::Result<()> {
    let row = state
        .inv
        .serverscamp_auto_policy(id)
        .await?
        .context("Disabled policy")?;
    let source = state.inv.get_server(id).await?.context("Missing server")?;
    let provider = Provider::from_hoster(&source.hoster).context("Unsupported provider")?;
    let mut policy: Policy = serde_json::from_str(&row.data)?;
    ensure!(
        policy.supports_allowance(id, provider)
            && policy.revision == revision
            && policy.allow_background_traffic != allow,
        "Invalid or stale traffic approval"
    );
    policy.revision = vpnctl_crypto::gen_uuid();
    policy.allow_background_traffic = allow;
    ensure!(
        state
            .inv
            .update_serverscamp_auto_policy(id, &row.data, &serde_json::to_string(&policy)?)
            .await?,
        "Automatic policy or job changed"
    );
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Traffic {
    Allowed(u64),
    Busy,
    Missing,
}

impl Traffic {
    fn background(sample: Option<(u64, bool)>) -> Self {
        match sample {
            Some((bytes, false)) if bytes <= BACKGROUND_LIMIT => Self::Allowed(bytes),
            Some(_) => Self::Busy,
            None => Self::Missing,
        }
    }
}

pub(super) async fn traffic(
    state: &AppState,
    id: &ServerId,
    allow: bool,
) -> anyhow::Result<Traffic> {
    let now = Utc::now();
    if allow {
        return Ok(Traffic::background(
            state.inv.serverscamp_background_traffic(id, now).await?,
        ));
    }
    Ok(
        match state
            .inv
            .serverscamp_recent_traffic(id, now - chrono::Duration::minutes(6), now)
            .await?
        {
            Some(false) => Traffic::Allowed(0),
            Some(true) => Traffic::Busy,
            None => Traffic::Missing,
        },
    )
}

async fn require_idle(state: &AppState, job: &Job) -> anyhow::Result<u64> {
    let id = &job.source.id;
    if let Some(revision) = &job.automatic_traffic_revision {
        let provider = Provider::from_hoster(&job.source.hoster).context("Unsupported provider")?;
        let setting = state
            .inv
            .serverscamp_auto_policy(id)
            .await?
            .and_then(|row| traffic_setting(&row, provider));
        ensure!(
            matches!(setting, Some((current, true)) if current == *revision),
            "Automatic replacement paused because the traffic approval changed."
        );
    }
    match traffic(state, id, job.automatic_traffic_revision.is_some()).await? {
        Traffic::Allowed(bytes) => Ok(bytes),
        Traffic::Busy => bail!(
            "Automatic replacement paused because VPN activity exceeded the approved limit or a connection was active."
        ),
        Traffic::Missing => bail!(
            "Automatic replacement paused because recent VPN traffic telemetry is unavailable."
        ),
    }
}

pub(super) fn require_saved_ports(job: &Job) -> anyhow::Result<()> {
    ensure!(
        job.automatic_route.is_none() || !job.automatic_ports.is_empty(),
        "No VPN ports were saved for this automatic replacement. Fresh outage checks are required."
    );
    Ok(())
}

pub(super) async fn require_outage(state: &AppState, job: &Job) -> anyhow::Result<()> {
    if let Some(approved_route) = job.automatic_route {
        require_saved_ports(job)?;
        let source = original_source(state, job).await?;
        require_idle(state, job).await?;
        let (route, ports) = observe_route(state, &source).await?;
        ensure!(
            job.automatic_ports == ports,
            "Automatic replacement paused because the VPN ports changed since the outage checks."
        );
        ensure!(
            route.route_ipv4 == approved_route && route.all_timed_out,
            "Automatic replacement paused because the outage is no longer confirmed."
        );
        require_idle(state, job).await?;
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
    let (source, jump) = source_for(state, &row.server_id).await?;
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
            if provider.supports_auto_gateway() {
                same_source_identity(&source, &policy.initial_source)
            } else {
                same_source(&source, &policy.initial_source)
            },
            "The approved original endpoint changed."
        );
    }
    let allow = policy.allow_background_traffic && policy.supports_allowance(&source.id, provider);
    if !matches!(
        traffic(state, &source.id, allow).await?,
        Traffic::Allowed(_)
    ) {
        *evidence = Evidence::default();
        return Ok(());
    }
    let (route, ports) = observe_route(state, &source).await?;
    ensure!(
        route.route_ipv4 == policy.route_ipv4,
        "The approved client route changed."
    );
    let endpoint = format!(
        "{}:{}:{}",
        policy.revision,
        source.address,
        bound.as_deref().unwrap_or(&policy.initial_vps)
    );
    if !evidence.record(&endpoint, &ports, Instant::now(), route.all_timed_out) {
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
    job.automatic_ports = ports;
    original_source(state, &job).await?;
    job.automatic_traffic_revision = allow.then_some(policy.revision);
    let bytes = require_idle(state, &job).await?;
    let limit = if allow { BACKGROUND_LIMIT } else { 0 };
    let summary = format!(
        "Automatic {} replacement started after repeated SSH and VPN timeouts. VPN traffic over six minutes: {bytes} bytes (limit {limit}). No active connections observed.",
        provider.name()
    );
    let payload = serde_json::json!({
        "provider": provider.name(),
        "rounds": REQUIRED,
        "traffic": if allow { "within_limit" } else { "zero" },
        "traffic_bytes": bytes,
        "traffic_limit_bytes": limit,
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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bounded_traffic_never_overrides_a_connection_or_incomplete_data() {
        for bytes in [0, 6144, 262_144] {
            assert_eq!(
                Traffic::background(Some((bytes, false))),
                Traffic::Allowed(bytes)
            );
            assert_eq!(Traffic::background(Some((bytes, true))), Traffic::Busy);
        }
        for bytes in [262_145, u64::MAX] {
            assert_eq!(Traffic::background(Some((bytes, false))), Traffic::Busy);
        }
        assert_eq!(Traffic::background(None), Traffic::Missing);
    }

    #[tokio::test]
    async fn traffic_approval_is_per_policy_and_checked_again_before_mutation() {
        use axum::{
            extract::{Path, State},
            http::{HeaderMap, StatusCode},
        };
        let mut job = super::super::tests::queued_job();
        job.source.id = ServerId("traffic-approval-fixture".into());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inventory.db");
        let inv = vpnctl_inventory::SqliteInventory::open(&path)
            .await
            .unwrap();
        inv.add_server(&job.source).await.unwrap();
        let id = &job.source.id;
        let policy = serde_json::json!({
            "revision":"old","initial_source":job.source,"initial_vps":job.source_vps,
            "plan":job.plan,"image":job.image,"monthly":job.monthly_eur,
            "credential":job.credential_id,"route_ipv4":"192.0.2.1","delete_first":true,
        });
        inv.set_serverscamp_auto_policy(id, Some(&policy.to_string()))
            .await
            .unwrap();
        let (state, writer) =
            crate::make_app_state_for_tests(inv, std::sync::Arc::new(vpnctl_core::Registry::new()));
        let row = state
            .inv
            .serverscamp_auto_policy(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            traffic_setting(&row, Provider::ServersCamp),
            Some(("old".into(), false))
        );
        assert_eq!(traffic_setting(&row, Provider::Clouding), None);
        let response = super::super::web::submit(
            State(state.clone()),
            Path(id.0.clone()),
            HeaderMap::new(),
            "action=traffic-256&policy_revision=old".into(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let row = state
            .inv
            .serverscamp_auto_policy(id)
            .await
            .unwrap()
            .unwrap();
        let (revision, allow) = traffic_setting(&row, Provider::ServersCamp).unwrap();
        assert!(allow);
        assert_ne!(revision, "old");
        assert!(
            serde_json::from_str::<Policy>(&row.data)
                .unwrap()
                .delete_first
        );
        assert!(
            change_traffic_setting(&state, id, "old", false)
                .await
                .is_err()
        );
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        sqlx::query("INSERT INTO vpn_server_counter_baselines(server_id,upload_total,download_total,uptime_seconds,observed_at,upload_pending)
            VALUES (?1,0,0,0,unixepoch(),1)").bind(&id.0).execute(&pool).await.unwrap();
        for minutes in 0..6 {
            sqlx::query("INSERT INTO vpn_connection_stats(server_id, ts) VALUES (?1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2))")
                .bind(&id.0).bind(format!("-{minutes} minutes")).execute(&pool).await.unwrap();
        }
        let delta = vpnctl_inventory::VpnStatsDelta {
            user_id: None,
            upload_bytes: 131_072,
            download_bytes: 131_071,
            active_connections: 0,
        };
        state.inv.record_vpn_stats(id, &[delta]).await.unwrap();
        assert!(require_idle(&state, &job).await.is_err());
        job.automatic_traffic_revision = Some(revision.clone());
        let saved: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
        assert_eq!(require_idle(&state, &saved).await.unwrap(), 262_144);
        state
            .inv
            .record_vpn_stats(
                id,
                &[vpnctl_inventory::VpnStatsDelta {
                    user_id: None,
                    upload_bytes: 0,
                    download_bytes: 0,
                    active_connections: 1,
                }],
            )
            .await
            .unwrap();
        assert!(require_idle(&state, &saved).await.is_err());
        change_traffic_setting(&state, id, &revision, false)
            .await
            .unwrap();
        assert!(
            require_idle(&state, &saved)
                .await
                .unwrap_err()
                .to_string()
                .contains("approval changed")
        );
        assert!(state.inv.active_serverscamp_job().await.unwrap().is_none());
        writer.abort();
    }

    #[test]
    fn consecutive_timeouts_require_separate_fresh_checks_under_the_same_policy() {
        let start = Instant::now();
        let mut evidence = Evidence::default();
        let ports = [443];
        assert!(!evidence.record("first", &ports, start, true));
        assert!(!evidence.record("first", &ports, start, true));
        assert!(!evidence.record("first", &ports, start + INTERVAL, true));
        assert!(!evidence.record("first", &ports, start + INTERVAL * 2, false));
        assert!(!evidence.record("first", &ports, start + INTERVAL * 3, true));
        assert!(!evidence.record("second", &ports, start + INTERVAL * 4, true));
        assert!(!evidence.record("second", &ports, start + INTERVAL * 5, true));
        assert!(evidence.record("second", &ports, start + INTERVAL * 6, true));
        assert!(!evidence.record("second", &ports, start + INTERVAL * 10, true));
    }

    #[test]
    fn changing_vpn_ports_restarts_outage_confirmation() {
        let start = Instant::now();
        let mut evidence = Evidence::default();
        assert!(!evidence.record("fixture", &[443], start, true));
        assert!(!evidence.record("fixture", &[443], start + INTERVAL, true));
        assert!(!evidence.record("fixture", &[443, 8443], start + INTERVAL * 2, true));
        assert!(!evidence.record("fixture", &[443, 8443], start + INTERVAL * 3, true));
        assert!(evidence.record("fixture", &[443, 8443], start + INTERVAL * 4, true));
    }

    #[test]
    fn missing_ports_discard_prior_rounds_and_cannot_confirm_an_outage() {
        let start = Instant::now();
        let mut evidence = Evidence::default();
        assert!(!evidence.record("fixture", &[443], start, true));
        assert!(!evidence.record("fixture", &[443], start + INTERVAL, true));
        for round in 2..=4 {
            assert!(!evidence.record("fixture", &[], start + INTERVAL * round, true));
        }
        assert_eq!(evidence.count, 0);
        assert!(!evidence.record("fixture", &[443], start + INTERVAL * 5, true));
        assert!(!evidence.record("fixture", &[443], start + INTERVAL * 6, true));
        assert!(evidence.record("fixture", &[443], start + INTERVAL * 7, true));
    }

    #[tokio::test]
    async fn missing_traffic_clears_the_timeout_window_without_queuing_replacement() {
        assert_missing_traffic_clears_window(None).await;
        assert_missing_traffic_clears_window(Some("Serverspace.io")).await;
        assert_missing_traffic_clears_window(Some("Clouding.IO")).await;
    }

    async fn assert_missing_traffic_clears_window(gateway_hoster: Option<&str>) {
        let mut job = super::super::tests::queued_job();
        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inventory.db"))
            .await
            .unwrap();
        if let Some(hoster) = gateway_hoster {
            job.source.hoster = hoster.into();
            job.source.address = "93.184.216.34".into();
            job.source.trusted_host_fingerprint =
                Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        }
        inv.add_server(&job.source).await.unwrap();
        let policy = Policy {
            revision: "fixture-policy".into(),
            allow_background_traffic: false,
            initial_source: job.source.clone(),
            initial_vps: job.source_vps.clone(),
            plan: job.plan,
            image: job.image,
            monthly: job.monthly_eur,
            hourly: job.hourly_eur,
            clouding: job.clouding,
            serverspace_profile: None,
            serverspace_monthly: None,
            bootstrap_key_fingerprint: None,
            credential: job.credential_id,
            route_ipv4: Ipv4Addr::new(198, 51, 100, 2),
            delete_first: gateway_hoster.is_none(),
        };
        inv.set_serverscamp_auto_policy(
            &job.source.id,
            Some(&serde_json::to_string(&policy).unwrap()),
        )
        .await
        .unwrap();
        if gateway_hoster.is_some() {
            let mut gateway = job.source.clone();
            gateway.id = ServerId("gateway".into());
            gateway.address = "10.0.0.9".into();
            inv.add_server(&gateway).await.unwrap();
            inv.set_server_routing_policy_as(
                "admin",
                &job.source.id,
                vpnctl_inventory::ServerRole::VpnExit,
                Some(&gateway.id),
            )
            .await
            .unwrap();
        }
        let [row] = inv
            .serverscamp_auto_policies()
            .await
            .unwrap()
            .try_into()
            .unwrap();
        let mut evidence = Evidence {
            revision: format!(
                "{}:{}:{}",
                policy.revision, job.source.address, job.source_vps
            ),
            ports: vec![443],
            previous: Some(Instant::now() - INTERVAL),
            count: REQUIRED - 1,
        };
        let (state, writer) =
            crate::make_app_state_for_tests(inv, std::sync::Arc::new(vpnctl_core::Registry::new()));
        assert_eq!(
            traffic(&state, &job.source.id, false).await.unwrap(),
            Traffic::Missing
        );
        consider(&state, &row, &mut evidence).await.unwrap();
        assert_eq!(evidence.count, 0);
        assert!(evidence.previous.is_none());
        assert!(state.inv.active_serverscamp_job().await.unwrap().is_none());
        if gateway_hoster.is_some() {
            let mut queued = super::super::tests::queued_job();
            (queued.source, queued.source_jump) = source_for(&state, &row.server_id).await.unwrap();
            queued.automatic_route = Some(policy.route_ipv4);
            original_source(&state, &queued).await.unwrap();
            state
                .inv
                .update_trusted_fingerprint(
                    &ServerId("gateway".into()),
                    "SHA256:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
                .await
                .unwrap();
            let error = original_source(&state, &queued).await.unwrap_err();
            assert_eq!(error.to_string(), "The original SSH gateway changed.");
            state
                .inv
                .update_trusted_fingerprint(
                    &job.source.id,
                    "SHA256:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
                .await
                .unwrap();
            let error = consider(&state, &row, &mut evidence).await.unwrap_err();
            assert_eq!(error.to_string(), "The approved original endpoint changed.");
        }
        writer.abort();
    }

    #[test]
    fn clouding_policy_never_accepts_a_background_traffic_allowance() {
        let mut job = super::super::tests::queued_job();
        job.source.hoster = "clouding.io".into();
        job.source.address = "93.184.216.34".into();
        job.source.trusted_host_fingerprint =
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        let policy = Policy {
            revision: "fixture-policy".into(),
            allow_background_traffic: true,
            initial_source: job.source.clone(),
            initial_vps: job.source_vps,
            plan: job.plan,
            image: job.image,
            monthly: job.monthly_eur,
            hourly: job.hourly_eur,
            clouding: job.clouding,
            serverspace_profile: None,
            serverspace_monthly: None,
            bootstrap_key_fingerprint: None,
            credential: job.credential_id,
            route_ipv4: Ipv4Addr::new(198, 51, 100, 2),
            delete_first: false,
        };
        let row = ServersCampAutoPolicy {
            server_id: job.source.id.clone(),
            data: serde_json::to_string(&policy).unwrap(),
            last_started_at: None,
            rate_limited_until: None,
        };
        assert!(!policy.supports_allowance(&job.source.id, Provider::Clouding));
        assert_eq!(traffic_setting(&row, Provider::Clouding), None);
    }
}
