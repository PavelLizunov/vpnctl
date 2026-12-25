use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, sleep};
use vpnctl_boosty_bridge::{ApplyMode, SyncReport, sync_from_inventory};
use vpnctl_core::{Registry, Server, UserId};
use vpnctl_inventory::{BoostySettings, SqliteInventory};

const DEFAULT_INTERVAL_SECS: u64 = 3600;
const MIN_INTERVAL_SECS: u64 = 60;
const SETTINGS_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) const SYNC_FAILED_ALERT_KIND: &str = "boosty.sync.failed";

pub(crate) fn effective_interval_secs(stored: u64) -> u64 {
    if stored == 0 {
        DEFAULT_INTERVAL_SECS
    } else {
        stored.max(MIN_INTERVAL_SECS)
    }
}

#[derive(Default)]
struct PollSchedule {
    last_completed_or_enabled_at: Option<Instant>,
}

impl PollSchedule {
    fn delay(&mut self, now: Instant, enabled: bool, interval_secs: u64) -> Duration {
        if !enabled {
            self.last_completed_or_enabled_at = None;
            return SETTINGS_RECHECK_INTERVAL;
        }

        let anchor = *self.last_completed_or_enabled_at.get_or_insert(now);
        // Keep timer durations bounded even for very large stored intervals.
        Duration::from_secs(effective_interval_secs(interval_secs))
            .saturating_sub(now - anchor)
            .min(SETTINGS_RECHECK_INTERVAL)
    }

    fn record_completion(&mut self, now: Instant) {
        self.last_completed_or_enabled_at = Some(now);
    }
}

pub fn spawn_boosty_sync_poller(
    inv: SqliteInventory,
    registry: Arc<Registry>,
    deploy_key_path: PathBuf,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut schedule = PollSchedule::default();

        loop {
            let Some(settings) = read_settings(&inv).await else {
                sleep(SETTINGS_RECHECK_INTERVAL).await;
                continue;
            };
            let delay = schedule.delay(
                Instant::now(),
                settings.enabled,
                settings.poll_interval_secs,
            );
            if delay.is_zero() {
                run_enabled_tick(
                    &inv,
                    &registry,
                    &deploy_key_path,
                    settings.auto_disable_lapsed,
                )
                .await;
                schedule.record_completion(Instant::now());
            } else {
                sleep(delay).await;
            }
        }
    })
}

async fn read_settings(inv: &SqliteInventory) -> Option<BoostySettings> {
    match inv.get_boosty_settings().await {
        Ok(settings) => Some(settings),
        Err(_) => {
            tracing::warn!(
                target = "vpnctld::boosty",
                "read boosty_settings failed. Skipping tick. Check /admin/boosty?view=sync"
            );
            None
        }
    }
}

pub async fn run_tick(inv: &SqliteInventory, registry: &Arc<Registry>, deploy_key_path: &Path) {
    if let Some(settings) = read_settings(inv).await
        && settings.enabled
    {
        run_enabled_tick(inv, registry, deploy_key_path, settings.auto_disable_lapsed).await;
    }
}

async fn run_enabled_tick(
    inv: &SqliteInventory,
    registry: &Arc<Registry>,
    deploy_key_path: &Path,
    auto_disable_lapsed: bool,
) {
    let mode = if auto_disable_lapsed {
        ApplyMode::Full
    } else {
        ApplyMode::EnableOnly
    };

    match sync_from_inventory(inv, mode).await {
        Ok(report) => handle_sync_report(inv, registry, deploy_key_path, report).await,
        Err(e) => note_sync_failure(inv, &e).await,
    }
}

async fn handle_sync_report(
    inv: &SqliteInventory,
    registry: &Arc<Registry>,
    deploy_key_path: &Path,
    report: SyncReport,
) {
    note_sync_report(inv, &report).await;
    tracing::info!(
        target = "vpnctld::boosty",
        enabled = report.enabled.len(),
        disabled = report.disabled.len(),
        lapsed_pending = report.lapsed_pending.len(),
        grace_pending = report.grace_pending.len(),
        provisioned = report.provisioned.len(),
        new_subscribers = report.new_subscribers.len(),
        suppressed_disables = report.suppressed_disables.len(),
        errors = report.errors.len(),
        "boosty sync tick"
    );
    let flipped: Vec<String> = report
        .enabled
        .into_iter()
        .chain(report.disabled)
        .chain(report.provisioned)
        .collect();
    if !flipped.is_empty() {
        deploy_flipped_users(inv, registry, deploy_key_path, &flipped, "boosty.sync").await;
    }
}

async fn note_sync_failure(inv: &SqliteInventory, err: &vpnctl_boosty_bridge::BridgeError) {
    let summary = vpnctl_boosty_bridge::sync_failure_summary(err);
    tracing::warn!(target = "vpnctld::boosty", %summary, "boosty sync failed");
    let payload = serde_json::json!({
        "auth": err.is_auth_failure(),
    });
    match inv
        .insert_alert_if_no_unacked(
            SYNC_FAILED_ALERT_KIND,
            None,
            "warning",
            &summary,
            Some(&payload.to_string()),
        )
        .await
    {
        Ok(Some(alert_id)) => {
            crate::node_probe_poller::push_alert(
                inv,
                SYNC_FAILED_ALERT_KIND,
                "warning",
                crate::node_probe_poller::AlertSubject::Text("boosty"),
                &payload,
                Some(alert_id),
            )
            .await;
        }
        Ok(None) => {}
        Err(_) => tracing::warn!(
            target = "vpnctld::boosty",
            "insert boosty.sync.failed alert failed"
        ),
    }
}

pub(crate) async fn note_sync_report(inv: &SqliteInventory, report: &SyncReport) {
    if !report.errors.is_empty() {
        tracing::warn!(
            target = "vpnctld::boosty",
            errors = report.errors.len(),
            "some Boosty sync actions failed. Review access and retry on /admin/boosty?view=sync"
        );
        return;
    }
    if inv
        .ack_open_alerts(SYNC_FAILED_ALERT_KIND, None)
        .await
        .is_err()
    {
        tracing::warn!(
            target = "vpnctld::boosty",
            "auto-ack boosty.sync.failed failed"
        );
    }
}

pub(crate) async fn deploy_flipped_users(
    inv: &SqliteInventory,
    registry: &Arc<Registry>,
    deploy_key_path: &Path,
    user_ids: &[String],
    trigger: &'static str,
) {
    let mut by_id: BTreeMap<String, Server> = BTreeMap::new();
    for uid in user_ids {
        match inv.servers_for_user(&UserId(uid.clone())).await {
            Ok(servers) => {
                for s in servers {
                    by_id.insert(s.id.0.clone(), s);
                }
            }
            Err(_) => tracing::warn!(
                target = "vpnctld::boosty",
                "servers_for_user failed. Deployment skipped for one account. Retry via Deploy all"
            ),
        }
    }
    if by_id.is_empty() {
        return;
    }
    let servers: Vec<Server> = by_id.into_values().collect();
    let server_ids: Vec<String> = servers.iter().map(|s| s.id.0.clone()).collect();

    let failed = crate::wizard_bootstrap::redeploy_servers_collect_errors(
        servers,
        inv.clone(),
        Arc::clone(registry),
        deploy_key_path.to_path_buf(),
    )
    .await;

    if failed.is_empty() {
        tracing::info!(
            target = "vpnctld::boosty",
            users = user_ids.len(),
            servers = server_ids.len(),
            trigger,
            "boosty autodeploy applied (configs re-rendered + reloaded)"
        );
    } else {
        tracing::warn!(
            target = "vpnctld::boosty",
            users = user_ids.len(),
            failed = failed.len(),
            trigger,
            "boosty autodeploy: some servers failed — retry via Deploy all"
        );
    }
    if inv
        .audit(
            "boosty-bridge",
            "boosty.autodeploy",
            None,
            Some(&serde_json::json!({
                "trigger": trigger,
                "users": user_ids,
                "servers": server_ids,
                "ok": failed.is_empty(),
                "failed": failed,
            })),
        )
        .await
        .is_err()
    {
        tracing::warn!(target = "vpnctld::boosty", "audit boosty.autodeploy failed");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scheduled_failures_log_and_store_only_safe_summaries() {
        use tracing::instrument::WithSubscriber;

        let tmp = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&tmp.path().join("inv.db"))
            .await
            .unwrap();
        let log = tmp.path().join("sync.log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(std::fs::File::create(&log).unwrap())
            .finish();
        // With one dispatcher alive, tracing caches a callsite as disabled when a
        // parallel test without a subscriber reaches it first.
        let _second = tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .finish(),
        );
        const PRIVATE: &str = "https://fixture.invalid/roster?code=PROVIDER_SENTINEL";
        async {
            note_sync_failure(
                &inv,
                &vpnctl_boosty_bridge::BridgeError::Config(PRIVATE.into()),
            )
            .await;
            handle_sync_report(
                &inv,
                &Arc::new(Registry::new()),
                Path::new("/nonexistent-key"),
                SyncReport {
                    errors: vec![PRIVATE.into()],
                    ..Default::default()
                },
            )
            .await;
        }
        .with_subscriber(subscriber)
        .await;

        let log = std::fs::read_to_string(log).unwrap();
        let alerts = inv.recent_alerts(10, false).await.unwrap();
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert.kind, SYNC_FAILED_ALERT_KIND);
        assert!(alert.summary.contains("/admin/boosty?view=sync"));
        assert!(log.contains(&alert.summary));
        assert!(log.contains("some Boosty sync actions failed"));
        for text in [
            log.as_str(),
            alert.summary.as_str(),
            alert.payload_json.as_deref().unwrap(),
        ] {
            assert!(!text.contains("PROVIDER_SENTINEL"));
            assert!(!text.contains("fixture.invalid"));
        }
    }

    #[tokio::test]
    async fn partial_report_deploys_successful_flips_and_audits_redeploy_failure() {
        use vpnctl_core::{KernelId, ProtocolId, ServerId, User};

        let tmp = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&tmp.path().join("inv.db"))
            .await
            .unwrap();
        let registry = Arc::new(crate::app::build_registry().unwrap());
        let uid = UserId("alice".into());
        let sid = ServerId("de".into());
        inv.add_user(&User {
            id: uid.clone(),
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        inv.add_server(&Server {
            id: sid.clone(),
            address: "192.0.2.1".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
        inv.grant(&uid, &sid).await.unwrap();

        let partial = SyncReport {
            enabled: vec![uid.0],
            errors: vec!["fixture action failed".into()],
            ..Default::default()
        };
        handle_sync_report(
            &inv,
            &registry,
            &tmp.path().join("missing-deploy-key"),
            partial,
        )
        .await;

        let row = inv
            .recent_audit(10)
            .await
            .unwrap()
            .into_iter()
            .find(|a| a.action == "boosty.autodeploy")
            .expect("failed redeploy must be audited");
        let payload = row.payload.expect("autodeploy audit payload");
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["servers"], serde_json::json!(["de"]));
        assert!(
            payload["failed"][0]
                .as_str()
                .is_some_and(|s| s.contains("deploy key")),
            "failure must explain the missing deploy key: {payload}"
        );
    }
}
