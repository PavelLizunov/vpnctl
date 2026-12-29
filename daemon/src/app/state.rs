use std::sync::Arc;

use axum::Router;
use tokio::sync::mpsc;

use vpnctl_core::Registry;
use vpnctl_inventory::SqliteInventory;

use crate::access_log::{self, AccessLogRecord};
use crate::config::DaemonConfig;
use crate::rate_limit::RateLimiter;
use crate::wizard::WizardStore;

use super::registry::build_registry;
use super::routes::router;
use super::schedulers::{
    spawn_backup_scheduler, spawn_digest_scheduler, spawn_rate_limit_cleanup,
    spawn_retention_purger,
};

#[derive(Clone)]
pub struct AppState {
    pub corp_diagnostics: Option<Arc<crate::corp_portal::diagnostics::Client>>,
    pub corp_egress: Arc<crate::corp_egress::EgressController>,
    pub inv: SqliteInventory,
    pub current_subscription_callsigns: bool,
    pub(crate) inventory_backups: bool,
    pub(crate) admin_session_secret: Arc<String>,
    pub registry: Arc<Registry>,
    pub access_log_tx: mpsc::Sender<AccessLogRecord>,
    pub rate_limiter: Arc<RateLimiter>,
    pub wizard: Arc<WizardStore>,
    pub snapshot_cache: crate::snapshot_cache::SnapshotCache,
    pub geo: crate::geoip::GeoLookup,
    pub(crate) p100: Arc<crate::handlers::p100::P100>,
    pub(crate) private_checks: Arc<crate::handlers::admin::private_checks::PrivateChecks>,
    pub(crate) cheburcheck: Arc<crate::handlers::admin::cheburcheck_checks::ExternalChecks>,
    pub(crate) server_deletions: Arc<crate::handlers::admin::ServerDeletions>,
    pub(crate) boosty_roster_url: Arc<str>,
    pub(crate) boosty_dashboard_url: Option<reqwest::Url>,
    pub(crate) dnstt_check_runner: Option<std::path::PathBuf>,
    pub(crate) vpnrouter_probes: Arc<crate::handlers::vpnrouter_probes::ProbeStore>,
    pub(crate) auto_hints: Arc<crate::handlers::auto_hints::AutoHints>,
    pub(crate) vpnrouter_quality: Arc<crate::handlers::vpnrouter_quality::QualityStore>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").finish_non_exhaustive()
    }
}

pub const DEFAULT_DEPLOY_KEY_PATH: &str = "/var/lib/vpnctl/.ssh/id_ed25519";

pub fn resolve_deploy_key_path(raw: Option<&str>) -> std::path::PathBuf {
    match raw {
        Some(val) if !val.trim().is_empty() => std::path::PathBuf::from(val.trim()),
        _ => std::path::PathBuf::from(DEFAULT_DEPLOY_KEY_PATH),
    }
}

pub fn deploy_key_path() -> std::path::PathBuf {
    resolve_deploy_key_path(std::env::var("VPNCTLD_DEPLOY_KEY").ok().as_deref())
}

pub const DEFAULT_BACKUP_DIR: &str = vpnctl_inventory::DEFAULT_BACKUP_DIR;

fn inventory_backups_enabled() -> anyhow::Result<bool> {
    match std::env::var("VPNCTLD_BACKUP_MODE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("inventory") => Ok(true),
        Ok("configuration-only") => Ok(false),
        _ => anyhow::bail!("VPNCTLD_BACKUP_MODE must be inventory or configuration-only"),
    }
}

fn boosty_dashboard_url(value: &str) -> anyhow::Result<reqwest::Url> {
    match reqwest::Url::parse(value) {
        Ok(url)
            if url.scheme() == "https"
                && url.domain().is_some_and(|host| {
                    host.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                })
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none() =>
        {
            Ok(url)
        }
        _ => anyhow::bail!("VPNCTLD_BOOSTY_DASHBOARD_URL must be a root HTTPS URL with a DNS name"),
    }
}

pub async fn build(config: DaemonConfig) -> anyhow::Result<(Router, tokio::task::JoinHandle<()>)> {
    let (_, http_drained) = tokio::sync::oneshot::channel();
    build_with_shutdown(config, http_drained).await
}

/// Send `()` only after all HTTP requests have finished. Dropping the sender
/// keeps the access log open until its last producer goes away.
pub async fn build_with_shutdown(
    config: DaemonConfig,
    http_drained: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<(Router, tokio::task::JoinHandle<()>)> {
    let inventory_backups = inventory_backups_enabled()?;
    let dnstt_check_runner = crate::protocol_assurance_poller::configured_dnstt_check_runner();
    let boosty_dashboard_url = std::env::var("VPNCTLD_BOOSTY_DASHBOARD_URL")
        .ok()
        .filter(|value| !value.is_empty())
        .as_deref()
        .map(boosty_dashboard_url)
        .transpose()?;
    crate::real_ip::init_trusted_proxies()?;
    super::routes::validate_admin_assets(&super::routes::admin_assets_dir())?;
    // Load in parallel with inventory. Only GeoIP consumers need to wait.
    drop(tokio::spawn(crate::geoip::SHARED_GEO.ready()));
    let inv = SqliteInventory::open(&config.db_path).await?;
    let admin_session_secret = Arc::new(inv.get_or_create_admin_session_secret().await?);
    let registry = Arc::new(build_registry()?);

    let deploy_key_path = deploy_key_path();
    if let Err(e) = crate::ssh_subprocess::ensure_deploy_key(&deploy_key_path).await {
        tracing::warn!(
            target = "vpnctld::startup",
            path = %deploy_key_path.display(),
            error = %e,
            "deploy key initialization failed — web deploy + poller will fall back to logging warnings until resolved. Most common cause: vpnctld user lacks write access to /var/lib/vpnctl/.ssh/"
        );
    } else {
        tracing::info!(
            target = "vpnctld::startup",
            path = %deploy_key_path.display(),
            "deploy key ready (auto-generated if absent)"
        );
    }

    let snapshot_cache = crate::snapshot_cache::SnapshotCache::new();
    drop(crate::clash_poller::spawn_clash_poller(
        inv.clone(),
        snapshot_cache.clone(),
    ));

    drop(crate::wg_stats_poller::spawn_wg_stats_poller(inv.clone()));
    drop(crate::ssh_access::spawn_poller(inv.clone()));
    drop(crate::server_security::spawn_poller(inv.clone()));
    drop(crate::firewall_poller::spawn_poller(
        inv.clone(),
        Arc::clone(&registry),
        deploy_key_path.clone(),
    ));

    drop(crate::dns_resolver::spawn_dns_resolver(
        inv.clone(),
        snapshot_cache.clone(),
    ));

    drop(crate::node_probe_poller::spawn_node_probe_poller(
        inv.clone(),
    ));
    drop(crate::quality_poller::spawn_quality_poller(
        inv.clone(),
        Arc::clone(&registry),
    ));
    drop(
        crate::protocol_assurance_poller::spawn_protocol_assurance_poller(
            inv.clone(),
            Arc::clone(&registry),
            dnstt_check_runner.is_some(),
        ),
    );

    drop(crate::health_monitor::spawn_with_telemetry(
        inv.clone(),
        Some(snapshot_cache.clone()),
    ));

    drop(spawn_digest_scheduler(inv.clone()));

    drop(crate::boosty_sync_poller::spawn_boosty_sync_poller(
        inv.clone(),
        Arc::clone(&registry),
        deploy_key_path.clone(),
    ));

    drop(crate::exchange_rate_poller::spawn_exchange_rate_poller(
        inv.clone(),
    ));

    let (access_log_tx, writer_handle) =
        access_log::spawn_writer_with_shutdown(inv.clone(), http_drained);

    let rate_limiter = Arc::new(RateLimiter::default());

    let wizard = Arc::new(WizardStore::new());

    drop(spawn_rate_limit_cleanup(
        Arc::clone(&rate_limiter),
        inv.clone(),
        Arc::clone(&wizard),
    ));

    if inventory_backups {
        drop(spawn_backup_scheduler(
            inv.clone(),
            vpnctl_inventory::backup_dir_from_env(),
        ));
    } else {
        tracing::info!(
            target = "vpnctld::backup",
            "configuration-only mode: inventory snapshot scheduler disabled"
        );
    }

    match inv.get_display_timezone().await {
        Ok(name) => {
            let tz: chrono_tz::Tz = name.parse().unwrap_or_else(|_| {
                tracing::warn!(
                    target = "vpnctld::startup",
                    saved_name = %name,
                    "display_settings.timezone is not a valid IANA name; falling back to Europe/Moscow"
                );
                chrono_tz::Europe::Moscow
            });
            crate::handlers::admin::init_display_tz(tz);
        }
        Err(e) => {
            tracing::warn!(target = "vpnctld::startup", error = %e, "get_display_timezone failed; using Europe/Moscow default");
            crate::handlers::admin::init_display_tz(chrono_tz::Europe::Moscow);
        }
    }

    let corp_egress = match crate::corp_probe_runtime::SingBoxRunner::production() {
        Ok(runner) => crate::corp_egress::EgressController::new(
            Arc::new(runner),
            Arc::new(|| chrono::Utc::now().timestamp()),
        ),
        Err(_) => {
            tracing::warn!(
                target = "vpnctld::corp",
                "corporate exit verification runtime is unavailable"
            );
            crate::corp_egress::EgressController::disabled()
        }
    };
    let state = AppState {
        corp_diagnostics: crate::corp_portal::diagnostics::Client::from_env().map(Arc::new),
        corp_egress: Arc::new(corp_egress),
        inv,
        inventory_backups,
        current_subscription_callsigns: std::env::var("VPNCTLD_CURRENT_SUBSCRIPTION_CALLSIGNS")
            .as_deref()
            == Ok("1"),
        admin_session_secret,
        registry,
        access_log_tx,
        rate_limiter,
        wizard,
        snapshot_cache,
        geo: crate::geoip::SHARED_GEO.clone(),
        p100: crate::handlers::p100::P100::from_env(),
        private_checks: Arc::default(),
        cheburcheck: Arc::default(),
        server_deletions: Arc::default(),
        boosty_roster_url: Arc::from(crate::boosty_bandwidth::ROSTER_URL),
        boosty_dashboard_url,
        dnstt_check_runner,
        vpnrouter_probes: Arc::new(crate::handlers::vpnrouter_probes::ProbeStore::new()),
        auto_hints: Arc::default(),
        vpnrouter_quality: Arc::new(crate::handlers::vpnrouter_quality::QualityStore::new()),
    };
    drop(crate::corp_egress::spawn_refresh(state.clone()));
    crate::serverscamp::spawn(state.clone());
    crate::provider_first_vps::spawn(state.clone());
    let inventory = state.inv.clone();
    let app = router(state);
    drop(spawn_retention_purger(inventory));
    Ok((app, writer_handle))
}

pub fn make_app_state_for_tests(
    inv: SqliteInventory,
    registry: Arc<Registry>,
) -> (AppState, tokio::task::JoinHandle<()>) {
    make_app_state_with_rate_limiter(inv, registry, Arc::new(RateLimiter::default()))
}

pub fn make_app_state_with_rate_limiter(
    inv: SqliteInventory,
    registry: Arc<Registry>,
    rate_limiter: Arc<RateLimiter>,
) -> (AppState, tokio::task::JoinHandle<()>) {
    let (access_log_tx, handle) = access_log::spawn_writer(inv.clone());
    (
        AppState {
            corp_diagnostics: None,
            corp_egress: Arc::new(crate::corp_egress::EgressController::disabled()),
            inv,
            current_subscription_callsigns: false,
            inventory_backups: inventory_backups_enabled().unwrap_or(false),
            admin_session_secret: Arc::new("test-only-session-secret".into()),
            registry,
            access_log_tx,
            rate_limiter,
            wizard: Arc::new(WizardStore::new()),
            snapshot_cache: crate::snapshot_cache::SnapshotCache::new(),
            geo: crate::geoip::GeoLookup::disabled(),
            p100: crate::handlers::p100::P100::disabled(),
            private_checks: Arc::default(),
            cheburcheck: Arc::default(),
            server_deletions: Arc::default(),
            boosty_roster_url: Arc::from("http://127.0.0.1:0/api/v1/roster"),
            boosty_dashboard_url: None,
            dnstt_check_runner: None,
            vpnrouter_probes: Arc::new(crate::handlers::vpnrouter_probes::ProbeStore::new()),
            auto_hints: Arc::default(),
            vpnrouter_quality: Arc::new(crate::handlers::vpnrouter_quality::QualityStore::new()),
        },
        handle,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn writer_lifecycle() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        use std::time::Duration;
        use tokio::sync::oneshot;
        use tokio::time::timeout;

        // build_with_shutdown resolves deployment paths from the environment.
        // Run the real app with isolated paths, never the operator's settings.
        if std::env::var_os("VPNCTLD_LIFECYCLE_CHILD").is_none() {
            for mode in [None, Some("inventory"), Some("configuration-only")] {
                let tmp = tempfile::tempdir()?;
                let root = tmp.path();
                let child = Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "app::state::tests::writer_lifecycle",
                        "--nocapture",
                    ])
                    .env_clear()
                    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                    .env("VPNCTLD_LIFECYCLE_CHILD", "1")
                    .envs(mode.map(|value| ("VPNCTLD_BACKUP_MODE", value)))
                    .env("HOME", root)
                    .env("XDG_DATA_HOME", root.join("data"))
                    .env("VPNCTLD_DEPLOY_KEY", root.join("deploy_key"))
                    .env("VPNCTLD_BACKUP_DIR", root.join("backups"))
                    .output()?;
                assert!(
                    child.status.success(),
                    "isolated lifecycle check failed: {}",
                    String::from_utf8_lossy(&child.stderr)
                );
                assert!(root.join("explicit.db").is_file());
            }
            return Ok(());
        }

        let root = PathBuf::from(std::env::var("HOME")?);
        let addr = "127.0.0.1:0".parse()?;
        let config = |db_path| DaemonConfig { db_path, addr };
        let limit = Duration::from_secs(10);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let invalid = tempfile::tempdir_in(&root)?;
                std::fs::set_permissions(invalid.path(), std::fs::Permissions::from_mode(0o750))?;
                let (_tx, rx) = oneshot::channel();
                assert!(
                    timeout(
                        limit,
                        build_with_shutdown(config(invalid.path().to_owned()), rx)
                    )
                    .await?
                    .is_err()
                );
                assert_eq!(
                    std::fs::metadata(invalid.path())?.permissions().mode() & 0o777,
                    0o750
                );

                let (tx, rx) = oneshot::channel();
                let (app, writer) = timeout(
                    limit,
                    build_with_shutdown(config(root.join("explicit.db")), rx),
                )
                .await??;
                // Exercise the actual startup wiring. Only fast-forward the initial delay,
                // allowing SQLite and its blocking tasks to run on the normal clock.
                let backups = root.join("backups");
                tokio::task::yield_now().await;
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(62)).await;
                tokio::time::resume();
                if std::env::var("VPNCTLD_BACKUP_MODE").as_deref() != Ok("configuration-only") {
                    timeout(limit, async {
                        while !backups.join("last-verified.db").is_file() {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    })
                    .await?;
                } else {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    assert!(
                        !backups.exists(),
                        "disabled scheduler touched the snapshot directory"
                    );
                }
                drop(app);
                assert!(tx.send(()).is_ok());
                timeout(limit, writer).await??;

                let (tx, rx) = oneshot::channel();
                let (app, mut writer) = timeout(
                    limit,
                    build_with_shutdown(config(root.join("cancelled.db")), rx),
                )
                .await??;
                drop(tx);
                assert!(
                    timeout(Duration::from_millis(100), &mut writer)
                        .await
                        .is_err()
                );
                drop(app);
                writer.abort();
                let _ = writer.await;
                Ok(())
            })
    }

    #[test]
    fn author_dashboard_url_requires_a_bare_https_dns_origin() {
        assert!(boosty_dashboard_url("https://panel.example.test:9443/").is_ok());
        for value in [
            "/dashboard",
            "http://panel.example.test:9443/",
            "https://operator@panel.example.test:9443/",
            "https://panel.example.test:9443/dashboard",
            "https://panel.example.test:9443/?q=1",
            "https://panel.example.test:9443/#fragment",
        ] {
            assert!(boosty_dashboard_url(value).is_err(), "{value}");
        }
    }

    #[test]
    fn resolve_deploy_key_path_defaults_when_unset() {
        assert_eq!(
            resolve_deploy_key_path(None),
            PathBuf::from(DEFAULT_DEPLOY_KEY_PATH)
        );
    }

    #[test]
    fn resolve_deploy_key_path_defaults_when_empty() {
        assert_eq!(
            resolve_deploy_key_path(Some("")),
            PathBuf::from(DEFAULT_DEPLOY_KEY_PATH)
        );
    }

    #[test]
    fn resolve_deploy_key_path_defaults_when_whitespace_only() {
        assert_eq!(
            resolve_deploy_key_path(Some("   \t \n ")),
            PathBuf::from(DEFAULT_DEPLOY_KEY_PATH)
        );
    }

    #[test]
    fn resolve_deploy_key_path_honors_custom_override() {
        assert_eq!(
            resolve_deploy_key_path(Some("/etc/vpnctl/custom_id_ed25519")),
            PathBuf::from("/etc/vpnctl/custom_id_ed25519")
        );
    }

    #[test]
    fn resolve_deploy_key_path_trims_whitespace() {
        assert_eq!(
            resolve_deploy_key_path(Some("  /custom/key/path  ")),
            PathBuf::from("/custom/key/path")
        );
    }

    #[test]
    fn deploy_key_path_matches_pure_resolver() {
        let expected = resolve_deploy_key_path(std::env::var("VPNCTLD_DEPLOY_KEY").ok().as_deref());
        assert_eq!(deploy_key_path(), expected);
    }
}
