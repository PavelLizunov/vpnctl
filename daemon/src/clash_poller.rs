//! Live sing-box telemetry sweep.
//!
//! Two independent sources are read per node: the Clash API (`/connections`) and
//! the sing-box Stats helper (cumulative byte counters). One source failing never
//! skips the other, and neither failure discards the successful one's result.
//!
//! Sweeps are started immediately at startup and then once per interval. Nodes are
//! polled with bounded concurrency; a node that is still being polled when the next
//! round starts is skipped for that round instead of being polled twice, and never
//! holds back the other nodes.

mod attr;
mod mobile;
mod sweep;

use sweep::Reading;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{RwLock, RwLockReadGuard};
use vpnctl_core::{PinnedJumpRoute, Server, ServerId, SshTransport, UserId};
use vpnctl_inventory::{SqliteInventory, VpnStatsDelta};

use crate::clash_api::{ClashApiError, ClashClient, Snapshot};
use crate::singbox_stats::{CumulativeSnapshot, StatsClient, StatsError};
use crate::snapshot_cache::{MobileExits, SnapshotCache, TelemetryFailure};

use attr::{Attribution, KnownUsers};

fn is_real_client_ip(ip: &str, known_server_addrs: &HashSet<IpAddr>) -> bool {
    crate::ip_kind::classify_ip(ip) == crate::ip_kind::IpKind::Public
        && !vpnctl_inventory::sqlite::OUR_EGRESS_CONTROL_IPS.contains(&ip)
        && ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| !known_server_addrs.contains(&ip))
}

pub(crate) const DEFAULT_INTERVAL_SECS: u64 = 5 * 60;
const POLL_CONCURRENCY: usize = 4;

// Serialize the endpoint check and telemetry writes with the cutover commit.
pub(crate) static ENDPOINT_CUTOVER: RwLock<()> = RwLock::const_new(());

pub(crate) fn poll_interval_secs() -> u64 {
    crate::config::parse_positive_secs("VPNCTLD_POLL_INTERVAL_SECS", DEFAULT_INTERVAL_SECS)
}

pub fn spawn_clash_poller(
    inv: SqliteInventory,
    snapshot_cache: crate::snapshot_cache::SnapshotCache,
) -> tokio::task::JoinHandle<()> {
    use tokio::time::{MissedTickBehavior, interval};

    let interval_secs = poll_interval_secs();
    let read_deadline = Duration::from_secs(interval_secs.min(30));

    tokio::spawn(async move {
        let inv_for_poll = inv.clone();
        let cache_for_poll = snapshot_cache.clone();
        let poll_fn = move |server_id: ServerId,
                            round,
                            known_users: Arc<KnownUsers>,
                            known_addrs: Arc<HashSet<IpAddr>>|
              -> PollFuture {
            let inv = inv_for_poll.clone();
            let cache = cache_for_poll.clone();
            Box::pin(async move {
                sweep_server(
                    &inv,
                    &cache,
                    &server_id,
                    &known_addrs,
                    &known_users,
                    read_deadline,
                    round,
                )
                .await;
            })
        };
        let mut supervisor = Supervisor::new(Arc::new(poll_fn));

        // First pass runs before the first tick, so a freshly started daemon does
        // not wait a full interval for its first measurement.
        run_round(&inv, &snapshot_cache, &mut supervisor).await;

        let mut tick = interval(Duration::from_secs(interval_secs));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            run_round(&inv, &snapshot_cache, &mut supervisor).await;
        }
    })
}

async fn run_round(
    inv: &SqliteInventory,
    snapshot_cache: &SnapshotCache,
    supervisor: &mut Supervisor,
) {
    supervisor.round = supervisor.round.wrapping_add(1);
    let servers = match inv.list_scheduled_fleet_servers().await {
        Ok(value) => value,
        Err(error) => {
            tracing::warn!(
                target = "vpnctld::poller",
                %error,
                "list_servers failed; skipping tick"
            );
            return;
        }
    };
    // An empty fallback would count server hops as client IPs. Keep the
    // previous observations intact, but let the skipped round break the streak.
    let known_server_addrs = match inv.known_server_ips().await {
        Ok(addrs) => Arc::new(addrs),
        Err(error) => {
            tracing::warn!(
                target = "vpnctld::poller",
                %error,
                "server address lookup failed; skipping tick"
            );
            return;
        }
    };
    let alive: HashSet<ServerId> = servers
        .iter()
        .filter(|server| server.kernels.iter().any(|k| k.0 == "sing-box"))
        .map(|server| server.id.clone())
        .collect();
    supervisor.retain_servers(&alive, snapshot_cache);

    if supervisor.address_refresh.is_empty() {
        let inv = inv.clone();
        supervisor.address_refresh.spawn(async move {
            if let Err(error) = inv.refresh_server_resolved_addresses().await {
                tracing::warn!(target = "vpnctld::poller", %error, "server address refresh failed");
            }
        });
    }

    // One lookup per sweep instead of one per node. A failed lookup must not be
    // read as "no user exists": attribution is then left unverified.
    let known_users = match inv.list_users().await {
        Ok(users) => KnownUsers::Verified(users.into_iter().map(|user| user.id.0).collect()),
        Err(error) => {
            tracing::warn!(
                target = "vpnctld::poller",
                %error,
                "user inventory lookup failed; user attribution stays unverified this sweep"
            );
            KnownUsers::Unverified
        }
    };

    let known_users = Arc::new(known_users);
    for server in &servers {
        supervisor.launch(server, &known_users, &known_server_addrs);
    }
}

type PollFuture = Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
type PollFn =
    Arc<dyn Fn(ServerId, u64, Arc<KnownUsers>, Arc<HashSet<IpAddr>>) -> PollFuture + Send + Sync>;

/// Keeps finished work, bounded concurrency and per-node exclusivity apart from
/// what a sweep actually does, so both can be exercised without SSH.
struct Supervisor {
    round: u64,
    permits: Arc<tokio::sync::Semaphore>,
    in_flight: Arc<Mutex<HashSet<ServerId>>>,
    tasks: tokio::task::JoinSet<()>,
    address_refresh: tokio::task::JoinSet<()>,
    tracked: HashSet<ServerId>,
    poll: PollFn,
}

struct InFlightGuard {
    in_flight: Arc<Mutex<HashSet<ServerId>>>,
    server: ServerId,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut active = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        active.remove(&self.server);
    }
}

impl Supervisor {
    fn new(poll: PollFn) -> Self {
        Self::with_concurrency(poll, POLL_CONCURRENCY)
    }

    fn with_concurrency(poll: PollFn, permits: usize) -> Self {
        Self {
            round: 0,
            permits: Arc::new(tokio::sync::Semaphore::new(permits.max(1))),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            tasks: tokio::task::JoinSet::new(),
            address_refresh: tokio::task::JoinSet::new(),
            tracked: HashSet::new(),
            poll,
        }
    }

    /// Drop cached observations of nodes that left the inventory, and reap tasks
    /// that finished since the previous round.
    fn retain_servers(&mut self, alive: &HashSet<ServerId>, cache: &SnapshotCache) {
        let active = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        for removed in self.tracked.difference(alive) {
            tracing::debug!(
                target = "vpnctld::poller",
                server = %removed.0,
                "forgetting server (removed from inventory)"
            );
            cache.forget(removed);
        }
        self.tracked.retain(|id| active.contains(id));
        self.tracked.extend(alive.iter().cloned());
        drop(active);
        if let Some(Err(error)) = self.address_refresh.try_join_next() {
            tracing::warn!(target = "vpnctld::poller", %error, "server address refresh task failed");
        }
        while let Some(finished) = self.tasks.try_join_next() {
            if let Err(error) = finished {
                tracing::warn!(
                    target = "vpnctld::poller",
                    %error,
                    "telemetry sweep task did not finish cleanly"
                );
            }
        }
    }

    fn claim(&self, server: &ServerId) -> Option<InFlightGuard> {
        let mut active = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if !active.insert(server.clone()) {
            return None;
        }
        Some(InFlightGuard {
            in_flight: Arc::clone(&self.in_flight),
            server: server.clone(),
        })
    }

    fn launch(
        &mut self,
        server: &Server,
        known_users: &Arc<KnownUsers>,
        known_server_addrs: &Arc<HashSet<IpAddr>>,
    ) {
        if !server.kernels.iter().any(|kernel| kernel.0 == "sing-box") {
            tracing::debug!(
                target = "vpnctld::poller",
                server = %server.id.0,
                "skipping (no sing-box kernel)"
            );
            return;
        }
        let Some(guard) = self.claim(&server.id) else {
            tracing::debug!(
                target = "vpnctld::poller",
                server = %server.id.0,
                "previous sweep still running; not polling this node twice"
            );
            return;
        };
        let poll = Arc::clone(&self.poll);
        let permits = Arc::clone(&self.permits);
        let server_id = server.id.clone();
        let known_users = Arc::clone(known_users);
        let addrs = Arc::clone(known_server_addrs);
        let round = self.round;
        self.tasks.spawn(async move {
            let _guard = guard;
            let Ok(_permit) = permits.acquire_owned().await else {
                return;
            };
            poll(server_id, round, known_users, addrs).await;
        });
    }
}

fn observed_at(wait_ms: u32) -> DateTime<Utc> {
    Utc::now() - chrono::Duration::milliseconds(i64::from(wait_ms))
}

async fn read_clash(
    clash: &impl ClashClient,
    reading: Reading,
) -> Result<(Snapshot, DateTime<Utc>), TelemetryFailure> {
    let (result, wait_ms) = match reading {
        Reading::Separate => (clash.snapshot().await, 0),
        Reading::Ok { raw, wait_ms } => (crate::clash_api::parse_snapshot(&raw), wait_ms),
        Reading::Failed => {
            tracing::warn!(target = "vpnctld::poller", "Clash snapshot failed");
            return Err(TelemetryFailure::Ssh);
        }
    };
    match result {
        Ok(snapshot) => Ok((snapshot, observed_at(wait_ms))),
        Err(error) => {
            tracing::warn!(target = "vpnctld::poller", %error, "Clash snapshot failed");
            Err(clash_failure(&error))
        }
    }
}

async fn read_stats(
    stats: &impl StatsClient,
    reading: Reading,
) -> Result<(CumulativeSnapshot, DateTime<Utc>), TelemetryFailure> {
    let (result, wait_ms) = match reading {
        Reading::Separate => (stats.cumulative_snapshot().await, 0),
        Reading::Ok { raw, wait_ms } => (crate::singbox_stats::parse_output(&raw), wait_ms),
        Reading::Failed => {
            tracing::warn!(target = "vpnctld::poller", "sing-box Stats read failed");
            return Err(TelemetryFailure::Ssh);
        }
    };
    result
        .map(|stats| (stats, observed_at(wait_ms)))
        .map_err(|error| {
            tracing::warn!(target = "vpnctld::poller", %error, "sing-box Stats read failed");
            stats_failure(&error)
        })
}

fn clash_failure(error: &ClashApiError) -> TelemetryFailure {
    match error {
        ClashApiError::Parse(_) => TelemetryFailure::InvalidSnapshot,
        ClashApiError::Transport(_) => TelemetryFailure::Ssh,
    }
}

fn stats_failure(error: &StatsError) -> TelemetryFailure {
    match error {
        StatsError::Transport(_) => TelemetryFailure::Ssh,
        StatsError::InvalidJson | StatsError::EmptyUser | StatsError::InvalidGeneration => {
            TelemetryFailure::ReadStats
        }
    }
}

async fn pollable_server(inv: &SqliteInventory, server_id: &ServerId) -> Option<Server> {
    match inv.get_server(server_id).await {
        Ok(server) => server.filter(|server| server.kernels.iter().any(|k| k.0 == "sing-box")),
        Err(error) => {
            tracing::warn!(
                target = "vpnctld::poller", server = %server_id.0, %error,
                "could not reload the telemetry endpoint"
            );
            None
        }
    }
}

#[derive(Clone, Copy)]
struct PollTarget<'a> {
    server: &'a Server,
    jump: Option<&'a PinnedJumpRoute>,
}

impl PollTarget<'_> {
    async fn persistence_guard(
        self,
        inv: &SqliteInventory,
    ) -> Option<RwLockReadGuard<'static, ()>> {
        let guard = ENDPOINT_CUTOVER.read().await;
        let server = self.server;
        if let Some(current) = pollable_server(inv, &server.id).await
            && current.address == server.address
            && current.ssh_port == server.ssh_port
            && current.ssh_user == server.ssh_user
            && current.trusted_host_fingerprint == server.trusted_host_fingerprint
            && current.jump_via == server.jump_via
        {
            match inv.resolve_jump_host(&current).await {
                Ok(jump) if jump.as_ref() == self.jump => return Some(guard),
                Ok(_) => {}
                Err(error) => tracing::warn!(
                    target = "vpnctld::poller", server = %server.id.0, %error,
                    "could not recheck the telemetry jump host"
                ),
            }
        }
        tracing::trace!(
            target = "vpnctld::poller", server = %server.id.0,
            "discarding telemetry because the polled SSH endpoint is no longer current"
        );
        None
    }
}

async fn sweep_server(
    inv: &SqliteInventory,
    snapshot_cache: &SnapshotCache,
    server_id: &ServerId,
    known_server_addrs: &HashSet<IpAddr>,
    known_users: &KnownUsers,
    read_deadline: Duration,
    round: u64,
) {
    let (server, key_path, jump, mobile) = {
        let _cutover = ENDPOINT_CUTOVER.read().await;
        let Some(server) = pollable_server(inv, server_id).await else {
            return;
        };
        let key_path = crate::app::deploy_key_path();
        if !key_path.exists() {
            tracing::info!(
                target = "vpnctld::poller",
                server = %server.id.0,
                key = %key_path.display(),
                "skipping: deploy SSH key not yet on the control host"
            );
            snapshot_cache.record_clash_failure(&server.id, TelemetryFailure::Configuration);
            snapshot_cache.record_stats_result(&server.id, Err(TelemetryFailure::Configuration));
            snapshot_cache.clear_mobile_exits(&server.id);
            return;
        }

        let jump = match inv.resolve_jump_host(&server).await {
            Ok(jump) => jump,
            Err(error) => {
                tracing::warn!(
                    target = "vpnctld::poller",
                    server = %server.id.0,
                    "jump host resolution failed: {error}"
                );
                snapshot_cache.record_clash_failure(&server.id, TelemetryFailure::Configuration);
                snapshot_cache
                    .record_stats_result(&server.id, Err(TelemetryFailure::Configuration));
                snapshot_cache.clear_mobile_exits(&server.id);
                return;
            }
        };
        let mobile = inv
            .server_display_name(&server.id)
            .await
            .ok()
            .flatten()
            .is_some_and(|name| mobile::is_mobile_callsign(&name));
        (server, key_path, jump, mobile)
    };
    let target = PollTarget {
        server: &server,
        jump: jump.as_ref(),
    };

    let ssh = crate::ssh_subprocess::SubprocessSshTransport::new(
        server.address.clone(),
        server.ssh_user.clone(),
        key_path,
    )
    .with_cancellable_monitoring()
    .port(server.ssh_port)
    .trusted_fingerprint(server.trusted_host_fingerprint.clone())
    .with_jump(jump.clone())
    .timeout(read_deadline);

    let clash = crate::clash_api::SshClashClient::new(&ssh);
    let stats = crate::singbox_stats::SshStatsClient::new(&ssh);

    let readings = sweep::collect(&ssh, mobile, read_deadline).await;
    // The SSH transport owns process deadlines. Dropping its future on a
    // separate timeout would release the node claim while SSH still runs.
    tokio::join!(
        async {
            let reading = read_clash(&clash, readings.clash).await;
            persist_clash(
                inv,
                snapshot_cache,
                target,
                reading,
                known_server_addrs,
                known_users,
                round,
            )
            .await;
        },
        async {
            let reading = read_stats(&stats, readings.stats).await;
            persist_stats(inv, snapshot_cache, target, reading).await;
        },
        async {
            if let Some(source) = readings.mobile {
                let reading = read_mobile_status(&ssh, source).await;
                persist_mobile(inv, snapshot_cache, target, reading).await;
            }
        },
    );
}

async fn read_mobile_status(
    ssh: &impl SshTransport,
    reading: Reading,
) -> Result<MobileExits, mobile::MobileStatusError> {
    let result = match reading {
        Reading::Separate => ssh.exec(mobile::STATUS_COMMAND).await,
        Reading::Ok { raw, .. } => Ok(raw),
        Reading::Failed => {
            tracing::warn!(target = "vpnctld::poller", "Mobile status read failed");
            return Err(mobile::MobileStatusError::Transport);
        }
    };
    match result {
        Ok(raw) => {
            let parsed = mobile::parse_status(&raw);
            if let Err(error) = &parsed {
                tracing::warn!(
                    target = "vpnctld::poller",
                    %error,
                    "Mobile status rejected"
                );
            }
            parsed
        }
        Err(_) => {
            tracing::warn!(target = "vpnctld::poller", "Mobile status read failed");
            Err(mobile::MobileStatusError::Transport)
        }
    }
}

async fn persist_mobile(
    inv: &SqliteInventory,
    cache: &SnapshotCache,
    target: PollTarget<'_>,
    reading: Result<MobileExits, mobile::MobileStatusError>,
) {
    let Some(_guard) = target.persistence_guard(inv).await else {
        return;
    };
    match reading {
        Ok(exits) => cache.store_mobile_exits(target.server, exits),
        Err(_) => cache.clear_mobile_exits(&target.server.id),
    }
}

async fn persist_clash(
    inv: &SqliteInventory,
    cache: &SnapshotCache,
    target: PollTarget<'_>,
    reading: Result<(Snapshot, DateTime<Utc>), TelemetryFailure>,
    known_server_addrs: &HashSet<IpAddr>,
    known_users: &KnownUsers,
    round: u64,
) {
    let Some(_guard) = target.persistence_guard(inv).await else {
        return;
    };
    let server = target.server;
    let (mut snapshot, observed_at) = match reading {
        Ok(reading) => reading,
        Err(failure) => {
            cache.record_clash_failure(&server.id, failure);
            return;
        }
    };
    for flow in &mut snapshot.connections {
        flow.metadata.user = attr::normalized_user(flow)
            .filter(|user| known_users.contains(user) == Some(true))
            .map(str::to_owned);
    }
    let observation = cache.store_observation(
        server.id.clone(),
        snapshot,
        observed_at,
        matches!(known_users, KnownUsers::Verified(_)),
        Some(round),
    );
    let snapshot = &observation.snapshot;
    let attribution = attr::attribute(&snapshot.connections, known_users);
    if let Err(error) = inv
        .record_vpn_stats(&server.id, &live_connection_rows(&attribution))
        .await
    {
        tracing::warn!(
            target = "vpnctld::poller", server = %server.id.0, %error,
            "recording live Clash connection counts failed"
        );
    }
    record_attribution(
        inv,
        server,
        snapshot,
        &attribution,
        known_users,
        known_server_addrs,
    )
    .await;
}

async fn persist_stats(
    inv: &SqliteInventory,
    snapshot_cache: &SnapshotCache,
    target: PollTarget<'_>,
    reading: Result<(CumulativeSnapshot, DateTime<Utc>), TelemetryFailure>,
) {
    let Some(_guard) = target.persistence_guard(inv).await else {
        return;
    };
    let server = target.server;
    match reading {
        Ok((cumulative, observed_at)) => {
            let tick = vpnctl_inventory::VpnCumulativeTick {
                server_upload_total: cumulative.server_upload_total,
                server_download_total: cumulative.server_download_total,
                uptime_seconds: cumulative.uptime_seconds,
                generation: cumulative.generation,
                // Flow counts have their own rows from the Clash collector.
                active_connections: 0,
                users: cumulative.users,
            };
            match inv.record_vpn_cumulative_stats(&server.id, &tick).await {
                Ok(rows) => {
                    snapshot_cache.record_stats_at(&server.id, Ok(()), observed_at);
                    if rows == 0 {
                        tracing::debug!(
                            target = "vpnctld::poller",
                            server = %server.id.0,
                            "cumulative baselines seeded or quiet tick"
                        );
                    } else {
                        tracing::info!(
                            target = "vpnctld::poller",
                            server = %server.id.0,
                            delta_rows = rows,
                            "persisted cumulative sing-box delta"
                        );
                    }
                }
                Err(error) => {
                    snapshot_cache
                        .record_stats_result(&server.id, Err(TelemetryFailure::StoreStats));
                    tracing::warn!(
                        target = "vpnctld::poller",
                        server = %server.id.0,
                        %error,
                        "record_vpn_cumulative_stats failed; baselines unchanged"
                    );
                }
            }
        }
        Err(failure) => snapshot_cache.record_stats_result(&server.id, Err(failure)),
    }
}

/// Attribution-derived side tables (destinations, source IPs, concurrency peaks,
/// session timeline). Only flows whose username exists in the current inventory
/// are recorded, and every failure is logged without aborting the rest.
async fn record_attribution(
    inv: &SqliteInventory,
    server: &Server,
    snapshot: &Snapshot,
    attribution: &Attribution,
    known_users: &KnownUsers,
    known_server_addrs: &HashSet<IpAddr>,
) {
    let dest_pairs: Vec<(UserId, String)> =
        attr::attributed_destinations(&snapshot.connections, known_users)
            .into_iter()
            .map(|(user, label)| (UserId(user), label))
            .collect();
    let source_ip_pairs: Vec<(UserId, String)> =
        attr::attributed_source_ips(&snapshot.connections, known_users)
            .into_iter()
            .map(|(user, ip)| (UserId(user), ip))
            .collect();

    if !dest_pairs.is_empty()
        && let Err(error) = inv.record_user_destinations(&dest_pairs).await
    {
        tracing::warn!(
            target = "vpnctld::poller",
            server = %server.id.0,
            %error,
            "record_user_destinations failed (will retry next tick)"
        );
    }
    if !source_ip_pairs.is_empty()
        && let Err(error) = inv.record_user_source_ips(&source_ip_pairs).await
    {
        tracing::warn!(
            target = "vpnctld::poller",
            server = %server.id.0,
            %error,
            "record_user_source_ips failed (will retry next tick)"
        );
    }

    let mut per_user_nets: HashMap<String, HashSet<String>> = HashMap::new();
    for (user, ip) in &source_ip_pairs {
        if is_real_client_ip(ip, known_server_addrs) {
            per_user_nets
                .entry(user.0.clone())
                .or_default()
                .insert(vpnctl_inventory::sqlite::network_key(ip));
        }
    }
    let peaks: Vec<(UserId, u32)> = per_user_nets
        .into_iter()
        .map(|(user, nets)| (UserId(user), u32::try_from(nets.len()).unwrap_or(u32::MAX)))
        .collect();
    if !peaks.is_empty()
        && let Err(error) = inv.record_user_ip_concurrency(&peaks).await
    {
        tracing::warn!(
            target = "vpnctld::poller",
            server = %server.id.0,
            %error,
            "record_user_ip_concurrency failed (will retry next tick)"
        );
    }

    const SESSION_GAP_MINS: i64 = 15;
    let now_utc = Utc::now();
    for (user, conn_count) in &attribution.per_user {
        if let Err(error) = inv
            .session_observe(
                &UserId(user.clone()),
                &server.id,
                now_utc,
                SESSION_GAP_MINS,
                0,
                *conn_count,
            )
            .await
        {
            tracing::warn!(
                target = "vpnctld::poller",
                server = %server.id.0,
                user = %user,
                %error,
                "session_observe failed (session timeline may have a gap)"
            );
        }
    }
}

fn live_connection_rows(attribution: &Attribution) -> Vec<VpnStatsDelta> {
    let mut live_rows = Vec::with_capacity(attribution.per_user.len().saturating_add(1));
    live_rows.push(VpnStatsDelta {
        user_id: None,
        upload_bytes: 0,
        download_bytes: 0,
        active_connections: attribution.total_flows,
    });
    live_rows.extend(
        attribution
            .per_user
            .iter()
            .map(|(user, active_connections)| VpnStatsDelta {
                user_id: Some(UserId(user.clone())),
                upload_bytes: 0,
                download_bytes: 0,
                active_connections: *active_connections,
            }),
    );
    live_rows
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::clash_api::{Connection, ConnectionMeta};
    use vpnctl_inventory::VpnCumulativeCounter;

    fn connection(user: Option<&str>, source_ip: &str) -> Connection {
        Connection {
            id: format!("id-{source_ip}"),
            upload: 10,
            download: 20,
            start: "2026-12-04T10:00:00Z".into(),
            metadata: ConnectionMeta {
                network: "tcp".into(),
                destination_ip: "203.0.113.10".into(),
                destination_port: "443".into(),
                source_ip: source_ip.into(),
                source_port: "40000".into(),
                host: String::new(),
                user: user.map(str::to_owned),
            },
        }
    }

    fn snapshot(connections: Vec<Connection>) -> Snapshot {
        Snapshot {
            upload_total: 0,
            download_total: 0,
            connections,
        }
    }

    fn verified(users: &[&str]) -> KnownUsers {
        KnownUsers::Verified(users.iter().map(|user| (*user).to_owned()).collect())
    }

    fn cumulative(server_upload: u64, server_download: u64) -> CumulativeSnapshot {
        CumulativeSnapshot {
            server_upload_total: server_upload,
            server_download_total: server_download,
            uptime_seconds: 600,
            generation: None,
            users: vec![VpnCumulativeCounter {
                user_id: UserId("alice".into()),
                upload_total: 0,
                download_total: 0,
            }],
        }
    }

    #[test]
    fn failure_classification_keeps_sources_distinguishable() {
        assert_eq!(
            clash_failure(&ClashApiError::Parse("x".into())),
            TelemetryFailure::InvalidSnapshot
        );
        assert_eq!(
            clash_failure(&ClashApiError::Transport("x".into())),
            TelemetryFailure::Ssh
        );
        assert_eq!(
            stats_failure(&StatsError::Transport("x".into())),
            TelemetryFailure::Ssh
        );
        assert_eq!(
            stats_failure(&StatsError::EmptyUser),
            TelemetryFailure::ReadStats
        );
        assert_eq!(
            stats_failure(&StatsError::InvalidGeneration),
            TelemetryFailure::ReadStats
        );
    }

    #[test]
    fn live_connection_rows_records_zero_after_all_connections_close() {
        let rows = live_connection_rows(&attr::attribute(&[], &verified(&["alice"])));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].user_id, None);
        assert_eq!(rows[0].active_connections, 0);
        assert_eq!((rows[0].upload_bytes, rows[0].download_bytes), (0, 0));

        let attribution = attr::attribute(
            &[
                connection(Some("alice"), "198.51.100.7"),
                connection(Some("alice"), "198.51.100.7"),
                connection(Some(""), "198.51.100.8"),
            ],
            &verified(&["alice"]),
        );
        let rows = live_connection_rows(&attribution);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].user_id, None);
        assert_eq!(
            rows[0].active_connections, 3,
            "unattributed flows stay in the node total"
        );
        assert_eq!(rows[1].user_id, Some(UserId("alice".into())));
        assert_eq!(rows[1].active_connections, 2);
    }

    #[test]
    fn is_real_client_ip_excludes_known_server_hops_control_and_private() {
        let known = [
            "198.51.100.93".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ]
        .into_iter()
        .collect();

        assert!(is_real_client_ip("8.8.8.8", &known));

        assert!(
            !is_real_client_ip("198.51.100.93", &known),
            "a registered server address must not count as a concurrent client"
        );
        assert!(!is_real_client_ip("2001:0db8:0:0::1", &known));

        assert!(!is_real_client_ip("83.97.108.34", &known));

        assert!(!is_real_client_ip("192.168.0.207", &known));
        assert!(!is_real_client_ip("127.0.0.1", &known));
    }

    // ---- supervisor scheduling -------------------------------------------

    fn counting_poll(
        slow: &'static str,
        slow_runs: Arc<std::sync::atomic::AtomicUsize>,
        fast_runs: Arc<std::sync::atomic::AtomicUsize>,
        released: Arc<tokio::sync::Notify>,
    ) -> PollFn {
        Arc::new(
            move |server_id: ServerId,
                  _round,
                  _known: Arc<KnownUsers>,
                  _addrs: Arc<HashSet<IpAddr>>|
                  -> PollFuture {
                let slow_runs = Arc::clone(&slow_runs);
                let fast_runs = Arc::clone(&fast_runs);
                let released = Arc::clone(&released);
                Box::pin(async move {
                    if server_id.0 == slow {
                        slow_runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        released.notified().await;
                    } else {
                        fast_runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                })
            },
        )
    }

    fn test_server(id: &str) -> Server {
        Server {
            id: ServerId(id.into()),
            address: "203.0.113.20".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: Vec::new(),
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    #[tokio::test]
    async fn address_lookup_failure_skips_poll_and_cache_pruning_until_next_round() {
        let (dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let previous = ServerId("previous".into());
        cache.store(previous.clone(), snapshot(vec![]));
        let mut supervisor = Supervisor::new(Arc::new(|id, round, _, addrs| {
            Box::pin(async move {
                assert_eq!(id.0, "de");
                assert_eq!(round, 2);
                assert!(addrs.contains(&"203.0.113.20".parse::<IpAddr>().unwrap()));
            })
        }));
        supervisor.tracked.insert(previous.clone());
        let pool = sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
        )
        .await
        .unwrap();
        sqlx::query("ALTER TABLE server_resolved_addresses RENAME TO unavailable_addresses")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(inv.list_fleet_servers().await.unwrap().len(), 1);
        assert!(inv.known_server_ips().await.is_err());

        run_round(&inv, &cache, &mut supervisor).await;
        assert!(supervisor.tasks.is_empty());
        assert!(supervisor.address_refresh.is_empty());
        assert!(cache.get(&previous).is_some());

        sqlx::query("ALTER TABLE unavailable_addresses RENAME TO server_resolved_addresses")
            .execute(&pool)
            .await
            .unwrap();
        run_round(&inv, &cache, &mut supervisor).await;
        supervisor.tasks.join_next().await.unwrap().unwrap();
        assert!(cache.get(&previous).is_none());
    }

    #[tokio::test]
    async fn slow_node_does_not_delay_peer_rounds_and_is_not_polled_twice() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let slow_runs = Arc::new(AtomicUsize::new(0));
        let fast_runs = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(tokio::sync::Notify::new());
        let mut supervisor = Supervisor::with_concurrency(
            counting_poll(
                "slow",
                Arc::clone(&slow_runs),
                Arc::clone(&fast_runs),
                Arc::clone(&released),
            ),
            2,
        );
        let addrs = Arc::new(HashSet::new());
        let slow = test_server("slow");
        let fast = test_server("fast");

        supervisor.launch(&slow, &Arc::new(verified(&[])), &addrs);
        supervisor.launch(&fast, &Arc::new(verified(&[])), &addrs);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(slow_runs.load(Ordering::SeqCst), 1);
        assert_eq!(fast_runs.load(Ordering::SeqCst), 1);

        // Next round while the slow node is still running.
        supervisor.launch(&slow, &Arc::new(verified(&[])), &addrs);
        supervisor.launch(&fast, &Arc::new(verified(&[])), &addrs);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            slow_runs.load(Ordering::SeqCst),
            1,
            "an unfinished node must not be polled twice in parallel"
        );
        assert_eq!(
            fast_runs.load(Ordering::SeqCst),
            2,
            "healthy peers must keep updating while a node is slow"
        );

        released.notify_one();
        // Wait for the released sweep to finish and clear its claim, so the next
        // launch is not racing the claim release.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while supervisor
            .in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&slow.id)
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the finished sweep must release its node claim"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        supervisor.launch(&slow, &Arc::new(verified(&[])), &addrs);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            slow_runs.load(Ordering::SeqCst),
            2,
            "the slow node resumes polling in a later round"
        );
    }

    #[tokio::test]
    async fn nodes_without_sing_box_are_never_polled() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let runs = Arc::new(AtomicUsize::new(0));
        let released = Arc::new(tokio::sync::Notify::new());
        let poll = counting_poll(
            "never",
            Arc::clone(&runs),
            Arc::clone(&runs),
            Arc::clone(&released),
        );
        let mut supervisor = Supervisor::with_concurrency(poll, 2);
        let mut server = test_server("wg-only");
        server.kernels = vec![vpnctl_core::KernelId("wireguard".into())];
        supervisor.launch(&server, &Arc::new(verified(&[])), &Arc::new(HashSet::new()));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 0);
    }

    struct SourceReads {
        clash: Result<(Snapshot, DateTime<Utc>), TelemetryFailure>,
        stats: Result<CumulativeSnapshot, TelemetryFailure>,
    }

    async fn persist_sources(
        inv: &SqliteInventory,
        cache: &SnapshotCache,
        server: &Server,
        reads: SourceReads,
        addrs: &HashSet<IpAddr>,
        known: &KnownUsers,
    ) {
        let target = PollTarget { server, jump: None };
        tokio::join!(
            persist_clash(inv, cache, target, reads.clash, addrs, known, 0),
            persist_stats(
                inv,
                cache,
                target,
                reads.stats.map(|snapshot| (snapshot, Utc::now()))
            ),
        );
    }

    // ---- persistence -----------------------------------------------------

    async fn inventory_with_server() -> (tempfile::TempDir, SqliteInventory) {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        inv.add_server(&test_server("de")).await.unwrap();
        inv.add_user(&vpnctl_core::User {
            id: UserId("alice".into()),
            uuid: "uuid-alice".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some("tok-alice".into()),
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        (dir, inv)
    }

    /// Rows sorted by user id (unattributed first): ticks written in one
    /// transaction share a timestamp, so SQLite order is not meaningful.
    fn server_rows(rows: &[vpnctl_inventory::VpnStatsRow]) -> Vec<(Option<String>, u64, u64, u32)> {
        let mut out: Vec<(Option<String>, u64, u64, u32)> = rows
            .iter()
            .map(|row| {
                (
                    row.user_id.as_ref().map(|user| user.0.clone()),
                    row.upload_bytes,
                    row.download_bytes,
                    row.active_connections,
                )
            })
            .collect();
        out.sort();
        out
    }

    #[tokio::test]
    async fn endpoint_change_during_poll_discards_both_sources() {
        use crate::snapshot_cache::ObservationStatus;

        for (address, port) in [("203.0.113.21", 22), ("203.0.113.20", 2222)] {
            let (_dir, inv) = inventory_with_server().await;
            let cache = SnapshotCache::new();
            let server = pollable_server(&inv, &ServerId("de".into())).await.unwrap();
            let reads = SourceReads {
                clash: Ok((
                    snapshot(vec![connection(Some("alice"), "198.51.100.7")]),
                    Utc::now(),
                )),
                stats: Ok(cumulative(1000, 2000)),
            };
            inv.update_server_address(&server.id, address, port, &server.ssh_user)
                .await
                .unwrap();

            persist_sources(
                &inv,
                &cache,
                &server,
                reads,
                &HashSet::new(),
                &verified(&["alice"]),
            )
            .await;

            let (live, clash, stats) = cache.observations(&server.id);
            assert!(live.is_none());
            assert_eq!(clash, ObservationStatus::Waiting);
            assert_eq!(stats, ObservationStatus::Waiting);
            assert!(
                inv.recent_vpn_stats_for_server(&server.id, 1)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn byte_persistence_survives_a_clash_failure_without_a_fake_zero_flow_count() {
        let (_dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let server = test_server("de");
        // The first tick only seeds the cumulative baselines.
        persist_sources(
            &inv,
            &cache,
            &server,
            SourceReads {
                clash: Err(TelemetryFailure::InvalidSnapshot),
                stats: Ok(cumulative(1000, 2000)),
            },
            &HashSet::new(),
            &verified(&["alice"]),
        )
        .await;
        persist_sources(
            &inv,
            &cache,
            &server,
            SourceReads {
                clash: Err(TelemetryFailure::InvalidSnapshot),
                stats: Ok(cumulative(4096, 8192)),
            },
            &HashSet::new(),
            &verified(&["alice"]),
        )
        .await;

        // A further tick commits the unmatched bytes held for reconciliation.
        persist_sources(
            &inv,
            &cache,
            &server,
            SourceReads {
                clash: Err(TelemetryFailure::InvalidSnapshot),
                stats: Ok(cumulative(4096, 8192)),
            },
            &HashSet::new(),
            &verified(&["alice"]),
        )
        .await;

        let (live, clash, stats) = cache.observations(&server.id);
        assert!(live.is_none(), "no Clash measurement must be fabricated");
        assert!(matches!(
            clash,
            crate::snapshot_cache::ObservationStatus::Failed(TelemetryFailure::InvalidSnapshot, _)
        ));
        assert!(matches!(
            stats,
            crate::snapshot_cache::ObservationStatus::Fresh(_)
        ));

        let rows = inv
            .recent_vpn_stats_for_server(&server.id, 24)
            .await
            .unwrap();
        assert_eq!(
            server_rows(&rows),
            vec![(None, 3096, 6192, 0)],
            "bytes are still accounted, and the Clash count is not claimed"
        );
    }

    #[tokio::test]
    async fn live_rows_survive_a_stats_failure_and_ignore_unknown_names() {
        let (_dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let server = test_server("de");
        persist_sources(
            &inv,
            &cache,
            &server,
            SourceReads {
                clash: Ok((
                    snapshot(vec![
                        connection(Some("alice"), "198.51.100.7"),
                        connection(Some(""), "198.51.100.8"),
                        connection(Some("  "), "198.51.100.9"),
                        connection(Some("ghost"), "198.51.100.10"),
                    ]),
                    Utc::now(),
                )),
                stats: Err(TelemetryFailure::StoreStats),
            },
            &HashSet::new(),
            &verified(&["alice"]),
        )
        .await;

        let (live, _clash, stats) = cache.observations(&server.id);
        let live = live.unwrap();
        assert_eq!(
            live.snapshot.connections.len(),
            4,
            "a stats failure must not discard the successful snapshot"
        );
        assert_eq!(
            live.snapshot
                .connections
                .iter()
                .filter_map(crate::snapshot_cache::connection_user)
                .collect::<Vec<_>>(),
            ["alice"]
        );
        assert!(matches!(
            stats,
            crate::snapshot_cache::ObservationStatus::Failed(TelemetryFailure::StoreStats, _)
        ));

        let rows = inv
            .recent_vpn_stats_for_server(&server.id, 24)
            .await
            .unwrap();
        assert_eq!(
            server_rows(&rows),
            vec![(None, 0, 0, 4), (Some("alice".to_string()), 0, 0, 1),],
            "blank and unknown names must not become users, and stay in the total"
        );
    }

    #[tokio::test]
    async fn unverified_user_lookup_asserts_no_attribution() {
        let (_dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let server = test_server("de");
        persist_sources(
            &inv,
            &cache,
            &server,
            SourceReads {
                clash: Ok((
                    snapshot(vec![
                        connection(Some("alice"), "198.51.100.7"),
                        connection(Some("alice"), "198.51.100.7"),
                    ]),
                    Utc::now(),
                )),
                stats: Ok(cumulative(1, 1)),
            },
            &HashSet::new(),
            &KnownUsers::Unverified,
        )
        .await;

        assert_eq!(
            cache.attribution(&server.id, Utc::now()),
            crate::snapshot_cache::AttributionObservation::Unknown
        );
        let rows = inv
            .recent_vpn_stats_for_server(&server.id, 24)
            .await
            .unwrap();
        let user_rows: Vec<_> = rows.iter().filter(|row| row.user_id.is_some()).collect();
        assert!(
            user_rows.is_empty(),
            "a failed inventory lookup must not attribute or invent a user"
        );
        assert!(
            rows.iter()
                .any(|row| row.user_id.is_none() && row.active_connections == 2),
            "flows are still counted for the node"
        );
    }

    #[tokio::test]
    async fn a_repeated_successful_read_does_not_charge_the_same_bytes_twice() {
        let (_dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let server = test_server("de");
        let reads = |upload: u64, download: u64| SourceReads {
            clash: Ok((snapshot(vec![]), Utc::now())),
            stats: Ok(cumulative(upload, download)),
        };
        // The first tick only seeds the baselines.
        persist_sources(
            &inv,
            &cache,
            &server,
            reads(500, 1000),
            &HashSet::new(),
            &verified(&[]),
        )
        .await;
        persist_sources(
            &inv,
            &cache,
            &server,
            reads(1000, 2000),
            &HashSet::new(),
            &verified(&[]),
        )
        .await;
        persist_sources(
            &inv,
            &cache,
            &server,
            reads(1000, 2000),
            &HashSet::new(),
            &verified(&[]),
        )
        .await;

        let rows = inv
            .recent_vpn_stats_for_server(&server.id, 24)
            .await
            .unwrap();
        let upload: u64 = rows.iter().map(|row| row.upload_bytes).sum();
        let download: u64 = rows.iter().map(|row| row.download_bytes).sum();
        assert_eq!(
            (upload, download),
            (500, 1000),
            "the second identical read must not be billed again"
        );
    }

    #[tokio::test]
    async fn mobile_evidence_is_stored_only_after_guard_and_cleared_on_error() {
        let (_dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let server = test_server("de");
        let now = Utc::now();
        let target = PollTarget {
            server: &server,
            jump: None,
        };
        let exits = MobileExits {
            checked_at: now,
            active: Some("Example".into()),
            passed: vec!["Example".into()],
            distribution: None,
        };

        persist_mobile(&inv, &cache, target, Ok(exits.clone())).await;
        assert_eq!(cache.mobile_exits(&server, now), Some(exits));

        persist_mobile(
            &inv,
            &cache,
            target,
            Err(mobile::MobileStatusError::Blocked),
        )
        .await;
        assert!(cache.mobile_exits(&server, now).is_none());
    }

    #[tokio::test]
    async fn mobile_evidence_is_discarded_when_endpoint_moves_during_poll() {
        let (_dir, inv) = inventory_with_server().await;
        let cache = SnapshotCache::new();
        let server = test_server("de");
        let now = Utc::now();
        inv.update_server_address(&server.id, "203.0.113.21", 22, &server.ssh_user)
            .await
            .unwrap();
        let current = pollable_server(&inv, &server.id).await.unwrap();
        let target = PollTarget {
            server: &server,
            jump: None,
        };

        persist_mobile(
            &inv,
            &cache,
            target,
            Ok(MobileExits {
                checked_at: now,
                active: Some("Example".into()),
                passed: vec!["Example".into()],
                distribution: None,
            }),
        )
        .await;

        assert!(cache.mobile_exits(&current, now).is_none());
        assert!(cache.mobile_exits(&server, now).is_none());
    }
}
