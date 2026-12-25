use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use vpnctl_core::{Server, ServerId};

use crate::clash_api::Snapshot;

#[derive(Debug)]
pub struct ServerSnapshot {
    pub snapshot: Snapshot,
    pub observed_at: DateTime<Utc>,
}

impl ServerSnapshot {
    pub fn is_stale(&self, now: DateTime<Utc>, poll_interval: Duration) -> bool {
        let threshold = chrono::Duration::from_std(poll_interval.saturating_mul(2))
            .unwrap_or(chrono::Duration::MAX);
        let age = now.signed_duration_since(self.observed_at);
        age < chrono::Duration::zero() || age > threshold
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TelemetryFailure {
    Configuration,
    Ssh,
    InvalidSnapshot,
    ReadStats,
    StoreStats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservationStatus {
    Waiting,
    Fresh(DateTime<Utc>),
    Stale(DateTime<Utc>),
    Failed(TelemetryFailure, DateTime<Utc>),
}

pub(crate) const ATTRIBUTION_MIN_FLOWS: usize = 5;
pub(crate) const ATTRIBUTION_STALL_WINDOW: chrono::Duration = chrono::Duration::minutes(15);
const MOBILE_MAX_AGE: chrono::Duration = chrono::Duration::seconds(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MobileExits {
    pub checked_at: DateTime<Utc>,
    pub active: Option<String>,
    pub passed: Vec<String>,
    pub distribution: Option<MobileDistribution>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MobileDistribution {
    pub exits: Vec<MobileExitShare>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MobileExitShare {
    pub name: String,
    pub assigned: u64,
    pub connected: Option<u64>,
}

#[derive(Debug)]
struct MobileObservation {
    address: String,
    exits: MobileExits,
}

#[derive(Debug, Default)]
struct ServerObservations {
    snapshot: Option<Arc<ServerSnapshot>>,
    clash_failure: Option<(TelemetryFailure, DateTime<Utc>)>,
    stats: Option<(Result<(), TelemetryFailure>, DateTime<Utc>)>,
    unattributed_since: Option<DateTime<Utc>>,
    attribution_verified: bool,
    last_round: Option<u64>,
    mobile: Option<MobileObservation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributionObservation {
    Unknown,
    Attributed(DateTime<Utc>),
    Observing,
    Stalled,
}

#[derive(Debug, Clone, Default)]
pub struct SnapshotCache {
    inner: Arc<RwLock<HashMap<ServerId, ServerObservations>>>,
}

impl SnapshotCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn store(&self, server: ServerId, snap: Snapshot) {
        self.store_at(server, snap, Utc::now());
    }

    pub fn store_at(&self, server: ServerId, snap: Snapshot, observed_at: DateTime<Utc>) {
        self.store_observation(server, snap, observed_at, true, None);
    }

    pub(crate) fn store_observation(
        &self,
        server: ServerId,
        snap: Snapshot,
        observed_at: DateTime<Utc>,
        attribution_verified: bool,
        round: Option<u64>,
    ) {
        let unattributed = attribution_verified
            && snap.connections.len() >= ATTRIBUTION_MIN_FLOWS
            && snap
                .connections
                .iter()
                .all(|conn| connection_user(conn).is_none());
        self.update(server, |obs| {
            if obs
                .snapshot
                .as_ref()
                .is_some_and(|prev| prev.observed_at >= observed_at)
                || obs.clash_failure.is_some_and(|(_, at)| at > observed_at)
            {
                return;
            }
            obs.unattributed_since = if unattributed {
                let previous_is_fresh = obs
                    .snapshot
                    .as_ref()
                    .is_some_and(|prev| !prev.is_stale(observed_at, poll_interval()));
                let consecutive_round = match (obs.last_round, round) {
                    (Some(last), Some(current)) => last.checked_add(1) == Some(current),
                    (None, None) => true,
                    _ => false,
                };
                Some(if previous_is_fresh && consecutive_round {
                    obs.unattributed_since.unwrap_or(observed_at)
                } else {
                    observed_at
                })
            } else {
                None
            };
            obs.snapshot = Some(Arc::new(ServerSnapshot {
                snapshot: snap,
                observed_at,
            }));
            obs.clash_failure = None;
            obs.attribution_verified = attribution_verified;
            obs.last_round = round;
        });
    }

    fn update(&self, server: ServerId, f: impl FnOnce(&mut ServerObservations)) {
        match self.inner.write() {
            Ok(mut g) => f(g.entry(server).or_default()),
            Err(e) => tracing::warn!(target = "vpnctld::snapshot_cache", error = %e,
                "could not update telemetry observations"),
        }
    }

    pub(crate) fn record_clash_failure(&self, server: &ServerId, failure: TelemetryFailure) {
        self.update(server.clone(), |obs| {
            obs.clash_failure = Some((failure, Utc::now()));
            obs.unattributed_since = None;
        });
    }

    pub(crate) fn record_stats_result(
        &self,
        server: &ServerId,
        result: Result<(), TelemetryFailure>,
    ) {
        self.update(server.clone(), |obs| obs.stats = Some((result, Utc::now())));
    }

    pub(crate) fn store_mobile_exits(&self, server: &Server, exits: MobileExits) {
        self.update(server.id.clone(), |obs| {
            obs.mobile = Some(MobileObservation {
                address: server.address.clone(),
                exits,
            });
        });
    }

    pub(crate) fn clear_mobile_exits(&self, server: &ServerId) {
        self.update(server.clone(), |obs| obs.mobile = None);
    }

    pub(crate) fn mobile_exits(&self, server: &Server, now: DateTime<Utc>) -> Option<MobileExits> {
        let g = self.inner.read().ok()?;
        let obs = g.get(&server.id)?;
        let mobile = obs.mobile.as_ref()?;
        if mobile.address != server.address {
            return None;
        }
        let age = now.signed_duration_since(mobile.exits.checked_at);
        (age >= chrono::Duration::zero() && age <= MOBILE_MAX_AGE).then(|| mobile.exits.clone())
    }

    pub fn forget(&self, server: &ServerId) {
        if let Ok(mut g) = self.inner.write() {
            g.remove(server);
        }
    }

    pub fn get(&self, server: &ServerId) -> Option<Arc<ServerSnapshot>> {
        self.inner.read().ok()?.get(server)?.snapshot.clone()
    }

    pub fn get_if_fresh(
        &self,
        server: &ServerId,
        now: DateTime<Utc>,
        poll_interval: Duration,
    ) -> Option<Arc<ServerSnapshot>> {
        let g = self.inner.read().ok()?;
        let obs = g.get(server)?;
        let entry = obs.snapshot.as_ref()?;
        (obs.clash_failure.is_none() && !entry.is_stale(now, poll_interval))
            .then(|| Arc::clone(entry))
    }

    pub fn get_live(&self, server: &ServerId) -> Option<Arc<ServerSnapshot>> {
        self.get_if_fresh(server, Utc::now(), poll_interval())
    }

    pub(crate) fn observations(
        &self,
        server: &ServerId,
    ) -> (
        Option<Arc<ServerSnapshot>>,
        ObservationStatus,
        ObservationStatus,
    ) {
        let Some(g) = self.inner.read().ok() else {
            return (None, ObservationStatus::Waiting, ObservationStatus::Waiting);
        };
        let Some(obs) = g.get(server) else {
            return (None, ObservationStatus::Waiting, ObservationStatus::Waiting);
        };
        let now = Utc::now();
        let snapshot = obs.snapshot.as_ref();
        let clash = match (obs.clash_failure, snapshot) {
            (Some((error, at)), _) => ObservationStatus::Failed(error, at),
            (None, Some(snap)) if snap.is_stale(now, poll_interval()) => {
                ObservationStatus::Stale(snap.observed_at)
            }
            (None, Some(snap)) => ObservationStatus::Fresh(snap.observed_at),
            _ => ObservationStatus::Waiting,
        };
        let stats = match obs.stats {
            Some((Err(error), at)) => ObservationStatus::Failed(error, at),
            Some((Ok(()), at)) if now >= at && now - at <= fresh_window() => {
                ObservationStatus::Fresh(at)
            }
            Some((Ok(()), at)) => ObservationStatus::Stale(at),
            None => ObservationStatus::Waiting,
        };
        let live = snapshot
            .filter(|_| matches!(clash, ObservationStatus::Fresh(_)))
            .cloned();
        (live, clash, stats)
    }

    pub(crate) fn attribution(
        &self,
        server: &ServerId,
        now: DateTime<Utc>,
    ) -> AttributionObservation {
        let Some(g) = self.inner.read().ok() else {
            return AttributionObservation::Unknown;
        };
        let Some(obs) = g.get(server) else {
            return AttributionObservation::Unknown;
        };
        let Some(snap) = obs.snapshot.as_ref() else {
            return AttributionObservation::Unknown;
        };
        if !obs.attribution_verified
            || obs.clash_failure.is_some()
            || snap.is_stale(now, poll_interval())
        {
            return AttributionObservation::Unknown;
        }
        if snap
            .snapshot
            .connections
            .iter()
            .any(|conn| connection_user(conn).is_some())
        {
            return AttributionObservation::Attributed(snap.observed_at);
        }
        if obs
            .unattributed_since
            .is_some_and(|since| snap.observed_at - since >= ATTRIBUTION_STALL_WINDOW)
        {
            return AttributionObservation::Stalled;
        }
        AttributionObservation::Observing
    }
}

fn poll_interval() -> Duration {
    Duration::from_secs(crate::clash_poller::poll_interval_secs())
}

fn fresh_window() -> chrono::Duration {
    chrono::Duration::from_std(poll_interval().saturating_mul(2)).unwrap_or(chrono::Duration::MAX)
}

pub(crate) fn connection_user(conn: &crate::clash_api::Connection) -> Option<&str> {
    conn.metadata
        .user
        .as_deref()
        .filter(|name| !name.trim().is_empty())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnAggregate {
    pub label: String,
    pub conns: u32,
    pub upload: u64,
    pub download: u64,
}

impl ConnAggregate {
    pub fn total(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }
}

pub fn aggregate_by_destination(
    snap: &Snapshot,
    top_n: usize,
    dns_ptr_map: &HashMap<String, Option<String>>,
) -> Vec<ConnAggregate> {
    let mut by_dest: HashMap<String, ConnAggregate> = HashMap::new();
    for c in &snap.connections {
        let label = if !c.metadata.host.is_empty() {
            if c.metadata.destination_port.is_empty() {
                c.metadata.host.clone()
            } else {
                format!("{}:{}", c.metadata.host, c.metadata.destination_port)
            }
        } else if !c.metadata.destination_ip.is_empty() {
            let cached_hostname = dns_ptr_map
                .get(&c.metadata.destination_ip)
                .and_then(|v| v.as_deref());
            match (cached_hostname, c.metadata.destination_port.is_empty()) {
                (Some(host), true) => format!("{} ({})", host, c.metadata.destination_ip),
                (Some(host), false) => format!(
                    "{}:{} ({})",
                    host, c.metadata.destination_port, c.metadata.destination_ip
                ),
                (None, true) => c.metadata.destination_ip.clone(),
                (None, false) => format!(
                    "{}:{}",
                    c.metadata.destination_ip, c.metadata.destination_port
                ),
            }
        } else {
            "(unknown)".to_string()
        };
        let entry = by_dest
            .entry(label.clone())
            .or_insert_with(|| ConnAggregate {
                label,
                conns: 0,
                upload: 0,
                download: 0,
            });
        entry.conns = entry.conns.saturating_add(1);
        entry.upload = entry.upload.saturating_add(c.upload);
        entry.download = entry.download.saturating_add(c.download);
    }
    let mut out: Vec<ConnAggregate> = by_dest.into_values().collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.total()));
    out.truncate(top_n);
    out
}

pub fn aggregate_by_source(snap: &Snapshot, top_n: usize) -> Vec<ConnAggregate> {
    let mut by_src: HashMap<String, ConnAggregate> = HashMap::new();
    for c in &snap.connections {
        let label = if c.metadata.source_ip.is_empty() {
            "(unknown)".to_string()
        } else {
            c.metadata.source_ip.clone()
        };
        let entry = by_src
            .entry(label.clone())
            .or_insert_with(|| ConnAggregate {
                label,
                conns: 0,
                upload: 0,
                download: 0,
            });
        entry.conns = entry.conns.saturating_add(1);
        entry.upload = entry.upload.saturating_add(c.upload);
        entry.download = entry.download.saturating_add(c.download);
    }
    let mut out: Vec<ConnAggregate> = by_src.into_values().collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.total()));
    out.truncate(top_n);
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkBreakdown {
    pub tcp_conns: u32,
    pub tcp_bytes: u64,
    pub udp_conns: u32,
    pub udp_bytes: u64,
    pub other_conns: u32,
    pub other_bytes: u64,
}

pub fn network_breakdown(snap: &Snapshot) -> NetworkBreakdown {
    let mut nb = NetworkBreakdown::default();
    for c in &snap.connections {
        let bytes = c.upload.saturating_add(c.download);
        match c.metadata.network.as_str() {
            "tcp" => {
                nb.tcp_conns = nb.tcp_conns.saturating_add(1);
                nb.tcp_bytes = nb.tcp_bytes.saturating_add(bytes);
            }
            "udp" => {
                nb.udp_conns = nb.udp_conns.saturating_add(1);
                nb.udp_bytes = nb.udp_bytes.saturating_add(bytes);
            }
            _ => {
                nb.other_conns = nb.other_conns.saturating_add(1);
                nb.other_bytes = nb.other_bytes.saturating_add(bytes);
            }
        }
    }
    nb
}
