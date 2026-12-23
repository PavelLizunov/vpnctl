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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::clash_api::{Connection, ConnectionMeta, Snapshot};

    fn conn(
        src: &str,
        dst_ip: &str,
        dst_port: &str,
        host: &str,
        net: &str,
        upload: u64,
        download: u64,
    ) -> Connection {
        Connection {
            id: format!("id-{src}-{dst_ip}"),
            upload,
            download,
            start: "2026-05-21T18:00:00Z".into(),
            metadata: ConnectionMeta {
                network: net.into(),
                destination_ip: dst_ip.into(),
                destination_port: dst_port.into(),
                source_ip: src.into(),
                source_port: "12345".into(),
                host: host.into(),
                user: None,
            },
        }
    }

    fn snap(conns: Vec<Connection>) -> Snapshot {
        Snapshot {
            upload_total: conns.iter().map(|c| c.upload).sum(),
            download_total: conns.iter().map(|c| c.download).sum(),
            connections: conns,
        }
    }

    #[test]
    fn cache_store_then_get_roundtrip() {
        let c = SnapshotCache::new();
        let sid = ServerId("de".into());
        c.store(
            sid.clone(),
            snap(vec![conn(
                "1.1.1.1", "2.2.2.2", "443", "x", "tcp", 100, 200,
            )]),
        );
        let got = c.get(&sid).expect("snapshot must be present");
        assert_eq!(got.snapshot.connections.len(), 1);
    }

    #[test]
    fn cache_get_for_unknown_server_returns_none() {
        let c = SnapshotCache::new();
        assert!(c.get(&ServerId("never-stored".into())).is_none());
    }

    #[test]
    fn clash_and_byte_collection_have_independent_observation_states() {
        let cache = SnapshotCache::new();
        let node = ServerId("test".into());
        cache.store(node.clone(), Snapshot::default());
        cache.record_stats_result(&node, Err(TelemetryFailure::ReadStats));

        let (live, clash, stats) = cache.observations(&node);
        assert_eq!(live.unwrap().snapshot.connections.len(), 0);
        assert!(matches!(clash, ObservationStatus::Fresh(_)));
        assert!(matches!(
            stats,
            ObservationStatus::Failed(TelemetryFailure::ReadStats, _)
        ));

        cache.record_clash_failure(&node, TelemetryFailure::InvalidSnapshot);
        cache.record_stats_result(&node, Ok(()));
        let (live, clash, stats) = cache.observations(&node);
        assert!(live.is_none());
        assert!(matches!(
            clash,
            ObservationStatus::Failed(TelemetryFailure::InvalidSnapshot, _)
        ));
        assert!(matches!(stats, ObservationStatus::Fresh(_)));
    }

    #[test]
    fn skipped_poll_round_resets_attribution_streak_before_freshness_expires() {
        let cache = SnapshotCache::new();
        let node = ServerId("test".into());
        let first = Utc::now() - ATTRIBUTION_STALL_WINDOW;
        let snapshot = snap(vec![
            conn(
                "192.0.2.1",
                "198.51.100.1",
                "443",
                "",
                "tcp",
                0,
                0
            );
            5
        ]);
        for round in 0..30 {
            let at = first + chrono::Duration::seconds(round * 30);
            cache.store_observation(node.clone(), snapshot.clone(), at, true, Some(round as u64));
        }
        let now = first + ATTRIBUTION_STALL_WINDOW;
        cache.store_observation(node.clone(), snapshot, now, true, Some(31));
        assert_eq!(
            cache.attribution(&node, now),
            AttributionObservation::Observing
        );
    }

    fn clock() -> (chrono::DateTime<chrono::Utc>, std::time::Duration) {
        use chrono::TimeZone;
        (
            chrono::Utc.with_ymd_and_hms(2026, 7, 29, 12, 0, 0).unwrap(),
            std::time::Duration::from_secs(300),
        )
    }

    #[test]
    fn snapshot_is_fresh_within_two_intervals() {
        let (now, interval) = clock();
        let fresh_now = ServerSnapshot {
            snapshot: Snapshot::default(),
            observed_at: now,
        };
        assert!(!fresh_now.is_stale(now, interval));

        let one_missed = ServerSnapshot {
            snapshot: Snapshot::default(),
            observed_at: now - chrono::Duration::seconds(599),
        };
        assert!(
            !one_missed.is_stale(now, interval),
            "one missed tick (age < 2 intervals) must stay fresh"
        );
    }

    #[test]
    fn snapshot_is_stale_past_two_intervals() {
        let (now, interval) = clock();
        let stale = ServerSnapshot {
            snapshot: Snapshot::default(),
            observed_at: now - chrono::Duration::seconds(601),
        };
        assert!(stale.is_stale(now, interval));
    }

    #[test]
    fn get_if_fresh_returns_entry_when_fresh_and_none_when_stale() {
        let (now, interval) = clock();
        let c = SnapshotCache::new();
        let sid = ServerId("de".into());
        let s = snap(vec![conn(
            "1.1.1.1", "2.2.2.2", "443", "x", "tcp", 100, 200,
        )]);

        c.store_at(sid.clone(), s, now);
        assert!(
            c.get_if_fresh(&sid, now, interval).is_some(),
            "a just-stored snapshot must be live"
        );

        let later = now + chrono::Duration::seconds(3600);
        assert!(
            c.get(&sid).is_some(),
            "raw get still sees the (stale) entry"
        );
        assert!(
            c.get_if_fresh(&sid, later, interval).is_none(),
            "a snapshot older than ~2 intervals must not be served as live"
        );
    }

    #[test]
    fn aggregate_by_destination_prefers_host_over_ip_and_sorts_by_total_bytes() {
        let s = snap(vec![
            conn("1.1.1.1", "8.8.8.8", "443", "youtube.com", "tcp", 100, 1000),
            conn("1.1.1.1", "8.8.8.8", "443", "youtube.com", "tcp", 50, 500),
            conn("1.1.1.1", "1.1.1.1", "53", "", "udp", 10, 20),
        ]);
        let top = aggregate_by_destination(&s, 10, &HashMap::new());
        assert_eq!(top.len(), 2, "youtube.com:443 + 1.1.1.1:53");
        assert_eq!(top[0].label, "youtube.com:443");
        assert_eq!(top[0].conns, 2);
        assert_eq!(top[0].upload, 150);
        assert_eq!(top[0].download, 1500);
        assert_eq!(top[1].label, "1.1.1.1:53");
    }

    #[test]
    fn aggregate_by_destination_falls_back_to_ip_when_host_empty() {
        let s = snap(vec![conn(
            "1.1.1.1",
            "172.217.16.142",
            "443",
            "",
            "tcp",
            10,
            20,
        )]);
        let top = aggregate_by_destination(&s, 10, &HashMap::new());
        assert_eq!(top[0].label, "172.217.16.142:443");
    }

    #[test]
    fn aggregate_by_destination_uses_dns_ptr_cache_when_host_empty_and_cache_hit() {
        let s = snap(vec![conn(
            "1.1.1.1",
            "35.217.1.178",
            "50005",
            "",
            "udp",
            100,
            200,
        )]);
        let mut cache: HashMap<String, Option<String>> = HashMap::new();
        cache.insert(
            "35.217.1.178".to_string(),
            Some("r3.googlevideo.com".to_string()),
        );
        let top = aggregate_by_destination(&s, 10, &cache);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].label, "r3.googlevideo.com:50005 (35.217.1.178)");
    }

    #[test]
    fn aggregate_by_destination_skips_cache_when_negative_entry() {
        let s = snap(vec![conn("1.1.1.1", "5.5.5.5", "443", "", "tcp", 10, 20)]);
        let mut cache: HashMap<String, Option<String>> = HashMap::new();
        cache.insert("5.5.5.5".to_string(), None);
        let top = aggregate_by_destination(&s, 10, &cache);
        assert_eq!(top[0].label, "5.5.5.5:443");
    }

    #[test]
    fn aggregate_by_destination_uses_metadata_host_over_dns_cache() {
        let s = snap(vec![conn(
            "1.1.1.1",
            "8.8.8.8",
            "443",
            "actually-sni.example.com",
            "tcp",
            10,
            20,
        )]);
        let mut cache: HashMap<String, Option<String>> = HashMap::new();
        cache.insert("8.8.8.8".to_string(), Some("dns.google".to_string()));
        let top = aggregate_by_destination(&s, 10, &cache);
        assert_eq!(top[0].label, "actually-sni.example.com:443");
    }

    #[test]
    fn aggregate_by_destination_unknown_when_both_host_and_ip_empty() {
        let s = snap(vec![conn("1.1.1.1", "", "", "", "tcp", 10, 20)]);
        let top = aggregate_by_destination(&s, 10, &HashMap::new());
        assert_eq!(top[0].label, "(unknown)");
    }

    #[test]
    fn aggregate_by_source_groups_by_source_ip_and_sorts_desc() {
        let s = snap(vec![
            conn("83.97.108.34", "1.2.3.4", "443", "", "tcp", 100, 200),
            conn("83.97.108.34", "5.6.7.8", "443", "", "tcp", 50, 100),
            conn("178.35.106.202", "9.9.9.9", "443", "", "tcp", 10, 20),
        ]);
        let top = aggregate_by_source(&s, 10);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].label, "83.97.108.34");
        assert_eq!(top[0].conns, 2);
        assert_eq!(top[0].upload, 150);
        assert_eq!(top[0].download, 300);
        assert_eq!(top[1].label, "178.35.106.202");
    }

    #[test]
    fn aggregate_by_source_buckets_empty_source_ip_under_unknown_label() {
        let s = snap(vec![conn("", "1.2.3.4", "443", "", "tcp", 10, 20)]);
        let top = aggregate_by_source(&s, 10);
        assert_eq!(top[0].label, "(unknown)");
    }

    #[test]
    fn network_breakdown_splits_tcp_udp_other_correctly() {
        let s = snap(vec![
            conn("1.1.1.1", "8.8.8.8", "443", "", "tcp", 100, 200),
            conn("1.1.1.1", "8.8.8.8", "443", "", "tcp", 50, 50),
            conn("1.1.1.1", "9.9.9.9", "53", "", "udp", 10, 20),
            conn("1.1.1.1", "0.0.0.0", "0", "", "icmp", 5, 5),
        ]);
        let nb = network_breakdown(&s);
        assert_eq!(nb.tcp_conns, 2);
        assert_eq!(nb.tcp_bytes, 100 + 200 + 50 + 50);
        assert_eq!(nb.udp_conns, 1);
        assert_eq!(nb.udp_bytes, 10 + 20);
        assert_eq!(nb.other_conns, 1);
        assert_eq!(nb.other_bytes, 10);
    }

    #[test]
    fn aggregate_truncates_to_top_n() {
        let conns: Vec<Connection> = (0..20)
            .map(|i| {
                conn(
                    &format!("10.0.0.{i}"),
                    &format!("11.0.0.{i}"),
                    "443",
                    "",
                    "tcp",
                    100 * (i + 1) as u64,
                    100 * (i + 1) as u64,
                )
            })
            .collect();
        let s = snap(conns);
        let top = aggregate_by_source(&s, 5);
        assert_eq!(top.len(), 5);
        assert_eq!(top[0].label, "10.0.0.19");
    }

    fn mobile_server(id: &str, address: &str) -> Server {
        Server {
            id: ServerId(id.into()),
            address: address.into(),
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

    #[test]
    fn mobile_exits_require_fresh_non_future_matching_address() {
        let cache = SnapshotCache::new();
        let server = mobile_server("mobile", "203.0.113.20");
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let exits = MobileExits {
            checked_at: now - chrono::Duration::seconds(120),
            active: Some("Example".into()),
            passed: vec!["Example".into(), "Example".into()],
            distribution: None,
        };

        cache.store_mobile_exits(&server, exits.clone());
        assert_eq!(cache.mobile_exits(&server, now), Some(exits.clone()));
        assert!(
            cache
                .mobile_exits(&server, now + chrono::Duration::seconds(1))
                .is_none(),
            "an observation older than 120 seconds must be unknown"
        );

        let mut moved = server.clone();
        moved.address = "203.0.113.21".into();
        assert!(
            cache.mobile_exits(&moved, now).is_none(),
            "an observation must not follow the server to another address"
        );

        cache.store_mobile_exits(
            &server,
            MobileExits {
                checked_at: now + chrono::Duration::seconds(1),
                active: Some("Example".into()),
                passed: Vec::new(),
                distribution: None,
            },
        );
        assert!(
            cache.mobile_exits(&server, now).is_none(),
            "a future check time must be unknown"
        );
    }

    #[test]
    fn mobile_errors_clear_only_mobile_evidence() {
        let cache = SnapshotCache::new();
        let server = mobile_server("mobile", "203.0.113.20");
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        cache.store(server.id.clone(), Snapshot::default());
        cache.store_mobile_exits(
            &server,
            MobileExits {
                checked_at: now,
                active: Some("Example".into()),
                passed: vec!["Example".into()],
                distribution: None,
            },
        );
        assert!(cache.mobile_exits(&server, now).is_some());

        cache.clear_mobile_exits(&server.id);
        assert!(cache.mobile_exits(&server, now).is_none());
        assert!(
            cache.get(&server.id).is_some(),
            "clearing Mobile evidence must keep the Clash snapshot"
        );
    }

    #[test]
    fn mobile_balanced_distribution_is_cached_only_while_fresh() {
        let cache = SnapshotCache::new();
        let server = mobile_server("mobile", "203.0.113.20");
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let exits = MobileExits {
            checked_at: now,
            active: None,
            passed: vec!["Example".into()],
            distribution: Some(MobileDistribution {
                exits: vec![MobileExitShare {
                    name: "Example".into(),
                    assigned: 15,
                    connected: Some(5),
                }],
            }),
        };
        cache.store_mobile_exits(&server, exits.clone());
        assert_eq!(cache.mobile_exits(&server, now), Some(exits));
        assert!(
            cache
                .mobile_exits(&server, now + chrono::Duration::seconds(121))
                .is_none()
        );
    }
}
