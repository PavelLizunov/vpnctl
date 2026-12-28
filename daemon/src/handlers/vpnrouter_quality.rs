//! Public receiver for voluntary VPNRouter connection outcome reports.
//! Counters are daily, in-memory and never include raw client addresses.

use std::collections::{HashMap, HashSet};

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use super::client_nodes::limits;
use super::vpnrouter_reports::{
    MAX_BODY_BYTES, address_matches, eligible_network_peer, request_peer, truncate_label,
};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use vpnctl_core::ServerId;

use crate::app::AppState;

const MIN_GROUP_REPORTS: u64 = 5;
const MAX_GROUPS: usize = 4096;
const MAX_NETWORKS_PER_GROUP: usize = 64;
const INGEST_CAPACITY: u32 = 60;
const MAX_IN_FLIGHT: usize = 32;

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
enum ResultKind {
    Verified,
    Failed,
    Unverified,
}

impl TryFrom<String> for ResultKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "verified" => Ok(Self::Verified),
            "failed" => Ok(Self::Failed),
            "unverified" => Ok(Self::Unverified),
            _ => Err("unexpected connection result"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema: u8,
    node: String,
    protocol: String,
    route: String,
    result: ResultKind,
}

impl Report {
    fn parse(bytes: &[u8]) -> Option<Self> {
        // serde also accepts positional arrays for derived structs.
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return None;
        }
        let report = serde_json::from_slice::<Self>(bytes).ok()?;
        (report.schema == 1
            && report.node.len() == 64
            && report
                .node
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && matches!(
                report.protocol.as_str(),
                "vless" | "grpc" | "ws" | "xhttp" | "hysteria2" | "tuic" | "wireguard" | "other"
            )
            && matches!(report.route.as_str(), "direct" | "relay" | "ipv6"))
        .then_some(report)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    verified: u64,
    failed: u64,
    unverified: u64,
}

impl Counts {
    fn add(&mut self, result: ResultKind) {
        let slot = match result {
            ResultKind::Verified => &mut self.verified,
            ResultKind::Failed => &mut self.failed,
            ResultKind::Unverified => &mut self.unverified,
        };
        *slot = slot.saturating_add(1);
    }

    fn total(&self) -> u64 {
        self.verified
            .saturating_add(self.failed)
            .saturating_add(self.unverified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct GroupKey {
    node: String,
    server_id: ServerId,
    protocol: String,
    route: String,
}

#[derive(Debug, Default)]
struct GroupCounters {
    counts: Counts,
    networks: HashMap<String, Counts>,
}

#[derive(Debug, Default)]
struct DailyCounters {
    day: i64,
    groups: HashMap<GroupKey, GroupCounters>,
}

impl DailyCounters {
    fn ensure_day(&mut self, day: i64) {
        if self.day != day {
            self.day = day;
            self.groups.clear();
        }
    }
}

pub(crate) struct QualityStore {
    daily: Mutex<DailyCounters>,
    ingest_key: RandomState,
    in_flight: Arc<Semaphore>,
}

impl QualityStore {
    pub(crate) fn new() -> Self {
        Self {
            daily: Mutex::new(DailyCounters::default()),
            ingest_key: RandomState::new(),
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
        }
    }

    fn try_admit(
        &self,
        owner: &Arc<crate::rate_limit::RateLimiter>,
        peer_ip: Option<IpAddr>,
    ) -> Option<OwnedSemaphorePermit> {
        let key = self.ingest_key.hash_one(peer_ip).to_string();
        limits::acquire(owner, b"vpnrouter:quality:ip", &key, INGEST_CAPACITY).ok()?;
        Arc::clone(&self.in_flight).try_acquire_owned().ok()
    }

    fn record(&self, day: i64, report: &Report, server_id: ServerId, network: Option<&str>) {
        let mut daily = self.daily.lock().unwrap_or_else(PoisonError::into_inner);
        // A report admitted before midnight can acquire the lock after
        // the first report of the next day. Never erase the newer totals.
        if day < daily.day {
            return;
        }
        daily.ensure_day(day);
        let key = GroupKey {
            node: report.node.clone(),
            server_id,
            protocol: report.protocol.clone(),
            route: report.route.clone(),
        };
        if !daily.groups.contains_key(&key) && daily.groups.len() >= MAX_GROUPS {
            return;
        }
        let group = daily.groups.entry(key).or_default();
        group.counts.add(report.result);
        if let Some(label) = network {
            let label = truncate_label(label);
            if !label.is_empty()
                && (group.networks.contains_key(&label)
                    || group.networks.len() < MAX_NETWORKS_PER_GROUP)
            {
                group.networks.entry(label).or_default().add(report.result);
            }
        }
    }

    pub(crate) fn rows(&self) -> Vec<QualityRow> {
        let mut daily = self.daily.lock().unwrap_or_else(PoisonError::into_inner);
        let day = current_utc_day();
        if day < daily.day {
            return Vec::new();
        }
        daily.ensure_day(day);
        daily
            .groups
            .iter()
            .map(|(key, grouped)| {
                let mut networks: Vec<NetworkRow> = grouped
                    .networks
                    .iter()
                    .filter_map(|(label, counts)| {
                        if counts.total() < MIN_GROUP_REPORTS {
                            return None;
                        }
                        Some(NetworkRow {
                            label: label.clone(),
                            verified: counts.verified,
                            failed: counts.failed,
                            unverified: counts.unverified,
                        })
                    })
                    .collect();
                networks.sort_by(|a, b| a.label.cmp(&b.label));
                QualityRow {
                    node: key.node.clone(),
                    server_id: key.server_id.clone(),
                    protocol: key.protocol.clone(),
                    route: key.route.clone(),
                    verified: grouped.counts.verified,
                    failed: grouped.counts.failed,
                    unverified: grouped.counts.unverified,
                    networks,
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QualityRow {
    pub(crate) node: String,
    pub(crate) server_id: ServerId,
    pub(crate) protocol: String,
    pub(crate) route: String,
    pub(crate) verified: u64,
    pub(crate) failed: u64,
    pub(crate) unverified: u64,
    pub(crate) networks: Vec<NetworkRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetworkRow {
    pub(crate) label: String,
    pub(crate) verified: u64,
    pub(crate) failed: u64,
    pub(crate) unverified: u64,
}

pub(crate) async fn receive(State(state): State<AppState>, request: Request) -> Response {
    let peer_ip = match request_peer(&request) {
        Ok(peer) => peer,
        Err(status) => return status.into_response(),
    };
    let Some(_permit) = state
        .vpnrouter_quality
        .try_admit(&state.rate_limiter, peer_ip)
    else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let admitted_secs = state.auto_hints.now();
    let admitted_day = admitted_secs.div_euclid(86_400);
    let body = request.into_body();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(report) = Report::parse(&bytes) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(server_id) = resolve_known_node(&state, &report.node).await else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let geo = state.geo.ready().await;
    let fleet_ips = if geo.is_loaded() && peer_ip.is_some() {
        state.inv.known_server_ips().await.ok()
    } else {
        None
    };
    let observed = observed_network(geo, peer_ip, fleet_ips.as_ref());
    if let Some((_, Some(asn))) = &observed {
        state.auto_hints.observe(
            admitted_secs,
            super::auto_hints::Source::Manual,
            *asn,
            &report.node,
            &report.protocol,
            &report.route,
            match report.result {
                ResultKind::Verified => Some(true),
                ResultKind::Failed => Some(false),
                ResultKind::Unverified => None,
            },
        );
    }
    let network = observed.map(|(label, _)| label);
    state
        .vpnrouter_quality
        .record(admitted_day, &report, server_id, network.as_deref());
    StatusCode::NO_CONTENT.into_response()
}

async fn resolve_known_node(state: &AppState, node: &str) -> Option<ServerId> {
    let servers = state.inv.list_fleet_servers().await.ok()?;
    let mut matches = servers
        .into_iter()
        .filter(|server| address_matches(server, node));
    let server = matches.next()?;
    matches.next().is_none().then_some(server.id)
}

fn observed_network(
    geo: &crate::geoip::GeoLookup,
    peer_ip: Option<IpAddr>,
    fleet_ips: Option<&HashSet<IpAddr>>,
) -> Option<(String, Option<u32>)> {
    let ip = eligible_network_peer(peer_ip?, fleet_ips)?;
    let info = geo.lookup(ip)?;
    let region = geo.lookup_region(ip);
    let mut parts: Vec<String> = Vec::new();
    if let Some(country) = info
        .country_iso
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        parts.push(country.to_owned());
    }
    if let Some(region) = region
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        parts.push(region.to_owned());
    }
    if let Some(asn) = info.asn {
        parts.push(format!("AS{asn}"));
    }
    if parts.is_empty() {
        return None;
    }
    let label = truncate_label(&parts.join(" · "));
    (!label.is_empty()).then_some((label, info.asn))
}

fn current_utc_day() -> i64 {
    chrono::Utc::now().timestamp().div_euclid(86_400)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::super::vpnrouter_reports::sha256_hex;
    use super::*;
    use axum::http::HeaderMap;
    use std::net::Ipv4Addr;

    fn sample_report(result: ResultKind) -> Report {
        Report {
            schema: 1,
            node: sha256_hex(b"192.0.2.1"),
            protocol: "vless".into(),
            route: "direct".into(),
            result,
        }
    }

    #[test]
    fn group_and_network_thresholds_and_utc_day_reset_are_enforced() {
        let store = QualityStore::new();
        let day = current_utc_day();
        let report = sample_report(ResultKind::Verified);
        for _ in 0..4 {
            store.record(
                day,
                &report,
                ServerId("node-a".into()),
                Some("US · California · AS64500"),
            );
        }
        let rows = store.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verified, 4);
        assert!(
            rows[0].networks.is_empty(),
            "networks below five reports are suppressed"
        );

        store.record(day, &report, ServerId("node-a".into()), None);
        let rows = store.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verified, 5);
        assert!(
            rows[0].networks.is_empty(),
            "four network reports stay suppressed"
        );

        store.record(
            day,
            &report,
            ServerId("node-a".into()),
            Some("US · California · AS64500"),
        );
        let rows = store.rows();
        assert_eq!(rows[0].verified, 6);
        assert_eq!(rows[0].networks.len(), 1);
        assert_eq!(rows[0].networks[0].label, "US · California · AS64500");
        assert_eq!(rows[0].networks[0].verified, 5);

        let yesterday = day - 1;
        let stale = QualityStore::new();
        for _ in 0..5 {
            stale.record(yesterday, &report, ServerId("node-a".into()), None);
        }
        assert!(stale.rows().is_empty(), "previous UTC day is discarded");
        for _ in 0..4 {
            stale.record(day, &report, ServerId("node-a".into()), None);
        }
        stale.record(yesterday, &report, ServerId("node-a".into()), None);
        let rows = stale.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].verified, 4,
            "day rollover clears older counters instead of merging them"
        );
    }

    #[test]
    fn counters_and_network_cardinality_are_bounded() {
        let store = QualityStore::new();
        let day = current_utc_day();
        let report = sample_report(ResultKind::Failed);
        for index in 0..(MAX_NETWORKS_PER_GROUP + 10) {
            let label = format!("network-{index}");
            store.record(
                day,
                &report,
                ServerId("node-a".into()),
                Some(label.as_str()),
            );
        }
        {
            let daily = store.daily.lock().unwrap();
            let group = daily.groups.values().next().unwrap();
            assert_eq!(group.counts.total(), (MAX_NETWORKS_PER_GROUP + 10) as u64);
            assert_eq!(group.networks.len(), MAX_NETWORKS_PER_GROUP);
        }
    }

    #[test]
    fn trusted_peer_resolution_and_fleet_egress_filter_network_detail() {
        let geo = crate::geoip::GeoLookup::disabled();
        let fleet_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mut fleet = HashSet::new();
        fleet.insert(fleet_ip);
        assert!(
            observed_network(&geo, Some(fleet_ip), Some(&fleet)).is_none(),
            "fleet egress must not get network detail"
        );
        assert!(observed_network(&geo, Some(client_ip), Some(&fleet)).is_none());
        assert!(observed_network(&geo, None, Some(&fleet)).is_none());
        assert_eq!(
            crate::real_ip::resolve_real_ip_with(&HeaderMap::new(), client_ip, &[fleet_ip]),
            client_ip
        );
    }

    #[test]
    fn in_flight_requests_are_bounded() {
        let store = QualityStore::new();
        let owner = Arc::new(crate::rate_limit::RateLimiter::default());
        let permits: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| store.try_admit(&owner, None).unwrap())
            .collect();
        assert!(store.try_admit(&owner, None).is_none());
        drop(permits);
        assert!(store.try_admit(&owner, None).is_some());
    }
}
