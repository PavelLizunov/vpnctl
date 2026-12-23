//! Public receiver for voluntary periodic VPNRouter direct-internet probes.
//! Aggregates are bounded, UTC-daily, in-memory only, and never store raw
//! client IP addresses, credentials, device IDs, or per-probe histories.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use vpnctl_core::ServerId;

use super::client_nodes::limits;
use crate::app::AppState;

const MAX_BODY_BYTES: usize = 512;
const MIN_NETWORK_PROBES: u64 = 5;
const MAX_GROUPS: usize = 4096;
const MAX_NETWORKS_PER_GROUP: usize = 64;
const MAX_NETWORK_LABEL_CHARS: usize = 160;
const INGEST_CAPACITY: u32 = 60;
const MAX_IN_FLIGHT: usize = 32;
const FRESH_WINDOW_SECS: i64 = 15 * 60;
const RECENT_WINDOW_SECS: i64 = 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub(crate) enum ProtocolKind {
    Vless,
}

impl ProtocolKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
        }
    }
}

impl TryFrom<String> for ProtocolKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "vless" => Ok(Self::Vless),
            _ => Err("unsupported probe protocol"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub(crate) enum RouteKind {
    Direct,
}

impl RouteKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
        }
    }
}

impl TryFrom<String> for RouteKind {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "direct" => Ok(Self::Direct),
            _ => Err("unsupported probe route"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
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
            _ => Err("unexpected probe result"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Freshness {
    Fresh,
    Recent,
    Stale,
}

impl Freshness {
    pub(crate) fn from_age_secs(age_secs: i64) -> Self {
        let age = age_secs.max(0);
        if age < FRESH_WINDOW_SECS {
            Self::Fresh
        } else if age < RECENT_WINDOW_SECS {
            Self::Recent
        } else {
            Self::Stale
        }
    }

    pub(crate) fn slug(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Recent => "recent",
            Self::Stale => "stale",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    schema: u8,
    node: String,
    protocol: ProtocolKind,
    route: RouteKind,
    result: ResultKind,
}

impl Probe {
    fn parse(bytes: &[u8]) -> Option<Self> {
        // Serde derived Deserialize also accepts positional JSON arrays.
        if !bytes.trim_ascii_start().starts_with(b"{") {
            return None;
        }
        let probe = serde_json::from_slice::<Self>(bytes).ok()?;
        (probe.schema == 1
            && probe.node.len() == 64
            && probe
                .node
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then_some(probe)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    verified: u64,
    failed: u64,
    unverified: u64,
    last_seen_secs: i64,
}

impl Counts {
    fn add(&mut self, result: ResultKind, received_secs: i64) {
        let slot = match result {
            ResultKind::Verified => &mut self.verified,
            ResultKind::Failed => &mut self.failed,
            ResultKind::Unverified => &mut self.unverified,
        };
        *slot = slot.saturating_add(1);
        self.last_seen_secs = self.last_seen_secs.max(received_secs);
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
    protocol: ProtocolKind,
    route: RouteKind,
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

#[derive(Debug)]
pub(crate) struct ProbeStore {
    daily: Mutex<DailyCounters>,
    ingest_key: RandomState,
    in_flight: Arc<Semaphore>,
}

impl ProbeStore {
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
        let permit = Arc::clone(&self.in_flight).try_acquire_owned().ok()?;
        let key = self.ingest_key.hash_one(peer_ip).to_string();
        limits::acquire(owner, b"vpnrouter:probes:ip", &key, INGEST_CAPACITY).ok()?;
        Some(permit)
    }

    fn record_at(
        &self,
        received_secs: i64,
        probe: &Probe,
        server_id: ServerId,
        network: Option<&str>,
    ) {
        let day = utc_day(received_secs);
        let mut daily = self.daily.lock().unwrap_or_else(PoisonError::into_inner);
        // A probe admitted before UTC midnight can acquire the lock after
        // the first probe of the next day. Never erase or pollute newer totals.
        if day < daily.day {
            return;
        }
        daily.ensure_day(day);
        let key = GroupKey {
            node: probe.node.clone(),
            server_id,
            protocol: probe.protocol,
            route: probe.route,
        };
        if !daily.groups.contains_key(&key) && daily.groups.len() >= MAX_GROUPS {
            return;
        }
        let group = daily.groups.entry(key).or_default();
        group.counts.add(probe.result, received_secs);
        if let Some(label) = network {
            let label = truncate_label(label);
            if !label.is_empty()
                && (group.networks.contains_key(&label)
                    || group.networks.len() < MAX_NETWORKS_PER_GROUP)
            {
                group
                    .networks
                    .entry(label)
                    .or_default()
                    .add(probe.result, received_secs);
            }
        }
    }

    pub(crate) fn rows(&self) -> Vec<ProbeRow> {
        self.rows_at(current_utc_secs())
    }

    fn rows_at(&self, now_secs: i64) -> Vec<ProbeRow> {
        let day = utc_day(now_secs);
        let mut daily = self.daily.lock().unwrap_or_else(PoisonError::into_inner);
        if day < daily.day {
            return Vec::new();
        }
        daily.ensure_day(day);
        daily
            .groups
            .iter()
            .map(|(key, grouped)| {
                let mut networks: Vec<NetworkProbeRow> = grouped
                    .networks
                    .iter()
                    .filter_map(|(label, counts)| {
                        if counts.total() < MIN_NETWORK_PROBES {
                            return None;
                        }
                        Some(NetworkProbeRow {
                            label: label.clone(),
                            verified: counts.verified,
                            failed: counts.failed,
                            unverified: counts.unverified,
                            freshness: Freshness::from_age_secs(
                                now_secs.saturating_sub(counts.last_seen_secs),
                            ),
                        })
                    })
                    .collect();
                networks
                    .sort_by(|a, b| b.failed.cmp(&a.failed).then_with(|| a.label.cmp(&b.label)));
                ProbeRow {
                    node: key.node.clone(),
                    server_id: key.server_id.clone(),
                    protocol: key.protocol,
                    route: key.route,
                    verified: grouped.counts.verified,
                    failed: grouped.counts.failed,
                    unverified: grouped.counts.unverified,
                    freshness: Freshness::from_age_secs(
                        now_secs.saturating_sub(grouped.counts.last_seen_secs),
                    ),
                    networks,
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbeRow {
    pub(crate) node: String,
    pub(crate) server_id: ServerId,
    pub(crate) protocol: ProtocolKind,
    pub(crate) route: RouteKind,
    pub(crate) verified: u64,
    pub(crate) failed: u64,
    pub(crate) unverified: u64,
    pub(crate) freshness: Freshness,
    pub(crate) networks: Vec<NetworkProbeRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetworkProbeRow {
    pub(crate) label: String,
    pub(crate) verified: u64,
    pub(crate) failed: u64,
    pub(crate) unverified: u64,
    pub(crate) freshness: Freshness,
}

pub(crate) async fn receive(State(state): State<AppState>, request: Request) -> Response {
    let headers = request.headers();
    if request.uri().query().is_some()
        || headers.contains_key("x-vpnctl-identity")
        || headers.contains_key(header::COOKIE)
        || headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(header::PROXY_AUTHORIZATION)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !has_json_content_type(headers) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .map(|peer| crate::real_ip::resolve_peer_real_ip(headers, peer).to_canonical());
    let Some(_permit) = state
        .vpnrouter_probes
        .try_admit(&state.rate_limiter, peer_ip)
    else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let admitted_secs = current_utc_secs();
    let body = request.into_body();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(probe) = Probe::parse(&bytes) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(server_id) = resolve_known_node(&state, &probe.node).await else {
        return StatusCode::NO_CONTENT.into_response();
    };
    let fleet_ips = if state.geo.is_loaded() && peer_ip.is_some() {
        state.inv.known_server_ips().await.ok()
    } else {
        None
    };
    let network = observed_network_label(&state.geo, peer_ip, fleet_ips.as_ref());
    state
        .vpnrouter_probes
        .record_at(admitted_secs, &probe, server_id, network.as_deref());
    StatusCode::NO_CONTENT.into_response()
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';');
    let Some(media) = parts.next() else {
        return false;
    };
    if !media.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    let mut charset_seen = false;
    for param in parts {
        let Some((name, raw_value)) = param.trim().split_once('=') else {
            return false;
        };
        if !name.trim().eq_ignore_ascii_case("charset") || charset_seen {
            return false;
        }
        charset_seen = true;
        let raw_value = raw_value.trim();
        let charset =
            if raw_value.len() >= 2 && raw_value.starts_with('"') && raw_value.ends_with('"') {
                &raw_value[1..raw_value.len() - 1]
            } else if raw_value.contains('"') {
                return false;
            } else {
                raw_value
            };
        if !charset.eq_ignore_ascii_case("utf-8") {
            return false;
        }
    }
    true
}

async fn resolve_known_node(state: &AppState, node: &str) -> Option<ServerId> {
    let servers = state.inv.list_fleet_servers().await.ok()?;
    let mut matching = servers
        .into_iter()
        .filter(|server| server_matches(server, node));
    let server = matching.next()?;
    // One IPv4 code cannot identify a server sharing its address with a peer.
    matching.next().is_none().then_some(server.id)
}

pub(crate) fn server_matches(server: &vpnctl_core::Server, node: &str) -> bool {
    server
        .enabled_protocols
        .iter()
        .any(|id| id.0 == "vless+reality")
        && server
            .address
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|address| sha256_hex(address.to_string().as_bytes()) == node)
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn format_network_label(info: &crate::geoip::GeoInfo) -> Option<String> {
    // A country alone does not distinguish independent networks.
    info.asn.filter(|n| *n != 0)?;
    let mut parts: Vec<String> = Vec::new();
    if let Some(country) = info
        .country_iso
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        parts.push(country.to_owned());
    }
    if let Some(asn_label) = info.asn_label() {
        let trimmed = asn_label.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }
    if parts.is_empty() {
        return None;
    }
    let label = truncate_label(&parts.join(" · "));
    (!label.is_empty()).then_some(label)
}

fn observed_network_label(
    geo: &crate::geoip::GeoLookup,
    peer_ip: Option<IpAddr>,
    fleet_ips: Option<&HashSet<IpAddr>>,
) -> Option<String> {
    let ip = eligible_network_peer(peer_ip?, fleet_ips)?;
    format_network_label(&geo.lookup(ip)?)
}

fn eligible_network_peer(peer: IpAddr, fleet_ips: Option<&HashSet<IpAddr>>) -> Option<IpAddr> {
    let ip = peer.to_canonical();
    if ip.is_unspecified()
        || ip.is_loopback()
        || fleet_ips?.iter().any(|addr| addr.to_canonical() == ip)
        || vpnctl_inventory::sqlite::OUR_EGRESS_CONTROL_IPS.contains(&ip.to_string().as_str())
    {
        return None;
    }
    Some(ip)
}

fn truncate_label(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_NETWORK_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn current_utc_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

fn utc_day(secs: i64) -> i64 {
    secs.div_euclid(86_400)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_probe(result: ResultKind) -> Probe {
        Probe {
            schema: 1,
            node: sha256_hex(b"192.0.2.1"),
            protocol: ProtocolKind::Vless,
            route: RouteKind::Direct,
            result,
        }
    }

    #[test]
    fn network_threshold_freshness_and_utc_day_rollover_are_enforced() {
        let store = ProbeStore::new();
        let day_start = 20_000 * 86_400;
        let t0 = day_start + 3_600;
        let verified = sample_probe(ResultKind::Verified);
        let failed = sample_probe(ResultKind::Failed);

        for i in 0..4 {
            store.record_at(
                t0 + i,
                &verified,
                ServerId("node-a".into()),
                Some("RU · AS64500 Example ISP"),
            );
        }
        let rows = store.rows_at(t0 + 60);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verified, 4);
        assert_eq!(rows[0].freshness, Freshness::Fresh);
        assert!(
            rows[0].networks.is_empty(),
            "networks below five probes must stay suppressed"
        );

        // A fifth probe without network info increases node total without revealing the 4-probe network.
        store.record_at(t0 + 120, &verified, ServerId("node-a".into()), None);
        let rows = store.rows_at(t0 + 120);
        assert_eq!(rows[0].verified, 5);
        assert!(rows[0].networks.is_empty());

        // Reaching 5 probes for the network reveals it with its own counts and freshness.
        store.record_at(
            t0 + 180,
            &failed,
            ServerId("node-a".into()),
            Some("RU · AS64500 Example ISP"),
        );
        let rows = store.rows_at(t0 + 200);
        assert_eq!(rows[0].verified, 5);
        assert_eq!(rows[0].failed, 1);
        assert_eq!(rows[0].networks.len(), 1);
        assert_eq!(rows[0].networks[0].label, "RU · AS64500 Example ISP");
        assert_eq!(rows[0].networks[0].verified, 4);
        assert_eq!(rows[0].networks[0].failed, 1);
        assert_eq!(rows[0].networks[0].freshness, Freshness::Fresh);

        // Coarse freshness bands transition cleanly at 15m and 60m.
        assert_eq!(
            store.rows_at(t0 + 180 + FRESH_WINDOW_SECS)[0].freshness,
            Freshness::Recent
        );
        assert_eq!(
            store.rows_at(t0 + 180 + RECENT_WINDOW_SECS)[0].freshness,
            Freshness::Stale
        );

        // UTC midnight rollover clears previous day; late pre-midnight admission never overwrites new day.
        let next_day = day_start + 86_400 + 10;
        assert!(store.rows_at(next_day).is_empty());
        store.record_at(next_day, &verified, ServerId("node-a".into()), None);
        store.record_at(day_start + 86_399, &failed, ServerId("node-a".into()), None);
        let rows = store.rows_at(next_day + 5);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].verified, 1);
        assert_eq!(rows[0].failed, 0);
    }

    #[test]
    fn group_and_network_cardinality_are_bounded() {
        let store = ProbeStore::new();
        let now = 20_000 * 86_400 + 100;
        let probe = sample_probe(ResultKind::Failed);
        for index in 0..(MAX_NETWORKS_PER_GROUP + 10) {
            let label = format!("RU · AS{}", 64500 + index);
            store.record_at(now, &probe, ServerId("node-a".into()), Some(&label));
        }
        {
            let daily = store.daily.lock().unwrap();
            let group = daily.groups.values().next().unwrap();
            assert_eq!(group.counts.total(), (MAX_NETWORKS_PER_GROUP + 10) as u64);
            assert_eq!(group.networks.len(), MAX_NETWORKS_PER_GROUP);
        }
        for index in 0..MAX_GROUPS + 5 {
            store.record_at(now, &probe, ServerId(format!("node-{index}")), None);
        }
        assert_eq!(store.daily.lock().unwrap().groups.len(), MAX_GROUPS);
    }

    #[test]
    fn network_label_uses_country_and_asn_without_city_and_strips_control_chars() {
        let full = crate::geoip::GeoInfo {
            country_iso: Some("DE".into()),
            city: Some("Frankfurt".into()),
            asn: Some(24940),
            org: Some("Hetzner\nOnline".into()),
        };
        assert_eq!(
            format_network_label(&full).as_deref(),
            Some("DE · AS24940 HetznerOnline")
        );

        let city_only = crate::geoip::GeoInfo {
            country_iso: Some("DE".into()),
            city: Some("Berlin".into()),
            ..Default::default()
        };
        assert_eq!(format_network_label(&city_only), None);
    }

    #[test]
    fn fleet_loopback_and_unspecified_peers_never_get_network_labels() {
        let fleet_ip = Ipv4Addr::new(203, 0, 113, 10);
        let client_ip = Ipv4Addr::new(198, 51, 100, 7);
        let fleet = HashSet::from([IpAddr::V4(fleet_ip)]);
        let eligible = |peer| eligible_network_peer(peer, Some(&fleet));
        assert_eq!(eligible(client_ip.into()), Some(client_ip.into()));
        assert_eq!(
            eligible(client_ip.to_ipv6_mapped().into()),
            Some(client_ip.into())
        );
        assert_eq!(eligible_network_peer(client_ip.into(), None), None);
        for ip in [fleet_ip, Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            assert_eq!(eligible(ip.into()), None);
            assert_eq!(eligible(ip.to_ipv6_mapped().into()), None);
        }
        for ip in ["::1", "::"].into_iter().chain(
            vpnctl_inventory::sqlite::OUR_EGRESS_CONTROL_IPS
                .iter()
                .copied(),
        ) {
            assert_eq!(eligible(ip.parse().unwrap()), None);
        }
        let mapped = HashSet::from([IpAddr::V6(fleet_ip.to_ipv6_mapped())]);
        assert_eq!(eligible_network_peer(fleet_ip.into(), Some(&mapped)), None);
    }

    #[test]
    fn in_flight_requests_are_bounded() {
        let store = ProbeStore::new();
        let owner = Arc::new(crate::rate_limit::RateLimiter::default());
        let permits: Vec<_> = (0..MAX_IN_FLIGHT)
            .map(|_| store.try_admit(&owner, None).unwrap())
            .collect();
        assert!(store.try_admit(&owner, None).is_none());
        drop(permits);
        assert!(store.try_admit(&owner, None).is_some());
    }
}
