//! Bounded, optional provider evidence for client-side verification order.
#[cfg(all(test, feature = "geoip"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod http_tests;
pub(crate) mod issued;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec_tests;

use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use super::vpn_router::has_client_capability;
use super::vpnrouter_reports::eligible_network_peer;
use crate::app::AppState;
use std::sync::Mutex;

const SECONDS_PER_QUARTER: i64 = 15 * 60;
const QUARTERS_PER_DAY: i64 = 24 * 4;
const WINDOW_QUARTERS: usize = 4;
const MAX_GROUPS: usize = 16_384;
const MAX_ISSUED: usize = 4_096;
const MAX_HINTS: usize = 48;

#[derive(Clone, Copy)]
pub(crate) enum Source {
    Manual,
    Probe,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Protocol {
    Vless,
    Grpc,
    Ws,
    Xhttp,
    Hysteria2,
    Tuic,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct GroupKey {
    asn: u32,
    node: [u8; 64],
    protocol: Protocol,
}

impl GroupKey {
    fn parse(asn: u32, node: &str, protocol: &str) -> Option<Self> {
        let protocol = match protocol {
            "vless" => Protocol::Vless,
            "grpc" => Protocol::Grpc,
            "ws" => Protocol::Ws,
            "xhttp" => Protocol::Xhttp,
            "hysteria2" => Protocol::Hysteria2,
            "tuic" => Protocol::Tuic,
            _ => return None,
        };
        let bytes = node.as_bytes();
        if bytes.len() != 64
            || !bytes
                .iter()
                .all(|&byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }

        let mut code = [0; 64];
        code.copy_from_slice(bytes);
        Some(Self {
            asn,
            node: code,
            protocol,
        })
    }
}

#[derive(Default)]
struct Counts {
    verified: u32,
    failed: u32,
}

impl Counts {
    fn record(&mut self, verified: bool) {
        let counter = if verified {
            &mut self.verified
        } else {
            &mut self.failed
        };
        *counter = counter.saturating_add(1);
    }
}

#[derive(Default)]
struct Quarter {
    number: i64,
    counts: [Counts; 2],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Earlier,
    Later,
}

#[derive(Default)]
struct Group {
    last_quarter: i64,
    quarters: [Quarter; WINDOW_QUARTERS],
}

impl Group {
    fn record(&mut self, quarter: i64, source: Source, verified: bool) {
        let slot = &mut self.quarters[(quarter % WINDOW_QUARTERS as i64) as usize];
        if slot.number != quarter {
            *slot = Quarter {
                number: quarter,
                ..Quarter::default()
            };
        }
        slot.counts[source as usize].record(verified);
    }

    fn direction_for(&self, source: Source, oldest: i64, current: i64) -> Option<Direction> {
        let mut quarters = 0;
        let mut verified = 0;
        let mut failed = 0;
        for quarter in &self.quarters {
            if !(oldest..=current).contains(&quarter.number) {
                continue;
            }
            let counts = &quarter.counts[source as usize];
            if counts.verified != 0 || counts.failed != 0 {
                quarters += 1;
                verified += u64::from(counts.verified);
                failed += u64::from(counts.failed);
            }
        }

        let total = verified + failed;
        if total < 5 || quarters < 2 {
            None
        } else if verified * 5 >= total * 4 {
            Some(Direction::Earlier)
        } else if failed * 5 >= total * 4 {
            Some(Direction::Later)
        } else {
            None
        }
    }

    fn direction(&self, oldest: i64, current: i64) -> Option<Direction> {
        let manual = self.direction_for(Source::Manual, oldest, current);
        let probe = self.direction_for(Source::Probe, oldest, current);
        match (manual, probe) {
            (Some(manual), Some(probe)) if manual != probe => None,
            (Some(direction), _) | (_, Some(direction)) => Some(direction),
            (None, None) => None,
        }
    }
}

fn oldest_quarter(current: i64) -> i64 {
    let day_start = current / QUARTERS_PER_DAY * QUARTERS_PER_DAY;
    (current - (WINDOW_QUARTERS as i64 - 1)).max(day_start)
}

#[derive(Default)]
struct State {
    latest_now: i64,
    groups: HashMap<GroupKey, Group>,
    // One entry per group, ordered by its most recent observation quarter.
    activity: BTreeSet<(i64, GroupKey)>,
}

impl State {
    fn advance(&mut self, now: i64) -> i64 {
        let current = self.latest_now / SECONDS_PER_QUARTER;
        let incoming = now / SECONDS_PER_QUARTER;
        if now > self.latest_now {
            if incoming / QUARTERS_PER_DAY > current / QUARTERS_PER_DAY {
                self.groups.clear();
                self.activity.clear();
            }
            self.latest_now = now;
        }
        incoming.max(current)
    }

    fn record(&mut self, key: GroupKey, quarter: i64, oldest: i64, source: Source, verified: bool) {
        if self.groups.len() == MAX_GROUPS && !self.groups.contains_key(&key) {
            let Some(stale) = self
                .activity
                .first()
                .copied()
                .filter(|(last, _)| *last < oldest)
            else {
                return;
            };
            self.activity.remove(&stale);
            self.groups.remove(&stale.1);
        }

        let activity = &mut self.activity;
        let group = self.groups.entry(key).or_insert_with(|| {
            activity.insert((quarter, key));
            Group {
                last_quarter: quarter,
                ..Group::default()
            }
        });
        if quarter > group.last_quarter {
            activity.remove(&(group.last_quarter, key));
            activity.insert((quarter, key));
            group.last_quarter = quarter;
        }
        group.record(quarter, source, verified);
    }
}

#[derive(Default)]
pub(crate) struct AutoHints {
    state: Mutex<State>,
    #[cfg(test)]
    fixed_time: Option<i64>,
}

impl AutoHints {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe(
        &self,
        now: i64,
        source: Source,
        asn: u32,
        node: &str,
        protocol: &str,
        route: &str,
        verified: Option<bool>,
    ) {
        let Some(verified) = verified else {
            return;
        };
        if now < 0 || asn == 0 || route != "direct" {
            return;
        }
        let Some(key) = GroupKey::parse(asn, node, protocol) else {
            return;
        };
        if matches!(source, Source::Probe) && key.protocol != Protocol::Vless {
            return;
        }

        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let current = state.advance(now);
        let oldest = oldest_quarter(current);
        let quarter = now / SECONDS_PER_QUARTER;
        // An in-window late arrival can fill its own slot. Older arrivals cannot
        // overwrite a live slot or bring observations back from a previous day.
        if quarter >= oldest {
            state.record(key, quarter, oldest, source, verified);
        }
    }

    pub(crate) fn header(&self, now: i64, asn: u32, issued: &[(String, String)]) -> Option<String> {
        if now < 0 || asn == 0 || issued.is_empty() {
            return None;
        }
        let mut state = self.state.lock().ok()?;
        // Even in the same quarter, a query earlier than the watermark could
        // expose an observation from its future.
        if now < state.latest_now {
            return None;
        }
        let current = state.advance(now);
        let oldest = oldest_quarter(current);

        let mut header = String::from("v1");
        let mut emitted = HashSet::new();
        for (node, protocol) in issued.iter().take(MAX_ISSUED) {
            let Some(key) = GroupKey::parse(asn, node, protocol) else {
                continue;
            };
            let Some(direction) = state
                .groups
                .get(&key)
                .and_then(|group| group.direction(oldest, current))
            else {
                continue;
            };
            if !emitted.insert(key) {
                continue;
            }

            header.push(';');
            header.push_str(node);
            header.push(':');
            header.push_str(protocol);
            header.push(':');
            header.push(match direction {
                Direction::Earlier => '+',
                Direction::Later => '-',
            });
            if emitted.len() == MAX_HINTS {
                break;
            }
        }

        (!emitted.is_empty()).then_some(header)
    }
}

/// Reuse the subscription rate limiter's fleet lookup. A failed lookup still
/// throttles the peer as before, but never supplies provider information.
pub(crate) async fn subscription_peer(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> (bool, Option<u32>) {
    // Both download routes also enqueue access records. Wait before admission
    // so the first burst cannot fill the bounded queue behind a cold reader.
    let geo = state.geo.ready().await;
    let Some(ip) = peer.filter(|ip| !ip.is_unspecified()) else {
        return (false, None);
    };
    let Ok(fleet_ips) = state.inv.known_server_ips().await else {
        return (false, None);
    };
    let egress = fleet_ips.contains(&ip);
    if !requests_hints(headers) {
        return (egress, None);
    }
    let asn = eligible_network_peer(ip, Some(&fleet_ips))
        .and_then(|peer| geo.lookup(peer))
        .and_then(|info| info.asn)
        .filter(|asn| *asn != 0);
    (egress, asn)
}

fn requests_hints(headers: &HeaderMap) -> bool {
    let mut agents = headers.get_all(header::USER_AGENT).iter();
    let product = agents
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|ua| ua.split_ascii_whitespace().next())
        .and_then(|token| token.split('/').next());
    agents.next().is_none()
        && product.is_some_and(|name| name.eq_ignore_ascii_case("VPNRouter"))
        && has_client_capability(headers, "auto-hints-v1")
}

impl AutoHints {
    pub(crate) fn now(&self) -> i64 {
        #[cfg(test)]
        if let Some(now) = self.fixed_time {
            return now;
        }
        chrono::Utc::now().timestamp()
    }

    pub(crate) fn attach(
        &self,
        provider: Option<u32>,
        mut response: Response,
        issued: impl FnOnce() -> Vec<(String, String)>,
    ) -> Response {
        if response.status().is_success()
            && let Some(asn) = provider
            && let Some(value) = self.header(self.now(), asn, &issued())
            && let Ok(value) = HeaderValue::from_str(&value)
        {
            response
                .headers_mut()
                .insert("x-vpnrouter-auto-hints", value);
        }
        response
    }
}
