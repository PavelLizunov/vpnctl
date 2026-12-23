//! Bounded reader for the public Mobile ingress monitor status.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::snapshot_cache::{MobileDistribution, MobileExitShare, MobileExits};

// Read one sentinel byte so truncation cannot turn an oversized report into valid JSON.
pub(super) const STATUS_COMMAND: &str = "head -c 65537 /run/kate-mobile-monitor/status.json";
const STATUS_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MobileStatusError {
    Transport,
    Blocked,
    TooLarge,
    Malformed,
}

impl std::fmt::Display for MobileStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Transport => "transport failed",
            Self::Blocked => "monitor is blocked",
            Self::TooLarge => "status exceeds 64 KiB",
            Self::Malformed => "status is invalid",
        })
    }
}

#[derive(Debug, Deserialize)]
struct RawStatus {
    #[serde(default)]
    checked_at: Option<i64>,
    active: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    routes: Option<Vec<RawRoute>>,
}

#[derive(Debug, Deserialize)]
struct RawRoute {
    tag: String,
    name: String,
    #[serde(rename = "type")]
    protocol: String,
    passed: bool,
    #[serde(default, deserialize_with = "present_u64")]
    assigned: Option<u64>,
    #[serde(default, deserialize_with = "present_u64")]
    connected: Option<u64>,
}

fn present_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

pub(super) fn is_mobile_callsign(display_name: &str) -> bool {
    let callsign = display_name
        .split_once(" ·")
        .map_or(display_name, |(callsign, _)| callsign)
        .trim();
    callsign.ends_with(" Mobile")
}

pub(super) fn parse_status(raw: &str) -> Result<MobileExits, MobileStatusError> {
    if raw.len() > STATUS_MAX_BYTES {
        return Err(MobileStatusError::TooLarge);
    }
    let status: RawStatus = serde_json::from_str(raw).map_err(|_| MobileStatusError::Malformed)?;
    if status.active.trim().is_empty() {
        return Err(MobileStatusError::Malformed);
    }
    if status.active == "block"
        || status.active == "kate-mobile-unavailable"
        || status.state.is_some()
    {
        if status
            .state
            .as_deref()
            .is_some_and(|state| state.trim().is_empty())
        {
            return Err(MobileStatusError::Malformed);
        }
        return Err(MobileStatusError::Blocked);
    }
    let checked_at = status
        .checked_at
        .filter(|seconds| *seconds >= 0)
        .and_then(|seconds| DateTime::<Utc>::from_timestamp(seconds, 0))
        .ok_or(MobileStatusError::Malformed)?;
    let routes = status.routes.ok_or(MobileStatusError::Malformed)?;
    if status.active == "balanced" {
        return parse_balanced(checked_at, routes);
    }
    parse_legacy(checked_at, &status.active, routes)
}

fn parse_legacy(
    checked_at: DateTime<Utc>,
    active_tag: &str,
    routes: Vec<RawRoute>,
) -> Result<MobileExits, MobileStatusError> {
    let mut passed = Vec::new();
    let mut active_name = None;
    let mut active_matches = 0usize;
    for route in routes {
        if route.tag.trim().is_empty()
            || route.name.trim().is_empty()
            || route.protocol.trim().is_empty()
            || route.assigned.is_some()
            || route.connected.is_some()
        {
            return Err(MobileStatusError::Malformed);
        }
        if route.passed {
            passed.push(route.name.clone());
        }
        if route.tag == active_tag {
            active_matches += 1;
            active_name = route.passed.then_some(route.name);
        }
    }
    let active = if active_matches == 1 {
        active_name
    } else {
        None
    };
    Ok(MobileExits {
        checked_at,
        active,
        passed,
        distribution: None,
    })
}

fn parse_balanced(
    checked_at: DateTime<Utc>,
    routes: Vec<RawRoute>,
) -> Result<MobileExits, MobileStatusError> {
    if routes.is_empty() {
        return Err(MobileStatusError::Malformed);
    }
    let mut tags = HashSet::new();
    let mut connected_known = None;
    let mut exits: Vec<MobileExitShare> = Vec::new();
    let mut passed = Vec::new();
    let mut total_assigned = 0u64;
    for route in routes {
        if route.tag.trim().is_empty()
            || route.name.trim().is_empty()
            || route.protocol.trim().is_empty()
        {
            return Err(MobileStatusError::Malformed);
        }
        if !tags.insert(route.tag) {
            return Err(MobileStatusError::Malformed);
        }
        let assigned = route.assigned.ok_or(MobileStatusError::Malformed)?;
        let connected = route.connected;
        let has_connected = connected.is_some();
        match connected_known {
            Some(previous) if previous != has_connected => {
                return Err(MobileStatusError::Malformed);
            }
            None => connected_known = Some(has_connected),
            _ => {}
        }
        if connected.is_some_and(|count| count > assigned) || (!route.passed && assigned != 0) {
            return Err(MobileStatusError::Malformed);
        }
        if !route.passed {
            continue;
        }
        // Keep route evidence even for standbys without assigned profiles.
        passed.push(route.name.clone());
        if assigned == 0 {
            continue;
        }
        total_assigned = total_assigned
            .checked_add(assigned)
            .ok_or(MobileStatusError::Malformed)?;
        let name = route.name;
        if let Some(share) = exits.iter_mut().find(|share| share.name == name) {
            share.assigned = share
                .assigned
                .checked_add(assigned)
                .ok_or(MobileStatusError::Malformed)?;
            share.connected = match (share.connected, connected) {
                (Some(total), Some(current)) => Some(
                    total
                        .checked_add(current)
                        .ok_or(MobileStatusError::Malformed)?,
                ),
                (None, None) => None,
                _ => return Err(MobileStatusError::Malformed),
            };
        } else {
            exits.push(MobileExitShare {
                name,
                assigned,
                connected,
            });
        }
    }
    if passed.is_empty() {
        return Err(MobileStatusError::Blocked);
    }
    exits.sort_by(|a, b| {
        b.assigned
            .cmp(&a.assigned)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(MobileExits {
        checked_at,
        active: None,
        passed,
        distribution: Some(MobileDistribution { exits }),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn callsign_must_end_with_mobile_before_separator() {
        assert!(is_mobile_callsign("North Mobile · Example · 203.0.113.20"));
        assert!(is_mobile_callsign("North Mobile"));
        assert!(is_mobile_callsign("North Mobile · "));
        assert!(!is_mobile_callsign("North · Mobile"));
        assert!(!is_mobile_callsign("North Mobilehouse · Clouding"));
        assert!(!is_mobile_callsign("North Mobile·Clouding"));
        assert!(!is_mobile_callsign("Mobile · Clouding"));
        assert!(!is_mobile_callsign("North mobile · Clouding"));
    }

    #[test]
    fn command_reads_only_bounded_public_status() {
        assert_eq!(
            STATUS_COMMAND,
            "head -c 65537 /run/kate-mobile-monitor/status.json"
        );
    }

    #[test]
    fn active_route_uses_name_and_keeps_duplicate_names_across_protocols() {
        let raw = r#"{"checked_at":1700000000,"active":"route-tag","routes":[
            {"tag":"route-tag","name":"Example","type":"vless","passed":true},
            {"tag":"other","name":"Example","type":"trojan","passed":true},
            {"tag":"failed","name":"Other","type":"vless","passed":false}
        ]}"#;
        let exits = parse_status(raw).unwrap();
        assert_eq!(
            exits.checked_at,
            DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()
        );
        assert_eq!(exits.active.as_deref(), Some("Example"));
        assert_eq!(
            exits.passed,
            vec!["Example".to_string(), "Example".to_string()]
        );
    }

    #[test]
    fn missing_or_failed_selection_is_not_successful() {
        let missing = parse_status(
            r#"{"checked_at":1700000000,"active":"missing",
            "routes":[{"tag":"other","name":"Passing","type":"vless","passed":true}]}"#,
        )
        .unwrap();
        assert_eq!(missing.active, None);
        assert_eq!(missing.passed, vec!["Passing".to_string()]);

        let failed = parse_status(
            r#"{"checked_at":1700000000,"active":"route-tag",
            "routes":[
                {"tag":"route-tag","name":"Selected","type":"vless","passed":false},
                {"tag":"other","name":"Passing","type":"trojan","passed":true}
            ]}"#,
        )
        .unwrap();
        assert_eq!(failed.active, None);
        assert_eq!(failed.passed, vec!["Passing".to_string()]);
    }

    #[test]
    fn block_and_bad_statuses_are_not_successful() {
        assert_eq!(
            parse_status(r#"{"active":"block","state":"source expired"}"#),
            Err(MobileStatusError::Blocked)
        );
        for raw in [
            "",
            "{}",
            r#"{"active":"x","routes":[]}"#,
            r#"{"checked_at":-1,"active":"x","routes":[]}"#,
            r#"{"checked_at":1.5,"active":"x","routes":[]}"#,
            r#"{"checked_at":1700000000,"active":"x"}"#,
            r#"{"checked_at":1700000000,"active":"x","routes":[{"tag":"x"}]}"#,
            r#"{"checked_at":1700000000,"active":"x","routes":[{"tag":"x","name":" ","type":"vless","passed":true}]}"#,
            r#"{"active":"block","state":" "}"#,
        ] {
            assert!(
                matches!(parse_status(raw), Err(MobileStatusError::Malformed)),
                "{raw}"
            );
        }
        let oversized = format!(
            r#"{{"checked_at":1700000000,"active":"x","routes":[]}}{}"#,
            " ".repeat(STATUS_MAX_BYTES)
        );
        assert_eq!(parse_status(&oversized), Err(MobileStatusError::TooLarge));
    }

    #[test]
    fn balanced_report_aggregates_protocols_by_exit() {
        let raw = r#"{"checked_at":1700000000,"active":"balanced","routes":[
            {"tag":"a","name":"Exit One","type":"vless","passed":true,"assigned":12,"connected":4},
            {"tag":"b","name":"Exit One","type":"trojan","passed":true,"assigned":3,"connected":1},
            {"tag":"c","name":"Exit Two","type":"vless","passed":true,"assigned":5,"connected":0},
            {"tag":"d","name":"Exit Three","type":"vless","passed":false,"assigned":0,"connected":0}
        ]}"#;
        let exits = parse_status(raw).unwrap();
        assert_eq!(exits.active, None);
        assert_eq!(
            exits.passed,
            vec![
                "Exit One".to_string(),
                "Exit One".to_string(),
                "Exit Two".to_string()
            ]
        );
        assert_eq!(
            exits.distribution,
            Some(MobileDistribution {
                exits: vec![
                    MobileExitShare {
                        name: "Exit One".into(),
                        assigned: 15,
                        connected: Some(5),
                    },
                    MobileExitShare {
                        name: "Exit Two".into(),
                        assigned: 5,
                        connected: Some(0),
                    },
                ],
            })
        );
    }

    #[test]
    fn balanced_report_distinguishes_unknown_connected_and_zero_assignments() {
        let unknown = parse_status(
            r#"{"checked_at":1700000000,"active":"balanced","routes":[
                {"tag":"a","name":"Exit One","type":"vless","passed":true,"assigned":7}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            unknown.distribution,
            Some(MobileDistribution {
                exits: vec![MobileExitShare {
                    name: "Exit One".into(),
                    assigned: 7,
                    connected: None,
                }],
            })
        );

        let zero = parse_status(
            r#"{"checked_at":1700000000,"active":"balanced","routes":[
                {"tag":"a","name":"Exit One","type":"vless","passed":true,"assigned":0,"connected":0}
            ]}"#,
        )
        .unwrap();
        assert_eq!(zero.active, None);
        assert_eq!(zero.passed, vec!["Exit One".to_string()]);
        assert_eq!(
            zero.distribution,
            Some(MobileDistribution { exits: Vec::new() })
        );
    }

    #[test]
    fn balanced_report_without_a_passing_route_is_blocked() {
        let raw = r#"{"checked_at":1700000000,"active":"balanced","routes":[
            {"tag":"a","name":"Exit","type":"vless","passed":false,"assigned":0,"connected":0}
        ]}"#;
        assert_eq!(parse_status(raw), Err(MobileStatusError::Blocked));
    }

    #[test]
    fn balanced_report_rejects_inconsistent_or_malformed_data() {
        for raw in [
            r#"{"checked_at":1700000000,"active":"balanced","routes":[]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[{"tag":"a","name":"Exit","type":"vless","passed":true}]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[{"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":-1}]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[{"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":null}]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[{"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":1,"connected":null}]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[{"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":1,"connected":2}]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[{"tag":"a","name":"Exit","type":"vless","passed":false,"assigned":1}]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[
                {"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":1,"connected":1},
                {"tag":"a","name":"Other","type":"vless","passed":true,"assigned":1,"connected":1}
            ]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[
                {"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":1,"connected":1},
                {"tag":"b","name":"Other","type":"vless","passed":true,"assigned":1}
            ]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[
                {"tag":"a","name":"Exit","type":"vless","passed":true,"assigned":18446744073709551615},
                {"tag":"b","name":"Exit","type":"trojan","passed":true,"assigned":1}
            ]}"#,
            r#"{"checked_at":1700000000,"active":"balanced","routes":[
                {"tag":"a","name":"First","type":"vless","passed":true,"assigned":18446744073709551615},
                {"tag":"b","name":"Second","type":"trojan","passed":true,"assigned":1}
            ]}"#,
            r#"{"checked_at":1700000000,"active":"route-tag","routes":[
                {"tag":"route-tag","name":"Exit","type":"vless","passed":true,"assigned":1}
            ]}"#,
        ] {
            assert_eq!(
                parse_status(raw),
                Err(MobileStatusError::Malformed),
                "{raw}"
            );
        }
    }
}
