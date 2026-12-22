//! Bounded reader for the public Mobile ingress monitor status.

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::snapshot_cache::MobileExits;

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
    let mut passed = Vec::new();
    let mut active_name = None;
    let mut active_matches = 0usize;
    for route in routes {
        if route.tag.trim().is_empty()
            || route.name.trim().is_empty()
            || route.protocol.trim().is_empty()
        {
            return Err(MobileStatusError::Malformed);
        }
        if route.passed {
            passed.push(route.name.clone());
        }
        if route.tag == status.active {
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
}
