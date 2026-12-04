//! Username attribution for one Clash snapshot.
//!
//! Clash reports whatever username the inbound was configured with. That value is
//! not evidence of an inventory user: the attr patch serializes an empty string
//! when the name is unknown, and names of deleted or renamed identities stay in
//! the response. Only a non-blank name that exists in the current inventory may
//! be attributed. Everything else is kept, but as unattributed flows.

use std::collections::{HashMap, HashSet};

use crate::clash_api::Connection;

/// Outcome of mapping one snapshot's connection list onto inventory users.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Attribution {
    /// Total flows in the snapshot, including unattributed ones.
    pub total_flows: u32,
    /// Flows whose username is blank or not in the inventory.
    pub unattributed_flows: u32,
    /// Per known user flow counts, ordered by user id for stable output.
    pub per_user: Vec<(String, u32)>,
}

/// The set of inventory users known for this sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KnownUsers {
    /// The inventory lookup failed. Attribution cannot be verified: a username
    /// absent from `ids` might still be a real user, so nothing is asserted
    /// either way.
    Unverified,
    Verified(HashSet<String>),
}

impl KnownUsers {
    pub(crate) fn contains(&self, user: &str) -> Option<bool> {
        match self {
            Self::Unverified => None,
            Self::Verified(ids) => Some(ids.contains(user)),
        }
    }
}

/// A username usable for attribution: present and not blank padding.
pub(crate) fn normalized_user(connection: &Connection) -> Option<&str> {
    connection
        .metadata
        .user
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

pub(crate) fn attribute(connections: &[Connection], known: &KnownUsers) -> Attribution {
    let total_flows = u32::try_from(connections.len()).unwrap_or(u32::MAX);
    let mut counts: HashMap<&str, u32> = HashMap::new();
    let mut unattributed_flows = 0u32;
    for connection in connections {
        match normalized_user(connection) {
            Some(user) if known.contains(user) == Some(true) => {
                let entry = counts.entry(user).or_insert(0);
                *entry = entry.saturating_add(1);
            }
            _ => unattributed_flows = unattributed_flows.saturating_add(1),
        }
    }
    let mut per_user: Vec<(String, u32)> = counts
        .into_iter()
        .map(|(user, flows)| (user.to_owned(), flows))
        .collect();
    per_user.sort_by(|a, b| a.0.cmp(&b.0));
    Attribution {
        total_flows,
        unattributed_flows,
        per_user,
    }
}

/// Pairs of (user, source ip) for flows attributed to a known inventory user.
pub(crate) fn attributed_source_ips(
    connections: &[Connection],
    known: &KnownUsers,
) -> Vec<(String, String)> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut pairs = Vec::new();
    for connection in connections {
        let Some(user) = normalized_user(connection) else {
            continue;
        };
        if known.contains(user) != Some(true) {
            continue;
        }
        let ip = connection.metadata.source_ip.trim();
        if ip.is_empty() {
            continue;
        }
        if seen.insert((user.to_owned(), ip.to_owned())) {
            pairs.push((user.to_owned(), ip.to_owned()));
        }
    }
    pairs
}

/// Pairs of (user, destination label) for flows attributed to a known user.
pub(crate) fn attributed_destinations(
    connections: &[Connection],
    known: &KnownUsers,
) -> Vec<(String, String)> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut pairs = Vec::new();
    for connection in connections {
        let Some(user) = normalized_user(connection) else {
            continue;
        };
        if known.contains(user) != Some(true) {
            continue;
        }
        let Some(label) = destination_label(connection) else {
            continue;
        };
        if seen.insert((user.to_owned(), label.clone())) {
            pairs.push((user.to_owned(), label));
        }
    }
    pairs
}

fn destination_label(connection: &Connection) -> Option<String> {
    let meta = &connection.metadata;
    let host = meta.host.trim();
    if !host.is_empty() {
        return Some(join_host_port(host, meta.destination_port.trim()));
    }
    let ip = meta.destination_ip.trim();
    if ip.is_empty() {
        return None;
    }
    Some(join_host_port(ip, meta.destination_port.trim()))
}

fn join_host_port(host: &str, port: &str) -> String {
    if port.is_empty() {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::clash_api::ConnectionMeta;

    fn conn(user: Option<&str>, source_ip: &str) -> Connection {
        Connection {
            id: "id".into(),
            upload: 1,
            download: 1,
            start: "2026-12-04T10:00:00Z".into(),
            metadata: ConnectionMeta {
                network: "tcp".into(),
                destination_ip: "203.0.113.10".into(),
                destination_port: "443".into(),
                source_ip: source_ip.into(),
                source_port: "1000".into(),
                host: String::new(),
                user: user.map(str::to_owned),
            },
        }
    }

    fn verified(users: &[&str]) -> KnownUsers {
        KnownUsers::Verified(users.iter().map(|u| (*u).to_owned()).collect())
    }

    #[test]
    fn blank_and_whitespace_usernames_are_unattributed() {
        for blank in [Some(""), Some("   "), Some("\t\n"), None] {
            let attribution = attribute(&[conn(blank, "198.51.100.7")], &verified(&["alice"]));
            assert_eq!(attribution.total_flows, 1, "{blank:?}");
            assert_eq!(
                attribution.unattributed_flows, 1,
                "{blank:?} must not create a user"
            );
            assert!(attribution.per_user.is_empty(), "{blank:?}");
        }
    }

    #[test]
    fn names_absent_from_inventory_are_unattributed() {
        let attribution = attribute(
            &[
                conn(Some("alice"), "198.51.100.7"),
                conn(Some("deleted-user"), "198.51.100.8"),
            ],
            &verified(&["alice"]),
        );
        assert_eq!(attribution.total_flows, 2);
        assert_eq!(attribution.unattributed_flows, 1);
        assert_eq!(
            attribution.per_user,
            vec![("alice".to_string(), 1)],
            "an unknown name must not appear as a user"
        );
    }

    #[test]
    fn unverified_inventory_attributes_nothing_but_counts_flows() {
        let attribution = attribute(
            &[conn(Some("alice"), "198.51.100.7"), conn(None, "")],
            &KnownUsers::Unverified,
        );
        assert_eq!(attribution.total_flows, 2);
        assert_eq!(
            attribution.unattributed_flows, 2,
            "a failed lookup must not assert absence of a user"
        );
        assert!(attribution.per_user.is_empty());
        assert_ne!(attribution.unattributed_flows, 0);
    }

    #[test]
    fn known_users_are_counted_per_user_with_trimmed_names() {
        let attribution = attribute(
            &[
                conn(Some("alice"), "198.51.100.7"),
                conn(Some(" alice "), "198.51.100.7"),
                conn(Some("bob"), "198.51.100.9"),
            ],
            &verified(&["alice", "bob"]),
        );
        assert_eq!(attribution.total_flows, 3);
        assert_eq!(attribution.unattributed_flows, 0);
        assert_eq!(
            attribution.per_user,
            vec![("alice".to_string(), 2), ("bob".to_string(), 1)]
        );
    }

    #[test]
    fn explicit_empty_list_measures_zero_flows() {
        let attribution = attribute(&[], &verified(&["alice"]));
        assert_eq!(attribution, Attribution::default());
        assert_eq!(attribution.unattributed_flows, 0);
    }

    #[test]
    fn source_ips_and_destinations_only_follow_attributed_flows() {
        let connections = [
            conn(Some("alice"), "198.51.100.7"),
            conn(Some("alice"), "198.51.100.7"),
            conn(Some("ghost"), "198.51.100.8"),
            conn(Some(""), "198.51.100.9"),
        ];
        let known = verified(&["alice"]);
        assert_eq!(
            attributed_source_ips(&connections, &known),
            vec![("alice".to_string(), "198.51.100.7".to_string())],
            "shared-IP flows of other names must not leak into alice"
        );
        assert_eq!(
            attributed_destinations(&connections, &known),
            vec![("alice".to_string(), "203.0.113.10:443".to_string())]
        );
        assert!(attributed_source_ips(&connections, &KnownUsers::Unverified).is_empty());
    }
}
