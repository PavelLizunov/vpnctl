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
