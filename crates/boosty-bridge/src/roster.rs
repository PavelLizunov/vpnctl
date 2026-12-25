use std::collections::{BTreeMap, HashSet};

use boosty_api::{api_client::ApiClient, model::Subscriber};

use crate::types::BridgeError;

use crate::types::{SubscriberSnapshot, SyncReport};

const TOMBSTONE_RETENTION_SECS: i64 = 90 * 86_400;

pub(crate) async fn fetch_complete_roster(
    client: &ApiClient,
    blog: &str,
) -> Result<Vec<Subscriber>, BridgeError> {
    let mut subscribers = Vec::new();
    let mut ids = HashSet::new();
    let mut expected_total = None;
    loop {
        let offset = subscribers.len() as u64;
        let page = client
            .get_subscribers(blog, Some(100), Some(offset), Some("on_time"), Some("gt"))
            .await?;
        let total = *expected_total.get_or_insert(page.total);
        // Boosty reports the next position; older responses use the page start.
        let next_offset = offset.saturating_add(page.data.len() as u64);
        if ![offset, next_offset].contains(&page.offset)
            || page.total != total
            || (page.data.is_empty() && offset < total)
            || next_offset > total
            || page
                .data
                .iter()
                .any(|subscriber| !ids.insert(subscriber.id))
        {
            return Err(BridgeError::Config(
                "Boosty returned an incomplete or inconsistent subscriber roster; retry synchronization"
                    .into(),
            ));
        }
        subscribers.extend(page.data);
        if subscribers.len() as u64 == total {
            return Ok(subscribers);
        }
    }
}

pub(crate) type AuditEvent = (String, Option<String>, serde_json::Value);

pub(crate) fn subscriber_events(
    previous: Option<&SyncReport>,
    report: &mut SyncReport,
) -> Vec<AuditEvent> {
    let Some(previous) = previous.filter(|r| r.observed_at > 0) else {
        report.subscribers.sort_by_key(|s| s.subscriber_id);
        return vec![(
            "boosty.baseline".into(),
            None,
            serde_json::json!({
                "kind": "baseline",
                "count": report.subscribers.len(),
                "observed_at": report.observed_at,
            }),
        )];
    };

    let mut old: BTreeMap<i64, SubscriberSnapshot> = previous
        .subscribers
        .iter()
        .filter(|s| {
            s.present
                || s.missing_since.is_none_or(|ts| {
                    ts >= report.observed_at.saturating_sub(TOMBSTONE_RETENTION_SECS)
                })
        })
        .cloned()
        .map(|s| (s.subscriber_id, s))
        .collect();
    let mut merged = Vec::with_capacity(report.subscribers.len() + old.len());
    let mut events = Vec::new();

    for current in report.subscribers.drain(..) {
        let target = Some(current.subscriber_id.to_string());
        match old.remove(&current.subscriber_id) {
            None => events.push(snapshot_event("joined", &current, target)),
            Some(previous) if !previous.present => {
                events.push(snapshot_event("reappeared", &current, target.clone()));
                if let Some(changes) = snapshot_changes(&previous, &current) {
                    events.push(changed_event(
                        &current,
                        report.observed_at,
                        &changes,
                        target,
                    ));
                }
            }
            Some(previous) => {
                if let Some(changes) = snapshot_changes(&previous, &current) {
                    events.push(changed_event(
                        &current,
                        report.observed_at,
                        &changes,
                        target,
                    ));
                }
            }
        }
        merged.push(current);
    }

    for (_, mut missing) in old {
        if missing.present {
            missing.present = false;
            missing.missing_since = Some(report.observed_at);
            events.push(snapshot_event(
                "missing",
                &missing,
                Some(missing.subscriber_id.to_string()),
            ));
        }
        merged.push(missing);
    }
    merged.sort_by_key(|s| s.subscriber_id);
    report.subscribers = merged;
    events
}

fn changed_event(
    snapshot: &SubscriberSnapshot,
    observed_at: i64,
    changes: &serde_json::Map<String, serde_json::Value>,
    target: Option<String>,
) -> AuditEvent {
    (
        "boosty.subscriber.changed".into(),
        target,
        serde_json::json!({
            "kind": "changed",
            "name": snapshot.name,
            "observed_at": observed_at,
            "changes": changes,
        }),
    )
}

fn snapshot_event(kind: &str, snapshot: &SubscriberSnapshot, target: Option<String>) -> AuditEvent {
    (
        format!("boosty.subscriber.{kind}"),
        target,
        serde_json::json!({
            "kind": kind,
            "name": snapshot.name,
            "status": snapshot.status,
            "level": snapshot.level_name,
            "payments": snapshot.payments,
            "off_time": snapshot.off_time,
            "missing_since": snapshot.missing_since,
        }),
    )
}

fn snapshot_changes(
    old: &SubscriberSnapshot,
    new: &SubscriberSnapshot,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let old = serde_json::to_value(old).ok()?.as_object()?.clone();
    let new = serde_json::to_value(new).ok()?.as_object()?.clone();
    let mut changes = serde_json::Map::new();
    for (key, new_value) in new {
        if matches!(key.as_str(), "subscriber_id" | "present" | "missing_since") {
            continue;
        }
        let old_value = old.get(&key).cloned().unwrap_or(serde_json::Value::Null);
        if old_value != new_value {
            changes.insert(
                key,
                serde_json::json!({ "old": old_value, "new": new_value }),
            );
        }
    }
    (!changes.is_empty()).then_some(changes)
}

pub(crate) fn is_vpn_eligible(s: &boosty_api::model::Subscriber) -> bool {
    s.is_active() && s.level.price > 0.0
}
