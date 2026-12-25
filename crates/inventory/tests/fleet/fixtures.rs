#![allow(clippy::unwrap_used)]

use vpnctl_inventory::SqliteInventory;

pub(super) async fn audit_count(inv: &SqliteInventory, action: &str) -> usize {
    inv.recent_audit(1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.action == action)
        .count()
}
