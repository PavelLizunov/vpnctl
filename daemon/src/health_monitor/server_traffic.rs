use crate::server_traffic::ServerTraffic;
use vpnctl_core::Server;
use vpnctl_inventory::{SqliteInventory, SqliteInventoryError};

pub(super) async fn check_server_traffic_limits(
    inv: &SqliteInventory,
    servers: &[Server],
    now: i64,
) -> Result<(), SqliteInventoryError> {
    for server in servers {
        let traffic = ServerTraffic::load(inv, &server.id, now).await?;
        for (kind, severity, threshold) in [
            (
                "server.traffic_limit",
                "warning",
                traffic.limit.as_ref().map_or(80, |l| l.warning_pct),
            ),
            ("server.traffic_exhausted", "critical", 100),
        ] {
            let Some(limit) = &traffic.limit else {
                inv.ack_open_alerts(kind, Some(&server.id)).await?;
                continue;
            };
            let Some(pct) = traffic.percent() else {
                continue;
            };
            if pct < u64::from(threshold) {
                // A partial/stale lower bound cannot prove the quota is safe.
                if traffic.complete() {
                    inv.ack_open_alerts(kind, Some(&server.id)).await?;
                }
                continue;
            }
            let used = traffic.used_bytes().unwrap_or(0);
            let summary = format!(
                "Hoster traffic: observed {pct}% of monthly limit ({used} / {} bytes, {}); check Activity → Hoster traffic",
                limit.limit_bytes, limit.direction
            );
            let payload = serde_json::json!({
                "used_bytes": used, "limit_bytes": limit.limit_bytes, "direction": limit.direction,
                "pct": pct, "period_start": traffic.period_start, "period_end": traffic.period_end,
                "complete": traffic.complete(), "fresh": traffic.fresh,
            });
            let serialized = serde_json::to_string(&payload)?;
            if let Some(id) = inv
                .insert_alert_if_no_unacked(
                    kind,
                    Some(&server.id),
                    severity,
                    &summary,
                    Some(&serialized),
                )
                .await?
            {
                crate::node_probe_poller::audit_alert_fire(inv, &server.id, id, kind, &summary)
                    .await;

                crate::node_probe_poller::push_alert(
                    inv,
                    kind,
                    severity,
                    crate::node_probe_poller::AlertSubject::Server(&server.id),
                    &payload,
                    Some(id),
                )
                .await;
            }
        }
    }
    Ok(())
}
