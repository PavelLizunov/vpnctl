use std::collections::HashMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sqlx::Row;
use vpnctl_core::ServerId;

use crate::sqlite::base::SqliteInventory;
use crate::sqlite::models::{FleetVpnActivity, FleetVpnNode, Result, SqliteInventoryError};

impl SqliteInventory {
    pub async fn fleet_vpn_activity(&self, now: DateTime<Utc>) -> Result<FleetVpnActivity> {
        let since_24h = now.checked_sub_signed(Duration::hours(24)).ok_or_else(|| {
            SqliteInventoryError::Invalid("fleet window start out of range".into())
        })?;
        let since_15m = now
            .checked_sub_signed(Duration::minutes(15))
            .ok_or_else(|| {
                SqliteInventoryError::Invalid("fleet window start out of range".into())
            })?;
        let now_text = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        let since_24h_text = since_24h.to_rfc3339_opts(SecondsFormat::Millis, true);
        let since_15m_text = since_15m.to_rfc3339_opts(SecondsFormat::Millis, true);

        let rows = sqlx::query(
            "WITH fleet_servers AS (
                SELECT id, client_detour_via, strftime('%Y-%m-%dT%H:%M:%fZ', updated_at) AS changed
                FROM servers WHERE role = 'vpn-exit'
                  AND NOT EXISTS (SELECT 1 FROM server_secrets m
                                  WHERE m.server_id = servers.id AND m.key = 'ops.maintenance_paused')
             ),
             window_rows AS (
                SELECT s.server_id AS server_id,
                       s.ts AS ts,
                       s.user_id AS user_id,
                       s.upload_bytes AS upload_bytes,
                       s.download_bytes AS download_bytes,
                       (s.user_id IS NULL OR (
                           s.user_id NOT LIKE 'assurance-%'
                           AND s.user_id <> 'vpnctl-probe'
                       )) AS attributable
                FROM vpn_connection_stats s
                JOIN fleet_servers fs ON fs.id = s.server_id
                WHERE s.ts > ?1 AND s.ts <= ?2
             ),
             account_totals AS (
                SELECT server_id, user_id
                FROM window_rows
                WHERE ts > ?3
                  AND attributable = 1
                  AND user_id IS NOT NULL
                  AND trim(user_id) <> ''
                GROUP BY server_id, user_id
                HAVING SUM(upload_bytes + download_bytes) > 0
             ),
             node_accounts AS (
                SELECT server_id, COUNT(*) AS accounts_15m
                FROM account_totals
                GROUP BY server_id
             ),
             fleet_accounts AS (
                SELECT COUNT(DISTINCT user_id) AS accounts_15m
                FROM account_totals
             ),
             node_metrics AS (
                SELECT server_id,
                       COALESCE(SUM(CASE WHEN ts > ?3 AND attributable = 1
                                         THEN upload_bytes + download_bytes ELSE 0 END), 0)
                           AS bytes_15m,
                       COALESCE(SUM(CASE WHEN attributable = 1
                                         THEN upload_bytes + download_bytes ELSE 0 END), 0)
                           AS bytes_24h,
                       MAX(CASE WHEN attributable = 1 THEN ts END) AS last_sample
                FROM window_rows
                GROUP BY server_id
             )
             SELECT fs.id AS server_id, fs.client_detour_via, fs.changed,
                    COALESCE(na.accounts_15m, 0) AS accounts_15m,
                    COALESCE(nm.bytes_15m, 0) AS bytes_15m,
                    COALESCE(nm.bytes_24h, 0) AS bytes_24h,
                    nm.last_sample AS last_sample,
                    fa.accounts_15m AS fleet_accounts_15m
             FROM fleet_servers fs
             LEFT JOIN node_accounts na ON na.server_id = fs.id
             LEFT JOIN node_metrics nm ON nm.server_id = fs.id
             CROSS JOIN fleet_accounts fa",
        )
        .bind(&since_24h_text)
        .bind(&now_text)
        .bind(&since_15m_text)
        .fetch_all(&self.pool)
        .await?;

        let mut nodes = HashMap::with_capacity(rows.len());
        let mut accounts_15m = 0u64;
        for row in rows {
            let server_id: String = row.try_get("server_id")?;
            let node_accounts: i64 = row.try_get("accounts_15m")?;
            let bytes_15m: i64 = row.try_get("bytes_15m")?;
            let bytes_24h: i64 = row.try_get("bytes_24h")?;
            let last_sample = row.try_get("last_sample")?;
            let fleet_accounts: i64 = row.try_get("fleet_accounts_15m")?;
            accounts_15m = u64::try_from(fleet_accounts).unwrap_or(0);
            nodes.insert(
                ServerId(server_id),
                FleetVpnNode {
                    changed: row.try_get("changed")?,
                    via: row
                        .try_get::<Option<String>, _>("client_detour_via")?
                        .map(ServerId),
                    accounts_15m: u64::try_from(node_accounts).unwrap_or(0),
                    bytes_15m: u64::try_from(bytes_15m).unwrap_or(0),
                    bytes_24h: u64::try_from(bytes_24h).unwrap_or(0),
                    last_sample,
                },
            );
        }
        Ok(FleetVpnActivity {
            nodes,
            accounts_15m,
        })
    }
}
