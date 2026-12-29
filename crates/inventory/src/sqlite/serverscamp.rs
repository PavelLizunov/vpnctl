use std::{fmt, net::Ipv4Addr};

use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::{Sqlite, Transaction};
use vpnctl_core::{Server, ServerId, valid_clouding_id, valid_serverspace_id};

use super::servers::DEPLOY_INPUT_REVISION_SQL;
use super::{Result, SqliteInventory, SqliteInventoryError};

const AUTO_COOLDOWN_SECS: i64 = 3600;
const AUTO_WINDOW_SECS: i64 = 24 * 60 * 60;
const AUTO_START_LIMIT: i64 = 3;
const AUTO_ROUTE_ELIGIBLE: &str = "(jump_via IS NULL OR
    (hoster COLLATE NOCASE IN ('serverscamp', 'clouding', 'clouding.io',
     'serverspace', 'serverspace.io')
     AND client_detour_via IS NULL))";
const AUTO_POLICY_SELECT: &str = "SELECT p.server_id, p.data, p.last_started_at,
    (SELECT started_at + ?1 FROM serverscamp_auto_starts WHERE server_id = p.server_id
     ORDER BY started_at DESC LIMIT 1 OFFSET ?2 - 1) AS rate_limited_until
    FROM serverscamp_auto_policies p";

pub struct ServersCampAutoPolicy {
    pub server_id: ServerId,
    pub data: String,
    pub last_started_at: Option<i64>,
    pub rate_limited_until: Option<i64>,
}

pub struct ServersCampJob {
    pub server_id: ServerId,
    pub data: String,
    pub active: bool,
    pub held: bool,
}

pub struct ServersCampCutover<'a> {
    pub original: &'a Server,
    pub candidate_ipv4: Ipv4Addr,
    pub fingerprint: &'a str,
    pub deploy_revision: &'a str,
    pub provider_vps_id: &'a str,
    /// Leave false to preserve the original SSH gateway.
    pub clear_jump_via: bool,
    /// A pinned login through the candidate confirmed it can forward SSH.
    pub forwarding_verified: bool,
}

fn is_clouding(hoster: &str) -> bool {
    hoster.eq_ignore_ascii_case("clouding") || hoster.eq_ignore_ascii_case("clouding.io")
}

fn is_serverspace(hoster: &str) -> bool {
    hoster.eq_ignore_ascii_case("serverspace") || hoster.eq_ignore_ascii_case("serverspace.io")
}

fn valid_provider_vps_id(hoster: &str, id: &str) -> bool {
    if hoster.eq_ignore_ascii_case("serverscamp") {
        vpnctl_crypto::is_valid_uuid(id)
    } else if is_clouding(hoster) {
        valid_clouding_id(id)
    } else if is_serverspace(hoster) {
        valid_serverspace_id(id)
    } else {
        false
    }
}

impl fmt::Debug for ServersCampAutoPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServersCampAutoPolicy")
            .field("server_id", &self.server_id)
            .field("last_started_at", &self.last_started_at)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ServersCampJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServersCampJob")
            .field("active", &self.active)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ServersCampCutover<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServersCampCutover").finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    server_id: String,
    data: String,
    active: bool,
    held: bool,
}

impl From<Row> for ServersCampJob {
    fn from(row: Row) -> Self {
        Self {
            server_id: ServerId(row.server_id),
            data: row.data,
            active: row.active,
            held: row.held,
        }
    }
}

#[derive(sqlx::FromRow)]
struct AutoPolicyRow {
    server_id: String,
    data: String,
    last_started_at: Option<i64>,
    rate_limited_until: Option<i64>,
}

impl From<AutoPolicyRow> for ServersCampAutoPolicy {
    fn from(row: AutoPolicyRow) -> Self {
        Self {
            server_id: ServerId(row.server_id),
            data: row.data,
            last_started_at: row.last_started_at,
            rate_limited_until: row.rate_limited_until,
        }
    }
}

fn policy_audit(data: Option<&str>) -> serde_json::Value {
    let policy = data.and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    if policy.is_some_and(|p| p["allow_background_traffic"] == true) {
        serde_json::json!({"enabled": true, "traffic_limit_bytes": 262_144})
    } else {
        serde_json::json!({"enabled": data.is_some()})
    }
}

async fn audit(
    tx: &mut Transaction<'_, Sqlite>,
    id: &ServerId,
    action: &str,
    payload: serde_json::Value,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO audit_log (actor, action, target, payload) VALUES ('admin', ?1, ?2, ?3)",
    )
    .bind(action)
    .bind(&id.0)
    .bind(payload.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn upsert_job(tx: &mut Transaction<'_, Sqlite>, job: &ServersCampJob) -> Result<()> {
    if job.active || job.held {
        super::servers::maintenance::require_active(tx, &job.server_id).await?;
    }
    sqlx::query(
        "INSERT INTO serverscamp_replacements (server_id, data, active, held)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(server_id) DO UPDATE SET data = excluded.data,
             active = excluded.active, held = excluded.held",
    )
    .bind(&job.server_id.0)
    .bind(&job.data)
    .bind(job.active)
    .bind(job.held)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        &job.server_id,
        "server.replacement.state",
        serde_json::json!({"active": job.active, "delivery_held": job.held}),
    )
    .await
}

impl SqliteInventory {
    pub async fn serverscamp_auto_policy(
        &self,
        id: &ServerId,
    ) -> Result<Option<ServersCampAutoPolicy>> {
        let sql = format!("{AUTO_POLICY_SELECT} WHERE p.server_id = ?3 AND p.data IS NOT NULL");
        Ok(sqlx::query_as::<_, AutoPolicyRow>(&sql)
            .bind(AUTO_WINDOW_SECS)
            .bind(AUTO_START_LIMIT)
            .bind(&id.0)
            .fetch_optional(&self.pool)
            .await?
            .map(Into::into))
    }

    pub async fn serverscamp_auto_policies(&self) -> Result<Vec<ServersCampAutoPolicy>> {
        let sql = format!("{AUTO_POLICY_SELECT} WHERE p.data IS NOT NULL ORDER BY p.server_id");
        Ok(sqlx::query_as::<_, AutoPolicyRow>(&sql)
            .bind(AUTO_WINDOW_SECS)
            .bind(AUTO_START_LIMIT)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    pub async fn set_serverscamp_auto_policy(
        &self,
        id: &ServerId,
        data: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = if let Some(data) = data {
            super::servers::maintenance::require_active(&mut tx, id).await?;
            let sql = format!(
                "SELECT EXISTS (SELECT 1 FROM servers WHERE id = ?1 AND {AUTO_ROUTE_ELIGIBLE})"
            );
            let eligible: bool = sqlx::query_scalar(&sql)
                .bind(&id.0)
                .fetch_one(&mut *tx)
                .await?;
            if !eligible {
                return Err(SqliteInventoryError::Invalid(
                    "Automatic replacement requires direct SSH access. ServersCamp, Clouding and Serverspace can use an SSH gateway with a direct client route.".into(),
                ));
            }
            sqlx::query(
                "INSERT INTO serverscamp_auto_policies (server_id, data)
                 VALUES (?1, ?2)
                 ON CONFLICT(server_id) DO UPDATE SET data = excluded.data
                 WHERE serverscamp_auto_policies.data IS NOT excluded.data",
            )
            .bind(&id.0)
            .bind(data)
            .execute(&mut *tx)
            .await?
        } else {
            sqlx::query(
                "UPDATE serverscamp_auto_policies SET data = NULL
                 WHERE server_id = ?1 AND data IS NOT NULL",
            )
            .bind(&id.0)
            .execute(&mut *tx)
            .await?
        };
        if changed.rows_affected() != 0 {
            audit(
                &mut tx,
                id,
                "server.replacement.auto_policy",
                policy_audit(data),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Change a still-enabled policy only if it is unchanged and has no active job.
    pub async fn update_serverscamp_auto_policy(
        &self,
        id: &ServerId,
        expected: &str,
        data: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let sql = format!(
            "UPDATE serverscamp_auto_policies SET data = ?3
             WHERE server_id = ?1 AND data = ?2 AND data <> ?3
               AND EXISTS (SELECT 1 FROM servers WHERE id = ?1 AND {AUTO_ROUTE_ELIGIBLE})
               AND NOT EXISTS (SELECT 1 FROM serverscamp_replacements
                               WHERE server_id = ?1 AND active = 1)"
        );
        let changed = sqlx::query(&sql)
            .bind(&id.0)
            .bind(expected)
            .bind(data)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            != 0;
        if changed {
            audit(
                &mut tx,
                id,
                "server.replacement.auto_policy",
                policy_audit(Some(data)),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// Queue an eligible automatic replacement and return its warning ID.
    /// The cooldown clock uses Unix seconds.
    pub async fn enqueue_serverscamp_auto_job(
        &self,
        job: &ServersCampJob,
        policy_data: &str,
        now: i64,
        summary: &str,
        payload: &str,
    ) -> Result<Option<i64>> {
        if !job.active || job.held {
            return Ok(None);
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let sql = format!(
            "{AUTO_POLICY_SELECT} WHERE p.server_id = ?3 AND p.data = ?4
             AND EXISTS (SELECT 1 FROM servers WHERE id = ?3 AND {AUTO_ROUTE_ELIGIBLE})
             AND NOT EXISTS (SELECT 1 FROM serverscamp_replacements WHERE active = 1)"
        );
        let policy = sqlx::query_as::<_, AutoPolicyRow>(&sql)
            .bind(AUTO_WINDOW_SECS)
            .bind(AUTO_START_LIMIT)
            .bind(&job.server_id.0)
            .bind(policy_data)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(policy) = policy else {
            return Ok(None);
        };
        if policy
            .last_started_at
            .is_some_and(|last| now.saturating_sub(last) < AUTO_COOLDOWN_SECS)
            || policy.rate_limited_until.is_some_and(|until| now < until)
        {
            return Ok(None);
        }

        upsert_job(&mut tx, job).await?;
        sqlx::query(
            "UPDATE serverscamp_auto_policies SET last_started_at = ?1 WHERE server_id = ?2",
        )
        .bind(now)
        .bind(&job.server_id.0)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM serverscamp_auto_starts WHERE server_id = ?1 AND started_at <= ?2",
        )
        .bind(&job.server_id.0)
        .bind(now.saturating_sub(AUTO_WINDOW_SECS))
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO serverscamp_auto_starts (server_id, started_at) VALUES (?1, ?2)")
            .bind(&job.server_id.0)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE admin_alerts SET acked_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE server_id = ?1 AND acked_at IS NULL
               AND kind IN ('server.serverscamp.auto_rate_limited', 'server.serverscamp.auto_paused')",
        )
        .bind(&job.server_id.0)
        .execute(&mut *tx)
        .await?;
        let alert = sqlx::query(
            "INSERT INTO admin_alerts (kind, server_id, severity, summary, payload_json)
             VALUES ('server.serverscamp.auto_started', ?1, 'warning', ?2, ?3)",
        )
        .bind(&job.server_id.0)
        .bind(summary)
        .bind(payload)
        .execute(&mut *tx)
        .await?;
        let alert_id = alert.last_insert_rowid();
        tx.commit().await?;
        Ok(Some(alert_id))
    }

    /// Report whether the inclusive window contains activity, or `None` without samples.
    pub async fn serverscamp_recent_traffic(
        &self,
        id: &ServerId,
        since: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<Option<bool>> {
        // Use the timestamp index to select whole seconds, then compare precise bounds.
        let samples = sqlx::query_as::<_, (DateTime<Utc>, bool)>(
            "SELECT ts, upload_bytes > 0 OR download_bytes > 0 OR active_connections > 0
             FROM vpn_connection_stats WHERE server_id = ?1 AND ts BETWEEN ?2 AND ?3",
        )
        .bind(&id.0)
        .bind(since.format("%Y-%m-%dT%H:%M:%S").to_string())
        .bind(now.to_rfc3339_opts(SecondsFormat::Secs, true))
        .fetch_all(&self.pool)
        .await?;
        Ok(samples
            .into_iter()
            .filter(|(ts, _)| *ts >= since && *ts <= now)
            .map(|(_, active)| active)
            .reduce(|recent, active| recent || active))
    }

    /// Sum background traffic in [now-6min, now] when flow samples cover the window.
    pub async fn serverscamp_background_traffic(
        &self,
        id: &ServerId,
        now: DateTime<Utc>,
    ) -> Result<Option<(u64, bool)>> {
        let Some(since) = now.checked_sub_signed(chrono::Duration::minutes(6)) else {
            return Ok(None);
        };
        let max_gap = chrono::Duration::seconds(90);
        let oldest_baseline = now.timestamp().saturating_sub(max_gap.num_seconds());
        let mut tx = self.pool.begin_with("BEGIN DEFERRED").await?;
        let baseline = sqlx::query_as::<_, (i64, i64)>(
            "SELECT upload_pending, download_pending
             FROM vpn_server_counter_baselines
             WHERE server_id = ?1 AND observed_at BETWEEN ?2 AND ?3
               AND upload_total >= 0 AND download_total >= 0
               AND uptime_seconds >= 0 AND upload_ahead >= 0 AND download_ahead >= 0
               AND upload_pending >= 0 AND download_pending >= 0",
        )
        .bind(&id.0)
        .bind(oldest_baseline)
        .bind(now.timestamp())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((up, down)) = baseline else {
            return Ok(None);
        };
        let (Ok(upload_pending), Ok(download_pending)) = (u64::try_from(up), u64::try_from(down))
        else {
            return Ok(None);
        };
        let rows = sqlx::query_as::<_, (DateTime<Utc>, bool, i64, i64, i64)>(
            "SELECT ts, user_id IS NULL, upload_bytes, download_bytes, active_connections
             FROM vpn_connection_stats
             WHERE server_id = ?1 AND ts BETWEEN ?2 AND ?3",
        )
        .bind(&id.0)
        .bind(since.format("%Y-%m-%dT%H:%M:%S").to_string())
        .bind(now.to_rfc3339_opts(SecondsFormat::Secs, true))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut total = upload_pending.saturating_add(download_pending);
        let mut active = false;
        let mut coverage = Vec::new();
        for (ts, server_wide, upload_bytes, download_bytes, active_connections) in rows {
            if ts < since || ts > now {
                continue;
            }
            let Ok(upload) = u64::try_from(upload_bytes) else {
                return Ok(None);
            };
            let Ok(download) = u64::try_from(download_bytes) else {
                return Ok(None);
            };
            if active_connections < 0 {
                return Ok(None);
            }
            total = total.saturating_add(upload).saturating_add(download);
            active |= active_connections > 0;
            // Clash emits this row even when no connections are open.
            if server_wide && upload == 0 && download == 0 {
                coverage.push(ts);
            }
        }
        if coverage.is_empty() {
            return Ok(None);
        }
        coverage.sort_unstable();
        let mut previous = since;
        for ts in coverage {
            if ts.signed_duration_since(previous) > max_gap {
                return Ok(None);
            }
            previous = ts;
        }
        if now.signed_duration_since(previous) > max_gap {
            return Ok(None);
        }
        Ok(Some((total, active)))
    }

    pub async fn serverscamp_provider_vps_id(&self, id: &ServerId) -> Result<Option<String>> {
        Ok(sqlx::query_scalar::<_, Option<String>>(
            "SELECT provider_vps_id FROM serverscamp_replacements WHERE server_id = ?1",
        )
        .bind(&id.0)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    pub async fn serverscamp_job(&self, id: &ServerId) -> Result<Option<ServersCampJob>> {
        Ok(sqlx::query_as::<_, Row>(
            "SELECT server_id, data, active, held FROM serverscamp_replacements WHERE server_id = ?1",
        ).bind(&id.0).fetch_optional(&self.pool).await?.map(Into::into))
    }

    pub async fn active_serverscamp_job(&self) -> Result<Option<ServersCampJob>> {
        Ok(sqlx::query_as::<_, Row>(
            "SELECT server_id, data, active, held FROM serverscamp_replacements WHERE active = 1",
        )
        .fetch_optional(&self.pool)
        .await?
        .map(Into::into))
    }

    pub async fn save_serverscamp_job(
        &self,
        job: &ServersCampJob,
        prior: Option<&str>,
    ) -> Result<bool> {
        if !job.active && job.held {
            return Err(SqliteInventoryError::Invalid(
                "An inactive replacement cannot hold delivery.".into(),
            ));
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current = sqlx::query_as::<_, Row>(
            "SELECT server_id, data, active, held FROM serverscamp_replacements WHERE server_id = ?1",
        )
        .bind(&job.server_id.0)
        .fetch_optional(&mut *tx)
        .await?;
        if current.as_ref().map(|row| row.data.as_str()) != prior {
            return Ok(false);
        }
        if job.active && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM serverscamp_replacements WHERE active = 1 AND server_id != ?1)",
        ).bind(&job.server_id.0).fetch_one(&mut *tx).await? {
            return Ok(false);
        }
        if current.as_ref().is_some_and(|row| {
            row.data == job.data && row.held == job.held && row.active == job.active
        }) {
            return Ok(true);
        }
        upsert_job(&mut tx, job).await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn commit_serverscamp_cutover(
        &self,
        job: &ServersCampJob,
        prior: &str,
        change: ServersCampCutover<'_>,
    ) -> Result<bool> {
        let original = change.original;
        let address = change.candidate_ipv4.to_string();
        if job.server_id != original.id
            || job.held
            || address == original.address
            || !vpnctl_host_fingerprint::validate_shape(change.fingerprint)
            || !valid_provider_vps_id(&original.hoster, change.provider_vps_id)
            || (is_serverspace(&original.hoster)
                && original.jump_via.is_some()
                && !change.clear_jump_via)
            || (change.clear_jump_via && original.jump_via.is_none())
        {
            return Ok(false);
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let ready: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM serverscamp_replacements
             WHERE server_id = ?1 AND data = ?2 AND active = 1)",
        )
        .bind(&job.server_id.0)
        .bind(prior)
        .fetch_one(&mut *tx)
        .await?;
        if !ready {
            return Ok(false);
        }
        let revision: String = sqlx::query_scalar(DEPLOY_INPUT_REVISION_SQL)
            .bind(&job.server_id.0)
            .fetch_one(&mut *tx)
            .await?;
        if revision != change.deploy_revision {
            return Ok(false);
        }
        let changed = sqlx::query(
            "UPDATE servers SET address = ?1, trusted_host_fingerprint = ?2, suppressed_at = NULL,
                    jump_via = CASE WHEN ?10 THEN NULL ELSE jump_via END,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%S', 'now')
             WHERE id = ?3 AND address = ?4 AND ssh_user = ?5 AND ssh_port = ?6
               AND trusted_host_fingerprint IS ?7 AND hoster = ?8 AND jump_via IS ?9
               AND role = 'vpn-exit' AND client_detour_via IS NULL
               AND NOT EXISTS (SELECT 1 FROM servers AS other WHERE other.id != ?3
                   AND (other.address = ?1 OR other.client_detour_via = ?3
                        OR (other.jump_via = ?3 AND NOT ?11)))
               AND NOT EXISTS (SELECT 1 FROM server_resolved_addresses AS other
                   WHERE other.address = ?1 AND other.server_id != ?3)",
        )
        .bind(&address)
        .bind(change.fingerprint)
        .bind(&original.id.0)
        .bind(&original.address)
        .bind(&original.ssh_user)
        .bind(original.ssh_port)
        .bind(original.trusted_host_fingerprint.as_deref())
        .bind(&original.hoster)
        .bind(original.jump_via.as_ref().map(|id| id.0.as_str()))
        .bind(change.clear_jump_via)
        .bind(change.forwarding_verified && (original.jump_via.is_none() || change.clear_jump_via))
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            return Ok(false);
        }
        for statement in [
            "DELETE FROM server_resolved_addresses WHERE server_id = ?1",
            "DELETE FROM ssh_access_checks WHERE server_id = ?1",
        ] {
            sqlx::query(statement)
                .bind(&original.id.0)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO server_resolved_addresses (server_id, address) VALUES (?1, ?2)")
            .bind(&original.id.0)
            .bind(&address)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE serverscamp_replacements SET data = ?1, held = 0, provider_vps_id = ?2,
                            active = ?3 WHERE server_id = ?4",
        )
        .bind(&job.data)
        .bind(change.provider_vps_id)
        .bind(job.active)
        .bind(&original.id.0)
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            &original.id,
            "server.replacement.cutover",
            serde_json::json!({"previous": original.address, "address": address}),
        )
        .await?;
        audit(
            &mut tx,
            &original.id,
            "server.deploy",
            serde_json::json!({"via": "serverscamp-replacement", "inputs_changed": false}),
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}
