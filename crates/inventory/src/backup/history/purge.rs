use std::path::Path;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use sqlx::SqliteConnection;

use super::{
    CheckStatus, HistoryRetention, checked_file, copy_identity, require_one, verify_snapshot,
};
use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct Permit {
    inventory_id: Vec<u8>,
    revision: i64,
    backup_id: i64,
    checked_at: DateTime<Utc>,
}

// Both consent and the scheduler's current success must be durable. A
// previous success, a manual snapshot or even a pinned WARN is insufficient.
async fn permit(db: &mut SqliteConnection, path: &Path, hour: i64) -> Result<Option<Permit>> {
    Ok(sqlx::query_as(
        "SELECT h.inventory_id, h.revision, b.id AS backup_id, b.ts AS checked_at
           FROM history_retention h
           JOIN audit_log consent ON consent.id = h.revision
           JOIN audit_log drill ON drill.id = json_extract(consent.payload, '$.check_id')
           JOIN audit_log b ON b.id = (SELECT MAX(id) FROM audit_log WHERE action = 'backup.snapshot')
          WHERE h.id = 1 AND h.enabled = 1
            AND (h.last_batch_hour IS NULL OR h.last_batch_hour < ?1)
            AND consent.actor = 'admin' AND consent.action = 'backup.history_retention.set'
            AND json_extract(consent.payload, '$.enabled') = 1
            AND drill.id < consent.id AND drill.actor = 'admin' AND drill.action = 'backup.self_test'
            AND json_extract(drill.payload, '$.overall') = 'ok'
            AND b.id > h.revision AND b.id > h.last_backup_id
            AND julianday(b.ts) BETWEEN julianday('now', '-15 minutes') AND julianday('now')
            AND json_extract(b.payload, '$.trigger') = 'scheduler'
            AND json_extract(b.payload, '$.snapshot_path') = ?2
            AND json_extract(b.payload, '$.verification') = 'ok'
            AND json_extract(b.payload, '$.snapshot_err') IS NULL
            AND json_extract(b.payload, '$.verify_err') IS NULL
            AND json_extract(b.payload, '$.prune_err') IS NULL",
    ).bind(hour).bind(path.to_str()).fetch_optional(db).await?)
}

impl SqliteInventory {
    /// Run one bounded batch after the hourly verified snapshot has been
    /// pinned. The caller cannot override the age, force a slot or opt in.
    pub async fn purge_verified_history(&self, snapshot: &Path) -> Result<u64> {
        let now = Utc::now();
        let hour = now.timestamp().div_euclid(3600);
        let candidate = {
            let mut db = self.pool().acquire().await?;
            permit(&mut db, snapshot, hour).await?
        };
        let Some(candidate) = candidate else {
            return Ok(0);
        };
        let Some(stamp) = checked_file(snapshot, candidate.checked_at, true) else {
            return Err(SqliteInventoryError::Invalid(
                "missing or changed verified snapshot".into(),
            ));
        };
        let policy = HistoryRetention {
            enabled: true,
            revision: candidate.revision,
            confirmation: None,
        };
        // Validate the pinned bytes outside the writer lock too. An audit
        // and a matching inventory id alone cannot prove the copy is intact.
        if copy_identity(snapshot, policy).await?.as_ref() != Some(&candidate.inventory_id)
            || verify_snapshot(snapshot).await?.overall != CheckStatus::Ok
        {
            return Err(SqliteInventoryError::Invalid(
                "verified snapshot generation mismatch".into(),
            ));
        }

        let mut tx = self.pool().begin_with("BEGIN IMMEDIATE").await?;
        // Serialize with disable, a new backup, another purge and webhook
        // mutations. No file copying or SQLite integrity scan under this lock.
        if permit(&mut tx, snapshot, hour).await?.as_ref() != Some(&candidate)
            || checked_file(snapshot, candidate.checked_at, true) != Some(stamp)
        {
            return Ok(0);
        }
        let removed = purge_rows(&mut tx, now, candidate.revision).await?;
        if removed != 0 {
            let changed = sqlx::query(
                "UPDATE history_retention SET last_batch_hour = ?1, last_backup_id = ?2 WHERE id = 1",
            ).bind(hour).bind(candidate.backup_id).execute(&mut *tx).await?;
            require_one(changed.rows_affected())?;
        }
        tx.commit().await?;
        Ok(removed)
    }
}

pub(super) async fn purge_rows(
    db: &mut SqliteConnection,
    now: DateTime<Utc>,
    revision: i64,
) -> Result<u64> {
    let cutoff = (now - Duration::days(90)).to_rfc3339_opts(SecondsFormat::Millis, true);
    // Keep the state used by deploy/quality, retired kernels and optimistic
    // concurrency checks. The coarse bound uses idx_audit_ts; julianday
    // compares instants (including offsets) at the exact 90-day boundary.
    let audit = sqlx::query(
        "DELETE FROM audit_log WHERE id IN (
             SELECT id FROM audit_log
              WHERE ts < date(?1, '+2 days') AND julianday(ts) < julianday(?1)
                AND ts GLOB '????-??-??[T ]??:??:??*' AND id <> ?2
                AND id IS NOT (SELECT json_extract(payload, '$.check_id') FROM audit_log WHERE id = ?2)
                AND (action NOT GLOB 'suflyor.p100.request.*' OR NOT EXISTS (
                    SELECT 1 FROM suflyor_p100_requests r
                    WHERE r.history_retired = 0 AND r.id = CASE WHEN audit_log.action = 'suflyor.p100.request.create'
                        THEN json_extract(audit_log.payload, '$.request_id') ELSE audit_log.target END))
                AND (action NOT IN (
                    'server.deploy', 'server.deploy.failed', 'server.deploy.skipped', 'server.deploy.stale',
                    'server.kernel.disable', 'server.kernel.enable',
                    'server.maintenance.pause', 'server.maintenance.resume',
                    'server.protocol.enable', 'server.protocol.disable',
                    'server.reserved_ports.set', 'server.udp_pair.set', 'server.reality.set',
                    'server.naive.set', 'server.vlessws.set', 'server.vlessgrpc.set',
                    'server.secret.set', 'server.user_bandwidth.set',
                    'server.vpn_check', 'server.security_apply',
                    'user.grant', 'user.revoke', 'user.add', 'user.set_vpn_router_device_id',
                    'user.disable', 'user.enable', 'user.uuid.rotate', 'user.wireguard.regen',
                    'user.mint_tuic_password', 'boosty.disable', 'boosty.enable')
                  OR (
                    EXISTS (SELECT 1 FROM audit_log newer
                      WHERE newer.target IS audit_log.target AND newer.action = audit_log.action
                        AND newer.id > audit_log.id
                        AND CASE
                            WHEN audit_log.action IN ('user.grant', 'user.revoke')
                            THEN json_extract(newer.payload, '$.server') IS json_extract(audit_log.payload, '$.server')
                            WHEN audit_log.action = 'server.kernel.disable'
                            THEN json_extract(newer.payload, '$.kernel') IS json_extract(audit_log.payload, '$.kernel')
                            ELSE 1 END)
                    AND (action <> 'server.deploy' OR id IS NOT (
                        SELECT MIN(deploy.id) FROM audit_log deploy JOIN servers s ON s.id = deploy.target
                         WHERE deploy.target = audit_log.target AND deploy.action = 'server.deploy'
                           AND deploy.id > s.quality_deploy_audit_floor))
                    AND (action NOT IN ('user.grant', 'user.revoke') OR NOT EXISTS (
                        SELECT 1 FROM grants g WHERE g.user_id = audit_log.target
                          AND g.server_id = json_extract(audit_log.payload, '$.server')
                          AND julianday(g.created_at) = julianday(audit_log.ts)))
                  ))
              ORDER BY ts, id LIMIT 500
         )",
    )
    .bind(&cutoff)
    .bind(revision)
    .execute(&mut *db)
    .await?
    .rows_affected();

    // A cycle is indivisible for delivery deduplication. The latest per
    // account (rowid, not the UUID or timestamp) drives status and expiry
    // notices. Protect unknown dates and anomalous fan-out (six known kinds).
    let candidates: Vec<String> = sqlx::query_scalar(
        "SELECT r.id FROM suflyor_p100_requests r INDEXED BY idx_history_requests
          WHERE r.state IN ('approved', 'denied')
            AND r.updated_at < date(?1, '+2 days')
            AND julianday(r.created_at) < julianday(?1)
            AND julianday(r.updated_at) < julianday(?1)
            AND julianday(r.decided_at) < julianday(?1)
            AND (r.claimed_at IS NULL OR julianday(r.claimed_at) < julianday(?1))
            AND (r.expired_at IS NULL OR julianday(r.expired_at) < julianday(?1))
            AND (r.outbox_lease_until IS NULL OR julianday(r.outbox_lease_until) <= julianday(?2))
            AND (EXISTS (SELECT 1 FROM suflyor_p100_requests newer
                         WHERE newer.account_id = r.account_id AND newer.rowid > r.rowid)
              OR (r.history_retired = 0 AND (r.expired_at IS NULL OR r.telegram_chat_id IS NULL
                   OR EXISTS (SELECT 1 FROM suflyor_p100_telegram_outbox sent
                               WHERE sent.request_id = r.id AND sent.kind = 'subscriber_expired'))))
            AND NOT EXISTS (
                SELECT 1 FROM suflyor_p100_telegram_outbox o WHERE o.request_id = r.id
                  AND (o.sent_at IS NULL OR o.last_error IS NOT NULL
                    OR (julianday(o.created_at) < julianday(?1)) IS NOT TRUE
                    OR (julianday(o.sent_at) < julianday(?1)) IS NOT TRUE
                    OR (o.last_attempt_at IS NOT NULL
                        AND (julianday(o.last_attempt_at) < julianday(?1)) IS NOT TRUE)
                    OR (o.lease_until IS NOT NULL
                        AND (julianday(o.lease_until) <= julianday(?2)) IS NOT TRUE)))
            AND NOT EXISTS (SELECT 1 FROM suflyor_p100_telegram_outbox o
                            WHERE o.request_id = r.id LIMIT 1 OFFSET 8)
            AND NOT EXISTS (SELECT 1 FROM suflyor_p100_telegram_updates u
                            WHERE u.request_id = r.id
                              AND (julianday(u.received_at) < julianday(?1)) IS NOT TRUE)
          ORDER BY r.updated_at, r.rowid LIMIT 32",
    )
    .bind(&cutoff)
    .bind(now.to_rfc3339_opts(SecondsFormat::Millis, true))
    .fetch_all(&mut *db)
    .await?;
    let ids = serde_json::to_string(&candidates)?;
    // update_id is the primary key, not id. Archive just the seen bits
    // (migration 0090) even if one noisy cycle needs several hourly batches.
    let linked = sqlx::query(
        "DELETE FROM suflyor_p100_telegram_updates WHERE update_id IN (
             SELECT update_id FROM suflyor_p100_telegram_updates
              WHERE request_id IN (SELECT value FROM json_each(?1))
              ORDER BY update_id LIMIT 128
         )",
    )
    .bind(&ids)
    .execute(&mut *db)
    .await?
    .rows_affected();
    let orphaned = sqlx::query(
        "DELETE FROM suflyor_p100_telegram_updates WHERE update_id IN (
             SELECT u.update_id FROM suflyor_p100_telegram_updates u
              WHERE u.received_at < date(?1, '+2 days') AND julianday(u.received_at) < julianday(?1)
                AND NOT EXISTS (SELECT 1 FROM suflyor_p100_requests r WHERE r.id = u.request_id AND r.history_retired = 0)
              ORDER BY u.received_at, u.update_id LIMIT 128
         )",
    )
    .bind(&cutoff)
    .execute(&mut *db)
    .await?
    .rows_affected();
    let updates = linked + orphaned;
    let complete: Vec<String> = sqlx::query_scalar(
        "SELECT value FROM json_each(?1) candidate
          WHERE NOT EXISTS (SELECT 1 FROM suflyor_p100_telegram_updates u
                            WHERE u.request_id = candidate.value)",
    )
    .bind(&ids)
    .fetch_all(&mut *db)
    .await?;
    let ready = serde_json::to_string(&complete)?;
    let outbox = sqlx::query(
        "DELETE FROM suflyor_p100_telegram_outbox WHERE request_id IN (SELECT value FROM json_each(?1))",
    ).bind(&ready).execute(&mut *db).await?.rows_affected();
    // Status reads the last row even if older cycles are still waiting on
    // delivery. Keep the decision, remove personal details and retire its
    // link. The unique placeholder cannot be resolved by either bot route.
    let retired = sqlx::query(
        "UPDATE suflyor_p100_requests AS r
            SET history_retired = 1, start_token = 'retired:' || hex(randomblob(16)),
                telegram_chat_id = NULL, telegram_user_id = NULL, claimed_at = NULL,
                decided_by = NULL, outbox_lease_until = NULL
          WHERE id IN (SELECT value FROM json_each(?1)) AND history_retired = 0
            AND NOT EXISTS (SELECT 1 FROM suflyor_p100_requests newer
                            WHERE newer.account_id = r.account_id AND newer.rowid > r.rowid)
            AND NOT EXISTS (SELECT 1 FROM suflyor_p100_telegram_outbox o WHERE o.request_id = r.id)",
    ).bind(&ready).execute(&mut *db).await?.rows_affected();
    // Do not let ON DELETE CASCADE hide a skipped outbox write or remove
    // additional rows outside the bound. Any partial cycle rolls back.
    let requests = sqlx::query(
        "DELETE FROM suflyor_p100_requests WHERE id IN (SELECT value FROM json_each(?1))
            AND EXISTS (SELECT 1 FROM suflyor_p100_requests newer
                         WHERE newer.account_id = suflyor_p100_requests.account_id
                           AND newer.rowid > suflyor_p100_requests.rowid)
            AND NOT EXISTS (SELECT 1 FROM suflyor_p100_telegram_outbox o
                            WHERE o.request_id = suflyor_p100_requests.id)",
    )
    .bind(&ready)
    .execute(&mut *db)
    .await?
    .rows_affected();
    if requests + retired != complete.len() as u64 {
        return Err(SqliteInventoryError::Invalid(
            "incomplete history batch".into(),
        ));
    }

    let total = audit + requests + retired + updates + outbox;
    if total != 0 {
        let event = sqlx::query(
            "INSERT INTO audit_log(actor, action, payload)
             VALUES ('system', 'backup.history_retention.purge', ?1)",
        ).bind(serde_json::json!({
            "days": 90, "audit": audit, "requests": requests, "retired": retired, "updates": updates, "outbox": outbox,
        }).to_string()).execute(&mut *db).await?;
        require_one(event.rows_affected())?;
    }
    Ok(total)
}
