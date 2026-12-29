use super::*;
use crate::boosty_report::SyncReport;
use vpnctl_core::{User, UserId};

#[derive(Clone, Copy)]
enum LinkSource {
    Admin { expected: Option<i64> },
    Cli,
}

#[derive(Clone, Copy)]
enum SubscriptionDecision {
    Observed(Option<i64>),
    Legacy { disabled: bool },
}

// An audit trigger can silently ignore the insert. Commit the user change
// only when SQLite confirms that its audit row was actually written.
async fn commit_boosty_user_change(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    actor: &str,
    action: &str,
    user: &UserId,
    payload: Option<serde_json::Value>,
) -> Result<()> {
    let audit = sqlx::query(
        "INSERT INTO audit_log (actor, action, target, payload) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(actor)
    .bind(action)
    .bind(&user.0)
    .bind(payload.map(|value| value.to_string()))
    .execute(&mut *tx)
    .await?;
    if audit.rows_affected() != 1 {
        tx.rollback().await?;
        return Err(SqliteInventoryError::Invalid(
            "Boosty user change audit was not recorded".into(),
        ));
    }
    tx.commit().await?;
    Ok(())
}

impl SqliteInventory {
    pub async fn list_boosty_links(&self) -> Result<Vec<(UserId, i64)>> {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT id, boosty_subscriber_id FROM users
              WHERE boosty_subscriber_id IS NOT NULL
              ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, sid)| (UserId(id), sid))
            .collect())
    }

    pub async fn list_boosty_links_with_lapse(&self) -> Result<Vec<(UserId, i64, Option<i64>)>> {
        let rows: Vec<(String, i64, Option<i64>)> = sqlx::query_as(
            "SELECT id, boosty_subscriber_id, boosty_lapsed_since FROM users
              WHERE boosty_subscriber_id IS NOT NULL
              ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, sid, since)| (UserId(id), sid, since))
            .collect())
    }

    /// Link an unlinked account to a positive ID or remove the exact link
    /// shown by the admin form, including a legacy zero or negative ID.
    /// Stale or invalid transitions leave both the user and audit log untouched.
    pub async fn set_boosty_admin_link(
        &self,
        user: &UserId,
        expected: Option<i64>,
        desired: Option<i64>,
    ) -> Result<bool> {
        match (expected, desired) {
            (None, Some(1..)) | (Some(_), None) => {
                self.write_boosty_link(user, LinkSource::Admin { expected }, desired)
                    .await
            }
            _ => Ok(false),
        }
    }

    pub async fn link_boosty_subscriber(&self, user: &UserId, subscriber_id: i64) -> Result<bool> {
        self.write_boosty_link(user, LinkSource::Cli, Some(subscriber_id))
            .await
    }

    pub async fn unlink_boosty_subscriber(&self, user: &UserId) -> Result<bool> {
        self.write_boosty_link(user, LinkSource::Cli, None).await
    }

    async fn write_boosty_link(
        &self,
        user: &UserId,
        source: LinkSource,
        desired: Option<i64>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let (actor, expected) = match source {
            LinkSource::Admin { expected } => ("admin", expected),
            LinkSource::Cli => {
                // The CLI can explicitly replace a link. Read its current value
                // under the writer lock, preserving the legacy missing-user rules.
                let row = sqlx::query_scalar::<_, Option<i64>>(
                    "SELECT boosty_subscriber_id FROM users WHERE id = ?1",
                )
                .bind(&user.0)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(current) = row else {
                    tx.rollback().await?;
                    if desired.is_some() {
                        return Err(SqliteInventoryError::Invalid(format!(
                            "no such user: {}",
                            user.0
                        )));
                    }
                    return Ok(false);
                };
                ("cli", current)
            }
        };
        let changed = sqlx::query(
            "UPDATE users
                SET boosty_subscriber_id = ?1, boosty_lapsed_since = NULL
              WHERE id = ?2 AND boosty_subscriber_id IS ?3
                AND boosty_subscriber_id IS NOT ?1",
        )
        .bind(desired)
        .bind(&user.0)
        .bind(expected)
        .execute(&mut *tx)
        .await?;
        if changed.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(false);
        }
        let (action, payload) = match desired {
            Some(id) => (
                "boosty.link",
                Some(serde_json::json!({ "subscriber_id": id })),
            ),
            None => ("boosty.unlink", None),
        };
        commit_boosty_user_change(tx, actor, action, user, payload).await?;
        Ok(true)
    }

    /// Apply a subscription observation after the bridge evaluates grace.
    /// A lapse disables only for that exact spell. Recovery enables only
    /// while the user still has no stored lapse.
    pub async fn apply_boosty_subscription_state(
        &self,
        user: &UserId,
        subscriber_id: i64,
        observed_lapse: Option<i64>,
    ) -> Result<bool> {
        self.write_boosty_subscription_state(
            user,
            subscriber_id,
            SubscriptionDecision::Observed(observed_lapse),
        )
        .await
    }

    /// Preserve the legacy link and opposite-status checks without requiring
    /// a lapse observation. Reconciliation uses `apply_boosty_subscription_state`.
    pub async fn set_boosty_user_disabled(
        &self,
        user: &UserId,
        subscriber_id: i64,
        disabled: bool,
    ) -> Result<bool> {
        self.write_boosty_subscription_state(
            user,
            subscriber_id,
            SubscriptionDecision::Legacy { disabled },
        )
        .await
    }

    async fn write_boosty_subscription_state(
        &self,
        user: &UserId,
        subscriber_id: i64,
        decision: SubscriptionDecision,
    ) -> Result<bool> {
        let (disabled, check_lapse, observed_lapse) = match decision {
            SubscriptionDecision::Observed(since) => (since.is_some(), true, since),
            SubscriptionDecision::Legacy { disabled } => (disabled, false, None),
        };
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE users SET disabled = ?1
              WHERE id = ?2 AND boosty_subscriber_id = ?3 AND disabled = ?4
                AND (?5 = 0 OR boosty_lapsed_since IS ?6)",
        )
        .bind(i64::from(disabled))
        .bind(&user.0)
        .bind(subscriber_id)
        .bind(i64::from(!disabled))
        .bind(i64::from(check_lapse))
        .bind(observed_lapse)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(false);
        }
        let action = if disabled {
            "boosty.disable"
        } else {
            "boosty.enable"
        };
        commit_boosty_user_change(
            tx,
            "boosty-bridge",
            action,
            user,
            Some(serde_json::json!({ "reason": "subscription reconcile" })),
        )
        .await?;
        Ok(true)
    }

    /// Record an observed lapse only while the user is still linked to `subscriber_id`.
    ///
    /// The outer `None` means the link changed between the sync decision and this
    /// write (unlink or relink), so the decision must be dropped. `Some(stored)`
    /// returns the resulting lapse spell; the earliest observation is retained.
    /// A changed value and its audit row commit in one transaction; an unchanged
    /// value writes neither.
    pub async fn observe_boosty_lapse_for(
        &self,
        user: &UserId,
        subscriber_id: i64,
        since: Option<i64>,
    ) -> Result<Option<Option<i64>>> {
        self.write_boosty_lapse(user, Some(subscriber_id), since)
            .await
    }

    pub async fn observe_boosty_lapse(
        &self,
        user: &UserId,
        since: Option<i64>,
    ) -> Result<Option<i64>> {
        self.write_boosty_lapse(user, None, since)
            .await?
            .ok_or_else(|| {
                SqliteInventoryError::Invalid(format!("no such linked user: {}", user.0))
            })
    }

    async fn write_boosty_lapse(
        &self,
        user: &UserId,
        expected_subscriber_id: Option<i64>,
        since: Option<i64>,
    ) -> Result<Option<Option<i64>>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
            "SELECT boosty_subscriber_id, boosty_lapsed_since FROM users
              WHERE id = ?1 AND (?2 IS NULL OR boosty_subscriber_id = ?2)",
        )
        .bind(&user.0)
        .bind(expected_subscriber_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((subscriber_id, stored)) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let next = match (subscriber_id, since) {
            (None, _) => stored,
            (Some(_), Some(since)) => Some(stored.map_or(since, |stored| stored.min(since))),
            (Some(_), None) => None,
        };
        if next == stored {
            tx.rollback().await?;
            return Ok(Some(stored));
        }
        let result = sqlx::query("UPDATE users SET boosty_lapsed_since = ?1 WHERE id = ?2")
            .bind(next)
            .bind(&user.0)
            .execute(&mut *tx)
            .await?;
        if result.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "Boosty lapse update did not affect exactly one account".into(),
            ));
        }
        let action = if next.is_some() {
            "boosty.lapse.observed"
        } else {
            "boosty.lapse.cleared"
        };
        commit_boosty_user_change(
            tx,
            "boosty-bridge",
            action,
            user,
            Some(serde_json::json!({ "lapsed_since": next })),
        )
        .await?;
        Ok(Some(next))
    }

    /// Disable an enabled user only while the exact saved report, timestamp
    /// and recorded lapse still match the operator's snapshot.
    pub async fn confirm_boosty_lapse(
        &self,
        user: &UserId,
        subscriber_id: i64,
        since: i64,
        expected_report: &str,
        expected_synced_at: &str,
    ) -> Result<bool> {
        // Only the object form of a persisted report can authorize a decision.
        if !expected_report.trim_start().starts_with('{') {
            return Ok(false);
        }
        let Ok(report) = serde_json::from_str::<SyncReport>(expected_report) else {
            return Ok(false);
        };
        if !report.lapsed_pending.contains(&user.0)
            || report.lapse_decisions.get(&user.0) != Some(&(subscriber_id, since))
        {
            return Ok(false);
        }

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE users SET disabled = 1
              WHERE id = ?1 AND disabled = 0
                AND boosty_subscriber_id = ?2 AND boosty_lapsed_since = ?3
                AND EXISTS (
                    SELECT 1 FROM boosty_settings WHERE id = 1
                      AND CAST(last_report_json AS BLOB) = CAST(?4 AS BLOB)
                      AND CAST(last_sync_at AS BLOB) = CAST(?5 AS BLOB)
                )",
        )
        .bind(&user.0)
        .bind(subscriber_id)
        .bind(since)
        .bind(expected_report)
        .bind(expected_synced_at)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(false);
        }
        commit_boosty_user_change(
            tx,
            "admin",
            "boosty.disable",
            user,
            Some(serde_json::json!({ "reason": "operator-confirmed lapse" })),
        )
        .await?;
        Ok(true)
    }

    pub async fn add_boosty_user(&self, user: &User, subscriber_id: i64) -> Result<u64> {
        let token = match user.sub_token.as_deref() {
            Some(token) if !token.is_empty() => token.to_string(),
            _ => vpnctl_crypto::gen_sub_token().map_err(SqliteInventoryError::CryptoIo)?,
        };
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let linked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE boosty_subscriber_id = ?1)",
        )
        .bind(subscriber_id)
        .fetch_one(&mut *tx)
        .await?;
        if linked {
            return Err(SqliteInventoryError::AlreadyExists(
                "Boosty subscriber is already linked".into(),
            ));
        }
        let inserted = sqlx::query(
            "INSERT INTO users (
                id, uuid, tuic_password, wireguard_pubkey, wireguard_private,
                sub_token, vpn_router_device_id, disabled, boosty_subscriber_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&user.id.0)
        .bind(&user.uuid)
        .bind(&user.tuic_password)
        .bind(&user.wireguard_pubkey)
        .bind(&user.wireguard_private)
        .bind(token)
        .bind(&user.vpn_router_device_id)
        .bind(i64::from(user.disabled))
        .bind(subscriber_id)
        .execute(&mut *tx)
        .await;
        map_unique(inserted, format!("user {}", user.id.0))?;

        let servers: Vec<(String,)> =
            sqlx::query_as("SELECT id FROM servers WHERE role = 'vpn-exit'
                 AND NOT EXISTS (SELECT 1 FROM server_secrets m WHERE m.server_id = servers.id AND m.key = ?1)
                 ORDER BY id")
                .bind(super::servers::maintenance::PAUSED)
                .fetch_all(&mut *tx)
                .await?;
        let mut grants = 0;
        for (server,) in servers {
            let server = vpnctl_core::ServerId(server);
            let octet = Self::next_wg_octet(&mut tx, &server).await?;
            grants += sqlx::query(
                "INSERT INTO grants (user_id, server_id, granted_at, wg_octet)
                 VALUES (?1, ?2, datetime('now'), ?3)",
            )
            .bind(&user.id.0)
            .bind(&server.0)
            .bind(octet.map(i64::from))
            .execute(&mut *tx)
            .await?
            .rows_affected();
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('boosty', 'user.grant', ?1,
                         json_object('server', ?2, 'source', 'boosty', 'wg_octet', ?3))",
            )
            .bind(&user.id.0)
            .bind(&server.0)
            .bind(octet.map(i64::from))
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('boosty-bridge', 'boosty.provision', ?1, ?2)",
        )
        .bind(&user.id.0)
        .bind(
            serde_json::json!({
                "subscriber_id": subscriber_id,
                "servers_granted": grants,
            })
            .to_string(),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(grants)
    }

    pub async fn get_boosty_settings(&self) -> Result<BoostySettings> {
        let row: Option<BoostySettingsRow> = sqlx::query_as(
            "SELECT enabled, blog_url, access_token, refresh_token, device_id,
                        poll_interval_secs, auto_disable_lapsed,
                        grace_days, auto_create_users
                   FROM boosty_settings WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(match row {
            Some((
                enabled,
                blog_url,
                access_token,
                refresh_token,
                device_id,
                interval,
                auto_disable,
                grace_days,
                auto_create_users,
            )) => BoostySettings {
                enabled: enabled != 0,
                blog_url,
                access_token,
                refresh_token,
                device_id,
                poll_interval_secs: u64::try_from(interval).unwrap_or(3600),
                auto_disable_lapsed: auto_disable != 0,
                grace_days: u16::try_from(grace_days).unwrap_or(14),
                auto_create_users: auto_create_users != 0,
            },
            None => BoostySettings::default(),
        })
    }

    pub async fn set_boosty_settings(&self, s: &BoostySettings) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE boosty_settings
                SET enabled = ?1, blog_url = ?2, access_token = ?3,
                    refresh_token = COALESCE(?4, refresh_token), device_id = ?5, poll_interval_secs = ?6,
                    auto_disable_lapsed = ?7,
                    grace_days = ?8, auto_create_users = ?9,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
              WHERE id = 1 AND (
                    enabled IS NOT ?1 OR blog_url IS NOT ?2 OR access_token IS NOT ?3
                    OR refresh_token IS NOT COALESCE(?4, refresh_token)
                    OR device_id IS NOT ?5 OR poll_interval_secs IS NOT ?6
                    OR auto_disable_lapsed IS NOT ?7 OR grace_days IS NOT ?8
                    OR auto_create_users IS NOT ?9)",
        )
        .bind(i64::from(s.enabled))
        .bind(&s.blog_url)
        .bind(&s.access_token)
        .bind(&s.refresh_token)
        .bind(&s.device_id)
        .bind(i64::try_from(s.poll_interval_secs).unwrap_or(3600))
        .bind(i64::from(s.auto_disable_lapsed))
        .bind(i64::from(s.grace_days))
        .bind(i64::from(s.auto_create_users))
        .execute(&mut *tx)
        .await?;

        if result.rows_affected() > 0 {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('admin', 'boosty.configure', 'boosty_settings', ?1)",
            )
            .bind(
                serde_json::json!({
                    "enabled": s.enabled,
                    "blog_url": s.blog_url,
                    "poll_interval_secs": s.poll_interval_secs,
                    "auto_disable_lapsed": s.auto_disable_lapsed,
                    "grace_days": s.grace_days,
                    "auto_create_users": s.auto_create_users,
                })
                .to_string(),
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_boosty_refresh_token(&self, refresh_token: &str) -> Result<()> {
        sqlx::query(
            "UPDATE boosty_settings
                SET refresh_token = ?1,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
              WHERE id = 1",
        )
        .bind(refresh_token)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn rotate_boosty_refresh_token(&self, expected: &str, rotated: &str) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE boosty_settings
                SET refresh_token = ?1,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
              WHERE id = 1 AND refresh_token = ?2 AND refresh_token IS NOT ?1",
        )
        .bind(rotated)
        .bind(expected)
        .execute(&mut *tx)
        .await?;
        let changed = result.rows_affected() == 1;
        if changed {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('boosty-bridge', 'boosty.refresh_token.rotated', 'boosty_settings', NULL)",
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// Save an OAuth session only while the credentials used to refresh still match.
    pub async fn save_boosty_session(
        &self,
        expected: &BoostySettings,
        access_token: &str,
        refresh_token: &str,
    ) -> Result<bool> {
        if access_token.trim().is_empty() || refresh_token.trim().is_empty() {
            return Err(SqliteInventoryError::Invalid(
                "Boosty returned an empty session token".into(),
            ));
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let matches: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM boosty_settings
              WHERE id = 1 AND blog_url IS ?1 AND access_token IS ?2
                AND refresh_token IS ?3 AND device_id IS ?4)",
        )
        .bind(&expected.blog_url)
        .bind(&expected.access_token)
        .bind(&expected.refresh_token)
        .bind(&expected.device_id)
        .fetch_one(&mut *tx)
        .await?;
        if !matches {
            return Ok(false);
        }
        if expected.access_token.as_deref() != Some(access_token)
            || expected.refresh_token.as_deref() != Some(refresh_token)
        {
            sqlx::query(
                "UPDATE boosty_settings SET access_token = ?1, refresh_token = ?2,
                        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = 1",
            )
            .bind(access_token)
            .bind(refresh_token)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('boosty-bridge', 'boosty.session.refreshed', 'boosty_settings', NULL)",
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn clear_boosty_access_token(&self, expected: &str) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE boosty_settings
                SET access_token = NULL,
                    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
              WHERE id = 1 AND access_token = ?1",
        )
        .bind(expected)
        .execute(&mut *tx)
        .await?;

        if result.rows_affected() == 1 {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('system', 'boosty.access_token.cleared', 'boosty_settings', ?1)",
            )
            .bind(
                serde_json::json!({
                    "reason": "refresh_recovery_success"
                })
                .to_string(),
            )
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;
            Ok(true)
        } else {
            tx.rollback().await?;
            Ok(false)
        }
    }

    pub async fn acquire_boosty_sync_lease(&self, owner: &str, ttl_secs: i64) -> Result<bool> {
        self.update_boosty_sync_lease_at(owner, ttl_secs, chrono::Utc::now().timestamp(), false)
            .await
    }

    pub async fn renew_boosty_sync_lease(&self, owner: &str, ttl_secs: i64) -> Result<bool> {
        self.update_boosty_sync_lease_at(owner, ttl_secs, chrono::Utc::now().timestamp(), true)
            .await
    }

    async fn update_boosty_sync_lease_at(
        &self,
        owner: &str,
        ttl_secs: i64,
        now: i64,
        renew: bool,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE boosty_settings
                SET sync_lease_owner = ?1,
                    sync_lease_until = ?2
              WHERE id = 1
                AND ((?4 = 0 AND sync_lease_until <= ?3)
                     OR (?4 = 1 AND sync_lease_owner = ?1 AND sync_lease_until > ?3))
                AND (sync_lease_owner IS NOT ?1 OR sync_lease_until IS NOT ?2)",
        )
        .bind(owner)
        .bind(now.saturating_add(ttl_secs))
        .bind(now)
        .bind(i64::from(renew))
        .execute(&mut *tx)
        .await?;
        let changed = result.rows_affected() == 1;
        if changed {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('boosty-bridge', ?1, 'boosty_settings', NULL)",
            )
            .bind(if renew {
                "boosty.sync_lease.renewed"
            } else {
                "boosty.sync_lease.acquired"
            })
            .execute(&mut *tx)
            .await?;
        }
        // A renewal in the same second can retain the exact expiry without a write.
        let held = if !changed && renew {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM boosty_settings
                  WHERE id = 1 AND sync_lease_owner = ?1 AND sync_lease_until > ?2)",
            )
            .bind(owner)
            .bind(now)
            .fetch_one(&mut *tx)
            .await?
        } else {
            changed
        };
        tx.commit().await?;
        Ok(held)
    }

    pub async fn release_boosty_sync_lease(&self, owner: &str) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE boosty_settings
                SET sync_lease_owner = NULL, sync_lease_until = 0
              WHERE id = 1 AND sync_lease_owner = ?1",
        )
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 1 {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('boosty-bridge', 'boosty.sync_lease.released', 'boosty_settings', NULL)",
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_boosty_last_report(&self, report_json: &str) -> Result<()> {
        self.set_boosty_report_and_events(report_json, &[]).await
    }

    pub async fn set_boosty_report_and_events(
        &self,
        report_json: &str,
        events: &[(String, Option<String>, serde_json::Value)],
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        for (action, target, payload) in events {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('boosty-bridge', ?1, ?2, ?3)",
            )
            .bind(action)
            .bind(target)
            .bind(payload.to_string())
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE boosty_settings
                SET last_report_json = ?1,
                     last_sync_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
               WHERE id = 1",
        )
        .bind(report_json)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn boosty_last_report(&self) -> Result<Option<(String, String)>> {
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT last_report_json, last_sync_at FROM boosty_settings WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            Some((Some(json), Some(ts))) => Some((json, ts)),
            _ => None,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn add_linked_user(inv: &SqliteInventory) -> UserId {
        let user = UserId("bob".into());
        inv.add_user(&User {
            id: user.clone(),
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        inv.link_boosty_subscriber(&user, 100).await.unwrap();
        user
    }

    #[tokio::test]
    async fn ignored_lapse_update_fails_observation_and_recovery_without_audit() {
        for (stored, requested) in [(None, Some(123)), (Some(123), Some(99)), (Some(123), None)] {
            let dir = tempfile::tempdir().unwrap();
            let inv = SqliteInventory::open(&dir.path().join("inv.db"))
                .await
                .unwrap();
            let user = add_linked_user(&inv).await;
            inv.observe_boosty_lapse_for(&user, 100, stored)
                .await
                .unwrap();
            let before = inv.recent_audit(20).await.unwrap().len();
            sqlx::query(
                "CREATE TRIGGER ignore_lapse_update BEFORE UPDATE OF boosty_lapsed_since ON users
                 BEGIN SELECT RAISE(IGNORE); END",
            )
            .execute(&inv.pool)
            .await
            .unwrap();

            for error in [
                inv.observe_boosty_lapse_for(&user, 100, requested)
                    .await
                    .unwrap_err(),
                inv.observe_boosty_lapse(&user, requested)
                    .await
                    .unwrap_err(),
            ] {
                assert!(matches!(error, SqliteInventoryError::Invalid(message)
                    if message == "Boosty lapse update did not affect exactly one account"));
            }
            assert_eq!(
                inv.observe_boosty_lapse_for(&user, 100, stored)
                    .await
                    .unwrap(),
                Some(stored)
            );
            assert_eq!(
                inv.list_boosty_links_with_lapse().await.unwrap(),
                vec![(user, 100, stored)]
            );
            assert_eq!(inv.recent_audit(20).await.unwrap().len(), before);
        }
    }

    #[tokio::test]
    async fn missing_lapse_audit_rolls_back_observation_recovery_and_confirmation() {
        for failure in ["IGNORE", "ABORT, 'fixture audit rejected'"] {
            let dir = tempfile::tempdir().unwrap();
            let inv = SqliteInventory::open(&dir.path().join("inv.db"))
                .await
                .unwrap();
            let user = add_linked_user(&inv).await;
            inv.observe_boosty_lapse_for(&user, 100, Some(123))
                .await
                .unwrap();
            inv.set_boosty_last_report(
                r#"{"lapsed_pending":["bob"],"lapse_decisions":{"bob":[100,123]}}"#,
            )
            .await
            .unwrap();
            let (report, timestamp) = inv.boosty_last_report().await.unwrap().unwrap();
            let before = inv.recent_audit(20).await.unwrap().len();
            let trigger = format!(
                "CREATE TRIGGER reject_lapse_audit BEFORE INSERT ON audit_log
                 WHEN NEW.action IN ('boosty.lapse.observed', 'boosty.lapse.cleared', 'boosty.disable')
                 BEGIN SELECT RAISE({failure}); END"
            );
            sqlx::query(&trigger).execute(&inv.pool).await.unwrap();

            for observed in [Some(99), None] {
                assert!(
                    inv.observe_boosty_lapse_for(&user, 100, observed)
                        .await
                        .is_err()
                );
                assert_eq!(
                    inv.list_boosty_links_with_lapse().await.unwrap(),
                    vec![(user.clone(), 100, Some(123))]
                );
            }
            assert!(
                inv.confirm_boosty_lapse(&user, 100, 123, &report, &timestamp)
                    .await
                    .is_err()
            );
            assert!(!inv.get_user(&user).await.unwrap().unwrap().disabled);
            assert_eq!(inv.recent_audit(20).await.unwrap().len(), before);
        }
    }

    #[tokio::test]
    async fn sync_lease_renewal_excludes_other_connections_past_original_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inv.db");
        let first = SqliteInventory::open(&path).await.unwrap();
        let second = SqliteInventory::open(&path).await.unwrap();
        assert!(
            first
                .update_boosty_sync_lease_at("a", 10, 100, false)
                .await
                .unwrap()
        );
        assert!(
            !second
                .update_boosty_sync_lease_at("b", 10, 109, false)
                .await
                .unwrap()
        );
        assert!(
            first
                .update_boosty_sync_lease_at("a", 10, 109, true)
                .await
                .unwrap()
        );
        let audits = first.recent_audit(20).await.unwrap();
        assert_eq!(audits.len(), 2);
        assert!(
            audits
                .iter()
                .any(|row| row.action == "boosty.sync_lease.renewed")
        );

        assert!(
            first
                .update_boosty_sync_lease_at("a", 10, 109, true)
                .await
                .unwrap()
        );
        assert!(
            !second
                .update_boosty_sync_lease_at("b", 10, 110, false)
                .await
                .unwrap()
        );
        assert_eq!(first.recent_audit(20).await.unwrap().len(), audits.len());
        assert!(
            second
                .update_boosty_sync_lease_at("b", 10, 119, false)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn expired_sync_lease_cannot_be_renewed_or_release_successor() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        assert!(
            inv.update_boosty_sync_lease_at("a", 10, 100, false)
                .await
                .unwrap()
        );
        assert!(
            !inv.update_boosty_sync_lease_at("a", 10, 110, true)
                .await
                .unwrap()
        );
        assert!(
            inv.update_boosty_sync_lease_at("b", 10, 110, false)
                .await
                .unwrap()
        );
        let audits_before = inv.recent_audit(20).await.unwrap().len();

        assert!(
            !inv.update_boosty_sync_lease_at("a", 10, 111, true)
                .await
                .unwrap()
        );
        inv.release_boosty_sync_lease("a").await.unwrap();
        assert!(
            !inv.update_boosty_sync_lease_at("c", 10, 119, false)
                .await
                .unwrap()
        );
        assert_eq!(inv.recent_audit(20).await.unwrap().len(), audits_before);
        inv.release_boosty_sync_lease("b").await.unwrap();
        assert_eq!(inv.recent_audit(20).await.unwrap().len(), audits_before + 1);
        assert!(
            inv.update_boosty_sync_lease_at("c", 10, 119, false)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn sync_lease_audit_failure_rolls_back_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        assert!(
            inv.update_boosty_sync_lease_at("a", 10, 100, false)
                .await
                .unwrap()
        );
        sqlx::query(
            "CREATE TRIGGER reject_lease_renewal_audit BEFORE INSERT ON audit_log
             WHEN NEW.action = 'boosty.sync_lease.renewed'
             BEGIN SELECT RAISE(ABORT, 'reject renewal audit'); END",
        )
        .execute(&inv.pool)
        .await
        .unwrap();
        assert!(
            inv.update_boosty_sync_lease_at("a", 10, 109, true)
                .await
                .is_err()
        );
        assert!(
            inv.update_boosty_sync_lease_at("b", 10, 110, false)
                .await
                .unwrap()
        );
        assert_eq!(inv.recent_audit(20).await.unwrap().len(), 2);
    }
}
