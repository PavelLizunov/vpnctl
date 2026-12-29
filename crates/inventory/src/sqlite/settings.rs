use super::*;

const UPDATE_TELEGRAM: &str = "UPDATE notification_settings
    SET telegram_bot_token = ?1, telegram_chat_id = ?2, proxy_via_server_id = ?3,
        updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    WHERE id = 1";

async fn commit_notification_change(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    updated: u64,
    action: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    // RAISE(IGNORE) can silently skip either write without failing the statement.
    if updated != 1 {
        tx.rollback().await?;
        return Err(SqliteInventoryError::Invalid(
            "notification settings update was not applied".into(),
        ));
    }
    let audit = sqlx::query(
        "INSERT INTO audit_log (actor, action, target, payload) VALUES ('admin', ?1, NULL, ?2)",
    )
    .bind(action)
    .bind(serde_json::to_string(payload)?)
    .execute(&mut *tx)
    .await?;
    if audit.rows_affected() != 1 {
        tx.rollback().await?;
        return Err(SqliteInventoryError::Invalid(
            "notification settings audit was not recorded".into(),
        ));
    }
    tx.commit().await?;
    Ok(())
}

impl SqliteInventory {
    pub async fn get_new_server_bandwidth_default(&self) -> Result<Option<(u32, String)>> {
        sqlx::query_as("SELECT mbps, boosty_policy FROM new_server_bandwidth_default WHERE id = 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(Into::into)
    }

    pub async fn set_new_server_bandwidth_default_as(
        &self,
        actor: &str,
        mbps: u32,
        boosty_policy: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let changed = sqlx::query(
            "INSERT INTO new_server_bandwidth_default (id, mbps, boosty_policy)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET mbps = excluded.mbps, boosty_policy = excluded.boosty_policy
             WHERE new_server_bandwidth_default.mbps <> excluded.mbps
                OR new_server_bandwidth_default.boosty_policy <> excluded.boosty_policy",
        )
        .bind(mbps)
        .bind(boosty_policy)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            != 0;
        if changed {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES (?1, 'settings.server_bandwidth_default.set', 'new-servers', ?2)",
            )
            .bind(actor)
            .bind(serde_json::json!({ "keys": ["mbps", "boosty_policy"] }).to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// Load persistent signing material, creating and auditing it only once.
    pub async fn get_or_create_admin_session_secret(&self) -> Result<String> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing: Option<String> =
            sqlx::query_scalar("SELECT session_secret FROM admin_auth_settings WHERE id = 1")
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(secret) = existing {
            tx.commit().await?;
            return Ok(secret);
        }
        let secret = vpnctl_crypto::gen_password(32).map_err(SqliteInventoryError::CryptoIo)?;
        sqlx::query("INSERT INTO admin_auth_settings (id, session_secret) VALUES (1, ?1)")
            .bind(&secret)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('system', 'admin.session_secret.create', 'admin', '{}')",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(secret)
    }

    pub async fn get_display_timezone(&self) -> Result<String> {
        let row =
            sqlx::query_as::<_, (String,)>("SELECT timezone FROM display_settings WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?;
        Ok(row
            .map(|(tz,)| tz)
            .unwrap_or_else(|| "Europe/Moscow".into()))
    }

    pub async fn set_display_timezone(&self, tz: &str) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current: String =
            sqlx::query_scalar("SELECT timezone FROM display_settings WHERE id = 1")
                .fetch_one(&mut *tx)
                .await?;
        if current == tz {
            tx.commit().await?;
            return Ok(());
        }
        let updated = sqlx::query("UPDATE display_settings SET timezone = ?1 WHERE id = 1")
            .bind(tz)
            .execute(&mut *tx)
            .await?;
        if updated.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "display timezone update was not applied".into(),
            ));
        }
        let audit = sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin', 'settings.timezone.set', 'display', ?1)",
        )
        .bind(serde_json::json!({ "timezone": tz }).to_string())
        .execute(&mut *tx)
        .await?;
        if audit.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "display timezone audit was not recorded".into(),
            ));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn get_public_base_url(&self) -> Result<Option<String>> {
        let row = sqlx::query_as::<_, (Option<String>,)>(
            "SELECT public_base_url FROM display_settings WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|(url,)| url).filter(|url| !url.is_empty()))
    }

    pub async fn set_public_base_url(&self, url: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE display_settings SET public_base_url = ?1 WHERE id = 1")
            .bind(url)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn update_public_base_url_audited(
        &self,
        actor: &str,
        url: Option<&str>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current = sqlx::query_scalar::<_, Option<String>>(
            "SELECT public_base_url FROM display_settings WHERE id = 1",
        )
        .fetch_one(&mut *tx)
        .await?
        .filter(|url| !url.is_empty());
        let url = url.filter(|url| !url.is_empty());
        if current.as_deref() == url {
            tx.commit().await?;
            return Ok(false);
        }
        let res = sqlx::query("UPDATE display_settings SET public_base_url = ?1 WHERE id = 1")
            .bind(url)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "public base URL update was not applied".into(),
            ));
        }
        let payload = serde_json::json!({ "from": current, "to": url });
        let audit = sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(actor)
        .bind("settings.public_url.set")
        .bind("display")
        .bind(serde_json::to_string(&payload)?)
        .execute(&mut *tx)
        .await?;
        if audit.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "public base URL audit was not recorded".into(),
            ));
        }
        tx.commit().await?;
        Ok(true)
    }

    pub async fn get_telegram_config(&self) -> Result<Option<TelegramConfig>> {
        let row = sqlx::query_as::<
            _,
            (
                Option<String>,
                Option<String>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT telegram_bot_token, telegram_chat_id, proxy_via_server_id, language
                 FROM notification_settings WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(
            |(token, chat_id, proxy_via_server_id, language)| TelegramConfig {
                token,
                chat_id,
                proxy_via_server_id,
                language,
            },
        ))
    }

    pub async fn set_telegram_config(
        &self,
        token: Option<&str>,
        chat_id: Option<&str>,
        proxy_via_server_id: Option<&str>,
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(id) = proxy_via_server_id {
            servers::maintenance::require_active(&mut tx, &vpnctl_core::ServerId(id.into()))
                .await?;
        }
        sqlx::query(UPDATE_TELEGRAM)
            .bind(token)
            .bind(chat_id)
            .bind(proxy_via_server_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Save the web form's validated values. A changed delivery configuration
    /// or a missing destination server returns false. Language is independent.
    pub async fn set_admin_telegram_config(
        &self,
        expected: &TelegramConfig,
        token: Option<&str>,
        chat_id: Option<&str>,
        proxy_via_server_id: Option<&str>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(id) = proxy_via_server_id
            && servers::maintenance::is_paused(&mut tx, id).await?
        {
            return Ok(false);
        }
        // IS compares nullable fields exactly. Check the route even for a no-op.
        let accepted: bool = sqlx::query_scalar(
            "SELECT telegram_bot_token IS ?1 AND telegram_chat_id IS ?2
                AND proxy_via_server_id IS ?3
                AND (?4 IS NULL OR EXISTS (SELECT 1 FROM servers WHERE id = ?4))
             FROM notification_settings WHERE id = 1",
        )
        .bind(expected.token.as_deref())
        .bind(expected.chat_id.as_deref())
        .bind(expected.proxy_via_server_id.as_deref())
        .bind(proxy_via_server_id)
        .fetch_one(&mut *tx)
        .await?;
        let unchanged = expected.token.as_deref() == token
            && expected.chat_id.as_deref() == chat_id
            && expected.proxy_via_server_id.as_deref() == proxy_via_server_id;
        if !accepted || unchanged {
            tx.commit().await?;
            return Ok(accepted);
        }
        let updated = sqlx::query(UPDATE_TELEGRAM)
            .bind(token)
            .bind(chat_id)
            .bind(proxy_via_server_id)
            .execute(&mut *tx)
            .await?;
        commit_notification_change(
            tx,
            updated.rows_affected(),
            "settings.telegram.set",
            &serde_json::json!({
                "token_set": token.is_some(),
                "chat_id_set": chat_id.is_some(),
                "proxy_via_server_id": proxy_via_server_id.unwrap_or(""),
            }),
        )
        .await?;
        Ok(true)
    }

    pub async fn set_notification_language(&self, lang: Option<&str>) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let unchanged: bool =
            sqlx::query_scalar("SELECT language IS ?1 FROM notification_settings WHERE id = 1")
                .bind(lang)
                .fetch_one(&mut *tx)
                .await?;
        if unchanged {
            tx.commit().await?;
            return Ok(());
        }
        let updated = sqlx::query(
            "UPDATE notification_settings
             SET language    = ?1,
                 updated_at  = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = 1",
        )
        .bind(lang)
        .execute(&mut *tx)
        .await?;
        commit_notification_change(
            tx,
            updated.rows_affected(),
            "settings.notification.language",
            &serde_json::json!({ "language": lang }),
        )
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn admin_session_secret_is_persistent_unique_and_audited_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inv.db");
        let inv = SqliteInventory::open(&path).await.unwrap();
        let other_handle = SqliteInventory::open(&path).await.unwrap();
        let (first, second) = tokio::join!(
            inv.get_or_create_admin_session_secret(),
            other_handle.get_or_create_admin_session_secret(),
        );
        let secret = first.unwrap();
        assert_eq!(secret.len(), 43);
        assert!(
            secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        assert_eq!(secret, second.unwrap());
        inv.close().await;
        other_handle.close().await;
        let reopened = SqliteInventory::open(&path).await.unwrap();
        assert_eq!(
            secret,
            reopened.get_or_create_admin_session_secret().await.unwrap()
        );
        let audit = reopened.recent_audit(10).await.unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "admin.session_secret.create");
        assert_eq!(audit[0].payload, Some(serde_json::json!({})));
        assert!(!format!("{reopened:?}").contains(&secret));
        let other = SqliteInventory::open(&dir.path().join("other.db"))
            .await
            .unwrap();
        assert_ne!(
            secret,
            other.get_or_create_admin_session_secret().await.unwrap()
        );
    }

    #[tokio::test]
    async fn admin_session_secret_creation_rolls_back_if_audit_fails() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER reject_session_secret_audit BEFORE INSERT ON audit_log
             WHEN NEW.action = 'admin.session_secret.create'
             BEGIN SELECT RAISE(ABORT, 'test audit failure'); END",
        )
        .execute(&inv.pool)
        .await
        .unwrap();
        assert!(inv.get_or_create_admin_session_secret().await.is_err());
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_auth_settings")
            .fetch_one(&inv.pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        assert!(inv.recent_audit(10).await.unwrap().is_empty());
        sqlx::query("DROP TRIGGER reject_session_secret_audit")
            .execute(&inv.pool)
            .await
            .unwrap();
        assert_eq!(
            inv.get_or_create_admin_session_secret()
                .await
                .unwrap()
                .len(),
            43
        );
        assert_eq!(inv.recent_audit(10).await.unwrap().len(), 1);
    }
}
