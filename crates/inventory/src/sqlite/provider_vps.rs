use std::fmt;

use vpnctl_core::ServerId;

use super::{Result, SqliteInventory, SqliteInventoryError};

const ORDER_SELECT: &str = "SELECT id, provider, account, data, active, server_id, provider_vps_id FROM provider_vps_orders";

#[derive(Clone, PartialEq, Eq)]
pub struct ProviderVpsOrder {
    pub id: String,
    pub provider: String,
    pub account: String,
    pub data: String,
    pub active: bool,
    pub server_id: Option<ServerId>,
    pub provider_vps_id: Option<String>,
}

impl fmt::Debug for ProviderVpsOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderVpsOrder")
            .field("provider", &self.provider)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    provider: String,
    account: String,
    data: String,
    active: bool,
    server_id: Option<String>,
    provider_vps_id: Option<String>,
}

impl From<Row> for ProviderVpsOrder {
    fn from(row: Row) -> Self {
        Self {
            id: row.id,
            provider: row.provider,
            account: row.account,
            data: row.data,
            active: row.active,
            server_id: row.server_id.map(ServerId),
            provider_vps_id: row.provider_vps_id,
        }
    }
}

impl ProviderVpsOrder {
    fn validate(&self) -> Result<()> {
        let id = self.id.as_bytes();
        if id.len() != 36
            || id[14] != b'4'
            || !matches!(id[19], b'8' | b'9' | b'a' | b'b')
            || id.iter().any(u8::is_ascii_uppercase)
            || !vpnctl_crypto::is_valid_uuid(&self.id)
        {
            return Err(SqliteInventoryError::Invalid(
                "Provider VPS order ID must be a canonical version 4 UUID.".into(),
            ));
        }
        if !matches!(self.provider.as_str(), "clouding" | "serverspace")
            || self.account.trim().is_empty()
        {
            return Err(SqliteInventoryError::Invalid(
                "Provider VPS order requires a supported provider and account.".into(),
            ));
        }
        if self
            .provider_vps_id
            .as_deref()
            .is_some_and(|id| id.trim().is_empty())
            || (self.server_id.is_some() && self.provider_vps_id.is_none())
        {
            return Err(SqliteInventoryError::Invalid(
                "Provider VPS order requires an exact resource ID to bind a server.".into(),
            ));
        }
        Ok(())
    }

    fn can_update(&self, current: &Self) -> bool {
        self.provider == current.provider
            && self.account == current.account
            && (current.active || !self.active)
            && (current.server_id.is_none() || current.server_id == self.server_id)
            && (current.provider_vps_id.is_none()
                || current.provider_vps_id == self.provider_vps_id)
    }
}

impl SqliteInventory {
    pub async fn provider_vps_order(&self, id: &str) -> Result<Option<ProviderVpsOrder>> {
        let sql = format!("{ORDER_SELECT} WHERE id = ?1");
        Ok(sqlx::query_as::<_, Row>(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .map(Into::into))
    }

    pub async fn active_provider_vps_orders(&self) -> Result<Vec<ProviderVpsOrder>> {
        let sql = format!("{ORDER_SELECT} WHERE active = 1 ORDER BY id");
        Ok(sqlx::query_as::<_, Row>(&sql)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// Insert a new order with `None` or update an order whose data matches `prior_data`.
    /// Exact insertion replays and matching no-ops return `true` without a write.
    /// Stale comparisons, forbidden transitions, and uniqueness conflicts return `false`.
    pub async fn save_provider_vps_order(
        &self,
        order: &ProviderVpsOrder,
        prior_data: Option<&str>,
    ) -> Result<bool> {
        order.validate()?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let sql = format!("{ORDER_SELECT} WHERE id = ?1");
        let current = sqlx::query_as::<_, Row>(&sql)
            .bind(&order.id)
            .fetch_optional(&mut *tx)
            .await?
            .map(ProviderVpsOrder::from);
        if current.as_ref() == Some(order) {
            return Ok(prior_data.is_none_or(|prior| prior == order.data));
        }
        if current.as_ref().map(|row| row.data.as_str()) != prior_data
            || current
                .as_ref()
                .is_some_and(|current| !order.can_update(current))
        {
            return Ok(false);
        }

        let result = sqlx::query(
            "INSERT INTO provider_vps_orders (id, provider, account, data, active, server_id, provider_vps_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, active = excluded.active,
                 server_id = excluded.server_id, provider_vps_id = excluded.provider_vps_id",
        )
        .bind(&order.id)
        .bind(&order.provider)
        .bind(&order.account)
        .bind(&order.data)
        .bind(order.active)
        .bind(order.server_id.as_ref().map(|id| id.0.as_str()))
        .bind(order.provider_vps_id.as_deref())
        .execute(&mut *tx)
        .await;
        match result {
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => return Ok(false),
            result => result?,
        };

        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin',
                 CASE WHEN ?3 AND json_extract(?4, '$.phase') = 'operator_closed'
                      THEN 'server.provider_vps.order.operator_closed'
                      ELSE 'server.provider_vps.order' END, ?1, ?2)",
        )
        .bind(&order.id)
        .bind(
            serde_json::json!({
                "provider": order.provider,
                "active": order.active,
                "server_linked": order.server_id.is_some(),
                "resource_recorded": order.provider_vps_id.is_some(),
            })
            .to_string(),
        )
        .bind(current.is_some_and(|row| row.active) && !order.active)
        .bind(&order.data)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}
