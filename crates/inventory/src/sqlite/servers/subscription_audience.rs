use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};
use vpnctl_core::{ServerId, UserId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerSubscriptionAudience {
    AllGranted,
    /// A deleted account leaves the server restricted with no recipient.
    Restricted(Option<UserId>),
}

impl SqliteInventory {
    pub async fn get_server_subscription_audience(
        &self,
        server: &ServerId,
    ) -> Result<ServerSubscriptionAudience> {
        read_audience(&self.pool, server).await
    }

    pub async fn set_server_subscription_audience(
        &self,
        server: &ServerId,
        user: Option<&UserId>,
    ) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let previous = read_audience(&mut *tx, server).await?;
        let next = if let Some(user) = user {
            let eligible: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM grants g JOIN users u ON u.id = g.user_id
                     WHERE g.server_id = ?1 AND g.user_id = ?2 AND u.disabled = 0
                 )",
            )
            .bind(&server.0)
            .bind(&user.0)
            .fetch_one(&mut *tx)
            .await?;
            if !eligible {
                return Err(SqliteInventoryError::Invalid(
                    "Select an enabled user with a grant for this server".to_owned(),
                ));
            }
            ServerSubscriptionAudience::Restricted(Some(user.clone()))
        } else {
            ServerSubscriptionAudience::AllGranted
        };

        if previous != next {
            if let Some(user) = user {
                sqlx::query(
                    "INSERT INTO server_subscription_audience (server_id, user_id)
                     VALUES (?1, ?2)
                     ON CONFLICT(server_id) DO UPDATE SET user_id = excluded.user_id",
                )
                .bind(&server.0)
                .bind(&user.0)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("DELETE FROM server_subscription_audience WHERE server_id = ?1")
                    .bind(&server.0)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('admin', 'server.subscription_audience.set', ?1, ?2)",
            )
            .bind(&server.0)
            .bind(
                serde_json::json!({
                    "old": audit_audience(&previous),
                    "new": audit_audience(&next),
                })
                .to_string(),
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

async fn read_audience<'e>(
    executor: impl sqlx::SqliteExecutor<'e>,
    server: &ServerId,
) -> Result<ServerSubscriptionAudience> {
    let (restricted, user): (bool, Option<String>) = sqlx::query_as(
        "SELECT a.server_id IS NOT NULL, a.user_id
         FROM servers s
         LEFT JOIN server_subscription_audience a ON a.server_id = s.id
         WHERE s.id = ?1",
    )
    .bind(&server.0)
    .fetch_optional(executor)
    .await?
    .ok_or(SqliteInventoryError::ServerNotFound)?;
    Ok(if restricted {
        ServerSubscriptionAudience::Restricted(user.map(UserId))
    } else {
        ServerSubscriptionAudience::AllGranted
    })
}

fn audit_audience(audience: &ServerSubscriptionAudience) -> serde_json::Value {
    match audience {
        ServerSubscriptionAudience::AllGranted => serde_json::json!({"restricted": false}),
        ServerSubscriptionAudience::Restricted(user) => {
            serde_json::json!({"restricted": true, "user_id": user.as_ref().map(|id| &id.0)})
        }
    }
}
