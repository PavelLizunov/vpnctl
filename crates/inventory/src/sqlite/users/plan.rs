use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};
use std::collections::HashSet;
use vpnctl_core::UserId;

/// Describes which accounts may receive VPN grants. AI access itself is external.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessPlan {
    Vpn,
    VpnAi,
    Ai,
}

impl AccessPlan {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "vpn" => Ok(Self::Vpn),
            "vpn_ai" => Ok(Self::VpnAi),
            "ai" => Ok(Self::Ai),
            _ => Err(SqliteInventoryError::Invalid("Unknown access plan".into())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vpn => "vpn",
            Self::VpnAi => "vpn_ai",
            Self::Ai => "ai",
        }
    }
}

impl SqliteInventory {
    pub async fn ai_only_users(&self) -> Result<HashSet<UserId>> {
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM users WHERE access_plan='ai'")
            .fetch_all(&self.pool)
            .await?;
        Ok(ids.into_iter().map(UserId).collect())
    }

    pub async fn user_access_plan(&self, user: &UserId) -> Result<Option<AccessPlan>> {
        let raw: Option<String> = sqlx::query_scalar("SELECT access_plan FROM users WHERE id=?1")
            .bind(&user.0)
            .fetch_optional(&self.pool)
            .await?;
        raw.as_deref().map(AccessPlan::parse).transpose()
    }

    /// Require a separate, explicit revoke so a plan edit never leaves a VPN
    /// deployment pending without showing the operator what must be applied.
    pub async fn set_user_access_plan(
        &self,
        user: &UserId,
        plan: AccessPlan,
        actor: &str,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current: Option<String> =
            sqlx::query_scalar("SELECT access_plan FROM users WHERE id=?1")
                .bind(&user.0)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(previous) = current else {
            return Ok(false);
        };
        if previous != plan.as_str() {
            if plan == AccessPlan::Ai
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM grants WHERE user_id=?1)",
                )
                .bind(&user.0)
                .fetch_one(&mut *tx)
                .await?
            {
                return Err(SqliteInventoryError::Invalid(
                    "Revoke VPN access on all servers first".into(),
                ));
            }
            sqlx::query("UPDATE users SET access_plan=?2 WHERE id=?1")
                .bind(&user.0)
                .bind(plan.as_str())
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO audit_log (actor,action,target,payload)
                VALUES (?1,'user.access_plan.set',?2,json_object('from',?3,'to',?4))",
            )
            .bind(actor)
            .bind(&user.0)
            .bind(previous)
            .bind(plan.as_str())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}
