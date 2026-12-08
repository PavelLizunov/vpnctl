use sha2::{Digest, Sha256};
use vpnctl_core::{User, UserId};

use crate::sqlite::base::SqliteInventory;
use crate::sqlite::models::{Result, SqliteInventoryError};
use crate::sqlite::users::crud::row_to_user;

/// Prefix of a stable, inference-only P100 access token.
pub const P100_TOKEN_PREFIX: &str = "p100_v1_";

/// The suffix is the URL-safe 32-byte token produced by `gen_sub_token`.
const P100_TOKEN_LEN: usize = 51;

/// Accept only the exact shape minted by [`SqliteInventory::issue_p100_token`].
pub fn is_p100_token(value: &str) -> bool {
    value.len() == P100_TOKEN_LEN
        && value.starts_with(P100_TOKEN_PREFIX)
        && value[P100_TOKEN_PREFIX.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn token_hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

pub enum ScopedSubscriptionState {
    Disabled,
    Lapsed,
    Active {
        subscription: Option<String>,
        device: Option<String>,
    },
}

impl std::fmt::Debug for ScopedSubscriptionState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScopedSubscriptionState")
            .finish_non_exhaustive()
    }
}

impl SqliteInventory {
    /// Whether the account may use P100 right now.
    ///
    /// Entitlement is the same current inventory account that
    /// `authorized_account` resolves for guided setup: an active user is
    /// eligible with an admin/personally issued VPNRouter subscription or
    /// device, with or without a Boosty link. A Boosty-linked user stays
    /// enabled during the configurable grace period, but
    /// `boosty_lapsed_since` is already written by reconciliation. P100 is
    /// stricter than VPN access: any observed lapse blocks it until the next
    /// successful reconciliation clears the timestamp. This is the persistent
    /// signal behind `lapsed_pending`; admin-issued subscriptions are not
    /// limited to a Boosty payment check.
    pub async fn p100_subscription_active(&self, user: &UserId) -> Result<bool> {
        let row: Option<(i64, Option<i64>)> =
            sqlx::query_as("SELECT disabled, boosty_lapsed_since FROM users WHERE id = ?1")
                .bind(&user.0)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.is_some_and(|(disabled, lapsed_since)| disabled == 0 && lapsed_since.is_none()))
    }

    pub async fn scoped_subscription_state(
        &self,
        user: &UserId,
    ) -> Result<Option<ScopedSubscriptionState>> {
        type IdentityRow = (i64, Option<i64>, Option<String>, Option<String>);
        let row: Option<IdentityRow> = sqlx::query_as(
            "SELECT disabled, boosty_lapsed_since, sub_token, vpn_router_device_id FROM users WHERE id = ?1",
        )
        .bind(&user.0)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|(disabled, lapsed, subscription, device)| {
            if disabled != 0 {
                ScopedSubscriptionState::Disabled
            } else if lapsed.is_some() {
                ScopedSubscriptionState::Lapsed
            } else {
                ScopedSubscriptionState::Active {
                    subscription,
                    device,
                }
            }
        }))
    }

    /// Account-id form used by the Telegram request route. Missing users fail
    /// closed. Non-NULL `boosty_lapsed_since` is the persistent signal behind
    /// `lapsed_pending`; it is set even when reconciliation leaves the user
    /// enabled (EnableOnly mode / grace period).
    pub async fn suflyor_p100_subscription_lapsed(&self, account_id: &str) -> Result<bool> {
        let row: Option<Option<i64>> =
            sqlx::query_scalar("SELECT boosty_lapsed_since FROM users WHERE id = ?1")
                .bind(account_id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(match row {
            Some(Some(_)) => true,
            Some(None) => false,
            None => true,
        })
    }

    pub async fn p100_token_for_user(&self, user: &UserId) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar("SELECT token FROM p100_tokens WHERE user_id = ?1")
                .bind(&user.0)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Return the stable token for `user`, minting it once if needed.
    pub async fn issue_p100_token(&self, user: &UserId) -> Result<String> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(token) = sqlx::query_scalar("SELECT token FROM p100_tokens WHERE user_id = ?1")
            .bind(&user.0)
            .fetch_optional(&mut *tx)
            .await?
        {
            tx.commit().await?;
            return Ok(token);
        }
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = ?1")
            .bind(&user.0)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(SqliteInventoryError::Invalid(format!(
                "no such user: {}",
                user.0
            )));
        }
        let token = format!(
            "{P100_TOKEN_PREFIX}{}",
            vpnctl_crypto::gen_sub_token().map_err(SqliteInventoryError::CryptoIo)?
        );
        sqlx::query("INSERT INTO p100_tokens (user_id, token_hash, token) VALUES (?1, ?2, ?3)")
            .bind(&user.0)
            .bind(token_hash(&token))
            .bind(&token)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('system', 'p100.token.issue', ?1, '{}')",
        )
        .bind(&user.0)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(token)
    }

    pub async fn find_user_by_p100_token(&self, token: &str) -> Result<Option<User>> {
        if !is_p100_token(token) {
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT u.id, u.uuid, u.tuic_password, u.wireguard_pubkey, u.wireguard_private,
                    u.sub_token, u.vpn_router_device_id, u.disabled
               FROM p100_tokens t
               INNER JOIN users u ON u.id = t.user_id
              WHERE t.token_hash = ?1",
        )
        .bind(token_hash(token))
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_user).transpose()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_user() -> User {
        User {
            id: UserId("p100-user".into()),
            uuid: "p100-uuid".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        }
    }

    async fn fresh() -> (tempfile::TempDir, SqliteInventory) {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        (dir, inv)
    }

    #[test]
    fn token_shape_is_exact_and_url_safe() {
        let token = format!("{P100_TOKEN_PREFIX}{}", "a".repeat(43));
        assert!(is_p100_token(&token));
        assert!(!is_p100_token("a".repeat(43).as_str()));
        assert!(!is_p100_token(&format!(
            "{P100_TOKEN_PREFIX}{}",
            "a".repeat(42)
        )));
        assert!(!is_p100_token(&format!(
            "{P100_TOKEN_PREFIX}{}",
            "a".repeat(44)
        )));
        assert!(!is_p100_token(&format!(
            "{P100_TOKEN_PREFIX}{}",
            "a".repeat(42) + "!"
        )));
    }

    #[tokio::test]
    async fn token_is_stable_scoped_and_removed_with_the_user() {
        let (_dir, inv) = fresh().await;
        let user = sample_user();
        inv.add_user(&user).await.unwrap();

        let first = inv.issue_p100_token(&user.id).await.unwrap();
        let second = inv.issue_p100_token(&user.id).await.unwrap();
        assert_eq!(first, second);
        assert!(is_p100_token(&first));
        assert_eq!(
            inv.find_user_by_p100_token(&first)
                .await
                .unwrap()
                .unwrap()
                .id,
            user.id
        );

        let stored = inv.get_user(&user.id).await.unwrap().unwrap();
        let sub_token = stored.sub_token.unwrap();
        assert!(
            inv.find_user_by_p100_token(&sub_token)
                .await
                .unwrap()
                .is_none(),
            "a subscription token must never authorize P100 inference"
        );

        inv.remove_user(&user.id).await.unwrap();
        assert!(inv.find_user_by_p100_token(&first).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_observed_boosty_lapse_blocks_p100_even_while_enabled() {
        let (_dir, inv) = fresh().await;
        let user = sample_user();
        inv.add_user(&user).await.unwrap();
        inv.link_boosty_subscriber(&user.id, 100).await.unwrap();
        assert!(inv.p100_subscription_active(&user.id).await.unwrap());

        inv.observe_boosty_lapse(&user.id, Some(1_234))
            .await
            .unwrap();
        assert!(!inv.p100_subscription_active(&user.id).await.unwrap());
        assert!(
            inv.suflyor_p100_subscription_lapsed(&user.id.0)
                .await
                .unwrap()
        );

        inv.observe_boosty_lapse(&user.id, None).await.unwrap();
        assert!(inv.p100_subscription_active(&user.id).await.unwrap());
        assert!(
            !inv.suflyor_p100_subscription_lapsed(&user.id.0)
                .await
                .unwrap()
        );

        inv.set_user_disabled(&user.id, true).await.unwrap();
        assert!(!inv.p100_subscription_active(&user.id).await.unwrap());
    }
}
