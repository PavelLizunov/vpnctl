use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};
use vpnctl_core::ServerId;

impl SqliteInventory {
    pub async fn desktop_subscription_core(&self, server: &ServerId) -> Result<Option<String>> {
        sqlx::query_scalar("SELECT desktop_subscription_core FROM servers WHERE id = ?1")
            .bind(&server.0)
            .fetch_one(&self.pool)
            .await
            .map_err(Into::into)
    }

    /// Save the policy and report whether the server exists.
    pub async fn set_desktop_subscription_core(
        &self,
        server: &ServerId,
        core_version: Option<&str>,
    ) -> Result<bool> {
        if core_version.is_some_and(|version| !valid_core_version(version)) {
            return Err(SqliteInventoryError::Invalid(
                "enter a managed sing-box version such as 1.14.4-vpnctl.4".to_owned(),
            ));
        }
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let previous: Option<Option<String>> =
            sqlx::query_scalar("SELECT desktop_subscription_core FROM servers WHERE id = ?1")
                .bind(&server.0)
                .fetch_optional(&mut *transaction)
                .await?;
        let Some(previous) = previous else {
            return Ok(false);
        };
        if previous.as_deref() == core_version {
            transaction.commit().await?;
            return Ok(true);
        }
        sqlx::query("UPDATE servers SET desktop_subscription_core = ?1 WHERE id = ?2")
            .bind(core_version)
            .bind(&server.0)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin', 'server.desktop_subscription.set', ?1, ?2)",
        )
        .bind(&server.0)
        .bind(serde_json::json!({"old": previous, "new": core_version}).to_string())
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(true)
    }
}

struct CoreVersion {
    major: u32,
    minor: u32,
    patch: u32,
    revision: u32,
}

impl CoreVersion {
    fn numbers(self) -> (u32, u32, u32, u32) {
        (self.major, self.minor, self.patch, self.revision)
    }
}

fn canonical_number(value: &str) -> bool {
    value.as_bytes().iter().all(u8::is_ascii_digit)
        && (!value.starts_with('0') || value.len() == 1)
        && value.parse::<u32>().is_ok()
}

fn canonical_base_component(value: &str) -> Option<u32> {
    if !canonical_number(value) {
        return None;
    }
    let number = value.parse::<u32>().ok()?;
    i32::try_from(number).is_ok().then_some(number)
}

fn parse_core_version(version: &str) -> Option<CoreVersion> {
    let (base, revision) = version.split_once("-vpnctl.")?;
    let mut components = base.split('.');
    let major = canonical_base_component(components.next()?)?;
    let minor = canonical_base_component(components.next()?)?;
    let patch = canonical_base_component(components.next()?)?;
    if components.next().is_some() || !canonical_number(revision) || revision == "0" {
        return None;
    }
    let revision = revision.parse::<u32>().ok()?;
    Some(CoreVersion {
        major,
        minor,
        patch,
        revision,
    })
}

fn valid_core_version(version: &str) -> bool {
    parse_core_version(version).is_some()
}

/// True when `candidate` is at least `minimum` in the canonical
/// `major.minor.patch-vpnctl.revision` order. Malformed values on either side
/// fail closed so a node with a policy is never offered to an unrecognised client.
pub(crate) fn managed_core_at_least(candidate: &str, minimum: &str) -> bool {
    match (parse_core_version(candidate), parse_core_version(minimum)) {
        (Some(candidate), Some(minimum)) => candidate.numbers() >= minimum.numbers(),
        _ => false,
    }
}
