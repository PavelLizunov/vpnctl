use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use vpnctl_core::{Server, ServerId};

// Operational metadata belongs to the server and must disappear with it.
// Keep this reserved key out of protocol inputs and generic secret edits.
pub(crate) const PAUSED: &str = "ops.maintenance_paused";
pub(super) const RESUMED: &str = "ops.maintenance_resumed";

pub(crate) fn check_secret_name(name: &str) -> Result<()> {
    if matches!(name, PAUSED | RESUMED) {
        return Err(SqliteInventoryError::Invalid(
            "Use the maintenance action to change this setting".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn is_paused(conn: &mut sqlx::SqliteConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM server_secrets WHERE server_id = ? AND key = ?)",
    )
    .bind(id)
    .bind(PAUSED)
    .fetch_one(conn)
    .await?)
}

pub(crate) async fn require_active(conn: &mut sqlx::SqliteConnection, id: &ServerId) -> Result<()> {
    if is_paused(conn, &id.0).await? {
        return Err(SqliteInventoryError::Invalid(
            "Server maintenance is paused".into(),
        ));
    }
    Ok(())
}

async fn require_endpoint(
    conn: &mut sqlx::SqliteConnection,
    server: &Server,
    vpn_exit: bool,
) -> Result<()> {
    let same: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM servers WHERE id = ? AND (NOT ? OR role = 'vpn-exit')
             AND address = ? AND ssh_port = ? AND ssh_user = ?
             AND trusted_host_fingerprint IS ? AND jump_via IS ?)",
    )
    .bind(&server.id.0)
    .bind(vpn_exit)
    .bind(&server.address)
    .bind(i64::from(server.ssh_port))
    .bind(&server.ssh_user)
    .bind(server.trusted_host_fingerprint.as_deref())
    .bind(server.jump_via.as_ref().map(|id| &id.0))
    .fetch_one(conn)
    .await?;
    if !same {
        return Err(SqliteInventoryError::Invalid(
            "Server or SSH route changed".into(),
        ));
    }
    Ok(())
}

// Only a successful deployment of the current configuration after resume
// can release a hidden protocol. Keep this digest private and outside the
// revision itself, including across process restarts and history cleanup.
pub(super) fn revision_tag(revision: &str) -> String {
    format!("{:x}", Sha256::digest(revision.as_bytes()))
}

async fn needs_deploy(conn: &mut sqlx::SqliteConnection, id: &ServerId) -> Result<bool> {
    let deployed: Option<String> =
        sqlx::query_scalar("SELECT value FROM server_secrets WHERE server_id = ? AND key = ?")
            .bind(&id.0)
            .bind(RESUMED)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(deployed) = deployed else {
        return Ok(false);
    };
    if deployed.is_empty() {
        return Ok(true);
    }
    let current: String = sqlx::query_scalar(super::DEPLOY_INPUT_REVISION_SQL)
        .bind(&id.0)
        .fetch_one(conn)
        .await?;
    Ok(deployed != revision_tag(&current))
}

pub(super) async fn require_publishable(
    conn: &mut sqlx::SqliteConnection,
    id: &ServerId,
) -> Result<()> {
    require_active(conn, id).await?;
    if needs_deploy(conn, id).await? {
        return Err(SqliteInventoryError::Invalid(
            "Apply the latest server configuration before publishing protocols".into(),
        ));
    }
    Ok(())
}

// Shared between the setup page and the write transaction. Never depend
// solely on a previous eligibility result from the web form.
async fn maintenance_in_use(conn: &mut sqlx::SqliteConnection, id: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM server_protocols WHERE server_id = ?1
                       AND (hidden = 0 OR protocol_id IN ('turnrelay', 'turnrelay-relay')))
            OR EXISTS(SELECT 1 FROM servers WHERE jump_via = ?1 OR client_detour_via = ?1
                      OR (id = ?1 AND (client_detour_via IS NOT NULL OR trim(display_name) LIKE '% Mobile')))
            OR EXISTS(SELECT 1 FROM notification_settings WHERE proxy_via_server_id = ?1)
            OR EXISTS(SELECT 1 FROM serverscamp_replacements WHERE server_id = ?1 AND (active = 1 OR held = 1))
            OR EXISTS(SELECT 1 FROM serverscamp_auto_policies WHERE server_id = ?1 AND data IS NOT NULL)",
    )
    .bind(id)
    .fetch_one(conn)
    .await?)
}

impl SqliteInventory {
    pub async fn resume_needs_deploy(&self, id: &ServerId) -> Result<bool> {
        let mut conn = self.pool.acquire().await?;
        needs_deploy(&mut conn, id).await
    }

    pub async fn maintenance_in_use(&self, id: &ServerId) -> Result<bool> {
        let mut conn = self.pool.acquire().await?;
        maintenance_in_use(&mut conn, &id.0).await
    }

    pub async fn maintenance_paused(&self, id: &ServerId) -> Result<bool> {
        let mut conn = self.pool.acquire().await?;
        is_paused(&mut conn, &id.0).await
    }

    pub async fn paused_server_ids(&self) -> Result<HashSet<ServerId>> {
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT server_id FROM server_secrets WHERE key = ?")
                .bind(PAUSED)
                .fetch_all(&self.pool)
                .await?;
        Ok(ids.into_iter().map(ServerId).collect())
    }

    async fn scheduled_servers(&self, fleet_only: bool) -> Result<Vec<Server>> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT s.id FROM servers s WHERE (NOT ?1 OR s.role = 'vpn-exit')
               AND NOT EXISTS (SELECT 1 FROM server_secrets m
                               WHERE m.server_id IN (s.id, s.jump_via) AND m.key = ?2)
             ORDER BY s.id",
        )
        .bind(fleet_only)
        .bind(PAUSED)
        .fetch_all(&self.pool)
        .await?;
        self.get_servers_batch(&ids.into_iter().map(ServerId).collect::<Vec<_>>())
            .await
    }

    pub async fn list_scheduled_servers(&self) -> Result<Vec<Server>> {
        self.scheduled_servers(false).await
    }

    pub async fn list_scheduled_fleet_servers(&self) -> Result<Vec<Server>> {
        self.scheduled_servers(true).await
    }

    /// The caller holds the node operation lock and verifies the pinned route
    /// before resuming. Never apply that observation to a different endpoint.
    pub async fn set_maintenance_paused_as(
        &self,
        actor: &str,
        expected: &Server,
        gateway: Option<&Server>,
        paused: bool,
    ) -> Result<bool> {
        if expected
            .trusted_host_fingerprint
            .as_deref()
            .and_then(vpnctl_host_fingerprint::canonicalize_sha256)
            .is_none()
            || expected.jump_via.as_ref() != gateway.map(|peer| &peer.id)
        {
            return Err(SqliteInventoryError::Invalid(
                "A pinned SSH route is required for maintenance".into(),
            ));
        }
        crate::jump_resolver::resolve_jump_host(expected, gateway)
            .map_err(|e| SqliteInventoryError::Invalid(e.to_string()))?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let id = &expected.id.0;
        require_endpoint(&mut tx, expected, true).await?;
        if let Some(peer) = gateway {
            require_endpoint(&mut tx, peer, false).await?;
            require_active(&mut tx, &peer.id).await?;
        }
        if paused && maintenance_in_use(&mut tx, id).await? {
            return Err(SqliteInventoryError::Invalid(
                "Hide all protocols and remove active dependencies before pausing".into(),
            ));
        }
        let (sql, action) = if paused {
            (
                "INSERT INTO server_secrets (server_id, key, value) VALUES (?1, ?2, '1')
              ON CONFLICT(server_id, key) DO NOTHING",
                "server.maintenance.pause",
            )
        } else {
            (
                "DELETE FROM server_secrets WHERE server_id = ?1 AND key = ?2",
                "server.maintenance.resume",
            )
        };
        let changed = sqlx::query(sql)
            .bind(id)
            .bind(PAUSED)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            != 0;
        if changed {
            if !paused {
                sqlx::query(
                    "INSERT INTO server_secrets (server_id, key, value) VALUES (?, ?, '')
                     ON CONFLICT(server_id, key) DO UPDATE SET value = ''",
                )
                .bind(id)
                .bind(RESUMED)
                .execute(&mut *tx)
                .await?;
            }
            let audit =
                sqlx::query("INSERT INTO audit_log (actor, action, target) VALUES (?, ?, ?)")
                    .bind(actor)
                    .bind(action)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            if audit.rows_affected() != 1 {
                return Err(SqliteInventoryError::Invalid(
                    "Maintenance change could not be audited".into(),
                ));
            }
        }
        tx.commit().await?;
        Ok(changed)
    }
}
