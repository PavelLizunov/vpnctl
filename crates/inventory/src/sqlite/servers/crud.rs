use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError, escape_like, map_unique};
use sqlx::Row;
use std::collections::{HashMap, HashSet};
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};

impl SqliteInventory {
    /// Low-level insertion for imports and existing inventory fixtures.
    pub async fn add_server(&self, s: &Server) -> Result<()> {
        self.insert_server(s, None, &[], None, false).await
    }

    /// Register a node once, checking its canonical address and auditing atomically.
    pub async fn register_server(&self, s: &Server, actor: &str) -> Result<()> {
        self.register_server_with_secrets(s, actor, &[]).await
    }

    /// Register a node and its initial server settings in the same transaction.
    pub async fn register_server_with_secrets(
        &self,
        s: &Server,
        actor: &str,
        values: &[(&str, &str)],
    ) -> Result<()> {
        self.insert_server(s, Some(actor), values, None, false)
            .await
    }

    /// Register a server with its initial protocols hidden from client delivery.
    pub async fn register_unlisted_server_with_secrets(
        &self,
        s: &Server,
        actor: &str,
        values: &[(&str, &str)],
    ) -> Result<()> {
        self.insert_server(s, Some(actor), values, None, true).await
    }

    pub async fn register_server_with_identity(
        &self,
        s: &Server,
        actor: &str,
        values: &[(&str, &str)],
        callsign: &str,
    ) -> Result<()> {
        self.claim_server_callsign(&s.id, callsign)
            .await?
            .register(s, actor, values)
            .await
    }

    pub(super) async fn insert_server(
        &self,
        s: &Server,
        registration_actor: Option<&str>,
        values: &[(&str, &str)],
        callsign: Option<&str>,
        protocols_hidden: bool,
    ) -> Result<()> {
        let literal_ip = s.address.parse::<std::net::IpAddr>().ok();
        let addresses = if callsign.is_some() && literal_ip.is_none() {
            let address = s.address.clone();
            tokio::task::spawn_blocking(move || super::address::resolve_ips(&address))
                .await
                .map_err(|error| {
                    SqliteInventoryError::Invalid(format!("resolve server address: {error}"))
                })?
                .filter(|ips| !ips.is_empty())
                .ok_or_else(|| {
                    SqliteInventoryError::Invalid("cannot resolve the server hostname".into())
                })?
        } else {
            literal_ip.into_iter().collect()
        };
        let _legacy_id_guard = if callsign.is_none() {
            super::callsigns::canonical_callsign(&s.id.0)
                .map(|word| self.lock_callsign(word))
                .transpose()?
        } else {
            None
        };
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if registration_actor.is_some()
            && let Some(existing) =
                super::address::server_id_for_address_on(&mut tx, &s.address).await?
        {
            return Err(SqliteInventoryError::AlreadyExists(format!(
                "address '{}' registered to server '{existing}'",
                s.address
            )));
        }
        let hoster = if let Some(name) = callsign {
            super::callsigns::check_available(&mut tx, name, None).await?;
            super::validate_server_hoster(&s.hoster)?
        } else {
            &s.hoster
        };
        if super::callsigns::canonical_callsign(&s.id.0).is_some() {
            super::callsigns::check_available(&mut tx, &s.id.0, None).await?;
        }
        // Registration takes the schema default for automatic subscription suppression.
        if let Some(jump) = &s.jump_via {
            super::maintenance::require_active(&mut tx, jump).await?;
        }
        let res = sqlx::query(
            "INSERT INTO servers (id, address, ssh_port, ssh_user, hoster, jump_via, trusted_host_fingerprint, usage_coefficient, display_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&s.id.0)
        .bind(&s.address)
        .bind(i64::from(s.ssh_port))
        .bind(&s.ssh_user)
        .bind(hoster)
        .bind(s.jump_via.as_ref().map(|v| v.0.clone()))
        .bind(&s.trusted_host_fingerprint)
        .bind(s.usage_coefficient)
        .bind(callsign)
        .execute(&mut *tx)
        .await;
        map_unique(res, format!("server {}", s.id.0))?;

        for kid in &s.kernels {
            sqlx::query("INSERT INTO server_kernels (server_id, kernel_id) VALUES (?1, ?2)")
                .bind(&s.id.0)
                .bind(&kid.0)
                .execute(&mut *tx)
                .await?;
        }

        for proto in &s.enabled_protocols {
            sqlx::query(
                "INSERT INTO server_protocols (server_id, protocol_id, hidden) VALUES (?1, ?2, ?3)",
            )
            .bind(&s.id.0)
            .bind(&proto.0)
            .bind(protocols_hidden)
            .execute(&mut *tx)
            .await?;
        }

        for ip in addresses {
            sqlx::query(
                "INSERT OR IGNORE INTO server_resolved_addresses (server_id, address) VALUES (?1, ?2)",
            )
            .bind(&s.id.0)
            .bind(ip.to_string())
            .execute(&mut *tx)
            .await?;
        }

        if !s.address.is_empty() {
            sqlx::query(
                "UPDATE sub_access_log SET is_vpn_egress = 1
                 WHERE is_vpn_egress = 0
                   AND (ip = ?1 OR ip IN
                        (SELECT address FROM server_resolved_addresses WHERE server_id = ?2))",
            )
            .bind(&s.address)
            .bind(&s.id.0)
            .execute(&mut *tx)
            .await?;
        }

        for (key, value) in values {
            super::maintenance::check_secret_name(key)?;
            sqlx::query("INSERT INTO server_secrets (server_id, key, value) VALUES (?1, ?2, ?3)")
                .bind(&s.id.0)
                .bind(*key)
                .bind(*value)
                .execute(&mut *tx)
                .await?;
        }

        if let Some(actor) = registration_actor {
            let mut payload = serde_json::json!({ "address": s.address });
            if let Some(name) = callsign {
                payload["display_name"] = name.into();
                payload["hoster"] = hoster.into();
            }
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES (?1, 'server.register', ?2, ?3)",
            )
            .bind(actor)
            .bind(&s.id.0)
            .bind(payload.to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        if callsign.is_none() && literal_ip.is_none() {
            self.refresh_server_resolved_addresses().await?;
        }
        Ok(())
    }

    pub async fn resolve_jump_host(
        &self,
        target: &Server,
    ) -> Result<Option<vpnctl_core::PinnedJumpRoute>> {
        let mut conn = self.pool.acquire().await?;
        super::maintenance::require_active(&mut conn, &target.id).await?;
        if let Some(jump_id) = &target.jump_via {
            super::maintenance::require_active(&mut conn, jump_id).await?;
        }
        drop(conn);
        let jump_record = if let Some(ref jump_id) = target.jump_via {
            self.get_server(jump_id).await?
        } else {
            None
        };
        crate::jump_resolver::resolve_jump_host(target, jump_record.as_ref())
            .map_err(|e| SqliteInventoryError::Invalid(e.to_string()))
    }

    pub async fn get_server(&self, id: &ServerId) -> Result<Option<Server>> {
        let servers = self.get_servers_batch(std::slice::from_ref(id)).await?;
        Ok(servers.into_iter().next())
    }

    pub async fn get_servers_batch(&self, server_ids: &[ServerId]) -> Result<Vec<Server>> {
        if server_ids.is_empty() {
            return Ok(Vec::new());
        }

        let mut unique_ids = Vec::with_capacity(server_ids.len());
        let mut seen = HashSet::with_capacity(server_ids.len());
        for id in server_ids {
            if seen.insert(&id.0) {
                unique_ids.push(&id.0);
            }
        }

        let placeholders = (1..=unique_ids.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");

        let server_sql = format!(
            "SELECT id, address, ssh_port, ssh_user, hoster, jump_via, trusted_host_fingerprint, usage_coefficient
             FROM servers WHERE id IN ({placeholders})"
        );

        let mut server_query = sqlx::query(&server_sql);
        for &uid in &unique_ids {
            server_query = server_query.bind(uid);
        }

        let server_rows = server_query.fetch_all(&self.pool).await?;
        if server_rows.is_empty() {
            return Ok(Vec::new());
        }

        let proto_sql = format!(
            "SELECT server_id, protocol_id FROM server_protocols WHERE server_id IN ({placeholders}) ORDER BY server_id, protocol_id"
        );
        let kernel_sql = format!(
            "SELECT server_id, kernel_id FROM server_kernels WHERE server_id IN ({placeholders}) ORDER BY server_id, kernel_id"
        );

        let mut proto_query = sqlx::query(&proto_sql);
        let mut kernel_query = sqlx::query(&kernel_sql);

        for &uid in &unique_ids {
            proto_query = proto_query.bind(uid);
            kernel_query = kernel_query.bind(uid);
        }

        let proto_rows = proto_query.fetch_all(&self.pool).await?;
        let kernel_rows = kernel_query.fetch_all(&self.pool).await?;

        let mut proto_map: HashMap<ServerId, Vec<ProtocolId>> = HashMap::new();
        for r in proto_rows {
            let sid = ServerId(r.try_get("server_id")?);
            let pid = ProtocolId(r.try_get("protocol_id")?);
            proto_map.entry(sid).or_default().push(pid);
        }

        let mut kernel_map: HashMap<ServerId, Vec<KernelId>> = HashMap::new();
        for r in kernel_rows {
            let sid = ServerId(r.try_get("server_id")?);
            let kid = KernelId(r.try_get("kernel_id")?);
            kernel_map.entry(sid).or_default().push(kid);
        }

        let mut server_map: HashMap<ServerId, Server> = HashMap::with_capacity(server_rows.len());
        for row in server_rows {
            let sid_str: String = row.try_get("id")?;
            let sid = ServerId(sid_str);
            let protocols = proto_map.remove(&sid).unwrap_or_default();
            let kernels = kernel_map.remove(&sid).unwrap_or_default();
            let s = Server {
                id: sid.clone(),
                address: row.try_get("address")?,
                ssh_port: u16::try_from(row.try_get::<i64, _>("ssh_port")?).map_err(|_| {
                    SqliteInventoryError::Invalid("ssh_port out of u16 range".into())
                })?,
                ssh_user: row.try_get("ssh_user")?,
                kernels,
                enabled_protocols: protocols,
                trusted_host_fingerprint: row.try_get("trusted_host_fingerprint")?,
                hoster: row.try_get("hoster")?,
                jump_via: row.try_get::<Option<String>, _>("jump_via")?.map(ServerId),
                usage_coefficient: row.try_get("usage_coefficient")?,
            };
            server_map.insert(sid, s);
        }

        let mut out = Vec::with_capacity(server_ids.len());
        for id in server_ids {
            if let Some(s) = server_map.get(id) {
                out.push(s.clone());
            }
        }
        Ok(out)
    }

    pub async fn list_servers(&self) -> Result<Vec<Server>> {
        let rows = sqlx::query("SELECT id FROM servers ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
        let sids: Vec<ServerId> = rows
            .into_iter()
            .map(|r| r.try_get::<String, _>("id").map(ServerId))
            .collect::<std::result::Result<_, _>>()?;
        self.get_servers_batch(&sids).await
    }

    pub async fn remove_server(&self, id: &ServerId) -> Result<()> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let replacement: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM serverscamp_replacements WHERE server_id = ?1 AND active = 1)",
        )
        .bind(&id.0)
        .fetch_one(&mut *tx)
        .await?;
        if replacement {
            return Err(SqliteInventoryError::Invalid(
                "A ServersCamp replacement is in progress. Open the replacement status first."
                    .into(),
            ));
        }
        let dependents = sqlx::query_scalar::<_, String>(
            "SELECT id FROM servers WHERE client_detour_via = ?1 ORDER BY id",
        )
        .bind(&id.0)
        .fetch_all(&mut *tx)
        .await?;
        if !dependents.is_empty() {
            return Err(SqliteInventoryError::Invalid(format!(
                "cannot delete entry server '{}': client detour targets {}; change their client entry policy first",
                id.0,
                dependents.join(", ")
            )));
        }
        sqlx::query("DELETE FROM servers WHERE id = ?1")
            .bind(&id.0)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn server_display_name(&self, sid: &ServerId) -> Result<Option<String>> {
        self.server_subscription_display_name(sid, true).await
    }

    /// Select the label for the client's callsign capability.
    pub async fn server_subscription_display_name(
        &self,
        sid: &ServerId,
        current_callsigns: bool,
    ) -> Result<Option<String>> {
        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT CASE WHEN ?2 THEN display_name
                             ELSE COALESCE(legacy_subscription_label, display_name) END
                 FROM servers WHERE id = ?1",
        )
        .bind(&sid.0)
        .bind(current_callsigns)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(|(v,)| v).filter(|s| !s.trim().is_empty()))
    }

    pub async fn set_server_display_name(&self, sid: &ServerId, name: Option<&str>) -> Result<()> {
        self.update_server_display_name(sid, name, None).await
    }

    /// Save the effective subscription label before the first protected rename.
    pub async fn set_server_display_name_preserving_subscription(
        &self,
        sid: &ServerId,
        name: Option<&str>,
        fallback_label: &str,
    ) -> Result<()> {
        self.update_server_display_name(sid, name, Some(fallback_label))
            .await
    }

    async fn update_server_display_name(
        &self,
        sid: &ServerId,
        name: Option<&str>,
        subscription_fallback: Option<&str>,
    ) -> Result<()> {
        let new_val: Option<String> = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let prior: Option<(Option<String>,)> =
            sqlx::query_as("SELECT display_name FROM servers WHERE id = ?1")
                .bind(&sid.0)
                .fetch_optional(&mut *tx)
                .await?;
        let prior_val = match prior {
            Some((v,)) => v.filter(|s| !s.trim().is_empty()),
            None => {
                return Err(SqliteInventoryError::Invalid(format!(
                    "no such server '{}'; cannot set display_name",
                    sid.0
                )));
            }
        };

        if prior_val == new_val {
            tx.commit().await?;
            return Ok(());
        }

        let word = new_val
            .as_deref()
            .and_then(super::callsigns::canonical_callsign);
        let _name_guard = word.map(|word| self.lock_callsign(word)).transpose()?;
        if let Some(word) = word {
            if word.eq_ignore_ascii_case(&sid.0) {
                return Err(SqliteInventoryError::Invalid(
                    "callsign must differ from the technical ID".into(),
                ));
            }
            super::callsigns::check_available(&mut tx, word, Some(sid)).await?;
        }

        let legacy_label =
            subscription_fallback.map(|fallback| prior_val.as_deref().unwrap_or(fallback));
        sqlx::query(
            "UPDATE servers SET display_name = ?1,
                legacy_subscription_label = COALESCE(legacy_subscription_label, ?3)
             WHERE id = ?2",
        )
        .bind(&new_val)
        .bind(&sid.0)
        .bind(legacy_label)
        .execute(&mut *tx)
        .await?;

        let payload = serde_json::json!({
            "server_id": sid.0,
            "old": prior_val,
            "new": new_val,
        });
        let payload_str = serde_json::to_string(&payload)?;
        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind("admin")
        .bind("server.display_name.set")
        .bind(&sid.0)
        .bind(payload_str)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn count_servers(&self) -> Result<i64> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM servers")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get("n")?)
    }

    pub async fn search_servers(&self, q: &str, limit: i64) -> Result<Vec<Server>> {
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let pat = format!("%{}%", escape_like(&q.to_lowercase()));
        let rows = sqlx::query(
            "SELECT id FROM servers
             WHERE LOWER(id) LIKE ?1 ESCAPE '\\' OR LOWER(address) LIKE ?1 ESCAPE '\\'
                OR LOWER(display_name) LIKE ?1 ESCAPE '\\'
                OR LOWER(legacy_subscription_label) LIKE ?1 ESCAPE '\\'
                OR LOWER(hoster) LIKE ?1 ESCAPE '\\'
             ORDER BY id
             LIMIT ?2",
        )
        .bind(&pat)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let sids: Vec<ServerId> = rows
            .into_iter()
            .map(|r| r.try_get::<String, _>("id").map(ServerId))
            .collect::<std::result::Result<_, _>>()?;
        self.get_servers_batch(&sids).await
    }
}
