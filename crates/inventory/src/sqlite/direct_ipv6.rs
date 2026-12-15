//! Operator-confirmed, subscription-only alternate for an existing chain.
use super::{Result, SqliteInventory, SqliteInventoryError};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{collections::HashMap, net::Ipv6Addr};
use vpnctl_core::{Server, ServerId};

pub(crate) const KEY: &str = "observed.vless.direct_ipv6";

pub fn public_address(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    // Global unicast, excluding IETF special use, documentation, 6to4 and 6bone.
    (0x2000..=0x3fff).contains(&a)
        && !matches!(a, 0x2002 | 0x3ffe)
        && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
        && !(a == 0x3fff && b < 0x1000)
}

fn binding(address: &str, fingerprint: Option<&str>, entry: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!(
            "{address}\0{}\0{entry}",
            fingerprint.unwrap_or_default()
        ))
    )
}

fn version(bound: &str, current: Option<&str>) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("{bound}\0{}", current.unwrap_or_default()))
    )
}

pub fn revision(server: &Server, entry: &ServerId, secrets: &HashMap<String, String>) -> String {
    let bound = binding(
        &server.address,
        server.trusted_host_fingerprint.as_deref(),
        &entry.0,
    );
    version(&bound, secrets.get(KEY).map(String::as_str))
}

pub fn alternate(
    server: &Server,
    entry: Option<&ServerId>,
    secrets: &HashMap<String, String>,
) -> Option<Ipv6Addr> {
    let (bound, address) = secrets.get(KEY)?.split_once('/')?;
    if bound
        != binding(
            &server.address,
            server.trusted_host_fingerprint.as_deref(),
            &entry?.0,
        )
    {
        return None;
    }
    address.parse().ok().filter(|ip| public_address(*ip))
}

impl SqliteInventory {
    /// False means the form is stale or the original chain no longer exists.
    pub async fn set_direct_ipv6(
        &self,
        id: &ServerId,
        expected: &str,
        address: Option<Ipv6Addr>,
    ) -> Result<bool> {
        if address.is_some_and(|ip| !public_address(ip)) {
            return Err(SqliteInventoryError::Invalid(
                "expected a public IPv6 address".into(),
            ));
        }
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT s.address, s.trusted_host_fingerprint, s.client_detour_via, ss.value
             FROM servers s LEFT JOIN server_secrets ss ON ss.server_id=s.id AND ss.key=?2
             WHERE s.id=?1 AND s.role='vpn-exit' AND s.client_detour_via IS NOT NULL
               AND (?3 OR EXISTS (SELECT 1 FROM server_protocols p WHERE p.server_id=s.id
                    AND p.protocol_id='vless+reality' AND p.hidden=0))",
        )
        .bind(&id.0)
        .bind(KEY)
        .bind(address.is_none())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let bound = binding(
            row.try_get("address")?,
            row.try_get("trusted_host_fingerprint")?,
            row.try_get("client_detour_via")?,
        );
        let current: Option<String> = row.try_get("value")?;
        if version(&bound, current.as_deref()) != expected {
            return Ok(false);
        }
        let next = address.map(|ip| format!("{bound}/{ip}"));
        if next != current {
            if let Some(value) = next {
                sqlx::query(
                    "INSERT INTO server_secrets(server_id,key,value) VALUES(?1,?2,?3)
                             ON CONFLICT(server_id,key) DO UPDATE SET value=excluded.value",
                )
                .bind(&id.0)
                .bind(KEY)
                .bind(value)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("DELETE FROM server_secrets WHERE server_id=?1 AND key=?2")
                    .bind(&id.0)
                    .bind(KEY)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("INSERT INTO audit_log(actor,action,target,payload) VALUES('admin','server.direct_ipv6.set',?1,?2)")
                .bind(&id.0).bind(serde_json::json!({"enabled":address.is_some()}).to_string())
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}
