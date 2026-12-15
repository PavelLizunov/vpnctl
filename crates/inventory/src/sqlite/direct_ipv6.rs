//! Operator-confirmed, subscription-only alternate for a direct or chained profile.
use super::{Result, SqliteInventory, SqliteInventoryError};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{collections::HashMap, net::Ipv6Addr};
use vpnctl_core::{Server, ServerId};

pub(crate) const GRPC_KEY: &str = "observed.vlessgrpc.direct_ipv6";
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Reality,
    Grpc,
}

impl Profile {
    pub fn protocol(self) -> &'static str {
        match self {
            Self::Reality => "vless+reality",
            Self::Grpc => "vless+grpc",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Reality => KEY,
            Self::Grpc => GRPC_KEY,
        }
    }

    fn binding(
        self,
        address: &str,
        fingerprint: Option<&str>,
        entry: Option<&str>,
        grpc_domain: Option<&str>,
    ) -> String {
        // Keep the original Reality binding for deployed chained profiles.
        match self {
            Self::Reality => binding(address, fingerprint, entry.unwrap_or_default()),
            Self::Grpc => binding(
                address,
                fingerprint,
                &format!("\0grpc\0{}", grpc_domain.unwrap_or_default()),
            ),
        }
    }

    pub fn revision(
        self,
        server: &Server,
        entry: Option<&ServerId>,
        secrets: &HashMap<String, String>,
    ) -> String {
        let bound = self.binding(
            &server.address,
            server.trusted_host_fingerprint.as_deref(),
            entry.map(|id| id.0.as_str()),
            secrets.get("vlessgrpc.domain").map(String::as_str),
        );
        version(&bound, secrets.get(self.key()).map(String::as_str))
    }

    pub fn alternate(
        self,
        server: &Server,
        entry: Option<&ServerId>,
        secrets: &HashMap<String, String>,
    ) -> Option<Ipv6Addr> {
        if self == Self::Grpc && entry.is_some() {
            return None;
        }
        let (bound, address) = secrets.get(self.key())?.split_once('/')?;
        if bound
            != self.binding(
                &server.address,
                server.trusted_host_fingerprint.as_deref(),
                entry.map(|id| id.0.as_str()),
                secrets.get("vlessgrpc.domain").map(String::as_str),
            )
        {
            return None;
        }
        address.parse().ok().filter(|ip| public_address(*ip))
    }
}

impl SqliteInventory {
    /// False means the form is stale or the original profile is unavailable.
    pub async fn set_direct_ipv6(
        &self,
        id: &ServerId,
        profile: Profile,
        expected: &str,
        address: Option<Ipv6Addr>,
    ) -> Result<bool> {
        if address.is_some_and(|ip| !public_address(ip)) {
            return Err(SqliteInventoryError::Invalid(
                "expected a public IPv6 address".into(),
            ));
        }
        let key = profile.key();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT s.address, s.trusted_host_fingerprint, s.client_detour_via, ss.value,
                    (SELECT value FROM server_secrets WHERE server_id=s.id AND key='vlessgrpc.domain') AS grpc_domain
             FROM servers s LEFT JOIN server_secrets ss ON ss.server_id=s.id AND ss.key=?2
             WHERE s.id=?1 AND s.role='vpn-exit'
               AND (?3 OR EXISTS (SELECT 1 FROM server_protocols p WHERE p.server_id=s.id
                    AND p.protocol_id=?4 AND p.hidden=0))",
        )
        .bind(&id.0)
        .bind(key)
        .bind(address.is_none())
        .bind(profile.protocol())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else { return Ok(false) };
        let entry: Option<&str> = row.try_get("client_detour_via")?;
        if profile == Profile::Grpc && entry.is_some() {
            return Ok(false);
        }
        let bound = profile.binding(
            row.try_get("address")?,
            row.try_get("trusted_host_fingerprint")?,
            entry,
            row.try_get("grpc_domain")?,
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
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("DELETE FROM server_secrets WHERE server_id=?1 AND key=?2")
                    .bind(&id.0)
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("INSERT INTO audit_log(actor,action,target,payload) VALUES('admin','server.direct_ipv6.set',?1,?2)")
                .bind(&id.0).bind(serde_json::json!({"enabled":address.is_some(), "protocol":profile.protocol()}).to_string())
                .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}
