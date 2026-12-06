use crate::NodeOperationLock;
use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};
use std::collections::HashSet;
use vpnctl_core::{Server, ServerId};

const WORDS: &str = "Amber Aspen Atlas Birch Bloom Cedar Coral Dune
Acorn Badger Beetle Bison Crane Dingo Egret Falcon
Finch Gecko Heron Ibex Koala Lark Lynx Magpie
Mantis Marlin Otter Panda Puma Raven Robin Wren
Comet Cosmos Ember Flare Halo Lunar Meteor Nova
Orbit Orion Pulsar Solar Spark Venus Zephyr Zenith
Agate Beryl Cobalt Flint Garnet Jasper Onyx Topaz
Bamboo Clover Fern Hazel Laurel Maple Olive Willow
Breeze Brook Delta Fjord Frost Grove Mist Summit
Arrow Beacon Drum Fable Kite Lyric Pearl Prism";

pub fn validate_server_hoster(value: &str) -> Result<&str> {
    let hoster = value.trim();
    if hoster.is_empty() || hoster.chars().count() > 64 || value.chars().any(char::is_control) {
        return Err(SqliteInventoryError::Invalid(
            "hoster must be 1–64 characters without control characters".into(),
        ));
    }
    Ok(hoster)
}

pub(super) fn canonical_callsign(name: &str) -> Option<&'static str> {
    WORDS
        .split_ascii_whitespace()
        .find(|word| word.eq_ignore_ascii_case(name))
}

pub(super) async fn check_available(
    conn: &mut sqlx::SqliteConnection,
    name: &str,
    exclude_id: Option<&ServerId>,
) -> Result<()> {
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM servers WHERE (?2 IS NULL OR id != ?2) AND
         (id = ?1 COLLATE NOCASE OR trim(display_name) = ?1 COLLATE NOCASE))",
    )
    .bind(name)
    .bind(exclude_id.map(|id| id.0.as_str()))
    .fetch_one(conn)
    .await?;
    if occupied {
        return Err(SqliteInventoryError::AlreadyExists(format!(
            "callsign {name} is in use; choose another"
        )));
    }
    Ok(())
}

impl SqliteInventory {
    pub(super) fn lock_callsign(&self, word: &str) -> Result<NodeOperationLock> {
        let identity = self.coordination_identity();
        let guard = if let Some(path) = identity.strip_prefix("file:") {
            NodeOperationLock::try_acquire_in(format!("{path}.callsign-locks"), word)
        } else {
            let number = identity.strip_prefix("memory:").ok_or_else(|| {
                SqliteInventoryError::Invalid("unknown inventory identity".into())
            })?;
            NodeOperationLock::try_acquire(&format!(
                "callsign-{}-{number}-{word}",
                std::process::id()
            ))
        }
        .map_err(|error| SqliteInventoryError::Invalid(format!("cannot lock callsign: {error}")))?;
        guard.ok_or_else(|| {
            SqliteInventoryError::AlreadyExists(format!(
                "callsign {word} is being claimed; choose another"
            ))
        })
    }

    pub async fn claim_server_callsign(
        &self,
        id: &ServerId,
        callsign: &str,
    ) -> Result<ServerCallsignClaim> {
        let name = canonical_callsign(callsign)
            .filter(|word| *word == callsign)
            .ok_or_else(|| {
                SqliteInventoryError::Invalid("choose a callsign from the list".into())
            })?;
        if name.eq_ignore_ascii_case(&id.0) {
            return Err(SqliteInventoryError::Invalid(
                "callsign must differ from the technical ID".into(),
            ));
        }
        let name_guard = self.lock_callsign(name)?;
        let id_word = canonical_callsign(&id.0);
        let id_guard = id_word.map(|word| self.lock_callsign(word)).transpose()?;
        let mut conn = self.pool.acquire().await?;
        check_available(&mut conn, name, None).await?;
        if let Some(word) = id_word {
            check_available(&mut conn, word, None).await?;
        }
        Ok(ServerCallsignClaim {
            inventory: self.clone(),
            id: id.clone(),
            name,
            _name_guard: name_guard,
            _id_guard: id_guard,
        })
    }

    pub async fn available_callsigns(&self) -> Result<Vec<String>> {
        let taken: HashSet<String> = sqlx::query_scalar::<_, String>(
            "SELECT lower(id) FROM servers UNION SELECT lower(trim(display_name)) FROM servers WHERE display_name IS NOT NULL",
        ).fetch_all(&self.pool).await?.into_iter().collect();
        Ok(WORDS
            .split_ascii_whitespace()
            .filter(|word| !taken.contains(&word.to_ascii_lowercase()))
            .map(str::to_owned)
            .collect())
    }

    pub async fn set_server_hoster(&self, sid: &ServerId, hoster: &str) -> Result<()> {
        let hoster = validate_server_hoster(hoster)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let old: String = sqlx::query_scalar("SELECT hoster FROM servers WHERE id = ?1")
            .bind(&sid.0)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| SqliteInventoryError::Invalid("unknown server".into()))?;
        if old != hoster {
            sqlx::query("UPDATE servers SET hoster = ?1 WHERE id = ?2")
                .bind(hoster)
                .bind(&sid.0)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO audit_log(actor,action,target,payload) VALUES ('admin','server.hoster.set',?1,?2)")
                .bind(&sid.0).bind(serde_json::json!({"old":old,"new":hoster}).to_string()).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct ServerCallsignClaim {
    inventory: SqliteInventory,
    id: ServerId,
    name: &'static str,
    _name_guard: NodeOperationLock,
    _id_guard: Option<NodeOperationLock>,
}

impl ServerCallsignClaim {
    pub async fn register(
        &self,
        server: &Server,
        actor: &str,
        values: &[(&str, &str)],
    ) -> Result<()> {
        if server.id != self.id {
            return Err(SqliteInventoryError::Invalid(
                "callsign claimed for a different server".into(),
            ));
        }
        self.inventory
            .insert_server(server, Some(actor), values, Some(self.name), false)
            .await
    }
}
