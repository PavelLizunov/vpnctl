//! Opt-in retention for the audit journal and completed Telegram cycles.
//! File checks and the restore drill run outside the SQLite writer lock.
mod purge;
#[cfg(test)]
mod tests;

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

use super::{
    CheckStatus, list_snapshots, parse_snapshot_filename, restore_from, snapshot_filename_at,
    verify_snapshot,
};
use crate::sqlite::{Result, SqliteInventory, SqliteInventoryError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryRetention {
    pub enabled: bool,
    /// Audit id of the last change, also used to reject stale forms.
    pub revision: i64,
    /// Latest eligible manual check, only while disabled.
    pub confirmation: Option<i64>,
}

async fn policy(db: &mut SqliteConnection) -> Result<HistoryRetention> {
    let (enabled, revision, confirmation) = sqlx::query_as(
        "SELECT h.enabled, h.revision,
                CASE WHEN h.enabled = 0 AND a.id > h.revision AND a.actor = 'admin'
                      AND julianday(a.ts) BETWEEN julianday('now', '-15 minutes') AND julianday('now')
                      AND json_extract(a.payload, '$.overall') = 'ok'
                      AND json_extract(a.payload, '$.snapshot_age_seconds') BETWEEN 0 AND 90000
                      AND a.target IS NOT NULL THEN a.id END
           FROM history_retention h
           LEFT JOIN audit_log a ON a.id = (SELECT MAX(id) FROM audit_log
                                            WHERE action = 'backup.self_test')
          WHERE h.id = 1",
    ).fetch_one(db).await?;
    Ok(HistoryRetention {
        enabled,
        revision,
        confirmation,
    })
}

fn require_one(rows: u64) -> Result<()> {
    if rows != 1 {
        return Err(SqliteInventoryError::Invalid(
            "history retention write skipped".into(),
        ));
    }
    Ok(())
}

// Reject missing, replaced and changed files, including a link substituted
// after the check. SQLite's audit timestamps have millisecond precision.
#[derive(PartialEq, Eq)]
struct FileStamp {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

fn checked_file(path: &Path, checked_at: DateTime<Utc>, require_pin: bool) -> Option<FileStamp> {
    let name = path.file_name()?.to_str()?;
    let at = DateTime::parse_from_rfc3339(&parse_snapshot_filename(name)?)
        .ok()?
        .with_timezone(&Utc);
    if name != snapshot_filename_at(at)
        || at > checked_at
        || Utc::now() - at
            > if require_pin {
                Duration::minutes(15)
            } else {
                Duration::hours(25)
            }
    {
        return None;
    }
    let file = path.symlink_metadata().ok()?;
    let changed = DateTime::from_timestamp(file.ctime(), u32::try_from(file.ctime_nsec()).ok()?)?;
    if !file.is_file() || changed.timestamp_millis() > checked_at.timestamp_millis() {
        return None;
    }
    if require_pin || file.nlink() != 1 {
        let pin = path
            .with_file_name("last-verified.db")
            .symlink_metadata()
            .ok()?;
        if !pin.is_file() || file.nlink() != 2 || pin.dev() != file.dev() || pin.ino() != file.ino()
        {
            return None;
        }
    }
    Some(FileStamp {
        device: file.dev(),
        inode: file.ino(),
        size: file.len(),
        changed: (file.ctime(), file.ctime_nsec()),
    })
}

// A checked copy must belong to this installation and the same settings
// generation. A snapshot taken before consent cannot authorize a purge.
async fn copy_identity(path: &Path, expected: HistoryRetention) -> Result<Option<Vec<u8>>> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .immutable(true);
    let mut db = SqliteConnection::connect_with(&options).await?;
    let identity = sqlx::query_scalar(
        "SELECT inventory_id FROM history_retention WHERE id = 1 AND enabled = ?1 AND revision = ?2",
    ).bind(expected.enabled).bind(expected.revision).fetch_optional(&mut db).await?;
    db.close().await?;
    Ok(identity)
}

impl SqliteInventory {
    pub async fn history_retention(&self) -> Result<HistoryRetention> {
        let mut db = self.pool().acquire().await?;
        policy(&mut db).await
    }

    /// Confirm the latest successful manual check, re-check the exact file
    /// and exercise the actual restore path without replacing live state.
    pub async fn enable_history_retention(&self, check_id: i64, dir: &Path) -> Result<bool> {
        let current = self.history_retention().await?;
        if current.confirmation != Some(check_id) {
            return Ok(false);
        }
        let Some(snapshot) = list_snapshots(dir)?.into_iter().next() else {
            return Ok(false);
        };
        let checked_at: Option<DateTime<Utc>> = sqlx::query_scalar(
            "SELECT ts FROM audit_log WHERE id = ?1 AND target = ?2
               AND json_extract(payload, '$.snapshot_path') = ?3",
        )
        .bind(check_id)
        .bind(&snapshot.file_name)
        .bind(snapshot.path.to_str())
        .fetch_optional(self.pool())
        .await?;
        let Some(checked_at) = checked_at else {
            return Ok(false);
        };
        let Some(stamp) = checked_file(&snapshot.path, checked_at, false) else {
            return Ok(false);
        };
        if verify_snapshot(&snapshot.path).await?.overall != CheckStatus::Ok {
            return Ok(false);
        }
        // Use the same 0700 staging directory as production restores. The
        // system temporary directory may allow other users to list it.
        let scratch = super::snapshot::private_staging_dir(&snapshot.path)?;
        let recovered = scratch.path().join("inv.db");
        restore_from(&snapshot.path, &recovered).await?;
        let Some(identity) = copy_identity(&recovered, current).await? else {
            return Ok(false);
        };
        scratch.close().map_err(|_| {
            SqliteInventoryError::Invalid("cannot remove private restore directory".into())
        })?;
        if checked_file(&snapshot.path, checked_at, false) != Some(stamp)
            || list_snapshots(dir)?.first() != Some(&snapshot)
        {
            return Ok(false);
        }
        self.change_history_retention(current, Some(&identity))
            .await
    }

    /// Always allow the current generation to be disabled without a backup.
    pub async fn disable_history_retention(&self, revision: i64) -> Result<bool> {
        self.change_history_retention(
            HistoryRetention {
                enabled: true,
                revision,
                confirmation: None,
            },
            None,
        )
        .await
    }

    async fn change_history_retention(
        &self,
        expected: HistoryRetention,
        restored_identity: Option<&[u8]>,
    ) -> Result<bool> {
        let mut tx = self.pool().begin_with("BEGIN IMMEDIATE").await?;
        if policy(&mut tx).await? != expected {
            return Ok(false);
        }
        if let Some(identity) = restored_identity {
            let live: Vec<u8> =
                sqlx::query_scalar("SELECT inventory_id FROM history_retention WHERE id = 1")
                    .fetch_one(&mut *tx)
                    .await?;
            if identity != live {
                return Ok(false);
            }
        }
        let enabled = restored_identity.is_some();
        let event = sqlx::query(
            "INSERT INTO audit_log(actor, action, payload)
             VALUES ('admin', 'backup.history_retention.set', ?1)",
        )
        .bind(
            serde_json::json!({"enabled": enabled, "days": 90, "check_id": expected.confirmation})
                .to_string(),
        )
        .execute(&mut *tx)
        .await?;
        require_one(event.rows_affected())?;
        let changed = sqlx::query(
            "UPDATE history_retention SET enabled = ?1, revision = ?2 WHERE id = 1 AND enabled <> ?1",
        ).bind(enabled).bind(event.last_insert_rowid()).execute(&mut *tx).await?;
        require_one(changed.rows_affected())?;
        tx.commit().await?;
        Ok(true)
    }
}
