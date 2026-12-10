use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, fchown};
use std::path::{Path, PathBuf};

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

use crate::sqlite::SqliteInventoryError;

use super::snapshot::{database_parent, private_staging_dir, vacuum_into};

pub async fn restore_from(
    snapshot_path: &Path,
    db_path: &Path,
) -> Result<(), SqliteInventoryError> {
    let validate_opts = SqliteConnectOptions::new()
        .filename(snapshot_path)
        .read_only(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(validate_opts)
        .await
        .map_err(|e| {
            SqliteInventoryError::Invalid(format!(
                "snapshot {} not a valid SQLite file: {e}",
                snapshot_path.display()
            ))
        })?;
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
         AND name IN ('_sqlx_migrations', 'users', 'servers')",
    )
    .fetch_one(&pool)
    .await
    .map_err(|e| {
        SqliteInventoryError::Invalid(format!(
            "snapshot {} sqlite_master query failed: {e}",
            snapshot_path.display()
        ))
    })?;
    if row.0 != 3 {
        pool.close().await;
        return Err(SqliteInventoryError::Invalid(format!(
            "snapshot {} is missing vpnctl inventory tables — not a vpnctl backup",
            snapshot_path.display()
        )));
    }
    let staging = private_staging_dir(db_path)?;
    let tmp_path = staging.path().join("inv.db");
    // Read through SQLite so committed WAL frames are part of the restored database.
    let materialized = vacuum_into(&pool, &tmp_path).await;
    pool.close().await;
    materialized.map_err(|e| {
        SqliteInventoryError::Invalid(format!(
            "materialize snapshot {}: {e}",
            snapshot_path.display()
        ))
    })?;

    let migrate_opts = SqliteConnectOptions::new()
        .filename(&tmp_path)
        .journal_mode(SqliteJournalMode::Delete);
    let migrate_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(migrate_opts)
        .await
        .map_err(|e| {
            SqliteInventoryError::Invalid(format!("open tmp restore {}: {e}", tmp_path.display()))
        })?;
    let validated = async {
        let integrity = sqlx::query_scalar::<_, String>("PRAGMA integrity_check")
            .fetch_all(&migrate_pool)
            .await?;
        if !matches!(integrity.as_slice(), [result] if result == "ok") {
            return Err(SqliteInventoryError::Invalid(
                "restore integrity_check failed".into(),
            ));
        }
        if sqlx::query("PRAGMA foreign_key_check")
            .fetch_optional(&migrate_pool)
            .await?
            .is_some()
        {
            return Err(SqliteInventoryError::Invalid(
                "restore foreign_key_check failed".into(),
            ));
        }
        crate::sqlite::run_migrations(&migrate_pool)
            .await
            .map_err(|e| {
                SqliteInventoryError::Invalid(format!(
                    "snapshot {} schema incompatible with current binary: {e}",
                    snapshot_path.display()
                ))
            })
    }
    .await;
    migrate_pool.close().await;
    validated?;

    let destination = db_path.to_owned();
    let snapshot = snapshot_path.to_owned();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let parent = File::open(database_parent(&destination))?;
        let file = File::open(&tmp_path)?;
        let permissions = match fs::metadata(&destination) {
            Ok(metadata) => {
                fchown(&file, Some(metadata.uid()), Some(metadata.gid()))?;
                metadata.permissions()
            }
            // A new service database inherits the directory owner and the snapshot mode.
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if destination
                    .parent()
                    .is_some_and(|p| !p.as_os_str().is_empty())
                {
                    let directory = parent.metadata()?;
                    fchown(&file, Some(directory.uid()), Some(directory.gid()))?;
                }
                fs::metadata(&snapshot)?.permissions()
            }
            Err(e) => return Err(e),
        };
        file.set_permissions(permissions)?;
        file.sync_all()?;
        // Remove stale sidecars BEFORE publishing the replacement so a crash or
        // unlink failure can never leave an old rollback journal or WAL beside
        // the newly restored database.
        for suffix in ["-journal", "-wal", "-shm"] {
            let sidecar = sidecar_path(&destination, suffix);
            match fs::remove_file(&sidecar) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!(
                            "could not remove stale sidecar {} before cutover: {e}",
                            sidecar.display()
                        ),
                    ));
                }
            }
        }
        parent.sync_all()?;
        fs::rename(&tmp_path, &destination)?;
        staging.close()?;
        parent.sync_all()
    })
    .await
    .map_err(|e| SqliteInventoryError::Invalid(format!("spawn_blocking failed: {e}")))?
    .map_err(|e| {
        SqliteInventoryError::Invalid(format!("install restored DB at {}: {e}", db_path.display()))
    })?;
    Ok(())
}

fn sidecar_path(db: &Path, suffix: &str) -> PathBuf {
    let mut s = db.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}
