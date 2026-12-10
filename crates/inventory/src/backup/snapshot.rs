use std::fs::{File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sqlx::SqlitePool;

use crate::sqlite::{SqliteInventory, SqliteInventoryError};

use super::listing::snapshot_filename_at;

pub async fn snapshot_to(
    inv: &SqliteInventory,
    snapshot_path: &Path,
) -> Result<(), SqliteInventoryError> {
    let staging = private_staging_dir(snapshot_path)?;
    let staged_path = staging.path().join("inv.db");
    vacuum_into(inv.pool(), &staged_path).await?;

    let destination = snapshot_path.to_owned();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let parent = File::open(database_parent(&destination))?;
        let file = File::open(&staged_path)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.sync_all()?;
        tempfile::TempPath::try_from_path(staged_path)?
            .persist_noclobber(&destination)
            .map_err(|error| error.error)?;
        staging.close()?;
        parent.sync_all()
    })
    .await
    .map_err(|e| SqliteInventoryError::Invalid(format!("spawn_blocking failed: {e}")))?
    .map_err(|e| {
        SqliteInventoryError::Invalid(format!("publish snapshot {}: {e}", snapshot_path.display()))
    })?;
    Ok(())
}

pub(super) fn database_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

pub(super) fn private_staging_dir(path: &Path) -> Result<tempfile::TempDir, SqliteInventoryError> {
    let parent = database_parent(path);
    tempfile::Builder::new()
        .prefix(".vpnctl-stage-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|e| {
            SqliteInventoryError::Invalid(format!(
                "create staging directory in {}: {e}",
                parent.display()
            ))
        })
}

pub(super) async fn vacuum_into(
    pool: &SqlitePool,
    path: &Path,
) -> Result<(), SqliteInventoryError> {
    let filename = path
        .to_str()
        .filter(|filename| !filename.contains('\0'))
        .ok_or_else(|| SqliteInventoryError::Invalid(format!("invalid SQLite path: {path:?}")))?;
    sqlx::query("VACUUM INTO ?1")
        .bind(filename)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn snapshot_now(
    inv: &SqliteInventory,
    dir: &Path,
) -> Result<PathBuf, SqliteInventoryError> {
    ensure_backup_dir(dir)?;
    let name = snapshot_filename_at(chrono::Utc::now());
    let path = dir.join(name);
    snapshot_to(inv, &path).await?;
    Ok(path)
}

pub(crate) fn ensure_backup_dir(dir: &Path) -> Result<(), SqliteInventoryError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| SqliteInventoryError::Invalid(format!("mkdir {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir)
            .map_err(|e| SqliteInventoryError::Invalid(format!("stat {}: {e}", dir.display())))?
            .permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(dir, perms)
            .map_err(|e| SqliteInventoryError::Invalid(format!("chmod {}: {e}", dir.display())))?;
    }
    Ok(())
}
