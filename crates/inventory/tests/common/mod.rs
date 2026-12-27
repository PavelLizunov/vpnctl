//! File-backed fixtures. Keep the filename used by each test's raw SQL connection.

use std::path::{Path, PathBuf};

use tempfile::TempDir;
use vpnctl_inventory::SqliteInventory;

#[path = "../support/seed.rs"]
mod seed;

static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

pub(crate) fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

pub(crate) async fn open_path(path: &Path) -> SqliteInventory {
    seed::open(path, &MIGRATIONS).await
}

pub(crate) async fn open(dir: &TempDir) -> SqliteInventory {
    open_path(&db_path(dir)).await
}

pub(crate) async fn open_inv(dir: &TempDir) -> SqliteInventory {
    open_path(&dir.path().join("inv.db")).await
}
