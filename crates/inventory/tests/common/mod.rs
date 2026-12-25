//! File-backed fixtures. Keep the filename used by each test's raw SQL connection.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use tempfile::TempDir;
use vpnctl_inventory::SqliteInventory;

pub(crate) fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

pub(crate) async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir))
        .await
        .expect("open inventory.db")
}

pub(crate) async fn open_inv(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open inv.db")
}
