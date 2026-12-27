//! Shared by tests that need an empty, migrated inventory.
#![allow(clippy::expect_used)]

use std::{borrow::Cow, io::Write, path::Path};

use sqlx::{Connection, SqliteConnection, migrate::Migrator, sqlite::SqliteOwnedBuf};
use tempfile::NamedTempFile;
use tokio::sync::OnceCell;
use vpnctl_inventory::SqliteInventory;

async fn empty_schema(published: &Migrator) -> SqliteOwnedBuf {
    // Migration 90 generates a per-inventory identity. It and all newer
    // migrations must run separately on each private database.
    let prefix = Migrator {
        migrations: Cow::Owned(
            published
                .iter()
                .filter(|m| m.version < 90)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    let mut db = SqliteConnection::connect("sqlite::memory:")
        .await
        .expect("create empty test schema");
    prefix
        .run_direct(&mut db)
        .await
        .expect("migrate test schema");
    let has_identity: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'history_retention')",
    )
    .fetch_one(&mut db)
    .await
    .expect("check test schema before copying");
    assert!(
        !has_identity,
        "test schema would copy the inventory identity"
    );
    db.serialize(None).await.expect("serialize test schema")
}

pub(super) async fn open(path: &Path, published: &Migrator) -> SqliteInventory {
    static SCHEMA: OnceCell<SqliteOwnedBuf> = OnceCell::const_new();

    if !path.try_exists().expect("check test inventory") {
        let bytes = SCHEMA.get_or_init(|| empty_schema(published)).await;
        // Never replace a database on reopen or expose a partial file to a
        // concurrent opener. Each caller still uses the real path and WAL.
        let mut temp = NamedTempFile::new_in(path.parent().expect("test directory"))
            .expect("create private test inventory");
        temp.write_all(bytes).expect("copy test schema");
        if let Err(error) = temp.persist_noclobber(path) {
            assert_eq!(
                error.error.kind(),
                std::io::ErrorKind::AlreadyExists,
                "{error}"
            );
        }
    }
    SqliteInventory::open(path)
        .await
        .expect("open test inventory")
}
