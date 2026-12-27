#[path = "../../../crates/inventory/tests/support/seed.rs"]
mod seed;

pub(super) async fn open(dir: &tempfile::TempDir) -> vpnctl_inventory::SqliteInventory {
    static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../crates/inventory/migrations");
    seed::open(&dir.path().join("inv.db"), &MIGRATIONS).await
}
