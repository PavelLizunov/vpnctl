#[path = "../../../crates/inventory/tests/support/seed.rs"]
mod seed;

pub(super) async fn open(path: &std::path::Path) -> vpnctl_inventory::SqliteInventory {
    static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("../crates/inventory/migrations");
    seed::open(path, &MIGRATIONS).await
}
