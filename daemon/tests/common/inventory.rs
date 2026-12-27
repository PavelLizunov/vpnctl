#[path = "inventory_file.rs"]
mod inventory_file;

pub(super) async fn open(dir: &tempfile::TempDir) -> vpnctl_inventory::SqliteInventory {
    inventory_file::open(&dir.path().join("inv.db")).await
}
