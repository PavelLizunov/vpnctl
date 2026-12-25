#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Spec tests for the inventory part of "Public base URL for user-facing links":
//! `SqliteInventory::get_public_base_url` / `set_public_base_url`
//! backed by `display_settings.public_base_url` (migration 0059).

use super::common::db_path;

use tempfile::TempDir;
use vpnctl_inventory::SqliteInventory;

async fn fresh_inventory(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir))
        .await
        .expect("open fresh inventory")
}

// ---------------------------------------------------------------------------
// get_public_base_url
// ---------------------------------------------------------------------------

/// Contract edge transitions, each on an independent fresh database:
/// clearing when unset, overwrite, saving the same value twice, and reading
/// an empty string as None both alone and over an existing value.
#[tokio::test]
async fn public_base_url_edge_transitions_table() {
    let cases: [(&[Option<&str>], Option<&str>); 5] = [
        (&[None], None),
        (
            &[
                Some("https://old.example.org"),
                Some("http://new.example.net:8443"),
            ],
            Some("http://new.example.net:8443"),
        ),
        (
            &[
                Some("https://vpn.example.org"),
                Some("https://vpn.example.org"),
            ],
            Some("https://vpn.example.org"),
        ),
        (&[Some("")], None),
        (&[Some("https://vpn.example.org"), Some("")], None),
    ];
    for (steps, expected) in cases {
        let dir = TempDir::new().unwrap();
        let inv = fresh_inventory(&dir).await;
        for value in steps {
            inv.set_public_base_url(*value).await.unwrap();
        }
        assert_eq!(
            inv.get_public_base_url().await.unwrap().as_deref(),
            expected,
            "writes {steps:?} must read back {expected:?}"
        );
    }
}

/// The value is operator configuration stored in the DB: it survives a
/// daemon restart (re-open of the same file, migrations re-run).
#[tokio::test]
async fn get_public_base_url_persists_across_reopen() {
    let dir = TempDir::new().unwrap();
    {
        let inv = fresh_inventory(&dir).await;
        inv.set_public_base_url(Some("https://vpn.example.org"))
            .await
            .unwrap();
    }

    let reopened = SqliteInventory::open(&db_path(&dir)).await.unwrap();

    assert_eq!(
        reopened.get_public_base_url().await.unwrap().as_deref(),
        Some("https://vpn.example.org"),
    );
}

// ---------------------------------------------------------------------------
// set_public_base_url
// ---------------------------------------------------------------------------

/// Boundary: the fullest accepted shape `http(s)://host[:port][/path]`
/// (IP host, maximum port, multi-segment path) is stored byte-for-byte.
#[tokio::test]
async fn set_public_base_url_stores_host_port_path_verbatim() {
    let dir = TempDir::new().unwrap();
    let inv = fresh_inventory(&dir).await;
    let value = "http://192.168.0.236:65535/vpn/edge";

    inv.set_public_base_url(Some(value)).await.unwrap();

    assert_eq!(
        inv.get_public_base_url().await.unwrap().as_deref(),
        Some(value)
    );
}
