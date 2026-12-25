#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use tempfile::TempDir;
use vpnctl_inventory::{BoostySettings, SqliteInventory};

fn initial_settings() -> BoostySettings {
    BoostySettings {
        blog_url: Some("https://boosty.to/spec-session-blog".to_owned()),
        access_token: Some("spec-original-access-credential".to_owned()),
        refresh_token: Some("spec-original-refresh-credential".to_owned()),
        device_id: Some("spec-original-device-credential".to_owned()),
        enabled: true,
        ..Default::default()
    }
}

async fn fixture() -> (TempDir, PathBuf, SqliteInventory, BoostySettings) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("inventory.db");
    let inventory = SqliteInventory::open(&path).await.unwrap();
    let expected = initial_settings();
    inventory.set_boosty_settings(&expected).await.unwrap();
    (directory, path, inventory, expected)
}

async fn audit_count(inventory: &SqliteInventory) -> usize {
    inventory.recent_audit(1_000).await.unwrap().len()
}

fn assert_same_settings(actual: &BoostySettings, expected: &BoostySettings) {
    assert_eq!(actual.blog_url, expected.blog_url);
    assert_eq!(actual.access_token, expected.access_token);
    assert_eq!(actual.refresh_token, expected.refresh_token);
    assert_eq!(actual.device_id, expected.device_id);
    assert_eq!(actual.enabled, expected.enabled);
}

async fn assert_stale_settings_are_rejected(stale: BoostySettings) {
    let (_directory, _path, inventory, current) = fixture().await;
    let previous_audit_count = audit_count(&inventory).await;

    assert!(
        !inventory
            .save_boosty_session(
                &stale,
                "spec-stale-attempt-access",
                "spec-stale-attempt-refresh",
            )
            .await
            .unwrap()
    );

    assert_same_settings(&inventory.get_boosty_settings().await.unwrap(), &current);
    assert_eq!(audit_count(&inventory).await, previous_audit_count);
}

#[tokio::test]
async fn rejects_a_stale_refresh_token_without_changes_or_audit() {
    let mut stale = initial_settings();
    stale.refresh_token = Some("spec-stale-refresh-credential".to_owned());
    assert_stale_settings_are_rejected(stale).await;
}
