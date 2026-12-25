#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use tempfile::TempDir;

use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir)).await.expect("open")
}

fn user(id: &str) -> User {
    User {
        id: UserId(id.to_string()),
        uuid: format!("uuid-of-{id}"),
        tuic_password: Some(format!("tuic-{id}")),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn is_url_safe(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[tokio::test]
async fn s5_find_user_by_sub_token_hit_miss_and_after_remove() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    inv.add_user(&user("findme")).await.unwrap();
    let stored = inv
        .get_user(&UserId("findme".into()))
        .await
        .unwrap()
        .expect("findme exists");
    let token = stored.sub_token.clone().expect("token");

    let hit = inv.find_user_by_sub_token(&token).await.expect("lookup ok");
    let hit = hit.expect("token must resolve");
    assert_eq!(hit.id, UserId("findme".into()));

    let miss = inv
        .find_user_by_sub_token("definitely-not-a-real-token-xxxxxxxxxxxxxxxx")
        .await
        .expect("miss must be Ok(None), not Err");
    assert!(
        miss.is_none(),
        "unknown token must yield None, got {miss:?}"
    );

    inv.remove_user(&UserId("findme".into())).await.unwrap();
    let after = inv
        .find_user_by_sub_token(&token)
        .await
        .expect("post-remove lookup must be Ok(None)");
    assert!(
        after.is_none(),
        "removed user's old token still resolves: {after:?}"
    );
    inv.close().await;
}

#[tokio::test]
async fn s6_regenerate_sub_token_swaps_token_correctly() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let uid = UserId("rotate".into());
    inv.add_user(&user("rotate")).await.unwrap();
    let old_token = inv
        .get_user(&uid)
        .await
        .unwrap()
        .expect("rotate exists")
        .sub_token
        .expect("token");

    let new_token = inv.regenerate_sub_token(&uid).await.expect("regenerate");
    assert_ne!(new_token, old_token, "regenerated token must differ");
    assert!(
        is_url_safe(&new_token) && new_token.len() >= 32,
        "new token bad shape: {new_token:?}"
    );

    let stored = inv
        .get_user(&uid)
        .await
        .unwrap()
        .expect("user still exists")
        .sub_token
        .expect("new token persisted");
    assert_eq!(
        stored, new_token,
        "regenerate's return value must match what is stored"
    );

    let by_old = inv
        .find_user_by_sub_token(&old_token)
        .await
        .expect("old lookup ok");
    assert!(
        by_old.is_none(),
        "old token must no longer resolve, got {by_old:?}"
    );
    let by_new = inv
        .find_user_by_sub_token(&new_token)
        .await
        .expect("new lookup ok")
        .expect("new token must resolve");
    assert_eq!(
        by_new.id, uid,
        "new token must point at the same user (got {:?})",
        by_new.id
    );
    inv.close().await;
}
