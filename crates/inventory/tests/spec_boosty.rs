#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctl_inventory::{BoostySettings, SqliteInventory};

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap()
}

fn user(id: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("uuid-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn server(id: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

#[tokio::test]
async fn settings_save_preserves_rotated_refresh_unless_explicitly_replaced() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.set_boosty_settings(&BoostySettings {
        refresh_token: Some("original-refresh".into()),
        ..Default::default()
    })
    .await
    .unwrap();

    let mut form = inv.get_boosty_settings().await.unwrap();
    form.refresh_token = None;
    form.blog_url = Some("updated-blog".into());
    assert!(
        inv.rotate_boosty_refresh_token("original-refresh", "rotated-refresh")
            .await
            .unwrap()
    );
    inv.set_boosty_settings(&form).await.unwrap();
    let saved = inv.get_boosty_settings().await.unwrap();
    assert_eq!(saved.refresh_token.as_deref(), Some("rotated-refresh"));
    assert_eq!(saved.blog_url.as_deref(), Some("updated-blog"));

    let audit_count = inv.recent_audit(100).await.unwrap().len();
    inv.set_boosty_settings(&form).await.unwrap();
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);

    form.refresh_token = Some("operator-refresh".into());
    inv.set_boosty_settings(&form).await.unwrap();
    assert_eq!(
        inv.get_boosty_settings()
            .await
            .unwrap()
            .refresh_token
            .as_deref(),
        Some("operator-refresh")
    );
    let audits = inv.recent_audit(100).await.unwrap();
    assert_eq!(audits.len(), audit_count + 1);
    assert_eq!(audits[0].action, "boosty.configure");
    for audit in audits {
        let payload = audit.payload.unwrap_or_default().to_string();
        assert!(!payload.contains("original-refresh"));
        assert!(!payload.contains("rotated-refresh"));
        assert!(!payload.contains("operator-refresh"));
    }
}

#[tokio::test]
async fn boosty_user_and_all_server_grants_are_created_atomically() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&server("de")).await.unwrap();
    inv.add_server(&server("fi")).await.unwrap();

    let mut created = user("boosty-123");
    created.tuic_password = Some("tuic-secret".into());
    created.wireguard_pubkey = Some("wg-public".into());
    created.wireguard_private = Some("wg-private".into());
    created.vpn_router_device_id = Some("0123456789abcdef0123456789abcdef".into());
    let grants = inv.add_boosty_user(&created, 123).await.unwrap();

    assert_eq!(grants, 2);
    assert_eq!(
        inv.list_boosty_links().await.unwrap(),
        vec![(UserId("boosty-123".into()), 123)]
    );
    assert_eq!(
        inv.servers_for_user(&UserId("boosty-123".into()))
            .await
            .unwrap()
            .len(),
        2
    );
    let stored = inv
        .get_user(&UserId("boosty-123".into()))
        .await
        .unwrap()
        .unwrap();
    assert!(stored.sub_token.is_some());
    assert_eq!(stored.wireguard_private.as_deref(), Some("wg-private"));

    assert!(
        inv.add_boosty_user(&created, 123).await.is_err(),
        "a duplicate cannot add partial grants"
    );
}
