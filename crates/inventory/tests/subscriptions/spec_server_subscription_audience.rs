#![allow(clippy::panic, clippy::unwrap_used)]

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{
    ServerSubscriptionAudience, SqliteInventory, SqliteInventoryError, restore_from, snapshot_to,
};

#[path = "../support/legacy_70.rs"]
mod legacy_70;

const DB_NAME: &str = "inventory.db";
const CORE_VERSION: &str = "1.14.4-vpnctl.4";

struct Fixture {
    inv: SqliteInventory,
    dir: TempDir,
    restricted: ServerId,
    shared: ServerId,
    alice: UserId,
    bob: UserId,
}

fn user(id: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("fixture-uuid-{id}"),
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
        enabled_protocols: Vec::from(
            ["vless+reality", "tuic-v5", "hysteria2"].map(|id| ProtocolId(id.into())),
        ),
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join(DB_NAME))
        .await
        .unwrap();
    let restricted = server("restricted");
    let shared = server("shared");
    let alice = user("alice");
    let bob = user("bob");
    for server in [&restricted, &shared] {
        inv.add_server(server).await.unwrap();
    }
    for account in [&alice, &bob] {
        inv.add_user(account).await.unwrap();
        for server in [&restricted, &shared] {
            inv.grant(&account.id, &server.id).await.unwrap();
        }
    }
    Fixture {
        inv,
        dir,
        restricted: restricted.id,
        shared: shared.id,
        alice: alice.id,
        bob: bob.id,
    }
}

async fn assert_candidates(inv: &SqliteInventory, account: &UserId, expected: &[&ServerId]) {
    let token = inv
        .subscription_servers_for_client(account, None)
        .await
        .unwrap();
    let app = inv
        .subscription_render_inputs_for_client(account, false, Some(CORE_VERSION), false)
        .await
        .unwrap();
    assert_eq!(
        token.iter().map(|server| &server.id).collect::<Vec<_>>(),
        expected,
        "token candidates for {}",
        account.0
    );
    assert_eq!(
        app.iter().map(|input| &input.server.id).collect::<Vec<_>>(),
        expected,
        "app-config candidates for {}",
        account.0
    );
}

async fn assert_all_granted(inv: &SqliteInventory, server: &ServerId) {
    assert!(matches!(
        inv.get_server_subscription_audience(server).await.unwrap(),
        ServerSubscriptionAudience::AllGranted
    ));
}

async fn assert_restricted(inv: &SqliteInventory, server: &ServerId, expected: Option<&UserId>) {
    let ServerSubscriptionAudience::Restricted(user) =
        inv.get_server_subscription_audience(server).await.unwrap()
    else {
        panic!("expected restricted audience for {}", server.0);
    };
    assert_eq!(user.as_ref(), expected);
}

async fn audit_count(inv: &SqliteInventory) -> usize {
    inv.recent_audit(100).await.unwrap().len()
}

#[tokio::test]
async fn restoring_legacy_inventory_defaults_existing_nodes_to_all_granted() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(DB_NAME);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    legacy_70::install_legacy_70(&pool).await;
    sqlx::raw_sql(
        "INSERT INTO servers (id, address, ssh_user, hoster)
         VALUES ('existing', 'existing.example.com', 'root', 'generic');
         INSERT INTO server_kernels (server_id, kernel_id) VALUES ('existing', 'sing-box');
         INSERT INTO server_protocols (server_id, protocol_id) VALUES ('existing', 'vless+reality');",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO users (id, uuid) VALUES ('alice', 'fixture-alice'), ('bob', 'fixture-bob')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (user_id, server_id, client_uuid, granted_at)
         VALUES ('alice', 'existing', 'fixture-grant-alice', '2026-01-01T00:00:00Z'),
                ('bob', 'existing', 'fixture-grant-bob', '2026-01-01T00:00:00Z')",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let restored = dir.path().join("restored-legacy.db");
    restore_from(&path, &restored).await.unwrap();
    let inv = SqliteInventory::open(&restored).await.unwrap();
    let existing = ServerId("existing".into());
    assert_all_granted(&inv, &existing).await;
    for account in [user("alice"), user("bob")] {
        assert_candidates(&inv, &account.id, &[&existing]).await;
    }
}

#[tokio::test]
async fn restriction_filters_delivery_and_preserves_selected_profile_and_grants() {
    let f = fixture().await;
    assert_all_granted(&f.inv, &f.restricted).await;
    for account in [&f.alice, &f.bob] {
        assert_candidates(&f.inv, account, &[&f.restricted, &f.shared]).await;
    }
    f.inv
        .set_server_protocol_hidden(&f.restricted, &ProtocolId("tuic-v5".into()), true)
        .await
        .unwrap();
    f.inv
        .set_grant_protocol_override(
            &f.alice,
            &f.restricted,
            &ProtocolId("hysteria2".into()),
            true,
        )
        .await
        .unwrap();
    let before = f
        .inv
        .subscription_render_inputs_for_client(&f.alice, false, Some(CORE_VERSION), false)
        .await
        .unwrap();
    let original = before
        .iter()
        .find(|input| input.server.id == f.restricted)
        .unwrap();

    f.inv
        .set_server_subscription_audience(&f.restricted, Some(&f.alice))
        .await
        .unwrap();
    assert_restricted(&f.inv, &f.restricted, Some(&f.alice)).await;

    assert_candidates(&f.inv, &f.alice, &[&f.restricted, &f.shared]).await;
    assert_candidates(&f.inv, &f.bob, &[&f.shared]).await;
    let after = f
        .inv
        .subscription_render_inputs_for_client(&f.alice, false, Some(CORE_VERSION), false)
        .await
        .unwrap();
    let selected = after
        .iter()
        .find(|input| input.server.id == f.restricted)
        .unwrap();
    assert_eq!(selected.server.address, original.server.address);
    assert_eq!(selected.client_uuid, original.client_uuid);
    assert_eq!(selected.visible, vec![ProtocolId("vless+reality".into())]);
    assert_eq!(selected.visible, original.visible);

    let granted = f.inv.users_for_server(&f.restricted).await.unwrap();
    assert_eq!(granted.len(), 2);
    for account in [&f.alice, &f.bob] {
        assert!(granted.iter().any(|user| &user.id == account));
    }
}

#[tokio::test]
async fn selection_rejects_ineligible_accounts_and_missing_servers_without_changes() {
    let f = fixture().await;
    let ungranted = user("ungranted");
    let disabled = user("disabled");
    f.inv.add_user(&ungranted).await.unwrap();
    f.inv.grant(&ungranted.id, &f.shared).await.unwrap();
    f.inv.add_user(&disabled).await.unwrap();
    f.inv.grant(&disabled.id, &f.restricted).await.unwrap();
    assert!(f.inv.set_user_disabled(&disabled.id, true).await.unwrap());
    f.inv
        .set_server_subscription_audience(&f.restricted, Some(&f.alice))
        .await
        .unwrap();
    let before = audit_count(&f.inv).await;

    for account in [&UserId("unknown".into()), &ungranted.id, &disabled.id] {
        assert!(
            f.inv
                .set_server_subscription_audience(&f.restricted, Some(account))
                .await
                .is_err(),
            "accepted ineligible account {}",
            account.0
        );
        assert_restricted(&f.inv, &f.restricted, Some(&f.alice)).await;
        assert_eq!(audit_count(&f.inv).await, before);
    }

    let missing = ServerId("missing".into());
    let error = f.inv.get_server_subscription_audience(&missing).await.err();
    assert!(
        matches!(&error, Some(SqliteInventoryError::ServerNotFound)),
        "expected ServerNotFound when reading the missing server's audience, got {error:?}"
    );
    for selection in [Some(&f.alice), None] {
        let error = f
            .inv
            .set_server_subscription_audience(&missing, selection)
            .await
            .err();
        assert!(
            matches!(&error, Some(SqliteInventoryError::ServerNotFound)),
            "expected ServerNotFound when saving {selection:?} for the missing server, got {error:?}"
        );
    }
    assert_restricted(&f.inv, &f.restricted, Some(&f.alice)).await;
    assert_eq!(audit_count(&f.inv).await, before);
}

#[tokio::test]
async fn selecting_and_clearing_audit_each_change_once() {
    let f = fixture().await;
    let before = audit_count(&f.inv).await;
    for (selection, added_audits) in [
        (None, 0),
        (Some(&f.alice), 1),
        (Some(&f.alice), 1),
        (None, 2),
        (None, 2),
    ] {
        f.inv
            .set_server_subscription_audience(&f.restricted, selection)
            .await
            .unwrap();
        assert_eq!(audit_count(&f.inv).await, before + added_audits);
    }
    assert_all_granted(&f.inv, &f.restricted).await;
    assert_candidates(&f.inv, &f.bob, &[&f.restricted, &f.shared]).await;
}

#[tokio::test]
async fn failed_audit_rolls_back_selection_and_clear() {
    let f = fixture().await;
    f.inv
        .set_server_subscription_audience(&f.restricted, Some(&f.alice))
        .await
        .unwrap();
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(f.dir.path().join(DB_NAME)))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_audience_audit BEFORE INSERT ON audit_log
                 BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = audit_count(&f.inv).await;
    for selection in [Some(&f.bob), None] {
        assert!(
            f.inv
                .set_server_subscription_audience(&f.restricted, selection)
                .await
                .is_err()
        );
        assert_restricted(&f.inv, &f.restricted, Some(&f.alice)).await;
        assert_eq!(audit_count(&f.inv).await, before);
    }
}

#[tokio::test]
async fn removed_grant_and_deleted_account_fail_closed_until_explicit_clear() {
    let f = fixture().await;
    f.inv
        .set_server_subscription_audience(&f.restricted, Some(&f.alice))
        .await
        .unwrap();
    f.inv.revoke(&f.alice, &f.restricted).await.unwrap();
    assert_restricted(&f.inv, &f.restricted, Some(&f.alice)).await;
    for account in [&f.alice, &f.bob] {
        assert_candidates(&f.inv, account, &[&f.shared]).await;
    }
    f.inv.grant(&f.alice, &f.restricted).await.unwrap();
    assert_candidates(&f.inv, &f.alice, &[&f.restricted, &f.shared]).await;

    f.inv.remove_user(&f.alice).await.unwrap();
    assert_restricted(&f.inv, &f.restricted, None).await;
    assert_candidates(&f.inv, &f.bob, &[&f.shared]).await;

    f.inv.add_user(&user("alice")).await.unwrap();
    f.inv.grant(&f.alice, &f.restricted).await.unwrap();
    assert_restricted(&f.inv, &f.restricted, None).await;
    assert_candidates(&f.inv, &f.alice, &[]).await;

    f.inv
        .set_server_subscription_audience(&f.restricted, None)
        .await
        .unwrap();
    assert_all_granted(&f.inv, &f.restricted).await;
    assert_candidates(&f.inv, &f.bob, &[&f.restricted, &f.shared]).await;
}

#[tokio::test]
async fn backup_and_restore_preserve_selected_and_empty_restrictions() {
    let f = fixture().await;
    f.inv
        .set_server_subscription_audience(&f.restricted, Some(&f.alice))
        .await
        .unwrap();
    f.inv
        .set_server_subscription_audience(&f.shared, Some(&f.bob))
        .await
        .unwrap();
    f.inv.remove_user(&f.bob).await.unwrap();

    let snapshot = f.dir.path().join("snapshot.db");
    let destination = f.dir.path().join("restored.db");
    snapshot_to(&f.inv, &snapshot).await.unwrap();
    restore_from(&snapshot, &destination).await.unwrap();
    let restored = SqliteInventory::open(&destination).await.unwrap();
    assert_restricted(&restored, &f.restricted, Some(&f.alice)).await;
    assert_restricted(&restored, &f.shared, None).await;
    assert_candidates(&restored, &f.alice, &[&f.restricted]).await;
}
