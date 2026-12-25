#![allow(clippy::panic, clippy::unwrap_used)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{ServerSubscriptionAudience, SqliteInventory};

const DB_NAME: &str = "inventory.db";
const CORE_VERSION: &str = "1.14.4-vpnctl.4";

struct Fixture {
    inv: SqliteInventory,
    _dir: TempDir,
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
        _dir: dir,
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
