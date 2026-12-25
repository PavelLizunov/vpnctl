#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use boosty_api::api_client::ApiClient;
use boosty_api::error::{ApiError, AuthError};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::{self, timeout};
use vpnctl_boosty_bridge::{
    ApplyMode, BridgeError, SyncReport, build_client, sync_from_settings_at, sync_once,
    sync_once_with_policy,
};
use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctl_inventory::{BoostySettings, SqliteInventory};

fn subscriber(id: i64, name: &str, status: &str) -> serde_json::Value {
    subscriber_priced(id, name, status, 200.0, "Пингвин-одиночка")
}

fn subscriber_with_off_time(id: i64, name: &str, off_time: i64) -> serde_json::Value {
    let mut value = subscriber(id, name, "inactive");
    value["offTime"] = json!(off_time);
    value
}

fn follower(id: i64, name: &str, status: &str) -> serde_json::Value {
    subscriber_priced(id, name, status, 0.0, "Follower")
}

fn subscriber_priced(
    id: i64,
    name: &str,
    status: &str,
    level_price: f64,
    level_name: &str,
) -> serde_json::Value {
    json!({
        "id": id,
        "name": name,
        "email": "",
        "hasAvatar": false,
        "avatarUrl": "",
        "isOfficial": false,
        "isBlackListed": false,
        "isFeePaid": false,
        "canWrite": true,
        "subscribed": true,
        "status": status,
        "onTime": 1_700_000_000,
        "price": level_price,
        "payments": 0,
        "level": {
            "id": 1,
            "name": level_name,
            "price": level_price,
            "currencyPrices": {},
            "createdAt": 1,
            "ownerId": 1,
            "deleted": false,
            "isHidden": false,
            "isLimited": false,
            "isArchived": false,
            "flags": { "isHidden": false, "isLimited": false, "isArchived": false },
            "data": []
        }
    })
}

fn user(id: &str, disabled: bool) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("uuid-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled,
    }
}

fn vpn_server(id: &str) -> Server {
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
async fn full_sync_enables_disables_and_surfaces_new() {
    let mut server = mockito::Server::new_async().await;

    let body = json!({
        "data": [
            subscriber(100, "Alice", "active"),
            subscriber(200, "Bob", "inactive"),
            subscriber(300, "Carol", "active"),
        ],
        "total": 3, "limit": 100, "offset": 0
    })
    .to_string();

    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());

    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("alice", true)).await.unwrap();
    inv.add_user(&user("bob", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("alice".into()), 100)
        .await
        .unwrap();
    inv.link_boosty_subscriber(&UserId("bob".into()), 200)
        .await
        .unwrap();

    let report = sync_once(&client, &inv, "ninitux", ApplyMode::Full)
        .await
        .unwrap();

    assert_eq!(report.total_subscribers, 3);
    assert_eq!(report.active_subscribers, 2);
    assert_eq!(report.linked, 2);
    assert_eq!(report.enabled, vec!["alice"]);
    assert_eq!(report.disabled, vec!["bob"]);
    assert_eq!(report.new_subscribers.len(), 1);
    assert_eq!(report.new_subscribers[0].subscriber_id, 300);
    assert!(report.errors.is_empty(), "{:?}", report.errors);

    let users = inv.list_users().await.unwrap();
    let alice = users.iter().find(|u| u.id.0 == "alice").unwrap();
    let bob = users.iter().find(|u| u.id.0 == "bob").unwrap();
    assert!(!alice.disabled, "alice re-enabled");
    assert!(bob.disabled, "bob disabled");

    let audits = inv.recent_audit(20).await.unwrap();
    for (action, target) in [("boosty.enable", "alice"), ("boosty.disable", "bob")] {
        let mut flips = audits.iter().filter(|row| row.action == action);
        let row = flips.next().unwrap();
        assert!(flips.next().is_none());
        assert_eq!(row.actor, "boosty-bridge");
        assert_eq!(row.target.as_deref(), Some(target));
        assert_eq!(
            row.payload,
            Some(json!({"reason":"subscription reconcile"}))
        );
    }
}

#[tokio::test]
async fn partial_provisioning_failure_persists_only_a_safe_category_and_committed_flips() {
    let mut server = mockito::Server::new_async().await;
    let _mock = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            json!({
                "data": [subscriber(100, "Alice", "active"), subscriber(321, "Bob", "active")],
                "total": 2, "limit": 100, "offset": 0
            })
            .to_string(),
        )
        .create_async()
        .await;
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("alice", true)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("alice".into()), 100)
        .await
        .unwrap();
    // The automatic account name already belongs to an unrelated user.
    // The underlying error includes that account name.
    inv.add_user(&user("boosty-321", false)).await.unwrap();
    let settings = BoostySettings {
        blog_url: Some("ninitux".into()),
        access_token: Some("fixture-bearer".into()),
        auto_create_users: true,
        ..Default::default()
    };
    let report = sync_from_settings_at(&inv, &settings, ApplyMode::Full, &server.url())
        .await
        .unwrap();
    assert_eq!(report.enabled, vec!["alice"]);
    assert!(report.provisioned.is_empty());
    assert_eq!(report.errors, vec!["Creating a VPN account failed."]);
    assert_eq!(report.new_subscribers[0].subscriber_id, 321);
    let (raw, _) = inv.boosty_last_report().await.unwrap().unwrap();
    assert!(!raw.contains("boosty-321"));
    assert_eq!(serde_json::from_str::<SyncReport>(&raw).unwrap(), report);
}

#[tokio::test]
async fn enable_only_persists_the_exact_pending_lapse_decision() {
    let mut server = mockito::Server::new_async().await;
    let since = 1_700_000_000;
    let body = json!({
        "data": [subscriber_with_off_time(200, "Bob", since + 60),
                 subscriber(201, "Already disabled", "inactive")],
        "total": 2, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("bob", false)).await.unwrap();
    let bob = UserId("bob".into());
    inv.link_boosty_subscriber(&bob, 200).await.unwrap();
    inv.observe_boosty_lapse(&bob, Some(since)).await.unwrap();
    inv.add_user(&user("already-disabled", true)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("already-disabled".into()), 201)
        .await
        .unwrap();
    inv.add_user(&user("protected", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("protected".into()), 202)
        .await
        .unwrap();

    let settings = BoostySettings {
        blog_url: Some("ninitux".into()),
        access_token: Some("fixture-bearer".into()),
        ..Default::default()
    };
    let report = sync_from_settings_at(&inv, &settings, ApplyMode::EnableOnly, &server.url())
        .await
        .unwrap();

    assert_eq!(report.lapsed_pending, vec!["bob"]);
    assert!(report.disabled.is_empty());
    assert_eq!(report.suppressed_disables, vec!["protected"]);
    assert_eq!(
        report.lapse_decisions,
        std::collections::BTreeMap::from([(bob.0.clone(), (200, since))])
    );
    assert!(!inv.get_user(&bob).await.unwrap().unwrap().disabled);
    let (stored_json, _) = inv.boosty_last_report().await.unwrap().unwrap();
    let stored: SyncReport = serde_json::from_str(&stored_json).unwrap();
    assert_eq!(stored.lapsed_pending, report.lapsed_pending);
    assert_eq!(stored.lapse_decisions, report.lapse_decisions);
    let legacy: SyncReport = serde_json::from_str(r#"{"lapsed_pending":["bob"]}"#).unwrap();
    assert_eq!(legacy.lapsed_pending, vec!["bob"]);
    assert!(legacy.lapse_decisions.is_empty());
}

#[tokio::test]
async fn free_followers_are_excluded_from_vpn() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [
            subscriber(300, "Payer", "active"),
            follower(400, "Freeloader", "active"),
            follower(500, "ExFree", "inactive"),
        ],
        "total": 3, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();

    let report = sync_once(&client, &inv, "ninitux", ApplyMode::Full)
        .await
        .unwrap();

    assert_eq!(
        report.active_subscribers, 1,
        "only the paid payer is eligible"
    );
    assert_eq!(
        report.excluded_unpaid, 1,
        "one active free follower excluded"
    );
    assert_eq!(report.new_subscribers.len(), 1);
    assert_eq!(report.new_subscribers[0].subscriber_id, 300);
    assert!(
        report
            .new_subscribers
            .iter()
            .all(|s| s.subscriber_id != 400),
        "free follower must NOT be surfaced to link"
    );
}

#[tokio::test]
async fn linked_user_downgraded_to_free_is_disabled() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [
            follower(600, "Downgraded", "active"),
            subscriber(700, "StillPaying", "active"),
        ],
        "total": 2, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("carol", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("carol".into()), 600)
        .await
        .unwrap();

    let report = sync_once(&client, &inv, "ninitux", ApplyMode::Full)
        .await
        .unwrap();

    assert_eq!(
        report.disabled,
        vec!["carol"],
        "downgrade to free = disable"
    );
    assert!(
        report.suppressed_disables.is_empty(),
        "fail-safe must not engage when a paid subscriber remains"
    );
    let users = inv.list_users().await.unwrap();
    let carol = users.iter().find(|u| u.id.0 == "carol").unwrap();
    assert!(carol.disabled, "carol disabled after downgrade to free");
}

#[tokio::test]
async fn fractional_paid_price_is_eligible() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [ subscriber_priced(800, "Centsub", "active", 0.5, "Promo") ],
        "total": 1, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();

    let report = sync_once(&client, &inv, "ninitux", ApplyMode::Full)
        .await
        .unwrap();
    assert_eq!(report.active_subscribers, 1, "0.5 price is paid → eligible");
    assert_eq!(report.excluded_unpaid, 0);
    assert_eq!(report.new_subscribers.len(), 1);
    assert_eq!(report.new_subscribers[0].subscriber_id, 800);
}

#[tokio::test]
async fn linked_free_follower_under_enable_only_is_pending_not_disabled() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [
            follower(600, "Freeloader", "active"),
            subscriber(700, "StillPaying", "active"),
        ],
        "total": 2, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("dave", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("dave".into()), 600)
        .await
        .unwrap();

    let report = sync_once(&client, &inv, "ninitux", ApplyMode::EnableOnly)
        .await
        .unwrap();
    assert_eq!(
        report.lapsed_pending,
        vec!["dave"],
        "free-tier linked → pending"
    );
    assert!(
        report.disabled.is_empty(),
        "EnableOnly must not auto-disable"
    );
    let users = inv.list_users().await.unwrap();
    let dave = users.iter().find(|u| u.id.0 == "dave").unwrap();
    assert!(!dave.disabled, "dave stays enabled until operator confirms");
}

#[tokio::test]
async fn all_active_free_roster_disables_only_confirmed_downgrades() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [
            follower(600, "NowFree", "active"),
            follower(601, "AlsoFree", "active"),
        ],
        "total": 2, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("carol", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("carol".into()), 600)
        .await
        .unwrap();
    inv.add_user(&user("missing", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("missing".into()), 602)
        .await
        .unwrap();

    let report = sync_once(&client, &inv, "ninitux", ApplyMode::Full)
        .await
        .unwrap();

    assert_eq!(report.disabled, vec!["carol"]);
    assert_eq!(report.suppressed_disables, vec!["missing"]);
    let users = inv.list_users().await.unwrap();
    let carol = users.iter().find(|u| u.id.0 == "carol").unwrap();
    assert!(
        carol.disabled,
        "confirmed downgrade must disable the last payer"
    );
    assert!(
        !users.iter().find(|u| u.id.0 == "missing").unwrap().disabled,
        "an absent subscriber stays protected in the same sync"
    );
}

#[tokio::test]
async fn confirmed_free_downgrade_waits_for_grace_then_disables_once() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [follower(600, "NowFree", "active")],
        "total": 1, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let uid = UserId("carol".into());
    inv.add_user(&user("carol", false)).await.unwrap();
    inv.link_boosty_subscriber(&uid, 600).await.unwrap();

    let first = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 14, false)
        .await
        .unwrap();
    assert_eq!(first.grace_pending, vec!["carol"]);
    assert!(first.disabled.is_empty());
    assert!(first.suppressed_disables.is_empty());
    assert!(!inv.get_user(&uid).await.unwrap().unwrap().disabled);
    assert!(
        inv.recent_audit(20)
            .await
            .unwrap()
            .iter()
            .all(|row| row.action != "boosty.disable")
    );

    inv.observe_boosty_lapse(&uid, Some(first.observed_at - 15 * 86_400))
        .await
        .unwrap();
    let expired = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 14, false)
        .await
        .unwrap();
    assert_eq!(expired.disabled, vec!["carol"]);
    assert!(expired.grace_pending.is_empty());
    assert!(expired.suppressed_disables.is_empty());
    assert!(expired.errors.is_empty());
    assert!(inv.get_user(&uid).await.unwrap().unwrap().disabled);

    let retry = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 14, false)
        .await
        .unwrap();
    assert!(retry.disabled.is_empty());
    let audits = inv.recent_audit(20).await.unwrap();
    assert_eq!(
        audits
            .iter()
            .filter(|row| row.action == "boosty.disable" && row.target.as_deref() == Some("carol"))
            .count(),
        1
    );
}

#[tokio::test]
async fn zero_paid_roster_suppresses_disable_of_absent_subscriber() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [follower(601, "FreeFollower", "active")],
        "total": 1, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let uid = UserId("carol".into());
    inv.add_user(&user("carol", false)).await.unwrap();
    inv.link_boosty_subscriber(&uid, 600).await.unwrap();
    inv.observe_boosty_lapse(&uid, Some(1)).await.unwrap();
    let future = UserId("future-clock".into());
    inv.add_user(&user("future-clock", false)).await.unwrap();
    inv.link_boosty_subscriber(&future, 602).await.unwrap();
    inv.observe_boosty_lapse(&future, Some(i64::MAX))
        .await
        .unwrap();

    let report = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 14, false)
        .await
        .unwrap();
    assert!(report.disabled.is_empty());
    assert!(report.grace_pending.is_empty());
    assert_eq!(report.suppressed_disables, vec!["carol", "future-clock"]);
    assert!(report.lapse_decisions.is_empty());
    assert!(!inv.get_user(&uid).await.unwrap().unwrap().disabled);
    assert_eq!(
        inv.list_boosty_links_with_lapse().await.unwrap(),
        vec![(uid, 600, Some(1)), (future, 602, Some(i64::MAX))],
        "a protected absence preserves the stored lapse"
    );
    assert!(
        inv.recent_audit(20)
            .await
            .unwrap()
            .iter()
            .all(|row| row.action != "boosty.disable")
    );
}

#[tokio::test]
async fn empty_roster_suppresses_disables() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({ "data": [], "total": 0, "limit": 100, "offset": 0 }).to_string();
    let roster = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .expect(3)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("bob", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("bob".into()), 200)
        .await
        .unwrap();

    for mode in [ApplyMode::DryRun, ApplyMode::EnableOnly, ApplyMode::Full] {
        let report = sync_once(&client, &inv, "ninitux", mode).await.unwrap();
        assert!(report.disabled.is_empty(), "{report:?}");
        assert!(report.lapsed_pending.is_empty(), "{report:?}");
        assert!(report.lapse_decisions.is_empty(), "{report:?}");
        assert_eq!(report.suppressed_disables, vec!["bob"]);
        assert_eq!(
            inv.list_boosty_links_with_lapse().await.unwrap(),
            vec![(UserId("bob".into()), 200, None)],
            "a protected absence cannot start the lapse clock in {mode:?}"
        );
    }
    let users = inv.list_users().await.unwrap();
    assert!(!users[0].disabled, "empty roster must not disable bob");
    assert!(
        inv.recent_audit(20)
            .await
            .unwrap()
            .iter()
            .all(|row| row.action != "boosty.disable" && !row.action.starts_with("boosty.lapse."))
    );
    roster.assert_async().await;
}

#[tokio::test]
async fn api_error_aborts_with_zero_writes() {
    let mut server = mockito::Server::new_async().await;
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(500)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("bob", false)).await.unwrap();
    inv.add_user(&user("alice", true)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("bob".into()), 200)
        .await
        .unwrap();
    inv.link_boosty_subscriber(&UserId("alice".into()), 100)
        .await
        .unwrap();

    let before = inv.recent_audit(20).await.unwrap().len();
    let res = sync_once(&client, &inv, "ninitux", ApplyMode::Full).await;
    assert!(res.is_err(), "500 must abort the pass");

    let users = inv.list_users().await.unwrap();
    let bob = users.iter().find(|u| u.id.0 == "bob").unwrap();
    let alice = users.iter().find(|u| u.id.0 == "alice").unwrap();
    assert!(!bob.disabled, "bob untouched");
    assert!(alice.disabled, "alice untouched");
    let audits = inv.recent_audit(20).await.unwrap();
    assert_eq!(audits.len(), before, "no writes on API error");
}

#[tokio::test]
async fn rotated_refresh_token_persisted_even_when_roster_fetch_fails() {
    let mut server = mockito::Server::new_async().await;
    let _refresh = server
        .mock("POST", "/oauth/token/")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"access_token":"acc2","refresh_token":"ref2","expires_in":3600}"#)
        .create_async()
        .await;
    let _subs = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(500)
        .create_async()
        .await;

    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let settings = BoostySettings {
        enabled: true,
        blog_url: Some("ninitux".into()),
        access_token: None,
        refresh_token: Some("ref1".into()),
        device_id: Some("dev".into()),
        poll_interval_secs: 3600,
        auto_disable_lapsed: false,
        grace_days: 14,
        auto_create_users: false,
    };
    inv.set_boosty_settings(&settings).await.unwrap();

    let result = sync_from_settings_at(&inv, &settings, ApplyMode::DryRun, &server.url()).await;
    assert!(result.is_err(), "roster 500 must fail the pass");

    let after = inv.get_boosty_settings().await.unwrap();
    assert_eq!(
        after.refresh_token.as_deref(),
        Some("ref2"),
        "rotated token must be persisted despite the failed sync"
    );
}

#[tokio::test]
async fn refresh_rotation_survives_cancellation_while_roster_is_pending() {
    use std::sync::{Arc, Mutex, mpsc};

    for recover_bearer in [false, true] {
        let mut server = mockito::Server::new_async().await;
        let _bearer_failure = if recover_bearer {
            Some(
                server
                    .mock("GET", "/v1/blog/ninitux/subscribers")
                    .match_query(mockito::Matcher::Any)
                    .match_header("authorization", "Bearer expired-access")
                    .with_status(401)
                    .create_async()
                    .await,
            )
        } else {
            None
        };
        let refresh = server
            .mock("POST", "/oauth/token/")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(
                r#"{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}"#,
            )
            .create_async()
            .await;
        let roster_started = Arc::new(tokio::sync::Notify::new());
        let started = Arc::clone(&roster_started);
        let (release, wait) = mpsc::channel();
        let wait = Mutex::new(wait);
        let roster = server
            .mock("GET", "/v1/blog/ninitux/subscribers")
            .match_query(mockito::Matcher::Any)
            .match_header("authorization", "Bearer new-access")
            .with_status(200)
            .with_chunked_body(move |_| {
                started.notify_one();
                let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(5));
                Ok(())
            })
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let settings = BoostySettings {
            blog_url: Some("ninitux".into()),
            access_token: recover_bearer.then(|| "expired-access".into()),
            refresh_token: Some("old-refresh".into()),
            device_id: Some("device".into()),
            ..Default::default()
        };
        inv.set_boosty_settings(&settings).await.unwrap();
        let base_url = server.url();
        let saved_refresh = {
            let sync = sync_from_settings_at(&inv, &settings, ApplyMode::DryRun, &base_url);
            tokio::pin!(sync);
            tokio::select! {
                result = &mut sync => panic!("sync finished before roster was released: {result:?}"),
                started = tokio::time::timeout(Duration::from_secs(5), roster_started.notified()) => {
                    started.expect("roster request must start");
                }
            }
            inv.get_boosty_settings().await.unwrap().refresh_token
            // Dropping the pending sync models the admin request timeout.
        };
        release.send(()).unwrap();
        assert_eq!(saved_refresh.as_deref(), Some("new-refresh"));
        let reopened = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        assert_eq!(
            reopened
                .get_boosty_settings()
                .await
                .unwrap()
                .refresh_token
                .as_deref(),
            Some("new-refresh")
        );
        refresh.assert_async().await;
        roster.assert_async().await;
    }
}

// Wait for a real request before switching to virtual time. Keep the socket open
// so a connection error cannot stand in for the configured response deadline.
async fn silent_server() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

async fn assert_request_timeout<T, E: Into<BridgeError>>(
    listener: TcpListener,
    expected: &str,
    request: impl Future<Output = Result<T, E>>,
) {
    tokio::pin!(request);
    let receive = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with(expected), "unexpected request line");
        reader
    };
    let _connection = tokio::select! {
        _ = &mut request => panic!("request finished before reaching the test server"),
        socket = timeout(Duration::from_secs(5), receive) => socket.expect("no HTTP request"),
    };

    time::pause();
    let start = time::Instant::now();
    let result = timeout(Duration::from_secs(45), request).await;
    let elapsed = start.elapsed();
    time::resume();
    let error = match result {
        Ok(Err(e)) => e.into(),
        _ => panic!("silent server must trigger the client timeout"),
    };
    let http = match error {
        BridgeError::Auth(AuthError::HttpRequest(e))
        | BridgeError::Api(ApiError::Auth(AuthError::HttpRequest(e)) | ApiError::HttpRequest(e)) => {
            e
        }
        _ => panic!("expected a transport error"),
    };
    assert!(http.is_timeout());
    assert!(
        (Duration::from_secs(25)..Duration::from_secs(35)).contains(&elapsed),
        "expected a 30s timeout, got {elapsed:?}"
    );
}

#[tokio::test]
async fn build_client_prefers_bearer_flow_when_both_creds_set() {
    let settings = BoostySettings {
        access_token: Some("static-acc".into()),
        refresh_token: Some("ref1".into()),
        device_id: Some("dev".into()),
        ..Default::default()
    };
    let (listener, url) = silent_server().await;
    let client = build_client(&settings, &url).await.unwrap();
    assert_eq!(client.refresh_token().await, None);
    assert_request_timeout(
        listener,
        "GET /v1/blog/b/subscribers ",
        client.get_subscribers("b", None, None, None, None),
    )
    .await;
}

#[tokio::test]
async fn build_client_uses_refresh_flow_when_only_refresh_creds_set() {
    let settings = BoostySettings {
        access_token: None,
        refresh_token: Some("ref1".into()),
        device_id: Some("dev".into()),
        ..Default::default()
    };
    let (listener, url) = silent_server().await;
    let client = build_client(&settings, &url).await.unwrap();
    assert_eq!(client.refresh_token().await.as_deref(), Some("ref1"));
    assert_request_timeout(
        listener,
        "POST /oauth/token/ ",
        client.get_subscribers("b", None, None, None, None),
    )
    .await;
}

#[tokio::test]
async fn bearer_client_times_out_on_a_silent_roster() {
    let (listener, url) = silent_server().await;
    let bearer = vpnctl_boosty_bridge::build_bearer_client("acc123", &url)
        .await
        .unwrap();
    assert_eq!(bearer.refresh_token().await, None);
    assert_request_timeout(
        listener,
        "GET /v1/blog/b/subscribers ",
        bearer.get_subscribers("b", None, None, None, None),
    )
    .await;
}

#[tokio::test]
async fn refresh_client_times_out_on_a_silent_token_endpoint() {
    let (listener, url) = silent_server().await;
    let refresh = vpnctl_boosty_bridge::build_refresh_client("ref123", "dev123", &url)
        .await
        .unwrap();
    assert_eq!(refresh.refresh_token().await.as_deref(), Some("ref123"));
    assert_request_timeout(
        listener,
        "POST /oauth/token/ ",
        refresh.get_subscribers("b", None, None, None, None),
    )
    .await;
}

#[tokio::test]
async fn sync_from_settings_recovers_via_refresh_flow_on_bearer_401() {
    let mut server = mockito::Server::new_async().await;
    let m_unauth = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .match_header("authorization", "Bearer dead-acc")
        .with_status(401)
        .create_async()
        .await;

    let refresh_body = json!({
        "access_token": "new-acc",
        "refresh_token": "new-ref",
        "expires_in": 3600
    })
    .to_string();
    let m_refresh = server
        .mock("POST", "/oauth/token/")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(refresh_body)
        .create_async()
        .await;

    let roster_body = json!({
        "data": [subscriber_priced(100, "Alice", "active", 500.0, "Tier1")],
        "total": 1, "limit": 100, "offset": 0
    })
    .to_string();
    let m_subscribers = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .match_header("authorization", "Bearer new-acc")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(roster_body)
        .create_async()
        .await;

    let dir = tempfile::TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let settings = BoostySettings {
        enabled: true,
        blog_url: Some("ninitux".into()),
        access_token: Some("dead-acc".into()),
        refresh_token: Some("old-ref".into()),
        device_id: Some("dev-1".into()),
        ..Default::default()
    };
    inv.set_boosty_settings(&settings).await.unwrap();

    let report = sync_from_settings_at(&inv, &settings, ApplyMode::DryRun, &server.url())
        .await
        .expect("sync must recover via refresh flow on bearer 401");

    assert_eq!(report.active_subscribers, 1);
    m_unauth.assert_async().await;
    m_refresh.assert_async().await;
    m_subscribers.assert_async().await;

    let after = inv.get_boosty_settings().await.unwrap();
    assert_eq!(after.refresh_token.as_deref(), Some("new-ref"));
    assert_eq!(
        after.access_token.as_deref(),
        Some("new-acc"),
        "refreshed access token must be reused after recovery"
    );

    sync_from_settings_at(&inv, &after, ApplyMode::DryRun, &server.url())
        .await
        .expect("next pass must reuse the recovered session without refreshing");
    m_refresh.assert_async().await;
}

#[tokio::test]
async fn forbidden_roster_does_not_rotate_session() {
    let mut server = mockito::Server::new_async().await;
    let _forbidden = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(403)
        .create_async()
        .await;
    let refresh = server
        .mock("POST", "/oauth/token/")
        .expect(0)
        .create_async()
        .await;
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let settings = BoostySettings {
        blog_url: Some("ninitux".into()),
        access_token: Some("test-access".into()),
        refresh_token: Some("test-refresh".into()),
        device_id: Some("test-device".into()),
        ..Default::default()
    };
    inv.set_boosty_settings(&settings).await.unwrap();
    let before = inv.recent_audit(100).await.unwrap().len();
    let error = sync_from_settings_at(&inv, &settings, ApplyMode::Full, &server.url())
        .await
        .unwrap_err();
    let summary = vpnctl_boosty_bridge::sync_failure_summary(&error);
    assert!(summary.contains("owner"));
    assert!(!summary.contains("credentials are dead"));
    assert_eq!(
        inv.get_boosty_settings().await.unwrap().refresh_token,
        settings.refresh_token
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
    refresh.assert_async().await;
}

#[tokio::test]
async fn inconsistent_roster_pages_cannot_mutate_users_lapses_or_reports() {
    let first_sub = subscriber(100, "First payer", "active");
    for (first, second) in [
        (
            json!({"data":[first_sub.clone()],"total":1,"limit":100,"offset":7}),
            json!({}),
        ),
        (
            json!({"data":[first_sub.clone()],"total":2,"limit":100,"offset":0}),
            json!({"data":[],"total":2,"limit":100,"offset":1}),
        ),
        (
            json!({"data":[first_sub.clone()],"total":2,"limit":100,"offset":0}),
            json!({"data":[first_sub.clone()],"total":2,"limit":100,"offset":1}),
        ),
        (
            json!({"data":[first_sub.clone()],"total":2,"limit":100,"offset":0}),
            json!({"data":[subscriber(200,"Second payer","active")],"total":3,"limit":100,"offset":1}),
        ),
        (
            json!({"data":[first_sub.clone()],"total":2,"limit":100,"offset":0}),
            json!({"data":[subscriber(200,"Second payer","active")],"total":2,"limit":100,"offset":0}),
        ),
        (
            json!({"data":[first_sub.clone(),first_sub.clone()],"total":2,"limit":100,"offset":0}),
            json!({}),
        ),
    ] {
        let mut server = mockito::Server::new_async().await;
        let _first = server
            .mock("GET", "/v1/blog/ninitux/subscribers")
            .match_query(mockito::Matcher::UrlEncoded("offset".into(), "0".into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(first.to_string())
            .create_async()
            .await;
        let _second = server
            .mock("GET", "/v1/blog/ninitux/subscribers")
            .match_query(mockito::Matcher::UrlEncoded("offset".into(), "1".into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(second.to_string())
            .create_async()
            .await;
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        inv.add_user(&user("absent", false)).await.unwrap();
        inv.link_boosty_subscriber(&UserId("absent".into()), 999)
            .await
            .unwrap();
        let before = inv.recent_audit(100).await.unwrap().len();
        let client = ApiClient::new(reqwest::Client::new(), server.url());
        assert!(
            sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 0, true)
                .await
                .is_err()
        );
        let users = inv.list_users().await.unwrap();
        assert_eq!(users.len(), 1);
        assert!(!users[0].disabled);
        assert_eq!(inv.list_boosty_links_with_lapse().await.unwrap()[0].2, None);
        assert!(inv.boosty_last_report().await.unwrap().is_none());
        assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
    }
}

#[tokio::test]
async fn complete_paginated_roster_provisions_once_and_preserves_existing_links() {
    let mut server = mockito::Server::new_async().await;
    let _first = server.mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::UrlEncoded("offset".into(),"0".into()))
        .with_status(200).with_header("content-type","application/json")
        .with_body(json!({"data":[subscriber(100,"Linked payer","active")],"total":2,"limit":100,"offset":0}).to_string())
        .create_async().await;
    let _second = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::UrlEncoded("offset".into(), "1".into()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            json!({"data":[subscriber(200,"New payer","active")],"total":2,"limit":100,"offset":1})
                .to_string(),
        )
        .create_async()
        .await;
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("manual", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("manual".into()), 100)
        .await
        .unwrap();
    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let first = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 0, true)
        .await
        .unwrap();
    assert_eq!(first.provisioned, vec!["boosty-200"]);
    let retry = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 0, true)
        .await
        .unwrap();
    assert!(retry.provisioned.is_empty());
    assert_eq!(inv.list_users().await.unwrap().len(), 2);
    assert!(
        inv.get_user(&UserId("boosty-100".into()))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn boosty_next_offsets_accept_complete_and_paginated_rosters() {
    for total in [1, 2] {
        let mut server = mockito::Server::new_async().await;
        let first = server
            .mock("GET", "/v1/blog/ninitux/subscribers")
            .match_query(mockito::Matcher::UrlEncoded("offset".into(), "0".into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({"data":[subscriber(100,"First payer","active")],"total":total,"limit":100,"offset":1}).to_string())
            .expect(1)
            .create_async().await;
        let second = server
            .mock("GET", "/v1/blog/ninitux/subscribers")
            .match_query(mockito::Matcher::UrlEncoded("offset".into(), "1".into()))
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(json!({"data":[subscriber(200,"Second payer","active")],"total":total,"limit":100,"offset":2}).to_string())
            .expect(usize::from(total == 2))
            .create_async().await;
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let client = ApiClient::new(reqwest::Client::new(), server.url());
        let report = sync_once(&client, &inv, "ninitux", ApplyMode::DryRun)
            .await
            .unwrap();
        assert_eq!(report.total_subscribers, total);
        assert_eq!(report.active_subscribers, total);
        let ids: Vec<_> = report
            .new_subscribers
            .iter()
            .map(|s| s.subscriber_id)
            .collect();
        assert_eq!(
            ids,
            if total == 1 {
                vec![100]
            } else {
                vec![100, 200]
            }
        );
        assert!(inv.list_users().await.unwrap().is_empty());
        first.assert_async().await;
        second.assert_async().await;
    }
}

#[tokio::test]
async fn full_mode_waits_fourteen_days_before_disabling() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [
            subscriber_with_off_time(100, "Grace", now - 13 * 86_400),
            subscriber_with_off_time(200, "Expired", now - 15 * 86_400),
        ],
        "total": 2, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_user(&user("grace", false)).await.unwrap();
    inv.add_user(&user("expired", false)).await.unwrap();
    inv.link_boosty_subscriber(&UserId("grace".into()), 100)
        .await
        .unwrap();
    inv.link_boosty_subscriber(&UserId("expired".into()), 200)
        .await
        .unwrap();

    let report = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::Full, 14, false)
        .await
        .unwrap();

    assert_eq!(report.grace_pending, vec!["grace"]);
    assert_eq!(report.disabled, vec!["expired"]);
    assert!(report.lapse_decisions.is_empty());
    assert!(
        !inv.get_user(&UserId("grace".into()))
            .await
            .unwrap()
            .unwrap()
            .disabled
    );
    assert!(
        inv.get_user(&UserId("expired".into()))
            .await
            .unwrap()
            .unwrap()
            .disabled
    );
}

#[tokio::test]
async fn new_paid_subscriber_gets_complete_user_and_every_server() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [subscriber(321, "New payer", "active")],
        "total": 1, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    inv.add_server(&vpn_server("de")).await.unwrap();
    inv.add_server(&vpn_server("fi")).await.unwrap();

    let report = sync_once_with_policy(&client, &inv, "ninitux", ApplyMode::EnableOnly, 14, true)
        .await
        .unwrap();

    assert_eq!(report.provisioned, vec!["boosty-321"]);
    assert!(report.new_subscribers.is_empty());
    let created = inv
        .get_user(&UserId("boosty-321".into()))
        .await
        .unwrap()
        .unwrap();
    assert!(created.tuic_password.is_some());
    assert!(created.wireguard_pubkey.is_some());
    assert!(created.wireguard_private.is_some());
    assert!(created.sub_token.is_some());
    assert!(created.vpn_router_device_id.is_some());
    assert_eq!(
        inv.servers_for_user(&created.id).await.unwrap().len(),
        2,
        "every current server is granted"
    );
    let audit = inv
        .recent_audit(10)
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.action == "boosty.provision")
        .unwrap();
    let payload = audit.payload.unwrap().to_string();
    assert!(payload.contains("\"servers_granted\":2"));
    assert!(!payload.contains("password"));
    assert!(!payload.contains("private"));
    assert!(!payload.contains("token"));
}

#[tokio::test]
async fn concurrent_syncs_cannot_create_two_users_for_one_subscriber() {
    let mut server = mockito::Server::new_async().await;
    let body = json!({
        "data": [subscriber(654, "Concurrent payer", "active")],
        "total": 1, "limit": 100, "offset": 0
    })
    .to_string();
    let _m = server
        .mock("GET", "/v1/blog/ninitux/subscribers")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(body)
        .create_async()
        .await;

    let client_a = ApiClient::new(reqwest::Client::new(), server.url());
    let client_b = ApiClient::new(reqwest::Client::new(), server.url());
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();

    let (a, b) = tokio::join!(
        sync_once_with_policy(&client_a, &inv, "ninitux", ApplyMode::EnableOnly, 14, true),
        sync_once_with_policy(&client_b, &inv, "ninitux", ApplyMode::EnableOnly, 14, true),
    );
    assert!(a.is_ok(), "{a:?}");
    assert!(b.is_ok(), "{b:?}");
    let links = inv.list_boosty_links().await.unwrap();
    assert_eq!(
        links
            .iter()
            .filter(|(_, subscriber_id)| *subscriber_id == 654)
            .count(),
        1
    );
    assert_eq!(
        inv.list_users()
            .await
            .unwrap()
            .iter()
            .filter(|u| u.id.0.starts_with("boosty-654"))
            .count(),
        1
    );
}

#[tokio::test]
async fn hung_server_times_out_instead_of_hanging_forever() {
    let (listener, url) = silent_server().await;
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let settings = BoostySettings {
        blog_url: Some("b".into()),
        refresh_token: Some("r".into()),
        device_id: Some("d".into()),
        ..Default::default()
    };

    assert_request_timeout(
        listener,
        "POST /oauth/token/ ",
        sync_from_settings_at(&inv, &settings, ApplyMode::DryRun, &url),
    )
    .await;
}
