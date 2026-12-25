#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use boosty_api::api_client::ApiClient;
use serde_json::json;
use vpnctl_boosty_bridge::{ApplyMode, sync_from_settings_at, sync_once, sync_once_with_policy};
use vpnctl_core::{Server, User, UserId};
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
