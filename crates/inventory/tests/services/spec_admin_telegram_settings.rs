#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};
use sqlx::{Executor, SqlitePool, sqlite::SqliteConnectOptions};
use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId};
use vpnctl_inventory::{SqliteInventory, TelegramConfig};

const TELEGRAM: &str = "settings.telegram.set";
const LANGUAGE: &str = "settings.notification.language";

struct Fixture {
    inv: SqliteInventory,
    sql: SqlitePool,
    prior_events: usize,
    _dir: TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("inventory.db");
        let inv = SqliteInventory::open(&path).await.unwrap();
        let sql = SqlitePool::connect_with(SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        sql.execute("CREATE TABLE observed_updates (id INTEGER)")
            .await
            .unwrap();
        sql.execute(
            "CREATE TRIGGER observe_settings AFTER UPDATE ON notification_settings
             BEGIN INSERT INTO observed_updates VALUES (NEW.id); END",
        )
        .await
        .unwrap();
        Self {
            prior_events: inv.recent_audit(20).await.unwrap().len(),
            inv,
            sql,
            _dir: dir,
        }
    }

    async fn config(&self) -> TelegramConfig {
        self.inv.get_telegram_config().await.unwrap().unwrap()
    }

    async fn updates(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM observed_updates")
            .fetch_one(&self.sql)
            .await
            .unwrap()
    }

    async fn assert_resubmission_rejected(&self, expected: &TelegramConfig) {
        let before = self.config().await;
        let writes = self.updates().await;
        let events = self.inv.recent_audit(20).await.unwrap().len();
        assert!(
            !self
                .inv
                .set_admin_telegram_config(
                    expected,
                    expected.token.as_deref(),
                    expected.chat_id.as_deref(),
                    expected.proxy_via_server_id.as_deref(),
                )
                .await
                .unwrap()
        );
        assert!(self.config().await == before);
        assert_eq!(self.updates().await, writes);
        assert_eq!(self.inv.recent_audit(20).await.unwrap().len(), events);
    }

    async fn effects(&self, expected: &[(&str, Value)]) {
        assert_eq!(self.updates().await, i64::try_from(expected.len()).unwrap());

        let mut entries = self.inv.recent_audit(20).await.unwrap();
        assert_eq!(entries.len(), self.prior_events + expected.len());
        // Ignore any server registration events when checking the settings payloads.
        entries.retain(|entry| entry.action.starts_with("settings."));
        assert_eq!(entries.len(), expected.len());
        for (action, payload) in expected {
            let index = entries
                .iter()
                .position(|entry| {
                    entry.action == *action && entry.payload.as_ref() == Some(payload)
                })
                .expect("missing exact settings audit event");
            let entry = entries.swap_remove(index);
            assert_eq!(entry.actor, "admin");
            assert!(entry.target.is_none());
        }
    }
}

fn telegram(token: bool, chat: bool, proxy: &str) -> (&'static str, Value) {
    (
        TELEGRAM,
        json!({
            "token_set": token, "chat_id_set": chat, "proxy_via_server_id": proxy
        }),
    )
}

#[tokio::test]
async fn each_setting_preserves_the_other_including_across_stale_language_snapshots() {
    let mut f = Fixture::new().await;
    f.inv
        .add_server(&Server {
            id: ServerId("relay".into()),
            address: "192.0.2.10".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();

    f.prior_events = f.inv.recent_audit(20).await.unwrap().len();
    let initial = f.config().await;
    f.inv.set_notification_language(Some("ru")).await.unwrap();
    assert!(
        f.inv
            .set_admin_telegram_config(&initial, Some("placeholder"), Some("123"), Some("relay"))
            .await
            .unwrap()
    );
    let saved = f.config().await;
    assert_eq!(saved.token.as_deref(), Some("placeholder"));
    assert_eq!(saved.chat_id.as_deref(), Some("123"));
    assert_eq!(saved.proxy_via_server_id.as_deref(), Some("relay"));
    assert_eq!(saved.language.as_deref(), Some("ru"));

    let mut events = vec![
        (LANGUAGE, json!({"language":"ru"})),
        telegram(true, true, "relay"),
    ];
    f.effects(&events).await;
    f.inv.set_notification_language(Some("ru")).await.unwrap();
    assert!(
        f.inv
            .set_admin_telegram_config(&saved, Some("placeholder"), Some("123"), Some("relay"))
            .await
            .unwrap()
    );
    f.effects(&events).await;

    f.inv.set_notification_language(None).await.unwrap();
    let mut without_language = saved.clone();
    without_language.language = None;
    assert!(f.config().await == without_language);
    events.push((LANGUAGE, json!({"language":null})));
    f.effects(&events).await;

    assert!(
        f.inv
            .set_admin_telegram_config(&saved, None, None, None)
            .await
            .unwrap()
    );
    assert!(f.config().await == initial);
    events.push(telegram(false, false, ""));
    f.effects(&events).await;
}

#[tokio::test]
async fn every_stale_field_and_missing_route_reject_the_change_without_writes() {
    let f = Fixture::new().await;
    let initial = f.config().await;
    let mut old_token = initial.clone();
    old_token.token = Some("old".into());
    let mut old_chat = initial.clone();
    old_chat.chat_id = Some("123".into());
    let mut old_proxy = initial.clone();
    old_proxy.proxy_via_server_id = Some("old-relay".into());
    for stale in [old_token, old_chat, old_proxy] {
        f.assert_resubmission_rejected(&stale).await;
        assert!(
            !f.inv
                .set_admin_telegram_config(&stale, Some("new"), None, None)
                .await
                .unwrap()
        );
        // A stale request cannot succeed even if its desired state already exists.
        assert!(
            !f.inv
                .set_admin_telegram_config(&stale, None, None, None)
                .await
                .unwrap()
        );
    }
    assert!(
        !f.inv
            .set_admin_telegram_config(&initial, Some("new"), Some("456"), Some("missing"))
            .await
            .unwrap()
    );
    assert!(f.config().await == initial);
    f.effects(&[]).await;
}

#[tokio::test]
async fn unchanged_settings_still_require_an_existing_proxy() {
    let f = Fixture::new().await;
    f.inv
        .set_telegram_config(Some("placeholder"), Some("123"), Some("missing"))
        .await
        .unwrap();
    let current = f.config().await;
    assert_eq!(current.proxy_via_server_id.as_deref(), Some("missing"));
    f.assert_resubmission_rejected(&current).await;
}

#[tokio::test]
async fn concurrent_saves_from_one_snapshot_commit_only_the_winners_values_and_audit() {
    let f = Fixture::new().await;
    let initial = f.config().await;
    let (first, second) = tokio::join!(
        f.inv
            .set_admin_telegram_config(&initial, Some("placeholder"), None, None),
        f.inv
            .set_admin_telegram_config(&initial, None, Some("456"), None),
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_ne!(first, second);
    let mut winner = initial;
    winner.token = first.then(|| "placeholder".into());
    winner.chat_id = second.then(|| "456".into());
    assert!(f.config().await == winner);
    f.effects(&[telegram(first, second, "")]).await;
}

#[tokio::test]
async fn ignored_or_aborted_settings_and_audit_writes_roll_back_both_setters() {
    for operation in ["UPDATE ON notification_settings", "INSERT ON audit_log"] {
        for failure in ["IGNORE", "ABORT, 'test failure'"] {
            let f = Fixture::new().await;
            let initial = f.config().await;
            let trigger = format!(
                "CREATE TRIGGER reject_write BEFORE {operation} BEGIN SELECT RAISE({failure}); END"
            );
            f.sql.execute(trigger.as_str()).await.unwrap();

            assert!(
                f.inv
                    .set_admin_telegram_config(&initial, Some("placeholder"), Some("123"), None)
                    .await
                    .is_err()
            );
            assert!(f.config().await == initial);
            f.effects(&[]).await;

            assert!(f.inv.set_notification_language(Some("ru")).await.is_err());
            assert!(f.config().await == initial);
            f.effects(&[]).await;
        }
    }
}

#[tokio::test]
async fn missing_settings_row_is_an_error_even_for_a_clear() {
    let f = Fixture::new().await;
    let initial = f.config().await;
    f.sql
        .execute("DELETE FROM notification_settings WHERE id = 1")
        .await
        .unwrap();
    for value in [None, Some("ru")] {
        assert!(
            f.inv
                .set_admin_telegram_config(&initial, value, None, None)
                .await
                .is_err()
        );
        assert!(f.inv.set_notification_language(value).await.is_err());
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM notification_settings WHERE id = 1")
        .fetch_one(&f.sql)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    f.effects(&[]).await;
}
