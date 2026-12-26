use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::UserId;
use vpnctld::router;

use super::common::*;

#[tokio::test]
async fn settings_tabs_pickers_and_labels_contract() {
    with_fresh_state(|state| async move {
        let app = router(state);
        let en = fetch_html(app.clone(), "/admin/settings").await;
        let ru = fetch_html_with_cookie(app.clone(), "/admin/settings", "vpnctl_lang=ru").await;
        let appearance = "Appearance — theme + accent";
        let backups = "Backups — inventory snapshots";
        assert_tab_page(&en, "/admin/settings/appearance", appearance, backups);
        assert_fragments(
            &en,
            &[
                r#"action="/admin/tweak/theme""#,
                r#"action="/admin/tweak/accent""#,
            ],
        );
        for name in [
            "default",
            "newsprint",
            "foxed",
            "ink",
            "rust",
            "forest",
            "plum",
        ] {
            assert!(
                en.contains(&format!(r#"value="{name}""#)),
                "missing picker option {name}"
            );
        }
        for (slug, present, absent) in [
            ("appearance", appearance, backups),
            ("backups", backups, appearance),
            (
                "notifications",
                r#"id="telegram-notifications""#,
                appearance,
            ),
            ("system", r#"id="deploy-ssh-key""#, appearance),
        ] {
            let path = format!("/admin/settings/{slug}");
            let html = fetch_html(app.clone(), &path).await;
            assert_tab_page(&html, &path, present, absent);
        }
        for (slug, icon, en_label, ru_label) in [
            ("appearance", "palette", "Appearance", "Внешний вид"),
            ("backups", "archive", "Backups", "Бэкапы"),
            ("notifications", "bell", "Notifications", "Уведомления"),
            ("system", "settings-2", "System", "Система"),
        ] {
            assert_tab_link(&en, "/admin/settings", slug, icon, en_label);
            assert_tab_link(&ru, "/admin/settings", slug, icon, ru_label);
        }
    })
    .await;
}

#[tokio::test]
async fn boosty_page_renders_and_is_in_nav() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/boosty").await;
    assert!(
        html.contains("Boosty"),
        "page must render the Boosty heading"
    );
    assert!(
        html.contains("/admin/boosty"),
        "nav must link to the boosty page"
    );
    assert!(
        html.contains("(unset)"),
        "unset creds must render as (unset)"
    );
    assert!(
        html.contains(r#"class="ed-art-h1""#) && html.contains(r#"class="ed-art-deck""#),
        "boosty page must use the editorial h1 + deck"
    );
    assert!(
        html.contains(r#"class="ed-status-strip""#),
        "bridge status must render as a status-tile strip"
    );
    assert!(
        !html.contains(r#"class="ed-title""#) && !html.contains(r#"class="ed-eyebrow""#),
        "legacy .ed-title / .ed-eyebrow scaffold must be gone"
    );
    assert!(
        !html.contains("var(--bad)"),
        "must not reference the undefined --bad token"
    );
    assert!(
        html.contains("1-Click Quick Connect") || html.contains("Быстрое подключение в 1 клик"),
        "page must render the quick connect card"
    );
    assert!(
        html.contains("javascript:(function()"),
        "page must render bookmarklet href"
    );
    assert!(
        html.contains("id=\"boosty-settings-form\""),
        "page must have boosty-settings-form for quick-connect submission"
    );
    assert!(
        html.contains("ed-spoiler"),
        "page must hide manual fields in an ed-spoiler details block"
    );
    assert!(
        html.contains("Резервный способ — ручная настройка")
            || html.contains("Fallback: Manual settings"),
        "page must label the fallback spoiler"
    );
    assert!(
        html.contains("name=\"quick_sync_now\""),
        "quick-connect banner must feature quick_sync_now button"
    );
    assert!(
        !html.contains("<script>"),
        "boosty page must carry no inline script blocks"
    );
    assert!(
        !html.contains("onclick="),
        "boosty page must carry no inline onclick handlers"
    );
    assert!(
        html.contains("data-bookmarklet-link"),
        "page must use data-bookmarklet-link attribute"
    );
    assert!(
        html.contains("data-copy-bookmarklet"),
        "page must use data-copy-bookmarklet attribute"
    );
    assert!(
        html.contains("polling off"),
        "a disabled bridge must show the polling-off pill"
    );
}

#[tokio::test]
async fn boosty_interval_and_subscriber_selects_are_clear_in_both_languages() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_user(&mk_user("alice", false)).await.unwrap();
    s.inv
        .set_boosty_settings(&vpnctl_inventory::BoostySettings {
            poll_interval_secs: 90,
            ..Default::default()
        })
        .await
        .unwrap();
    s.inv.set_boosty_last_report(
        r#"{"new_subscribers":[{"subscriber_id":10,"name":"Lee"},{"subscriber_id":11,"name":"Lee"}]}"#,
    )
    .await
    .unwrap();
    let app = router(s);
    for (cookie, interval, hint, stale, label) in [
        (
            "vpnctl_lang=en",
            "90 s",
            "When no sync is running, interval changes take effect within 30 seconds.",
            "after a daemon restart",
            "VPN account for Boosty subscriber Lee",
        ),
        (
            "vpnctl_lang=ru",
            "90 с",
            "Если синхронизация не идёт, новый интервал начнёт действовать в течение 30 секунд.",
            "после перезапуска сервиса",
            "VPN-аккаунт для подписчика Boosty Lee",
        ),
    ] {
        let html = fetch_html_with_cookie(app.clone(), "/admin/boosty?view=sync", cookie).await;
        assert!(html.contains(&format!(">{interval}</div>")));
        assert!(html.contains(hint));
        assert!(!html.contains(stale));
        assert!(html.contains(r#"aria-describedby="boosty-interval-hint" value="90""#));
        for id in [10, 11] {
            assert!(html.contains(&format!(r#"aria-label="{label} (#{id})""#)));
        }
    }
}

#[tokio::test]
async fn boosty_income_preserves_kopecks_and_identifies_the_payment_snapshot() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.set_boosty_last_report(
        &serde_json::json!({
            "subscribers": [
                {"subscriber_id": 1, "status": "active", "price": "92233720368547758.07", "payments": "1.005"},
                {"subscriber_id": 2, "status": "inactive", "price": "0", "payments": "10.00"}
            ]
        })
        .to_string(),
    )
    .await
    .unwrap();
    let app = router(s);
    for (cookie, scope, stale) in [
        (
            "vpnctl_lang=en",
            "subscribers in the latest snapshot",
            "total revenue",
        ),
        (
            "vpnctl_lang=ru",
            "по подписчикам из последнего отчёта",
            "всего собрано",
        ),
    ] {
        let html = fetch_html_with_cookie(app.clone(), "/admin/boosty?view=sync", cookie).await;
        assert!(html.contains("92233720368547758.07 ₽"));
        assert!(html.contains("11.01 ₽"));
        assert!(html.contains(scope));
        assert!(!html.contains(stale));
    }
}

#[tokio::test]
async fn boosty_manual_sync_requires_enabled_settings_and_credentials() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    for (enabled, access_token, expected_error) in [
        (false, Some("fixture-session"), "Boosty sync is disabled."),
        (
            true,
            None,
            "Connect the Boosty account in the sync settings",
        ),
        (
            true,
            Some("   "),
            "Connect the Boosty account in the sync settings",
        ),
    ] {
        inv.set_boosty_settings(&vpnctl_inventory::BoostySettings {
            enabled,
            blog_url: Some("test-blog".into()),
            access_token: access_token.map(str::to_owned),
            ..Default::default()
        })
        .await
        .unwrap();
        let html = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
        assert!(!html.contains(r#"action="/admin/boosty/sync""#));
        let response = app
            .clone()
            .oneshot(
                add_same_origin(Request::builder().method("POST").uri("/admin/boosty/sync"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&body).unwrap().contains(expected_error));
    }
}

const BOOSTY_LINK: &str = "/admin/boosty/link";
const BOOSTY_UNLINK_ALICE: &str = "/admin/boosty/unlink/alice";

async fn post_boosty_form(
    app: &axum::Router,
    path: &str,
    body: impl Into<Body>,
    cookie: &str,
) -> axum::response::Response {
    let body: Body = body.into();
    app.clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("cookie", cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header(
                        "referer",
                        format!("http://{SAME_ORIGIN_HOST}/admin/boosty?view=sync"),
                    ),
            )
            .body(body)
            .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn boosty_link_then_unlink_via_web() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 1, 0, &[]).await;
    inv.add_user(&mk_user("alice", true)).await.unwrap();
    inv.add_user(&mk_user("bob", false)).await.unwrap();
    let alice = UserId("alice".into());
    let bob = UserId("bob".into());
    let app = router(s);
    for user in ["alice", "bob"] {
        let body = format!("user={user}&subscriber_id=4242");
        let response = post_boosty_form(&app, BOOSTY_LINK, body, "vpnctl_lang=en").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
    assert_eq!(
        inv.list_boosty_links().await.unwrap(),
        vec![(alice.clone(), 4242), (bob.clone(), 4242)]
    );
    assert!(inv.servers_for_user(&alice).await.unwrap().is_empty());
    assert!(inv.servers_for_user(&bob).await.unwrap().is_empty());
    assert!(inv.get_user(&alice).await.unwrap().unwrap().disabled);
    inv.observe_boosty_lapse_for(&bob, 4242, Some(123))
        .await
        .unwrap();
    let html = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
    let form = html
        .split_once(BOOSTY_UNLINK_ALICE)
        .unwrap()
        .1
        .split_once("</form>")
        .unwrap()
        .0;
    assert!(form.contains(r#"type="hidden" name="subscriber_id" value="4242""#));

    for status in [StatusCode::SEE_OTHER, StatusCode::CONFLICT] {
        let response = post_boosty_form(
            &app,
            BOOSTY_UNLINK_ALICE,
            "subscriber_id=4242",
            "vpnctl_lang=en",
        )
        .await;
        assert_eq!(response.status(), status);
    }
    assert_eq!(
        inv.list_boosty_links_with_lapse().await.unwrap(),
        vec![(bob, 4242, Some(123))]
    );
    assert!(inv.get_user(&alice).await.unwrap().unwrap().disabled);
    let rows = inv
        .recent_audit(20)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| matches!(row.action.as_str(), "boosty.link" | "boosty.unlink"))
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| row.actor == "admin"));
    assert_eq!(rows[0].action, "boosty.unlink");
    assert_eq!(rows[0].target.as_deref(), Some("alice"));
    assert!(rows[0].payload.is_none());
    for (row, user) in rows[1..].iter().zip(["bob", "alice"]) {
        assert_eq!(row.action, "boosty.link");
        assert_eq!(row.target.as_deref(), Some(user));
        assert_eq!(
            row.payload,
            Some(serde_json::json!({"subscriber_id": 4242}))
        );
    }
}

#[tokio::test]
async fn boosty_web_removes_only_exact_legacy_links_and_rejects_replays() {
    for (legacy, replacement, cookie, guidance) in [
        (0, -42, "vpnctl_lang=en", "Reload the sync page"),
        (-42, 0, "vpnctl_lang=ru", "Обновите страницу синхронизации"),
    ] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let inv = s.inv.clone();
        let alice = UserId("alice".into());
        inv.add_user(&mk_user("alice", true)).await.unwrap();
        inv.link_boosty_subscriber(&alice, legacy).await.unwrap();
        inv.observe_boosty_lapse_for(&alice, legacy, Some(123))
            .await
            .unwrap();
        let app = router(s);
        let html = fetch_html_with_cookie(app.clone(), "/admin/boosty?view=sync", cookie).await;
        let form = html
            .split_once(BOOSTY_UNLINK_ALICE)
            .unwrap()
            .1
            .split_once("</form>")
            .unwrap()
            .0;
        assert!(form.contains(&format!(
            r#"type="hidden" name="subscriber_id" value="{legacy}""#
        )));
        let before = inv.recent_audit(100).await.unwrap().len();
        let body = format!("subscriber_id={legacy}");
        let removed = post_boosty_form(&app, BOOSTY_UNLINK_ALICE, body.clone(), cookie).await;
        assert_eq!(removed.status(), StatusCode::SEE_OTHER);
        assert!(inv.list_boosty_links().await.unwrap().is_empty());
        assert!(inv.get_user(&alice).await.unwrap().unwrap().disabled);
        let audits = inv.recent_audit(100).await.unwrap();
        assert_eq!(audits.len(), before + 1);
        assert_eq!(audits[0].actor, "admin");
        assert_eq!(audits[0].action, "boosty.unlink");
        assert_eq!(audits[0].target.as_deref(), Some("alice"));
        assert!(audits[0].payload.is_none());

        // Neither replaying the removal nor creating a new nonpositive link is valid.
        for (path, invalid) in [
            (BOOSTY_UNLINK_ALICE, body.clone()),
            (BOOSTY_LINK, format!("user=alice&{body}")),
        ] {
            let response = post_boosty_form(&app, path, invalid, cookie).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert!(std::str::from_utf8(&bytes).unwrap().contains(guidance));
        }
        assert!(inv.list_boosty_links().await.unwrap().is_empty());
        assert_eq!(inv.recent_audit(100).await.unwrap().len(), audits.len());

        inv.link_boosty_subscriber(&alice, replacement)
            .await
            .unwrap();
        inv.observe_boosty_lapse_for(&alice, replacement, Some(456))
            .await
            .unwrap();
        let before_replay = inv.recent_audit(100).await.unwrap().len();
        let stale = post_boosty_form(&app, BOOSTY_UNLINK_ALICE, body, cookie).await;
        assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            inv.list_boosty_links_with_lapse().await.unwrap(),
            vec![(alice, replacement, Some(456))]
        );
        assert_eq!(inv.recent_audit(100).await.unwrap().len(), before_replay);
    }
}

#[tokio::test]
async fn competing_boosty_link_forms_commit_one_winner_and_one_audit() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.add_user(&mk_user("alice", false)).await.unwrap();
    let app = router(s);
    let (first, second) = tokio::join!(
        post_boosty_form(
            &app,
            BOOSTY_LINK,
            "user=alice&subscriber_id=100",
            "vpnctl_lang=en"
        ),
        post_boosty_form(
            &app,
            BOOSTY_LINK,
            "user=alice&subscriber_id=200",
            "vpnctl_lang=en"
        ),
    );
    let winner = match (first.status(), second.status()) {
        (StatusCode::SEE_OTHER, StatusCode::CONFLICT) => 100,
        (StatusCode::CONFLICT, StatusCode::SEE_OTHER) => 200,
        statuses => panic!("expected one winner and one rejected link, got {statuses:?}"),
    };
    assert_eq!(
        inv.list_boosty_links().await.unwrap(),
        vec![(UserId("alice".into()), winner)]
    );
    let audits = inv.recent_audit(20).await.unwrap();
    let links = audits
        .iter()
        .filter(|row| row.action == "boosty.link")
        .collect::<Vec<_>>();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].actor, "admin");
    assert_eq!(links[0].target.as_deref(), Some("alice"));
    assert_eq!(
        links[0].payload,
        Some(serde_json::json!({"subscriber_id": winner}))
    );
}

#[tokio::test]
async fn boosty_stale_and_invalid_forms_cannot_replace_or_remove_a_newer_link() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let alice = UserId("alice".into());
    inv.add_user(&mk_user("alice", false)).await.unwrap();
    inv.add_user(&mk_user("bob", false)).await.unwrap();
    inv.link_boosty_subscriber(&alice, 100).await.unwrap();
    let app = router(s);
    let html = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
    assert!(html.contains(r#"name="subscriber_id" value="100""#));
    // A second operator action replaces the link before the old form is submitted.
    inv.link_boosty_subscriber(&alice, 200).await.unwrap();
    inv.observe_boosty_lapse_for(&alice, 200, Some(456))
        .await
        .unwrap();
    let before = inv.recent_audit(100).await.unwrap().len();
    for (cookie, instruction) in [
        ("vpnctl_lang=en", "Reload the sync page"),
        ("vpnctl_lang=ru", "Обновите страницу синхронизации"),
    ] {
        for (path, body, expected) in [
            (
                BOOSTY_LINK,
                "user=alice&subscriber_id=300",
                StatusCode::CONFLICT,
            ),
            (
                BOOSTY_LINK,
                "user=alice&subscriber_id=200",
                StatusCode::CONFLICT,
            ),
            (
                BOOSTY_LINK,
                "user=missing&subscriber_id=300",
                StatusCode::CONFLICT,
            ),
            (
                BOOSTY_UNLINK_ALICE,
                "subscriber_id=100",
                StatusCode::CONFLICT,
            ),
            (BOOSTY_UNLINK_ALICE, "", StatusCode::BAD_REQUEST),
            (
                BOOSTY_UNLINK_ALICE,
                "subscriber_id=0",
                StatusCode::BAD_REQUEST,
            ),
            (
                BOOSTY_UNLINK_ALICE,
                "subscriber_id=200&subscriber_id=100",
                StatusCode::BAD_REQUEST,
            ),
            (BOOSTY_LINK, "subscriber_id=300", StatusCode::BAD_REQUEST),
            (
                BOOSTY_LINK,
                "user=bob&subscriber_id=-1",
                StatusCode::BAD_REQUEST,
            ),
            (
                BOOSTY_LINK,
                "user=bob&subscriber_id=bad",
                StatusCode::BAD_REQUEST,
            ),
            (
                BOOSTY_LINK,
                "user=bob&user=alice&subscriber_id=300",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = post_boosty_form(&app, path, body, cookie).await;
            assert_eq!(response.status(), expected, "{path} {body}");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert!(std::str::from_utf8(&bytes).unwrap().contains(instruction));
        }
    }
    assert_eq!(
        inv.list_boosty_links_with_lapse().await.unwrap(),
        vec![(alice, 200, Some(456))]
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
}

#[tokio::test]
async fn boosty_admin_link_and_unlink_roll_back_on_audit_failure() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let alice = UserId("alice".into());
    inv.add_user(&mk_user("alice", false)).await.unwrap();
    inv.add_user(&mk_user("bob", false)).await.unwrap();
    inv.link_boosty_subscriber(&alice, 100).await.unwrap();
    inv.observe_boosty_lapse_for(&alice, 100, Some(789))
        .await
        .unwrap();
    let before = inv.recent_audit(100).await.unwrap().len();
    let conn = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
    )
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_link_audit BEFORE INSERT ON audit_log
         WHEN NEW.actor = 'admin' AND NEW.action IN ('boosty.link', 'boosty.unlink')
         BEGIN SELECT RAISE(ABORT, 'fixture rejected audit'); END",
    )
    .execute(&conn)
    .await
    .unwrap();
    let app = router(s);
    for (path, body) in [
        (BOOSTY_LINK, "user=bob&subscriber_id=200"),
        (BOOSTY_UNLINK_ALICE, "subscriber_id=100"),
    ] {
        let response = post_boosty_form(&app, path, body, "vpnctl_lang=en").await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(
            !std::str::from_utf8(&bytes)
                .unwrap()
                .contains("fixture rejected audit")
        );
    }
    assert_eq!(
        inv.list_boosty_links_with_lapse().await.unwrap(),
        vec![(alice, 100, Some(789))]
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
}

#[tokio::test]
async fn boosty_settings_save_via_web() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.set_boosty_refresh_token("rotated-refresh")
        .await
        .unwrap();
    let app = router(s);

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/boosty/settings")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("referer", format!("http://{SAME_ORIGIN_HOST}/admin/boosty")),
            )
            .body(Body::from(
                "blog_url=ninitux&refresh_token=+++&poll_interval_secs=1800&grace_days=14&enabled=on&auto_create_users=on",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let got = inv.get_boosty_settings().await.unwrap();
    assert!(got.enabled);
    assert_eq!(got.blog_url.as_deref(), Some("ninitux"));
    assert_eq!(got.poll_interval_secs, 1800);
    assert_eq!(got.grace_days, 14);
    assert!(got.auto_create_users);
    assert_eq!(got.refresh_token.as_deref(), Some("rotated-refresh"));
}

fn boosty_origin_test_auth(test: &str) -> Option<String> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    const CHILD: &str = "VPNCTL_TEST_BOOSTY_ORIGIN_CHILD";
    const USER: &str = "fixture-operator";
    const PASSWORD: &str = "fixture-password";
    if std::env::var_os(CHILD).is_none() {
        crate::isolated::run(test, &mut crate::isolated::admin(CHILD, USER, PASSWORD));
        return None;
    }
    Some(format!(
        "Basic {}",
        STANDARD.encode(format!("{USER}:{PASSWORD}"))
    ))
}

#[tokio::test]
async fn boosty_page_sanitizes_untrusted_proto_and_malformed_host() {
    let Some(auth) = boosty_origin_test_auth(
        "settings_integrations::boosty_page_sanitizes_untrusted_proto_and_malformed_host",
    ) else {
        return;
    };
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let req = Request::builder()
        .uri("/admin/boosty")
        .header("authorization", auth)
        .header("host", "evil.com/bad#")
        .header("x-forwarded-proto", "javascript:alert(1)")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&bytes).unwrap();

    assert!(
        html.contains("http://vpnctld") && html.contains("var origin="),
        "untrusted X-Forwarded-Proto and malformed Host must fall back to http://vpnctld origin: {html}"
    );
}

#[tokio::test]
async fn boosty_page_ignores_untrusted_https_and_preserves_ipv6() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    let Some(auth) = boosty_origin_test_auth(
        "settings_integrations::boosty_page_ignores_untrusted_https_and_preserves_ipv6",
    ) else {
        return;
    };
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for host in [
        "[2001:db8::1]:8080",
        "192.0.2.1:8080",
        "vpn.example.test:8443",
    ] {
        let mut req = Request::builder()
            .uri("/admin/boosty")
            .header("authorization", &auth)
            .header("host", host)
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(
            "198.51.100.10:12345".parse::<SocketAddr>().unwrap(),
        ));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(html.contains(&format!("http://{host}")), "{host}");
        assert!(!html.contains(&format!("https://{host}")), "{host}");
    }
}

#[tokio::test]
async fn boosty_quick_connect_rejects_incomplete_session_before_saving() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let before = inv.recent_audit(100).await.unwrap().len();
    for missing in ["blog_url", "access_token", "refresh_token", "device_id"] {
        let mut fields = vec!["quick_sync_now=1", "enabled=on"];
        for (field, value) in [
            ("blog_url", "blog_url=test-blog"),
            ("access_token", "access_token=test-access"),
            ("refresh_token", "refresh_token=test-refresh"),
            ("device_id", "device_id=test-device"),
        ] {
            if field != missing {
                fields.push(value);
            }
        }
        let response = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/boosty/settings")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .header("referer", format!("http://{SAME_ORIGIN_HOST}/admin/boosty")),
                )
                .body(Body::from(fields.join("&")))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.starts_with("vpnctl admin: "));
        assert!(body.contains("Quick Connect requires"));
        assert!(!inv.get_boosty_settings().await.unwrap().enabled);
        assert!(
            inv.get_boosty_settings()
                .await
                .unwrap()
                .access_token
                .is_none()
        );
        assert_eq!(inv.recent_audit(100).await.unwrap().len(), before);
    }
}

#[tokio::test]
async fn boosty_page_explains_bearer_first_and_refresh_recovery_in_both_languages() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for (cookie, access_label, refresh_label, device_label, explanation, stale) in [
        (
            "vpnctl_lang=en",
            "access token · used first",
            "refresh token · renewal",
            "device id · with refresh",
            "A non-empty access token is used first. A non-empty refresh token + device id pair is used when no access token is set, or to retry after an authentication failure.",
            "fallback used only when that pair is incomplete",
        ),
        (
            "vpnctl_lang=ru",
            "access token · используется первым",
            "refresh token · обновление",
            "device id · для refresh",
            "Сначала используется непустой access token. Непустая пара refresh token + device id используется, когда access token не задан, или для повторной попытки после ошибки авторизации.",
            "он используется только если пара заполнена не полностью",
        ),
    ] {
        let html = fetch_html_with_cookie(app.clone(), "/admin/boosty", cookie).await;
        assert!(html.contains(access_label));
        assert!(html.contains(refresh_label));
        assert!(html.contains(device_label));
        assert!(html.contains(explanation));
        assert!(!html.contains(stale));
    }
}

const BOOSTY_CONFIRM_PATH: &str = "/admin/boosty/disable/bob";
const BOOSTY_LAPSE_SINCE: i64 = 1_754_000_000;

async fn boosty_pending_lapse(inv: &vpnctl_inventory::SqliteInventory) -> String {
    let bob = UserId("bob".into());
    inv.add_user(&mk_user("bob", false)).await.unwrap();
    inv.link_boosty_subscriber(&bob, 4242).await.unwrap();
    inv.observe_boosty_lapse_for(&bob, 4242, Some(BOOSTY_LAPSE_SINCE))
        .await
        .unwrap();
    let raw = serde_json::json!({
        "lapsed_pending": ["bob"],
        "lapse_decisions": {"bob": [4242, BOOSTY_LAPSE_SINCE]},
    })
    .to_string();
    inv.set_boosty_last_report(&raw).await.unwrap();
    raw
}

fn boosty_lapse_snapshot(html: &str) -> &str {
    let form = html
        .split_once(r#"action="/admin/boosty/disable/bob""#)
        .unwrap()
        .1
        .split_once("</form>")
        .unwrap()
        .0;
    let snapshot = form
        .split_once(r#"name="snapshot" value=""#)
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    assert_eq!(snapshot.len(), 64);
    assert!(snapshot.bytes().all(|b| b.is_ascii_hexdigit()));
    snapshot
}

async fn post_boosty_confirmation(
    app: &axum::Router,
    body: String,
    cookie: &str,
) -> axum::response::Response {
    post_boosty_form(app, BOOSTY_CONFIRM_PATH, body, cookie).await
}

async fn boosty_disable_audits(inv: &vpnctl_inventory::SqliteInventory) -> usize {
    inv.recent_audit(20)
        .await
        .unwrap()
        .iter()
        .filter(|row| row.action == "boosty.disable" && row.target.as_deref() == Some("bob"))
        .count()
}

#[tokio::test]
async fn boosty_disable_rejects_missing_and_forged_confirmation() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    boosty_pending_lapse(&inv).await;
    let app = router(s);
    for body in [String::new(), format!("snapshot={}", "0".repeat(64))] {
        let response = post_boosty_confirmation(&app, body, "vpnctl_lang=ru").await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("vpnctl admin: Это решение Boosty уже не актуально."));
        assert!(text.ends_with('\n'));
    }
    assert!(
        !inv.get_user(&UserId("bob".into()))
            .await
            .unwrap()
            .unwrap()
            .disabled
    );
    assert_eq!(boosty_disable_audits(&inv).await, 0);
}

#[tokio::test]
async fn boosty_disable_rejects_confirmation_after_a_new_report_or_timestamp() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let raw = boosty_pending_lapse(&inv).await;
    let app = router(s);
    let initial = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
    assert!(
        !initial.contains("lapse_decisions"),
        "form must use an opaque snapshot"
    );
    let snapshot = boosty_lapse_snapshot(&initial);
    let conn = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE boosty_settings SET last_sync_at = '2040-01-01T00:00:00.000Z' WHERE id = 1",
    )
    .execute(&conn)
    .await
    .unwrap();
    assert_eq!(inv.boosty_last_report().await.unwrap().unwrap().0, raw);
    let response =
        post_boosty_confirmation(&app, format!("snapshot={snapshot}"), "vpnctl_lang=en").await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let latest = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
    let latest_snapshot = boosty_lapse_snapshot(&latest);
    assert_ne!(latest_snapshot, snapshot);
    inv.set_boosty_last_report(r#"{"lapsed_pending":[],"lapse_decisions":{}}"#)
        .await
        .unwrap();
    let response = post_boosty_confirmation(
        &app,
        format!("snapshot={latest_snapshot}"),
        "vpnctl_lang=en",
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let refreshed = fetch_html(app, "/admin/boosty?view=sync").await;
    assert!(!refreshed.contains(BOOSTY_CONFIRM_PATH));
    assert!(
        !inv.get_user(&UserId("bob".into()))
            .await
            .unwrap()
            .unwrap()
            .disabled
    );
    assert_eq!(boosty_disable_audits(&inv).await, 0);
}

#[tokio::test]
async fn boosty_lapse_actions_disappear_after_recovery_unlink_or_relink() {
    for change in ["recovery", "unlink", "relink"] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let inv = s.inv.clone();
        boosty_pending_lapse(&inv).await;
        let app = router(s);
        let initial = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
        let snapshot = boosty_lapse_snapshot(&initial);
        let bob = UserId("bob".into());
        match change {
            "recovery" => {
                inv.observe_boosty_lapse_for(&bob, 4242, None)
                    .await
                    .unwrap();
            }
            "unlink" => {
                inv.unlink_boosty_subscriber(&bob).await.unwrap();
            }
            _ => {
                inv.link_boosty_subscriber(&bob, 4243).await.unwrap();
                inv.observe_boosty_lapse_for(&bob, 4243, Some(BOOSTY_LAPSE_SINCE))
                    .await
                    .unwrap();
            }
        }
        let html = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
        assert!(!html.contains(BOOSTY_CONFIRM_PATH), "{change}");
        let response =
            post_boosty_confirmation(&app, format!("snapshot={snapshot}"), "vpnctl_lang=en").await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{change}");
        assert!(
            !inv.get_user(&bob).await.unwrap().unwrap().disabled,
            "{change}"
        );
        assert_eq!(boosty_disable_audits(&inv).await, 0, "{change}");
    }
}

#[tokio::test]
async fn boosty_page_renders_stored_report_without_live_sync() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    boosty_pending_lapse(&inv).await;
    let mut cfg = inv.get_boosty_settings().await.unwrap();
    cfg.enabled = true;
    cfg.blog_url = Some("ninitux".into());
    cfg.refresh_token = Some("r".into());
    cfg.device_id = Some("d".into());
    inv.set_boosty_settings(&cfg).await.unwrap();
    inv.set_boosty_report_and_events(
        &serde_json::json!({
            "observed_at": 1_754_000_000_i64,
            "total_subscribers": 2,
            "active_subscribers": 1,
            "linked": 1,
            "enabled": [],
            "disabled": [],
            "lapsed_pending": ["bob"],
            "grace_pending": ["eve"],
            "new_subscribers": [{"subscriber_id": 300, "name": "Carol"}],
            "provisioned": ["boosty-301"],
            "errors": ["fixture private provider response"],
            "suppressed_disables": ["dave"],
            "subscribers": [{
                "subscriber_id": 300,
                "name": "Carol",
                "present": true,
                "status": "active",
                "subscribed": true,
                "price": "500",
                "payments": "1500",
                "level_id": 7,
                "level_name": "Supporter",
                "level_price": "500",
                "can_write": true
            }]
        })
        .to_string(),
        &[(
            "boosty.subscriber.changed".into(),
            Some("300".into()),
            serde_json::json!({
                "kind": "changed",
                "name": "Carol",
                "payments": "1500"
            }),
        )],
    )
    .await
    .unwrap();

    let app = router(s);
    let html = fetch_html(app, "/admin/boosty").await;
    assert!(
        !html.contains(BOOSTY_CONFIRM_PATH),
        "legacy lapse report must not offer to disable access"
    );
    assert!(html.contains("An earlier report lacks the information needed"));
    assert!(html.contains("Sync again"));
    assert!(html.contains(r#"action="/admin/boosty/sync""#));
    assert!(html.contains("Some changes could not be applied."));
    assert!(!html.contains("fixture private provider response"));
    assert!(html.contains("Carol"), "new subscriber from stored report");
    assert!(html.contains("boosty-301"), "auto-created user renders");
    assert!(html.contains("eve"), "grace-period user renders");
    assert!(html.contains("dave"), "suppressed-disables banner renders");
    assert!(html.contains("Unconfirmed subscription loss"));
    assert!(!html.contains("Empty roster"));
    assert!(!html.contains("No one was disabled"));
    assert!(html.contains("Boosty roster snapshot"));
    assert!(html.contains("1500"), "cumulative payments value renders");
    assert!(
        html.contains("500.00 ₽"),
        "MRR value renders in revenue strip"
    );
    assert!(
        html.contains("1500.00 ₽"),
        "cumulative payments for the saved snapshot render in the income strip"
    );
    assert!(html.contains("boosty.subscriber.changed"));
    assert!(html.contains("{…}"), "full event payload is expandable");
    assert!(
        html.contains("configured"),
        "refresh + device is sufficient"
    );
}

#[tokio::test]
async fn boosty_page_drops_already_linked_subscriber_from_new_list() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.add_user(&mk_user("pyrojokk", false)).await.unwrap();
    let mut cfg = inv.get_boosty_settings().await.unwrap();
    cfg.enabled = true;
    cfg.blog_url = Some("ninitux".into());
    inv.set_boosty_settings(&cfg).await.unwrap();
    inv.set_boosty_last_report(
        &serde_json::json!({
            "total_subscribers": 2,
            "active_subscribers": 2,
            "linked": 0,
            "new_subscribers": [
                {"subscriber_id": 45221733, "name": "Alyona"},
                {"subscriber_id": 999, "name": "Other"}
            ]
        })
        .to_string(),
    )
    .await
    .unwrap();
    inv.link_boosty_subscriber(&vpnctl_core::UserId("pyrojokk".into()), 45221733)
        .await
        .unwrap();

    let app = router(s);
    let html = fetch_html(app, "/admin/boosty").await;
    assert!(
        !html.contains("boosty-link-45221733"),
        "already-linked subscriber must not have a new-subscriber link form"
    );
    assert!(
        html.contains("boosty-link-999"),
        "the still-unlinked subscriber keeps its link form"
    );
    assert!(html.contains("pyrojokk"), "linked user rendered");
}

#[tokio::test]
async fn boosty_disable_double_submit_audits_once() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    boosty_pending_lapse(&inv).await;
    let app = router(s);
    let initial = fetch_html(app.clone(), "/admin/boosty?view=sync").await;
    let body = format!("snapshot={}", boosty_lapse_snapshot(&initial));
    let (first, second) = tokio::join!(
        post_boosty_confirmation(&app, body.clone(), "vpnctl_lang=en"),
        post_boosty_confirmation(&app, body, "vpnctl_lang=en"),
    );
    let mut statuses = [first.status(), second.status()];
    statuses.sort_by_key(|status| status.as_u16());
    assert_eq!(statuses, [StatusCode::SEE_OTHER, StatusCode::CONFLICT]);
    assert!(
        inv.get_user(&UserId("bob".into()))
            .await
            .unwrap()
            .unwrap()
            .disabled
    );
    assert_eq!(boosty_disable_audits(&inv).await, 1);
    let html = fetch_html(app, "/admin/boosty?view=sync").await;
    assert!(!html.contains(BOOSTY_CONFIRM_PATH));
}

#[tokio::test]
async fn admin_logout_expires_session_cookie() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let resp = router(s)
        .oneshot(
            add_same_origin(Request::builder().method("POST").uri("/admin/logout"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key("www-authenticate"));
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert_eq!(resp.headers().get_all("set-cookie").iter().count(), 1);
    let cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("logout must set a cookie header");
    assert!(
        cookie.contains("Max-Age=0"),
        "logout cookie must expire the session, got: {cookie}"
    );
}

#[tokio::test]
async fn admin_set_fingerprint_manual_audits_once_and_validates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 1, 0, &[]).await;
    let app = router(s);
    let fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let post = |body: String| {
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/s0/set-fingerprint")
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(body))
        .unwrap()
    };

    let resp = app
        .clone()
        .oneshot(post(format!("mode=manual&fingerprint={fp}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let count = |entries: &[vpnctl_inventory::AuditEntry]| {
        entries
            .iter()
            .filter(|e| e.action == "server.fingerprint.set")
            .count()
    };
    assert_eq!(count(&inv.recent_audit(20).await.unwrap()), 1);

    app.clone()
        .oneshot(post(format!("mode=manual&fingerprint={fp}")))
        .await
        .unwrap();
    assert_eq!(
        count(&inv.recent_audit(20).await.unwrap()),
        1,
        "same-value re-pin must not write an audit row (NM-10)"
    );

    let resp = app
        .oneshot(post("mode=manual&fingerprint=not-a-fingerprint".into()))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_reserved_ports_post_validates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let app = router(s);
    let post = |body: &str| {
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/s0/reserved-ports")
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(body.to_string()))
        .unwrap()
    };
    let resp = app.clone().oneshot(post("ports=443%2C8443")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let resp = app.oneshot(post("ports=not-a-port")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

async fn post_display_setting_form(
    app: &axum::Router,
    path: &str,
    lang: &str,
    body: &str,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("cookie", format!("vpnctl_lang={lang}"))
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(body.to_string()))
            .unwrap(),
        )
        .await
        .unwrap()
}

async fn assert_display_setting_error(
    response: axum::response::Response,
    status: StatusCode,
    hint: &str,
) {
    assert_eq!(response.status(), status);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.starts_with("vpnctl admin: ") && text.ends_with('\n'));
    assert!(text.contains(hint));
    for sensitive in [
        "private-sentinel",
        "display_settings",
        "audit_log",
        "sqlx",
        "os error",
    ] {
        assert!(!text.contains(sensitive));
    }
}

#[tokio::test]
async fn admin_timezone_post_validates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let path = "/admin/settings/timezone";
    for (lang, hint) in [
        ("en", "Choose one timezone"),
        ("ru", "Выберите один часовой пояс"),
    ] {
        let response = post_display_setting_form(&app, path, lang, "tz=Europe%2FMoscow").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()["location"],
            "/admin/settings/appearance#timezone-section"
        );
        for body in [
            "",
            "tz",
            "tz=",
            "tz=Not%2FAZone",
            "tz=private-sentinel",
            "unknown=private-sentinel",
            "tz=UTC&unknown=private-sentinel",
            "tz=UTC&tz=UTC",
            "tz=UTC&t%7A=Asia%2FTokyo",
            "%74z=UTC&tz=UTC",
            "tz=UTC&extra",
            "tz=UTC%0A",
            "tz=%FF",
        ] {
            let response = post_display_setting_form(&app, path, lang, body).await;
            assert_display_setting_error(response, StatusCode::BAD_REQUEST, hint).await;
        }
    }
    assert_eq!(inv.get_display_timezone().await.unwrap(), "Europe/Moscow");
    assert!(inv.recent_audit(10).await.unwrap().is_empty());
}

#[tokio::test]
async fn admin_timezone_custom_selection_and_cache_follow_committed_changes() {
    // Other admin tests expect Moscow time. Exercise this process-wide cache in isolation.
    const CHILD: &str = "VPNCTL_ADMIN_TIMEZONE_TEST_MARKER";
    let Some(marker) = std::env::var_os(CHILD) else {
        let dir = TempDir::new().unwrap();
        let marker = dir.path().join("complete");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "settings_integrations::admin_timezone_custom_selection_and_cache_follow_committed_changes",
            ])
            .env(CHILD, &marker)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(std::fs::read_to_string(marker).unwrap(), "verified");
        return;
    };
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 0, 1, &[]).await;
    let app = router(s);
    let db = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE users SET created_at = '2026-05-21T12:00:00.000Z' WHERE id = 'u0'")
        .execute(&db)
        .await
        .unwrap();
    let path = "/admin/settings/timezone";
    for (lang, field, group) in [
        ("en", "t%7A=Asia%2FKathmandu", "Other timezones"),
        ("ru", "tz=Asia%2FKathmandu", "Другие часовые пояса"),
    ] {
        let response = post_display_setting_form(&app, path, lang, field).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let html = fetch_html_with_cookie(
            app.clone(),
            "/admin/settings/appearance",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let form = html
            .split_once(r#"action="/admin/settings/timezone""#)
            .unwrap()
            .1
            .split_once("</form>")
            .unwrap()
            .0;
        assert!(form.contains(r#"name="tz" aria-describedby="timezone-help""#));
        assert_eq!(form.matches(r#"selected="selected""#).count(), 1);
        assert_eq!(form.matches(r#"value="Asia/Kathmandu""#).count(), 1);
        let other = form
            .split_once(&format!(r#"<optgroup label="{group}">"#))
            .unwrap()
            .1;
        assert!(other.contains(
            r#"<option value="Asia/Kathmandu" selected="selected">Asia/Kathmandu</option>"#
        ));
    }
    let audits = inv.recent_audit(10).await.unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].actor, "admin");
    assert_eq!(audits[0].action, "settings.timezone.set");
    assert_eq!(audits[0].target.as_deref(), Some("display"));
    assert_eq!(
        audits[0].payload,
        Some(serde_json::json!({"timezone": "Asia/Kathmandu"}))
    );
    let before = fetch_html(app.clone(), "/admin/users").await;
    assert!(before.contains("2026-05-21 17:45"));
    sqlx::query(
        "CREATE TRIGGER skip_timezone_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'settings.timezone.set' BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&db)
    .await
    .unwrap();
    let response = post_display_setting_form(&app, path, "en", "tz=UTC").await;
    assert_display_setting_error(
        response,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Could not save",
    )
    .await;
    assert_eq!(inv.get_display_timezone().await.unwrap(), "Asia/Kathmandu");
    assert_eq!(inv.recent_audit(10).await.unwrap().len(), 1);
    let after = fetch_html(app, "/admin/users").await;
    assert!(after.contains("2026-05-21 17:45"));
    std::fs::write(marker, "verified").unwrap();
}

#[tokio::test]
async fn admin_auto_suppress_and_display_name_post_roundtrip() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let app = router(s);
    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/auto-suppress")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("enabled=true"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/display-name")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("display_name=Frankfurt+Box"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let html = fetch_html(app, "/admin/servers/s0/setup").await;
    assert!(
        html.contains("Frankfurt Box"),
        "display name must round-trip to the detail page"
    );
}

async fn post_notification_form(
    app: &axum::Router,
    path: &str,
    lang: &str,
    body: &str,
) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("cookie", format!("vpnctl_lang={lang}"))
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(body.to_owned()))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    if status == StatusCode::SEE_OTHER {
        let target = if path == "/admin/settings/telegram" {
            "/admin/settings/notifications#telegram-notifications"
        } else {
            "/admin/settings/notifications"
        };
        assert_eq!(response.headers()["location"], target);
    }
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn telegram_form_revision(app: &axum::Router, lang: &str, can_disable: bool) -> String {
    fn revision(form: &str) -> &str {
        assert_eq!(form.matches(r#"name="revision""#).count(), 1);
        assert_eq!(form.matches(r#"name="intent""#).count(), 1);
        assert_eq!(form.matches(r#"type="submit""#).count(), 1);
        form.split_once(r#"type="hidden" name="revision" value=""#)
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
    }
    let html = fetch_html_with_cookie(
        app.clone(),
        "/admin/settings/notifications",
        &format!("vpnctl_lang={lang}"),
    )
    .await;
    let section = html
        .split_once(r#"id="telegram-notifications""#)
        .unwrap()
        .1
        .split_once("</section>")
        .unwrap()
        .0;
    let mut forms = section
        .split("<form ")
        .skip(1)
        .map(|part| part.split_once("</form>").unwrap().0)
        .filter(|form| form.contains(r#"action="/admin/settings/telegram""#));
    let save = forms.next().unwrap();
    assert!(save.contains(r#"type="hidden" name="intent" value="save""#));
    assert_eq!(section.matches(r#"type="password""#).count(), 1);
    let password = save
        .split_once(r#"type="password""#)
        .unwrap()
        .1
        .split_once('>')
        .unwrap()
        .0;
    assert!(!password.contains("value="));
    for field in [
        "telegram_bot_token",
        "telegram_chat_id",
        "proxy_via_server_id",
    ] {
        assert_eq!(save.matches(&format!(r#"name="{field}""#)).count(), 1);
    }
    let tag = revision(save);
    assert_eq!(tag.len(), 43);
    assert!(
        tag.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    );
    if can_disable {
        let disable = forms.next().unwrap();
        assert!(disable.contains(r#"type="hidden" name="intent" value="disable""#));
        assert_eq!(disable.matches("name=").count(), 2);
        assert_eq!(revision(disable), tag);
        let label = if lang == "ru" {
            "Отключить Telegram"
        } else {
            "Disable Telegram"
        };
        assert!(disable.contains(label));
        assert!(!save.contains(label));
    }
    assert!(forms.next().is_none());
    tag.to_owned()
}

#[tokio::test]
async fn settings_telegram_rejects_stale_save_and_disable_after_token_rotation() {
    let path = "/admin/settings/telegram";
    let token = "1234567890:ABCDEFghijklmn";
    let replacement = "1234567890:UVWXYZghijklmn";
    for (lang, hint) in [
        ("en", "since you opened this page. Nothing was saved"),
        ("ru", "как вы открыли страницу. Изменения не сохранены"),
    ] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let inv = s.inv.clone();
        seed(&inv, 1, 0, &[]).await;
        inv.set_telegram_config(Some(token), Some("987654321"), Some("s0"))
            .await
            .unwrap();
        let app = router(s);
        let first = telegram_form_revision(&app, lang, true).await;
        let second = telegram_form_revision(&app, lang, true).await;
        // Independent HMAC vector for the test app's session key and this exact triple.
        assert_eq!(first, "j_LYLRh4eZlhUOao1iW6WpbpLhpwLCHKR5l2dQfg51I");
        assert_eq!(first, second);
        let language = format!("language={lang}");
        assert_eq!(
            post_notification_form(
                &app,
                "/admin/settings/notification-language",
                lang,
                &language
            )
            .await
            .0,
            StatusCode::SEE_OTHER
        );
        assert_eq!(telegram_form_revision(&app, lang, true).await, first);

        // The last four characters, chat and route stay unchanged.
        let rotate = format!(
            "intent=save&revision={first}&telegram_bot_token={replacement}&telegram_chat_id=987654321&proxy_via_server_id=s0"
        );
        assert_eq!(
            post_notification_form(&app, path, lang, &rotate).await.0,
            StatusCode::SEE_OTHER
        );
        let saved = inv.get_telegram_config().await.unwrap().unwrap();
        assert_eq!(saved.token.as_deref(), Some(replacement));
        assert_eq!(saved.chat_id.as_deref(), Some("987654321"));
        assert_eq!(saved.proxy_via_server_id.as_deref(), Some("s0"));
        assert_eq!(saved.language.as_deref(), Some(lang));
        let latest = telegram_form_revision(&app, lang, true).await;
        assert_ne!(latest, second);
        for stale in [
            format!("intent=save&revision={second}&telegram_bot_token=&telegram_chat_id=987654321"),
            format!("intent=save&revision={second}&telegram_bot_token=&telegram_chat_id=987654322"),
            format!("intent=disable&revision={second}"),
        ] {
            let (status, error) = post_notification_form(&app, path, lang, &stale).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(error.contains(hint));
            for private in [
                token,
                replacement,
                "987654321",
                "987654322",
                &second,
                &latest,
            ] {
                assert!(!error.contains(private));
            }
            assert_eq!(
                inv.get_telegram_config().await.unwrap().as_ref(),
                Some(&saved)
            );
        }
        let audits = inv.recent_audit(10).await.unwrap();
        assert_eq!(audits.len(), 2);
        assert_eq!(audits[0].action, "settings.telegram.set");
        assert_eq!(audits[1].action, "settings.notification.language");
    }
}

#[tokio::test]
async fn settings_telegram_save_keeps_token_only_settings_until_explicit_disable() {
    let path = "/admin/settings/telegram";
    let token = "1234567890:ABCDEFghijklmn";
    for lang in ["en", "ru"] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let inv = s.inv.clone();
        seed(&inv, 2, 0, &[]).await;
        inv.set_telegram_config(Some(token), None, Some("s0"))
            .await
            .unwrap();
        let app = router(s);
        let initial = telegram_form_revision(&app, lang, true).await;
        assert_eq!(initial, "SDWDpAnIAJSrmoH4jVPYtvRSQHPEBmi9k1ICXKJudhI");
        for (route, writes) in [("s0", 0), ("s1", 1)] {
            let save = format!(
                "intent=save&revision={initial}&telegram_bot_token=&telegram_chat_id=&proxy_via_server_id={route}"
            );
            assert_eq!(
                post_notification_form(&app, path, lang, &save).await.0,
                StatusCode::SEE_OTHER
            );
            let cfg = inv.get_telegram_config().await.unwrap().unwrap();
            assert_eq!(cfg.token.as_deref(), Some(token));
            assert!(cfg.chat_id.is_none());
            assert_eq!(cfg.proxy_via_server_id.as_deref(), Some(route));
            assert_eq!(inv.recent_audit(10).await.unwrap().len(), writes);
        }
        let moved = telegram_form_revision(&app, lang, true).await;
        assert_ne!(moved, initial);
        let add_chat =
            format!("intent=save&revision={moved}&telegram_bot_token=&telegram_chat_id=987654321");
        assert_eq!(
            post_notification_form(&app, path, lang, &add_chat).await.0,
            StatusCode::SEE_OTHER
        );
        let configured = telegram_form_revision(&app, lang, true).await;
        assert_ne!(configured, moved);
        inv.remove_server(&vpnctl_core::ServerId("s1".into()))
            .await
            .unwrap();
        let missing = telegram_form_revision(&app, lang, true).await;
        assert_eq!(missing, configured);
        let save = format!(
            "intent=save&revision={missing}&telegram_bot_token=&telegram_chat_id=987654321"
        );
        assert_eq!(
            post_notification_form(&app, path, lang, &save).await.0,
            StatusCode::CONFLICT
        );
        let language = format!("language={lang}");
        assert_eq!(
            post_notification_form(
                &app,
                "/admin/settings/notification-language",
                lang,
                &language
            )
            .await
            .0,
            StatusCode::SEE_OTHER
        );

        let disable = format!("intent=disable&revision={missing}");
        assert_eq!(
            post_notification_form(&app, path, lang, &disable).await.0,
            StatusCode::SEE_OTHER
        );
        let cfg = inv.get_telegram_config().await.unwrap().unwrap();
        assert!(cfg.token.is_none() && cfg.chat_id.is_none() && cfg.proxy_via_server_id.is_none());
        assert_eq!(cfg.language.as_deref(), Some(lang));
        let empty = telegram_form_revision(&app, lang, false).await;
        assert_eq!(empty, "FHmy5zmBK4b8aAHXOa65mQC3EcoCuuKjQfmyUbNzou0");
        assert_eq!(
            post_notification_form(&app, path, lang, &disable).await.0,
            StatusCode::CONFLICT
        );
        let audits = inv.recent_audit(10).await.unwrap();
        assert_eq!(audits.len(), 4);
        assert_eq!(audits[0].action, "settings.telegram.set");
        assert_eq!(
            audits[0].payload,
            Some(serde_json::json!({
                "token_set": false, "chat_id_set": false, "proxy_via_server_id": ""
            }))
        );
    }
}

#[tokio::test]
async fn settings_telegram_rejects_incomplete_or_ambiguous_revision_forms() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let token = "1234567890:ABCDEFghijklmn";
    inv.set_telegram_config(Some(token), Some("987654321"), None)
        .await
        .unwrap();
    let before = inv.get_telegram_config().await.unwrap();
    let app = router(s);
    let path = "/admin/settings/telegram";
    let credentials = "telegram_bot_token=&telegram_chat_id=";
    for (lang, hint) in [("en", "Telegram form"), ("ru", "форме Telegram")] {
        let tag = telegram_form_revision(&app, lang, true).await;
        let save = format!("intent=save&revision={tag}");
        let disable = format!("intent=disable&revision={tag}");
        for body in [
            format!("intent=save&{credentials}"),
            format!("revision={tag}&{credentials}"),
            format!("intent=+save&revision={tag}&{credentials}"),
            format!("intent=unknown&revision={tag}&{credentials}"),
            format!("{save}&telegram_bot_token="),
            format!("{save}&telegram_chat_id="),
            format!("{save}&{credentials}&%69ntent=save"),
            format!("{save}&{credentials}&rev%69sion={tag}"),
            format!("{disable}&intent=disable"),
            format!("{disable}&%72evision={tag}"),
            format!("{disable}&{credentials}"),
            format!("{disable}&proxy_via_server_id="),
            format!("{disable}&extra=private-sentinel"),
            "intent=disable".to_owned(),
            "intent=disable&revision=".to_owned(),
            "intent=disable&revision=short".to_owned(),
            format!("{disable}%3D"),
            format!("intent=disable&revision={}B", "A".repeat(42)),
        ] {
            let (status, error) = post_notification_form(&app, path, lang, &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(error.contains(hint));
            for private in [token, "987654321", "private-sentinel", &tag] {
                assert!(!error.contains(private));
            }
        }
        let forged = format!("intent=disable&revision={}", "A".repeat(43));
        assert_eq!(
            post_notification_form(&app, path, lang, &forged).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(inv.get_telegram_config().await.unwrap(), before);
        assert!(inv.recent_audit(10).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn settings_telegram_rejects_ambiguous_forms_without_clearing_settings() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let token = "1234567890:ABCDEFghijklmn";
    inv.set_telegram_config(Some(token), Some("987654321"), None)
        .await
        .unwrap();
    let before = inv.get_telegram_config().await.unwrap();
    let app = router(s);
    for (lang, hint) in [("en", "Telegram form"), ("ru", "форме Telegram")] {
        for body in [
            "",
            "telegram_bot_token=",
            "telegram_chat_id=",
            "telegram_bot_token&telegram_chat_id",
            "telegram_bot_token=&telegram_chat_id=&telegram_chat_id=123",
            "telegram_bot_token=&telegram_chat_id=123&telegram_%63hat_id=123",
            "telegram_bot_token=&%74elegram_bot_token=&telegram_chat_id=",
            "telegram_bot_token=&telegram_chat_id=&proxy_via_server_id=&%70roxy_via_server_id=",
            "telegram_bot_token=&telegram_chat_id=&extra=private-sentinel",
        ] {
            let (status, error) =
                post_notification_form(&app, "/admin/settings/telegram", lang, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(error.contains(hint));
            for private in [token, "987654321", "private-sentinel"] {
                assert!(!error.contains(private));
            }
        }
    }
    for (body, hint) in [
        ("telegram_bot_token=bad&telegram_chat_id=123", "токен бота"),
        ("telegram_bot_token=&telegram_chat_id=bad", "ID чата"),
        (
            "telegram_bot_token=&telegram_chat_id=123&proxy_via_server_id=bad%2Fid",
            "«выход»",
        ),
    ] {
        let (status, error) =
            post_notification_form(&app, "/admin/settings/telegram", "ru", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(error.contains(hint));
    }
    assert_eq!(inv.get_telegram_config().await.unwrap(), before);
    assert!(inv.recent_audit(20).await.unwrap().is_empty());
}

#[tokio::test]
async fn settings_telegram_retains_omitted_route_and_audits_only_real_changes() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 1, 0, &[]).await;
    let token = "1234567890:ABCDEFghijklmn";
    inv.set_telegram_config(Some(token), Some("987654321"), Some("s0"))
        .await
        .unwrap();
    let app = router(s);
    let path = "/admin/settings/telegram";
    for body in [
        "telegram_bot_token=&telegram_chat_id=987654321",
        "telegram_bot_token=&telegram_%63hat_id=%40alerts",
        "telegram_bot_token=&telegram_chat_id=%40alerts&proxy_via_server_id=s0",
    ] {
        assert_eq!(
            post_notification_form(&app, path, "en", body).await.0,
            StatusCode::SEE_OTHER
        );
    }
    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert_eq!(cfg.token.as_deref(), Some(token));
    assert_eq!(cfg.chat_id.as_deref(), Some("@alerts"));
    assert_eq!(cfg.proxy_via_server_id.as_deref(), Some("s0"));
    let audits = inv.recent_audit(20).await.unwrap();
    let mut saves = audits
        .iter()
        .filter(|a| a.action == "settings.telegram.set");
    let saved = saves.next().unwrap();
    assert!(saves.next().is_none());
    assert_eq!(saved.actor, "admin");
    assert!(saved.target.is_none());
    assert_eq!(
        saved.payload,
        Some(serde_json::json!({
            "token_set": true, "chat_id_set": true, "proxy_via_server_id": "s0"
        }))
    );

    for (body, token_set, chat_id) in [
        (
            "telegram_bot_token=&telegram_chat_id=%40alerts&proxy_via_server_id=",
            true,
            Some("@alerts"),
        ),
        (
            "telegram_bot_token=&telegram_chat_id=&proxy_via_server_id=s0",
            false,
            None,
        ),
        (
            "telegram_bot_token=&telegram_chat_id=-123",
            false,
            Some("-123"),
        ),
        (
            "telegram_bot_token=1234567890%3AABCDEFghijklmn&telegram_chat_id=",
            true,
            None,
        ),
    ] {
        assert_eq!(
            post_notification_form(&app, path, "ru", body).await.0,
            StatusCode::SEE_OTHER
        );
        let cfg = inv.get_telegram_config().await.unwrap().unwrap();
        assert_eq!(cfg.token.as_deref(), token_set.then_some(token));
        assert_eq!(cfg.chat_id.as_deref(), chat_id);
        assert!(cfg.proxy_via_server_id.is_none());
        let audit = inv.recent_audit(1).await.unwrap().pop().unwrap();
        assert_eq!(audit.action, "settings.telegram.set");
        assert_eq!(
            audit.payload,
            Some(serde_json::json!({
                "token_set": token_set, "chat_id_set": chat_id.is_some(), "proxy_via_server_id": ""
            }))
        );
    }
}

#[tokio::test]
async fn settings_system_and_notifications_agree_on_telegram_configuration() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 1, 0, &[]).await;
    let app = router(s);
    let token = "1234567890:ABCDEFghijklmn";
    let chat = "@test_alerts";
    let missing = (
        "Selected server unavailable",
        "Выбранный сервер недоступен",
        false,
    );
    let invalid = (
        "Check bot and chat settings",
        "Проверьте настройки бота и чата",
        false,
    );
    let configured = ("Configured", "Настроено", true);
    for (bot, destination, route, (en, ru, ready)) in [
        (token, chat, Some("retired"), missing),
        ("invalid-saved-bot", chat, None, invalid),
        (token, "invalid-saved-chat", None, invalid),
        (token, chat, Some("s0"), configured),
        (token, chat, None, configured),
    ] {
        inv.set_telegram_config(Some(bot), Some(destination), route)
            .await
            .unwrap();
        for (lang, expected, expected_status) in [
            ("en", en, if ready { "enabled" } else { "disabled" }),
            (
                "ru",
                ru,
                if ready {
                    "включено"
                } else {
                    "выключено"
                },
            ),
        ] {
            let cookie = format!("vpnctl_lang={lang}");
            let system =
                fetch_html_with_cookie(app.clone(), "/admin/settings/system", &cookie).await;
            let label = if lang == "ru" {
                "Настройки системы"
            } else {
                "System settings"
            };
            let table = system
                .split_once(&format!(r#"aria-label="{label}""#))
                .unwrap()
                .1
                .split_once("</table>")
                .unwrap()
                .0;
            assert_eq!(table.matches("<tr").count(), 4);
            for row in table.split("<tr").skip(1) {
                let cells = row.split_once('>').unwrap().1.trim_start();
                let first_cell = cells.split_once('>').unwrap().0;
                assert!(first_cell.starts_with("<th ") && first_cell.contains(r#"scope="row""#));
            }
            let row = table
                .split_once(r#"id="system-telegram""#)
                .unwrap()
                .1
                .split_once("</tr>")
                .unwrap()
                .0;
            assert!(row.contains(&format!(">{expected}</b>")));
            assert_eq!(row.contains("var(--green)"), ready);
            assert!(row.contains(r#"href="/admin/settings/notifications""#));
            assert!(
                !system.contains(bot)
                    && !system.contains(destination)
                    && !system.contains("••••klmn")
            );
            let notifications =
                fetch_html_with_cookie(app.clone(), "/admin/settings/notifications", &cookie).await;
            let status = notifications
                .split_once(r#"id="telegram-notifications""#)
                .unwrap()
                .1
                .split_once(r#"role="status""#)
                .unwrap()
                .1
                .split_once("</p>")
                .unwrap()
                .0;
            assert!(status.contains(&format!(">{expected_status}</b>")));
            assert_eq!(
                notifications.contains(r#"action="/admin/settings/telegram/test""#),
                ready
            );
        }
    }
}

#[tokio::test]
async fn settings_telegram_missing_proxy_stays_selected_until_an_explicit_change() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let token = "1234567890:ABCDEFghijklmn";
    inv.set_telegram_config(Some(token), Some("987654321"), Some("retired"))
        .await
        .unwrap();
    let before = inv.get_telegram_config().await.unwrap();
    let app = router(s);
    let path = "/admin/settings/telegram";
    for (lang, unavailable, conflict, reset, keep) in [
        (
            "en",
            "retired (unavailable)",
            "Nothing was saved",
            "To disable Telegram",
            "leave this field blank",
        ),
        (
            "ru",
            "retired (недоступен)",
            "Изменения не сохранены",
            "Чтобы отключить Telegram",
            "оставьте это поле пустым",
        ),
    ] {
        let html = fetch_html_with_cookie(
            app.clone(),
            "/admin/settings/notifications",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let section = html
            .split_once(r#"id="telegram-notifications""#)
            .unwrap()
            .1
            .split_once("</section>")
            .unwrap()
            .0;
        for expected in [
            unavailable,
            reset,
            keep,
            "••••klmn",
            "ed-form-grid",
            r#"aria-describedby="telegram-route-help""#,
        ] {
            assert!(section.contains(expected), "missing {expected}");
        }
        assert!(section.contains(r#"<option value="retired" selected disabled"#));
        for forbidden in [
            token,
            r#"<option value="" selected"#,
            r#"action="/admin/settings/telegram/test""#,
            r#"action="/admin/settings/digest-now""#,
            "POST-ит",
            "транспорт",
            "authorized_keys",
            "deploy SSH",
            "api.telegram.org",
            "inv.db",
        ] {
            assert!(!section.contains(forbidden), "unexpected {forbidden}");
        }
        for body in [
            "telegram_bot_token=&telegram_chat_id=987654321",
            "telegram_bot_token=&telegram_chat_id=123&proxy_via_server_id=absent",
        ] {
            let (status, error) = post_notification_form(&app, path, lang, body).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert!(error.contains(conflict));
            assert!(!error.contains(token) && !error.contains("987654321"));
        }
    }
    assert_eq!(inv.get_telegram_config().await.unwrap(), before);
    assert!(inv.recent_audit(20).await.unwrap().is_empty());
    for body in ["language=ru", "lang%75age=ru"] {
        assert_eq!(
            post_notification_form(&app, "/admin/settings/notification-language", "ru", body)
                .await
                .0,
            StatusCode::SEE_OTHER
        );
    }
    let mut expected = before.unwrap();
    expected.language = Some("ru".into());
    assert_eq!(inv.get_telegram_config().await.unwrap(), Some(expected));
    assert_eq!(inv.recent_audit(20).await.unwrap().len(), 1);
    assert_eq!(
        post_notification_form(&app, path, "ru", "telegram_bot_token=&telegram_chat_id=")
            .await
            .0,
        StatusCode::SEE_OTHER
    );
    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert!(cfg.token.is_none() && cfg.chat_id.is_none() && cfg.proxy_via_server_id.is_none());
    assert_eq!(cfg.language.as_deref(), Some("ru"));
}

// Keep CREATE and DROP on one connection so repeated trigger names never
// encounter a stale schema from another pooled connection.
async fn settings_fixture_connection(dir: &TempDir) -> sqlx::SqliteConnection {
    use sqlx::Connection as _;

    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db"));
    sqlx::SqliteConnection::connect_with(&options)
        .await
        .unwrap()
}

#[tokio::test]
async fn settings_telegram_and_language_rollback_ignored_or_aborted_writes() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let mut db = settings_fixture_connection(&dir).await;
    let telegram = "/admin/settings/telegram";
    let language = "/admin/settings/notification-language";
    let change = "telegram_bot_token=1234567890%3AABCDEFghijklmn&telegram_chat_id=987654321";
    let before = inv.get_telegram_config().await.unwrap();
    for event in ["UPDATE ON notification_settings", "INSERT ON audit_log"] {
        for failure in ["IGNORE", "ABORT, 'private database sentinel'"] {
            let trigger = format!(
                "CREATE TRIGGER reject_notification_write BEFORE {event} BEGIN SELECT RAISE({failure}); END"
            );
            sqlx::query(&trigger).execute(&mut db).await.unwrap();
            let noop = post_notification_form(
                &app,
                telegram,
                "en",
                "telegram_bot_token=&telegram_chat_id=",
            )
            .await;
            assert_eq!(noop.0, StatusCode::SEE_OTHER);
            for (path, body) in [(telegram, change), (language, "language=ru")] {
                for (lang, hint) in [
                    ("ru", "Настройки уведомлений недоступны"),
                    ("en", "Notification settings are unavailable"),
                ] {
                    let (status, error) = post_notification_form(&app, path, lang, body).await;
                    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                    assert!(error.contains(hint));
                    for private in [
                        "private database sentinel",
                        "sqlx",
                        "notification_settings",
                        "ABCDEFghijklmn",
                        "987654321",
                    ] {
                        assert!(!error.contains(private));
                    }
                }
                assert_eq!(inv.get_telegram_config().await.unwrap(), before);
                assert!(inv.recent_audit(20).await.unwrap().is_empty());
            }
            sqlx::query("DROP TRIGGER reject_notification_write")
                .execute(&mut db)
                .await
                .unwrap();
        }
    }
    sqlx::query("DELETE FROM notification_settings WHERE id = 1")
        .execute(&mut db)
        .await
        .unwrap();
    for (path, body) in [(telegram, change), (language, "language=ru")] {
        assert_eq!(
            post_notification_form(&app, path, "en", body).await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
    let system =
        fetch_html_with_cookie(app.clone(), "/admin/settings/system", "vpnctl_lang=ru").await;
    let row = system
        .split_once(r#"id="system-telegram""#)
        .unwrap()
        .1
        .split_once("</tr>")
        .unwrap()
        .0;
    assert!(row.contains("Не удалось прочитать настройки"));
    assert!(!row.contains("var(--green)"));
    let html = fetch_html_with_cookie(app, "/admin/settings/notifications", "vpnctl_lang=ru").await;
    assert!(html.contains("Не удалось загрузить настройки уведомлений"));
    assert!(!html.contains(r#"action="/admin/settings/telegram""#));
    assert!(inv.recent_audit(20).await.unwrap().is_empty());
}

#[tokio::test]
async fn settings_telegram_section_renders_with_disabled_status_by_default() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();

    assert!(
        html.contains("Notifications — Telegram bot"),
        "Telegram section eyebrow must render"
    );
    assert!(
        html.contains("Status:") && html.contains("disabled"),
        "fresh config must show disabled status"
    );
    assert!(
        html.contains(r#"name="telegram_bot_token""#),
        "form must include token input"
    );
    assert!(
        html.contains(r#"name="telegram_chat_id""#),
        "form must include chat_id input"
    );
    assert!(
        html.contains(r#"action="/admin/settings/telegram""#),
        "form must POST to the correct route"
    );
    assert!(
        html.contains("@BotFather"),
        "deck copy must point operator at BotFather for bot creation"
    );
}

#[tokio::test]
async fn settings_telegram_save_roundtrip_masks_token_on_render() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let body = "telegram_bot_token=1234567890%3AABCDEFghijklmn&telegram_chat_id=987654321";
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert!(
        resp.status() == StatusCode::SEE_OTHER || resp.status() == StatusCode::OK,
        "expected redirect or OK after POST, got {}",
        resp.status()
    );

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();

    assert!(html.contains("enabled"), "status must flip to enabled");
    assert!(
        !html.contains("1234567890:ABCDEFghijklmn"),
        "verbatim token must NOT appear in rendered HTML — security"
    );
    assert!(
        html.contains("klmn"),
        "last 4 chars of token must appear (••••klmn rendering)"
    );
    assert!(
        html.contains("987654321"),
        "chat_id must appear in rendered HTML"
    );
}

#[tokio::test]
async fn settings_telegram_post_rejects_malformed_token() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let body = "telegram_bot_token=tooshort&telegram_chat_id=123";
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    let resp = app
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "malformed token must 400"
    );
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body_bytes).unwrap();
    assert!(
        text.contains("@BotFather"),
        "error body must point operator at BotFather"
    );
}

#[tokio::test]
async fn settings_telegram_post_rejects_curl_config_injection_without_mutation() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    for token in [
        "123456%3AAAAAAAAAAAAAAAAAAAAA%22%0Anext%0Aoutput%20%3D%20%22%2Ftmp%2Fkey%22",
        "123456%3AAAAAAAAAAA%22AAAAAAAAAA",
        "123456%3AAAAAAAAAAA%0DAAAAAAAAAA",
        "123456%3AAAAAAAAAAA%0AAAAAAAAAAA",
        "123456%3AAAAAAAAAAA%5CAAAAAAAAAA",
        "abcdef%3AAAAAAAAAAAAAAAAAAAAA",
        "123456%3AAAAAAAAAAA%3AAAAAAAAAAA",
    ] {
        let resp = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/settings/telegram")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from(format!(
                    "telegram_bot_token={token}&telegram_chat_id=987654321"
                )))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let cfg = inv.get_telegram_config().await.unwrap().unwrap();
        assert!(cfg.token.is_none());
        assert!(cfg.chat_id.is_none());
        assert!(inv.recent_audit(20).await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn settings_telegram_post_rejects_retained_injected_token() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let token = "123456:AAAAAAAAAAAAAAAAAAAA\"\nnext";
    inv.set_telegram_config(Some(token), Some("987"), None)
        .await
        .unwrap();
    let response = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/settings/telegram")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("telegram_bot_token=&telegram_chat_id=123"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert_eq!(cfg.token.as_deref(), Some(token));
    assert_eq!(cfg.chat_id.as_deref(), Some("987"));
    assert!(inv.recent_audit(20).await.unwrap().is_empty());
}

#[tokio::test]
async fn settings_telegram_post_rejects_garbage_chat_id() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let body =
        "telegram_bot_token=1234567890%3AABCDEFghijklmn&telegram_chat_id=not%20a%20chat%20id";
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    let resp = app
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "garbage chat_id must 400"
    );
}

#[tokio::test]
async fn settings_telegram_proxy_dropdown_lists_inventory_servers() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let inv = st.inv.clone();
    inv.add_server(&vpnctl_core::Server {
        id: vpnctl_core::ServerId("vps-de1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![vpnctl_core::KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();

    let app = router(st);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();

    assert!(
        html.contains(r#"name="proxy_via_server_id""#),
        "dropdown must be named proxy_via_server_id"
    );
    assert!(
        html.contains("direct (local network)"),
        "must include the 'direct' default option"
    );
    assert!(
        html.contains("via server: vps-de1 (203.0.113.7)"),
        "must include each inventory server as a via-option"
    );
}

#[tokio::test]
async fn settings_telegram_proxy_dropdown_shows_hint_when_no_servers() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(html.contains("direct (local network)"));
    assert!(
        html.contains("No servers in inventory yet"),
        "must include the explanatory hint when inventory is empty"
    );
    assert!(
        !html.contains("via server:"),
        "no via-options when inventory empty"
    );
}

#[tokio::test]
async fn settings_telegram_save_persists_proxy_via_server_id() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let inv = st.inv.clone();
    inv.add_server(&vpnctl_core::Server {
        id: vpnctl_core::ServerId("vps-de1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![vpnctl_core::KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();

    let app = router(st);
    let body = "telegram_bot_token=1234567890%3AABCDEFghijklmn\
                &telegram_chat_id=987654321\
                &proxy_via_server_id=vps-de1";
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    app.clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body_bytes).unwrap();
    assert!(
        html.contains(r#"<option value="vps-de1" selected"#)
            || html.contains(r#"<option selected value="vps-de1""#),
        "vps-de1 option must be marked selected after save"
    );
}

#[tokio::test]
async fn settings_telegram_test_send_button_appears_only_when_enabled() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let inv = st.inv.clone();

    let app = router(st.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        !html.contains("send test message"),
        "button must NOT appear when transport disabled"
    );
    assert!(
        html.contains("Test-send button appears after both fields are saved"),
        "explanatory hint must appear instead"
    );

    inv.set_telegram_config(Some("1234567890:ABCDEFghijklmn"), Some("987654321"), None)
        .await
        .unwrap();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        html.contains("send test message"),
        "button must appear when transport enabled"
    );
    assert!(
        html.contains(r#"action="/admin/settings/telegram/test""#),
        "button must POST to test route"
    );
}

#[tokio::test]
async fn settings_telegram_test_send_when_disabled_returns_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram/test");
    req = add_same_origin(req);
    let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "no config → 400, not 500/502"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.contains("not configured") && text.contains("fill in both fields"),
        "must explain the missing-config state"
    );
}

#[tokio::test]
async fn settings_telegram_test_error_uses_localized_field_labels() {
    const CHILD: &str = "VPNCTL_TELEGRAM_ERROR_I18N_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        use std::os::unix::fs::PermissionsExt;

        let bin = TempDir::new().unwrap();
        let curl = bin.path().join("curl");
        std::fs::write(
            &curl,
            "#!/bin/bash\n/bin/cat >/dev/null\nprintf '%s\\n' 'curl test failure' >&2\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "settings_integrations::settings_telegram_test_error_uses_localized_field_labels",
                "--nocapture",
            ])
            .env(CHILD, bin.path().join("telegram-errors-checked"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.path().display(),
                    std::env::var("PATH").unwrap_or_default(),
                ),
            )
            .status()
            .unwrap();
        assert!(status.success() && bin.path().join("telegram-errors-checked").is_file());
        return;
    }
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .set_telegram_config(Some("1234567890:ABCDEFghijklmn"), Some("987654321"), None)
        .await
        .unwrap();
    let app = router(s);
    for (language, label, prefix, reason) in [
        ("en", "egress", "test-send failed", "could not connect"),
        (
            "ru",
            "выход",
            "не удалось отправить тестовое сообщение",
            "Не удалось подключиться",
        ),
    ] {
        let cookie = format!("vpnctl_lang={language}");
        let settings =
            fetch_html_with_cookie(app.clone(), "/admin/settings/notifications", &cookie).await;
        let token_label = if language == "ru" {
            "bot-токен"
        } else {
            "bot token"
        };
        for (id, name) in [
            ("telegram_bot_token", token_label),
            ("telegram_chat_id", "chat-id"),
            ("proxy_via_server_id", label),
        ] {
            let field = settings
                .split_once(&format!(r#"<label for="{id}""#))
                .unwrap()
                .1
                .split_once("</label>")
                .unwrap()
                .0;
            assert!(field.ends_with(&format!(">{name}")));
        }
        let response = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/settings/telegram/test")
                        .header("cookie", cookie),
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let error = std::str::from_utf8(&bytes).unwrap();
        assert!(error.contains(prefix));
        assert!(error.contains(reason));
        assert!(!error.contains("curl test failure"));
        assert!(!error.contains("alert-sink") && !error.contains("ssh-then-curl"));
        assert!(error.contains(&format!("«{label}»")));
        assert!(error.contains("/admin/settings/notifications"));
        if language == "ru" {
            assert!(!error.contains("«egress»"));
        }
    }
    std::fs::write(std::env::var_os(CHILD).unwrap(), []).unwrap();
}

#[tokio::test]
async fn settings_telegram_partial_config_renders_red_warning() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let inv = st.inv.clone();
    inv.set_telegram_config(Some("1234567890:ABCDEFghijklmn"), None, None)
        .await
        .unwrap();

    let app = router(st);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        html.contains("partial config"),
        "stranded half must surface as 'partial config'"
    );
    assert!(
        html.contains("chat-id missing"),
        "must name which half is missing"
    );
    assert!(
        !html.contains("1234567890:ABCDEFghijklmn"),
        "verbatim token must NOT leak even in partial-config state"
    );
}

#[tokio::test]
async fn settings_telegram_clear_both_disables_transport() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let body = "telegram_bot_token=1234567890%3AABCDEFghijklmn&telegram_chat_id=987654321";
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    app.clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();

    let body = "telegram_bot_token=&telegram_chat_id=";
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/settings/telegram")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    assert!(resp.status() == StatusCode::SEE_OTHER || resp.status() == StatusCode::OK);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/settings/notifications")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        html.contains("disabled"),
        "clearing both inputs must disable the transport"
    );
}

#[tokio::test]
async fn admin_settings_shows_backups_section_with_snapshot_button() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/settings/backups").await;
    assert!(
        html.contains("Backups — inventory snapshots"),
        "Settings page must have a Backups section heading"
    );
    assert!(
        html.contains("action=\"/admin/backup/snapshot\""),
        "Settings must include the manual snapshot POST form"
    );
    assert!(
        html.contains(">snapshot now<"),
        "Settings must include the 'snapshot now' button"
    );
    assert!(
        html.contains("Off-site is operator-driven"),
        "Settings must explain the operator-driven off-site model"
    );
    assert!(
        html.contains("restore"),
        "Settings must mention the restore procedure"
    );
}

#[tokio::test]
async fn admin_recovery_instructions_restore_decrypted_inventory_after_unpacking() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for lang in ["en", "ru"] {
        let html = fetch_html_with_cookie(
            app.clone(),
            "/admin/settings/backups",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let unpack = html
            .find("scripts/vpnctl-restore.sh /path/to/archive.tar.zst.age /path/to/vpnctl-backup-key.age")
            .expect("recovery must explain bundle decryption and extraction");
        let restore = html
            .find("vpnctl --db /var/lib/vpnctl/inv.db restore /path/to/inv.db")
            .expect("restore must take the extracted SQLite snapshot");
        let restart = html.find("systemctl restart vpnctld").unwrap();
        let recovery = html.find(r#"id="disaster-recovery""#).unwrap();
        assert!(recovery < unpack && unpack < restore && restore < restart);
        assert!(html[unpack..restore].contains("vpnctl-snap/inv.db"));
        assert!(html[restart..].contains(r#"href="/admin/servers""#));
        assert!(html[restart..].contains(if lang == "en" {
            "Check key and save"
        } else {
            "Проверить ключ и сохранить"
        }));
        assert!(html[restart..].contains(if lang == "en" {
            "If access works, leave the key in place."
        } else {
            "Если доступ работает, оставьте ключ без изменений."
        }));
        assert!(!html.contains("vpnctl restore /path/to/inv.db"));
        assert!(!html.contains("vpnctl restore /path/to/archive.tar.zst.age"));
        assert!(html.contains(if lang == "en" {
            "keep the daemon stopped"
        } else {
            "оставьте демон остановленным"
        }));
        for path in ["known_hosts", "GeoIP", "systemd"] {
            assert!(html.contains(path));
        }
    }
}

fn backup_settings_sections(html: &str) -> (&str, &str) {
    html.split_once(r#"id="backups-section""#)
        .unwrap()
        .1
        .split_once("</main>")
        .unwrap()
        .0
        .split_once(r#"id="disaster-recovery""#)
        .unwrap()
}

#[tokio::test]
async fn admin_backups_distinguishes_local_snapshot_checks_from_archive_delivery() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let actions = include_str!("../../assets/css/components.css")
        .split_once(".ed-form-actions {")
        .unwrap()
        .1
        .split_once('}')
        .unwrap()
        .0;
    assert!(actions.contains("flex-wrap: wrap"));
    for (status, en, ru) in [
        ("ok", "Passed", "Проверка пройдена"),
        (
            "warn",
            "Passed with warnings",
            "Проверка пройдена с предупреждениями",
        ),
        ("fail", "Failed", "Снимок не прошёл проверку"),
        (
            "error",
            "Check could not finish",
            "Не удалось завершить проверку",
        ),
        (
            "unexpected-state",
            "Result unavailable",
            "Результат недоступен",
        ),
    ] {
        s.inv
            .audit(
                "admin",
                "backup.self_test",
                None,
                Some(&serde_json::json!({
                    "overall": status, "duration_ms": 1234, "error": "private-test-diagnostic"
                })),
            )
            .await
            .unwrap();
        for (lang, label) in [("en", en), ("ru", ru)] {
            let html = fetch_html_with_cookie(
                app.clone(),
                "/admin/settings/backups",
                &format!("vpnctl_lang={lang}"),
            )
            .await;
            let (local, recovery) = backup_settings_sections(&html);
            assert!(
                !local.contains("private-test-diagnostic") && !local.contains("unexpected-state")
            );
            let result = local
                .split_once(r#"class="ed-form-actions" id="snapshot-check-result""#)
                .unwrap()
                .1
                .split_once("</div>")
                .unwrap()
                .0;
            assert!(result.contains(&format!(">{label}</strong>")));
            assert!(result.contains(if lang == "en" { "1234 ms" } else { "1234 мс" }));
            if status != "warn" {
                continue;
            }
            assert!(result.contains("overflow-wrap: anywhere"));
            let buttons = local
                .split_once(r#"class="ed-form-actions" id="snapshot-check-actions""#)
                .unwrap()
                .1
                .split_once("</div>")
                .unwrap()
                .0;
            assert!(buttons.contains(r#"href="/admin/audit?action=backup.""#));
            assert!(buttons.contains("min-inline-size: 0; max-inline-size: 100%"));
            assert!(local.contains(r#"id="snapshot-check-scope""#));
            for (section, count) in [(local, 2), (recovery, 1)] {
                assert_eq!(
                    section
                        .matches(r#"method="post" action="/admin/backup/self-test""#)
                        .count(),
                    count
                );
                assert_eq!(
                    section
                        .matches(r#"aria-describedby="snapshot-check-scope""#)
                        .count(),
                    count
                );
            }
            for expected in if lang == "en" {
                [
                    "Downloaded snapshots are not encrypted",
                    "A separate service creates encrypted archives",
                    "temporary copy of the latest local snapshot",
                ]
            } else {
                [
                    "Скачанный снимок не зашифрован",
                    "Зашифрованные архивы создаёт и отправляет отдельная служба",
                    "временной копии последнего локального снимка",
                ]
            } {
                assert!(local.contains(expected), "missing {expected}");
            }
            for expected in [
                if lang == "en" {
                    "file 0600, directory 0700"
                } else {
                    "файл 0600, каталог 0700"
                },
                "00:00 UTC",
                if lang == "en" {
                    "up to 300 seconds"
                } else {
                    "до 300 секунд"
                },
                r#"href="/admin/settings/system#geoip""#,
            ] {
                assert!(recovery.contains(expected), "missing {expected}");
            }
            assert!(recovery.contains(if lang == "en" {
                "does not verify delivery or the age of remote copies"
            } else {
                "не проверяет доставку и давность удалённых копий"
            }));
            for obsolete in [
                "0640)",
                "03:04 UTC",
                "&lt;1",
                "TARGET_HOST not set",
                "LAN archive",
                "push deploy key",
            ] {
                assert!(
                    !local.contains(obsolete) && !recovery.contains(obsolete),
                    "stale backup guidance: {obsolete}"
                );
            }
            if lang == "ru" {
                for section in [local, recovery] {
                    assert!(!section.contains("self-test</") && !section.contains("Off-site"));
                }
            }
        }
    }
}

#[tokio::test]
async fn admin_backup_destinations_distinguish_unset_empty_and_configured_hosts() {
    const CHILD: &str = "VPNCTL_BACKUP_DESTINATION_TEST";
    const MARKER: &str = "VPNCTL_BACKUP_DESTINATION_TEST_MARKER";
    let Ok(case) = std::env::var(CHILD) else {
        // Isolate service settings from other tests and force a directory listing error.
        let markers = TempDir::new().unwrap();
        let invalid_dir = tempfile::NamedTempFile::new().unwrap();
        for case in ["default", "disabled", "configured"] {
            let marker = markers.path().join(case);
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "settings_integrations::admin_backup_destinations_distinguish_unset_empty_and_configured_hosts",
                ])
                .env(CHILD, case)
                .env(MARKER, &marker)
                .env("VPNCTLD_BACKUP_DIR", invalid_dir.path())
                .env("TARGET_HOST", "primary.invalid")
                .env("TARGET_DIR", "/archives")
                .env("RETENTION_DAYS", "17")
                .env_remove("OFFSITE_HOST")
                .env_remove("OFFSITE_DIR")
                .env_remove("OFFSITE_RETENTION_DAYS");
            if case == "disabled" {
                command.env("OFFSITE_HOST", "");
            } else if case == "configured" {
                command
                    .env("OFFSITE_HOST", "remote.invalid")
                    .env("OFFSITE_DIR", "/copies")
                    .env("OFFSITE_RETENTION_DAYS", "33");
            }
            assert!(command.status().unwrap().success(), "{case}");
            assert_eq!(
                std::fs::read_to_string(marker).as_deref().ok(),
                Some(case),
                "child did not finish both locale checks for {case}"
            );
        }
        return;
    };
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for (lang, default, disabled, retry) in [
        (
            "en",
            "Service default",
            "Disabled (OFFSITE_HOST is empty)",
            "refresh the list",
        ),
        (
            "ru",
            "По умолчанию для службы",
            "Отправка отключена (OFFSITE_HOST пуст)",
            "обновите список",
        ),
    ] {
        let html = fetch_html_with_cookie(
            app.clone(),
            "/admin/settings/backups",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let (local, recovery) = backup_settings_sections(&html);
        assert!(
            local.contains(retry)
                && local.contains(r#"href="/admin/settings/backups#backups-section""#)
        );
        assert!(!local.contains("read backup dir") && !local.contains("os error"));
        assert!(recovery.contains("primary.invalid:/archives/"));
        assert!(recovery.contains(if lang == "en" { "17 days" } else { "17 дн." }));
        assert_eq!(recovery.contains(default), case == "default");
        assert_eq!(recovery.contains(disabled), case == "disabled");
        assert_eq!(
            recovery.contains("remote.invalid:/copies/"),
            case == "configured"
        );
        assert_eq!(
            recovery.contains(if lang == "en" { "33 days" } else { "33 дн." }),
            case == "configured"
        );
    }
    std::fs::write(std::env::var_os(MARKER).unwrap(), case).unwrap();
}

#[tokio::test]
async fn admin_backup_handlers_share_configured_directory() {
    const CHILD: &str = "VPNCTL_BACKUP_ADMIN_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let dir = TempDir::new().unwrap();
        crate::isolated::run(
            "settings_integrations::admin_backup_handlers_share_configured_directory",
            std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD, "1")
                .env("VPNCTLD_BACKUP_DIR", dir.path().join("custom backups")),
        );
        return;
    }
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;
    let app = router(s);
    let response = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/backup/snapshot"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let backup_dir = vpnctl_inventory::backup_dir_from_env();
    let snapshots = vpnctl_inventory::list_snapshots(&backup_dir).unwrap();
    assert_eq!(snapshots.len(), 1);
    let snapshot = &snapshots[0];
    let html = fetch_html(app.clone(), "/admin/settings/backups").await;
    assert!(html.contains(&backup_dir.display().to_string()));
    assert!(html.contains(&snapshot.file_name));
    assert!(html.contains(r#"id="snapshot-download-warning""#));
    assert!(html.contains(r#"aria-describedby="snapshot-download-warning""#));

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/admin/backup/download/{}", snapshot.file_name))
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        bytes.as_ref(),
        std::fs::read(&snapshot.path).unwrap().as_slice()
    );

    let response = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/backup/self-test"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains(&snapshot.path.display().to_string()));
    assert!(html.contains("integrity_check"));
    assert!(html.contains("foreign_key_check"));
}

#[tokio::test]
async fn admin_backup_snapshot_now_posts_and_redirects_back() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/backup/snapshot"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            resp.status(),
            StatusCode::SEE_OTHER | StatusCode::INTERNAL_SERVER_ERROR
        ),
        "expected 303 or 500, got {:?}",
        resp.status()
    );
    let audits = s.inv.recent_audit(50).await.unwrap();
    assert!(
        audits.iter().any(|a| a.action == "backup.snapshot"),
        "manual snapshot must write an audit row even when the snapshot itself fails"
    );
}

#[tokio::test]
async fn admin_backup_download_audits_before_streaming_only_the_open_file() {
    use axum::http::header;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sqlx::Connection;
    use std::os::unix::fs::symlink;

    const CHILD: &str = "VPNCTL_DOWNLOAD_AUDIT_TEST_CHILD";
    const USER: &str = "fixture";
    const PASSWORD: &str = "test-only-download";
    const NAME: &str = "inv.db.2026-01-01T00-00-00.000Z.bak";
    let dir = TempDir::new().unwrap();
    if std::env::var_os(CHILD).is_none() {
        let configured = dir.path().join("configured");
        symlink(dir.path(), &configured).unwrap();
        crate::isolated::run(
            "settings_integrations::admin_backup_download_audits_before_streaming_only_the_open_file",
            crate::isolated::admin(CHILD, USER, PASSWORD).env("VPNCTLD_BACKUP_DIR", &configured),
        );
        return;
    }

    let state = state(&dir).await;
    let app = router(state.clone());
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));
    let download = |method: &str, name: &str, authorized: bool| {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/admin/backup/download/{name}"))
            .header(header::HOST, "localhost");
        if authorized {
            request = request.header(header::AUTHORIZATION, &auth);
        }
        app.clone().oneshot(request.body(Body::empty()).unwrap())
    };
    let backups = vpnctl_inventory::backup_dir_from_env();
    let path = backups.join(NAME);
    let private = dir.path().join("private-fixture");
    std::fs::write(&private, b"private-content").unwrap();
    let unauthorized = download("GET", NAME, false).await.unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        download("GET", NAME, true).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let disguised = "inv.db.2026-01-01T00-00-00.000Z.private-text.bak";
    std::fs::write(backups.join(disguised), b"private-content").unwrap();
    assert_eq!(
        download("GET", disguised, true).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    for target in [&private, &backups.join(disguised)] {
        symlink(target, &path).unwrap();
        assert_eq!(
            download("GET", NAME, true).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::hard_link(&private, &path).unwrap();
    assert_eq!(
        download("GET", NAME, true).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(
        download("GET", NAME, true).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    std::fs::remove_dir(&path).unwrap();
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let fifo = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        download("GET", NAME, true),
    )
    .await;
    if fifo.is_err() {
        // Unblock an incorrectly blocking open so the test runtime can shut down.
        let _ = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path);
    }
    assert_eq!(fifo.unwrap().unwrap().status(), StatusCode::BAD_REQUEST);
    std::fs::remove_file(&path).unwrap();

    let original = vec![42_u8; 192 * 1024 + 7];
    std::fs::write(&path, &original).unwrap();
    let pin = backups.join("last-verified.db");
    std::fs::hard_link(&path, &pin).unwrap();
    let head = download("HEAD", NAME, true).await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert!(
        head.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    assert!(state.inv.recent_audit(10).await.unwrap().is_empty());

    let mut db = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
    )
    .await
    .unwrap();
    for failure in ["IGNORE", "ABORT, 'private-diagnostic'"] {
        sqlx::query(&format!(
            "CREATE TRIGGER reject_download BEFORE INSERT ON audit_log
             WHEN NEW.action = 'backup.download' BEGIN SELECT RAISE({failure}); END"
        ))
        .execute(&mut db)
        .await
        .unwrap();
        let denied = download("GET", NAME, true).await.unwrap();
        assert_eq!(denied.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!denied.headers().contains_key(header::CONTENT_DISPOSITION));
        let error = axum::body::to_bytes(denied.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            error.as_ref(),
            "vpnctl admin: internal error — please retry the action\n".as_bytes()
        );
        sqlx::query("DROP TRIGGER reject_download")
            .execute(&mut db)
            .await
            .unwrap();
    }
    for count in 1..=2 {
        let response = download("GET", NAME, true).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_DISPOSITION],
            format!("attachment; filename=\"{NAME}\"")
        );
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            original.len().to_string()
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        // Check committed evidence before polling even the first frame.
        let audit = state.inv.recent_audit(10).await.unwrap();
        assert_eq!(audit.len(), count);
        for row in audit {
            assert_eq!(row.actor, "admin");
            assert_eq!(row.action, "backup.download");
            assert_eq!(row.target.as_deref(), Some(NAME));
            assert_eq!(row.payload, None);
        }
        if count == 2 {
            std::fs::remove_file(&path).unwrap();
            symlink(&private, &path).unwrap();
        }
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(frame) = body.frame().await {
            let chunk = frame.unwrap().into_data().unwrap();
            assert!(chunk.len() <= 64 * 1024);
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received, original);
    }
}

#[tokio::test]
async fn admin_backup_download_rejects_path_traversal() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for name in [
        "../etc/passwd",
        "..%2Fetc%2Fpasswd",
        "inv.db.../../etc.bak",
        "name_with_slash/inv.db.x.bak",
        "inv.db.2026-01-01T00-00-00.000Z/bad.bak",
    ] {
        let encoded: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~') {
                    c.to_string()
                } else {
                    format!("%{:02X}", c as u8)
                }
            })
            .collect();
        let uri = format!("/admin/backup/download/{encoded}");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND,
            "name {name:?} must be 400/404, got {:?}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn admin_backup_scheduler_produces_snapshot_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let backup_dir = dir.path().join("bkp");

    let handle = vpnctld::spawn_backup_scheduler_with_for_test(
        inv.clone(),
        backup_dir.clone(),
        std::time::Duration::from_millis(50),
        std::time::Duration::from_millis(50),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut scheduler_rows = 0;
    while std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        scheduler_rows = inv
            .recent_audit(50)
            .await
            .unwrap()
            .iter()
            .filter(|a| {
                a.action == "backup.snapshot"
                    && a.payload
                        .as_ref()
                        .and_then(|p| p.get("trigger"))
                        .and_then(|v| v.as_str())
                        == Some("scheduler")
            })
            .count();
        if scheduler_rows > 0 {
            break;
        }
    }
    handle.abort();

    let snapshots = vpnctl_inventory::list_snapshots(&backup_dir).unwrap();
    assert!(
        !snapshots.is_empty(),
        "scheduler must have produced at least one snapshot; got 0"
    );
    assert!(
        scheduler_rows > 0,
        "scheduler must write at least one audit row with trigger=scheduler"
    );
}

#[tokio::test]
async fn admin_backup_download_404_on_missing_snapshot() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/backup/download/inv.db.2026-01-01T00-00-00.000Z.bak")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_str = String::from_utf8_lossy(&body_bytes);

    assert!(
        matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::INTERNAL_SERVER_ERROR
        ),
        "missing snapshot should be 404 or 500, got {:?}",
        status
    );

    if status == StatusCode::INTERNAL_SERVER_ERROR {
        assert_eq!(
            body_str.trim(),
            "vpnctl admin: internal error — please retry the action",
            "500 response body must not leak internal filesystem paths or details"
        );
    }
}

#[tokio::test]
async fn track_1_3_settings_geoip_section_shows_missing_state_by_default() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let html = fetch_html(router(s), "/admin/settings/system").await;
    assert!(
        html.contains("GeoIP — IP enrichment"),
        "Settings page must include the GeoIP eyebrow"
    );
    assert!(
        html.contains("update now"),
        "missing-DB branch must mention the web update button"
    );
    assert!(
        html.contains("(missing — use the") || html.contains("(отсутствует — нажми"),
        "expected the 'missing' empty-state for both City + ASN"
    );
}

#[tokio::test]
async fn settings_geoip_update_copy_requires_daemon_restart_in_both_languages() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for (cookie, explanation, stale) in [
        (
            "vpnctl_lang=en",
            "The new databases are used after vpnctld restarts.",
            "then reloads the DB",
        ),
        (
            "vpnctl_lang=ru",
            "Новые базы используются после перезапуска vpnctld.",
            "затем перезагружает БД",
        ),
    ] {
        let html = fetch_html_with_cookie(app.clone(), "/admin/settings/system", cookie).await;
        assert!(html.contains(explanation));
        assert!(!html.contains(stale));
    }
}

#[tokio::test]
async fn phase3c_settings_renders_geoip_update_now_button_and_eventsource_wiring() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let html = fetch_html(router(s), "/admin/settings/system").await;

    assert!(
        html.contains("id=\"geoip-update-now-btn\""),
        "Settings must surface the GeoIP «update now» button"
    );
    assert!(
        html.contains("data-sse-url=\"/admin/settings/geoip/update-now\""),
        "button must carry the data-sse-url trigger admin.js wires"
    );
    assert!(
        html.contains("data-log=\"geoip-update-now-log\""),
        "button must point at its log pane via data-log"
    );
    assert!(
        html.contains("id=\"geoip-update-now-log\""),
        "Settings must surface the live-log pane"
    );
    assert!(
        !html.contains("vpnctlGeoipUpdateNow") && !html.contains("onclick="),
        "settings must not regress to CSP-blocked inline JS"
    );
}

#[tokio::test]
async fn phase3c_geoip_update_now_sse_endpoint_returns_text_event_stream() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;

    let app = router(s);
    let sse_uri = ticketed_sse_uri(&app, "/admin/settings/geoip/update-now").await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri(sse_uri)
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "SSE source must return Content-Type: text/event-stream, got {ct:?}"
    );
}

#[tokio::test]
async fn phase3c_geoip_update_now_fire_writes_audit_row() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();

    let app = router(s);
    let sse_uri = ticketed_sse_uri(&app, "/admin/settings/geoip/update-now").await;
    let _ = app
        .oneshot(
            Request::builder()
                .uri(sse_uri)
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let rows = inv.recent_audit(20).await.unwrap();
    assert!(
        rows.iter()
            .any(|r| r.action == "settings.geoip.update_now.fired"),
        "expected audit row settings.geoip.update_now.fired, got {:?}",
        rows.iter().map(|r| &r.action).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn phase3c_geoip_update_now_rejects_request_without_ticket() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();

    let resp = router(s)
        .oneshot(
            Request::builder()
                .uri("/admin/settings/geoip/update-now")
                .header("host", "localhost")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body.starts_with("vpnctl admin: "),
        "403 must carry the unified prefix, got: {body}"
    );
    let rows = inv.recent_audit(20).await.unwrap();
    assert!(
        !rows
            .iter()
            .any(|r| r.action == "settings.geoip.update_now.fired"),
        "audit row must NOT be written when the CSRF gate rejects"
    );
}

#[tokio::test]
async fn phase3c_geoip_update_now_accepts_ticketed_request() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;

    let app = router(s);
    let sse_uri = ticketed_sse_uri(&app, "/admin/settings/geoip/update-now").await;
    let resp = app
        .oneshot(
            Request::builder()
                .uri(sse_uri)
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn phase3c_settings_page_carries_no_inline_script_blocks() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let html = fetch_html(router(s), "/admin/settings").await;

    let script_tags = html.matches("<script").count();
    assert_eq!(
        script_tags, 1,
        "settings must carry exactly the shell's external admin.js <script>, found {script_tags}"
    );
    assert!(
        html.contains("src=\"/admin/assets/admin.js?v="),
        "the single script tag must be the external admin.js include"
    );
}

#[tokio::test]
async fn settings_notification_language_method_and_csrf_gates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/settings/notification-language")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::METHOD_NOT_ALLOWED,
        "GET on POST-only notification-language endpoint must 405"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/settings/notification-language")
                .header("host", "localhost")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("language=ru"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "POST without Origin must be rejected by CSRF middleware"
    );
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
    assert!(
        body_str.starts_with("vpnctl admin: csrf"),
        "CSRF reject body must use unified prefix: {body_str}"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/settings/notification-language")
                .header("host", "127.0.0.1:3080")
                .header("origin", "http://evil.com")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("language=ru"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "Cross-origin POST must be rejected by CSRF middleware"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    assert!(
        audits.is_empty(),
        "CSRF rejection must write zero audit records"
    );
    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert_eq!(
        cfg.language, None,
        "CSRF rejection must not modify notification language in DB"
    );
}

#[tokio::test]
async fn settings_notification_language_valid_values_persist_state_and_audit() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);

    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/settings/notification-language")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("language=ru"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "Valid notification language update must redirect 303"
    );
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/admin/settings/notifications"),
        "Redirect location must be /admin/settings/notifications"
    );

    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert_eq!(
        cfg.language.as_deref(),
        Some("ru"),
        "Notification language in DB must be updated to 'ru'"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    let audit = audits
        .iter()
        .find(|a| a.action == "settings.notification.language")
        .expect("must write settings.notification.language audit entry");
    assert_eq!(audit.actor, "admin");
    assert_eq!(
        audit.payload,
        Some(serde_json::json!({ "language": "ru" })),
        "audit payload must record the updated language"
    );

    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/settings/notification-language")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("language=en"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert_eq!(
        cfg.language.as_deref(),
        Some("en"),
        "Notification language in DB must be updated to 'en'"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    let count = audits
        .iter()
        .filter(|a| a.action == "settings.notification.language")
        .count();
    assert_eq!(
        count, 2,
        "Second language update must write second audit row"
    );
}

#[tokio::test]
async fn settings_notification_language_invalid_values_return_400_and_leave_state_unchanged() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);

    let invalid_bodies = [
        "language=de",
        "language=fr",
        "language=",
        "other_field=ru",
        "language=RU",
        "language=%0Aru%0D",
        "language=+en",
        "",
        "language=ru&language=en",
        "language=ru&lang%75age=ru",
        "language=ru&unknown=en",
    ];

    for body in invalid_bodies {
        let resp = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/settings/notification-language")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from(body))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "Invalid body {body:?} must be rejected with 400 Bad Request"
        );
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
        assert!(
            body_str.contains("notification language must be 'ru' or 'en'"),
            "Error body for {body:?} must explain valid language options: {body_str}"
        );
    }

    let (status, message) = post_notification_form(
        &app,
        "/admin/settings/notification-language",
        "ru",
        "language=en&%6canguage=ru",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(message.contains("Выберите один язык уведомлений"));
    let cfg = inv.get_telegram_config().await.unwrap().unwrap();
    assert_eq!(
        cfg.language, None,
        "Invalid requests must not modify notification language"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    assert!(
        audits.is_empty(),
        "Rejected invalid requests must not write audit rows"
    );
}

#[tokio::test]
async fn settings_digest_now_method_and_csrf_gates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/settings/digest-now")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::METHOD_NOT_ALLOWED,
        "GET on POST-only digest-now endpoint must 405"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/settings/digest-now")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "POST without Origin must be rejected by CSRF middleware"
    );
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
    assert!(
        body_str.starts_with("vpnctl admin: csrf"),
        "CSRF reject body must use unified prefix: {body_str}"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/settings/digest-now")
                .header("host", "127.0.0.1:3080")
                .header("origin", "http://attacker.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "Cross-origin POST must be rejected by CSRF middleware"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    assert!(
        audits.is_empty(),
        "CSRF rejection must write zero audit records"
    );
}

#[tokio::test]
async fn settings_digest_now_disabled_returns_error_without_success_audit() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let response = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/settings/digest-now"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(inv.recent_audit(20).await.unwrap().is_empty());
}

#[tokio::test]
async fn settings_digest_now_splits_messages_and_reports_delivery_result() {
    const MODE: &str = "VPNCTL_DIGEST_DELIVERY_TEST_MODE";
    if std::env::var_os(MODE).is_none() {
        use std::os::unix::fs::PermissionsExt;

        let bin = TempDir::new().unwrap();
        let curl = bin.path().join("curl");
        std::fs::write(
            &curl,
            r#"#!/bin/bash
while IFS= read -r line; do
    if [[ "$line" == "data-raw = "* ]]; then
        printf '%s\n' "${line#data-raw = }" >> "$VPNCTL_DIGEST_TEST_CALLS"
    fi
done
count=$(/usr/bin/wc -l < "$VPNCTL_DIGEST_TEST_CALLS")
if [[ "$count" -eq 2 ]]; then
    case "$VPNCTL_DIGEST_DELIVERY_TEST_MODE" in
        transport) printf '%s\n' 'digest test transport failure' >&2; exit 7 ;;
        api) printf '%s\n%s' '{"ok":false,"error_code":429,"description":"digest test API failure"}' 429; exit 0 ;;
    esac
fi
printf '%s\n%s' '{"ok":true,"result":{"message_id":42}}' 200
"#,
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
        for mode in ["success", "transport", "api"] {
            crate::isolated::run(
                "settings_integrations::settings_digest_now_splits_messages_and_reports_delivery_result",
                std::process::Command::new(std::env::current_exe().unwrap())
                    .env(MODE, mode)
                    .env(
                        "VPNCTL_DIGEST_TEST_CALLS",
                        bin.path().join(format!("{mode}.jsonl")),
                    )
                    .env(
                        "PATH",
                        format!(
                            "{}:{}",
                            bin.path().display(),
                            std::env::var("PATH").unwrap_or_default()
                        ),
                    ),
            );
        }
        return;
    }
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.set_telegram_config(Some("1234567890:ABCDEFghijklmn"), Some("987654321"), None)
        .await
        .unwrap();
    for n in 0..50 {
        inv.insert_alert(
            &format!("server.singbox.down:{n:02}{}", "x".repeat(62)),
            None,
            "critical",
            "sing-box down",
            None,
        )
        .await
        .unwrap();
    }
    let app = router(s);

    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/settings/digest-now"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();

    let requests =
        std::fs::read_to_string(std::env::var_os("VPNCTL_DIGEST_TEST_CALLS").unwrap()).unwrap();
    assert!(
        requests.lines().count() > 1,
        "long digest must use multiple requests"
    );
    for line in requests.lines() {
        let body_json: String = serde_json::from_str(line).unwrap();
        let body: serde_json::Value = serde_json::from_str(&body_json).unwrap();
        let text = body["text"].as_str().unwrap();
        assert!(vpnctld::alert_text::to_plain(text).encode_utf16().count() <= 4096);
        assert_eq!(text.matches("<b>").count(), text.matches("</b>").count());
    }
    let mode = std::env::var(MODE).unwrap();
    if mode != "success" {
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(resp.headers().get("location").is_none());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let error = std::str::from_utf8(&bytes).unwrap();
        assert!(error.contains("digest delivery failed"));
        let category = if mode == "transport" {
            "could not connect"
        } else {
            "API code 429"
        };
        assert!(error.contains(category));
        assert!(!error.contains("digest test"));
        assert!(
            !inv.recent_audit(20)
                .await
                .unwrap()
                .iter()
                .any(|a| a.action == "settings.digest.send")
        );
        return;
    }
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "digest-now must return 303 See Other"
    );
    assert_eq!(
        resp.headers().get("location").and_then(|v| v.to_str().ok()),
        Some("/admin/settings/notifications#telegram-notifications"),
        "digest-now must redirect back to telegram notifications section anchor"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    let audit = audits
        .iter()
        .find(|a| a.action == "settings.digest.send")
        .expect("must write settings.digest.send audit entry");
    assert_eq!(audit.actor, "admin");

    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/settings/digest-now"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let audits = inv.recent_audit(20).await.unwrap();
    let count = audits
        .iter()
        .filter(|a| a.action == "settings.digest.send")
        .count();
    assert_eq!(
        count, 2,
        "Second digest-now trigger must write second audit row"
    );
}

#[tokio::test]
async fn backup_self_test_method_and_csrf_gates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/backup/self-test")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::METHOD_NOT_ALLOWED,
        "GET on POST-only backup/self-test endpoint must 405"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/self-test")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "POST without Origin must be rejected by CSRF middleware"
    );
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body_str = String::from_utf8(body_bytes.to_vec()).unwrap();
    assert!(
        body_str.starts_with("vpnctl admin: csrf"),
        "CSRF reject body must use unified prefix: {body_str}"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/backup/self-test")
                .header("host", "127.0.0.1:3080")
                .header("origin", "http://malicious-site.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "Cross-origin POST must be rejected by CSRF middleware"
    );

    let audits = inv.recent_audit(20).await.unwrap();
    assert!(
        audits.is_empty(),
        "CSRF rejection must write zero audit records"
    );
}

#[tokio::test]
async fn admin_public_url_post_sets_audits_once_and_validates() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let post = |body: &str| {
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/settings/public-url")
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(body.to_string()))
        .unwrap()
    };
    let audit_rows = || async {
        inv.recent_audit_paginated(50, 0, None, Some("settings.public_url.set"), None, None)
            .await
            .unwrap()
            .len()
    };

    let resp = app
        .clone()
        .oneshot(post("public_base_url=https%3A%2F%2Fvpn.example.com%2F"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()["location"],
        "/admin/settings/system#public-address"
    );
    assert_eq!(
        inv.get_public_base_url().await.unwrap().as_deref(),
        Some("https://vpn.example.com")
    );
    assert_eq!(audit_rows().await, 1);

    let resp = app
        .clone()
        .oneshot(post("public_base_url=https%3A%2F%2Fvpn.example.com"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        audit_rows().await,
        1,
        "unchanged value must not add an audit row"
    );

    let resp = app
        .clone()
        .oneshot(post("public_base_url=ftp%3A%2F%2Fexample.com"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).starts_with("vpnctl admin: "));

    let resp = app.clone().oneshot(post("public_base_url=")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(inv.get_public_base_url().await.unwrap(), None);
    assert_eq!(audit_rows().await, 2);
    let changes = inv.recent_audit(10).await.unwrap();
    assert_eq!(changes.len(), 2);
    for row in &changes {
        assert_eq!(row.actor, "admin");
        assert_eq!(row.action, "settings.public_url.set");
        assert_eq!(row.target.as_deref(), Some("display"));
    }
    assert_eq!(
        changes[1].payload,
        Some(serde_json::json!({"from": null, "to": "https://vpn.example.com"}))
    );
    assert_eq!(
        changes[0].payload,
        Some(serde_json::json!({"from": "https://vpn.example.com", "to": null}))
    );

    let html = fetch_html(app, "/admin/settings/system").await;
    assert!(html.contains("id=\"public-address\""));
    assert!(html.contains("action=\"/admin/settings/public-url\""));
}

#[tokio::test]
async fn admin_public_url_rejects_ambiguous_or_sensitive_input_without_clearing() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let path = "/admin/settings/public-url";
    let valid = "%70ublic_base_url=+HTTPS%3A%2F%2FVPN.example.org%3A8443%2Fbase%2F%2F+";
    let response = post_display_setting_form(&app, path, "en", valid).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let saved = "https://vpn.example.org:8443/base";
    assert_eq!(
        inv.get_public_base_url().await.unwrap().as_deref(),
        Some(saved)
    );
    for (lang, field_hint, url_hint, fallback) in [
        (
            "en",
            "Submit one public address field",
            "Enter an HTTP or HTTPS address",
            "New links will then use HTTP",
        ),
        (
            "ru",
            "Отправьте одно поле публичного адреса",
            "Укажите адрес",
            "Новые ссылки будут использовать HTTP",
        ),
    ] {
        for body in [
            "",
            "public_base_url",
            "other=private-sentinel",
            "public_base_url=&public_base_url=",
            "public_base_url=&%70ublic_base_url=",
            "public_base_%75rl=&public_base_url=",
            "public_base_url=&extra=private-sentinel",
            "public_base_url=&extra",
            "public_base_url=%FF",
            "public_base_url=%",
        ] {
            let response = post_display_setting_form(&app, path, lang, body).await;
            assert_display_setting_error(response, StatusCode::BAD_REQUEST, field_hint).await;
        }
        for address in [
            "http:unspecified",
            "https:///example.org",
            "https://@example.org",
            "https://private-sentinel%40example.org",
            "https://example.org%3Ftoken%3Dprivate-sentinel",
            "https://example.org%23private-sentinel",
            "https://exa%0Ample.org",
            "https://example.org/a%09private-sentinel",
        ] {
            let body = format!("public_base_url={address}");
            let response = post_display_setting_form(&app, path, lang, &body).await;
            assert_display_setting_error(response, StatusCode::BAD_REQUEST, url_hint).await;
        }
        assert_eq!(
            inv.get_public_base_url().await.unwrap().as_deref(),
            Some(saved)
        );
        assert_eq!(inv.recent_audit(10).await.unwrap().len(), 1);
        let html = fetch_html_with_cookie(
            app.clone(),
            "/admin/settings/system",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let address = html
            .split_once(r#"id="public-address""#)
            .unwrap()
            .1
            .split_once(r#"id="geoip""#)
            .unwrap()
            .0;
        assert!(address.contains(&format!(r#"value="{saved}""#)));
        assert!(address.contains(r#"aria-describedby="public-address-help public-address-clear""#));
        assert!(address.contains(fallback));
    }
}

#[tokio::test]
async fn admin_timezone_and_public_url_rollback_ignored_or_aborted_writes() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let mut db = settings_fixture_connection(&dir).await;
    let cases = [
        (
            "/admin/settings/public-url",
            "public_base_url=",
            "public_base_url=https://private-sentinel.example",
        ),
        ("/admin/settings/timezone", "tz=Europe%2FMoscow", "tz=UTC"),
    ];
    for event in ["UPDATE ON display_settings", "INSERT ON audit_log"] {
        for failure in ["IGNORE", "ABORT, 'private-sentinel'"] {
            let trigger = format!(
                "CREATE TRIGGER reject_display_write BEFORE {event} BEGIN SELECT RAISE({failure}); END"
            );
            sqlx::query(&trigger).execute(&mut db).await.unwrap();
            for (path, unchanged, change) in cases {
                let response = post_display_setting_form(&app, path, "en", unchanged).await;
                assert_eq!(response.status(), StatusCode::SEE_OTHER);
                for (lang, hint) in [
                    ("en", "Could not save the setting"),
                    ("ru", "Не удалось сохранить настройку"),
                ] {
                    let response = post_display_setting_form(&app, path, lang, change).await;
                    assert_display_setting_error(response, StatusCode::INTERNAL_SERVER_ERROR, hint)
                        .await;
                    assert_eq!(inv.get_public_base_url().await.unwrap(), None);
                    assert_eq!(inv.get_display_timezone().await.unwrap(), "Europe/Moscow");
                    assert!(inv.recent_audit(10).await.unwrap().is_empty());
                }
            }
            sqlx::query("DROP TRIGGER reject_display_write")
                .execute(&mut db)
                .await
                .unwrap();
        }
    }
    sqlx::query("DELETE FROM display_settings WHERE id = 1")
        .execute(&mut db)
        .await
        .unwrap();
    for (path, unchanged, change) in cases {
        for body in [unchanged, change] {
            let response = post_display_setting_form(&app, path, "en", body).await;
            assert_display_setting_error(
                response,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save the setting",
            )
            .await;
        }
    }
    assert!(inv.recent_audit(10).await.unwrap().is_empty());
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM display_settings")
        .fetch_one(&mut db)
        .await
        .unwrap();
    assert_eq!(rows, 0);

    sqlx::query("DROP TABLE display_settings")
        .execute(&mut db)
        .await
        .unwrap();
    for (tab, path, en, ru) in [
        (
            "appearance",
            "/admin/settings/timezone",
            "Could not read the timezone",
            "Не удалось прочитать часовой пояс",
        ),
        (
            "system",
            "/admin/settings/public-url",
            "Could not read the public address",
            "Не удалось прочитать публичный адрес",
        ),
    ] {
        for (lang, hint) in [("en", en), ("ru", ru)] {
            let html = fetch_html_with_cookie(
                app.clone(),
                &format!("/admin/settings/{tab}"),
                &format!("vpnctl_lang={lang}"),
            )
            .await;
            assert!(html.contains(hint));
            assert!(!html.contains(&format!(r#"action="{path}""#)));
            assert!(!html.contains("display_settings") && !html.contains("no such table"));
        }
    }
}

#[tokio::test]
async fn public_credential_endpoints_are_not_cacheable() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;
    let token = s
        .inv
        .get_user(&UserId("u0".into()))
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    let app = router(s);
    for (uri, cache_control) in [
        (format!("/sub/{token}"), "private, no-store"),
        (format!("/api/v1/sub/{token}"), "private, no-store"),
        ("/sub/unknown-token".to_string(), "no-store"),
        (
            "/api/v1/app/config/a92b915032b48a2ed45ef72f4171e5f4".to_string(),
            "no-store",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("user-agent", "Mozilla/5.0 cache-test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some(cache_control),
            "{uri} must send Cache-Control: {cache_control} (status {})",
            resp.status()
        );
    }
}

#[tokio::test]
async fn admin_public_url_post_rejects_cross_origin_without_mutation() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let resp = router(s)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/settings/public-url")
                .header("host", "127.0.0.1:18402")
                .header("origin", "http://evil.example")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("public_base_url=https%3A%2F%2Fevil.example"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(inv.get_public_base_url().await.unwrap(), None);
    assert!(
        inv.recent_audit_paginated(50, 0, None, Some("settings.public_url.set"), None, None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn admin_error_bodies_carry_the_prefix_exactly_once() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let resp = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/billing")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("due_date="))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string();
    assert!(body.starts_with("vpnctl admin: "), "{body}");
    assert!(!body.contains("vpnctl admin: vpnctl admin:"), "{body}");
}
