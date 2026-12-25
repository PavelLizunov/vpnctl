use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::UserId;
use vpnctld::router;

use super::common::*;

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
