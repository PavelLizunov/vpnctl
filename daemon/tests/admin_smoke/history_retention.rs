use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sqlx::Connection;
use std::time::Duration;
use tower::ServiceExt;

use super::common::{add_same_origin, seed, state};

#[tokio::test]
async fn only_explicit_confirmation_enables_scheduled_history_cleanup() {
    const CHILD: &str = "VPNCTL_HISTORY_RETENTION_SMOKE_CHILD";
    const USER: &str = "fixture";
    const PASSWORD: &str = "fixture-check";
    const CHECK: &str = "/admin/backup/self-test";
    let dir = tempfile::tempdir().unwrap();
    if std::env::var_os(CHILD).is_none() {
        crate::isolated::run(
            "history_retention::only_explicit_confirmation_enables_scheduled_history_cleanup",
            crate::isolated::admin(CHILD, USER, PASSWORD)
                .env("VPNCTLD_BACKUP_DIR", dir.path().join("backups"))
                .env("VPNCTLD_DEPLOY_KEY", dir.path().join("unused-fixture")),
        );
        return;
    }
    let state = state(&dir).await;
    let inv = &state.inv;
    let app = vpnctld::router(state.clone());
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));
    let post = |data: &str| {
        app.clone().oneshot(
            add_same_origin(Request::post(CHECK))
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(data.to_owned()))
                .unwrap(),
        )
    };
    let settings = || {
        app.clone().oneshot(
            Request::get("/admin/settings/backups")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, &auth)
                .header(header::COOKIE, "vpnctl_lang=ru")
                .body(Body::empty())
                .unwrap(),
        )
    };
    let html = |response: axum::response::Response| async move {
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    };
    let initial = html(settings().await.unwrap()).await;
    assert!(initial.contains("Автоматическая очистка выключена"));
    assert!(!initial.contains("name=\"history_enable\""));
    let unauthorized = app
        .clone()
        .oneshot(
            add_same_origin(Request::post(CHECK))
                .body(Body::from("history_enable=1&restore_confirmed=yes"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    for bad in [
        "history_enable=1",
        "history_enable=1&restore_confirmed=no",
        "history_enable=1&restore_confirmed=yes&history_disable=1",
        "history_enable=1&history_enable=2&restore_confirmed=yes",
        "history_disable=1&extra=yes",
        "history_disable=1&history_disable=1",
        "history_enable=1&restore_confirmed=yes&restore_confirmed=yes",
        "history_disable=1&restore_confirmed=yes",
    ] {
        assert_eq!(post(bad).await.unwrap().status(), StatusCode::BAD_REQUEST);
    }
    let backups = vpnctl_inventory::backup_dir_from_env();
    let warning = vpnctl_inventory::snapshot_now(inv, &backups).await.unwrap();
    let checked = html(post("").await.unwrap()).await;
    assert!(!checked.contains("name=\"history_enable\""));
    assert!(
        inv.history_retention()
            .await
            .unwrap()
            .confirmation
            .is_none()
    );
    std::fs::remove_file(warning).unwrap();
    seed(inv, 1, 1, &[(0, 0)]).await;
    let mut db = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_log(ts,actor,action) VALUES ('2020-01-01T00:00:00Z','test','old')",
    )
    .execute(&mut db)
    .await
    .unwrap();
    let manual = vpnctl_inventory::snapshot_now(inv, &backups).await.unwrap();
    let checked = html(post("").await.unwrap()).await;
    let policy = inv.history_retention().await.unwrap();
    assert!(!policy.enabled);
    let check = policy.confirmation.unwrap();
    assert!(checked.contains(&format!("name=\"history_enable\" value=\"{check}\"")));
    assert!(checked.contains("name=\"restore_confirmed\" value=\"yes\" required"));
    let enable = format!("history_enable={check}&restore_confirmed=yes");
    let foreign = app
        .clone()
        .oneshot(
            Request::post(CHECK)
                .header(header::AUTHORIZATION, &auth)
                .header(header::HOST, "localhost")
                .header(header::ORIGIN, "https://other.invalid")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(enable.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    assert_eq!(inv.history_retention().await.unwrap(), policy);
    assert_eq!(
        post("history_enable=999999&restore_confirmed=yes")
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );

    sqlx::query(
        "CREATE TRIGGER ignore_consent BEFORE INSERT ON audit_log
                 WHEN NEW.action = 'backup.history_retention.set' BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&mut db)
    .await
    .unwrap();
    let refused = post(&enable).await.unwrap();
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let message = axum::body::to_bytes(refused.into_body(), 64 * 1024)
        .await
        .unwrap();
    let message = String::from_utf8_lossy(&message);
    assert!(!message.contains("write skipped"));
    assert!(!message.contains(&dir.path().display().to_string()));
    assert_eq!(inv.history_retention().await.unwrap(), policy);
    sqlx::query("DROP TRIGGER ignore_consent")
        .execute(&mut db)
        .await
        .unwrap();
    let enabled = post(&enable).await.unwrap();
    assert_eq!(enabled.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        enabled.headers()[header::LOCATION],
        "/admin/settings/backups#history-retention"
    );
    let current = inv.history_retention().await.unwrap();
    assert!(current.enabled);
    assert_eq!(post(&enable).await.unwrap().status(), StatusCode::CONFLICT);
    let page = html(settings().await.unwrap()).await;
    assert!(page.contains("Автоматическая очистка включена"));
    assert!(page.contains(&format!(
        r#"name="history_disable" value="{}""#,
        current.revision
    )));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE action='old'")
            .fetch_one(&mut db)
            .await
            .unwrap(),
        1
    );

    // Only the next new, verified, pinned backup may trigger a batch.
    std::fs::remove_file(manual).unwrap();
    let scheduler = vpnctld::spawn_backup_scheduler_with_for_test(
        inv.clone(),
        backups.clone(),
        Duration::from_millis(1),
        Duration::from_secs(3600),
    );
    let purged = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log WHERE action='old'")
                .fetch_one(&mut db)
                .await
                .unwrap()
                == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    scheduler.abort();
    purged.unwrap();
    assert!(backups.join("last-verified.db").is_file());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log WHERE action='backup.history_retention.purge'"
        )
        .fetch_one(&mut db)
        .await
        .unwrap(),
        1
    );

    std::fs::remove_file(backups.join("last-verified.db")).unwrap();
    let disable = format!("history_disable={}", current.revision);
    assert_eq!(
        post(&disable).await.unwrap().status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(post(&disable).await.unwrap().status(), StatusCode::CONFLICT);
    assert_eq!(post(&enable).await.unwrap().status(), StatusCode::CONFLICT);
    assert!(!inv.history_retention().await.unwrap().enabled);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_log WHERE action='backup.history_retention.set'"
        )
        .fetch_one(&mut db)
        .await
        .unwrap(),
        2
    );
}

#[tokio::test]
async fn configuration_only_blocks_plaintext_backups() {
    const CHILD: &str = "VPNCTLD_TEST_CONFIGURATION_ONLY_CHILD";
    const USER: &str = "operator";
    const PASSWORD: &str = "test-only-password";
    let tmp = tempfile::tempdir().unwrap();
    if std::env::var_os(CHILD).is_none() {
        crate::isolated::run(
            "history_retention::configuration_only_blocks_plaintext_backups",
            crate::isolated::admin(CHILD, USER, PASSWORD)
                .env("VPNCTLD_BACKUP_MODE", "configuration-only")
                .env("VPNCTLD_BACKUP_DIR", tmp.path().join("backups"))
                .env("VPNCTLD_DEPLOY_KEY", tmp.path().join("deploy-key")),
        );
        return;
    }

    let dir = vpnctl_inventory::backup_dir_from_env();
    std::fs::create_dir(&dir).unwrap();
    let assert_empty = || assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
    assert_empty();
    let probe = dir.join("write-probe");
    std::fs::write(&probe, b"writable").unwrap();
    std::fs::remove_file(probe).unwrap();

    let state = state(&tmp).await;
    let app = vpnctld::router(state.clone());
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));
    let settings = async |lang: &str| {
        let request = Request::get("/admin/settings/backups")
            .header(header::HOST, "localhost")
            .header(header::AUTHORIZATION, &auth)
            .header(header::COOKIE, format!("vpnctl_lang={lang}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{lang}");
        let bytes = axum::body::to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        let html = std::str::from_utf8(&bytes).unwrap();
        assert!(html.contains(r#"id="configuration-only""#), "{lang}");
        assert!(
            !html.contains(r#"action="/admin/backup/snapshot""#),
            "{lang}"
        );
        assert!(!html.contains(r#"name="history_enable""#), "{lang}");
        html.to_owned()
    };
    for lang in ["ru", "en"] {
        assert!(
            !settings(lang)
                .await
                .contains(r#"action="/admin/backup/self-test""#)
        );
        assert_empty();
    }
    for path in ["/admin/backup/snapshot", "/admin/backup/self-test"] {
        for body in ["", "history_enable=1&restore_confirmed=yes"] {
            let request = add_same_origin(Request::post(path))
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT, "{path} {body}");
            assert_empty();
        }
    }
    // A valid confirmation issued before the mode switch must not enable deletion.
    let inv = &state.inv;
    seed(inv, 1, 1, &[(0, 0)]).await;
    let snapshot = vpnctl_inventory::snapshot_now(inv, &dir).await.unwrap();
    let name = snapshot.file_name().unwrap().to_str().unwrap();
    inv.audit(
        "admin",
        "backup.self_test",
        Some(name),
        Some(
            &serde_json::json!({"overall":"ok","snapshot_age_seconds":0,"snapshot_path":snapshot}),
        ),
    )
    .await
    .unwrap();
    let before = inv.history_retention().await.unwrap();
    let id = before.confirmation.unwrap();
    for lang in ["ru", "en"] {
        let html = settings(lang).await;
        assert!(html.contains(&format!("/admin/backup/download/{name}")));
        assert!(!html.contains(r#"action="/admin/backup/self-test""#));
    }
    let change = |body: String| {
        app.clone().oneshot(
            add_same_origin(Request::post("/admin/backup/self-test"))
                .header(header::AUTHORIZATION, &auth)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
    };
    let enable = change(format!("history_enable={id}&restore_confirmed=yes"))
        .await
        .unwrap();
    assert_eq!(enable.status(), StatusCode::CONFLICT);
    assert_eq!(inv.history_retention().await.unwrap(), before);
    assert!(inv.enable_history_retention(id, &dir).await.unwrap());
    let rev = inv.history_retention().await.unwrap().revision;
    assert!(settings("ru").await.contains(r#"name="history_disable""#));
    let disable = change(format!("history_disable={rev}")).await.unwrap();
    assert_eq!(disable.status(), StatusCode::SEE_OTHER);
    assert!(!inv.history_retention().await.unwrap().enabled);
    let download = app
        .oneshot(
            Request::get(format!("/admin/backup/download/{name}"))
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(download.status(), StatusCode::OK);
    let body = axum::body::to_bytes(download.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(&body[..], std::fs::read(snapshot).unwrap());
    let events = inv
        .recent_audit_paginated(1, 0, None, Some("backup.download"), None, None)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
}
