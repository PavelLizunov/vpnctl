use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctld::router;

use crate::common::{add_same_origin, fetch_html, fetch_html_with_cookie, seed, state};

const STATUS: &str = "/admin/servers/s0/status";
const POST: &str = "/admin/servers/s0/vpn-check";

async fn save(app: &Router, path: &str, body: &str) -> StatusCode {
    let request = add_same_origin(
        Request::post(path).header("content-type", "application/x-www-form-urlencoded"),
    )
    .body(Body::from(body.to_owned()))
    .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

async fn revision(app: &Router) -> String {
    let page = fetch_html(app.clone(), STATUS).await;
    let form = page.split_once(&format!("action=\"{POST}\"")).unwrap().1;
    let value = |name: &str| {
        form.split_once(&format!("name=\"{name}\" value=\""))
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
    };
    format!(
        "endpoint={}&previous={}",
        value("endpoint"),
        value("previous")
    )
}

#[tokio::test]
async fn manual_vpn_results_are_separate_from_port_checks_and_client_configuration() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;
    let inv = s.inv.clone();
    let server = vpnctl_core::ServerId("s0".into());
    let before = inv.deploy_input_revision(&server).await.unwrap();
    let app = router(s);
    for (result, label) in [
        ("partial", "VPN partially available"),
        ("relay", "VPN via relay only"),
        ("failed", "VPN connection failed"),
        ("stopped", "Stopped by provider"),
        ("direct", "Direct VPN works"),
        ("ipv6", "Direct IPv6 works · direct IPv4 failed"),
    ] {
        let body = format!(
            "{}&status={result}&note=one+%3Ctest%3E",
            revision(&app).await
        );
        assert_eq!(save(&app, POST, &body).await, StatusCode::SEE_OTHER);
        let html = fetch_html(app.clone(), STATUS).await;
        assert!(html.contains(&format!("<b>{label}</b>")));
    }
    for path in ["/admin/", "/admin/servers", STATUS] {
        let html = fetch_html_with_cookie(app.clone(), path, "vpnctl_lang=ru").await;
        assert!(html.contains("Напрямую только по IPv6"));
        assert!(html.contains("one &lt;test&gt;") && !html.contains("one <test>"));
        assert!(html.contains("data-path-transport=\"tcp\""));
    }
    let clear = format!("{}&status=clear", revision(&app).await);
    assert_eq!(save(&app, POST, &clear).await, StatusCode::SEE_OTHER);
    assert!(
        !fetch_html(app.clone(), STATUS)
            .await
            .contains("data-vpn-check=")
    );
    assert_eq!(inv.deploy_input_revision(&server).await.unwrap(), before);
    assert_eq!(
        inv.recent_audit(40)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.action == "server.vpn_check")
            .count(),
        7
    );
}

#[tokio::test]
async fn invalid_duplicate_and_racing_observations_cannot_overwrite_a_newer_result() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let app = router(s);
    let first = revision(&app).await;
    let good = format!("{first}&status=direct");
    assert_eq!(
        save(&app, "/admin/servers/missing/vpn-check", &good).await,
        StatusCode::NOT_FOUND
    );
    for body in [
        format!("{first}&status=ban"),
        format!("{good}&%73tatus=partial"),
        format!("{good}&note=first%0Asecond"),
        format!("{good}&note={}", "y".repeat(121)),
    ] {
        assert_eq!(save(&app, POST, &body).await, StatusCode::BAD_REQUEST);
    }
    let (a, b) = tokio::join!(save(&app, POST, &good), save(&app, POST, &good));
    assert!([a, b].contains(&StatusCode::SEE_OTHER) && [a, b].contains(&StatusCode::CONFLICT));
    let old = revision(&app).await;
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db")),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE audit_log SET ts='2020-01-01T00:00:00Z' WHERE action='server.vpn_check'")
        .execute(&pool)
        .await
        .unwrap();
    let stale = fetch_html(app.clone(), STATUS).await;
    assert!(stale.contains("Check again") && stale.contains("data-stale=\"true\""));
    sqlx::query("UPDATE servers SET address='192.0.2.75' WHERE id='s0'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !fetch_html(app.clone(), STATUS)
            .await
            .contains("data-vpn-check=")
    );
    assert_eq!(
        save(&app, POST, &format!("{old}&status=partial")).await,
        StatusCode::CONFLICT
    );
}
