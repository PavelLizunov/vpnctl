use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::*;

fn test_server(id: &str, address: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: address.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn response_body_string(resp: Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn sse_ticket_issue_is_csrf_checked_and_single_use() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let cross = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/sse-ticket")
                .header("host", SAME_ORIGIN_HOST)
                .header("origin", "http://attacker.example")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("path=/admin/servers/deploy-all/sse"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        cross.status(),
        StatusCode::FORBIDDEN,
        "a foreign Origin must not obtain a start ticket"
    );

    let other_path = body_of(
        app.clone(),
        "POST",
        "/admin/sse-ticket",
        Some("application/x-www-form-urlencoded"),
        Some("path=/admin/users"),
    )
    .await;
    assert!(
        other_path.contains("not a ticketed admin action"),
        "only operation SSE paths get tickets: {other_path}"
    );

    let uri = ticketed_sse_uri(&app, "/admin/servers/deploy-all/sse").await;
    let first = app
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
    assert_eq!(first.status(), StatusCode::OK);
    let replay = app
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        replay.status(),
        StatusCode::FORBIDDEN,
        "a ticket must start one operation only"
    );
}

#[tokio::test]
async fn user_deploy_pending_sse_terminal_error_when_pending_server_fails() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;

    let user_id = UserId("da-user-pend-err".into());
    let srv_id = ServerId("da-srv-pend-err".into());

    s.inv
        .add_server(&test_server(&srv_id.0, "198.51.100.20"))
        .await
        .unwrap();
    s.inv
        .add_user(&User {
            id: user_id.clone(),
            uuid: "00000000-0000-0000-0000-000000000002".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();

    s.inv.grant(&user_id, &srv_id).await.unwrap();
    s.inv
        .audit("admin", "user.grant", Some(&user_id.0), None)
        .await
        .unwrap();

    let pending = s
        .inv
        .servers_pending_deploy_for_user(&user_id, std::slice::from_ref(&srv_id))
        .await
        .unwrap();
    assert_eq!(pending, vec![srv_id.clone()]);

    let app = router(s);
    let sse_uri = ticketed_sse_uri(&app, "/admin/users/da-user-pend-err/deploy-pending/sse").await;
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
    let body = response_body_string(resp).await;

    assert!(
        body.contains("── deploying da-srv-pend-err ──"),
        "must scope deploy to the pending server: {body}"
    );
    assert!(
        body.contains("event: error"),
        "missing deploy key must cause terminal error event: {body}"
    );
    assert!(
        body.contains("failed: da-srv-pend-err"),
        "terminal error message must report failure: {body}"
    );
}

#[tokio::test]
async fn server_deploy_sse_refuses_cross_origin() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&test_server("da-srv-csrf", "198.51.100.23"))
        .await
        .unwrap();

    let app = router(s);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/da-srv-csrf/deploy/sse")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}
