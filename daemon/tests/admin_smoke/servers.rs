use axum::body::Body;
use axum::http::{Request, StatusCode};

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, Server, ServerId, UserId};
use vpnctld::router;

use super::common::*;

#[tokio::test]
async fn admin_server_delete_refuses_while_deploy_in_flight() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.add_server(&vpnctl_core::Server {
        id: ServerId("del-409-srv".into()),
        address: "203.0.113.77".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![vpnctl_core::KernelId("sing-box".into())],
        enabled_protocols: Vec::new(),
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    let app = router(s);

    let _held =
        vpnctld::wizard_bootstrap::DeployGuard::try_acquire("del-409-srv").expect("hold permit");
    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/del-409-srv/delete")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("confirm=del-409-srv"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CONFLICT,
        "delete during an in-flight deploy must 409"
    );
    assert!(
        inv.get_server(&ServerId("del-409-srv".into()))
            .await
            .unwrap()
            .is_some(),
        "server must survive the refused delete"
    );

    drop(_held);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/del-409-srv/delete")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("confirm=del-409-srv"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        inv.get_server(&ServerId("del-409-srv".into()))
            .await
            .unwrap()
            .is_none(),
        "delete must proceed once the deploy permit is free"
    );
}

#[tokio::test]
async fn admin_server_delete_rejects_confirm_mismatch() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 2, &[(0, 0), (1, 0)]).await;
    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/delete")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("confirm=wrong"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        s.inv
            .get_server(&ServerId("s0".into()))
            .await
            .unwrap()
            .is_some(),
        "server must survive a mismatched confirm"
    );
    assert_eq!(
        s.inv
            .users_for_server(&ServerId("s0".into()))
            .await
            .unwrap()
            .len(),
        2,
        "grants must survive a mismatched confirm"
    );
}

#[tokio::test]
async fn admin_server_delete_cascades_grants_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 2, &[]).await;
    // Deploy locks are process-wide, so this deletion needs its own server ID.
    let mut target = s
        .inv
        .get_server(&ServerId("s0".into()))
        .await
        .unwrap()
        .unwrap();
    target.id = ServerId("delete-cascade-target".into());
    target.address = "192.0.2.91".into();
    s.inv.add_server(&target).await.unwrap();
    for user in ["u0", "u1"] {
        s.inv.grant(&UserId(user.into()), &target.id).await.unwrap();
    }
    s.inv
        .set_server_traffic_limit(
            &target.id,
            Some(&vpnctl_inventory::ServerTrafficLimit {
                limit_bytes: 1_000_000,
                direction: "both".into(),
                reset_day: 1,
                warning_pct: 80,
            }),
            "spec",
        )
        .await
        .unwrap();
    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/delete-cascade-target/delete")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("confirm=delete-cascade-target"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    assert!(
        s.inv
            .get_server(&ServerId("delete-cascade-target".into()))
            .await
            .unwrap()
            .is_none(),
        "deleted server must be absent from inventory"
    );
    assert_eq!(
        s.inv
            .users_for_server(&ServerId("delete-cascade-target".into()))
            .await
            .unwrap()
            .len(),
        0,
        "grants for the deleted server must cascade away"
    );
    assert!(
        s.inv
            .get_server(&ServerId("s0".into()))
            .await
            .unwrap()
            .is_some(),
        "cascade must be scoped — sibling server must survive"
    );
    assert!(
        s.inv
            .get_user(&UserId("u0".into()))
            .await
            .unwrap()
            .is_some(),
        "user must survive — only its grant to the target is removed"
    );
    assert!(
        s.inv
            .get_server_traffic_limit(&target.id)
            .await
            .unwrap()
            .is_none(),
        "hoster quota must cascade with its server"
    );
    let audit = s.inv.recent_audit(20).await.unwrap();
    let row = audit
        .iter()
        .find(|e| {
            e.action == "server.remove" && e.target.as_deref() == Some("delete-cascade-target")
        })
        .expect("server.remove audit row must land");
    let payload = row
        .payload
        .as_ref()
        .expect("server.remove must carry a payload");
    assert_eq!(
        payload.get("grants_removed").and_then(|v| v.as_u64()),
        Some(2),
        "audit payload must record the 2 grants removed"
    );
}
