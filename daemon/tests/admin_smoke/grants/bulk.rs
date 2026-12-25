use axum::body::Body;
use axum::http::{Request, StatusCode};

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::{seed_verified, state};

#[tokio::test]
async fn server_revoke_all_users_requires_confirm_match() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&Server {
            id: ServerId("srv".into()),
            address: "203.0.113.21".into(),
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
    st.inv
        .add_user(&User {
            id: UserId("u".into()),
            uuid: "00000000-0000-0000-0000-000000000088".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
    st.inv
        .grant(&UserId("u".into()), &ServerId("srv".into()))
        .await
        .unwrap();
    let app = router(st.clone());

    for invalid in ["confirm=", "confirm=WRONG"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/srv/grants/_revoke-all")
                    .header("Origin", "http://127.0.0.1")
                    .header("Host", "127.0.0.1")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(invalid))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
    let still_granted = st
        .inv
        .users_for_server(&ServerId("srv".into()))
        .await
        .unwrap();
    assert_eq!(still_granted.len(), 1, "wrong-confirm must NOT revoke");

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/srv/grants/_revoke-all")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("confirm=srv"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let after = st
        .inv
        .users_for_server(&ServerId("srv".into()))
        .await
        .unwrap();
    assert!(
        after.is_empty(),
        "correct confirm must revoke; got {after:?}"
    );
    let audit = st.inv.recent_audit(20).await.unwrap();
    let row = audit
        .iter()
        .find(|e| e.action == "server.grants.bulk_revoke")
        .expect("bulk_revoke audit row required");
    assert_eq!(row.payload.as_ref().unwrap()["revoked"].as_u64(), Some(1));
}

fn inject_grant_failure(dir: &TempDir, sql: &str) {
    let status = std::process::Command::new("python3")
        .args(["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit(); c.close()"])
        .arg(dir.path().join("inv.db"))
        .arg(sql)
        .status()
        .unwrap();
    assert!(status.success(), "temporary grant fault injection failed");
}

#[tokio::test]
async fn revoke_handlers_preserve_grants_when_audit_fails() {
    for (path, body, expected_status) in [
        (
            "/admin/users/u0/grants/s0/revoke",
            "",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            "/admin/servers/s0/grants/u0/revoke",
            "",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            "/admin/servers/s0/grants/_revoke-all",
            "confirm=s0",
            StatusCode::OK,
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let st = state(&dir).await;
        seed_verified(&st.inv, 1, 1, &[(0, 0)]).await;
        inject_grant_failure(
            &dir,
            "CREATE TRIGGER fail_revoke_audit BEFORE INSERT ON audit_log
             WHEN NEW.action = 'user.revoke'
             BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;",
        );
        let resp = router(st.clone())
            .oneshot(
                crate::common::add_same_origin(Request::builder().method("POST").uri(path))
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected_status, "{path}");
        assert_eq!(st.inv.count_grants().await.unwrap(), 1, "{path}");
        assert!(
            st.inv
                .recent_audit(10)
                .await
                .unwrap()
                .iter()
                .all(|row| row.action == "server.ssh_access.changed"),
            "{path}: only fixture SSH observations may be present, no mutation audit"
        );
    }
}
