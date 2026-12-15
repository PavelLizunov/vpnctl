use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::{mark_ssh_available, seed_verified, state};

#[tokio::test]
async fn user_create_with_grant_all_grants_every_registered_server() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    for sid_s in ["alpha", "bravo"] {
        st.inv
            .add_server(&Server {
                id: ServerId(sid_s.into()),
                address: format!("203.0.113.{}", if sid_s == "alpha" { 1 } else { 2 }),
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
        mark_ssh_available(&st.inv, &ServerId(sid_s.into())).await;
    }
    let app = router(st.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("id=newbie&grant_all=1"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let granted_servers = st
        .inv
        .servers_for_user(&vpnctl_core::UserId("newbie".into()))
        .await
        .unwrap();
    let mut granted_ids: Vec<String> = granted_servers.iter().map(|s| s.id.0.clone()).collect();
    granted_ids.sort();
    assert_eq!(
        granted_ids,
        vec!["alpha".to_string(), "bravo".to_string()],
        "grant_all=1 must grant access on EVERY registered server"
    );
}

#[tokio::test]
async fn user_create_without_grant_all_grants_zero_servers() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&Server {
            id: ServerId("solo".into()),
            address: "203.0.113.5".into(),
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
    let app = router(st.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("id=optout"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let granted = st
        .inv
        .servers_for_user(&vpnctl_core::UserId("optout".into()))
        .await
        .unwrap();
    assert!(
        granted.is_empty(),
        "user created without grant_all checkbox must have zero grants; got: {granted:?}"
    );
}

#[tokio::test]
async fn user_create_with_grant_all_renders_checked_checkbox_in_form() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/users")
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
        html.contains(r#"name="grant_all""#),
        "user form must include grant_all checkbox"
    );
    assert!(
        html.contains(r#"checked="checked""#) || html.contains("checked=\"checked\""),
        "checkbox must default to CHECKED — found no checked attribute in the form"
    );
}

#[tokio::test]
async fn server_grant_all_users_grants_every_ungranted() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&Server {
            id: ServerId("srv".into()),
            address: "203.0.113.20".into(),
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
    mark_ssh_available(&st.inv, &ServerId("srv".into())).await;
    for (idx, id) in ["alice", "bob", "carol"].iter().enumerate() {
        st.inv
            .add_user(&User {
                id: UserId((*id).into()),
                uuid: format!("00000000-0000-0000-0000-{:012}", 90 + idx),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
    }
    let app = router(st.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/srv/grants/_grant-all")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let granted = st
        .inv
        .users_for_server(&ServerId("srv".into()))
        .await
        .unwrap();
    let mut ids: Vec<String> = granted.iter().map(|u| u.id.0.clone()).collect();
    ids.sort();
    assert_eq!(ids, vec!["alice", "bob", "carol"]);
    let audit = st.inv.recent_audit(20).await.unwrap();
    let row = audit
        .iter()
        .find(|e| e.action == "server.grants.bulk_grant")
        .expect("bulk_grant audit row required");
    let payload = row.payload.as_ref().unwrap();
    assert_eq!(payload["granted"].as_u64(), Some(3));
    assert_eq!(payload["already_granted"].as_u64(), Some(0));
    assert_eq!(payload["failed"].as_u64(), Some(0));
    assert_eq!(payload["skipped_disabled"].as_u64(), Some(0));
}

#[tokio::test]
async fn server_grant_all_skips_disabled_users() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&Server {
            id: ServerId("srv".into()),
            address: "203.0.113.30".into(),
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
    mark_ssh_available(&st.inv, &ServerId("srv".into())).await;
    st.inv
        .add_user(&User {
            id: UserId("alive".into()),
            uuid: "00000000-0000-0000-0000-000000000201".into(),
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
        .add_user(&User {
            id: UserId("paused".into()),
            uuid: "00000000-0000-0000-0000-000000000202".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: true,
        })
        .await
        .unwrap();
    let app = router(st.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/srv/grants/_grant-all")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let granted = st
        .inv
        .users_for_server(&ServerId("srv".into()))
        .await
        .unwrap();
    let ids: Vec<String> = granted.iter().map(|u| u.id.0.clone()).collect();
    assert_eq!(ids, vec!["alive"], "paused user must NOT be granted");
    let audit = st.inv.recent_audit(20).await.unwrap();
    let row = audit
        .iter()
        .find(|e| e.action == "server.grants.bulk_grant")
        .expect("audit row required");
    let payload = row.payload.as_ref().unwrap();
    assert_eq!(payload["granted"].as_u64(), Some(1));
    assert_eq!(payload["skipped_disabled"].as_u64(), Some(1));
}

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

#[tokio::test]
async fn server_detail_revoke_all_renders_a_required_confirmation_input() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let sid = ServerId("srv.example".into());
    st.inv
        .add_server(&Server {
            id: sid.clone(),
            address: "203.0.113.22".into(),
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
            uuid: "00000000-0000-0000-0000-000000000099".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
    st.inv.grant(&UserId("u".into()), &sid).await.unwrap();
    let app = router(st);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/srv.example/grants")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    let (_, form) = html
        .split_once(r#"<form method="post" action="/admin/servers/srv.example/grants/_revoke-all""#)
        .expect("revoke-all form must render with a granted user");
    let (form, _) = form.split_once("</form>").unwrap();
    assert!(form.contains(
        r#"<label for="bulk-revoke-confirm">Type the server ID <code>srv.example</code>"#
    ));
    assert!(
        form.contains(r#"<input id="bulk-revoke-confirm" type="text" name="confirm" required"#),
        "revoke-all must submit the typed server ID through a native form input"
    );
    let (_, pattern) = form.split_once(r#"pattern=""#).unwrap();
    let (pattern, _) = pattern.split_once('"').unwrap();
    assert_eq!(
        pattern, r"srv\.example",
        "the dot in the ID must be literal"
    );
}

#[tokio::test]
async fn revoke_all_also_removes_disabled_users_grants() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&Server {
            id: ServerId("srv".into()),
            address: "203.0.113.22".into(),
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
    for (id, uuid, disabled) in [
        ("alice", "00000000-0000-0000-0000-0000000000a1", false),
        ("bob", "00000000-0000-0000-0000-0000000000b1", true),
    ] {
        st.inv
            .add_user(&User {
                id: UserId(id.into()),
                uuid: uuid.into(),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled,
            })
            .await
            .unwrap();
        st.inv
            .grant(&UserId(id.into()), &ServerId("srv".into()))
            .await
            .unwrap();
    }

    let resp = router(st.clone())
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
    let left = st
        .inv
        .grant_dates_for_server(&ServerId("srv".into()))
        .await
        .unwrap();
    assert!(
        left.is_empty(),
        "a disabled user's grant must not survive revoke-all: {left:?}"
    );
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

#[tokio::test]
async fn grant_all_result_reports_uuid_conflict_and_success_counts() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    seed_verified(&st.inv, 1, 3, &[(0, 0)]).await;
    // u0's imported UUID reserves u1's global UUID on this server.
    st.inv
        .set_grant_client_uuid(
            &UserId("u0".into()),
            &ServerId("s0".into()),
            "00000000-0000-0000-0000-000000000001",
        )
        .await
        .unwrap();
    let resp = router(st.clone())
        .oneshot(
            crate::common::add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/grants/_grant-all"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains("Granted: 1; already granted: 1; disabled users skipped: 0; failed: 1."));
    assert!(html.contains("<b>u1</b>: "));
    assert!(html.contains("already used by user u0"));
    assert!(html.contains("Back to server access"));
    assert!(html.contains(
        "These counts describe saved access changes. Check deployment status on the server page."
    ));
    let ids: Vec<_> = st
        .inv
        .grant_dates_for_server(&ServerId("s0".into()))
        .await
        .unwrap()
        .into_iter()
        .map(|(uid, _)| uid.0)
        .collect();
    assert_eq!(ids, ["u0", "u2"]);
}

#[tokio::test]
async fn revoke_all_result_reports_partial_failure_and_escapes_reason() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    seed_verified(&st.inv, 1, 2, &[(0, 0), (1, 0)]).await;
    inject_grant_failure(
        &dir,
        "CREATE TRIGGER fail_one_revoke BEFORE DELETE ON grants
         WHEN OLD.user_id = 'u1'
         BEGIN SELECT RAISE(ABORT, 'blocked <user>'); END;",
    );
    let resp = router(st.clone())
        .oneshot(
            crate::common::add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/grants/_revoke-all"),
            )
            .body(Body::from("confirm=s0"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains("Revoked: 1; failed: 1."));
    assert!(html.contains("<b>u1</b>: "));
    assert!(html.contains("blocked &lt;user&gt;"));
    assert!(!html.contains("blocked <user>"));
    let remaining = st
        .inv
        .grant_dates_for_server(&ServerId("s0".into()))
        .await
        .unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].0.0, "u1");
    let rows = st.inv.recent_audit(20).await.unwrap();
    let revokes: Vec<_> = rows.iter().filter(|r| r.action == "user.revoke").collect();
    assert_eq!(revokes.len(), 1);
    assert_eq!(revokes[0].target.as_deref(), Some("u0"));
}

#[tokio::test]
async fn bulk_no_op_results_do_not_write_mutation_audit() {
    for (action, body, grants, summary) in [
        (
            "_grant-all",
            "",
            vec![(0, 0)],
            "Granted: 0; already granted: 1; disabled users skipped: 0; failed: 0.",
        ),
        (
            "_revoke-all",
            "confirm=s0",
            vec![],
            "Revoked: 0; failed: 0.",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let st = state(&dir).await;
        seed_verified(&st.inv, 1, 1, &grants).await;
        let resp = router(st.clone())
            .oneshot(
                crate::common::add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/admin/servers/s0/grants/{action}")),
                )
                .body(Body::from(body))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&bytes).unwrap().contains(summary));
        assert!(
            st.inv
                .recent_audit(10)
                .await
                .unwrap()
                .iter()
                .all(|row| row.action == "server.ssh_access.changed"),
            "no-op bulk mutation must not add an audit row beyond fixture SSH observations"
        );
    }
}

fn plan_post(path: &str, form: &'static str) -> Request<Body> {
    crate::common::add_same_origin(Request::builder().method("POST").uri(path))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap()
}

#[tokio::test]
async fn ai_only_blocked_on_creation_manual_and_bulk_grants() {
    use vpnctl_inventory::sqlite::AccessPlan;
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    seed_verified(&st.inv, 1, 1, &[]).await;
    let app = router(st.clone());
    let sid = ServerId("s0".into());
    let uid = UserId("helper".into());
    for form in [
        "id=helper&access_plan=ai&grant_all=1&admin_note=VPN",
        "id=combo&access_plan=vpn_ai&admin_note=AI",
    ] {
        let response = app
            .clone()
            .oneshot(plan_post("/admin/users", form))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
    assert_eq!(
        st.inv.user_access_plan(&uid).await.unwrap(),
        Some(AccessPlan::Ai)
    );
    assert_eq!(
        st.inv
            .user_access_plan(&UserId("combo".into()))
            .await
            .unwrap(),
        Some(AccessPlan::VpnAi)
    );
    assert!(st.inv.servers_for_user(&uid).await.unwrap().is_empty());
    st.inv.set_user_admin_note(&uid, "", "test").await.unwrap();
    assert!(st.inv.grant(&uid, &sid).await.is_err());
    for path in [
        "/admin/users/helper/grants/s0",
        "/admin/servers/s0/grants/helper",
    ] {
        assert_eq!(
            app.clone()
                .oneshot(plan_post(path, ""))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(plan_post("/admin/servers/s0/grants/_grant-all", ""))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("AI only skipped: 1.")
        );
    }
    let mut ids: Vec<_> = st
        .inv
        .users_for_server(&sid)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.id.0)
        .collect();
    ids.sort();
    assert_eq!(ids, ["combo", "u0"]);
    assert!(
        st.inv
            .subscription_servers_for_client(&uid, None)
            .await
            .unwrap()
            .is_empty()
    );
    let audit = st.inv.recent_audit(40).await.unwrap();
    let bulk: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "server.grants.bulk_grant")
        .collect();
    assert_eq!(bulk.len(), 1);
    assert_eq!(bulk[0].payload.as_ref().unwrap()["skipped_ai"], 1);
    for path in [
        "/admin/users/helper/overview",
        "/admin/users/helper/access",
        "/admin/users/helper/delivery",
        "/admin/servers/s0/grants",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            !text.contains("/grants/_grant-all")
                && !text.contains("/grants/helper")
                && !text.contains("/helper/grants/s0")
        );
    }
}

#[tokio::test]
async fn access_plan_requires_explicit_revoke_and_preserves_identity() {
    use vpnctl_inventory::sqlite::AccessPlan;
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    seed_verified(&st.inv, 1, 1, &[(0, 0)]).await;
    let app = router(st.clone());
    let uid = UserId("u0".into());
    let before = st.inv.get_user(&uid).await.unwrap().unwrap();
    assert_eq!(
        st.inv.user_access_plan(&uid).await.unwrap(),
        Some(AccessPlan::Vpn)
    );
    let path = "/admin/users/u0/access-plan";
    for form in ["access_plan=ai", "access_plan=wrong", ""] {
        assert_eq!(
            app.clone()
                .oneshot(plan_post(path, form))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        app.clone()
            .oneshot(plan_post("/admin/users", "id=badplan&access_plan=unknown"))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        st.inv
            .get_user(&UserId("badplan".into()))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        st.inv
            .revoke_audited(&uid, &ServerId("s0".into()), "test", "test")
            .await
            .unwrap()
    );
    for _ in 0..2 {
        assert_eq!(
            app.clone()
                .oneshot(plan_post(path, "access_plan=ai"))
                .await
                .unwrap()
                .status(),
            StatusCode::SEE_OTHER
        );
    }
    assert_eq!(
        st.inv
            .recent_audit(20)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.action == "user.access_plan.set")
            .count(),
        1
    );
    let after = st.inv.get_user(&uid).await.unwrap().unwrap();
    assert!(
        before.uuid == after.uuid
            && before.sub_token == after.sub_token
            && before.vpn_router_device_id == after.vpn_router_device_id
            && !after.disabled
    );
    assert_eq!(
        st.inv.user_access_plan(&uid).await.unwrap(),
        Some(AccessPlan::Ai)
    );
    assert!(
        st.inv
            .set_user_access_plan(&uid, AccessPlan::VpnAi, "test")
            .await
            .unwrap()
    );
    assert!(st.inv.servers_for_user(&uid).await.unwrap().is_empty());
    assert!(
        st.inv
            .grant_audited(&uid, &ServerId("s0".into()), "test", "test")
            .await
            .unwrap()
    );
}
