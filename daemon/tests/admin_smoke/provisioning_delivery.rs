use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::*;

fn fixture_server(id: &str, jump_via: Option<&str>) -> Server {
    Server {
        id: ServerId(id.into()),
        address: "203.0.113.40".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: jump_via.map(|id| ServerId(id.into())),
        usage_coefficient: 1.0,
    }
}

async fn add_fixture_server(st: &vpnctld::AppState, id: &str, jump_via: Option<&str>) {
    st.inv
        .add_server(&fixture_server(id, jump_via))
        .await
        .unwrap();
}

async fn add_fixture_user(st: &vpnctld::AppState, id: &str) {
    st.inv
        .add_user(&User {
            id: UserId(id.into()),
            uuid: format!("00000000-0000-0000-0000-{:012}", id.len()),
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

#[tokio::test]
async fn web_grant_paths_reject_unverified_servers_but_keep_noop_regrants_idempotent() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    add_fixture_server(&st, "s-unverified", None).await;
    add_fixture_user(&st, "alice").await;
    let inv = st.inv.clone();
    let app = router(st);

    for uri in [
        "/admin/users/alice/grants/s-unverified",
        "/admin/servers/s-unverified/grants/alice",
    ] {
        let resp = app
            .clone()
            .oneshot(
                add_same_origin(Request::builder().method("POST").uri(uri))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.contains("no verified SSH deploy-key path"),
            "{uri} must explain the readiness gate: {text}"
        );
        assert!(
            text.contains("/admin/servers/s-unverified/status#ssh-access"),
            "{uri} must point at the web SSH check"
        );
    }
    assert!(
        inv.servers_for_user(&UserId("alice".into()))
            .await
            .unwrap()
            .is_empty(),
        "rejected web grants must not be saved"
    );

    inv.grant(&UserId("alice".into()), &ServerId("s-unverified".into()))
        .await
        .unwrap();
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/alice/grants/s-unverified"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "re-granting an existing pair is a no-op and must stay idempotent"
    );
    assert_eq!(
        inv.servers_for_user(&UserId("alice".into()))
            .await
            .unwrap()
            .len(),
        1
    );
}
