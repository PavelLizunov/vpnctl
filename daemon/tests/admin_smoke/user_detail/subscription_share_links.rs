use axum::body::Body;
use axum::http::{Request, StatusCode};

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{ProtocolId, ServerId, UserId};
use vpnctld::router;

use crate::common::*;

#[tokio::test]
async fn admin_user_regen_sub_token_mutates_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;

    let before = s
        .inv
        .get_user(&UserId("u0".into()))
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .expect("open() backfilled a token");

    let app = router(s.clone());
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/u0/sub-token/regenerate"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "expected 303 (POST-redirect-GET), got {:?}",
        resp.status()
    );
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/admin/users/u0/overview",
        "redirect target must be the user-detail page"
    );

    let after = s
        .inv
        .get_user(&UserId("u0".into()))
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .expect("token still present");
    assert_ne!(
        before, after,
        "sub_token must be different after regenerate"
    );

    let entries = s.inv.recent_audit(10).await.unwrap();
    let regen = entries
        .iter()
        .find(|e| e.action == "user.sub_token.regen")
        .expect("audit row for user.sub_token.regen missing");
    assert_eq!(regen.actor, "admin");
    assert_eq!(regen.target.as_deref(), Some("u0"));
    assert!(
        regen.payload.is_none(),
        "regen audit row should carry no payload (token MUST NOT be logged)"
    );
}

#[tokio::test]
async fn admin_delivery_share_links_skip_hidden_and_user_disabled_protocols() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;

    let sid = ServerId("s0".into());
    let uid = UserId("u0".into());

    s.inv.mint_tuic_password_if_absent(&uid).await.unwrap();

    s.inv
        .add_server_protocol(&sid, &ProtocolId("hysteria2".into()))
        .await
        .unwrap();

    s.inv
        .add_server_protocol(&sid, &ProtocolId("tuic-v5".into()))
        .await
        .unwrap();
    s.inv
        .set_server_secret(&sid, "tls.cert_sha256", &"ab".repeat(32))
        .await
        .unwrap();
    s.inv
        .add_server_protocol(&sid, &ProtocolId("naive".into()))
        .await
        .unwrap();
    s.inv
        .set_server_secret(&sid, "naive.domain", "fixture.example.com")
        .await
        .unwrap();

    s.inv
        .set_server_secret(&sid, "vless.private_key", "QGZ8K-private-key-base64==")
        .await
        .unwrap();
    s.inv
        .set_server_secret(&sid, "vless.public_key", "PUBLIC-KEY-BASE64=")
        .await
        .unwrap();
    s.inv
        .set_server_secret(&sid, "vless.short_id", "deadbeef")
        .await
        .unwrap();
    s.inv
        .set_server_secret(&sid, "vless.sni", "www.microsoft.com")
        .await
        .unwrap();

    let html_before = fetch_html(router(s.clone()), "/admin/users/u0/delivery").await;
    assert!(!html_before.contains(r#"data-share-server="s0" data-share-protocol="tuic-v5""#));
    assert!(html_before.contains(r#"data-share-server="s0" data-share-protocol="vless+reality""#));
    assert!(!html_before.contains(r#"data-share-server="s0" data-share-protocol="hysteria2""#));
    assert!(html_before.contains(r#"data-share-server="s0" data-share-protocol="naive""#));
    assert!(html_before.contains("?format=sing-box"));

    s.inv
        .set_server_protocol_hidden(&sid, &ProtocolId("vless+reality".into()), true)
        .await
        .unwrap();

    let html_hidden = fetch_html(router(s.clone()), "/admin/users/u0/delivery").await;
    assert!(
        !html_hidden.contains(r#"data-share-server="s0" data-share-protocol="vless+reality""#),
        "hidden protocol must not render in share links"
    );
    assert!(
        html_hidden.contains(r#"data-share-server="s0" data-share-protocol="naive""#),
        "unhidden protocol naive must render"
    );

    s.inv
        .set_grant_protocol_override(&uid, &sid, &ProtocolId("naive".into()), true)
        .await
        .unwrap();

    let html_disabled = fetch_html(router(s), "/admin/users/u0/delivery").await;
    assert!(
        !html_disabled.contains(r#"data-share-server="s0" data-share-protocol="naive""#),
        "per-user-disabled protocol must not render in share links"
    );
}
