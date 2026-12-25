use axum::body::Body;
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{ProtocolId, RenderCtx, ServerId};
use vpnctld::{AppState, router};

use crate::common::*;

async fn fixture(dir: &TempDir) -> AppState {
    let s = state(dir).await;
    seed(&s.inv, 2, 0, &[]).await;
    s.inv
        .add_server_protocol(&ServerId("s0".into()), &ProtocolId("hysteria2".into()))
        .await
        .unwrap();
    for (key, value) in [
        ("vless.public_key", "fixture-public-key"),
        ("vless.short_id", "deadbeef"),
        ("hysteria2.obfs.password", "fixture-old-obfs"),
    ] {
        s.inv
            .set_server_secret(&ServerId("s0".into()), key, value)
            .await
            .unwrap();
    }
    s.inv
        .set_server_secret(
            &ServerId("s0".into()),
            "observed.tls.cert_public_key_sha256",
            &"cd".repeat(32),
        )
        .await
        .unwrap();
    s.inv
        .audit("test", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    s
}

async fn post(s: &AppState, suffix: &str, body: &str) -> axum::response::Response {
    router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/servers/s0/{suffix}"))
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(body.to_owned()))
            .unwrap(),
        )
        .await
        .unwrap()
}

async fn client_artifacts(s: &AppState) -> (String, String) {
    let sid = ServerId("s0".into());
    let server = s.inv.get_server(&sid).await.unwrap().unwrap();
    let secrets = s.inv.list_server_secrets(&sid).await.unwrap();
    let ctx = RenderCtx::new(&server, &secrets);
    let mut user = mk_user("fixture", false);
    user.tuic_password = Some("fixture-client-password".into());
    let link = |id: &str| {
        s.registry
            .protocol(&ProtocolId(id.into()))
            .unwrap()
            .share_link(&ctx, &user)
            .unwrap()
    };
    let hy2 = s
        .registry
        .protocol(&ProtocolId("hysteria2".into()))
        .unwrap()
        .client_config(&ctx, &user)
        .unwrap()
        .to_string();
    (link("vless+reality"), hy2)
}

#[tokio::test]
async fn reality_sni_save_audits_changes_only_and_preserves_other_link_bytes() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());
    let before = client_artifacts(&s).await;
    assert_eq!(
        before.0.as_bytes(),
        b"vless://uuid-fixture@10.0.0.0:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=yahoo.com&fp=randomized&pbk=fixture-public-key&sid=deadbeef&type=tcp&packetEncoding=xudp#fixture"
    );
    assert_eq!(
        before.1.as_bytes(),
        serde_json::json!({
            "type": "hysteria2", "tag": "hy2-out",
            "server": "10.0.0.0", "server_port": 8444, "password": "fixture-client-password",
            "tls": {
                "enabled": true, "insecure": false, "alpn": ["h3"],
                "certificate_public_key_sha256": ["zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0="]
            },
            "obfs": {"type": "salamander", "password": "fixture-old-obfs"}
        })
        .to_string()
        .as_bytes()
    );
    let resp = post(
        &s,
        "reality-config",
        "listen_port=&sni=%20www.example.org%20",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()["location"], "/admin/servers/s0/protocols");
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "vless.sni")
            .await
            .unwrap()
            .as_deref(),
        Some("www.example.org")
    );
    assert!(s.inv.server_pending_deploy(&sid).await.unwrap());
    let audit = s.inv.recent_audit(1).await.unwrap();
    assert_eq!(audit[0].action, "server.reality.set");
    assert_eq!(audit[0].target.as_deref(), Some("s0"));
    assert_eq!(
        audit[0].payload,
        Some(serde_json::json!({"keys": ["vless.sni"]}))
    );
    let after = client_artifacts(&s).await;
    assert_eq!(
        after.0.as_bytes(),
        before
            .0
            .replace("sni=yahoo.com&", "sni=www.example.org&")
            .as_bytes()
    );
    assert_eq!(after.1.as_bytes(), before.1.as_bytes());

    s.inv
        .audit("test", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    assert_eq!(
        post(&s, "reality-config", "listen_port=&sni=www.example.org")
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
    assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());
    assert_eq!(client_artifacts(&s).await, after);

    // Existing port-only callers preserve the stored SNI.
    assert_eq!(
        post(&s, "reality-config", "listen_port=8443")
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "vless.sni")
            .await
            .unwrap()
            .as_deref(),
        Some("www.example.org")
    );
}

#[tokio::test]
async fn hysteria2_rotation_generates_secret_audits_and_preserves_other_link_bytes() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());
    let mut previous = "fixture-old-obfs".to_owned();
    for _ in 0..2 {
        s.inv
            .audit("test", "server.deploy", Some("s0"), None)
            .await
            .unwrap();
        assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());
        let before = client_artifacts(&s).await;
        let resp = post(&s, "hysteria2-obfs-rotate", "password=browser-supplied").await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()["location"], "/admin/servers/s0/protocols");
        let password = s
            .inv
            .get_server_secret(&sid, "hysteria2.obfs.password")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(password, previous);
        assert_ne!(password, "browser-supplied");
        assert_eq!(password.len(), 32);
        assert!(
            password
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
        assert!(s.inv.server_pending_deploy(&sid).await.unwrap());
        let audit = s.inv.recent_audit(1).await.unwrap();
        assert_eq!(audit[0].action, "server.secret.set");
        assert_eq!(audit[0].target.as_deref(), Some("s0"));
        assert_eq!(
            audit[0].payload,
            Some(serde_json::json!({"keys": ["hysteria2.obfs.password"]}))
        );
        let html = fetch_html(router(s.clone()), "/admin/servers/s0/protocols").await;
        assert!(!html.contains(&password));
        let after = client_artifacts(&s).await;
        assert_ne!(after.1.as_bytes(), before.1.as_bytes());
        assert_eq!(after.0.as_bytes(), before.0.as_bytes());
        assert_eq!(
            after.1.as_bytes(),
            before
                .1
                .replace(
                    &format!(r#""password":"{previous}""#),
                    &format!(r#""password":"{password}""#)
                )
                .as_bytes()
        );
        previous = password;
    }
}

async fn ss2022_fixture(dir: &TempDir) -> AppState {
    let s = fixture(dir).await;
    let sid = ServerId("s0".into());
    s.inv
        .add_server_protocol(&sid, &ProtocolId("shadowsocks-2022".into()))
        .await
        .unwrap();
    s.inv
        .set_server_secret(&sid, "ss2022.psk", "AAECAwQFBgcICQoLDA0ODw==")
        .await
        .unwrap();
    s.inv
        .audit("test", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    s
}

#[tokio::test]
async fn ss2022_mode_switch_audits_changes_only_and_restores_legacy_bytes() {
    let dir = TempDir::new().unwrap();
    let s = ss2022_fixture(&dir).await;
    let sid = ServerId("s0".into());
    let unchanged = client_artifacts(&s).await;
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    assert_eq!(
        post(&s, "ss2022-mode", "mode=shared").await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        s.inv.get_server_secret(&sid, "ss2022.mode").await.unwrap(),
        None
    );
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
    assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());

    let mut user = mk_user("alice", false);
    user.uuid = "00000000-0000-0000-0000-000000000001".into();
    let protocol = s
        .registry
        .protocol(&ProtocolId("shadowsocks-2022".into()))
        .unwrap();
    for (mode, expected) in [
        (
            "multi-user",
            "ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==%3AGjw%2FMOzkwdF8pDO05jE0+g==@10.0.0.0:8388/#alice",
        ),
        (
            "shared",
            "ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==@10.0.0.0:8388/#alice",
        ),
    ] {
        let response = post(&s, "ss2022-mode", &format!("mode={mode}")).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers()["location"],
            "/admin/servers/s0/protocols"
        );
        assert!(s.inv.server_pending_deploy(&sid).await.unwrap());
        let audit = s.inv.recent_audit(1).await.unwrap();
        assert_eq!(audit[0].action, "server.secret.set");
        assert_eq!(audit[0].target.as_deref(), Some("s0"));
        assert_eq!(
            audit[0].payload,
            Some(serde_json::json!({"keys": ["ss2022.mode"]}))
        );
        let server = s.inv.get_server(&sid).await.unwrap().unwrap();
        let secrets = s.inv.list_server_secrets(&sid).await.unwrap();
        let ctx = RenderCtx::new(&server, &secrets);
        assert_eq!(
            protocol.share_link(&ctx, &user).unwrap().as_bytes(),
            expected.as_bytes()
        );
        assert_eq!(client_artifacts(&s).await, unchanged);
        s.inv
            .audit("test", "server.deploy", Some("s0"), None)
            .await
            .unwrap();
        let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
        assert_eq!(
            post(&s, "ss2022-mode", &format!("mode={mode}"))
                .await
                .status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
        assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());
    }
}
