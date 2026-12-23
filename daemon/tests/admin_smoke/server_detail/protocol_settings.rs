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
async fn protocol_settings_forms_render_localized_values_without_obfs_password() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let en = fetch_html(router(s.clone()), "/admin/servers/s0/protocols").await;
    assert!(en.contains(r#"name="sni" maxlength="253" required value="yahoo.com""#));
    assert!(en.contains(r#"action="/admin/servers/s0/hysteria2-obfs-rotate""#));
    assert!(en.contains("refresh their subscription after the deploy"));
    assert!(!en.contains("fixture-old-obfs"));
    s.inv
        .set_server_secret(&ServerId("s0".into()), "vless.sni", "www.example.org")
        .await
        .unwrap();
    let ru = fetch_html_with_cookie(
        router(s.clone()),
        "/admin/servers/s0/protocols",
        "vpnctl_lang=ru",
    )
    .await;
    assert!(ru.contains(r#"value="www.example.org""#));
    assert!(ru.contains("домен рукопожатия"));
    assert!(ru.contains("сменить пароль обфускации"));
    assert!(ru.contains("при обновлении подписки после деплоя"));
    assert!(!ru.contains("fixture-old-obfs"));
    let disabled = fetch_html(router(s), "/admin/servers/s1/protocols").await;
    assert!(!disabled.contains("/hysteria2-obfs-rotate"));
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
async fn reality_sni_rejects_invalid_hostnames_without_mutations() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());
    let before = s.inv.list_server_secrets(&sid).await.unwrap();
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    let long_label = format!("{}.org", "a".repeat(64));
    let long_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63)
    );
    for sni in [
        "",
        "example..org",
        "-bad.org",
        "bad-.org",
        "bad_name.org",
        "127.0.0.1",
        "::1",
        "https://example.org",
        "example.org%26evil=1",
        "bad%0A.org",
        "bad%20name.org",
        "пример.рф",
        &long_label,
        &long_name,
    ] {
        assert_eq!(
            post(&s, "reality-config", &format!("listen_port=8443&sni={sni}"))
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "SNI: {sni}"
        );
    }
    assert_eq!(
        post(&s, "reality-config", "listen_port=0&sni=valid.example.org")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(s.inv.list_server_secrets(&sid).await.unwrap(), before);
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
}

#[tokio::test]
async fn reality_fp_and_handshake_target_save_validate_clear_and_audit() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());

    let en = fetch_html(router(s.clone()), "/admin/servers/s0/protocols").await;
    assert!(en.contains(r#"name="fp""#));
    assert!(en.contains(r#"name="handshake_server""#));
    assert!(en.contains(r#"name="handshake_port""#));

    let resp = post(
        &s,
        "reality-config",
        "sni=ozon.ru&fp=chrome&handshake_server=127.0.0.1&handshake_port=8443&listen_port=",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "vless.fp")
            .await
            .unwrap()
            .as_deref(),
        Some("chrome")
    );
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "vless.handshake_server")
            .await
            .unwrap()
            .as_deref(),
        Some("127.0.0.1")
    );
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "vless.handshake_port")
            .await
            .unwrap()
            .as_deref(),
        Some("8443")
    );
    let after = client_artifacts(&s).await;
    assert!(after.0.contains("&sni=ozon.ru&fp=chrome&"));

    let before_invalid = s.inv.list_server_secrets(&sid).await.unwrap();
    for bad in [
        "sni=ozon.ru&fp=not-a-fp",
        "sni=ozon.ru&handshake_server=https%3A%2F%2Fbad.example",
        "sni=ozon.ru&handshake_port=0",
        "sni=ozon.ru&handshake_port=99999",
    ] {
        assert_eq!(
            post(&s, "reality-config", bad).await.status(),
            StatusCode::BAD_REQUEST,
            "body: {bad}"
        );
    }
    assert_eq!(
        s.inv.list_server_secrets(&sid).await.unwrap(),
        before_invalid
    );

    // Clearing optional fields returns to legacy fp=randomized without breaking sni.
    assert_eq!(
        post(
            &s,
            "reality-config",
            "sni=ozon.ru&fp=&handshake_server=&handshake_port=&listen_port=",
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    let cleared = client_artifacts(&s).await;
    assert!(cleared.0.contains("&sni=ozon.ru&fp=randomized&"));
}

#[tokio::test]
async fn quic_tls_sni_form_saves_audits_clears_and_rejects_invalid_or_disabled() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());

    let en = fetch_html(router(s.clone()), "/admin/servers/s0/protocols").await;
    assert!(en.contains(r#"action="/admin/servers/s0/quic-tls-config""#));
    assert!(en.contains(r#"name="server_name""#));
    let ru = fetch_html_with_cookie(
        router(s.clone()),
        "/admin/servers/s0/protocols",
        "vpnctl_lang=ru",
    )
    .await;
    assert!(ru.contains("сохранить QUIC TLS SNI"));

    // Blank save when unset is a no-op (no audit, no pending deploy).
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    assert_eq!(
        post(&s, "quic-tls-config", "server_name=").await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
    assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());

    // Valid hostname saves, audits, and appears in Hysteria2 client_config tls.server_name.
    let resp = post(&s, "quic-tls-config", "server_name=%20ozon.ru%20").await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()["location"], "/admin/servers/s0/protocols");
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "tls.server_name")
            .await
            .unwrap()
            .as_deref(),
        Some("ozon.ru")
    );
    let audit = s.inv.recent_audit(1).await.unwrap();
    assert_eq!(audit[0].action, "server.quic_tls.set");
    assert_eq!(
        audit[0].payload,
        Some(serde_json::json!({"keys": ["tls.server_name"]}))
    );
    let after = client_artifacts(&s).await;
    assert!(after.1.contains(r#""server_name":"ozon.ru""#));

    // Invalid hostnames / IP literals return 400 without mutation.
    for bad in ["127.0.0.1", "::1", "-bad.org", "https://example.org"] {
        assert_eq!(
            post(&s, "quic-tls-config", &format!("server_name={bad}"))
                .await
                .status(),
            StatusCode::BAD_REQUEST,
            "server_name={bad}"
        );
    }

    // Blank clears tls.server_name.
    assert_eq!(
        post(&s, "quic-tls-config", "server_name=").await.status(),
        StatusCode::SEE_OTHER
    );
    let cleared = client_artifacts(&s).await;
    assert!(!cleared.1.contains("server_name"));

    // Disabled QUIC protocols reject with 400 and hide the form.
    s.inv
        .remove_server_protocol(&sid, &ProtocolId("hysteria2".into()))
        .await
        .unwrap();
    assert_eq!(
        post(&s, "quic-tls-config", "server_name=ozon.ru")
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let disabled_html = fetch_html(router(s), "/admin/servers/s0/protocols").await;
    assert!(!disabled_html.contains("/quic-tls-config"));
}

#[tokio::test]
async fn forwarded_hysteria2_port_is_atomic_audited_and_client_only() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());
    let action = "quic-tls-config";
    let key = "hysteria2.public_port";
    let path = "/admin/servers/s0/protocols";
    let before = client_artifacts(&s).await;
    let original = s.inv.recent_audit(1).await.unwrap()[0].id;

    let en = fetch_html(router(s.clone()), path).await;
    assert!(en.contains("Hysteria2 external UDP port"));
    assert!(en.contains(r#"name="hysteria2_public_port""#));
    for raw in ["0", "65536", "%2B1", "12%203", "bad-port"] {
        let form = format!("server_name=test.example.org&hysteria2_public_port={raw}");
        assert_eq!(
            post(&s, action, &form).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, original);
    assert_eq!(client_artifacts(&s).await, before);

    let form = "server_name=test.example.org&hysteria2_public_port=%2023456%20";
    assert_eq!(post(&s, action, form).await.status(), StatusCode::SEE_OTHER);
    let audit = s.inv.recent_audit(2).await.unwrap();
    assert_eq!(audit[1].id, original);
    assert_eq!(audit[0].action, "server.quic_tls.set");
    assert_eq!(
        audit[0].payload,
        Some(serde_json::json!({"keys": ["tls.server_name", key]}))
    );
    let ru = fetch_html_with_cookie(router(s.clone()), path, "vpnctl_lang=ru").await;
    assert!(ru.contains("Внешний UDP-порт Hysteria2"));
    assert!(ru.contains(r#"value="23456""#));
    for repeat in [
        form,
        "server_name=test.example.org",
        "hysteria2_public_port=23456",
    ] {
        assert_eq!(
            post(&s, action, repeat).await.status(),
            StatusCode::SEE_OTHER
        );
    }
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, audit[0].id);
    let (other, hy2) = client_artifacts(&s).await;
    assert_eq!(other, before.0);
    assert!(hy2.contains(r#""server_port":23456"#));
    assert!(hy2.contains("test.example.org"));
    assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());

    for default in ["8444", ""] {
        let set = "server_name=&hysteria2_public_port=65535";
        assert_eq!(post(&s, action, set).await.status(), StatusCode::SEE_OTHER);
        let reset = format!("hysteria2_public_port={default}");
        assert_eq!(
            post(&s, action, &reset).await.status(),
            StatusCode::SEE_OTHER
        );
        assert!(s.inv.get_server_secret(&sid, key).await.unwrap().is_none());
        assert_eq!(client_artifacts(&s).await, before);
        assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());
    }
}

#[tokio::test]
async fn tuic_only_hides_and_rejects_the_hysteria2_port() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let sid = ServerId("s0".into());
    s.inv
        .remove_server_protocol(&sid, &ProtocolId("hysteria2".into()))
        .await
        .unwrap();
    s.inv
        .add_server_protocol(&sid, &ProtocolId("tuic-v5".into()))
        .await
        .unwrap();
    let page = fetch_html(router(s.clone()), "/admin/servers/s0/protocols").await;
    assert!(page.contains("/quic-tls-config"));
    assert!(!page.contains("hysteria2_public_port"));
    let form = "server_name=example.org&hysteria2_public_port=443";
    assert_eq!(
        post(&s, "quic-tls-config", form).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert!(
        s.inv
            .get_server_secret(&sid, "tls.server_name")
            .await
            .unwrap()
            .is_none()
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

#[tokio::test]
async fn protocol_settings_posts_require_csrf_and_existing_enabled_server() {
    let dir = TempDir::new().unwrap();
    let s = fixture(&dir).await;
    let before = s
        .inv
        .list_server_secrets(&ServerId("s0".into()))
        .await
        .unwrap();
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    for suffix in [
        "reality-config",
        "quic-tls-config",
        "hysteria2-obfs-rotate",
        "ss2022-mode",
    ] {
        for origin in [None, Some("https://evil.example")] {
            let mut req = Request::builder()
                .method("POST")
                .uri(format!("/admin/servers/s0/{suffix}"))
                .header("host", SAME_ORIGIN_HOST);
            if let Some(origin) = origin {
                req = req.header("origin", origin);
            }
            let resp = router(s.clone())
                .oneshot(
                    req.body(Body::from("listen_port=&sni=example.org"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        let resp = router(s.clone())
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/admin/servers/missing/{suffix}")),
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
    assert_eq!(
        s.inv
            .list_server_secrets(&ServerId("s0".into()))
            .await
            .unwrap(),
        before
    );
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
    s.inv
        .remove_server_protocol(&ServerId("s0".into()), &ProtocolId("hysteria2".into()))
        .await
        .unwrap();
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    assert_eq!(
        post(&s, "hysteria2-obfs-rotate", "").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        s.inv
            .get_server_secret(&ServerId("s0".into()), "hysteria2.obfs.password")
            .await
            .unwrap()
            .as_deref(),
        Some("fixture-old-obfs")
    );
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
}

#[tokio::test]
async fn naive_and_vlessws_equal_saves_do_not_audit_or_mark_pending() {
    for (protocol, suffix, action, body) in [
        (
            "naive",
            "naive-config",
            "server.naive.set",
            "domain=cdn.example.com&acme_email=admin%40example.com",
        ),
        (
            "vless-ws",
            "vlessws-config",
            "server.vlessws.set",
            "domain=cdn.example.com&acme_email=admin%40example.com&listen_port=8443",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let mut server = naive_server("s0");
        server.enabled_protocols = vec![ProtocolId(protocol.into())];
        if protocol == "vless-ws" {
            server
                .kernels
                .push(vpnctl_core::KernelId("sing-box".into()));
        }
        s.inv.add_server(&server).await.unwrap();
        let before = s.inv.recent_audit(100).await.unwrap().len();
        assert_eq!(post(&s, suffix, body).await.status(), StatusCode::SEE_OTHER);
        let audit = s.inv.recent_audit(100).await.unwrap();
        assert_eq!(audit.len(), before + 1);
        assert_eq!(audit[0].action, action);
        assert_eq!(audit[0].actor, "admin");
        assert_eq!(audit[0].target.as_deref(), Some("s0"));
        assert!(s.inv.server_pending_deploy(&server.id).await.unwrap());

        s.inv
            .audit("test", "server.deploy", Some("s0"), None)
            .await
            .unwrap();
        let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
        let secrets = s.inv.list_server_secrets(&server.id).await.unwrap();
        assert_eq!(post(&s, suffix, body).await.status(), StatusCode::SEE_OTHER);
        assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
        assert_eq!(
            s.inv.list_server_secrets(&server.id).await.unwrap(),
            secrets
        );
        assert!(!s.inv.server_pending_deploy(&server.id).await.unwrap());

        let changed = body.replace("cdn.example.com", "other.example.com");
        assert_eq!(
            post(&s, suffix, &changed).await.status(),
            StatusCode::SEE_OTHER
        );
        assert!(s.inv.server_pending_deploy(&server.id).await.unwrap());
        let audit = s.inv.recent_audit(1).await.unwrap();
        assert_eq!(audit[0].action, action);
        assert_eq!(
            audit[0].payload,
            Some(serde_json::json!({"keys": [if protocol == "naive" {
                "naive.domain"
            } else {
                "vlessws.domain"
            }]}))
        );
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
async fn ss2022_mode_form_explains_reimport_in_both_languages() {
    let dir = TempDir::new().unwrap();
    let s = ss2022_fixture(&dir).await;
    let en = fetch_html(router(s.clone()), "/admin/servers/s0/protocols").await;
    assert!(en.contains(r#"action="/admin/servers/s0/ss2022-mode""#));
    assert!(en.contains(r#"name="mode" value="multi-user""#));
    assert!(en.contains("every SS2022 user must re-import their profile"));
    assert!(en.contains("shared key (legacy)"));
    assert!(!en.contains("AAECAwQFBgcICQoLDA0ODw=="));
    assert_eq!(
        post(&s, "ss2022-mode", "mode=multi-user").await.status(),
        StatusCode::SEE_OTHER
    );
    let ru = fetch_html_with_cookie(
        router(s.clone()),
        "/admin/servers/s0/protocols",
        "vpnctl_lang=ru",
    )
    .await;
    assert!(ru.contains(r#"name="mode" value="shared""#));
    assert!(ru.contains("каждый пользователь SS2022 должен заново импортировать профиль"));
    assert!(ru.contains("персональные ключи"));
    let disabled = fetch_html(router(s), "/admin/servers/s1/protocols").await;
    assert!(!disabled.contains("/ss2022-mode"));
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

#[tokio::test]
async fn ss2022_mode_rejects_chacha_invalid_mode_and_disabled_protocol_without_mutation() {
    let dir = TempDir::new().unwrap();
    let s = ss2022_fixture(&dir).await;
    let sid = ServerId("s0".into());
    s.inv
        .set_server_secret(&sid, "ss2022.method", "2022-blake3-chacha20-poly1305")
        .await
        .unwrap();
    s.inv
        .set_server_secret(
            &sid,
            "ss2022.psk",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        )
        .await
        .unwrap();
    s.inv
        .audit("test", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    let before = s.inv.list_server_secrets(&sid).await.unwrap();
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    for body in ["mode=multi-user", "mode=invalid", ""] {
        let response = post(&s, "ss2022-mode", body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        if body == "mode=multi-user" {
            let bytes = http_body_util::BodyExt::collect(response.into_body())
                .await
                .unwrap()
                .to_bytes();
            assert!(String::from_utf8_lossy(&bytes).contains("chacha20 does not support EIH"));
        }
    }
    assert_eq!(s.inv.list_server_secrets(&sid).await.unwrap(), before);
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
    assert!(!s.inv.server_pending_deploy(&sid).await.unwrap());
    s.inv
        .remove_server_protocol(&sid, &ProtocolId("shadowsocks-2022".into()))
        .await
        .unwrap();
    let latest = s.inv.recent_audit(1).await.unwrap()[0].id;
    assert_eq!(
        post(&s, "ss2022-mode", "mode=multi-user").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(s.inv.list_server_secrets(&sid).await.unwrap(), before);
    assert_eq!(s.inv.recent_audit(1).await.unwrap()[0].id, latest);
}
