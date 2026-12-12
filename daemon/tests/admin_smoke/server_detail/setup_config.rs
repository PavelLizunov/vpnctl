use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::*;

#[tokio::test]
async fn server_setup_wraps_the_complete_host_fingerprint_and_keeps_both_save_modes() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 0, &[]).await;
    let fingerprint = format!("SHA256:{}+/A", "A".repeat(40));
    s.inv
        .update_trusted_fingerprint(&ServerId("s0".into()), &fingerprint)
        .await
        .unwrap();
    let app = router(s);
    let mono = include_str!("../../../assets/css/components.css")
        .split_once(".ed-mono {")
        .unwrap()
        .1
        .split_once('}')
        .unwrap()
        .0;
    assert!(mono.contains("overflow-wrap: anywhere"));
    for (lang, mismatch, first_connection, verify, scan, warning, manual, empty) in [
        (
            "en",
            "When applying settings or checking SSH access, the panel compares the server’s SSH key with the saved fingerprint. If they do not match, the panel refuses the connection.",
            "The SSH access check requires a saved fingerprint. Without one, the first direct connection may trust the key it receives, even if another server answers.",
            "Verify the fingerprint in your hosting provider’s console before saving or replacing it.",
            "Fetch and save",
            "without verifying the server’s identity.",
            "pin manually",
            "No fingerprint saved yet.",
        ),
        (
            "ru",
            "При применении настроек и проверке доступа по SSH панель сверяет ключ сервера с сохранённым отпечатком. Если они не совпадают, панель отклоняет подключение.",
            "Для проверки доступа по SSH нужен сохранённый отпечаток. Без него при первом прямом подключении панель может принять полученный ключ, даже если ответил другой сервер.",
            "Перед сохранением или заменой сверьте отпечаток в консоли хостера.",
            "Получить и сохранить",
            "без проверки подлинности сервера.",
            "закрепить вручную",
            "Отпечаток пока не сохранён.",
        ),
    ] {
        for sid in ["s0", "s1"] {
            let html = fetch_html_with_cookie(
                app.clone(),
                &format!("/admin/servers/{sid}/setup"),
                &format!("vpnctl_lang={lang}"),
            )
            .await;
            let section = html
                .split_once(r#"<section id="host-fingerprint""#)
                .unwrap()
                .1
                .split_once("</section>")
                .unwrap()
                .0;
            assert!(section.contains(mismatch));
            assert!(section.contains(first_connection));
            assert!(section.contains(verify));
            assert!(!section.contains("CLI"));
            assert!(section.contains(r#"id="fingerprint-trust-help""#));
            assert_eq!(section.contains(empty), sid == "s1");
            if sid == "s0" {
                let (attrs, value) = section
                    .split_once(r#"<code class="ed-mono""#)
                    .unwrap()
                    .1
                    .split_once('>')
                    .unwrap();
                assert!(attrs.contains("user-select: all"));
                assert_eq!(value.split_once("</code>").unwrap().0, fingerprint);
            }
            let forms: Vec<_> = section
                .split("<form ")
                .skip(1)
                .map(|form| form.split_once("</form>").unwrap().0)
                .collect();
            assert_eq!(forms.len(), 2);
            for form in &forms {
                assert!(form.contains(&format!(
                    r#"method="post" action="/admin/servers/{sid}/set-fingerprint""#
                )));
            }
            assert!(forms[0].contains(r#"name="mode" value="keyscan""#));
            assert!(forms[0].contains(&format!("</svg>{scan}</button>")));
            assert!(forms[0].contains(r#"aria-describedby="fingerprint-scan-help""#));
            assert!(forms[0].contains(r#"id="fingerprint-scan-help""#));
            assert!(forms[0].contains(warning));
            assert!(forms[1].contains(r#"name="mode" value="manual""#));
            assert!(forms[1].contains(r#"for="trusted-host-fingerprint""#));
            assert!(forms[1].contains(r#"aria-describedby="fingerprint-trust-help""#));
            assert!(
                forms[1]
                    .contains(r#"id="trusted-host-fingerprint" type="text" name="fingerprint""#)
            );
            assert!(forms[1].contains(&format!("</svg>{manual}</button>")));
        }
    }
}

#[tokio::test]
async fn server_setup_distinguishes_inactive_services_and_missing_observations() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    seed(&state.inv, 1, 0, &[]).await;
    state
        .inv
        .record_node_health(
            &ServerId("s0".into()),
            Some(false),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

    let html = fetch_html(router(state), "/admin/servers/s0/setup").await;
    for (label, expected) in [
        ("sing-box service active", "Inactive"),
        ("fail2ban active", "No observation"),
        ("sing-box.log under the 500 MiB alert", "No observation"),
    ] {
        let row = html.split("<tr>").find(|row| row.contains(label)).unwrap();
        assert!(row.split("</tr>").next().unwrap().contains(expected));
    }
}

#[tokio::test]
async fn operator_can_edit_provider_without_changing_the_subscription_label() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    let server = naive_server("test-node");
    state.inv.add_server(&server).await.unwrap();
    state
        .inv
        .set_server_display_name(&server.id, Some("Flint"))
        .await
        .unwrap();
    let app = router(state.clone());
    let page = fetch_html(app.clone(), "/admin/servers/test-node/setup").await;
    assert!(page.contains(r#"action="/admin/servers/test-node/hoster""#));
    for (id, body, status) in [
        ("test-node", "hoster=Example+Host", StatusCode::SEE_OTHER),
        ("missing", "hoster=Example+Host", StatusCode::NOT_FOUND),
        ("test-node", "hoster=", StatusCode::BAD_REQUEST),
    ] {
        let req = add_same_origin(
            Request::post(format!("/admin/servers/{id}/hoster"))
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(body))
        .unwrap();
        assert_eq!(app.clone().oneshot(req).await.unwrap().status(), status);
    }
    assert_eq!(
        state
            .inv
            .get_server(&server.id)
            .await
            .unwrap()
            .unwrap()
            .hoster,
        "Example Host"
    );
    assert_eq!(
        state
            .inv
            .server_display_name(&server.id)
            .await
            .unwrap()
            .as_deref(),
        Some("Flint")
    );
}

#[tokio::test]
async fn admin_server_detail_naive_section_renders_when_enabled() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&naive_server("nv")).await.unwrap();
    let html = fetch_html(router(s), "/admin/servers/nv/protocols").await;
    assert!(
        html.contains(r#"action="/admin/servers/nv/naive-config""#),
        "naive config form must POST to the right route"
    );
    assert!(
        html.contains("NAIVE (CADDY) CONFIG"),
        "section eyebrow copy contract"
    );
    assert!(
        html.contains("DNS A-record"),
        "prerequisite reminder must be present"
    );
    assert!(
        html.contains(r#"name="domain""#) && html.contains(r#"name="acme_email""#),
        "both inputs present"
    );
}

#[tokio::test]
async fn admin_server_detail_naive_section_absent_when_not_enabled() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let html = fetch_html(router(s), "/admin/servers/s0/protocols").await;
    assert!(
        !html.contains("/naive-config"),
        "naive section must not render on a non-naive server"
    );
}

#[tokio::test]
async fn admin_server_set_naive_config_mutates_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&naive_server("nv")).await.unwrap();
    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/nv/naive-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "domain=cdn.example.com&acme_email=admin%40example.com",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let sid = vpnctl_core::ServerId("nv".into());
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "naive.domain")
            .await
            .unwrap()
            .as_deref(),
        Some("cdn.example.com")
    );
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "naive.acme_email")
            .await
            .unwrap()
            .as_deref(),
        Some("admin@example.com")
    );
    let audit = s.inv.recent_audit(10).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.action == "server.naive.set" && e.target.as_deref() == Some("nv")),
        "audit row server.naive.set must land"
    );
}

#[tokio::test]
async fn admin_server_set_udp_pair_toggles_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&vpnctl_core::Server {
            id: vpnctl_core::ServerId("lv".into()),
            address: "1.2.3.4".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    let sid = vpnctl_core::ServerId("lv".into());
    assert!(
        !s.inv.is_server_udp_pair_enabled(&sid).await.unwrap(),
        "default off"
    );

    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/lv/udp-pair")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("enabled=true"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        s.inv.is_server_udp_pair_enabled(&sid).await.unwrap(),
        "enable must persist"
    );
    assert!(
        s.inv
            .recent_audit(10)
            .await
            .unwrap()
            .iter()
            .any(|e| e.action == "server.udp_pair.set" && e.target.as_deref() == Some("lv")),
        "audit row server.udp_pair.set must land"
    );

    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/lv/udp-pair")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("enabled=false"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(
        !s.inv.is_server_udp_pair_enabled(&sid).await.unwrap(),
        "disable must persist"
    );
}

#[tokio::test]
async fn admin_server_set_naive_config_rejects_empty_domain() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&naive_server("nv")).await.unwrap();
    let resp = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/nv/naive-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("domain=&acme_email=admin%40example.com"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_server_set_naive_config_rejects_injection_in_domain() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&naive_server("nv")).await.unwrap();
    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/nv/naive-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("domain=evil%7Bblock%7D&acme_email="))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        s.inv
            .get_server_secret(&vpnctl_core::ServerId("nv".into()), "naive.domain")
            .await
            .unwrap()
            .is_none(),
        "rejected domain must not persist"
    );
}

#[tokio::test]
async fn admin_server_set_naive_config_404_on_missing_server() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let resp = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/nope/naive-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("domain=cdn.example.com&acme_email="))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn server_detail_renders_push_deploy_key_section() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&vpnctl_core::Server {
            id: vpnctl_core::ServerId("vps-de1".into()),
            address: "203.0.113.7".into(),
            ssh_port: 2222,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    let app = router(st);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/vps-de1/setup")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        html.contains("Deploy SSH key — push to this server"),
        "section eyebrow must render"
    );
    assert!(
        html.contains(r#"action="/admin/servers/vps-de1/push-deploy-key""#),
        "form must POST to the push-key route"
    );
    assert!(
        html.contains(r#"name="ssh_user""#) && html.contains(r#"value="root""#),
        "form must include the current SSH user"
    );
    let verify_form = html
        .split("<form")
        .find(|form| form.contains("verify_ssh_user"))
        .unwrap();
    let verify_form = verify_form.split("</form>").next().unwrap();
    assert!(verify_form.contains(r#"name="auth_method" value="deploy-key""#));
    assert!(verify_form.contains(r#"name="ssh_user" value="root""#));
    assert!(verify_form.contains("Check key and save"));
    assert!(
        !verify_form.contains("root_password"),
        "verification must be password-free"
    );
    assert!(
        html.contains(r#"name="root_password""#),
        "separate installation form must retain the password input"
    );
    assert!(
        html.contains("root@203.0.113.7:2222"),
        "button hint must show concrete ssh_user@host:port"
    );
    assert!(
        html.contains("never stored"),
        "placeholder must reassure operator that password isn't persisted"
    );
}

#[tokio::test]
async fn server_push_deploy_key_404s_for_unknown_server() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/servers/no-such/push-deploy-key")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    let resp = app
        .oneshot(req.body(Body::from("root_password=hunter2")).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.contains("no such server 'no-such'"),
        "must surface the unknown-server message"
    );
}

#[tokio::test]
async fn server_push_deploy_key_rejects_invalid_ssh_user_before_connecting() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&vpnctl_core::Server {
            id: vpnctl_core::ServerId("stg-user".into()),
            address: "1.2.3.4".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    let app = router(st);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/stg-user/push-deploy-key")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("ssh_user=debian%3Bsudo&root_password=hunter2"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn server_push_deploy_key_rejects_empty_password_without_reference_key() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_server(&vpnctl_core::Server {
            id: vpnctl_core::ServerId("stg".into()),
            address: "1.2.3.4".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    let app = router(st);
    let mut req = Request::builder()
        .method("POST")
        .uri("/admin/servers/stg/push-deploy-key")
        .header("content-type", "application/x-www-form-urlencoded");
    req = add_same_origin(req);
    let resp = app
        .oneshot(req.body(Body::from("root_password=")).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_server_detail_shows_deploy_button() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&Server {
            id: ServerId("sb".into()),
            address: "203.0.113.7".into(),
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
    let app = router(s);
    for (cookie, idle, busy, retry) in [
        (
            "vpnctl_lang=en",
            "deploy →",
            "Applying settings…",
            "retry deploy",
        ),
        (
            "vpnctl_lang=ru",
            "Применить настройки",
            "Применение настроек…",
            "повторить применение настроек",
        ),
    ] {
        let html = fetch_html_with_cookie(app.clone(), "/admin/servers/sb", cookie).await;
        let deploy = html
            .split_once(r#"<button id="deploy-button""#)
            .expect("live deploy button must be present")
            .1
            .split_once("</button>")
            .unwrap()
            .0;
        assert!(
            deploy.contains(r#"data-sse-url="/admin/servers/sb/deploy/sse""#),
            "deploy button must carry the SSE trigger URL"
        );
        assert!(deploy.contains(r#"data-log="deploy-log""#));
        assert!(deploy.contains(r#"data-deploy-panel="deployment-status""#));
        for (state, label) in [("idle", idle), ("busy", busy), ("retry", retry)] {
            assert!(deploy.contains(&format!(r#"data-label-{state}="{label}""#)));
        }
        assert!(
            deploy.contains(&format!(r#"<span data-icon-label>{idle}</span>"#)),
            "initial label must match the idle label restored by the script"
        );
        let fallback = html
            .split_once("<noscript>")
            .expect("synchronous deploy must have a noscript fallback")
            .1
            .split_once("</noscript>")
            .unwrap()
            .0;
        assert!(
            fallback.contains(r#"<form method="post" action="/admin/servers/sb/deploy""#),
            "noscript deployment must POST to the matching server"
        );
        assert!(fallback.contains(r#"<button type="submit""#));
        assert!(fallback.contains(&format!(r#"<span data-icon-label>{idle}</span>"#)));
        assert!(
            html.contains(r#"id="deploy-log""#),
            "live deploy log pane must be present"
        );
        assert!(
            html.contains(r#"src="/admin/assets/admin.js?v="#),
            "external admin.js (CSP-safe SSE wiring) must be loaded"
        );
    }
}

#[tokio::test]
async fn server_detail_renders_live_monitoring_when_deploy_is_in_flight() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let srv_id = ServerId("sb-live".into());
    s.inv
        .add_server(&Server {
            id: srv_id.clone(),
            address: "203.0.113.8".into(),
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

    let _guard = vpnctld::wizard_bootstrap::DeployGuard::try_acquire("sb-live")
        .expect("must acquire deploy permit to simulate in-flight deploy");

    let app = router(s);
    let html = fetch_html(app, "/admin/servers/sb-live").await;

    assert!(
        html.contains(r#"id="deployment-status""#),
        "deploy status panel must be present while a deploy is in flight: {html}"
    );
    assert!(
        html.contains(r#"data-deploy-state="running""#),
        "in-flight deploy must render an explicit running state: {html}"
    );
    assert!(
        html.contains(r#"data-deploy-can-start="false""#),
        "in-flight deploy must not offer another start: {html}"
    );
    assert!(
        !html.contains(r#"data-reload-after="5""#),
        "deploy status must poll the single panel instead of reloading the page: {html}"
    );
    assert!(
        !html.contains("data-sse-autostart"),
        "viewing an in-flight deploy must not open the deploy SSE, which queues another deploy: {html}"
    );
    assert!(
        html.contains("disabled") && html.contains("is-loading"),
        "deploy button must be disabled and loading when in flight: {html}"
    );
    assert!(
        !html.contains("id=\"pending-deploy-banner\""),
        "pending-deploy-banner should not be shown while active deploy is running"
    );
}

#[tokio::test]
async fn admin_server_deploy_bootstraps_keys_but_keeps_pending_on_failure() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    s.inv
        .add_server(&Server {
            id: ServerId("wg-node".into()),
            address: "198.51.100.5".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("amneziawg".into())],
            enabled_protocols: vec![ProtocolId("wireguard".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    s.inv
        .add_user(&User {
            id: UserId("wg-user".into()),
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
    s.inv
        .grant(&UserId("wg-user".into()), &ServerId("wg-node".into()))
        .await
        .unwrap();
    s.inv
        .audit(
            "admin",
            "user.grant",
            Some("wg-user"),
            Some(&serde_json::json!({ "server": "wg-node" })),
        )
        .await
        .unwrap();
    let app = router(s);
    let before = inv
        .list_server_secrets(&ServerId("wg-node".into()))
        .await
        .unwrap();
    assert!(!before.contains_key("wireguard.server_public_key"));
    assert!(!before.contains_key("wireguard.server_private_key"));

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/wg-node/deploy"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    let after = inv
        .list_server_secrets(&ServerId("wg-node".into()))
        .await
        .unwrap();
    let pub_ = after.get("wireguard.server_public_key").expect("pubkey");
    let priv_ = after.get("wireguard.server_private_key").expect("private");
    assert_eq!(pub_.len(), 44, "WG pubkey is 44 b64 chars");
    assert_eq!(priv_.len(), 44);
    assert!(pub_.ends_with('='));
    assert!(priv_.ends_with('='));
    assert_ne!(pub_, priv_, "pub != priv");

    let audit = inv.recent_audit(5).await.unwrap();
    let row = audit
        .iter()
        .find(|a| {
            matches!(
                a.action.as_str(),
                "server.deploy.skipped" | "server.deploy.failed"
            )
        })
        .expect("failed/skipped deploy audit row");
    assert!(
        audit.iter().all(|a| a.action != "server.deploy"),
        "a skipped SSH push must not clear pending-deploy state"
    );
    assert!(
        inv.server_pending_deploy(&ServerId("wg-node".into()))
            .await
            .unwrap(),
        "failed/skipped deploy must leave the granted server pending"
    );
    let payload = row
        .payload
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_default();
    assert!(
        payload.contains("wireguard.server_private_key"),
        "deploy audit payload should record the minted WG key; got {payload}"
    );
}

#[tokio::test]
async fn admin_server_deploy_idempotent_re_click_no_dup_keys() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    s.inv
        .add_server(&Server {
            id: ServerId("wg-idem".into()),
            address: "198.51.100.5".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("amneziawg".into())],
            enabled_protocols: vec![ProtocolId("wireguard".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    let app = router(s);

    app.clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/wg-idem/deploy"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let first_pub = inv
        .list_server_secrets(&ServerId("wg-idem".into()))
        .await
        .unwrap()
        .get("wireguard.server_public_key")
        .unwrap()
        .clone();

    app.oneshot(
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/wg-idem/deploy"),
        )
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
    let second_pub = inv
        .list_server_secrets(&ServerId("wg-idem".into()))
        .await
        .unwrap()
        .get("wireguard.server_public_key")
        .unwrap()
        .clone();
    assert_eq!(
        first_pub, second_pub,
        "deploy must be idempotent — re-clicking when keys exist must NOT rotate them"
    );
}

#[tokio::test]
async fn admin_server_detail_deploy_caption_describes_applying_settings() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.add_server(&Server {
        id: ServerId("deploysrv".into()),
        address: "203.0.113.9".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    let app = router(s);
    let html = fetch_html(app, "/admin/servers/deploysrv").await;

    let button = html
        .split_once(r#"<button id="deploy-button""#)
        .unwrap()
        .1
        .split_once('>')
        .unwrap()
        .0;
    let caption = button
        .split_once(r#"title=""#)
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    assert_eq!(
        caption,
        "Applies saved settings and user access, installs required software, and restarts VPN services. Follow the result in the status panel and log.",
        "deploy button must describe its effects and where to see the result"
    );
    for internal_name in ["ensure_installed", "apply_config"] {
        assert!(!caption.contains(internal_name));
    }
    assert!(
        !html.contains("Mints missing keys for every enabled protocol."),
        "deploy help must cover the full configuration update"
    );
}

#[tokio::test]
async fn admin_server_detail_has_delete_link() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let html = fetch_html(router(s), "/admin/servers/s0/setup").await;
    assert!(
        html.contains(r#"href="/admin/servers/s0/delete-confirm""#),
        "server-detail must link to the delete-confirm page"
    );
}

#[tokio::test]
async fn admin_server_set_reality_config_saves_valid_port_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&reality_naive_server("cdn"))
        .await
        .unwrap();

    let html = fetch_html(router(s.clone()), "/admin/servers/cdn/protocols").await;
    assert!(
        html.contains(r#"action="/admin/servers/cdn/reality-config""#),
        "reality config form must POST to the right route"
    );

    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/cdn/reality-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("listen_port=8443"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let sid = vpnctl_core::ServerId("cdn".into());
    assert_eq!(
        s.inv
            .get_server_secret(&sid, "vless.listen_port")
            .await
            .unwrap()
            .as_deref(),
        Some("8443")
    );
    assert!(
        s.inv
            .recent_audit(10)
            .await
            .unwrap()
            .iter()
            .any(|e| e.action == "server.reality.set" && e.target.as_deref() == Some("cdn")),
        "audit row server.reality.set must land"
    );
}

#[tokio::test]
async fn admin_server_set_reality_config_rejects_zero_with_single_prefix() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&reality_naive_server("cdn"))
        .await
        .unwrap();
    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/cdn/reality-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("listen_port=0"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body.starts_with("vpnctl admin: invalid REALITY listen port"),
        "copy contract (single prefix): {body:?}"
    );
    assert!(
        !body.starts_with("vpnctl admin: vpnctl admin:"),
        "doubled prefix regressed: {body:?}"
    );
    assert_eq!(
        s.inv
            .get_server_secret(&vpnctl_core::ServerId("cdn".into()), "vless.listen_port")
            .await
            .unwrap(),
        None
    );
}

const ROUTING_FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn routing_server(
    id: &str,
    address: &str,
    fingerprint: Option<&str>,
    jump_via: Option<&str>,
) -> Server {
    Server {
        id: ServerId(id.into()),
        address: address.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: fingerprint.map(str::to_owned),
        hoster: "generic".into(),
        jump_via: jump_via.map(|id| ServerId(id.into())),
        usage_coefficient: 1.0,
    }
}

async fn post_routing_policy(app: axum::Router, id: &str, body: &str) -> axum::response::Response {
    app.oneshot(
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri(format!("/admin/servers/{id}/routing-policy"))
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(body.to_owned()))
        .unwrap(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn admin_server_setup_renders_routing_policy_role_and_jump_options() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&routing_server("edge", "10.0.0.1", Some(ROUTING_FP), None))
        .await
        .unwrap();
    s.inv
        .add_server(&routing_server(
            "bastion",
            "10.0.0.2",
            Some(ROUTING_FP),
            None,
        ))
        .await
        .unwrap();
    let bastion = ServerId("bastion".into());
    s.inv
        .set_server_hoster(&bastion, "Example Hosting")
        .await
        .unwrap();
    s.inv
        .set_server_display_name(&bastion, Some("Relay <&> West"))
        .await
        .unwrap();

    let app = router(s);
    let html = fetch_html(app.clone(), "/admin/servers/edge/setup").await;
    assert!(
        html.contains(r#"action="/admin/servers/edge/routing-policy""#),
        "routing-policy form action must render"
    );
    assert!(html.contains(r#"name="role""#));
    assert!(html.contains(r#"value="vpn-exit""#));
    assert!(html.contains(r#"value="workload-only""#));
    assert!(html.contains(r#"name="jump_via""#));
    assert!(html.contains(r#"value="" selected"#));
    let jump_options = html
        .split_once(r#"name="jump_via""#)
        .unwrap()
        .1
        .split_once("</select>")
        .unwrap()
        .0;
    assert!(jump_options.contains(r#"value="bastion">Example Hosting · 10.0.0.2 · Name in panel · Relay &lt;&amp;&gt; West</option>"#));
    assert!(!jump_options.contains(r#"value="edge""#));
    let russian = fetch_html_with_cookie(app, "/admin/servers/edge/setup", "vpnctl_lang=ru").await;
    assert!(russian.contains(r#"for="jump-via">SSH-посредник</label>"#));
}

#[tokio::test]
async fn admin_server_routing_policy_post_requires_role_and_jump_fields() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let sid = ServerId("edge".into());
    s.inv
        .add_server(&routing_server("edge", "10.0.0.1", Some(ROUTING_FP), None))
        .await
        .unwrap();

    for body in ["jump_via=", "role=vpn-exit"] {
        let resp = post_routing_policy(router(s.clone()), "edge", body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "body: {body}");
    }
    assert_eq!(
        s.inv.get_server_role(&sid).await.unwrap(),
        vpnctl_inventory::ServerRole::VpnExit
    );
    assert_eq!(
        s.inv.get_server(&sid).await.unwrap().unwrap().jump_via,
        None
    );
    assert!(
        s.inv
            .recent_audit(10)
            .await
            .unwrap()
            .iter()
            .all(|entry| entry.action != "server.routing_policy.set")
    );
}

#[tokio::test]
async fn admin_server_routing_policy_rejects_workload_only_with_grants() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let sid = ServerId("edge".into());
    s.inv
        .add_server(&routing_server("edge", "10.0.0.1", Some(ROUTING_FP), None))
        .await
        .unwrap();
    s.inv
        .add_user(&User {
            id: UserId("alice".into()),
            uuid: "00000000-0000-0000-0000-000000000123".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
    s.inv.grant(&UserId("alice".into()), &sid).await.unwrap();

    let resp = post_routing_policy(router(s.clone()), "edge", "role=workload-only&jump_via=").await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        s.inv.get_server_role(&sid).await.unwrap(),
        vpnctl_inventory::ServerRole::VpnExit
    );
    assert_eq!(
        s.inv.get_server(&sid).await.unwrap().unwrap().jump_via,
        None
    );
    assert!(
        s.inv
            .recent_audit(10)
            .await
            .unwrap()
            .iter()
            .all(|entry| entry.action != "server.routing_policy.set")
    );
}

#[tokio::test]
async fn admin_server_routing_policy_sets_role_and_jump_once() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let sid = ServerId("edge".into());
    s.inv
        .add_server(&routing_server("edge", "10.0.0.1", Some(ROUTING_FP), None))
        .await
        .unwrap();
    s.inv
        .add_server(&routing_server(
            "bastion",
            "10.0.0.2",
            Some(ROUTING_FP),
            None,
        ))
        .await
        .unwrap();
    let body = "role=workload-only&jump_via=bastion";

    let resp = post_routing_policy(router(s.clone()), "edge", body).await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap(),
        "/admin/servers/edge/setup#routing-policy"
    );
    assert_eq!(
        s.inv.get_server_role(&sid).await.unwrap(),
        vpnctl_inventory::ServerRole::WorkloadOnly
    );
    assert_eq!(
        s.inv.get_server(&sid).await.unwrap().unwrap().jump_via,
        Some(ServerId("bastion".into()))
    );
    let audit = s.inv.recent_audit(10).await.unwrap();
    let entry = audit
        .iter()
        .find(|entry| entry.action == "server.routing_policy.set")
        .expect("routing-policy mutation must be audited");
    assert_eq!(entry.actor, "admin");
    assert_eq!(entry.target.as_deref(), Some("edge"));
    let payload = entry.payload.as_ref().unwrap();
    assert_eq!(payload["old_role"], "vpn-exit");
    assert_eq!(payload["new_role"], "workload-only");
    assert_eq!(payload["old_jump_via"], serde_json::Value::Null);
    assert_eq!(payload["new_jump_via"], "bastion");
    let audit_count = audit
        .iter()
        .filter(|entry| entry.action == "server.routing_policy.set")
        .count();
    assert_eq!(audit_count, 1, "one mutation must write one audit row");

    let repeat = post_routing_policy(router(s.clone()), "edge", body).await;
    assert_eq!(repeat.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        s.inv
            .recent_audit(10)
            .await
            .unwrap()
            .iter()
            .filter(|entry| entry.action == "server.routing_policy.set")
            .count(),
        audit_count,
        "repeating the same policy must not add audit spam"
    );
}

#[tokio::test]
async fn admin_server_routing_policy_rejects_invalid_routes_unchanged() {
    for (case, target_fp, jump_fp, jump_via) in [
        (
            "invalid target fingerprint",
            Some("invalid"),
            Some(ROUTING_FP),
            "bastion",
        ),
        (
            "invalid jump fingerprint",
            Some(ROUTING_FP),
            Some("invalid"),
            "bastion",
        ),
        ("self", Some(ROUTING_FP), Some(ROUTING_FP), "edge"),
        ("nested", Some(ROUTING_FP), Some(ROUTING_FP), "nested"),
        (
            "missing target fingerprint",
            None,
            Some(ROUTING_FP),
            "bastion",
        ),
        (
            "missing jump fingerprint",
            Some(ROUTING_FP),
            None,
            "bastion",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let sid = ServerId("edge".into());
        s.inv
            .add_server(&routing_server("hop0", "10.0.0.3", Some(ROUTING_FP), None))
            .await
            .unwrap();
        s.inv
            .add_server(&routing_server("bastion", "10.0.0.2", jump_fp, None))
            .await
            .unwrap();
        s.inv
            .add_server(&routing_server("nested", "10.0.0.4", jump_fp, Some("hop0")))
            .await
            .unwrap();
        s.inv
            .add_server(&routing_server("edge", "10.0.0.1", target_fp, None))
            .await
            .unwrap();

        let resp = post_routing_policy(
            router(s.clone()),
            "edge",
            &format!("role=workload-only&jump_via={jump_via}"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "case: {case}");
        assert_eq!(
            s.inv.get_server_role(&sid).await.unwrap(),
            vpnctl_inventory::ServerRole::VpnExit,
            "case: {case}"
        );
        assert_eq!(
            s.inv.get_server(&sid).await.unwrap().unwrap().jump_via,
            None,
            "case: {case}"
        );
        assert!(
            s.inv
                .recent_audit(10)
                .await
                .unwrap()
                .iter()
                .all(|entry| entry.action != "server.routing_policy.set"),
            "case: {case}"
        );
    }
}

#[tokio::test]
async fn admin_server_set_reality_config_rejects_naive_collision_at_save_time() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&reality_naive_server("cdn"))
        .await
        .unwrap();
    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/cdn/reality-config")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("listen_port="))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        body.starts_with("vpnctl admin: "),
        "copy contract (single prefix): {body:?}"
    );
    assert!(
        body.contains("port conflict on tcp/443"),
        "port-conflict copy expected: {body:?}"
    );
    assert!(
        s.inv
            .get_server_secret(&vpnctl_core::ServerId("cdn".into()), "vless.listen_port")
            .await
            .unwrap()
            .is_none(),
        "nothing may persist on rejection"
    );
}

fn client_detour_server(id: &str) -> Server {
    routing_server(id, &format!("{id}.example.com"), None, None)
}

#[tokio::test]
async fn admin_server_client_detour_section_renders() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&client_detour_server("target"))
        .await
        .unwrap();
    s.inv
        .add_server(&client_detour_server("entry"))
        .await
        .unwrap();
    let entry = ServerId("entry".into());
    s.inv
        .set_server_display_name(&entry, Some("Entry North"))
        .await
        .unwrap();
    s.inv
        .set_client_detour_via_as("test", &ServerId("target".into()), Some(&entry))
        .await
        .unwrap();

    let html = fetch_html(router(s), "/admin/servers/target/setup").await;
    assert!(
        html.contains(r#"action="/admin/servers/target/client-detour""#),
        "client detour form action must render"
    );
    assert!(
        html.contains(r#"name="client_detour_via""#),
        "select name must be client_detour_via"
    );
    let options = html
        .split_once(r#"name="client_detour_via""#)
        .unwrap()
        .1
        .split_once("</select>")
        .unwrap()
        .0;
    assert!(options.contains(
        r#"value="entry" selected>entry.example.com · Name in panel · Entry North</option>"#
    ));
    assert!(!options.contains(r#"value="target""#));
    assert!(
        html.contains("Client entry"),
        "English section copy contract"
    );
}

#[tokio::test]
async fn admin_server_client_detour_sets_clears_and_audits() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&client_detour_server("s1")).await.unwrap();
    s.inv.add_server(&client_detour_server("s2")).await.unwrap();

    let sid1 = ServerId("s1".into());
    let sid2 = ServerId("s2".into());

    assert_eq!(s.inv.client_detour_via(&sid1).await.unwrap(), None);

    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s1/client-detour")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("client_detour_via=s2"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap(),
        "/admin/servers/s1/setup#client-detour"
    );
    assert_eq!(
        s.inv.client_detour_via(&sid1).await.unwrap(),
        Some(sid2.clone())
    );

    let audit = s.inv.recent_audit(10).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.action == "server.client_detour.set" && e.target.as_deref() == Some("s1")),
        "audit row server.client_detour.set must land"
    );

    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s1/client-detour")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("client_detour_via="))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(s.inv.client_detour_via(&sid1).await.unwrap(), None);
}

#[tokio::test]
async fn admin_server_client_detour_validates_required_field() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&client_detour_server("s1")).await.unwrap();

    let resp = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s1/client-detour")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("other_field=val"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_server_client_detour_rejects_invalid_detour_error() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv.add_server(&client_detour_server("s1")).await.unwrap();

    let resp = router(s.clone())
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s1/client-detour")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("client_detour_via=s1"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        s.inv
            .client_detour_via(&ServerId("s1".into()))
            .await
            .unwrap(),
        None,
        "detour policy must remain unmutated on rejection"
    );
}

#[tokio::test]
async fn admin_server_client_detour_404_on_missing_server() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let resp = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/no-such/client-detour")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("client_detour_via=s2"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
