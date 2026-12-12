use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use sqlx::Connection;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, Server, ServerId, UserId};
use vpnctld::router;

use super::common::*;

#[tokio::test]
async fn admin_servers_empty_state_points_at_wizard() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/servers").await;

    assert!(html.contains("No servers yet"), "empty-state copy missing");
    let empty = html.split_once("No servers yet. ").unwrap().1;
    assert!(empty.starts_with(r#"<a href="/admin/servers/new">Start the setup wizard</a>"#));
    assert!(
        !html.contains("vpnctl bootstrap"),
        "empty-state must not instruct a CLI command"
    );
    assert!(
        !html.contains(r#"class="ed-server""#),
        "server cards must not render on empty inventory"
    );
}

#[tokio::test]
async fn admin_servers_registration_shows_setup_prerequisite_below_form() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for (lang, help) in [
        (
            "en",
            "After registration, open the server’s Setup tab and install the SSH key. Verify the connection before granting users access.",
        ),
        (
            "ru",
            "После регистрации откройте вкладку «Настройка» сервера и установите SSH-ключ. Прежде чем выдавать доступ пользователям, проверьте подключение.",
        ),
    ] {
        let html = fetch_html_with_cookie(
            app.clone(),
            "/admin/servers",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let (form, below) = html
            .split_once(r#"action="/admin/servers/quick-add""#)
            .unwrap()
            .1
            .split_once("</form>")
            .unwrap();
        assert!(
            form.split_once('>')
                .unwrap()
                .0
                .contains(r#"aria-describedby="quick-add-help""#)
        );
        assert_eq!(html.matches(r#"id="quick-add-help""#).count(), 1);
        let note = below.split_once("</details>").unwrap().0;
        assert!(
            note.contains(&format!(
                r#"<p class="ed-form-hint" id="quick-add-help">{help}</p>"#
            )),
            "{lang} registration help must be visible inside the expanded form disclosure"
        );
    }
}

#[tokio::test]
async fn admin_servers_renders_one_card_per_server_with_user_counts() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 3, 2, &[(0, 0), (1, 0), (0, 1)]).await;

    let app = router(s);
    let html = fetch_html(app, "/admin/servers").await;

    assert!(
        html.contains(r#"<table class="ed-grid">"#),
        "servers list must render the dense inventory table"
    );
    assert_eq!(
        html.matches(r#"class="ed-grid__id""#).count(),
        3,
        "expected three server rows (one ed-grid__id link each)"
    );
    assert!(
        html.contains("3 <em>servers</em>"),
        "page header should announce 3 servers"
    );
    for id in ["s0", "s1", "s2"] {
        assert!(html.contains(id), "server id {id} missing from html");
    }
    for addr in ["10.0.0.0:22", "10.0.0.1:22", "10.0.0.2:22"] {
        assert!(html.contains(addr), "address {addr} missing");
    }
    assert!(
        html.contains("<b>2</b> users"),
        "s0 should show 2 users granted access"
    );
    assert!(
        html.contains("<b>1</b> user"),
        "s1 should show 1 user (singular form)"
    );
    assert!(
        html.contains("<b>0</b> users"),
        "s2 should show 0 users granted access"
    );
}

#[tokio::test]
async fn admin_servers_renders_deploy_all_button() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 0, &[]).await;
    let html = fetch_html(router(s), "/admin/servers").await;
    assert!(
        html.contains(r#"data-sse-url="/admin/servers/deploy-all/sse""#),
        "deploy-all button must carry the SSE trigger URL"
    );
    assert!(
        html.contains("deploy all servers"),
        "deploy-all button label drifted"
    );
    assert!(
        html.contains(r#"id="deploy-log""#),
        "deploy-all needs a live log pane"
    );
}

#[tokio::test]
async fn run_deploy_all_streams_terminal_error_with_per_server_failures() {
    use tokio_stream::StreamExt;
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 0, &[]).await;
    let servers = s.inv.list_servers().await.unwrap();
    let key = dir.path().join("nope-id_ed25519");
    let stream = vpnctld::wizard_bootstrap::run_deploy_all(
        servers,
        s.inv.clone(),
        std::sync::Arc::clone(&s.registry),
        key,
    );
    tokio::pin!(stream);
    let mut events = Vec::new();
    while let Some(ev) = stream.next().await {
        events.push(ev);
    }
    match events.last() {
        Some(vpnctld::wizard_bootstrap::BootstrapEvent::Error { phase, message }) => {
            assert_eq!(*phase, "done");
            assert!(
                message.contains("failed:"),
                "summary must name failures: {message}"
            );
        }
        other => panic!("expected terminal Error, got {other:?}"),
    }
    let joined: String = events
        .iter()
        .filter_map(|e| match e {
            vpnctld::wizard_bootstrap::BootstrapEvent::Step { message, .. } => {
                Some(message.clone())
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("✗ s0"),
        "s0 failure must be reported: {joined}"
    );
    assert!(
        joined.contains("failed:"),
        "summary must report failures: {joined}"
    );
}

#[tokio::test]
async fn admin_servers_header_singular_for_one_server() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;

    let app = router(s);
    let html = fetch_html(app, "/admin/servers").await;

    assert!(
        html.contains("1 <em>server</em>"),
        "expected singular 'server' in page header"
    );
    assert!(
        !html.contains("1 <em>servers</em>"),
        "must not pluralise when count is 1"
    );
}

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
async fn server_quick_add_rejects_control_chars_in_address() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    for (encoded_addr, label) in [
        ("198%0A.51.100.1", "embedded newline in middle"),
        ("198%0D.51.100.1", "embedded CR"),
        ("198%09.51.100.1", "embedded tab"),
        ("host%20with%20space", "embedded space"),
        (
            "evil%3B%20rm%20-rf%20%2F",
            "shell-metachar injection attempt",
        ),
    ] {
        let body = format!("id=test&address={encoded_addr}&ssh_port=22");
        let mut req = Request::builder()
            .method("POST")
            .uri("/admin/servers/quick-add")
            .header("content-type", "application/x-www-form-urlencoded");
        req = add_same_origin(req);
        let resp = app
            .clone()
            .oneshot(req.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "quick-add MUST 400 on {label} in address"
        );
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body_bytes).unwrap();
        assert!(
            text.contains("invalid address"),
            "error must call out 'invalid address': {text}"
        );
    }
}

#[tokio::test]
async fn admin_servers_index_links_to_wizard() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/servers").await;
    assert!(
        html.contains("/admin/servers/new"),
        "servers list must link to the wizard; got {}",
        &html[..html.len().min(800)]
    );
    assert!(
        html.contains("add server"),
        "wizard CTA copy missing on /admin/servers"
    );
}

#[tokio::test]
async fn admin_servers_list_link_to_detail_page() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let html = fetch_html(router(s), "/admin/servers").await;
    assert!(
        html.contains(r#"href="/admin/servers/s0""#),
        "server card headline must link to detail page"
    );
}

#[tokio::test]
async fn admin_server_quick_add_registers_with_default_protocols() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/quick-add")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("id=fra-01&address=203.0.113.7&ssh_port=2222"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let srv = inv
        .get_server(&vpnctl_core::ServerId("fra-01".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(srv.address, "203.0.113.7");
    assert_eq!(srv.ssh_port, 2222);
    assert_eq!(srv.kernels.len(), 1);
    assert_eq!(srv.kernels[0].0, "sing-box");
    let pids: Vec<&str> = srv.enabled_protocols.iter().map(|p| p.0.as_str()).collect();
    assert_eq!(pids, ["vless+reality"]);
    assert_eq!(
        inv.get_server_secret(&srv.id, "vless.sni")
            .await
            .unwrap()
            .as_deref(),
        Some("ozon.ru"),
    );
    assert_eq!(
        inv.get_server_secret(&srv.id, "vless.fp")
            .await
            .unwrap()
            .as_deref(),
        Some("chrome"),
    );
    assert!(
        inv.get_server_secret(&srv.id, vpnctl_kernels::USER_BANDWIDTH_KEY)
            .await
            .unwrap()
            .is_none(),
    );
}

#[tokio::test]
async fn admin_server_quick_add_defaults_cover_hostnames_ipv6_and_ssh_collision() {
    for (address, ssh_port, expected) in [
        ("vpn.example.org", 22, vec!["vless+reality"]),
        ("2001%3Adb8%3A%3A42", 22, vec!["vless+reality"]),
        ("198.51.100.42", 443, vec![]),
    ] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let inv = s.inv.clone();
        let response = router(s)
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/servers/quick-add")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from(format!(
                    "id=fixture&address={address}&ssh_port={ssh_port}"
                )))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let server = inv
            .get_server(&vpnctl_core::ServerId("fixture".into()))
            .await
            .unwrap()
            .unwrap();
        let protocols: Vec<_> = server
            .enabled_protocols
            .iter()
            .map(|p| p.0.as_str())
            .collect();
        assert_eq!(protocols, expected);
        let audit = inv.recent_audit(10).await.unwrap();
        let entry = audit
            .iter()
            .find(|e| e.action == "server.quick_add")
            .unwrap();
        assert_eq!(
            entry.payload.as_ref().unwrap()["protocols"],
            serde_json::json!(expected)
        );
    }
}

#[tokio::test]
async fn admin_server_quick_add_id_policy_matches_error_text() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);

    let post = |id_addr: &'static str| {
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/quick-add")
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(id_addr))
        .unwrap()
    };

    let resp = app
        .clone()
        .oneshot(post("id=Fra-01&address=203.0.113.8"))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "mixed-case server id must be accepted (the error text always promised A-Z)"
    );
    assert!(
        inv.get_server(&vpnctl_core::ServerId("Fra-01".into()))
            .await
            .unwrap()
            .is_some()
    );

    let resp = app
        .clone()
        .oneshot(post("id=x&address=203.0.113.9"))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "1-char server id must be accepted"
    );

    let resp = app
        .clone()
        .oneshot(post("id=bad%20id&address=203.0.113.10"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    for bad_id in [
        "..",
        "srv..01",
        ".leadingdot",
        "trailingdot.",
        "-leadingdash",
        "trailingdash-",
        "_leadingunderscore",
        "trailingunderscore_",
        "slash/in/id",
    ] {
        let body = format!("id={bad_id}&address=203.0.113.10");
        let resp = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/servers/quick-add")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from(body))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "server id {bad_id:?} must be rejected"
        );
    }
    let long = format!("id={}&address=203.0.113.11", "a".repeat(65));
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/quick-add")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(long))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "65-char id must 400"
    );
}

#[tokio::test]
async fn admin_server_quick_add_rejects_duplicate_id() {
    use vpnctl_core::{KernelId, Server, ServerId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&Server {
            id: ServerId("dup".into()),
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
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/quick-add")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("id=dup&address=198.51.100.5&ssh_port=22"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("already exists"),
        "duplicate id must surface 'already exists' wording"
    );
}

#[tokio::test]
async fn admin_server_quick_add_rejects_duplicate_address() {
    use vpnctl_core::{KernelId, Server, ServerId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    inv.add_server(&Server {
        id: ServerId("us".into()),
        address: "130.94.19.7".into(),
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
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/quick-add")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("id=us1&address=130.94.19.7&ssh_port=22"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let txt = std::str::from_utf8(&body).unwrap();
    assert!(
        txt.contains("already registered to server 'us'"),
        "dup-address 400 must name the clashing server id, got: {txt}"
    );
    assert!(
        inv.get_server(&ServerId("us1".into()))
            .await
            .unwrap()
            .is_none(),
        "duplicate-address server must not be registered"
    );
}

#[tokio::test]
async fn admin_servers_renders_update_all_kernels_button() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 0, &[]).await;
    let html = fetch_html(router(s), "/admin/servers").await;
    assert!(
        html.contains(r#"data-sse-url="/admin/servers/update-kernels-all/sse""#),
        "update-all-kernels button must carry the fleet-wide SSE trigger URL"
    );
    assert!(
        html.contains(r#"id="update-kernels-log""#),
        "update-all-kernels needs its own live log pane"
    );
    assert!(
        html.contains("update all kernels") || html.contains("обновить все ядра"),
        "update-all-kernels button label drifted"
    );
}

#[tokio::test]
async fn servers_update_kernels_all_sse_cross_site_is_403() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/update-kernels-all/sse")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "cross-site update-kernels-all SSE trigger must be refused"
    );
}

#[tokio::test]
async fn admin_server_delete_confirm_page_shows_form_and_grant_count() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 2, &[(0, 0), (1, 0)]).await;
    let html = fetch_html(router(s), "/admin/servers/s0/delete-confirm").await;
    assert!(
        html.contains(r#"action="/admin/servers/s0/delete""#),
        "confirm form must POST to the delete route"
    );
    assert!(
        html.contains(r#"name="confirm""#),
        "retype-to-confirm input must be present"
    );
    assert!(
        html.contains("2 grant(s)"),
        "must disclose the exact cascade grant count (2)"
    );
    assert!(!html.contains("This server is the Telegram alert relay"));
}

#[tokio::test]
async fn admin_server_delete_confirm_translates_warnings_and_controls() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 2, &[(0, 0), (1, 0)]).await;
    s.inv
        .set_telegram_config(
            Some("1234567890:ABCDEFghijklmn"),
            Some("987654321"),
            Some("s0"),
        )
        .await
        .unwrap();
    let app = router(s);
    let en = fetch_html(app.clone(), "/admin/servers/s0/delete-confirm").await;
    let ru =
        fetch_html_with_cookie(app, "/admin/servers/s0/delete-confirm", "vpnctl_lang=ru").await;
    for (english, russian) in [
        ("back to server", "назад к серверу"),
        ("  ·  delete", "  ·  удаление"),
        (
            "delete <em>s0</em> — really?",
            "удалить <em>s0</em> — точно?",
        ),
        ("Drops the server (", "Удаляет сервер ("),
        (") from the inventory.", ") из инвентаря."),
        ("2 grant(s)", "2 разрешений доступа"),
        (
            "cascade-delete — those users lose this server from their subscription on the next pull.",
            "удаляются каскадно — эти пользователи потеряют сервер в подписке при следующем обновлении.",
        ),
        ("Secrets", "Секреты"),
        (
            "are deleted — re-adding the server later generates BRAND-NEW ones.",
            "удаляются — при повторном добавлении сервера будут созданы НОВЫЕ.",
        ),
        (
            "Protocols, kernels, probe history + alerts also cascade.",
            "Протоколы, ядра, история проверок и алерты тоже удаляются.",
        ),
        (
            "If another server uses this one as a ProxyJump host, that link is cleared.",
            "Если другой сервер использует этот как ProxyJump, эта связь будет сброшена.",
        ),
        (
            "The sing-box on the node itself is NOT touched",
            "Сам sing-box на ноде НЕ затрагивается",
        ),
        (
            "if the VPS stays running, stop or remove sing-box through the hosting provider",
            "если VPS продолжает работать, останови или удали sing-box через консоль хостера.",
        ),
        (
            "This server is the Telegram alert relay",
            "Этот сервер пересылает алерты в Telegram",
        ),
        (
            "Settings → Notifications → egress",
            "Настройки → Уведомления → выход",
        ),
        (
            "Deleting it breaks every alert send until you pick another relay or clear the setting.",
            "После удаления отправка всех алертов перестанет работать, пока ты не выберешь другой сервер или не очистишь настройку.",
        ),
        ("Type the server-id ", "Введи ID сервера "),
        (
            "in the box below to confirm. Exact match — copy/paste counts.",
            "в поле ниже для подтверждения. Нужно точное совпадение — можно скопировать и вставить.",
        ),
        ("confirm id", "подтверди ID"),
        (
            "Delete server s0 from the inventory permanently",
            "Удалить сервер s0 из инвентаря навсегда",
        ),
        ("delete forever", "удалить навсегда"),
        ("cancel", "отмена"),
    ] {
        assert!(en.contains(english), "missing English copy: {english}");
        assert!(ru.contains(russian), "missing Russian copy: {russian}");
        assert!(!ru.contains(english), "untranslated copy: {english}");
    }
    for html in [&en, &ru] {
        assert!(html.contains(r#"action="/admin/servers/s0/delete""#));
        assert!(html.contains(r#"name="confirm" required="required""#));
    }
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
async fn admin_server_delete_client_entry_returns_conflict_with_targets() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 3, 1, &[(0, 0), (0, 1)]).await;
    let entry = ServerId("s0".into());
    for id in ["s1", "s2"] {
        s.inv
            .set_client_detour_via_as("admin", &ServerId(id.into()), Some(&entry))
            .await
            .unwrap();
    }
    let before = s.inv.recent_audit(100).await.unwrap().len();
    // The deploy guard is process-wide and other tests in this binary deploy
    // "s0" too; retry while one of them holds it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let body = loop {
        let resp = router(s.clone())
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/servers/s0/delete")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from("confirm=s0"))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(body.to_vec()).unwrap();
        if !body.contains("deploy in flight") || std::time::Instant::now() > deadline {
            break body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    assert!(body.contains("s1, s2"), "{body}");
    assert!(s.inv.get_server(&entry).await.unwrap().is_some());
    assert_eq!(s.inv.users_for_server(&entry).await.unwrap().len(), 1);
    assert_eq!(s.inv.recent_audit(100).await.unwrap().len(), before);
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

#[tokio::test]
async fn admin_server_delete_under_write_lock_returns_pending_then_finishes() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    // Process-wide deploy guards make short generic ids ("s0") collide with
    // other tests in this binary; the pending flow gets its own synthetic id.
    let target_id = "del-pending-lock-7f3a";
    let target = ServerId(target_id.into());
    s.inv
        .add_server(&Server {
            id: target.clone(),
            address: "203.0.113.231".into(),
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

    // A second connection takes the single SQLite writer slot, so the app
    // pool cannot complete a `remove_server` until this transaction ends.
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(dir.path().join("inv.db"))
        .create_if_missing(false);
    let mut lock_conn = sqlx::sqlite::SqliteConnection::connect_with(&options)
        .await
        .unwrap();
    let lock = lock_conn.begin_with("BEGIN IMMEDIATE").await.unwrap();

    let app = router(s.clone());
    let delete_path = format!("/admin/servers/{target_id}/delete");
    let confirm_path = format!("/admin/servers/{target_id}/delete-confirm?deletion=pending");
    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri(delete_path.as_str())
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(format!("confirm={target_id}")))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "delete under a held inventory write lock must queue as pending, not fail"
    );
    assert_eq!(
        resp.headers()
            .get("location")
            .and_then(|value| value.to_str().ok()),
        Some(confirm_path.as_str()),
        "pending delete must redirect to the pending confirm page"
    );
    // While the lock is still held the confirm page explains the queued
    // delete instead of pretending the server is already gone.
    let pending = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(confirm_path.as_str())
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    lock.rollback().await.unwrap();
    lock_conn.close().await.unwrap();

    assert_eq!(
        pending.status(),
        StatusCode::OK,
        "pending confirm page must render while the write lock is held"
    );
    let bytes = pending.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        html.contains("data-server-delete-pending"),
        "pending confirm page must carry data-server-delete-pending: {html}"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(confirm_path.as_str())
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if resp.status() == StatusCode::SEE_OTHER {
            assert_eq!(
                resp.headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok()),
                Some("/admin/servers"),
                "finished pending delete must land on the servers list"
            );
            break;
        }
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "pending confirm page returned {status} after the lock was released: {html}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "queued delete did not finish within 15s after the lock was released: {html}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    assert!(
        s.inv.get_server(&target).await.unwrap().is_none(),
        "pending delete must remove the server once the lock is gone"
    );
    let removed: Vec<_> = s
        .inv
        .recent_audit(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| {
            entry.action == "server.remove" && entry.target.as_deref() == Some(target_id)
        })
        .collect();
    assert_eq!(
        removed.len(),
        1,
        "pending delete must write exactly one server.remove audit row"
    );
}

#[tokio::test]
async fn kernel_quality_release_renders_all_kernel_versions() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let server = Server {
        id: ServerId("all-kernels".into()),
        address: "203.0.113.50".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: ["sing-box", "amneziawg", "caddy", "xray"]
            .into_iter()
            .map(|id| KernelId(id.into()))
            .collect(),
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    s.inv.add_server(&server).await.unwrap();
    s.inv
        .set_server_display_name(&server.id, Some("Kernel lab"))
        .await
        .unwrap();
    s.inv
        .record_node_health(
            &server.id,
            Some(true),
            Some(true),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(
                r#"{"sing-box":{"version":"1.13.18","active":true},"amneziawg":{"version":"1.0.20210913-1","active":true},"caddy":{"version":"v2.11.4","active":true},"xray":{"version":"26.3.27","active":true}}"#,
            ),
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

    let app = router(s);
    let detail = fetch_html(app.clone(), "/admin/servers/all-kernels").await;
    assert!(detail.contains("Kernel versions"));
    assert!(detail.contains(r#"data-kernel-version="xray""#));
    assert!(detail.contains("26.3.27"));
    assert!(detail.contains("v26.3.27"));

    let list = fetch_html(app.clone(), "/admin/servers").await;
    assert!(list.contains(r#"id="fleet-kernel-versions""#));
    assert!(list.contains("xray"));
    let fleet_versions = list
        .split_once("fleet-kernel-versions")
        .expect("fleet kernel-version section")
        .1;
    assert_eq!(
        list.matches(r#"data-server-id="all-kernels" data-server-name="Kernel lab""#)
            .count(),
        2,
        "kernel panel and inventory row must show the same identity"
    );
    assert_eq!(list.matches(">203.0.113.50</span>").count(), 2);
    assert_eq!(list.matches("Name in panel · Kernel lab").count(), 2);
    assert!(!list.contains("ID: all-kernels"));
    assert!(!list.contains("generic · 203.0.113.50"));
    assert!(list.contains("203.0.113.50:22"));
    let order = ["sing-box", "xray", "amneziawg", "caddy"].map(|kernel| {
        fleet_versions
            .find(kernel)
            .expect("kernel in fleet version section")
    });
    assert!(
        order.windows(2).all(|pair| pair[0] < pair[1]),
        "fleet kernels must use priority order: {order:?}"
    );
    assert!(
        list.contains(r#"class="ed-kvers""#),
        "fleet versions must use the single-line compact layout"
    );
    assert!(
        list.contains(r#"class="ed-kvers__value" title="1.0.20210913-1">1.0.2021…13-1</span>"#),
        "amneziawg must use a compact middle ellipsis with the full package version in title"
    );

    let css = fetch_html(app.clone(), "/admin/assets/admin.css").await;
    let compact_rule = css
        .split_once(".ed-kvers {")
        .and_then(|(_, tail)| tail.split_once('}'))
        .map(|(rule, _)| rule)
        .expect("compact kernel-version CSS rule");
    assert!(compact_rule.contains("white-space: nowrap"));
    assert!(compact_rule.contains("overflow: hidden"));
    assert!(compact_rule.contains("text-overflow: ellipsis"));

    let list_ru = fetch_html_with_cookie(app, "/admin/servers", "vpnctl_lang=ru").await;
    assert!(list_ru.contains("Версии ядер"));
    assert!(list_ru.contains(r#"class="ed-kvers""#));
}

#[tokio::test]
async fn admin_rental_editors_label_fields_per_server() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    seed(&state.inv, 2, 0, &[]).await;
    let html = fetch_html(router(state), "/admin/servers/billing").await;
    assert!(html.contains("Choose fixed-term billing if you pay a set price"));
    assert!(
        html.contains("Choose metered billing if your hosting provider charges for actual usage")
    );

    for sid in ["s0", "s1"] {
        for (field, suffix) in [
            ("due_date", "due-date"),
            ("billing_cycle", "cycle"),
            ("amount", "amount"),
            ("currency", "currency"),
            ("initial_payments_count", "past-paid"),
            ("billing_url", "url"),
            ("notes", "notes"),
        ] {
            let id = format!("rental-{suffix}-{sid}");
            let for_attr = format!(r#"for="{id}""#);
            let id_attr = format!(r#"id="{id}""#);
            assert_eq!(html.matches(for_attr.as_str()).count(), 1);
            assert_eq!(html.matches(id_attr.as_str()).count(), 1);
            assert!(html.contains(&format!(r#"name="{field}" id="{id}""#)));
        }
    }
}

#[tokio::test]
async fn admin_server_grants_names_the_manual_user_id_field() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    seed_verified(&state.inv, 1, 1, &[]).await;
    let html =
        fetch_html_with_cookie(router(state), "/admin/servers/s0/grants", "vpnctl_lang=ru").await;

    assert!(html.contains(r#"name="user_id" required="required" aria-label="ID пользователя""#));
}

#[tokio::test]
async fn admin_servers_billing_page_and_actions() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();

    inv.add_server(&Server {
        id: ServerId("srv-bill-1".into()),
        address: "203.0.113.101".into(),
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
    let sid = ServerId("srv-bill-1".into());
    inv.set_server_display_name(&sid, Some("Rental & Relay"))
        .await
        .unwrap();

    let app = router(s);

    let html = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(html.contains("Server rental &amp; payment schedule"));
    let identity = r#"data-server-id="srv-bill-1" data-server-name="Rental &amp; Relay""#;
    // The missing-costs warning, table, and editor use the same identity.
    assert_eq!(html.matches(identity).count(), 3);
    assert_eq!(html.matches(">203.0.113.101</span>").count(), 3);
    assert_eq!(
        html.matches("Name in panel · Rental &amp; Relay").count(),
        3
    );
    assert!(!html.contains("ID: srv-bill-1"));
    assert!(!html.contains("generic · 203.0.113.101"));
    assert!(html.contains(r#"href="/admin/servers/srv-bill-1""#));
    assert!(html.contains(r#"action="/admin/servers/srv-bill-1/billing""#));
    assert!(html.contains("unconfigured"));
    let html_ru =
        fetch_html_with_cookie(app.clone(), "/admin/servers/billing", "vpnctl_lang=ru").await;
    assert!(html_ru.contains("Имя в панели · Rental &amp; Relay"));
    inv.set_server_hoster(&sid, "Example Hosting")
        .await
        .unwrap();

    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/srv-bill-1/billing")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("due_date=2026-10-15&billing_cycle=monthly&amount=5.50&currency=EUR&auto_renew=1&billing_url=https%3A%2F%2Fexample.com%2Fbilling&notes=Order123"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let html_after = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert_eq!(html_after.matches(identity).count(), 3);
    assert_eq!(
        html_after
            .matches(">Example Hosting · 203.0.113.101</span>")
            .count(),
        3
    );
    assert!(!html_after.contains("ID: srv-bill-1"));
    assert!(html_after.contains("5.50 €"), "amount missing in html");
    assert!(html_after.contains("Order123"), "notes missing in html");
    assert!(
        html_after.contains("15.10.2026"),
        "due date missing in html"
    );
    assert!(html_after.contains("Order123"));
    assert!(html_after.contains("15.10.2026"));

    let resp_adv = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/srv-bill-1/billing/advance")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_adv.status(), StatusCode::SEE_OTHER);

    let html_adv = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(
        html_adv.contains("15.11.2026"),
        "due date should advance to November: {html_adv}"
    );

    let resp_settings = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/billing/settings")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("display_currency=RUB&markup_coeff=1.07"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_settings.status(), StatusCode::SEE_OTHER);

    inv.upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
        base_currency: "EUR".into(),
        target_currency: "RUB".into(),
        rate_micros: 98_000_000,
        source: "test".into(),
        fetched_at: "2026-09-12T00:00:00Z".into(),
    })
    .await
    .unwrap();

    let html_rub = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(
        html_rub.contains("576.73 ₽"),
        "converted RUB amount missing: {html_rub}"
    );
}

async fn post_currency_settings(
    app: &axum::Router,
    lang: &str,
    body: impl Into<Body>,
) -> axum::response::Response {
    let body: Body = body.into();
    app.clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/billing/settings")
                    .header("cookie", format!("vpnctl_lang={lang}"))
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(body)
            .unwrap(),
        )
        .await
        .unwrap()
}

async fn currency_audit_count(inv: &vpnctl_inventory::SqliteInventory) -> usize {
    inv.recent_audit(100)
        .await
        .unwrap()
        .iter()
        .filter(|entry| entry.action == "currency.settings.set")
        .count()
}

async fn currency_error(response: axum::response::Response, status: StatusCode) -> String {
    assert_eq!(response.status(), status);
    assert!(response.headers().get("location").is_none());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn billing_settings_reject_bad_fields_and_duplicates_before_any_patch() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    for (lang, markup, currency, auto, duplicate) in [
        (
            "en",
            "markup coefficient",
            "three-letter currency",
            "On or Off",
            "repeated or unknown",
        ),
        (
            "ru",
            "коэффициент наценки",
            "трёх латинских букв",
            "автообновление",
            "повторяющееся или неизвестное",
        ),
    ] {
        for value in [
            "inf",
            "NaN",
            "-1",
            "abc",
            "",
            "0",
            "1.00005",
            "1e3",
            "922337203685477.5808",
        ] {
            let body = format!("display_currency=JPY&auto_refresh=1&markup_coeff={value}");
            let response = post_currency_settings(&app, lang, body).await;
            let error = currency_error(response, StatusCode::BAD_REQUEST).await;
            assert!(error.contains(markup), "{lang} {value}");
        }
        for (body, hint) in [
            ("markup_coeff=1.25&display_currency=", currency),
            ("display_currency=US", currency),
            ("display_currency=US1", currency),
            ("display_currency=EURO", currency),
            ("display_currency=%C3%9FA", currency),
            ("display_currency=USD&auto_refresh=", auto),
            ("auto_refresh=2", auto),
            ("display_currency=USD&display_currency=JPY", duplicate),
            ("markup_coeff=1.25&%6Darkup_coeff=1.25", duplicate),
            ("auto_refresh=0&auto_refresh=1", duplicate),
            ("display_currency=USD&return_to=a&return_to=b", duplicate),
            ("markup_coeff=1.25&unknown=1", duplicate),
        ] {
            let response = post_currency_settings(&app, lang, body).await;
            let error = currency_error(response, StatusCode::BAD_REQUEST).await;
            assert!(error.contains(hint), "{lang} {body}");
        }
    }
    let saved = inv.get_currency_settings().await.unwrap();
    assert_eq!(saved.display_currency, "EUR");
    assert_eq!(saved.default_markup_bps, 10_700);
    assert!(!saved.auto_refresh);
    assert_eq!(currency_audit_count(&inv).await, 0);
}

#[tokio::test]
async fn billing_settings_roll_back_ignored_and_failed_writes_with_opaque_errors() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db"));
    let mut db = sqlx::sqlite::SqliteConnection::connect_with(&options)
        .await
        .unwrap();
    for event in [
        "UPDATE ON currency_settings",
        "INSERT ON audit_log WHEN NEW.action = 'currency.settings.set'",
    ] {
        for failure in ["IGNORE", "ABORT, 'private database detail'"] {
            let trigger = format!(
                "CREATE TRIGGER reject_settings BEFORE {event} BEGIN SELECT RAISE({failure}); END"
            );
            sqlx::query(&trigger).execute(&mut db).await.unwrap();
            // A no-op must bypass both writes even with an aborting trigger.
            let noop = post_currency_settings(
                &app,
                "en",
                "display_currency=EUR&markup_coeff=1.0700&auto_refresh=0",
            )
            .await;
            assert_eq!(noop.status(), StatusCode::SEE_OTHER);
            for (lang, hint) in [
                ("en", "Could not save currency settings"),
                ("ru", "Не удалось сохранить настройки валют"),
            ] {
                let response = post_currency_settings(
                    &app,
                    lang,
                    "display_currency=JPY&markup_coeff=1.2345&auto_refresh=1",
                )
                .await;
                let error = currency_error(response, StatusCode::INTERNAL_SERVER_ERROR).await;
                assert!(error.contains(hint));
                for private in [
                    "private database detail",
                    "sqlx",
                    "audit_log",
                    "currency_settings",
                ] {
                    assert!(!error.contains(private));
                }
                let saved = inv.get_currency_settings().await.unwrap();
                assert_eq!(saved.display_currency, "EUR");
                assert_eq!(saved.default_markup_bps, 10_700);
                assert!(!saved.auto_refresh);
                assert_eq!(currency_audit_count(&inv).await, 0);
            }
            sqlx::query("DROP TRIGGER reject_settings")
                .execute(&mut db)
                .await
                .unwrap();
        }
    }
    let response = post_currency_settings(&app, "en", "display_currency=JPY").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        inv.get_currency_settings().await.unwrap().display_currency,
        "JPY"
    );
    assert_eq!(currency_audit_count(&inv).await, 1);

    // A failed settings read must not expose the failing query or table either.
    sqlx::query("ALTER TABLE currency_settings RENAME TO unavailable_settings")
        .execute(&mut db)
        .await
        .unwrap();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/billing")
                .header("host", "localhost")
                .header("cookie", "vpnctl_lang=ru")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let error = currency_error(response, StatusCode::INTERNAL_SERVER_ERROR).await;
    assert!(error.contains("Не удалось загрузить данные об оплате"));
    assert!(!error.contains("currency_settings") && !error.contains("sqlx"));
}

fn currency_form(page: &str) -> &str {
    page.split_once(r#"action="/admin/servers/billing/settings""#)
        .unwrap()
        .1
        .split_once("</form>")
        .unwrap()
        .0
}

fn currency_form_values(form: &str) -> (&str, &str, &str) {
    fn value(tag: &str) -> &str {
        tag.split_once(r#"value=""#)
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
    }
    let selected = |name: &str| {
        let options = form
            .split_once(&format!(r#"name="{name}""#))
            .unwrap()
            .1
            .split_once("</select>")
            .unwrap()
            .0;
        let mut selected = options
            .split("<option")
            .skip(1)
            .map(|option| option.split_once('>').unwrap().0)
            .filter(|tag| tag.contains(" selected"));
        let code = value(selected.next().expect("a saved selection"));
        assert!(selected.next().is_none(), "multiple selections for {name}");
        code
    };
    let coefficient = form
        .split("<input")
        .skip(1)
        .map(|input| input.split_once('>').unwrap().0)
        .find(|tag| tag.contains(r#"name="markup_coeff""#))
        .unwrap();
    assert!(coefficient.contains(r#"inputmode="decimal""#));
    (
        selected("display_currency"),
        value(coefficient),
        selected("auto_refresh"),
    )
}

#[tokio::test]
async fn billing_settings_round_trip_nonlisted_currency_and_exact_markup_without_duplicate_audit() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    for _ in 0..2 {
        let response = post_currency_settings(&app, "en", "markup_coeff=1.07").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
    assert_eq!(currency_audit_count(&inv).await, 0);

    let response = post_currency_settings(
        &app,
        "en",
        "display_currency=+jpy+&markup_coeff=1%2C2345&auto_refresh=1&return_to=%2Fadmin%2Fservers",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/admin/servers");
    let saved = inv.get_currency_settings().await.unwrap();
    assert_eq!(saved.display_currency, "JPY");
    assert_eq!(saved.default_markup_bps, 12_345);
    assert!(saved.auto_refresh);
    assert_eq!(currency_audit_count(&inv).await, 1);

    let page = fetch_html(app.clone(), "/admin/servers/billing").await;
    let (currency, coefficient, refresh) = currency_form_values(currency_form(&page));
    assert_eq!((currency, coefficient, refresh), ("JPY", "1.2345", "1"));
    let body =
        format!("display_currency={currency}&markup_coeff={coefficient}&auto_refresh={refresh}");
    let response = post_currency_settings(&app, "en", body).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(currency_audit_count(&inv).await, 1);
    let response = post_currency_settings(&app, "ru", "auto_refresh=0").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let page =
        fetch_html_with_cookie(app.clone(), "/admin/servers/billing", "vpnctl_lang=ru").await;
    assert_eq!(
        currency_form_values(currency_form(&page)),
        ("JPY", "1.2345", "0")
    );
    assert_eq!(currency_audit_count(&inv).await, 2);
    assert!(inv.list_currency_rates().await.unwrap().is_empty());

    for (coefficient, bps) in [("0.0001", 1), ("922337203685477.5807", i64::MAX)] {
        let response =
            post_currency_settings(&app, "en", format!("markup_coeff={coefficient}")).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            inv.get_currency_settings()
                .await
                .unwrap()
                .default_markup_bps,
            bps
        );
        let page = fetch_html(app.clone(), "/admin/servers/billing").await;
        assert_eq!(
            currency_form_values(currency_form(&page)),
            ("JPY", coefficient, "0")
        );
    }
}

#[tokio::test]
async fn billing_settings_keep_the_global_markup_separate_from_the_active_override() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let before = inv
        .set_currency_settings(&vpnctl_inventory::CurrencySettingsInput {
            display_currency: Some("USD".into()),
            default_markup_bps: Some(10_715),
            markup_overrides: Some([("USD".into(), 11_285)].into()),
            rate_overrides: Some([("EUR/USD".into(), 1_250_000)].into()),
            auto_refresh: Some(true),
        })
        .await
        .unwrap();
    let app = router(s);
    for (lang, label, priority, interval, on, off) in [
        (
            "en",
            "Default markup coefficient",
            "takes priority over the default",
            "every 12 hours",
            "On",
            "Off",
        ),
        (
            "ru",
            "Общий коэффициент наценки",
            "имеет приоритет над общим",
            "каждые 12 часов",
            "Включено",
            "Выключено",
        ),
    ] {
        let page = fetch_html_with_cookie(
            app.clone(),
            "/admin/servers/billing",
            &format!("vpnctl_lang={lang}"),
        )
        .await;
        let form = currency_form(&page);
        assert_eq!(currency_form_values(form), ("USD", "1.0715", "1"));
        for copy in [label, "+7.15%", "1.1285", priority, interval] {
            assert!(form.contains(copy), "{lang} missing {copy}");
        }
        assert!(form.contains(&format!(r#"<option value="1" selected>{on}</option>"#)));
        assert!(form.contains(&format!(r#"<option value="0">{off}</option>"#)));
        assert!(page.contains("×1.1285"));
    }
    let response = post_currency_settings(
        &app,
        "en",
        "display_currency=RUB&markup_coeff=1.0715&auto_refresh=1",
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let after = inv.get_currency_settings().await.unwrap();
    assert_eq!(after.display_currency, "RUB");
    assert_eq!(after.default_markup_bps, before.default_markup_bps);
    assert_eq!(after.markup_overrides, before.markup_overrides);
    assert_eq!(after.rate_overrides, before.rate_overrides);
    assert!(after.auto_refresh);
    assert_eq!(currency_audit_count(&inv).await, 2);
    let page = fetch_html(app, "/admin/servers/billing").await;
    assert_eq!(
        currency_form_values(currency_form(&page)),
        ("RUB", "1.0715", "1")
    );
    assert!(!currency_form(&page).contains("1.1285"));
}

#[tokio::test]
async fn admin_metered_billing_shows_exact_terms_without_calendar_controls() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    s.inv
        .set_currency_settings(&vpnctl_inventory::CurrencySettingsInput {
            display_currency: Some("RUB".into()),
            default_markup_bps: Some(10_000),
            markup_overrides: None,
            rate_overrides: None,
            auto_refresh: None,
        })
        .await
        .unwrap();
    s.inv
        .upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
            base_currency: "EUR".into(),
            target_currency: "RUB".into(),
            rate_micros: 2_000_000,
            source: "test".into(),
            fetched_at: "2026-10-25T00:00:00Z".into(),
        })
        .await
        .unwrap();

    let inv = s.inv.clone();
    let app = router(s);
    let setup_path = "/admin/servers/s0/setup";
    let billing_path = "/admin/servers/billing";
    for path in [setup_path, billing_path] {
        let page = fetch_html(app.clone(), path).await;
        assert!(page.contains("Fixed-term billing"));
        assert!(page.contains("Metered billing"));
    }

    let response = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/billing")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(concat!(
                "billing_mode=metered&cadence=hourly&currency=EUR",
                "&monthly_estimate=12%2C345678&hourly_rate=0.000001",
                "&return_to=%2Fadmin%2Fservers%2Fs0%2Fsetup",
            )))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers().get("location").unwrap(), setup_path);

    for path in [setup_path, billing_path] {
        let page = fetch_html(app.clone(), path).await;
        assert!(page.contains("12.345678 EUR"));
        assert!(page.contains("0.000001 EUR"));
        assert!(page.contains(r#"name="billing_mode" value="metered""#));
        assert!(!page.contains(r#"name="due_date""#));
        assert!(!page.contains("/billing/advance"));
    }
    let status = fetch_html(app.clone(), "/admin/servers/s0/status").await;
    assert!(!status.contains(r#"id="rental-billing""#));
    let billing = fetch_html_with_cookie(app, billing_path, "vpnctl_lang=ru").await;
    assert!(billing.contains("Почасовая оплата"));
    assert!(billing.contains("24.70 ₽"));
    assert!(billing.contains("Учтено серверов · 1 / 1"));
    assert!(!billing.contains("missing-rental-costs"));
    let summary = inv.get_fleet_billing_summary().await.unwrap();
    assert_eq!(summary.monthly_burn_minor, 2470);
    assert_eq!(summary.total_spend_minor, 0);
}

#[tokio::test]
async fn admin_can_clear_billing_and_switch_modes_without_losing_payments() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let inv = s.inv.clone();
    let sid = ServerId("s0".into());
    let app = router(s);
    let setup_path = "/admin/servers/s0/setup";
    let billing_path = "/admin/servers/billing";
    let post_billing = |body: &'static str| {
        app.clone().oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/billing")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(body))
            .unwrap(),
        )
    };

    let calendar = concat!(
        "billing_mode=calendar&due_date=2026-11-15&billing_cycle=monthly",
        "&amount=10.00&currency=EUR&initial_payments_count=1",
    );
    assert_eq!(
        post_billing(calendar).await.unwrap().status(),
        StatusCode::SEE_OTHER
    );
    let payments = inv.list_server_payments(&sid).await.unwrap();
    assert_eq!(payments.len(), 1);

    for (body, redirect, clear_mode) in [
        (
            "billing_mode=clear-metered",
            billing_path,
            Some("clear-calendar"),
        ),
        (
            "billing_mode=clear-calendar&return_to=%2Fadmin%2Fservers%2Fs0%2Fsetup",
            setup_path,
            None,
        ),
        (
            "billing_mode=metered&cadence=ten-minutes&monthly_estimate=12.345678&currency=EUR",
            billing_path,
            Some("clear-metered"),
        ),
        (
            "billing_mode=clear-metered&return_to=https%3A%2F%2Fexample.com",
            billing_path,
            None,
        ),
        (calendar, billing_path, Some("clear-calendar")),
    ] {
        let response = post_billing(body).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{body}");
        assert_eq!(response.headers().get("location").unwrap(), redirect);

        let setup = fetch_html(app.clone(), setup_path).await;
        let billing = fetch_html(app.clone(), billing_path).await;
        for page in [&setup, &billing] {
            assert_eq!(
                page.contains(r#"name="billing_mode" value="clear-calendar""#),
                clear_mode == Some("clear-calendar")
            );
            assert_eq!(
                page.contains(r#"name="billing_mode" value="clear-metered""#),
                clear_mode == Some("clear-metered")
            );
        }
        let (_, table) = billing.split_once(r#"<table class="ed-grid">"#).unwrap();
        let (_, table) = table.split_once("<thead>").unwrap();
        let (headers, table) = table.split_once("</thead>").unwrap();
        let (rows, _) = table.split_once("</tbody>").unwrap();
        assert_eq!(headers.matches("<th").count(), 11);
        assert_eq!(rows.matches("<td").count(), 11);
        assert_eq!(inv.list_server_payments(&sid).await.unwrap(), payments);
    }
}

#[tokio::test]
async fn admin_billing_flags_spend_without_matching_payment_snapshots() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let inv = s.inv.clone();
    let sid = ServerId("s0".into());
    inv.set_server_billing(
        &sid,
        &vpnctl_inventory::ServerBillingInput {
            due_date: "2026-11-15".into(),
            billing_cycle: vpnctl_inventory::BillingCycle::Monthly,
            amount_cents: 1000,
            currency: "EUR".into(),
            auto_renew: false,
            billing_url: None,
            notes: None,
            initial_payments_count: None,
        },
    )
    .await
    .unwrap();
    let app = router(s);
    let empty = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(!empty.contains("Incomplete Total Spend"));

    let mut payment = vpnctl_inventory::ServerPaymentInput {
        amount_minor: 1000,
        currency: "EUR".into(),
        cycle: vpnctl_inventory::BillingCycle::Monthly,
        notes: None,
    };
    inv.record_server_payment(&sid, &payment).await.unwrap();
    let complete = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(!complete.contains("Incomplete Total Spend"));
    assert!(complete.contains("10.00 €"));

    inv.set_currency_settings(&vpnctl_inventory::CurrencySettingsInput {
        display_currency: Some("RUB".into()),
        default_markup_bps: None,
        markup_overrides: None,
        rate_overrides: None,
        auto_refresh: None,
    })
    .await
    .unwrap();
    let switched = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(switched.contains("Incomplete Total Spend"));
    assert!(switched.contains("1 recorded payments"));

    payment.currency = "USD".into();
    let missing = inv.record_server_payment(&sid, &payment).await.unwrap();
    assert_eq!(missing.converted_minor, None);
    let mut rate = vpnctl_inventory::CurrencyRate {
        base_currency: "EUR".into(),
        target_currency: "RUB".into(),
        rate_micros: 100_000_000,
        source: "test".into(),
        fetched_at: "2026-10-25T00:00:00Z".into(),
    };
    inv.upsert_currency_rate(&rate).await.unwrap();
    payment.currency = "EUR".into();
    inv.record_server_payment(&sid, &payment).await.unwrap();
    rate.rate_micros = 200_000_000;
    inv.upsert_currency_rate(&rate).await.unwrap();

    let html = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(html.contains(
        "Incomplete Total Spend. Payments without a stored snapshot in RUB are excluded. Servers: s0"
    ));
    assert!(html.contains(r#"class="ed-alert ed-alert--warn" role="alert""#));
    let spend_card = html
        .split_once("Total Spend (To Date)")
        .unwrap()
        .1
        .split_once("Attention status")
        .unwrap()
        .0;
    assert!(spend_card.contains("1070.00 ₽"));
    assert!(!spend_card.contains("2140.00 ₽"));
    assert!(spend_card.contains("3 recorded payments"));
    assert!(spend_card.contains("Incomplete"));
    assert!(html.contains("<b>1070.00 ₽</b>"));
    assert_eq!(
        inv.get_fleet_billing_summary()
            .await
            .unwrap()
            .total_spend_minor,
        107_000
    );

    let ru = fetch_html_with_cookie(app, "/admin/servers/billing", "vpnctl_lang=ru").await;
    assert!(ru.contains("Неполный итог выплат"));
    assert!(ru.contains("Платежи без сохранённого снимка в RUB исключены. Серверы: s0"));
}

#[tokio::test]
async fn admin_server_billing_boosty_income_and_pl_overview() {
    use vpnctl_core::{KernelId, Server, ServerId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();

    let app = router(s);
    let html_no_boosty = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(html_no_boosty.contains("No Boosty report yet."));
    assert!(html_no_boosty.contains(r#"href="/admin/boosty?view=sync""#));
    assert!(!html_no_boosty.contains("Could not read the saved Boosty report"));

    inv.set_boosty_report_and_events(
        &serde_json::json!({
            "observed_at": 1_754_000_000_i64,
            "total_subscribers": 1,
            "active_subscribers": 1,
            "subscribers": [{
                "subscriber_id": 101,
                "name": "Alice",
                "present": true,
                "status": "active",
                "subscribed": true,
                "price": "1000.13",
                "payments": "3000.27",
                "level_id": 1,
                "level_name": "Premium",
                "level_price": "1000"
            }]
        })
        .to_string(),
        &[],
    )
    .await
    .unwrap();

    inv.add_server(&Server {
        id: ServerId("node-1".into()),
        address: "192.0.2.10".into(),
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

    inv.set_server_billing(
        &ServerId("node-1".into()),
        &vpnctl_inventory::ServerBillingInput {
            due_date: "2026-10-01".into(),
            billing_cycle: vpnctl_inventory::BillingCycle::Monthly,
            amount_cents: 500,
            currency: "EUR".into(),
            auto_renew: true,
            billing_url: None,
            notes: None,
            initial_payments_count: None,
        },
    )
    .await
    .unwrap();

    let no_rate = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(no_rate.contains("No rate for RUB"));
    assert!(no_rate.contains("1000.13 ₽"));
    assert!(no_rate.contains("3000.27 ₽"));
    assert!(!no_rate.contains("cost coverage:"));
    assert!(!no_rate.contains("Incomplete expenses"));

    inv.upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
        base_currency: "EUR".into(),
        target_currency: "RUB".into(),
        rate_micros: 100_000_000,
        source: "test".into(),
        fetched_at: "2026-09-12T00:00:00Z".into(),
    })
    .await
    .unwrap();

    let html_pl = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(html_pl.contains("Financial Balance &amp; P&amp;L"));
    assert!(html_pl.contains("Boosty Income (MRR)"));
    let pl_header = html_pl
        .split_once("Financial Balance &amp; P&amp;L")
        .unwrap()
        .1
        .split_once("Boosty Income (MRR)")
        .unwrap()
        .0;
    assert!(pl_header.contains("Last Boosty sync"));
    assert!(pl_header.contains("<time datetime="));
    assert!(pl_header.contains("active subscription prices in the saved report"));
    assert!(pl_header.contains(r#"href="/admin/boosty?view=sync""#));
    assert!(pl_header.contains(r#"class="ed-fact-grid""#));
    assert!(!pl_header.contains("grid-template-columns: repeat(3"));
    assert!(html_pl.contains("10.00 €"), "MRR in EUR: {html_pl}");
    assert!(html_pl.contains("5.00 €"), "Spend in EUR: {html_pl}");
    assert!(html_pl.contains("+5.00 €"), "Net margin in EUR: {html_pl}");
    assert!(
        html_pl.contains("cost coverage: 200% (2.0×)")
            || html_pl.contains("cost coverage: 200% (2.0x)")
            || html_pl.contains("покрытие расходов: 200% (2.0×)")
            || html_pl.contains("покрытие расходов: 200% (2.0x)"),
        "coverage ratio missing in html: {html_pl}"
    );
    assert!(html_pl.contains("Cumulative subscriber payments in this report · 30.00 €"));
    assert!(!html_pl.contains("all-time:"));
    let ru = fetch_html_with_cookie(app.clone(), "/admin/servers/billing", "vpnctl_lang=ru").await;
    assert!(ru.contains("Последняя синхронизация Boosty"));
    assert!(ru.contains("Данные могли устареть."));
    assert!(ru.contains("Накопленные платежи подписчиков из отчёта · 30.00 €"));
    assert!(!ru.contains("история блога:"));

    inv.upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
        base_currency: "RUB".into(),
        target_currency: "EUR".into(),
        rate_micros: 2_000_000,
        source: "test".into(),
        fetched_at: "2026-10-01T00:00:00Z".into(),
    })
    .await
    .unwrap();
    inv.set_boosty_last_report(
        r#"{"subscribers":[{"present":true,"status":"active","price":"92233720368547758.07"}]}"#,
    )
    .await
    .unwrap();
    let overflow = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(overflow.contains("Income exceeds the conversion limit"));
    assert!(overflow.contains("92233720368547758.07 ₽"));
    assert!(!overflow.contains("No rate for RUB"));
    assert!(overflow.contains("cost coverage unavailable"));
    assert!(!overflow.contains("cost coverage:"));

    inv.set_boosty_last_report("broken report content")
        .await
        .unwrap();
    let broken = fetch_html(app.clone(), "/admin/servers/billing").await;
    assert!(broken.contains("Could not read the saved Boosty report"));
    assert!(broken.contains(r#"href="/admin/boosty?view=sync""#));
    assert!(!broken.contains("broken report content"));
    assert!(!broken.contains("No Boosty report yet."));
    assert!(!broken.contains("Boosty Income (MRR)"));
    assert!(
        broken.contains("60.00 €"),
        "annual budget remains available"
    );
    let ru = fetch_html_with_cookie(app, "/admin/servers/billing", "vpnctl_lang=ru").await;
    assert!(ru.contains("Не удалось прочитать сохранённый отчёт Boosty"));
    assert!(ru.contains("Открыть синхронизацию Boosty"));
}

#[tokio::test]
async fn billing_keeps_missing_tariffs_distinct_from_unknown_rates_and_free_servers() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 2, 0, &[]).await;
    inv.set_currency_settings(&vpnctl_inventory::CurrencySettingsInput {
        display_currency: Some("RUB".into()),
        default_markup_bps: None,
        markup_overrides: None,
        rate_overrides: None,
        auto_refresh: None,
    })
    .await
    .unwrap();
    inv.set_boosty_last_report(
        r#"{"subscribers":[{"present":true,"status":"active","price":"23.45"}]}"#,
    )
    .await
    .unwrap();
    let app = router(s);
    let path = "/admin/servers/billing";

    let unknown = fetch_html(app.clone(), path).await;
    let warning = unknown
        .split_once(r#"id="missing-rental-costs""#)
        .unwrap()
        .1
        .split_once("</ul>")
        .unwrap()
        .0;
    assert!(warning.contains("Set up billing for these servers"));
    for i in 0..2 {
        assert!(warning.contains(&format!(
            r#"href="/admin/servers/s{i}/setup#rental-billing""#
        )));
        assert!(warning.contains(&format!("10.0.0.{i}")));
    }
    assert!(!unknown.contains("Missing exchange rates"));
    assert!(unknown.contains("23.45 ₽"));
    assert!(!unknown.contains("+23.45 ₽"));
    assert!(unknown.contains("Incomplete expenses"));
    assert!(unknown.contains("cost coverage unavailable"));
    assert!(!unknown.contains("zero server expenses"));
    assert!(!unknown.contains("All payments on schedule"));
    let costs = unknown
        .split_once("Server Expenses")
        .unwrap()
        .1
        .split_once("Total Spend (To Date)")
        .unwrap()
        .0;
    assert!(!costs.contains("0.00 ₽"));
    assert_eq!(costs.matches("Servers included · 0 / 2").count(), 2);
    let ru = fetch_html_with_cookie(app.clone(), path, "vpnctl_lang=ru").await;
    assert!(ru.contains("укажите стоимость аренды этих серверов"));
    assert!(ru.contains("Неполные расходы"));
    assert!(ru.contains("покрытие расходов недоступно"));
    assert!(!ru.contains("+23.45 ₽"));

    let mut fixed = vpnctl_inventory::ServerBillingInput {
        due_date: "2030-10-01".into(),
        billing_cycle: vpnctl_inventory::BillingCycle::Monthly,
        amount_cents: 500,
        currency: "USD".into(),
        auto_renew: false,
        billing_url: None,
        notes: None,
        initial_payments_count: None,
    };
    let s0 = ServerId("s0".into());
    let s1 = ServerId("s1".into());
    inv.set_server_billing(&s0, &fixed).await.unwrap();
    let mixed = fetch_html(app.clone(), path).await;
    assert!(mixed.contains("Missing exchange rates for: USD"));
    assert!(!mixed.contains("/admin/servers/s0/setup#rental-billing"));
    assert!(mixed.contains("/admin/servers/s1/setup#rental-billing"));
    assert!(mixed.contains("Incomplete expenses"));

    fixed.currency = "RUB".into();
    inv.set_server_billing(&s0, &fixed).await.unwrap();
    let partial = fetch_html(app.clone(), path).await;
    let budget = partial
        .split_once("Budget (Month / Year)")
        .unwrap()
        .1
        .split_once("Total Spend (To Date)")
        .unwrap()
        .0;
    assert!(budget.contains("Incomplete"));
    assert!(budget.contains("5.00 ₽"));
    assert!(budget.contains("60.00 ₽"));
    assert!(budget.contains("Servers included · 1 / 2"));
    let expenses = partial
        .split_once("Server Expenses")
        .unwrap()
        .1
        .split_once("Net Margin (P&amp;L)")
        .unwrap()
        .0;
    assert!(expenses.contains("Incomplete"));
    assert!(expenses.contains("5.00 ₽"));
    assert!(partial.contains("cost coverage unavailable"));
    assert!(!partial.contains("+18.45 ₽"));

    fixed.amount_cents = 0;
    fixed.currency = "USD".into();
    inv.set_server_billing(&s1, &fixed).await.unwrap();
    let complete = fetch_html(app.clone(), path).await;
    assert!(!complete.contains("missing-rental-costs"));
    assert!(!complete.contains("Missing exchange rates"));
    assert!(complete.contains("Servers included · 2 / 2"));
    assert!(complete.contains("+18.45 ₽"));
    assert!(complete.contains("cost coverage: 469%"));

    inv.set_server_billing(&s0, &fixed).await.unwrap();
    let free = fetch_html(app, path).await;
    assert!(free.contains("zero server expenses"));
    assert!(free.contains("+23.45 ₽"));
    assert!(!free.contains("cost coverage:"));
    assert!(!free.contains("Incomplete expenses"));
}

#[tokio::test]
async fn billing_keeps_annual_fleet_and_payment_totals_exact_above_i64() {
    use vpnctl_inventory::{
        BillingCycle, CurrencySettingsInput, ServerBillingInput, ServerPaymentInput,
    };

    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 2, 0, &[]).await;
    inv.set_currency_settings(&CurrencySettingsInput {
        display_currency: Some("RUB".into()),
        default_markup_bps: None,
        markup_overrides: None,
        rate_overrides: None,
        auto_refresh: None,
    })
    .await
    .unwrap();
    inv.set_boosty_last_report(
        r#"{"subscribers":[{"present":true,"status":"active","price":"0.01"}]}"#,
    )
    .await
    .unwrap();
    let app = router(s);
    let path = "/admin/servers/billing";
    let s0 = ServerId("s0".into());
    let s1 = ServerId("s1".into());
    let fixed = |amount_cents| ServerBillingInput {
        due_date: "2030-10-01".into(),
        billing_cycle: BillingCycle::Monthly,
        amount_cents,
        currency: "RUB".into(),
        auto_renew: false,
        billing_url: None,
        notes: None,
        initial_payments_count: None,
    };
    inv.set_server_billing(&s0, &fixed(1_000_000_000_000_000_000))
        .await
        .unwrap();
    inv.set_server_billing(&s1, &fixed(0)).await.unwrap();
    let annual = fetch_html(app.clone(), path).await;
    assert!(annual.contains("120000000000000000.00 ₽"));
    assert!(!annual.contains("92233720368547758.07 ₽"));

    for sid in [&s0, &s1] {
        inv.set_server_billing(sid, &fixed(i64::MAX)).await.unwrap();
    }
    let payment = ServerPaymentInput {
        amount_minor: i64::MAX,
        currency: "RUB".into(),
        cycle: BillingCycle::Monthly,
        notes: None,
    };
    for sid in [&s0, &s0, &s1] {
        inv.record_server_payment(sid, &payment).await.unwrap();
    }
    let html = fetch_html(app.clone(), path).await;
    let expenses = html
        .split_once("Server Expenses")
        .unwrap()
        .1
        .split_once("Net Margin (P&amp;L)")
        .unwrap()
        .0;
    assert!(expenses.contains("184467440737095516.14 ₽"));
    assert!(expenses.contains("Recorded spend · 276701161105643274.21 ₽"));
    assert!(html.contains("Before conversion · 184467440737095516.14 ₽"));
    assert!(html.contains("2213609288845146193.68 ₽"));
    assert!(html.contains("-184467440737095516.13 ₽"));
    assert!(html.contains("cost coverage: 0% (deficit: 100%)"));
    assert!(html.contains("<b>184467440737095516.14 ₽</b>"));
    let spend = html
        .split_once("Total Spend (To Date)")
        .unwrap()
        .1
        .split_once("Attention status")
        .unwrap()
        .0;
    assert!(spend.contains("276701161105643274.21 ₽"));
    assert!(spend.contains("3 recorded payments"));

    // The conversion API still returns an i64 per server. An out-of-range
    // conversion must keep the remaining subtotal out of profit and coverage.
    inv.upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
        base_currency: "EUR".into(),
        target_currency: "RUB".into(),
        rate_micros: 2_000_000,
        source: "test".into(),
        fetched_at: "2026-10-01T00:00:00Z".into(),
    })
    .await
    .unwrap();
    let mut foreign = fixed(i64::MAX);
    foreign.currency = "EUR".into();
    inv.set_server_billing(&s1, &foreign).await.unwrap();
    let incomplete = fetch_html(app, path).await;
    assert!(incomplete.contains("Servers included · 1 / 2"));
    assert!(incomplete.contains("Some rental costs exceed the conversion limit"));
    assert!(!incomplete.contains("Missing exchange rates for: EUR"));
    assert!(incomplete.contains("Incomplete expenses"));
    assert!(incomplete.contains("cost coverage unavailable"));
    assert!(!incomplete.contains("cost coverage:"));
    assert!(!incomplete.contains("-92233720368547758.06 ₽"));
}

#[tokio::test]
async fn billing_missing_rates_mark_totals_incomplete_and_hide_profit_and_coverage() {
    for currencies in [["EUR", "USD", "CHF"], ["USD", "CHF", "CHF"]] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        seed(&s.inv, 3, 0, &[]).await;
        let inv = s.inv.clone();
        for (index, currency) in currencies.iter().enumerate() {
            inv.set_server_billing(
                &ServerId(format!("s{index}")),
                &vpnctl_inventory::ServerBillingInput {
                    due_date: "2026-10-01".into(),
                    billing_cycle: vpnctl_inventory::BillingCycle::Monthly,
                    amount_cents: 500,
                    currency: (*currency).into(),
                    auto_renew: false,
                    billing_url: None,
                    notes: None,
                    initial_payments_count: None,
                },
            )
            .await
            .unwrap();
        }
        inv.set_boosty_last_report(
            &serde_json::json!({
                "subscribers": [{"present": true, "status": "active", "price": "1000"}]
            })
            .to_string(),
        )
        .await
        .unwrap();
        inv.upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
            base_currency: "EUR".into(),
            target_currency: "RUB".into(),
            rate_micros: 100_000_000,
            source: "test".into(),
            fetched_at: "2026-10-01T00:00:00Z".into(),
        })
        .await
        .unwrap();

        let app = router(s);
        let html = fetch_html(app.clone(), "/admin/servers/billing").await;
        assert!(html.contains("ed-alert ed-alert--warn"));
        assert!(html.contains("Incomplete totals. Missing exchange rates for: CHF, USD"));
        assert!(html.contains("10.00 €"), "income remains available");
        assert!(html.contains("Incomplete expenses"));
        assert!(html.contains("cost coverage unavailable"));
        assert!(!html.contains("cost coverage:"));
        assert!(!html.contains("zero server expenses"));
        assert!(!html.contains("+5.00 €"));
        assert!(!html.contains("+10.00 €"));

        for currency in ["USD", "CHF"] {
            inv.upsert_currency_rate(&vpnctl_inventory::CurrencyRate {
                base_currency: "EUR".into(),
                target_currency: currency.into(),
                rate_micros: 1_000_000,
                source: "test".into(),
                fetched_at: "2026-10-01T00:00:00Z".into(),
            })
            .await
            .unwrap();
        }
        let complete = fetch_html(app, "/admin/servers/billing").await;
        assert!(!complete.contains("Incomplete"));
        assert!(complete.contains("cost coverage:"));
    }
}

#[tokio::test]
async fn current_path_is_scoped_to_tcp_and_persistent_incident_visible() {
    use chrono::{Duration, Utc};
    use vpnctl_inventory::ServiceQualitySample;
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let base = Utc::now() - Duration::minutes(11);
    let mut sample = ServiceQualitySample {
        ts: base,
        server_id: ServerId("s0".into()),
        vantage: "test network".into(),
        target_count: 1,
        available_targets: 1,
        attempts: 3,
        successes: 3,
        tcp_rtt_ms: vec![10],
        control_attempts: 3,
        control_successes: 3,
        control_rtt_ms: vec![10],
        icmp_attempts: None,
        icmp_successes: None,
        icmp_rtt_ms: None,
    };
    s.inv
        .record_service_path(&sample, "fixture-path", 630)
        .await
        .unwrap();
    sample.successes = 0;
    sample.available_targets = 0;
    sample.ts = base + Duration::minutes(5);
    s.inv
        .record_service_path(&sample, "fixture-path", 630)
        .await
        .unwrap();
    sample.ts = base + Duration::minutes(10);
    s.inv
        .record_service_path(&sample, "fixture-path", 630)
        .await
        .unwrap();
    let app = router(s.clone());
    let list = fetch_html(app.clone(), "/admin/servers").await;
    assert!(list.contains("TCP unreachable"));
    assert!(list.contains("test network"));
    let detail = fetch_html(app.clone(), "/admin/servers/s0").await;
    assert!(detail.contains("current-path-availability"));
    assert!(detail.contains("confirmed outage, recovery not confirmed"));
    assert!(detail.contains("A successful check confirms a connection to the port."));
    assert!(detail.contains("First deterioration:"));

    let stale_dir = TempDir::new().unwrap();
    let stale_state = state(&stale_dir).await;
    seed(&stale_state.inv, 1, 0, &[]).await;
    sample.ts = Utc::now() - Duration::hours(1);
    stale_state
        .inv
        .record_service_path(&sample, "stale-path", 630)
        .await
        .unwrap();
    sample.ts += Duration::minutes(5);
    stale_state
        .inv
        .record_service_path(&sample, "stale-path", 630)
        .await
        .unwrap();
    let detail = fetch_html(router(stale_state), "/admin/servers/s0").await;
    assert!(detail.contains("Unknown / stale"));
    assert!(detail.contains("confirmed outage, recovery not confirmed"));
}
