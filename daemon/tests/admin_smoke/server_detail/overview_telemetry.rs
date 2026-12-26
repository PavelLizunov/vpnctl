use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::*;

#[tokio::test]
async fn server_detail_shows_pending_banner_after_revoke_until_deploy() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed(&inv, 1, 1, &[(0, 0)]).await;
    inv.audit("admin", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let app = router(s);

    let html = fetch_html(app.clone(), "/admin/servers/s0").await;
    assert!(
        html.contains(r#"data-deploy-state="applied""#),
        "freshly-deployed server must report the audited application: {html}"
    );

    app.clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/grants/u0/revoke"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let html = fetch_html(app.clone(), "/admin/servers/s0").await;
    assert!(
        html.contains(r#"data-deploy-pending="pending""#),
        "revoke must leave the saved changes awaiting application: {html}"
    );
    assert!(
        !html.contains(r#"data-deploy-state="applied""#),
        "revoke must not be reported as applied: {html}"
    );

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    inv.audit("admin", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    let html = fetch_html(app, "/admin/servers/s0").await;
    assert!(
        html.contains(r#"data-deploy-state="applied""#),
        "deploy must clear the pending status: {html}"
    );
}

#[tokio::test]
async fn admin_server_detail_unknown_id_returns_404() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/no-such")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(text.starts_with("vpnctl admin: no such server"));
}

#[tokio::test]
async fn admin_server_detail_no_probe_shows_chunk4_empty_state() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let html = fetch_html(router(s), "/admin/servers/s0").await;
    assert!(html.contains("Live status"));
    assert!(
        html.contains("No probes yet"),
        "empty-state copy must mention 'No probes yet'"
    );
    assert!(
        html.contains("every 10 min"),
        "must state the live poller cadence"
    );
}

#[tokio::test]
async fn admin_server_detail_with_probe_renders_kpis() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    s.inv
        .record_node_health(
            &ServerId("s0".into()),
            Some(true),
            Some(true),
            Some(9876),
            Some(20480),
            Some(231),
            Some(960),
            Some(4),
            Some(r#"["tcp/443","tcp/8388","udp/8388","udp/8443"]"#),
            Some(308_432),
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();

    let app = router(s);
    let html = fetch_html(app.clone(), "/admin/servers/s0").await;
    let ru = fetch_html_with_cookie(app, "/admin/servers/s0", "vpnctl_lang=ru").await;
    assert!(html.contains("ed-status-strip"));
    assert!(html.contains("active"), "sing-box active visible");
    for (page, disk_label, memory_label, warning) in [
        (&html, "disk used", "memory used", "Warning"),
        (&ru, "диск занят", "память занята", "Предупреждение"),
    ] {
        for (label, value, warned) in [(disk_label, "48%", false), (memory_label, "76%", true)] {
            let (before, value_tail) = page
                .split_once(&format!(r#"<div class="ed-status-tile__k">{label}</div>"#))
                .unwrap();
            let tile_open = before.rsplit_once("<div ").unwrap().1;
            assert_eq!(
                tile_open,
                if warned {
                    r#"class="ed-status-tile warn">"#
                } else {
                    r#"class="ed-status-tile">"#
                },
                "{label}: heat style must match warning state"
            );
            let value_cell = value_tail.split_once("</div>").unwrap().0;
            assert!(
                value_cell.split_once('>').unwrap().1.starts_with(value),
                "{label}: percentage drifted"
            );
            assert_eq!(
                value_cell.contains(r#"<use href="/admin/assets/icons.svg#triangle-alert""#),
                warned,
                "{label}: only warning telemetry gets the alert icon"
            );
            assert_eq!(
                value_cell.contains(&format!(r#"role="img" aria-label="{warning}""#)),
                warned,
                "{label}: warning must have a localized accessible name in the value cell"
            );
        }
    }
    assert!(!html.contains("No probes yet"));
}

#[tokio::test]
async fn admin_server_detail_lists_all_users_with_grant_buttons() {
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
    mark_ssh_available(&s.inv, &ServerId("sb".into())).await;
    for uid in ["alice", "bob"] {
        s.inv
            .add_user(&User {
                id: UserId(uid.into()),
                uuid: format!("uuid-{uid}"),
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
    s.inv
        .grant(&UserId("alice".into()), &ServerId("sb".into()))
        .await
        .unwrap();
    let app = router(s);
    let html = fetch_html(app, "/admin/servers/sb/grants").await;
    assert!(
        html.contains("/admin/servers/sb/grants/alice/revoke"),
        "granted user must have revoke form on server detail"
    );
    assert!(
        html.contains("/admin/servers/sb/grants/bob"),
        "ungranted user must have grant form on server detail"
    );
    assert!(html.contains("1 of 2"), "X of N counter missing");
}

#[tokio::test]
async fn server_detail_unprobed_empty_protocols_omits_uptime_and_trend() {
    for (id, address) in [("nuevo", "203.0.113.99"), ("freshly", "203.0.113.10")] {
        with_fresh_state(|state| async move {
            let server = server_with_protocols(id, address, &["sing-box"], &[]);
            state.inv.add_server(&server).await.unwrap();
            let html = fetch_html(router(state), &format!("/admin/servers/{id}")).await;
            for hidden in [
                r#"id="uptime-section""#,
                "Uptime · sing-box service",
                r#"id="resource-trend""#,
            ] {
                assert!(
                    !html.contains(hidden),
                    "{id}: unexpected {hidden} without probe data"
                );
            }
        })
        .await;
    }
}

#[tokio::test]
async fn server_detail_uptime_section_renders_with_probe_data() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let sid = ServerId("with-data".into());
    st.inv
        .add_server(&Server {
            id: sid.clone(),
            address: "203.0.113.50".into(),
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
    for _ in 0..5 {
        st.inv
            .record_node_health(
                &sid,
                Some(true),
                Some(true),
                Some(1024),
                Some(10240),
                Some(500),
                Some(1024),
                Some(50),
                Some("[\"tcp/443\",\"udp/8443\"]"),
                Some(1024 * 1024),
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
    }
    let app = router(st);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/servers/with-data")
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
        html.contains("id=\"uptime-section\""),
        "uptime section must render when probes exist"
    );
    assert!(
        html.contains("Uptime · sing-box service"),
        "eyebrow copy must render (EN default)"
    );
    for chip in &["last 24h", "last 7d", "last 30d"] {
        assert!(
            html.contains(chip),
            "chip label «{chip}» must render in uptime section"
        );
    }
    let pct_attr_count = html.matches("data-uptime-pct=\"100\"").count();
    assert_eq!(
        pct_attr_count,
        3,
        "all three uptime chips must carry data-uptime-pct=\"100\" \
         (found {pct_attr_count}); html len = {} bytes",
        html.len()
    );
    assert!(
        html.contains("probes"),
        "chip footer must show «N probes» count"
    );
}

#[tokio::test]
async fn server_detail_tabs_chrome_and_localized_headlines_contract() {
    with_fresh_state(|state| async move {
        seed(&state.inv, 1, 0, &[]).await;
        let app = router(state);
        let deploy = r#"data-sse-url="/admin/servers/s0/deploy/sse""#;
        let status = fetch_html(app.clone(), "/admin/servers/s0").await;
        assert_tab_page(
            &status,
            "/admin/servers/s0/status",
            r#"id="drift-summary""#,
            "Enabled protocols",
        );
        assert!(
            status.contains(deploy),
            "bare server URL: deploy action missing"
        );
        for (slug, present, absent) in [
            ("status", "drift-summary", "Enabled protocols"),
            ("activity", "Live activity · last 24h", "Enabled protocols"),
            ("protocols", "Enabled protocols", "Live activity · last 24h"),
            ("grants", "users granted", "Enabled protocols"),
            ("setup", "delete this server", "Enabled protocols"),
        ] {
            let path = format!("/admin/servers/s0/{slug}");
            let html = fetch_html(app.clone(), &path).await;
            assert_tab_page(&html, &path, present, absent);
            assert!(html.contains(deploy), "{path}: deploy action missing");
            match slug {
                "protocols" => assert_fragments(
                    &html,
                    &["Drift detail · on-node UUIDs", "Kernel rollup · sing-box"],
                ),
                "activity" => assert_fragments(
                    &html,
                    &[
                        "Top users · last 24h",
                        "Full server traffic · ",
                        "TCP / UDP split",
                        "Audit timeline · this server",
                    ],
                ),
                _ => {}
            }
        }
        let ru = fetch_html_with_cookie(app.clone(), "/admin/servers/s0", "vpnctl_lang=ru").await;
        let protocols_ru =
            fetch_html_with_cookie(app.clone(), "/admin/servers/s0/protocols", "vpnctl_lang=ru")
                .await;
        let activity_ru =
            fetch_html_with_cookie(app, "/admin/servers/s0/activity", "vpnctl_lang=ru").await;
        assert!(ru.contains("drift-summary"));
        assert_fragments(
            &protocols_ru,
            &["Детальный дрейф · UUID на ноде", "Версии ядер · sing-box"],
        );
        assert_fragments(
            &activity_ru,
            &[
                "Топ пользователей · за 24ч",
                "Полный расход серверов · ",
                "Разбивка TCP / UDP",
                "Лента аудита · этот сервер",
            ],
        );
        for (slug, icon, en_label, ru_label) in [
            ("status", "activity", "Status", "Статус"),
            ("activity", "activity", "Activity", "Активность"),
            ("protocols", "network", "Protocols", "Протоколы"),
            ("grants", "key-round", "Grants · 0", "Доступы · 0"),
            ("setup", "settings-2", "Setup", "Настройка"),
        ] {
            assert_tab_link(&status, "/admin/servers/s0", slug, icon, en_label);
            assert_tab_link(&ru, "/admin/servers/s0", slug, icon, ru_label);
        }
    })
    .await;
}
