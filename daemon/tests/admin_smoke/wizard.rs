use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctld::router;

use super::common::*;

#[tokio::test]
async fn admin_wizard_new_renders_form_with_required_fields() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app.clone(), "/admin/servers/new").await;
    assert!(
        html.contains(r#"action="/admin/servers/new""#),
        "form action missing"
    );
    assert!(html.contains(r#"name="address""#), "address field missing");
    assert!(html.contains(r#"name="callsign" required"#));
    assert!(html.contains(r#"value="Flint">Flint</option>"#));
    assert!(html.contains("data-callsign-more"));
    assert!(html.contains(r#"name="hoster" type="text" required"#));
    assert!(
        html.contains(r#"id="ssh_user" name="ssh_user" type="text" value="root""#),
        "ssh_user field with root default missing"
    );
    assert!(
        html.contains(r#"name="root_password""#),
        "root_password field missing"
    );
    let password_input = html
        .split(r#"<input id="root_password""#)
        .nth(1)
        .unwrap()
        .split('>')
        .next()
        .unwrap();
    assert!(password_input.contains(r#"type="password""#));
    assert!(!password_input.contains("required"));
    assert!(password_input.contains(r#"aria-describedby="wizard-ssh-auth-help""#));
    assert!(html.contains(r#"href="/admin/settings/system#deploy-ssh-key""#));
    assert!(!html.contains(r#"href="/admin/settings#deploy-ssh-key""#));
    let ru = fetch_html_with_cookie(app.clone(), "/admin/servers/new", "vpnctl_lang=ru").await;
    assert!(ru.contains("Если SSH занимает TCP 443, VLESS останется выключенным. Сначала выберите для него другой порт на этой вкладке."));
    let system = fetch_html(app, "/admin/settings/system").await;
    assert!(system.contains(r#"id="deploy-ssh-key""#));
    assert!(html.contains("Leave the password blank if the server accepts"));
    assert!(html.contains("Otherwise enter the SSH password for the user above."));
    assert!(html.contains("Only VLESS+REALITY is enabled by default."));
    assert!(
        html.contains("Add server · step 1 of 2"),
        "step indicator missing"
    );
}

#[tokio::test]
async fn wizard_accepts_free_callsign_and_provider_without_password_but_rejects_invalid_identity() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    for (fields, expected) in [
        ("callsign=Flint&hoster=Example+Host", StatusCode::SEE_OTHER),
        ("callsign=Flint&hoster=", StatusCode::BAD_REQUEST),
        ("callsign=Flint&hoster=Bad%0AHost", StatusCode::BAD_REQUEST),
        (
            "callsign=198.51.100.1&hoster=Example",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let req = add_same_origin(
            Request::post("/admin/servers/new")
                .header("content-type", "application/x-www-form-urlencoded"),
        )
        .body(Body::from(format!("address=198.51.100.22&{fields}")))
        .unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::SEE_OTHER {
            let cookie = response.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap();
            let step2 = app
                .clone()
                .oneshot(
                    Request::get("/admin/servers/new/step-2")
                        .header("host", "localhost")
                        .header("cookie", cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let html = String::from_utf8(
                step2
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            assert!(html.contains(">Flint</td>") && html.contains(">Example Host</td>"));
        }
    }
}

#[tokio::test]
async fn admin_wizard_submit_rejects_empty_address_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("address=&root_password=hunter2"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.starts_with("vpnctl admin: invalid address"),
        "expected canonical 'vpnctl admin: invalid address …' body, got {text:?}"
    );
}

#[tokio::test]
async fn admin_wizard_submit_rejects_shell_injection_in_address() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=10.0.0.1%3B%20rm%20-rf%20%2F&root_password=hunter2",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "shell metacharacters in address must be rejected"
    );
}

#[tokio::test]
async fn admin_wizard_submit_carries_debian_ssh_user_into_session() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=192.0.2.1&ssh_user=debian&root_password=pw&ssh_port=22",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie missing")
        .to_str()
        .unwrap();
    let session_id = cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("vpnctl_wizard=");
    assert_eq!(s.wizard.get(session_id).unwrap().ssh_user, "debian");
}

#[tokio::test]
async fn admin_wizard_submit_blank_ssh_user_defaults_to_root() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=192.0.2.1&ssh_user=&root_password=pw&ssh_port=22",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie missing")
        .to_str()
        .unwrap();
    let session_id = cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("vpnctl_wizard=");
    assert_eq!(s.wizard.get(session_id).unwrap().ssh_user, "root");
}

#[tokio::test]
async fn admin_wizard_submit_rejects_invalid_ssh_user_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=192.0.2.1&ssh_user=debian%3Bsudo&root_password=pw",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .starts_with("vpnctl admin: invalid ssh_user")
    );
}

#[tokio::test]
async fn admin_wizard_submit_without_password_renders_key_login_on_step2() {
    for form in [
        "address=192.0.2.1&ssh_user=debian&ssh_port=2222&root_password=",
        "address=192.0.2.1&ssh_user=debian&ssh_port=2222",
    ] {
        let dir = TempDir::new().unwrap();
        let app = router(state(&dir).await);
        let response = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/servers/new")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from(form))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()["location"], "/admin/servers/new/step-2");
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        let html = fetch_html_with_cookie(
            app,
            "/admin/servers/new/step-2",
            cookie.split(';').next().unwrap(),
        )
        .await;
        assert!(html.contains("192.0.2.1:2222 · debian · SSH key login"));
        assert!(!html.contains("password used for setup"));
    }
}

#[tokio::test]
async fn admin_wizard_submit_rejects_oversized_password_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(format!(
                "address=192.0.2.1&root_password={}",
                "x".repeat(257)
            )))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.starts_with("vpnctl admin: invalid root password"),
        "expected canonical 'vpnctl admin: invalid root password …' body, got {text:?}"
    );
}

#[tokio::test]
async fn admin_wizard_submit_happy_path_sets_scoped_cookie_and_redirects() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    assert_eq!(s.wizard.len(), 0, "store starts empty");
    let app = router(s.clone());

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("address=198.51.100.42&root_password=hunter2"))
            .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "/admin/servers/new/step-2",
        "redirect must go to step-2"
    );
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie missing")
        .to_str()
        .unwrap();
    assert!(
        cookie.starts_with("vpnctl_wizard="),
        "wrong cookie name: {cookie}"
    );
    assert!(
        cookie.contains("Path=/admin/servers/new"),
        "cookie path must be wizard-scoped, got: {cookie}"
    );
    assert!(
        cookie.contains("HttpOnly"),
        "cookie must be HttpOnly, got: {cookie}"
    );
    assert!(
        cookie.contains("SameSite=Strict"),
        "cookie must be SameSite=Strict, got: {cookie}"
    );
    assert_eq!(s.wizard.len(), 1, "session must be stashed server-side");
}

#[tokio::test]
async fn admin_wizard_step2_renders_address_with_valid_session() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s.wizard.insert(
        "vpn-de1.example.org".into(),
        "root".into(),
        "r00tpwXYZ-distinct".into(),
        22,
    );
    let app = router(s);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2")
                .header("host", "localhost")
                .header("cookie", format!("vpnctl_wizard={session_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(
        html.contains("vpn-de1.example.org"),
        "address must echo on step-2"
    );
    assert!(html.contains("root"), "ssh user must echo on step-2");
    assert!(
        !html.contains("r00tpwXYZ-distinct"),
        "root password must NEVER appear in step-2 HTML"
    );
    assert!(
        html.contains("Add server · step 2 of 2"),
        "step indicator missing on step-2"
    );
}

#[tokio::test]
async fn admin_wizard_step2_displays_selected_non_root_user_without_password() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s.wizard.insert(
        "vpn-de1.example.org".into(),
        "debian".into(),
        "PW_MUST_NOT_LEAK".into(),
        22,
    );
    let app = router(s);
    let html = fetch_html_with_cookie(
        app,
        "/admin/servers/new/step-2",
        &format!("vpnctl_wizard={session_id}"),
    )
    .await;
    assert!(html.contains("debian"));
    assert!(!html.contains("PW_MUST_NOT_LEAK"));
}

#[tokio::test]
async fn admin_wizard_step2_rejects_missing_session_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "step-2 must 400 without a session"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.starts_with("vpnctl admin: wizard session expired"),
        "canonical missing-session body required, got {text:?}"
    );
}

#[tokio::test]
async fn admin_wizard_step2_rejects_bogus_cookie_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2")
                .header("host", "localhost")
                .header("cookie", "vpnctl_wizard=not-a-real-session-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "unknown session ids must 400 (no session enumeration leak)"
    );
}

#[tokio::test]
async fn admin_wizard_step2_page_attaches_autostart_sse_to_endpoint() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s
        .wizard
        .insert("198.51.100.42".into(), "root".into(), "pw".into(), 22);
    let app = router(s);

    let html = fetch_html_with_cookie(
        app,
        "/admin/servers/new/step-2",
        &format!("vpnctl_wizard={session_id}"),
    )
    .await;

    assert!(
        html.contains(r#"data-sse-autostart="/admin/servers/new/step-2/sse""#),
        "step-2 log pane must carry the autostart SSE URL"
    );
    assert!(
        !html.contains("new EventSource("),
        "step-2 must not ship an inline EventSource script (CSP-blocked)"
    );
    assert!(
        html.contains("id=\"wizard-log\""),
        "step-2 must have a log pane the SSE handlers append into"
    );
    assert!(
        html.contains("id=\"wizard-steps\"") && html.contains("data-step-phase="),
        "step-2 must have the live steps checklist"
    );
    assert!(
        !html.contains(">pw<") && !html.contains("\"pw\""),
        "root password must NEVER appear in the step-2 page HTML"
    );
}

#[tokio::test]
async fn admin_wizard_step2_progress_rows_follow_bootstrap_phases() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s
        .wizard
        .insert("198.51.100.42".into(), "root".into(), "pw".into(), 22);
    let html = fetch_html_with_cookie(
        router(s),
        "/admin/servers/new/step-2",
        &format!("vpnctl_wizard={session_id}"),
    )
    .await;

    let phases: Vec<&str> = html
        .split("data-step-phase=\"")
        .skip(1)
        .map(|row| row.split('"').next().unwrap())
        .collect();
    assert_eq!(
        phases,
        [
            "setup",
            "probe",
            "fingerprint",
            "push-key",
            "verify-key",
            "register",
            "secrets",
            "install",
            "apply",
        ],
        "wizard rows must follow the bootstrap pipeline, with probe before deployment"
    );
    assert_eq!(html.matches("aria-label=\"Pending\"").count(), phases.len());
}

#[tokio::test]
async fn admin_wizard_sse_rejects_missing_session_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2/sse")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "SSE endpoint must 400 without a session cookie"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.starts_with("vpnctl admin: wizard session missing"),
        "canonical missing-session body required, got {text:?}"
    );
}

#[tokio::test]
async fn admin_wizard_sse_rejects_bogus_cookie_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2/sse")
                .header("host", "localhost")
                .header("cookie", "vpnctl_wizard=bogus")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "SSE endpoint must 400 on unknown session id"
    );
}

#[tokio::test]
async fn admin_wizard_sse_consumes_session_on_first_attach() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s
        .wizard
        .insert("198.51.100.1".into(), "root".into(), "pw".into(), 22);
    assert_eq!(s.wizard.len(), 1, "precondition: session present");
    let app = router(s.clone());

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2/sse")
                .header("host", "localhost")
                .header("cookie", format!("vpnctl_wizard={session_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "first SSE attach with valid session must succeed"
    );
    assert_eq!(
        s.wizard.len(),
        0,
        "SSE attach must consume the wizard session"
    );
    drop(resp);
}

#[tokio::test]
async fn admin_wizard_sse_advertises_event_stream_content_type() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s
        .wizard
        .insert("198.51.100.1".into(), "root".into(), "pw".into(), 22);
    let app = router(s);

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2/sse")
                .header("host", "localhost")
                .header("cookie", format!("vpnctl_wizard={session_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "EventSource requires Content-Type: text/event-stream, got {ct:?}"
    );
}

#[tokio::test]
async fn admin_wizard_submit_carries_ssh_port_2222_into_session() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=198.51.100.93&root_password=pw&ssh_port=2222",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie missing")
        .to_str()
        .unwrap();
    let session_id = cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("vpnctl_wizard=");
    let session = s
        .wizard
        .get(session_id)
        .expect("session must be retrievable by id");
    assert_eq!(session.ssh_port, 2222, "ssh_port must round-trip from form");
}

#[tokio::test]
async fn admin_wizard_submit_blank_ssh_port_defaults_to_22() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("address=10.0.0.1&root_password=pw&ssh_port="))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie missing")
        .to_str()
        .unwrap();
    let session_id = cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("vpnctl_wizard=");
    let session = s.wizard.get(session_id).unwrap();
    assert_eq!(session.ssh_port, 22, "blank ssh_port must default to 22");
}

#[tokio::test]
async fn admin_wizard_submit_rejects_bogus_ssh_port_400() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=10.0.0.1&root_password=pw&ssh_port=99999",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.starts_with("vpnctl admin: invalid ssh_port"),
        "canonical body required, got {text:?}"
    );
}

#[tokio::test]
async fn admin_wizard_step1_form_has_ssh_port_field() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/servers/new").await;
    assert!(
        html.contains("name=\"ssh_port\""),
        "wizard step-1 must expose an ssh_port input field"
    );
    assert!(
        html.contains("optional, default 22"),
        "ssh_port label must clarify it's optional with default 22"
    );
}

#[tokio::test]
async fn admin_wizard_sse_collision_appends_numeric_suffix() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let server = vpnctl_core::Server {
        id: vpnctl_core::ServerId("198.51.100.1".into()),
        address: "198.51.100.1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![vpnctl_core::KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    s.inv.add_server(&server).await.unwrap();

    let session_id = s
        .wizard
        .insert("198.51.100.1".into(), "root".into(), "pw".into(), 22);
    let app = router(s);
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2/sse")
                .header("host", "localhost")
                .header("cookie", format!("vpnctl_wizard={session_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "repeat wizard for same address must suffix id, not 409"
    );
    drop(resp);
}

#[tokio::test]
async fn admin_wizard_step1_rejects_duplicate_address() {
    use vpnctl_core::{KernelId, Server, ServerId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&Server {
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
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=130.94.19.7&root_password=hunter2&ssh_port=22",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("already registered to server 'us'"),
        "wizard step-1 must reject a duplicate address naming the clash"
    );
}
