#![allow(clippy::unwrap_used, clippy::expect_used)]

// Independent request specifications: fixtures and assertions derive only from
// docs/specs/corp-policy-{operator,store,wire,http,eligibility}.md.
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::{CorpPublication, SqliteInventory};
use vpnctld::{
    app,
    corp_operator::OperatorConfig,
    corp_policy::{PolicyPayload, PolicySigningKey},
};

const ORIGIN: &str = "https://operator.example.test";
const HOST: &str = "operator.example.test";
const NOW: i64 = 1_800_000_000;
const PASSWORD: &str = "synthetic-operator-password";
const ROUTES: &[(&str, &str)] = &[
    ("/setup", "user_id=synthetic-user&confirm_binding=true"),
    (
        "/enabled",
        "expected_config_version=1&enabled=false&confirm=true",
    ),
    ("/password/rotate", "expected_config_version=1&confirm=true"),
    ("/readers/add", "expected_config_version=1"),
    (
        "/readers/remove",
        "expected_config_version=1&reader_id=missing&confirm=true",
    ),
    ("/signers/add", "expected_config_version=1"),
    (
        "/signers/activate",
        "expected_config_version=1&key_id=missing&confirm=true",
    ),
    (
        "/signers/remove",
        "expected_config_version=1&key_id=missing&confirm=true",
    ),
    ("/sessions/revoke", "expected_config_version=1&confirm=true"),
    ("/export", "expected_config_version=1&reader_id=missing"),
    ("/probe", "expected_config_version=1&server_id=missing"),
];

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}
impl Reply {
    fn csrf(&self) -> String {
        extract(&self.body, "name=\"csrf\" value=\"", "\"")
    }
    fn password(&self) -> String {
        extract(
            &self.body,
            "<code id=\"corp-generated-password\">",
            "</code>",
        )
    }
    fn hardened(&self) {
        for (name, value) in [
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("x-robots-tag", "noindex"),
        ] {
            assert!(
                self.headers
                    .get(name)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains(value),
                "{name}"
            );
        }
        let html = self
            .headers
            .get("content-type")
            .is_some_and(|value| value.to_str().unwrap().starts_with("text/html"));
        let expected_referrer = if html
            && !self.status.is_redirection()
            && !self.headers.contains_key("content-disposition")
        {
            "same-origin"
        } else {
            "no-referrer"
        };
        assert_eq!(self.headers["referrer-policy"], expected_referrer);
        let csp = self
            .headers
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        for directive in [
            "script-src 'self'",
            "style-src 'self'",
            "connect-src 'self'",
            "form-action 'self'",
        ] {
            assert!(csp.contains(directive), "{csp}");
        }
        assert!(!csp.contains("'unsafe-inline'"));
    }
}
fn extract(body: &str, prefix: &str, suffix: &str) -> String {
    body.split_once(prefix)
        .expect("required spec markup")
        .1
        .split_once(suffix)
        .unwrap()
        .0
        .to_owned()
}
fn auth() -> String {
    format!("Basic {}", STANDARD.encode(format!("operator:{PASSWORD}")))
}
fn config(clock: Arc<AtomicI64>) -> OperatorConfig {
    OperatorConfig::from_parts(
        Some("operator".into()),
        Some(PASSWORD.into()),
        Some(ORIGIN.into()),
        "synthetic-install-secret",
    )
    .with_clock(Arc::new(move || clock.load(Ordering::SeqCst)))
}
struct Fixture {
    state: vpnctld::AppState,
    router: axum::Router,
    job: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.job.abort();
    }
}
impl Fixture {
    async fn publish(&self) -> Vec<u8> {
        let r = self.record().await;
        self.state
            .inv
            .update_corp_security(
                r.status.config_version,
                true,
                &r.credentials,
                "synthetic-fixture",
            )
            .await
            .unwrap();
        let r = self.record().await;
        let key = r
            .credentials
            .signing_keys
            .iter()
            .find(|k| k.id == r.status.active_key_id)
            .unwrap();
        let signer =
            PolicySigningKey::from_pkcs8_der(&STANDARD.decode(&key.pkcs8).unwrap()).unwrap();
        let signed = signer
            .sign(&PolicyPayload {
                schema: 1,
                policy_id: r.status.policy_id,
                key_id: key.id.clone(),
                revision: 1,
                published_at: NOW as u64,
                apply: "next_connection".into(),
                rules: vec![],
            })
            .unwrap();
        self.state
            .inv
            .publish_corp_policy(
                &CorpPublication {
                    expected_revision: 0,
                    expected_config_version: r.status.config_version,
                    key_id: key.id.clone(),
                    published_at: NOW,
                    payload_sha256: signed.payload_sha256.to_ascii_lowercase(),
                    payload: signed.payload_bytes,
                    envelope: signed.envelope.clone(),
                },
                "synthetic-fixture",
            )
            .await
            .unwrap();
        signed.envelope
    }

    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("synthetic.db"))
            .await
            .unwrap();
        inv.add_user(&User {
            id: UserId("synthetic-user".into()),
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        let (state, job) =
            app::make_app_state_for_tests(inv, Arc::new(vpnctl_kernels::build_registry().unwrap()));
        let clock = Arc::new(AtomicI64::new(NOW));
        let router = app::router_with_corp_operator(state.clone(), config(Arc::clone(&clock)));
        Self {
            state,
            router,
            job,
            _dir: dir,
        }
    }
    async fn send(&self, method: Method, uri: &str, body: &str, headers: &[(&str, &str)]) -> Reply {
        self.send_router(self.router.clone(), method, uri, body, headers)
            .await
    }
    async fn send_router(
        &self,
        router: axum::Router,
        method: Method,
        uri: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::from(body.to_owned()))
            .unwrap();
        for (name, value) in headers {
            request.headers_mut().append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = String::from_utf8(
            to_bytes(response.into_body(), 1_048_576)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let reply = Reply {
            status,
            headers,
            body,
        };
        reply.hardened();
        reply
    }
    async fn page(&self) -> Reply {
        self.send(
            Method::GET,
            "/admin/corp",
            "",
            &[("host", HOST), ("authorization", &auth())],
        )
        .await
    }
    async fn post_token(&self, route: &str, fields: &str, token: &str) -> Reply {
        self.send(
            Method::POST,
            &format!("/admin/corp{route}"),
            &format!("{fields}&csrf={token}"),
            &[
                ("host", HOST),
                ("authorization", &auth()),
                ("origin", ORIGIN),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
        )
        .await
    }
    async fn post(&self, route: &str, fields: &str) -> Reply {
        self.post_token(route, fields, &self.page().await.csrf())
            .await
    }
    async fn setup(&self) -> String {
        let reply = self
            .post("/setup", "user_id=synthetic-user&confirm_binding=true")
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.password()
    }
    async fn record(&self) -> vpnctl_inventory::CorpRecord {
        self.state.inv.corp_record().await.unwrap().unwrap()
    }

    async fn version_fields(&self) -> String {
        format!(
            "expected_config_version={}",
            self.record().await.status.config_version
        )
    }
}

#[tokio::test]
async fn every_operator_route_requires_operator_authentication() {
    for (route, fields) in ROUTES {
        for credential in [
            None,
            Some("Basic invalid"),
            Some("Bearer synthetic-reader"),
            Some("Basic d3Jvbmc6d3Jvbmc="),
        ] {
            let f = Fixture::new().await;
            let mut h = vec![
                ("host", HOST),
                ("origin", ORIGIN),
                ("content-type", "application/x-www-form-urlencoded"),
            ];
            if let Some(value) = credential {
                h.push(("authorization", value));
            }
            let r = f
                .send(Method::POST, &format!("/admin/corp{route}"), fields, &h)
                .await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{route}");
            assert!(f.state.inv.corp_record().await.unwrap().is_none());
        }
    }
    let f = Fixture::new().await;
    assert_eq!(
        f.send(
            Method::GET,
            "/admin/corp",
            "",
            &[
                ("host", HOST),
                ("cookie", "__Host-vpnctl_corp=synthetic-session")
            ]
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn corp_host_never_dispatches_to_operator_even_with_operator_credentials() {
    for path in ["/admin/corp", "/admin/corp/setup", "/admin/corp/unknown"] {
        let f = Fixture::new().await;
        assert_eq!(
            f.send(
                Method::GET,
                path,
                "",
                &[
                    ("host", "admin.corp.ninitux.com"),
                    ("authorization", &auth())
                ]
            )
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        assert!(f.state.inv.corp_record().await.unwrap().is_none());
    }
}

#[tokio::test]
async fn post_origin_requires_exact_single_pinned_origin_without_referer_fallback() {
    for origin in [
        None,
        Some("null"),
        Some("http://operator.example.test"),
        Some("https://operator.example.test/"),
        Some("https://evil.example.test"),
    ] {
        let f = Fixture::new().await;
        let token = f.page().await.csrf();
        let authorization = auth();
        let mut h = vec![
            ("host", HOST),
            ("authorization", authorization.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
            ("referer", ORIGIN),
        ];
        if let Some(value) = origin {
            h.push(("origin", value));
        }
        assert_eq!(
            f.send(
                Method::POST,
                "/admin/corp/setup",
                &format!("user_id=synthetic-user&confirm_binding=true&csrf={token}"),
                &h
            )
            .await
            .status,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn sanitized_status_and_debug_never_reveal_recoverable_credentials() {
    let f = Fixture::new().await;
    let password = f.setup().await;
    let r = f.record().await;
    let page = f.page().await;
    assert_eq!(page.status, StatusCode::OK);
    let debug = format!("{r:?}");
    for secret in [
        &password,
        &r.credentials.password_phc,
        &r.credentials.reader_tokens[0].token,
        &r.credentials.signing_keys[0].pkcs8,
    ] {
        assert!(!page.body.contains(secret));
        assert!(!debug.contains(secret));
    }
    for safe in [
        &r.status.policy_id,
        &r.status.active_key_id,
        &r.credentials.reader_tokens[0].id,
    ] {
        assert!(page.body.contains(safe));
    }
    assert!(!page.body.contains("<script>"));
    assert!(!page.body.contains("SSH"));
}

#[tokio::test]
async fn optional_synthetic_ui_capture_contains_actual_router_responses() {
    let Some(output) = std::env::var_os("CORP_OPERATOR_UI_OUTPUT_DIR") else {
        return;
    };
    let f = Fixture::new().await;
    let output = std::path::PathBuf::from(output);
    std::fs::create_dir_all(&output).unwrap();
    fn save(output: &std::path::Path, name: &str, reply: &Reply) {
        std::fs::write(output.join(format!("{name}.html")), &reply.body).unwrap();
        let headers: serde_json::Map<String, serde_json::Value> = reply
            .headers
            .iter()
            .filter(|(k, _)| {
                matches!(
                    k.as_str(),
                    "cache-control"
                        | "referrer-policy"
                        | "x-content-type-options"
                        | "x-frame-options"
                        | "x-robots-tag"
                        | "content-security-policy"
                        | "content-type"
                )
            })
            .map(|(k, v)| {
                (
                    k.to_string(),
                    serde_json::Value::String(v.to_str().unwrap().into()),
                )
            })
            .collect();
        std::fs::write(
            output.join(format!("{name}.json")),
            serde_json::to_vec_pretty(
                &serde_json::json!({"status":reply.status.as_u16(),"headers":headers}),
            )
            .unwrap(),
        )
        .unwrap();
    }
    save(&output, "setup", &f.page().await);
    let reveal = f
        .post("/setup", "user_id=synthetic-user&confirm_binding=true")
        .await;
    assert_eq!(reveal.status, StatusCode::OK);
    assert!(reveal.body.contains("настройка диагностики не завершилась"));
    assert!(reveal.body.contains("Повторить настройку диагностики"));
    save(&output, "password-result", &reveal);
    assert_eq!(
        f.post("/readers/add", &f.version_fields().await)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        f.post("/signers/add", &f.version_fields().await)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    // An eligible but unverified synthetic endpoint supplies the per-server
    // probe form without any network access or claimed exit verification.
    let server_id = vpnctl_core::ServerId("synthetic-ui-server".into());
    f.state
        .inv
        .add_server(&vpnctl_core::Server {
            id: server_id.clone(),
            address: "192.0.2.10".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![vpnctl_core::ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "synthetic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    f.state
        .inv
        .grant(&UserId("synthetic-user".into()), &server_id)
        .await
        .unwrap();
    for (name, value) in [
        ("vless.public_key", URL_SAFE_NO_PAD.encode([7_u8; 32])),
        ("vless.short_id", "12345678".into()),
        ("vless.sni", "www.example.com".into()),
    ] {
        f.state
            .inv
            .set_server_secret(&server_id, name, &value)
            .await
            .unwrap();
    }
    let eligible = vpnctld::corp_portal::eligibility::eligible_servers(
        &f.state,
        &UserId("synthetic-user".into()),
    )
    .await
    .unwrap();
    assert!(eligible.iter().any(|server| server.server_id == server_id));
    assert!(f.state.inv.corp_verified_egress().await.unwrap().is_empty());
    let status = f.page().await;
    save(&output, "status", &status);
    let companies = f
        .send(
            Method::GET,
            "/admin/corp/companies",
            "",
            &[("host", HOST), ("authorization", &auth())],
        )
        .await;
    assert_eq!(companies.status, StatusCode::OK);
    save(&output, "company-list", &companies);
    let companies_ink = f
        .send(
            Method::GET,
            "/admin/corp/companies",
            "",
            &[
                ("host", HOST),
                ("authorization", &auth()),
                ("cookie", "vpnctl_theme=ink; vpnctl_accent=forest"),
            ],
        )
        .await;
    assert_eq!(companies_ink.status, StatusCode::OK);
    save(&output, "company-list-ink", &companies_ink);
    let selected = f
        .send(
            Method::GET,
            "/admin/corp/company/legacy",
            "",
            &[("host", HOST), ("authorization", &auth())],
        )
        .await;
    assert_eq!(selected.status, StatusCode::OK);
    save(&output, "company-selected", &selected);
    for (route, _) in ROUTES.iter().filter(|(r, _)| *r != "/setup") {
        assert!(
            status.body.contains(&format!("/admin/corp{route}")),
            "missing form {route}"
        );
    }
    let conflict = f
        .post("/sessions/revoke", "expected_config_version=1&confirm=true")
        .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    save(&output, "conflict", &conflict);
    let css = f
        .send(
            Method::GET,
            "/admin/corp/assets/operator.css",
            "",
            &[("host", HOST), ("authorization", &auth())],
        )
        .await;
    assert_eq!(css.status, StatusCode::OK);
    std::fs::create_dir_all(output.join("assets")).unwrap();
    std::fs::write(output.join("assets/operator.css"), css.body).unwrap();
}

#[tokio::test]
async fn security_changes_revoke_existing_sessions_and_reject_in_flight_old_generation() {
    for route in [
        "/password/rotate",
        "/readers/add",
        "/signers/add",
        "/sessions/revoke",
        "/enabled",
    ] {
        let f = Fixture::new().await;
        f.setup().await;
        f.publish().await;
        let before = f.record().await;
        let digest = "a".repeat(64);
        let input = vpnctl_inventory::CorpSessionInput {
            token_hash: digest.clone(),
            csrf_token: "A".repeat(43),
            expires_at: NOW + 100,
        };
        f.state
            .inv
            .issue_corp_session(
                before.status.auth_generation,
                &input,
                NOW,
                "synthetic-fixture",
            )
            .await
            .unwrap();
        assert!(
            f.state
                .inv
                .corp_session(&digest, NOW)
                .await
                .unwrap()
                .is_some()
        );
        let extra = match route {
            "/enabled" => "&enabled=false&confirm=true",
            "/password/rotate" | "/sessions/revoke" => "&confirm=true",
            _ => "",
        };
        let reply = f
            .post(route, &format!("{}{extra}", f.version_fields().await))
            .await;
        assert!(matches!(
            reply.status,
            StatusCode::OK | StatusCode::SEE_OTHER
        ));
        assert!(
            f.state
                .inv
                .corp_session(&digest, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            f.state
                .inv
                .issue_corp_session(
                    before.status.auth_generation,
                    &input,
                    NOW,
                    "synthetic-fixture"
                )
                .await
                .is_err()
        );
    }
}
