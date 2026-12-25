//! HTTP contract and protected admin dashboard tests for
//! `POST /api/v1/vpnrouter/probes`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::SqliteInventory;

const PATH: &str = "/api/v1/vpnrouter/probes";
const PEER: &str = "127.0.0.1:40000";

const KNOWN_IP: &str = "203.0.113.7";
/// SHA-256 of UTF-8 `203.0.113.7`, lowercase hex.
const KNOWN_NODE: &str = "fec52565aa0cf18f57d7cf5b3ac728503b8992d2d6f7d46da1d1201090902b02";

struct Fixture {
    _dir: TempDir,
    state: vpnctld::AppState,
    app: Router,
    writer: tokio::task::JoinHandle<()>,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let inventory = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let registry = Arc::new(vpnctl_kernels::build_registry().unwrap());
        let (state, writer) = vpnctld::make_app_state_for_tests(inventory, registry);
        let app = vpnctld::router(state.clone());
        Self {
            _dir: dir,
            state,
            app,
            writer,
        }
    }

    async fn add_server(&self, id: &str, address: &str, hoster: &str) {
        self.state
            .inv
            .add_server(&Server {
                id: ServerId(id.into()),
                address: address.into(),
                ssh_port: 22,
                ssh_user: "root".into(),
                kernels: vec![KernelId("sing-box".into())],
                enabled_protocols: vec![ProtocolId("vless+reality".into())],
                trusted_host_fingerprint: None,
                hoster: hoster.into(),
                jump_via: None,
                usage_coefficient: 1.0,
            })
            .await
            .unwrap();
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    async fn post_probe(&self, body: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.call(probe_request(PATH, Some("application/json"), body, PEER))
            .await
    }

    async fn expect_probe(&self, body: &str, expected: StatusCode) {
        let (status, headers, response_body) = self.post_probe(body).await;
        assert_eq!(
            status,
            expected,
            "unexpected status for body {body:?}: {}",
            String::from_utf8_lossy(&response_body)
        );
        assert!(
            response_body.is_empty(),
            "probe response must be empty, got {response_body:?}"
        );
        assert!(
            headers.get("set-cookie").is_none(),
            "probe response must never set a cookie"
        );
        assert_eq!(
            headers
                .get(CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            headers
                .get(X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

fn probe_json(node: &str, protocol: &str, route: &str, result: &str) -> String {
    format!(
        r#"{{"schema":1,"node":"{node}","protocol":"{protocol}","route":"{route}","result":"{result}"}}"#
    )
}

fn probe_request(uri: &str, content_type: Option<&str>, body: &str, peer: &str) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    let mut request = builder.body(Body::from(body.to_owned())).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    request
}

fn probes_section(html: &str) -> &str {
    let marker = r#"id="vpnrouter-probes""#;
    let position = html
        .find(marker)
        .unwrap_or_else(|| panic!("missing {marker} in dashboard"));
    let start = html[..position]
        .rfind("<section")
        .expect("vpnrouter-probes id must be on a section");
    let end = html[start..]
        .find("</section>")
        .expect("vpnrouter-probes section closing tag");
    &html[start..start + end]
}

fn expected_row(
    server_id: &str,
    hoster: &str,
    verified: u32,
    failed: u32,
    unverified: u32,
    freshness: &str,
) -> String {
    format!(
        r#"<tr data-probe-node="{server_id}" data-hoster="{hoster}" data-protocol="vless" data-route="direct" data-verified="{verified}" data-failed="{failed}" data-unverified="{unverified}" data-freshness="{freshness}">"#
    )
}

// Admin credentials are process-global, so isolate this test in a child process.
#[tokio::test]
async fn admin_dashboard_requires_auth_and_public_endpoint_rejects_auth_material() {
    const CHILD: &str = "VPNCTL_VPNROUTER_PROBES_SPEC_CHILD";
    const USER: &str = "probes-spec-admin";
    const PASSWORD: &str = "test-only-not-a-deployed-password";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "admin_dashboard_requires_auth_and_public_endpoint_rejects_auth_material",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("VPNCTLD_ADMIN_USER", USER)
            .env("VPNCTLD_ADMIN_PASSWORD", PASSWORD)
            .status()
            .unwrap();
        assert!(status.success(), "isolated probes admin spec failed");
        return;
    }

    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP, "Hetzner").await;
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));

    fixture
        .expect_probe(
            &probe_json(KNOWN_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;

    for credentials in [None, Some("Basic invalid".to_string())] {
        let mut builder = Request::builder()
            .uri("/admin/")
            .header("host", "localhost");
        if let Some(credentials) = &credentials {
            builder = builder.header(AUTHORIZATION, credentials);
        }
        let (status, headers, body) = fixture.call(builder.body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.contains_key(WWW_AUTHENTICATE));
        assert!(
            !String::from_utf8_lossy(&body).contains("vpnrouter-probes"),
            "unauthenticated dashboard must not expose probes section"
        );
    }

    let request = Request::builder()
        .uri("/admin/")
        .header("host", "localhost")
        .header(AUTHORIZATION, &auth)
        .body(Body::empty())
        .unwrap();
    let (status, _headers, body) = fixture.call(request).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(body).unwrap();
    let section = probes_section(&html);
    assert_eq!(
        section
            .matches(&expected_row("alpha", "Hetzner", 1, 0, 0, "fresh"))
            .count(),
        1,
        "authenticated dashboard must show probe row: {section}"
    );

    let mut authed_probe = probe_request(
        PATH,
        Some("application/json"),
        &probe_json(KNOWN_NODE, "vless", "direct", "verified"),
        PEER,
    );
    authed_probe
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_str(&auth).unwrap());
    let (status, _headers, response_body) = fixture.call(authed_probe).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(response_body.is_empty());
}
