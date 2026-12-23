//! HTTP contract and protected admin dashboard tests for
//! `POST /api/v1/vpnrouter/probes`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, PROXY_AUTHORIZATION, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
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
const OTHER_IP: &str = "198.51.100.23";
/// SHA-256 of UTF-8 `198.51.100.23`, lowercase hex.
const OTHER_NODE: &str = "bfeb4c6192985efa05e7fa0740ac45708a515e569e7edaec7fc060ff72b44a0c";
const ESCAPE_IP: &str = "192.0.2.44";
/// SHA-256 of UTF-8 `192.0.2.44`, lowercase hex.
const ESCAPE_NODE: &str = "1a17a4b9dec75a663e54e523037f05b0e5a5e13d023247a6b0f9774cc80829a2";
/// SHA-256 of UTF-8 `192.0.2.99`, lowercase hex; no server has this IP.
const UNKNOWN_NODE: &str = "d7242bde4b395af9e8c499fef7d92dd3135775d3a3a6c754b9daa95045b8bb70";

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

    async fn dashboard(&self, lang_cookie: Option<&str>) -> String {
        let mut builder = Request::builder()
            .uri("/admin/")
            .header("host", "localhost");
        if let Some(cookie) = lang_cookie {
            builder = builder.header(COOKIE, cookie);
        }
        let (status, _headers, body) = self.call(builder.body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        String::from_utf8(body).unwrap()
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

fn row_count(section: &str) -> usize {
    section.matches("<tr data-probe-node=").count()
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

#[tokio::test]
async fn empty_dashboard_and_unknown_or_workload_nodes_are_discarded() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP, "Hetzner").await;

    let html_en = fixture.dashboard(None).await;
    let section_en = probes_section(&html_en);
    assert_eq!(
        row_count(section_en),
        0,
        "empty probes section: {section_en}"
    );
    assert!(section_en.contains(r##"href="#fleet-current-path""##));
    assert!(!section_en.contains("<details"));

    let html_ru = fixture.dashboard(Some("vpnctl_lang=ru")).await;
    let section_ru = probes_section(&html_ru);
    assert!(section_ru.contains("Регулярные прямые проверки VPNRouter"));
    assert_eq!(row_count(section_ru), 0);

    // Unknown node returns empty 204 and is discarded.
    fixture
        .expect_probe(
            &probe_json(UNKNOWN_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;

    // WorkloadOnly server returns empty 204 and is discarded.
    fixture
        .state
        .inv
        .set_role(
            &ServerId("alpha".into()),
            vpnctl_inventory::ServerRole::WorkloadOnly,
        )
        .await
        .unwrap();
    fixture
        .expect_probe(
            &probe_json(KNOWN_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    fixture
        .state
        .inv
        .set_role(
            &ServerId("alpha".into()),
            vpnctl_inventory::ServerRole::VpnExit,
        )
        .await
        .unwrap();

    let html = fixture.dashboard(None).await;
    assert_eq!(row_count(probes_section(&html)), 0);
}

#[tokio::test]
async fn known_node_probes_are_counted_with_provider_profile_freshness_and_zero_audit_writes() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP, "Hetzner").await;
    fixture.add_server("beta", OTHER_IP, "generic").await;
    let audits_before = fixture.state.inv.recent_audit(1000).await.unwrap().len();

    for result in [
        "verified",
        "verified",
        "failed",
        "unverified",
        "unverified",
        "unverified",
    ] {
        fixture
            .expect_probe(
                &probe_json(KNOWN_NODE, "vless", "direct", result),
                StatusCode::NO_CONTENT,
            )
            .await;
    }
    fixture
        .expect_probe(
            &probe_json(OTHER_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    fixture
        .expect_probe(
            &probe_json(UNKNOWN_NODE, "vless", "direct", "failed"),
            StatusCode::NO_CONTENT,
        )
        .await;

    let audits_after = fixture.state.inv.recent_audit(1000).await.unwrap().len();
    assert_eq!(
        audits_after, audits_before,
        "periodic probes must never write audit rows"
    );

    let html_en = fixture.dashboard(None).await;
    let section_en = probes_section(&html_en);
    assert_eq!(row_count(section_en), 2, "expected 2 rows: {section_en}");
    assert_eq!(
        section_en
            .matches(&expected_row("alpha", "Hetzner", 2, 1, 3, "fresh"))
            .count(),
        1,
        "missing alpha row: {section_en}"
    );
    assert_eq!(
        section_en
            .matches(&expected_row("beta", "", 1, 0, 0, "fresh"))
            .count(),
        1,
        "missing beta row: {section_en}"
    );
    assert!(section_en.contains("Direct VLESS REALITY (IPv4)"));
    assert!(section_en.contains("Hetzner"));
    assert!(section_en.contains("Not set"));
    assert!(section_en.contains("Fresh (&lt; 15m)"));
    assert!(section_en.contains("WebSocket"));
    assert!(!section_en.contains("<details"));

    let html_ru = fixture.dashboard(Some("vpnctl_lang=ru")).await;
    let section_ru = probes_section(&html_ru);
    assert!(section_ru.contains("Прямой VLESS REALITY (IPv4)"));
    assert!(section_ru.contains("Не указан"));
    assert!(section_ru.contains("Свежие (&lt; 15 мин)"));
}

#[tokio::test]
async fn strict_protocol_route_and_result_validation_only_accepts_direct_vless() {
    let fixture = Fixture::new().await;

    for bad_protocol in [
        "ws",
        "grpc",
        "xhttp",
        "hysteria2",
        "tuic",
        "wireguard",
        "other",
        "vless+reality",
        "VLESS",
        "",
    ] {
        fixture
            .expect_probe(
                &probe_json(UNKNOWN_NODE, bad_protocol, "direct", "verified"),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    for bad_route in ["relay", "ipv6", "DIRECT", ""] {
        fixture
            .expect_probe(
                &probe_json(UNKNOWN_NODE, "vless", bad_route, "verified"),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }

    for bad_result in ["ok", "success", "timeout", "VERIFIED", ""] {
        fixture
            .expect_probe(
                &probe_json(UNKNOWN_NODE, "vless", "direct", bad_result),
                StatusCode::BAD_REQUEST,
            )
            .await;
    }
}

#[tokio::test]
async fn replacement_address_starts_with_no_reports_and_ignores_late_old_results() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP, "Hetzner").await;
    let old = probe_json(KNOWN_NODE, "vless", "direct", "failed");
    fixture.expect_probe(&old, StatusCode::NO_CONTENT).await;
    assert_eq!(row_count(probes_section(&fixture.dashboard(None).await)), 1);

    fixture
        .state
        .inv
        .update_server_address(&ServerId("alpha".into()), OTHER_IP, 22, "root")
        .await
        .unwrap();
    fixture.expect_probe(&old, StatusCode::NO_CONTENT).await;
    assert_eq!(row_count(probes_section(&fixture.dashboard(None).await)), 0);

    fixture
        .expect_probe(
            &probe_json(OTHER_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    let page = fixture.dashboard(None).await;
    let section = probes_section(&page);
    assert_eq!(row_count(section), 1);
    assert!(section.contains(&expected_row("alpha", "Hetzner", 1, 0, 0, "fresh")));
}

#[tokio::test]
async fn reject_non_object_trailing_data_and_non_integer_schema() {
    let fixture = Fixture::new().await;
    let valid = probe_json(KNOWN_NODE, "vless", "direct", "verified");
    for invalid in [
        format!("{valid} trailing"),
        valid.replace("\"schema\":1", "\"schema\":1.0"),
        format!(r#"[1,"{KNOWN_NODE}","vless","direct","verified"]"#),
    ] {
        fixture
            .expect_probe(&invalid, StatusCode::BAD_REQUEST)
            .await;
    }
}

#[tokio::test]
async fn headers_query_media_type_method_and_body_size_are_strictly_enforced() {
    let fixture = Fixture::new().await;
    let valid = probe_json(UNKNOWN_NODE, "vless", "direct", "verified");

    // Query strings rejected with empty 400.
    {
        let uri = format!("{PATH}?");
        let (status, _, body) = fixture
            .call(probe_request(&uri, Some("application/json"), &valid, PEER))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "uri {uri}");
        assert!(body.is_empty());
    }

    // Auth / cookie / identity headers rejected with empty 400.
    for (name, value) in [
        (PROXY_AUTHORIZATION.as_str(), "Basic dGVzdDp0ZXN0"),
        ("x-vpnctl-identity", "synthetic-id"),
    ] {
        let mut req = probe_request(PATH, Some("application/json"), &valid, PEER);
        req.headers_mut().insert(
            axum::http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
        let (status, _, body) = fixture.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "header {name}");
        assert!(body.is_empty());
    }

    // Invalid Content-Type values rejected with empty 415.
    for content_type in [
        Some("application/json; charset=utf-8; foo=bar"),
        Some("application/json; charset=utf-8; charset=utf-8"),
        Some("application/json; charset=\"utf-8"),
    ] {
        let (status, _, body) = fixture
            .call(probe_request(PATH, content_type, &valid, PEER))
            .await;
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "ct {content_type:?}"
        );
        assert!(body.is_empty());
    }
    let mut dup_ct = probe_request(PATH, Some("application/json"), &valid, PEER);
    dup_ct
        .headers_mut()
        .append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let (status, _, body) = fixture.call(dup_ct).await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(body.is_empty());

    // Valid Content-Type variants accepted with empty 204.
    {
        let content_type = "APPLICATION/JSON; CHARSET=\"UTF-8\"";
        let (status, _, body) = fixture
            .call(probe_request(PATH, Some(content_type), &valid, PEER))
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "valid ct {content_type}");
        assert!(body.is_empty());
    }

    // Larger than the generic body limit.
    let pad_10k = " ".repeat(10 * 1024);
    fixture
        .expect_probe(&pad_10k, StatusCode::PAYLOAD_TOO_LARGE)
        .await;

    // Non-POST method returns 405.
    let get_req = Request::builder()
        .method("GET")
        .uri(PATH)
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = fixture.call(get_req).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn dashboard_escapes_server_id_and_hoster_in_probe_row() {
    let fixture = Fixture::new().await;
    fixture.add_server("edge&x", ESCAPE_IP, "Acme <Host>").await;
    fixture
        .expect_probe(
            &probe_json(ESCAPE_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;

    let html = fixture.dashboard(None).await;
    let section = probes_section(&html);
    assert_eq!(row_count(section), 1, "escaped row missing: {section}");
    assert!(
        section.contains(&expected_row(
            "edge&amp;x",
            "Acme &lt;Host&gt;",
            1,
            0,
            0,
            "fresh",
        )),
        "server id and hoster must be HTML-escaped: {section}"
    );
    assert!(!section.contains(r#"data-probe-node="edge&x""#));
    assert!(!section.contains("Acme <Host>"));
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

#[tokio::test]
async fn overloaded_receiver_returns_empty_429_before_inventory_lookup_and_does_not_count() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP, "Hetzner").await;
    let valid = probe_json(KNOWN_NODE, "vless", "direct", "verified");

    for _ in 0..60 {
        fixture
            .expect_probe("not json", StatusCode::BAD_REQUEST)
            .await;
    }
    fixture
        .expect_probe(&valid, StatusCode::TOO_MANY_REQUESTS)
        .await;
    let mapped_peer = probe_request(
        PATH,
        Some("application/json"),
        &valid,
        "[::ffff:127.0.0.1]:40000",
    );
    assert_eq!(
        fixture.call(mapped_peer).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(row_count(probes_section(&fixture.dashboard(None).await)), 0);
}

// Independent HTTP contract suite, sharing only the router fixture.

const MAX_BODY_BYTES: usize = 512;
const KNOWN_NODE_IPV4: &str = "203.0.113.10";
const UNKNOWN_NODE_IPV4: &str = "198.51.100.99";
const CLIENT_PEER_IPV4: &str = "192.0.2.42";

async fn http_fixture() -> Fixture {
    let fx = Fixture::new().await;
    fx.add_server("probe-node-1", KNOWN_NODE_IPV4, "fixture")
        .await;
    fx
}

fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(input.as_bytes()))
}

fn valid_payload(node_hash: &str, result: &str) -> String {
    format!(
        r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","result":"{result}"}}"#
    )
}

fn pad_json_to_len(json: &str, target_len: usize) -> Vec<u8> {
    assert!(
        json.len() <= target_len,
        "base JSON ({}) exceeds target length ({target_len})",
        json.len()
    );
    let mut bytes = Vec::with_capacity(target_len);
    bytes.extend_from_slice(json.as_bytes());
    bytes.resize(target_len, b' ');
    bytes
}

fn build_post(
    uri: &str,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(ct) = content_type {
        builder = builder.header("content-type", ct);
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, HeaderValue::from_str(value).unwrap());
    }
    let mut req = builder.body(body.into()).unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        CLIENT_PEER_IPV4.parse().unwrap(),
        45_123,
    )));
    req
}

fn assert_no_echo(headers: &HeaderMap, body: &[u8], needles: &[&str]) {
    let body_text = String::from_utf8_lossy(body);
    for needle in needles {
        assert!(
            !body_text.contains(needle),
            "response body echoed forbidden input marker {needle:?}: {body_text:?}"
        );
        for (name, value) in headers {
            let val_text = value.to_str().unwrap_or("");
            assert!(
                !val_text.contains(needle),
                "response header {name} echoed forbidden input marker {needle:?}: {val_text:?}"
            );
        }
    }
}

#[tokio::test]
async fn accepts_valid_probe_for_known_node_all_results() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);

    for result in ["verified", "failed", "unverified"] {
        let req = build_post(
            PATH,
            Some("application/json"),
            &[],
            valid_payload(&node_hash, result),
        );
        let (status, _headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "result={result}");
        assert!(body.is_empty(), "204 response must have empty body");
    }
}

#[tokio::test]
async fn accepts_valid_probe_for_unknown_node_with_204_and_empty_body() {
    let fx = http_fixture().await;
    let unknown_hash = sha256_hex(UNKNOWN_NODE_IPV4);

    for result in ["verified", "failed", "unverified"] {
        let req = build_post(
            PATH,
            Some("application/json"),
            &[],
            valid_payload(&unknown_hash, result),
        );
        let (status, _headers, body) = fx.call(req).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "unknown node result={result}"
        );
        assert!(body.is_empty(), "204 response must have empty body");
    }
}

#[tokio::test]
async fn accepts_utf8_charset_content_type_and_reordered_fields() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let reordered = format!(
        r#"{{"result":"verified","route":"direct","protocol":"vless","node":"{node_hash}","schema":1}}"#
    );

    let req = build_post(
        PATH,
        Some("application/json; charset=utf-8"),
        &[],
        reordered,
    );
    let (status, _headers, body) = fx.call(req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_empty(), "204 response must have empty body");
}

#[tokio::test]
async fn accepts_exact_512_byte_payload_boundary() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let padded = pad_json_to_len(&valid_payload(&node_hash, "verified"), MAX_BODY_BYTES);
    assert_eq!(padded.len(), MAX_BODY_BYTES);

    let req = build_post(PATH, Some("application/json"), &[], padded);
    let (status, _headers, body) = fx.call(req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(body.is_empty(), "204 response must have empty body");
}

#[tokio::test]
async fn rejects_payload_over_512_bytes_with_413_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let base = valid_payload(&node_hash, "verified");

    for size in [MAX_BODY_BYTES + 1, 1024] {
        let oversized = pad_json_to_len(&base, size);
        assert_eq!(oversized.len(), size);

        let req = build_post(PATH, Some("application/json"), &[], oversized);
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "size={size}");
        assert_no_echo(&headers, &body, &[&node_hash]);
    }

    let canary = "canary-oversized-marker-513";
    let mut noisy = format!(r#"{{"extra":"{canary}","padding":""#);
    while noisy.len() < MAX_BODY_BYTES + 10 {
        noisy.push('x');
    }
    noisy.push_str(r#""}"#);
    let req = build_post(PATH, Some("application/json"), &[], noisy);
    let (status, headers, body) = fx.call(req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_no_echo(&headers, &body, &[canary]);
}

#[tokio::test]
async fn rejects_missing_or_wrong_content_type_with_415_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let payload = valid_payload(&node_hash, "verified");

    let invalid_types: &[Option<&str>] = &[
        None,
        Some("text/plain"),
        Some("text/plain; charset=utf-8"),
        Some("application/x-www-form-urlencoded"),
        Some("application/octet-stream"),
        Some("application/problem+json"),
        Some("application/json; charset=iso-8859-1"),
        Some("application/x-canary-mime-415"),
    ];

    for ct in invalid_types {
        let req = build_post(PATH, *ct, &[], payload.clone());
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "ct={ct:?}");
        assert_no_echo(&headers, &body, &[&node_hash, "canary-mime-415"]);
    }
}

#[tokio::test]
async fn rejects_missing_required_fields_with_400() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);

    let cases: &[(&str, String)] = &[
        (
            "missing_schema",
            format!(
                r#"{{"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "missing_node",
            r#"{"schema":1,"protocol":"vless","route":"direct","result":"verified"}"#.to_owned(),
        ),
        (
            "missing_protocol",
            format!(r#"{{"schema":1,"node":"{node_hash}","route":"direct","result":"verified"}}"#),
        ),
        (
            "missing_route",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","result":"verified"}}"#
            ),
        ),
        (
            "missing_result",
            format!(r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct"}}"#),
        ),
    ];

    for (label, payload) in cases {
        let req = build_post(PATH, Some("application/json"), &[], payload.clone());
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "case={label}");
        assert_no_echo(&headers, &body, &[&node_hash]);
    }
}

#[tokio::test]
async fn rejects_extra_fields_with_400_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let canary_key = "canary_extra_key_400";
    let canary_val = "canary-extra-val-400";

    let payloads = [
        format!(
            r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified","{canary_key}":"{canary_val}"}}"#
        ),
        format!(
            r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified","extra":1}}"#
        ),
    ];

    for payload in payloads {
        let req = build_post(PATH, Some("application/json"), &[], payload);
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_no_echo(&headers, &body, &[&node_hash, canary_key, canary_val]);
    }
}

#[tokio::test]
async fn rejects_duplicate_fields_with_400_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let other_hash = sha256_hex(UNKNOWN_NODE_IPV4);

    let cases: &[(&str, String)] = &[
        (
            "duplicate_schema",
            format!(
                r#"{{"schema":1,"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "duplicate_node",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","node":"{other_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "duplicate_protocol",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "duplicate_route",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "duplicate_result",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified","result":"failed"}}"#
            ),
        ),
    ];

    for (label, payload) in cases {
        let req = build_post(PATH, Some("application/json"), &[], payload.clone());
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "case={label}");
        assert_no_echo(&headers, &body, &[&node_hash, &other_hash]);
    }
}

#[tokio::test]
async fn rejects_wrong_field_types_and_malformed_json_with_400_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let canary = "canary-malformed-type-400";

    let cases: &[(&str, String)] = &[
        (
            "schema_string",
            format!(
                r#"{{"schema":"1","node":"{node_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "schema_bool",
            format!(
                r#"{{"schema":true,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "schema_float",
            format!(
                r#"{{"schema":1.5,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "schema_null",
            format!(
                r#"{{"schema":null,"node":"{node_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "node_number",
            r#"{"schema":1,"node":12345,"protocol":"vless","route":"direct","result":"verified"}"#
                .to_owned(),
        ),
        (
            "node_array",
            r#"{"schema":1,"node":[],"protocol":"vless","route":"direct","result":"verified"}"#
                .to_owned(),
        ),
        (
            "protocol_number",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":1,"route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "route_bool",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":false,"result":"verified"}}"#
            ),
        ),
        (
            "result_null",
            format!(
                r#"{{"schema":1,"node":"{node_hash}","protocol":"vless","route":"direct","result":null}}"#
            ),
        ),
        ("root_array", "[]".to_owned()),
        (
            "root_array_matching_field_order",
            format!(r#"[1,"{node_hash}","vless","direct","verified"]"#),
        ),
        ("root_string", format!(r#""{canary}""#)),
        ("root_null", "null".to_owned()),
        ("empty_body", String::new()),
        (
            "truncated_json",
            format!(r#"{{"schema":1,"node":"{canary}"#),
        ),
    ];

    for (label, payload) in cases {
        let req = build_post(PATH, Some("application/json"), &[], payload.clone());
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "case={label}");
        assert_no_echo(&headers, &body, &[&node_hash, canary]);
    }
}

#[tokio::test]
async fn rejects_invalid_field_values_and_node_hash_boundaries_with_400_without_echo() {
    let fx = http_fixture().await;
    let valid_hash = sha256_hex(KNOWN_NODE_IPV4);
    let short_63 = &valid_hash[..63];
    let long_65 = format!("{valid_hash}a");
    let upper_64 = valid_hash.to_ascii_uppercase();
    let mut mixed_64 = valid_hash.clone();
    mixed_64.replace_range(0..1, "A");
    let non_hex_64 = format!("{}g", &valid_hash[..63]);
    let canary_proto = "canary-proto-val";
    let canary_route = "canary-route-val";
    let canary_result = "canary-result-val";

    let cases: &[(&str, String)] = &[
        (
            "schema_zero",
            format!(
                r#"{{"schema":0,"node":"{valid_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "schema_two",
            format!(
                r#"{{"schema":2,"node":"{valid_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "schema_negative",
            format!(
                r#"{{"schema":-1,"node":"{valid_hash}","protocol":"vless","route":"direct","result":"verified"}}"#
            ),
        ),
        ("node_63_hex", valid_payload(short_63, "verified")),
        ("node_65_hex", valid_payload(&long_65, "verified")),
        ("node_uppercase_64", valid_payload(&upper_64, "verified")),
        ("node_mixed_case_64", valid_payload(&mixed_64, "verified")),
        ("node_non_hex_64", valid_payload(&non_hex_64, "verified")),
        ("node_raw_ipv4", valid_payload(KNOWN_NODE_IPV4, "verified")),
        ("node_empty", valid_payload("", "verified")),
        (
            "protocol_wrong",
            format!(
                r#"{{"schema":1,"node":"{valid_hash}","protocol":"{canary_proto}","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "protocol_uppercase",
            format!(
                r#"{{"schema":1,"node":"{valid_hash}","protocol":"VLESS","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "protocol_with_reality_suffix",
            format!(
                r#"{{"schema":1,"node":"{valid_hash}","protocol":"vless+reality","route":"direct","result":"verified"}}"#
            ),
        ),
        (
            "route_wrong",
            format!(
                r#"{{"schema":1,"node":"{valid_hash}","protocol":"vless","route":"{canary_route}","result":"verified"}}"#
            ),
        ),
        (
            "route_uppercase",
            format!(
                r#"{{"schema":1,"node":"{valid_hash}","protocol":"vless","route":"DIRECT","result":"verified"}}"#
            ),
        ),
        ("result_wrong", valid_payload(&valid_hash, canary_result)),
        ("result_uppercase", valid_payload(&valid_hash, "VERIFIED")),
        ("result_empty", valid_payload(&valid_hash, "")),
    ];

    for (label, payload) in cases {
        let req = build_post(PATH, Some("application/json"), &[], payload.clone());
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "case={label}");
        assert_no_echo(
            &headers,
            &body,
            &[
                &valid_hash,
                &upper_64,
                &non_hex_64,
                KNOWN_NODE_IPV4,
                canary_proto,
                canary_route,
                canary_result,
            ],
        );
    }
}

#[tokio::test]
async fn rejects_query_string_with_400_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let payload = valid_payload(&node_hash, "verified");
    let canary = "canary-query-param-771";

    for uri in [format!("{PATH}?q={canary}"), format!("{PATH}?v=1")] {
        let req = build_post(&uri, Some("application/json"), &[], payload.clone());
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "uri={uri}");
        assert_no_echo(&headers, &body, &[&node_hash, canary]);
    }
}

#[tokio::test]
async fn rejects_cookie_header_with_400_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let canary = "canary-cookie-secret-882";

    let req = build_post(
        PATH,
        Some("application/json"),
        &[("cookie", &format!("session={canary}"))],
        valid_payload(&node_hash, "verified"),
    );
    let (status, headers, body) = fx.call(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_no_echo(&headers, &body, &[&node_hash, canary]);
}

#[tokio::test]
async fn rejects_authorization_header_with_400_without_echo() {
    let fx = http_fixture().await;
    let node_hash = sha256_hex(KNOWN_NODE_IPV4);
    let bearer_canary = "canary-bearer-token-993";
    let basic_canary = "dGVzdDpzZWNyZXQ=";

    for auth_value in [
        format!("Bearer {bearer_canary}"),
        format!("Basic {basic_canary}"),
    ] {
        let req = build_post(
            PATH,
            Some("application/json"),
            &[("authorization", &auth_value)],
            valid_payload(&node_hash, "verified"),
        );
        let (status, headers, body) = fx.call(req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_no_echo(&headers, &body, &[&node_hash, bearer_canary, basic_canary]);
    }
}
