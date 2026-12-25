//! Independent HTTP contract tests for `POST /api/v1/vpnrouter/quality` and
//! the authenticated admin dashboard quality section.
//!
//! Derived only from `docs/specs/vpnrouter-quality-reports.md` and the public
//! daemon integration fixtures. The tests drive the public router over HTTP and
//! never inspect the handler or dashboard implementation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::SqliteInventory;

const PATH: &str = "/api/v1/vpnrouter/quality";
const PEER: &str = "127.0.0.1:40000";

const KNOWN_IP: &str = "203.0.113.7";
/// SHA-256 of the UTF-8 bytes `203.0.113.7`, lowercase hex.
const KNOWN_NODE: &str = "fec52565aa0cf18f57d7cf5b3ac728503b8992d2d6f7d46da1d1201090902b02";
const OTHER_IP: &str = "198.51.100.23";
/// SHA-256 of the UTF-8 bytes `198.51.100.23`, lowercase hex.
const OTHER_NODE: &str = "bfeb4c6192985efa05e7fa0740ac45708a515e569e7edaec7fc060ff72b44a0c";
const ESCAPE_IP: &str = "192.0.2.44";
/// SHA-256 of the UTF-8 bytes `192.0.2.44`, lowercase hex.
const ESCAPE_NODE: &str = "1a17a4b9dec75a663e54e523037f05b0e5a5e13d023247a6b0f9774cc80829a2";
/// SHA-256 of the UTF-8 bytes `192.0.2.99`, lowercase hex; no server has this IP.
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

    async fn add_server(&self, id: &str, address: &str) {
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
                hoster: "generic".into(),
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

    async fn report(&self, body: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.call(report_request(PATH, Some("application/json"), body, PEER))
            .await
    }

    async fn expect_report(&self, body: &str, expected: StatusCode) {
        let (status, headers, response_body) = self.report(body).await;
        assert_eq!(
            status,
            expected,
            "unexpected status for body {body:?}: {}",
            String::from_utf8_lossy(&response_body)
        );
        assert!(
            response_body.is_empty(),
            "quality response must be empty, got {response_body:?}"
        );
        assert!(
            headers.get("set-cookie").is_none(),
            "quality response must not set a persistent identifier"
        );
    }

    async fn dashboard(&self) -> String {
        let request = Request::builder()
            .uri("/admin/")
            .header("host", "localhost")
            .body(Body::empty())
            .unwrap();
        let (status, _headers, body) = self.call(request).await;
        assert_eq!(status, StatusCode::OK);
        String::from_utf8(body).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

fn report_json(node: &str, protocol: &str, route: &str, result: &str) -> String {
    format!(
        r#"{{"schema":1,"node":"{node}","protocol":"{protocol}","route":"{route}","result":"{result}"}}"#
    )
}

fn report_request(uri: &str, content_type: Option<&str>, body: &str, peer: &str) -> Request<Body> {
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(content_type) = content_type {
        builder = builder.header("content-type", content_type);
    }
    let mut request = builder.body(Body::from(body.to_owned())).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    request
}

fn remove_field(body: &str, field: &str) -> String {
    let needle = format!("\"{field}\":");
    let start = body.find(&needle).unwrap();
    let value_start = start + needle.len();
    let rest = &body[value_start..];
    let end = rest.find([',', '}']).unwrap();
    if rest.as_bytes()[end] == b',' {
        format!("{}{}", &body[..start], &rest[end + 1..])
    } else {
        let before = body[..start].strip_suffix(',').unwrap_or(&body[..start]);
        format!("{before}}}")
    }
}

fn duplicate_field(body: &str, field: &str) -> String {
    let needle = format!("\"{field}\":");
    let start = body.find(&needle).unwrap();
    let value_start = start + needle.len();
    let rest = &body[value_start..];
    let end = rest.find([',', '}']).unwrap();
    let entry = &body[start..value_start + end];
    format!("{{{entry},{}", &body[1..])
}

fn quality_section(html: &str) -> &str {
    let marker = r#"id="vpnrouter-quality""#;
    let position = html
        .find(marker)
        .unwrap_or_else(|| panic!("missing {marker} in dashboard"));
    let start = html[..position]
        .rfind("<section")
        .expect("vpnrouter-quality id must be on a section");
    let end = html[start..]
        .find("</section>")
        .expect("vpnrouter-quality section closing tag");
    &html[start..start + end]
}

fn row_count(section: &str) -> usize {
    section.matches("<tr data-quality-node=").count()
}

fn expected_row(
    server_id: &str,
    protocol: &str,
    route: &str,
    verified: u32,
    failed: u32,
    unverified: u32,
) -> String {
    format!(
        r#"<tr data-quality-node="{server_id}" data-protocol="{protocol}" data-route="{route}" data-verified="{verified}" data-failed="{failed}" data-unverified="{unverified}">"#
    )
}

#[tokio::test]
async fn empty_dashboard_has_section_without_rows_and_unknown_node_is_discarded() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP).await;

    let html = fixture.dashboard().await;
    let section = quality_section(&html);
    assert_eq!(row_count(section), 0, "empty quality section: {section}");

    fixture
        .expect_report(
            &report_json(UNKNOWN_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;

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
        .expect_report(
            &report_json(KNOWN_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    // Make it visible again: hiding workload-only rows in the UI alone
    // must not mask accidental collection while the node was ineligible.
    fixture
        .state
        .inv
        .set_role(
            &ServerId("alpha".into()),
            vpnctl_inventory::ServerRole::VpnExit,
        )
        .await
        .unwrap();
    let html = fixture.dashboard().await;
    let section = quality_section(&html);
    assert_eq!(
        row_count(section),
        0,
        "unknown or workload-only node report must not create a dashboard row: {section}"
    );
}

#[tokio::test]
async fn known_node_reports_are_204_and_counts_are_grouped_per_row() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP).await;
    fixture.add_server("beta", OTHER_IP).await;

    for result in [
        "verified",
        "verified",
        "failed",
        "unverified",
        "unverified",
        "unverified",
    ] {
        fixture
            .expect_report(
                &report_json(KNOWN_NODE, "vless", "direct", result),
                StatusCode::NO_CONTENT,
            )
            .await;
    }
    fixture
        .expect_report(
            &report_json(KNOWN_NODE, "ws", "relay", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    fixture
        .expect_report(
            &report_json(KNOWN_NODE, "xhttp", "ipv6", "unverified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    fixture
        .expect_report(
            &report_json(OTHER_NODE, "hysteria2", "relay", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;
    fixture
        .expect_report(
            &report_json(UNKNOWN_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;

    let html = fixture.dashboard().await;
    let section = quality_section(&html);
    let rows = [
        expected_row("alpha", "vless", "direct", 2, 1, 3),
        expected_row("alpha", "ws", "relay", 1, 0, 0),
        expected_row("alpha", "xhttp", "ipv6", 0, 0, 1),
        expected_row("beta", "hysteria2", "relay", 1, 0, 0),
    ];
    assert_eq!(row_count(section), rows.len(), "unexpected rows: {section}");
    for row in rows {
        assert_eq!(
            section.matches(&row).count(),
            1,
            "expected exactly one {row:?} in {section}"
        );
    }
}

#[tokio::test]
async fn every_allowed_protocol_route_and_result_value_is_accepted() {
    let fixture = Fixture::new().await;

    for protocol in [
        "vless",
        "grpc",
        "ws",
        "xhttp",
        "hysteria2",
        "tuic",
        "wireguard",
        "other",
    ] {
        fixture
            .expect_report(
                &report_json(UNKNOWN_NODE, protocol, "direct", "verified"),
                StatusCode::NO_CONTENT,
            )
            .await;
    }
    for route in ["direct", "relay", "ipv6"] {
        fixture
            .expect_report(
                &report_json(UNKNOWN_NODE, "vless", route, "verified"),
                StatusCode::NO_CONTENT,
            )
            .await;
    }
    for result in ["verified", "failed", "unverified"] {
        fixture
            .expect_report(
                &report_json(UNKNOWN_NODE, "vless", "direct", result),
                StatusCode::NO_CONTENT,
            )
            .await;
    }
}

#[tokio::test]
async fn strict_schema_and_node_validation_rejects_bad_values() {
    let fixture = Fixture::new().await;
    let base = report_json(KNOWN_NODE, "vless", "direct", "verified");

    let mut cases = Vec::new();
    for (name, value) in [
        ("schema zero", "0"),
        ("schema two", "2"),
        ("schema negative", "-1"),
        ("schema string", "\"1\""),
        ("schema float", "1.0"),
        ("schema bool", "true"),
        ("schema null", "null"),
    ] {
        cases.push((
            name,
            base.replace("\"schema\":1", &format!("\"schema\":{value}")),
        ));
    }

    let uppercase = KNOWN_NODE.to_uppercase();
    let short = &KNOWN_NODE[..63];
    let long = format!("{KNOWN_NODE}0");
    let non_hex = format!("{}g", &KNOWN_NODE[..63]);
    let padded = format!(" {KNOWN_NODE}");
    for (name, node) in [
        ("node uppercase", uppercase.as_str()),
        ("node short", short),
        ("node long", long.as_str()),
        ("node non hex", non_hex.as_str()),
        ("node whitespace", padded.as_str()),
        ("node empty", ""),
    ] {
        cases.push((
            name,
            base.replace(&format!("\"{KNOWN_NODE}\""), &format!("\"{node}\"")),
        ));
    }
    for (name, value) in [
        ("node number", "123"),
        ("node null", "null"),
        ("node array", "[\"node\"]"),
        ("node object", "{}"),
    ] {
        cases.push((name, base.replace(&format!("\"{KNOWN_NODE}\""), value)));
    }

    for (name, body) in cases {
        let (status, _headers, response_body) = fixture.report(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(
            response_body.is_empty(),
            "{name}: error response must be empty, got {response_body:?}"
        );
    }
}

#[tokio::test]
async fn missing_unknown_and_duplicate_fields_are_rejected() {
    let fixture = Fixture::new().await;
    let base = report_json(KNOWN_NODE, "vless", "direct", "verified");

    let mut cases = Vec::new();
    for field in ["schema", "node", "protocol", "route", "result"] {
        cases.push((format!("missing {field}"), remove_field(&base, field)));
        cases.push((format!("duplicate {field}"), duplicate_field(&base, field)));
    }
    for field in ["extra", "ip", "name", "token", "device_id"] {
        cases.push((
            format!("unknown {field}"),
            format!("{{\"{field}\":\"x\",{}", &base[1..]),
        ));
    }
    cases.push((
        "escaped duplicate schema".to_string(),
        format!("{{\"sch\\u0065ma\":1,{}", &base[1..]),
    ));
    cases.push((
        "duplicate schema with different value".to_string(),
        format!("{{\"schema\":2,{}", &base[1..]),
    ));

    for (name, body) in cases {
        let (status, _headers, response_body) = fixture.report(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(
            response_body.is_empty(),
            "{name}: error response must be empty, got {response_body:?}"
        );
    }
}

#[tokio::test]
async fn strict_protocol_route_and_result_values_are_rejected() {
    let fixture = Fixture::new().await;
    let base = report_json(KNOWN_NODE, "vless", "direct", "verified");

    let mut cases = Vec::new();
    for value in [
        "\"VLESS\"",
        "\"Vless\"",
        "\"vmess\"",
        "\"hysteria\"",
        "\"\"",
        "\" vless\"",
        "1",
        "null",
    ] {
        cases.push((
            format!("protocol {value}"),
            base.replace("\"protocol\":\"vless\"", &format!("\"protocol\":{value}")),
        ));
    }
    for value in ["\"DIRECT\"", "\"proxy\"", "\"relay6\"", "\"\"", "1", "null"] {
        cases.push((
            format!("route {value}"),
            base.replace("\"route\":\"direct\"", &format!("\"route\":{value}")),
        ));
    }
    for value in [
        "\"VERIFIED\"",
        "\"ok\"",
        "\"connected\"",
        r#"{"verified":null}"#,
        "\"\"",
        "1",
        "null",
    ] {
        cases.push((
            format!("result {value}"),
            base.replace("\"result\":\"verified\"", &format!("\"result\":{value}")),
        ));
    }

    for (name, body) in cases {
        let (status, _headers, response_body) = fixture.report(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(
            response_body.is_empty(),
            "{name}: error response must be empty, got {response_body:?}"
        );
    }
}

#[tokio::test]
async fn malformed_json_documents_are_rejected() {
    let fixture = Fixture::new().await;
    let valid = report_json(KNOWN_NODE, "vless", "direct", "verified");
    let trailing_comma = format!("{},}}", &valid[..valid.len() - 1]);
    let cases = [
        ("empty", String::new()),
        ("space", " ".to_string()),
        ("open brace", "{".to_string()),
        ("array", "[]".to_string()),
        (
            "positional report",
            format!(r#"[1,"{KNOWN_NODE}","vless","direct","verified"]"#),
        ),
        ("null", "null".to_string()),
        ("string", "\"report\"".to_string()),
        ("number", "42".to_string()),
        ("trailing text", format!("{valid}x")),
        ("truncated", valid[..valid.len() / 2].to_string()),
        ("trailing comma", trailing_comma),
    ];

    for (name, body) in cases {
        let (status, _headers, response_body) = fixture.report(&body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body:?}");
        assert!(
            response_body.is_empty(),
            "{name}: error response must be empty, got {response_body:?}"
        );
    }
}

#[tokio::test]
async fn body_limit_is_exactly_512_bytes_and_media_type_is_strict() {
    let fixture = Fixture::new().await;
    let valid = report_json(KNOWN_NODE, "vless", "direct", "verified");
    assert!(valid.len() < 512);

    for content_type in [
        "application/json",
        "application/json; charset=utf-8",
        "application/json; charset=UTF-8",
        r#"application/json; charset="UTF-8""#,
    ] {
        let (status, _headers, response_body) = fixture
            .call(report_request(PATH, Some(content_type), &valid, PEER))
            .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "content-type {content_type}"
        );
        assert!(response_body.is_empty());
    }

    for content_type in [
        None,
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        Some("application/json; charset=iso-8859-1"),
        Some("application/json; charset=\"UTF-8"),
        Some("application/json; charset=utf-8; extra=1"),
        Some("application/json-patch+json"),
    ] {
        let (status, _headers, response_body) = fixture
            .call(report_request(PATH, content_type, &valid, PEER))
            .await;
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "content-type {content_type:?}"
        );
        assert!(response_body.is_empty());
    }

    let at_limit = format!("{valid:<512}");
    assert_eq!(at_limit.len(), 512);
    let (status, _headers, response_body) = fixture
        .call(report_request(
            PATH,
            Some("application/json"),
            &at_limit,
            PEER,
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "512 bytes must be accepted");
    assert!(response_body.is_empty());

    let over_limit = format!("{valid:<513}");
    assert_eq!(over_limit.len(), 513);
    let (status, _headers, response_body) = fixture
        .call(report_request(
            PATH,
            Some("application/json"),
            &over_limit,
            PEER,
        ))
        .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "513 bytes must be rejected"
    );
    assert!(response_body.is_empty());
}

#[tokio::test]
async fn query_cookie_and_authorization_material_is_rejected() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP).await;
    let valid = report_json(KNOWN_NODE, "vless", "direct", "verified");

    let query = fixture
        .call(report_request(
            &format!("{PATH}?debug=1"),
            Some("application/json"),
            &valid,
            PEER,
        ))
        .await;
    assert_eq!(query.0, StatusCode::BAD_REQUEST);
    assert!(query.2.is_empty());

    for (header, value) in [
        (
            axum::http::HeaderName::from_static("x-vpnctl-identity"),
            "device",
        ),
        (COOKIE, "session=synthetic-cookie"),
        (PROXY_AUTHORIZATION, "Bearer synthetic-token"),
        (AUTHORIZATION, "Basic c3ludGhldGljOnBhc3M="),
        (AUTHORIZATION, "Bearer synthetic-token"),
    ] {
        let mut request = report_request(PATH, Some("application/json"), &valid, PEER);
        request
            .headers_mut()
            .insert(&header, HeaderValue::from_static(value));
        let (status, _headers, response_body) = fixture.call(request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{header}: {value}");
        assert!(response_body.is_empty());
    }

    let html = fixture.dashboard().await;
    let section = quality_section(&html);
    assert_eq!(
        row_count(section),
        0,
        "rejected auth/query material must not count: {section}"
    );
}

#[tokio::test]
async fn missing_geoip_is_accepted_and_client_identifiers_are_not_exposed() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP).await;
    let audits_before = fixture.state.inv.recent_audit(1000).await.unwrap().len();
    let valid = report_json(KNOWN_NODE, "vless", "direct", "verified");

    let (status, headers, response_body) = fixture
        .call(report_request(
            PATH,
            Some("application/json"),
            &valid,
            "127.0.0.1:40000",
        ))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(response_body.is_empty());
    assert!(headers.get("set-cookie").is_none());

    let mut request = report_request(PATH, Some("application/json"), &valid, "203.0.113.50:40001");
    request
        .headers_mut()
        .insert("x-forwarded-for", HeaderValue::from_static("198.51.100.77"));
    request.headers_mut().insert(
        "user-agent",
        HeaderValue::from_static("privacy-probe-agent"),
    );
    let (status, headers, response_body) = fixture.call(request).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(response_body.is_empty());
    assert!(headers.get("set-cookie").is_none());

    let html = fixture.dashboard().await;
    let section = quality_section(&html);
    assert_eq!(
        section
            .matches(&expected_row("alpha", "vless", "direct", 2, 0, 0))
            .count(),
        1,
        "missing GeoIP reports must still be counted: {section}"
    );
    for marker in [
        "127.0.0.1",
        "203.0.113.50",
        "198.51.100.77",
        "privacy-probe-agent",
    ] {
        assert!(
            !html.contains(marker),
            "dashboard must not expose client identifier {marker:?}"
        );
    }

    let audits_after = fixture.state.inv.recent_audit(1000).await.unwrap().len();
    assert_eq!(
        audits_after, audits_before,
        "quality reports must not write audit rows"
    );
}

#[tokio::test]
async fn dashboard_escapes_server_id_in_quality_row() {
    let fixture = Fixture::new().await;
    fixture.add_server("edge&x", ESCAPE_IP).await;
    fixture
        .expect_report(
            &report_json(ESCAPE_NODE, "vless", "direct", "verified"),
            StatusCode::NO_CONTENT,
        )
        .await;

    let html = fixture.dashboard().await;
    let section = quality_section(&html);
    assert_eq!(row_count(section), 1, "escaped row missing: {section}");
    assert!(
        section.contains(&expected_row("edge&amp;x", "vless", "direct", 1, 0, 0)),
        "server id must be HTML-escaped: {section}"
    );
    assert!(
        !section.contains(r#"data-quality-node="edge&x""#),
        "raw server id must not appear in an attribute: {section}"
    );
}

// Admin credentials are process-global, so isolate this test in a child process.
#[tokio::test]
async fn admin_dashboard_requires_auth_and_public_endpoint_rejects_auth_material() {
    const CHILD: &str = "VPNCTL_VPNROUTER_QUALITY_SPEC_CHILD";
    const USER: &str = "quality-spec-admin";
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
        assert!(status.success(), "isolated quality admin spec failed");
        return;
    }

    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP).await;
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));

    fixture
        .expect_report(
            &report_json(KNOWN_NODE, "vless", "direct", "verified"),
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
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "dashboard auth {credentials:?}"
        );
        assert!(headers.contains_key(WWW_AUTHENTICATE));
        assert!(
            !String::from_utf8_lossy(&body).contains("vpnrouter-quality"),
            "unauthenticated dashboard must not expose quality section"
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
    let section = quality_section(&html);
    assert_eq!(
        section
            .matches(&expected_row("alpha", "vless", "direct", 1, 0, 0))
            .count(),
        1,
        "authenticated dashboard must show report row: {section}"
    );

    let mut request = report_request(
        PATH,
        Some("application/json"),
        &report_json(KNOWN_NODE, "vless", "direct", "verified"),
        PEER,
    );
    request
        .headers_mut()
        .insert(AUTHORIZATION, HeaderValue::from_str(&auth).unwrap());
    let (status, _headers, response_body) = fixture.call(request).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "public quality endpoint must reject authorization material"
    );
    assert!(response_body.is_empty());
}

#[tokio::test]
async fn overloaded_receiver_returns_empty_429_and_does_not_count_the_request() {
    let fixture = Fixture::new().await;
    fixture.add_server("alpha", KNOWN_IP).await;
    let valid = report_json(KNOWN_NODE, "vless", "direct", "verified");
    // Work must be limited before inventory lookup, including malformed input.
    for _ in 0..60 {
        fixture
            .expect_report("not json", StatusCode::BAD_REQUEST)
            .await;
    }
    fixture
        .expect_report(&valid, StatusCode::TOO_MANY_REQUESTS)
        .await;
    assert_eq!(row_count(quality_section(&fixture.dashboard().await)), 0);
}
