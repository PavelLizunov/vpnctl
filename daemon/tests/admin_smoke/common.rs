use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::{SqliteInventory, SshAccessCheck, SshAccessRoute, SshAccessState};
use vpnctl_kernels::SingBox;
use vpnctl_protocols::{TuicV5, VlessReality};
use vpnctld::AppState;

pub(crate) async fn state(dir: &TempDir) -> AppState {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_kernel(Box::new(vpnctl_kernels::AmneziaWg::new()))
        .unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(TuicV5::new())).unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::Hysteria2::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::Shadowsocks2022::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::WireGuard::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::AmneziaWg2::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::AmneziaWg3::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::AnyTls::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::Trojan::new()))
        .unwrap();
    reg.register_kernel(Box::new(vpnctl_kernels::Caddy::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::Naive::new()))
        .unwrap();
    reg.register_kernel(Box::new(vpnctl_kernels::Xray::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::VlessWs::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::VlessXhttp::new()))
        .unwrap();
    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(reg));
    state
}

pub(crate) async fn seed(
    inv: &SqliteInventory,
    n_servers: usize,
    n_users: usize,
    grant_pairs: &[(usize, usize)],
) {
    for i in 0..n_servers {
        let id = ServerId(format!("s{i}"));
        inv.add_server(&Server {
            id: id.clone(),
            address: format!("10.0.0.{i}"),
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
    for i in 0..n_users {
        let id = UserId(format!("u{i}"));
        inv.add_user(&User {
            id,
            uuid: format!("00000000-0000-0000-0000-{i:012}"),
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
    for (u, s) in grant_pairs {
        inv.grant(&UserId(format!("u{u}")), &ServerId(format!("s{s}")))
            .await
            .unwrap();
    }
}

/// Seed servers and users, then mark every server's direct deploy-key SSH
/// observation as available. Tests that exercise web grant mutations or the
/// grant UI need this proof; tests that inspect the unverified SSH state should
/// keep using `seed` so no synthetic observation exists.
pub(crate) async fn seed_verified(
    inv: &SqliteInventory,
    n_servers: usize,
    n_users: usize,
    grant_pairs: &[(usize, usize)],
) {
    seed(inv, n_servers, n_users, grant_pairs).await;
    for i in 0..n_servers {
        mark_ssh_available(inv, &ServerId(format!("s{i}"))).await;
    }
}

/// Record a fresh successful deploy-key SSH observation for a fixture server.
/// Web grants intentionally require this proof; inventory/CLI fixtures still
/// bypass the web layer unless they exercise a grant mutation.
pub(crate) async fn mark_ssh_available(inv: &SqliteInventory, sid: &ServerId) {
    let server = inv
        .get_server(sid)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("fixture server {sid} must exist"));
    inv.record_ssh_access(
        &server,
        SshAccessRoute::Direct,
        None,
        &SshAccessCheck {
            state: SshAccessState::Available,
            failure: None,
            checked_at: chrono::Utc::now(),
        },
    )
    .await
    .unwrap();
}

pub(crate) async fn fetch_html(app: axum::Router, path: &str) -> String {
    let resp = app
        .oneshot(
            Request::builder()
                .uri(path)
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected 200 from {path}, got {:?}",
        resp.status()
    );
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub(crate) fn mk_user(id: &str, disabled: bool) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("uuid-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled,
    }
}

pub(crate) const SAME_ORIGIN_HOST: &str = "localhost";

pub(crate) fn add_same_origin(req: axum::http::request::Builder) -> axum::http::request::Builder {
    req.header("host", SAME_ORIGIN_HOST)
        .header("origin", format!("http://{SAME_ORIGIN_HOST}"))
}

pub(crate) async fn body_of(
    app: axum::Router,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Option<&str>,
) -> String {
    let mut req = Request::builder().method(method).uri(path);
    req = add_same_origin(req);
    if let Some(ct) = content_type {
        req = req.header("content-type", ct);
    }
    let body = match body {
        Some(s) => Body::from(s.to_string()),
        None => Body::empty(),
    };
    let resp = app.oneshot(req.body(body).unwrap()).await.unwrap();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).expect("response body must be utf-8")
}

pub(crate) async fn wait_for_autodeploy_rows(
    inv: &SqliteInventory,
    n: usize,
) -> Vec<vpnctl_inventory::AuditEntry> {
    for _ in 0..200 {
        let rows: Vec<_> = inv
            .recent_audit(200)
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.action == "user.autodeploy" || e.action == "server.autodeploy")
            .collect();
        if rows.len() >= n {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {n} autodeploy audit row(s)");
}

pub(crate) async fn count_autodeploy_rows(inv: &SqliteInventory) -> usize {
    inv.recent_audit(200)
        .await
        .unwrap()
        .iter()
        .filter(|e| e.action == "user.autodeploy" || e.action == "server.autodeploy")
        .count()
}

/// Fetches a start ticket the way `admin.js` does and returns the ticketed
/// SSE URI.
pub(crate) async fn ticketed_sse_uri(app: &axum::Router, path: &str) -> String {
    let ticket = body_of(
        app.clone(),
        "POST",
        "/admin/sse-ticket",
        Some("application/x-www-form-urlencoded"),
        Some(&format!("path={path}")),
    )
    .await;
    format!("{path}?ticket={}", ticket.trim())
}
