#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};

use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::Registry;
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::VlessReality;
use vpnctld::{AppState, router};

const CATCHALL_PATHS: &[&str] = &[
    "/api/v1/app/config",
    "/api/v1/app/config/",
    "/api/v1/app/config/foo",
    "/api/v1/app/config/foo/bar",
    "/api/v1/app/config/abc/def/ghi",
];

async fn seed_state(dir: &TempDir) -> AppState {
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    vpnctld::make_app_state_for_tests(inv, Arc::new(reg)).0
}

async fn fetch(
    app: Router,
    path: &str,
    ua: Option<&str>,
) -> (StatusCode, Vec<(String, String)>, Vec<u8>) {
    let mut req = Request::builder().uri(path);
    if let Some(u) = ua {
        req = req.header("user-agent", u);
    }
    let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

fn h<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn catchall_does_not_leak_admin_realm_header_or_body_on_any_route_variant() {
    let dir = TempDir::new().unwrap();
    let app = router(seed_state(&dir).await);
    let uas: &[Option<&str>] = &[Some("Mozilla/5.0"), Some("v2rayN/6.62"), None];
    for path in CATCHALL_PATHS {
        for ua in uas {
            let (status, headers, body) = fetch(app.clone(), path, *ua).await;
            assert_eq!(status, StatusCode::OK, "path={path} ua={ua:?}");
            assert!(
                h(&headers, "www-authenticate").is_none(),
                "WWW-Authenticate leak — path={path} ua={ua:?} headers={headers:?}",
            );
            let s = String::from_utf8_lossy(&body);
            assert!(
                !s.contains("vpnctl admin"),
                "`vpnctl admin` in body — path={path} ua={ua:?} body={s}",
            );
        }
    }
}
