use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header, request::Builder};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use tempfile::TempDir;
use tower::ServiceExt;

use super::common::{SAME_ORIGIN_HOST, add_same_origin, state};

const ORDER: &str = "/admin/servers/order-vps";
const QUOTE: &str = "/admin/servers/order-vps/quote";
const UNKNOWN_ORDER: &str = "/admin/servers/order-vps/8830055a-5e15-4a38-bd95-5356cf5d2f39";
const WIZARD: &str = "/admin/servers/new";

fn form_post(path: &str) -> Builder {
    Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
}

async fn get_html(app: &Router, path: &str, auth: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("host", "localhost")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET {path}");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn admin_vps_order_contract() {
    const CHILD: &str = "VPNCTL_PROVIDER_VPS_SMOKE_CHILD";
    const USER: &str = "provider-vps-smoke";
    const PASSWORD: &str = "test-only-provider-vps-password";
    let dir = TempDir::new().unwrap();
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "provider_first_vps::admin_vps_order_contract",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("VPNCTLD_ADMIN_USER", USER)
            .env("VPNCTLD_ADMIN_PASSWORD", PASSWORD)
            .env("VPNCTLD_DEPLOY_KEY", dir.path().join("absent-deploy-key"))
            .env_remove("VPNCTLD_CLOUDING_TOKEN_FILE")
            .env_remove("VPNCTLD_SERVERSPACE_TOKEN_FILE")
            .env_remove("VPNCTLD_SERVERSPACE_PROJECT_ID")
            .status()
            .unwrap();
        assert!(status.success(), "isolated VPS ordering smoke failed");
        return;
    }

    let app = vpnctld::router(state(&dir).await);
    let auth = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}")));
    assert_order_ui(&app, &auth).await;
    assert_admin_middleware(&app, &auth).await;

    let options = SqliteConnectOptions::new()
        .filename(dir.path().join("inv.db"))
        .read_only(true);
    let mut db = SqliteConnection::connect_with(&options).await.unwrap();
    for body in ["", "quote=invalid-smoke-test-ticket"] {
        let response = app
            .clone()
            .oneshot(
                add_same_origin(form_post(ORDER))
                    .header(header::AUTHORIZATION, &auth)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        assert!(
            status.is_client_error()
                && !matches!(
                    status,
                    StatusCode::UNAUTHORIZED
                        | StatusCode::FORBIDDEN
                        | StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                ),
            "approval with form {body:?} must return a request error, got {status}"
        );
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM provider_vps_orders")
            .fetch_one(&mut db)
            .await
            .unwrap();
        assert_eq!(count, 0, "approval with form {body:?} persisted an order");
    }

    let response = app
        .oneshot(
            Request::get(UNKNOWN_ORDER)
                .header("host", "localhost")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

async fn assert_order_ui(app: &Router, auth: &str) {
    let servers = get_html(app, "/admin/servers", auth).await;
    let order_href = format!(r#"href="{ORDER}""#);
    assert!(
        servers.split("<a ").skip(1).any(|anchor| {
            anchor
                .split_once("</a>")
                .and_then(|(anchor, _)| anchor.split_once('>'))
                .is_some_and(|(attributes, label)| {
                    attributes.contains(order_href.as_str()) && label.contains("Order a VPS")
                })
        }),
        "server list must link 'Order a VPS' to {ORDER}"
    );
    assert!(servers.contains(&format!(r#"href="{WIZARD}""#)));
    let wizard = get_html(app, WIZARD, auth).await;
    assert!(wizard.contains(r#"name="root_password""#));

    let order = get_html(app, ORDER, auth).await;
    for provider in ["Clouding", "Serverspace"] {
        assert!(order.contains(provider), "{provider} choice is missing");
    }
    assert!(
        order
            .split('>')
            .filter_map(|part| part.split_once('<'))
            .any(|(text, _)| text.to_ascii_lowercase().contains("quote")),
        "order page must show quote guidance in its visible text"
    );

    for provider in ["clouding", "serverspace"] {
        let path = format!("{ORDER}?provider={provider}");
        let html = get_html(app, &path, auth).await.to_ascii_lowercase();
        assert!(
            html.contains(provider)
                && ["not configured", "unavailable", "missing"]
                    .into_iter()
                    .any(|message| html.contains(message)),
            "missing configuration must be visible for {provider}"
        );
    }
}

async fn assert_admin_middleware(app: &Router, auth: &str) {
    for (method, path) in [
        (Method::GET, ORDER),
        (Method::GET, UNKNOWN_ORDER),
        (Method::POST, QUOTE),
        (Method::POST, ORDER),
        (Method::POST, UNKNOWN_ORDER),
    ] {
        let request = add_same_origin(form_post(path).method(method.clone()));
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        assert!(
            response.headers().contains_key(header::WWW_AUTHENTICATE),
            "{method} {path} must challenge for Admin credentials"
        );
    }

    for path in [QUOTE, ORDER, UNKNOWN_ORDER] {
        for origin in [None, Some("https://foreign.example")] {
            let mut request = form_post(path)
                .header(header::HOST, SAME_ORIGIN_HOST)
                .header(header::AUTHORIZATION, auth);
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "POST {path} with origin {origin:?}"
            );
        }
    }
}
