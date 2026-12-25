#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

pub(super) const IDENTITY: &str = "x-vpnctl-identity";

pub(super) struct Fixture {
    pub(super) app: Router,
    inventory: SqliteInventory,
    writer: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
    user_id_prefix: &'static str,
    token_prefix: &'static str,
}

impl Fixture {
    pub(super) async fn with_routes(
        routes: Router<crate::app::AppState>,
        user_id_prefix: &'static str,
        token_prefix: &'static str,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let inventory = SqliteInventory::open(&directory.path().join("inventory.db"))
            .await
            .unwrap();
        let registry = Arc::new(crate::app::build_registry().unwrap());
        let (state, writer) = crate::app::make_app_state_for_tests(inventory.clone(), registry);
        Self {
            app: routes.with_state(state),
            inventory,
            writer,
            _directory: directory,
            user_id_prefix,
            token_prefix,
        }
    }

    pub(super) async fn user(&self, number: u32, disabled: bool) -> User {
        let user = User {
            id: UserId(format!("{}{number}", self.user_id_prefix)),
            uuid: vpnctl_crypto::gen_uuid(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some(format!("{}{number}", self.token_prefix)),
            vpn_router_device_id: Some(format!("{number:032x}")),
            disabled,
        };
        self.inventory.add_user(&user).await.unwrap();
        user
    }

    pub(super) async fn send(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

pub(super) fn request_at(
    path: &str,
    identity: &str,
    credential: &str,
    body: String,
) -> Request<Body> {
    Request::post(path)
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {credential}"))
        .header(IDENTITY, identity)
        .body(Body::from(body))
        .unwrap()
}

pub(super) fn credentials(user: &User) -> [(&str, &str); 2] {
    [
        ("subscription", user.sub_token.as_deref().unwrap()),
        ("device", user.vpn_router_device_id.as_deref().unwrap()),
    ]
}

pub(super) fn assert_no_store(response: &Response) {
    let value = response.headers().get(CACHE_CONTROL).unwrap();
    assert!(
        value
            .to_str()
            .unwrap()
            .split(',')
            .any(|part| part.trim() == "no-store")
    );
}

pub(super) async fn response_text(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub(super) fn padded_body(compact: &str, length: usize) -> String {
    assert!(
        compact.len() <= length,
        "compact body exceeds {length} bytes"
    );
    let body = format!("{compact:<length$}");
    assert_eq!(body.len(), length);
    body
}

pub(super) fn body_limit_cases(compact: &str) -> [(String, StatusCode); 2] {
    assert!(compact.len() < 2048);
    [
        (padded_body(compact, 2048), StatusCode::OK),
        (padded_body(compact, 2049), StatusCode::PAYLOAD_TOO_LARGE),
    ]
}
