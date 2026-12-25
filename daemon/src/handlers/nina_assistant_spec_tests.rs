#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use axum::body::Body;

use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderValue, Request, StatusCode};
use axum::response::Response;
use axum::{Router, routing::post};
use serde_json::{Value, json};
use tower::ServiceExt;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::SqliteInventory;

use super::nina_assistant::{Gateway, router};

const IDENTITY: &str = "x-vpnctl-identity";

struct Fixture {
    app: Router,
    inventory: SqliteInventory,
    writer: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}

impl Fixture {
    async fn new(gateway: Option<Gateway>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let inventory = SqliteInventory::open(&directory.path().join("inventory.db"))
            .await
            .unwrap();
        let registry = Arc::new(crate::app::build_registry().unwrap());
        let (state, writer) = crate::app::make_app_state_for_tests(inventory.clone(), registry);
        Self {
            app: router(gateway).with_state(state),
            inventory,
            writer,
            _directory: directory,
        }
    }

    async fn user(&self, number: u32, disabled: bool) -> User {
        let user = User {
            id: UserId(format!("synthetic-user-{number}")),
            uuid: vpnctl_crypto::gen_uuid(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some(format!("synthetic-subscription_{number}")),
            vpn_router_device_id: Some(format!("{number:032x}")),
            disabled,
        };
        self.inventory.add_user(&user).await.unwrap();
        user
    }

    async fn send(&self, request: Request<Body>) -> Response {
        self.app.clone().oneshot(request).await.unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

fn report() -> Value {
    json!({
        "schema": 1,
        "state": "active",
        "enabled": null,
        "checks": [
            { "id": "dns.youtube", "ok": true },
            { "id": "dns.discord", "ok": true },
            { "id": "dns.control", "ok": true },
            { "id": "https.youtube", "ok": false },
            { "id": "https.discord", "ok": true },
            { "id": "public_ipv4", "ok": true }
        ]
    })
}

fn credentials(user: &User) -> [(&str, &str); 2] {
    [
        ("subscription", user.sub_token.as_deref().unwrap()),
        ("device", user.vpn_router_device_id.as_deref().unwrap()),
    ]
}

fn request(identity: &str, credential: &str, body: String) -> Request<Body> {
    Request::post("/api/v1/assistant/diagnose")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, format!("Bearer {credential}"))
        .header(IDENTITY, identity)
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn authentication_denies_missing_malformed_unknown_and_disabled_credentials() {
    let fixture = Fixture::new(None).await;
    let user = fixture.user(0xab, false).await;
    let disabled = fixture.user(0xbc, true).await;
    let [(subscription, token), (device, device_id)] = credentials(&user);
    let body = report().to_string();
    let mut absent_bearer = request(subscription, token, body.clone());
    absent_bearer.headers_mut().remove(AUTHORIZATION);
    let mut absent_identity = request(subscription, token, body.clone());
    absent_identity.headers_mut().remove(IDENTITY);
    let mut wrong_scheme = request(subscription, token, body.clone());
    wrong_scheme.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {token}")).unwrap(),
    );
    let mut duplicate_bearer = request(subscription, token, body.clone());
    duplicate_bearer.headers_mut().append(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let mut duplicate_identity = request(subscription, token, body.clone());
    duplicate_identity
        .headers_mut()
        .append(IDENTITY, HeaderValue::from_static("subscription"));
    let oversized_token = format!("synthetic-{}", "a".repeat(247));

    for (case, denied) in [
        ("missing bearer", absent_bearer),
        ("missing identity", absent_identity),
        ("wrong scheme", wrong_scheme),
        ("duplicate bearer", duplicate_bearer),
        ("duplicate identity", duplicate_identity),
        ("unknown identity", request("account", token, body.clone())),
        (
            "invalid token",
            request(subscription, "synthetic.bad", body.clone()),
        ),
        (
            "oversized token",
            request(subscription, &oversized_token, body.clone()),
        ),
        (
            "unknown token",
            request(subscription, "synthetic-unknown", body.clone()),
        ),
        (
            "uppercase device ID",
            request(device, &device_id.to_uppercase(), body.clone()),
        ),
        (
            "unknown device ID",
            request(device, "000000000000000000000000000000cd", body.clone()),
        ),
        (
            "wrong credential type",
            request(device, token, body.clone()),
        ),
    ] {
        assert_eq!(
            fixture.send(denied).await.status(),
            StatusCode::UNAUTHORIZED,
            "{case}"
        );
    }
    for (identity, credential) in credentials(&disabled) {
        assert_eq!(
            fixture
                .send(request(identity, credential, body.clone()))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        fixture
            .send(request(subscription, token, body))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}
