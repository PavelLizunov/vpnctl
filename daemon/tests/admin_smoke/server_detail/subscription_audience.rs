use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{ServerId, UserId};
use vpnctld::{rate_limit::RateLimiter, router};

use crate::common::{TEST_NINITUX_DEVICE_ID, add_same_origin, fetch_html, seed, state};

const SETUP: &str = "/admin/servers/s1/setup";
const ACTION: &str = "/admin/servers/s1/subscription-audience";
const PUBLIC_HOST: &str = "10.0.0.0";
const PRIVATE_HOST: &str = "10.0.0.1";

async fn save_audience(app: &Router, action: &str, body: &str) -> Response {
    let request = add_same_origin(
        Request::post(action).header("content-type", "application/x-www-form-urlencoded"),
    )
    .body(Body::from(body.to_owned()))
    .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn audience_options(app: &Router) -> String {
    let html = fetch_html(app.clone(), SETUP).await;
    assert!(html.contains(&format!(r#"action="{ACTION}""#)));
    assert!(html.contains(r#"for="subscription-audience-select""#));
    html.split_once(r#"id="subscription-audience-select""#)
        .unwrap()
        .1
        .split_once("</select>")
        .unwrap()
        .0
        .to_owned()
}

async fn fetch_profile(app: &Router, path: &str, ua: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("host", "localhost")
                .header("user-agent", ua)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{ua}");
    String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

fn profile_text(body: &str, encoded: bool) -> String {
    if encoded {
        String::from_utf8(STANDARD.decode(body).unwrap()).unwrap()
    } else {
        body.to_owned()
    }
}

#[tokio::test]
async fn saving_subscription_audience_for_unknown_server_returns_not_found() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    seed(&st.inv, 1, 1, &[(0, 0)]).await;
    let app = router(st);
    let action = "/admin/servers/missing/subscription-audience";

    for body in ["audience=all", "audience=user%3Au0"] {
        assert_eq!(
            save_audience(&app, action, body).await.status(),
            StatusCode::NOT_FOUND,
            "{body}"
        );
    }
}

#[tokio::test]
async fn setup_subscription_audience_keeps_allowed_profiles_byte_equal() {
    let dir = TempDir::new().unwrap();
    let mut st = state(&dir).await;
    st.rate_limiter = Arc::new(RateLimiter::new(20.0, 1.0, Duration::from_secs(60)));
    seed(&st.inv, 2, 4, &[(0, 0), (0, 1), (1, 0), (1, 1), (2, 1)]).await;
    st.inv
        .set_user_disabled(&UserId("u2".into()), true)
        .await
        .unwrap();
    for id in ["s0", "s1"] {
        let server = ServerId(id.into());
        for (key, value) in [
            ("vless.public_key", "fixture-public-key"),
            ("vless.short_id", "12345678"),
        ] {
            st.inv.set_server_secret(&server, key, value).await.unwrap();
        }
    }

    let app = router(st.clone());
    let options = audience_options(&app).await;
    assert!(options.contains(r#"value="all" selected>All granted users</option>"#));
    assert!(options.contains(r#"value="user:u0">u0</option>"#));
    assert!(options.contains(r#"value="user:u1">u1</option>"#));
    assert!(!options.contains("user:u2"), "disabled user");
    assert!(!options.contains("user:u3"), "user without a grant");
    for body in ["other=value", "audience=user%3Au2", "audience=user%3Au3"] {
        assert_eq!(
            save_audience(&app, ACTION, body).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    let mut profiles = Vec::new();
    for (id, device) in [
        ("u0", TEST_NINITUX_DEVICE_ID),
        ("u1", "0123456789abcdef0123456789abcdef"),
    ] {
        let user = UserId(id.into());
        let token = st.inv.regenerate_sub_token(&user).await.unwrap();
        st.inv
            .set_vpn_router_device_id(&user, device)
            .await
            .unwrap();
        for (path, ua, encoded) in [
            (format!("/sub/{token}"), "Mozilla/5.0", false),
            (format!("/sub/{token}"), "v2rayN/7.0", true),
            (format!("/api/v1/sub/{token}"), "Mihomo/1.19.20", false),
            (format!("/api/v1/app/config/{device}"), "v2rayN/7.0", true),
        ] {
            let before = fetch_profile(&app, &path, ua).await;
            let text = profile_text(&before, encoded);
            assert!(
                text.contains(PUBLIC_HOST) && text.contains(PRIVATE_HOST),
                "{id} {ua}"
            );
            profiles.push((id, path, ua, encoded, before));
        }
    }

    let response = save_audience(&app, ACTION, "audience=user%3Au0").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers().get("location").unwrap(),
        format!("{SETUP}#subscription-audience").as_str()
    );
    assert!(
        audience_options(&app)
            .await
            .contains(r#"value="user:u0" selected>u0</option>"#)
    );

    for (id, path, ua, encoded, before) in &profiles {
        let after = fetch_profile(&app, path, ua).await;
        let text = profile_text(&after, *encoded);
        assert!(text.contains(PUBLIC_HOST), "{id} {ua}");
        if *id == "u0" {
            assert_eq!(&after, before, "{ua}");
        } else {
            assert!(!text.contains(PRIVATE_HOST), "{ua}");
            assert_ne!(&after, before, "{ua}");
        }
    }
    let bob = UserId("u1".into());
    assert_eq!(st.inv.servers_for_user(&bob).await.unwrap().len(), 2);
    let token = st
        .inv
        .get_user(&bob)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    let path = format!("/api/v1/app/node-status/subscription/{token}");
    let metadata = fetch_profile(&app, &path, "VPNRouter/2.4.1").await;
    assert!(metadata.contains(PUBLIC_HOST));
    assert!(!metadata.contains(PRIVATE_HOST));

    st.inv.remove_user(&UserId("u0".into())).await.unwrap();
    assert!(
        audience_options(&app)
            .await
            .contains("No recipients (account deleted)")
    );
    assert_eq!(
        save_audience(&app, ACTION, "audience=all").await.status(),
        StatusCode::SEE_OTHER
    );
    assert!(
        audience_options(&app)
            .await
            .contains(r#"value="all" selected>All granted users</option>"#)
    );
    for (id, path, ua, _, before) in profiles {
        if id == "u1" {
            assert_eq!(fetch_profile(&app, &path, ua).await, before, "{ua}");
        }
    }
}
