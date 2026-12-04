use std::{sync::Arc, time::Duration};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{ServerId, UserId};
use vpnctld::{rate_limit::RateLimiter, router};

use super::common::{TEST_DEVICE_ID, seed_state};

const VPNROUTER_UA: &str = "VPNRouter/2.4.1";
const CAPABILITY: &str = "detour-v1, callsign-refresh-v1";
const CLIENT_UUID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

async fn fetch(app: &Router, path: &str, ua: &str, capability: Option<&str>) -> String {
    let mut request = Request::builder().uri(path).header("user-agent", ua);
    if let Some(capability) = capability {
        request = request.header("X-VPNRouter-Capabilities", capability);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK, "{path} ({ua})");
    if path.starts_with("/sub/") || path.starts_with("/api/v1/sub/") {
        assert_eq!(response.headers()["cache-control"], "private, no-store");
        assert_eq!(
            response.headers()["vary"],
            "User-Agent, X-VPNRouter-Capabilities"
        );
    }
    String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .into(),
    )
    .unwrap()
}

async fn rename(app: &Router, form: &'static str) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/servers/de/display-name")
                .header("host", "test.example")
                .header("origin", "http://test.example")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

fn app_config(body: &str) -> String {
    let json: Value = serde_json::from_str(body).unwrap();
    let encoded = json["config"].as_str().unwrap();
    String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap()
}

fn app_body_without_timestamp(body: &str) -> &str {
    body.rsplit_once(",\"timestamp\":").unwrap().0
}

#[tokio::test]
async fn controller_switch_uses_inventory_names_in_all_formats() {
    let dir = TempDir::new().unwrap();
    let mut state = seed_state(&dir).await;
    state.rate_limiter = Arc::new(RateLimiter::new(30.0, 1.0, Duration::from_secs(60)));
    let token = state
        .inv
        .regenerate_sub_token(&UserId("tester-1".into()))
        .await
        .unwrap();
    let compatibility = router(state.clone());
    rename(
        &compatibility,
        "display_name=Atlas&preserve_subscription_label=1",
    )
    .await;
    state.current_subscription_callsigns = true;
    let current = router(state.clone());
    let token_path = format!("/sub/{token}");
    let app_path = format!("/api/v1/app/config/{TEST_DEVICE_ID}");

    for (path, ua) in [
        (token_path.clone(), VPNROUTER_UA),
        (format!("{token_path}?format=sing-box"), "sing-box/1.13.0"),
        (format!("/api/v1/sub/{token}"), "Mihomo/1.19.0"),
        (format!("{token_path}?format=mihomo"), VPNROUTER_UA),
    ] {
        let before = fetch(&compatibility, &path, ua, None).await;
        assert!(before.contains("Germany VLESS ~tester-1"));
        assert_eq!(
            fetch(&current, &path, ua, None).await,
            before.replace("Germany VLESS ~tester-1", "Atlas VLESS ~tester-1")
        );
    }
    for (ua, raw) in [(VPNROUTER_UA, false), ("v2rayN/6.62", true)] {
        let get_config = |body: &str| {
            if raw {
                String::from_utf8(STANDARD.decode(body).unwrap()).unwrap()
            } else {
                app_config(body)
            }
        };
        let before = get_config(&fetch(&compatibility, &app_path, ua, None).await);
        assert!(before.contains("#Germany%20VLESS%20~tester-1"));
        assert_eq!(
            get_config(&fetch(&current, &app_path, ua, None).await),
            before.replace("#Germany%20VLESS%20~tester-1", "#Atlas%20VLESS%20~tester-1")
        );
    }

    let decode = |body: &str| String::from_utf8(STANDARD.decode(body).unwrap()).unwrap();
    let v2ray = "v2rayN/6.62";
    let before = fetch(&compatibility, &token_path, v2ray, None).await;
    let legacy = decode(&before);
    let now = decode(&fetch(&current, &token_path, v2ray, None).await);
    let expected = legacy
        .lines()
        .map(|line| {
            if line.contains("@de.example.com:443?") {
                let (link, _) = line.rsplit_once('#').unwrap();
                format!("{link}#Atlas%20VLESS%20~tester-1")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(expected, legacy);
    assert_eq!(now, expected);

    state.current_subscription_callsigns = false;
    let restored = router(state);
    assert_eq!(fetch(&restored, &token_path, v2ray, None).await, before);
}

#[tokio::test]
async fn preserving_callsign_rename_keeps_legacy_subscriptions_byte_equal() {
    let dir = TempDir::new().unwrap();
    let mut state = seed_state(&dir).await;
    state.rate_limiter = Arc::new(RateLimiter::new(30.0, 1.0, Duration::from_secs(60)));

    let id = ServerId("de".into());
    let user = UserId("tester-1".into());
    state
        .inv
        .set_grant_client_uuid(&user, &id, CLIENT_UUID)
        .await
        .unwrap();
    let token = state.inv.regenerate_sub_token(&user).await.unwrap();
    let app = router(state.clone());
    let app_path = format!("/api/v1/app/config/{TEST_DEVICE_ID}");
    let legacy = format!("/sub/{token}");
    let stock = format!("{legacy}?format=sing-box");
    let mihomo = format!("/api/v1/sub/{token}");
    let mihomo_query = format!("{legacy}?format=mihomo");
    let before_app = fetch(&app, &app_path, VPNROUTER_UA, None).await;
    let before_app_config = app_config(&before_app);
    assert!(before_app_config.contains(&format!("vless://{CLIENT_UUID}@de.example.com")));
    assert!(before_app_config.contains("#Germany%20VLESS%20~tester-1"));
    let before_raw_app = fetch(&app, &app_path, "v2rayN/6.62", None).await;
    let before_mihomo = fetch(&app, &mihomo, "Mihomo/1.19.0", None).await;
    assert!(before_mihomo.contains("Germany VLESS ~tester-1"));
    let before_v2ray = fetch(&app, &legacy, "v2rayN/6.62", None).await;
    let before_singbox = [
        fetch(&app, &legacy, VPNROUTER_UA, None).await,
        fetch(&app, &stock, VPNROUTER_UA, None).await,
    ];

    rename(&app, "display_name=Flint&preserve_subscription_label=1").await;

    assert_eq!(
        state.inv.server_display_name(&id).await.unwrap().as_deref(),
        Some("Flint")
    );
    assert_eq!(state.inv.get_server(&id).await.unwrap().unwrap().id, id);
    assert_eq!(
        app_body_without_timestamp(&fetch(&app, &app_path, VPNROUTER_UA, None).await),
        app_body_without_timestamp(&before_app)
    );
    assert_eq!(
        fetch(&app, &app_path, "v2rayN/6.62", Some(CAPABILITY)).await,
        before_raw_app
    );
    assert_eq!(
        fetch(&app, &mihomo, VPNROUTER_UA, Some(CAPABILITY)).await,
        before_mihomo
    );
    assert_eq!(
        fetch(&app, &mihomo_query, VPNROUTER_UA, Some(CAPABILITY)).await,
        before_mihomo
    );
    assert_eq!(
        fetch(&app, &legacy, "v2rayN/6.62", Some(CAPABILITY)).await,
        before_v2ray
    );
    let modern_app = fetch(&app, &app_path, VPNROUTER_UA, Some(CAPABILITY)).await;
    assert_eq!(
        app_config(&modern_app),
        before_app_config.replace("#Germany%20VLESS%20~tester-1", "#Flint%20VLESS%20~tester-1")
    );
    for (path, before) in [&legacy, &stock].into_iter().zip(before_singbox) {
        assert!(before.contains("Germany VLESS ~tester-1"));
        assert!(before.contains(CLIENT_UUID));
        assert_eq!(fetch(&app, path, VPNROUTER_UA, None).await, before);
        assert_eq!(
            fetch(&app, path, VPNROUTER_UA, Some(CAPABILITY)).await,
            before.replace("Germany VLESS ~tester-1", "Flint VLESS ~tester-1")
        );
    }
    assert_eq!(
        fetch(&app, &stock, "sing-box/1.13.0", Some(CAPABILITY)).await,
        fetch(&app, &stock, VPNROUTER_UA, None).await
    );

    rename(&app, "display_name=Birch").await;
    assert_eq!(
        app_config(&fetch(&app, &app_path, VPNROUTER_UA, None).await),
        before_app_config
    );
    assert_eq!(
        app_config(&fetch(&app, &app_path, VPNROUTER_UA, Some(CAPABILITY)).await),
        before_app_config.replace("#Germany%20VLESS%20~tester-1", "#Birch%20VLESS%20~tester-1")
    );
}
