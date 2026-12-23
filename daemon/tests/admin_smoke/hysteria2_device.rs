use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{ProtocolId, ServerId, UserId};
use vpnctld::{AppState, router};

use crate::common::{fetch_html, seed, state};

const SPKI: &str = "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=";

struct Fixture {
    _dir: TempDir,
    st: AppState,
    uid: UserId,
    token: String,
}

async fn fixture(pin: bool, deploy: bool) -> Fixture {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    seed(&st.inv, 1, 1, &[]).await;
    let sid = ServerId("s0".into());
    let uid = UserId("u0".into());
    st.inv
        .remove_server_protocol(&sid, &ProtocolId("vless+reality".into()))
        .await
        .unwrap();
    st.inv
        .add_server_protocol(&sid, &ProtocolId("hysteria2".into()))
        .await
        .unwrap();
    st.inv.mint_tuic_password_if_absent(&uid).await.unwrap();
    st.inv
        .set_server_secret(&sid, "hysteria2.public_port", "23456")
        .await
        .unwrap();
    if pin {
        st.inv
            .set_server_secret(
                &sid,
                "observed.tls.cert_public_key_sha256",
                &"ab".repeat(32),
            )
            .await
            .unwrap();
    }
    st.inv
        .set_server_secret(&sid, "tls.cert_sha256", &"cd".repeat(32))
        .await
        .unwrap();
    st.inv
        .set_public_base_url(Some("https://vpn.example.com"))
        .await
        .unwrap();
    st.inv
        .grant_audited(&uid, &sid, "admin", "test")
        .await
        .unwrap();
    if deploy {
        st.inv
            .audit("admin", "server.deploy", Some("s0"), None)
            .await
            .unwrap();
    }
    let token = st
        .inv
        .get_user(&uid)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    Fixture {
        _dir: dir,
        st,
        uid,
        token,
    }
}

async fn get_sub(st: &AppState, uri: &str, ua: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let req = Request::builder()
        .uri(uri)
        .header("user-agent", ua)
        .body(Body::empty())
        .unwrap();
    let resp = router(st.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

fn assert_json_no_store(headers: &HeaderMap) {
    let content_type = headers.get("content-type").unwrap().to_str().unwrap();
    assert!(
        content_type.contains("application/json"),
        "unexpected content-type: {content_type}"
    );
    let cache = headers.get("cache-control").unwrap().to_str().unwrap();
    assert!(
        cache == "private, no-store",
        "unexpected cache-control: {cache}"
    );
}

fn assert_device_profile(v: &Value) {
    let inbounds = v["inbounds"].as_array().expect("inbounds array");
    let tun = inbounds
        .iter()
        .find(|i| i["type"] == "tun")
        .expect("tun inbound");
    assert_eq!(tun["auto_route"], true);
    assert_eq!(tun["strict_route"], true);

    let outbounds = v["outbounds"].as_array().expect("outbounds array");
    assert!(
        outbounds
            .iter()
            .all(|o| o["type"] != "urltest" && o["type"] != "url_test"),
        "automatic switching outbound present"
    );
    let selector = outbounds
        .iter()
        .find(|o| o["type"] == "selector")
        .expect("selector outbound");
    let hy = outbounds
        .iter()
        .find(|o| o["type"] == "hysteria2")
        .expect("hysteria2 outbound");
    assert_eq!(hy["server_port"], 23456);
    assert!(hy["password"].as_str().is_some_and(|p| !p.is_empty()));
    assert_eq!(
        hy["tls"]["certificate_public_key_sha256"],
        serde_json::json!([SPKI])
    );
    assert_eq!(hy["tls"]["insecure"], false);

    let hy_tag = hy["tag"].as_str().unwrap();
    let selector_tag = selector["tag"].as_str().unwrap();
    let choices = selector["outbounds"].as_array().expect("selector choices");
    assert!(
        choices.iter().any(|c| c.as_str() == Some(hy_tag)),
        "selector must offer hysteria2 exit"
    );

    let servers = v["dns"]["servers"].as_array().expect("dns servers");
    assert!(
        servers.iter().any(|s| {
            s["detour"]
                .as_str()
                .is_some_and(|d| d == selector_tag || d == hy_tag)
        }),
        "DNS must detour through chosen exit: {v}"
    );
}

fn assert_reject_profile(v: &Value) {
    let rules = v["route"]["rules"].as_array().expect("route.rules");
    assert!(
        rules.iter().any(|r| r["action"] == "reject"),
        "expected route.rules reject: {v}"
    );
    let outbounds = v["outbounds"].as_array().cloned().unwrap_or_default();
    assert!(
        outbounds
            .iter()
            .all(|o| o["type"] != "hysteria2" && o.get("password").is_none()),
        "reject profile must not expose server credentials: {v}"
    );
    assert!(
        !v.to_string().contains(SPKI),
        "pin leaked in reject profile"
    );
}

#[tokio::test]
async fn device_profile_is_served_on_both_subscription_paths() {
    let fx = fixture(true, true).await;
    let uris = [
        format!("/sub/{}?format=sing-box-tun", fx.token),
        format!("/api/v1/sub/{}?format=sing-box-tun", fx.token),
    ];
    let mut bodies = Vec::new();
    for uri in uris {
        let (status, headers, body) = get_sub(&fx.st, &uri, "sing-box/1.13.0").await;
        assert_eq!(status, StatusCode::OK, "uri {uri}");
        assert_json_no_store(&headers);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_device_profile(&v);
        bodies.push(body);
    }
    assert_eq!(bodies[0], bodies[1]);
}

#[tokio::test]
async fn existing_sing_box_format_has_no_inbounds() {
    let fx = fixture(true, true).await;
    let uri = format!("/sub/{}?format=sing-box", fx.token);
    let (status, headers, body) = get_sub(&fx.st, &uri, "sing-box/1.13.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_json_no_store(&headers);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(
        v.get("inbounds")
            .and_then(Value::as_array)
            .is_none_or(|a| a.is_empty()),
        "existing format must not contain inbounds: {v}"
    );
}

#[tokio::test]
async fn unknown_format_is_rejected() {
    let fx = fixture(true, true).await;
    let uri = format!("/sub/{}?format=not-a-format", fx.token);
    let (status, _, _) = get_sub(&fx.st, &uri, "sing-box/1.13.0").await;
    assert!(status.is_client_error(), "expected rejection, got {status}");
}

#[tokio::test]
async fn disabled_user_gets_no_device_route_or_delivery_link() {
    let fx = fixture(true, true).await;
    fx.st.inv.set_user_disabled(&fx.uid, true).await.unwrap();
    let uri = format!("/sub/{}?format=sing-box-tun", fx.token);
    let (status, headers, body) = get_sub(&fx.st, &uri, "sing-box/1.13.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_json_no_store(&headers);
    assert_reject_profile(&serde_json::from_slice(&body).unwrap());
    let html = fetch_html(router(fx.st.clone()), "/admin/users/u0/delivery").await;
    assert!(
        !html.contains("format=sing-box-tun"),
        "disabled delivery must not advertise device URL"
    );
}

#[tokio::test]
async fn missing_spki_pin_yields_reject_profile() {
    let fx = fixture(false, true).await;
    let uri = format!("/sub/{}?format=sing-box-tun", fx.token);
    let (status, headers, body) = get_sub(&fx.st, &uri, "sing-box/1.13.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_json_no_store(&headers);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_reject_profile(&v);
}

#[tokio::test]
async fn pending_deploy_yields_reject_profile_and_no_delivery_link() {
    let fx = fixture(true, false).await;
    let uri = format!("/api/v1/sub/{}?format=sing-box-tun", fx.token);
    let (status, headers, body) = get_sub(&fx.st, &uri, "sing-box/1.13.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_json_no_store(&headers);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_reject_profile(&v);
    let html = fetch_html(router(fx.st.clone()), "/admin/users/u0/delivery").await;
    assert!(
        !html.contains("format=sing-box-tun"),
        "pending delivery must not advertise device URL"
    );
}

#[tokio::test]
async fn user_change_after_successful_deploy_withholds_profile_until_reapplied() {
    let fx = fixture(true, true).await;
    let uri = format!("/api/v1/sub/{}?format=sing-box-tun", fx.token);
    for pending in [true, false] {
        let (action, target) = if pending {
            ("user.uuid.rotate", "u0")
        } else {
            ("server.deploy", "s0")
        };
        fx.st
            .inv
            .audit("admin", action, Some(target), None)
            .await
            .unwrap();
        let (status, _, body) = get_sub(&fx.st, &uri, "sing-box/1.14.0").await;
        assert_eq!(status, StatusCode::OK);
        let config = serde_json::from_slice(&body).unwrap();
        let html = fetch_html(router(fx.st.clone()), "/admin/users/u0/delivery").await;
        if pending {
            assert_reject_profile(&config);
            assert!(!html.contains("format=sing-box-tun"));
        } else {
            assert_device_profile(&config);
            assert!(recommendation(&html).ends_with("?format=sing-box-tun"));
        }
    }
}

#[tokio::test]
async fn old_sing_box_client_receives_no_unpinned_route() {
    let fx = fixture(true, true).await;
    let uri = format!("/sub/{}?format=sing-box-tun", fx.token);
    let (status, _, body) = get_sub(&fx.st, &uri, "sing-box/1.12.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_reject_profile(&serde_json::from_slice(&body).unwrap());
}

#[tokio::test]
async fn delivery_recommends_device_url_for_hysteria2_only_user() {
    let fx = fixture(true, true).await;
    let html = fetch_html(router(fx.st.clone()), "/admin/users/u0/delivery").await;
    let expected = format!(
        "https://vpn.example.com/api/v1/sub/{}?format=sing-box-tun",
        fx.token
    );
    assert_eq!(recommendation(&html), expected);
    assert!(html.contains("Hysteria2 VPN for sing-box 1.13+"));
}

fn recommendation(html: &str) -> &str {
    html.split_once(r#"<textarea id="recommended-share-url""#)
        .unwrap()
        .1
        .split_once('>')
        .unwrap()
        .1
        .split_once("</textarea>")
        .unwrap()
        .0
}

#[tokio::test]
async fn hidden_or_denied_hysteria2_is_absent_from_device_and_recommendation() {
    for hidden in [true, false] {
        let fx = fixture(true, true).await;
        let sid = ServerId("s0".into());
        let pid = ProtocolId("hysteria2".into());
        if hidden {
            fx.st
                .inv
                .set_server_protocol_hidden(&sid, &pid, true)
                .await
                .unwrap();
        } else {
            fx.st
                .inv
                .set_grant_protocol_override(&fx.uid, &sid, &pid, true)
                .await
                .unwrap();
        }
        let uri = format!("/sub/{}?format=sing-box-tun", fx.token);
        let (status, _, body) = get_sub(&fx.st, &uri, "sing-box/1.14.0").await;
        assert_eq!(status, StatusCode::OK);
        assert_reject_profile(&serde_json::from_slice(&body).unwrap());
        let html = fetch_html(router(fx.st), "/admin/users/u0/delivery").await;
        assert!(!html.contains("format=sing-box-tun"));
    }
}

#[tokio::test]
async fn mixed_access_preserves_primary_and_offers_the_device_url_separately() {
    let fx = fixture(true, true).await;
    let sid = ServerId("s0".into());
    fx.st
        .inv
        .add_server_protocol(&sid, &ProtocolId("vless+reality".into()))
        .await
        .unwrap();
    for (key, value) in [
        ("vless.public_key", "FIXTURE_PUBLIC"),
        ("vless.short_id", "deadbeef"),
    ] {
        fx.st.inv.set_server_secret(&sid, key, value).await.unwrap();
    }
    fx.st
        .inv
        .audit("admin", "server.deploy", Some("s0"), None)
        .await
        .unwrap();
    let html = fetch_html(router(fx.st.clone()), "/admin/users/u0/delivery").await;
    assert_eq!(
        recommendation(&html),
        format!("https://vpn.example.com/sub/{}", fx.token)
    );
    assert!(html.contains(&format!(
        "https://vpn.example.com/api/v1/sub/{}?format=sing-box-tun",
        fx.token
    )));
    let uri = format!("/sub/{}?format=sing-box-tun", fx.token);
    let (status, _, body) = get_sub(&fx.st, &uri, "sing-box/1.14.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_device_profile(&serde_json::from_slice(&body).unwrap());
    assert!(!String::from_utf8(body).unwrap().contains("vless"));
}
