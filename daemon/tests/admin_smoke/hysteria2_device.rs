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
