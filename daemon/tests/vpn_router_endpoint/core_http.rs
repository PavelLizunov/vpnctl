use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

use serde_json::Value;
use tempfile::TempDir;

use vpnctl_core::{ServerId, UserId};
use vpnctld::router;

use super::common::{TEST_DEVICE_ID, de_in_subscription, get, seed_state};

#[tokio::test]
async fn vpn_router_per_server_uuid_override_lands_in_uri() {
    let dir = TempDir::new().unwrap();
    let state = seed_state(&dir).await;

    state
        .inv
        .set_grant_client_uuid(
            &UserId("tester-1".into()),
            &ServerId("de".into()),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        )
        .await
        .unwrap();

    let app = router(state);
    let (status, body, _) = get(
        app,
        &format!("/api/v1/app/config/{TEST_DEVICE_ID}"),
        "Mozilla/5.0",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let cfg = v["config"].as_str().unwrap();
    let decoded = BASE64_STANDARD.decode(cfg).unwrap();
    let s = std::str::from_utf8(&decoded).unwrap();

    assert!(
        s.contains("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@de.example.com"),
        "de-01 should use override uuid: {s}"
    );
    assert!(
        s.contains("vless://11111111-2222-3333-4444-555555555555@is.example.com"),
        "is-01 should fall back to global uuid: {s}"
    );
}

#[tokio::test]
async fn vpn_router_auto_suppressed_server_drops_from_subscription() {
    let dir = TempDir::new().unwrap();
    let state = seed_state(&dir).await;
    let de = ServerId("de".into());
    state.inv.set_server_auto_suppress(&de, true).await.unwrap();
    state.inv.set_server_suppressed(&de, true).await.unwrap();
    assert!(
        !de_in_subscription(router(state.clone())).await,
        "suppressed de must be absent from the subscription"
    );
}

#[tokio::test]
async fn vpn_router_multiple_servers_config_is_byte_equal() {
    let dir = TempDir::new().unwrap();
    let state = seed_state(&dir).await;
    state
        .inv
        .set_grant_client_uuid(
            &UserId("tester-1".into()),
            &ServerId("de".into()),
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        )
        .await
        .unwrap();
    // The existing fixture includes two usable servers and one without secrets.
    let expected = concat!(
        "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@de.example.com:443?encryption=none&type=tcp&security=reality&pbk=PUB_de&fp=randomized&sni=yahoo.com&sid=12345678&spx=%2F&flow=xtls-rprx-vision&packetEncoding=xudp#Germany%20VLESS%20~tester-1\n",
        "vless://11111111-2222-3333-4444-555555555555@is.example.com:443?encryption=none&type=tcp&security=reality&pbk=PUB_is&fp=randomized&sni=yahoo.com&sid=12345678&spx=%2F&flow=xtls-rprx-vision&packetEncoding=xudp#Iceland%20VLESS%20~tester-1",
    );
    let app = router(state);
    for ua in ["v2rayN/6.62", "Mozilla/5.0", "VPNRouter/2.4.1"] {
        let (status, body, _) = get(
            app.clone(),
            &format!("/api/v1/app/config/{TEST_DEVICE_ID}"),
            ua,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let encoded = if ua.starts_with("v2rayN") {
            String::from_utf8(body).unwrap()
        } else {
            let json: Value = serde_json::from_slice(&body).unwrap();
            json["config"].as_str().unwrap().to_owned()
        };
        assert_eq!(
            encoded.as_bytes(),
            BASE64_STANDARD.encode(expected).as_bytes()
        );
        assert_eq!(
            BASE64_STANDARD.decode(encoded).unwrap(),
            expected.as_bytes()
        );
    }
}
