use std::sync::Arc;

use tempfile::TempDir;

use vpnctl_core::{ProtocolId, Registry, ServerId, UserId};

use vpnctl_protocols::{Hysteria2, Naive, VlessReality};
use vpnctld::router;

use super::common::{
    NAIVE_DEVICE_ID, seed_state_with_naive, subscription_lines, subscription_lines_for_ua,
};

#[tokio::test]
async fn vpn_router_malformed_naive_domain_no_injection_vless_intact() {
    let dir = TempDir::new().unwrap();
    let state = seed_state_with_naive(&dir).await;
    state
        .inv
        .set_server_secret(
            &ServerId("cdn".into()),
            "naive.domain",
            "evil.com\nvless://forged@9.9.9.9:443?inject=1",
        )
        .await
        .unwrap();
    let lines = subscription_lines(router(state), NAIVE_DEVICE_ID).await;

    assert!(
        !lines.iter().any(|l| l.contains("forged")),
        "no forged line may reach the blob: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("naive+https://")),
        "the rejected naive server emits no link: {lines:?}"
    );
    assert_eq!(lines.len(), 1, "vless-only after naive rejected: {lines:?}");
    assert!(
        lines[0].contains("@de.example.com:443"),
        "vless intact: {lines:?}"
    );
}

async fn seed_extra_protocol_uuid_state(dir: &TempDir) -> vpnctld::AppState {
    let mut state = seed_state_with_naive(dir).await;
    let mut reg = Registry::new();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(Naive::new())).unwrap();
    reg.register_protocol(Box::new(Hysteria2::new())).unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::VlessWs::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::VlessXhttp::new()))
        .unwrap();
    reg.register_protocol(Box::new(vpnctl_protocols::VlessGrpc::new()))
        .unwrap();
    state.registry = Arc::new(reg);
    let sid = ServerId("cdn".into());
    for pid in ["hysteria2", "vless-ws", "vless+xhttp", "vless+grpc"] {
        state
            .inv
            .add_server_protocol(&sid, &ProtocolId(pid.into()))
            .await
            .unwrap();
    }
    for (key, value) in [
        ("tls.cert_sha256", &"ab".repeat(32) as &str),
        ("vlessws.domain", "cdn.example.com"),
        ("vlessws.path", "wspath"),
        ("vlessxhttp.path", "xhttppath"),
        ("vlessgrpc.domain", "grpc.example.com"),
        ("vless.public_key", "PUB_cdn"),
        ("vless.short_id", "abcdef12"),
    ] {
        state.inv.set_server_secret(&sid, key, value).await.unwrap();
    }
    state
}

const EXTRA_PROTOCOL_UUID_BYTES: &str = concat!(
    "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?encryption=none&type=tcp&security=reality&pbk=PUB_de&fp=randomized&sni=yahoo.com&sid=12345678&spx=%2F&flow=xtls-rprx-vision&packetEncoding=xudp#Germany%20VLESS%20~tester-1\n",
    "naive+https://tester-1:NAIVE_TEST_PW@cdn.example.com#Latvia%20NAIVE%20~tester-1\n",
    "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:8443?encryption=none&type=ws&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2Fwspath&fp=chrome#Latvia%20WS%20~tester-1\n",
    "vless://11111111-2222-3333-4444-555555555555@grpc.example.com:8445?encryption=none&security=tls&sni=grpc.example.com&type=grpc&serviceName=vpnctl&alpn=h2#Latvia%20gRPC%20~tester-1\n",
    "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:9443?encryption=none&security=reality&sni=yahoo.com&fp=randomized&pbk=PUB_cdn&sid=abcdef12&type=xhttp&path=%2Fxhttppath%2F&mode=auto#Latvia%20XHTTP%20~tester-1",
);

#[tokio::test]
async fn vpn_router_extra_protocols_per_server_uuid_byte_equal() {
    let dir = TempDir::new().unwrap();
    let state = seed_extra_protocol_uuid_state(&dir).await;
    state
        .inv
        .set_grant_client_uuid(
            &UserId("tester-1".into()),
            &ServerId("cdn".into()),
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        )
        .await
        .unwrap();
    let lines = subscription_lines_for_ua(router(state), NAIVE_DEVICE_ID, "VPNRouter/2.4.1").await;
    let expected = EXTRA_PROTOCOL_UUID_BYTES
        .replace(
            "vless://11111111-2222-3333-4444-555555555555@cdn.example.com",
            "vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@cdn.example.com",
        )
        .replace(
            "vless://11111111-2222-3333-4444-555555555555@grpc.example.com",
            "vless://aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee@grpc.example.com",
        );
    // The Reality server and both password-based protocols retain all bytes.
    assert_eq!(lines.join("\n").as_bytes(), expected.as_bytes());
}
