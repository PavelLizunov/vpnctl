use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, Protocol, ProtocolId, Registry, RenderCtx, Server, ServerId, UserId};
use vpnctl_kernels::{DnsttKernel, SingBox};
use vpnctl_protocols::{Dnstt, VlessReality};
use vpnctld::{AppState, router};

use super::common::{TEST_DEVICE_ID, seed_state};

const VPN_ROUTER_RAW_UA: &str = "VPNRouter/2.4.1 v2rayN/6.62";
const LEGACY_UA: &str = "v2rayN/6.62";
const DNS_CAPABILITY: &str = "dnstt-v1";
const DNS_DOMAIN: &str = "t.example.com";
const DNS_RESOLVER: &str = "192.0.2.53";

// Public test vectors and synthetic key material, independent of real nodes.
const NOISE_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
const NOISE_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";

const SSH_SEED: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
const SSH_HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk";

const LEGACY_LINKS: &str = concat!(
    "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?encryption=none&type=tcp&security=reality&pbk=PUB_de&fp=randomized&sni=yahoo.com&sid=12345678&spx=%2F&flow=xtls-rprx-vision&packetEncoding=xudp#Germany%20VLESS%20~tester-1\n",
    "vless://11111111-2222-3333-4444-555555555555@is.example.com:443?encryption=none&type=tcp&security=reality&pbk=PUB_is&fp=randomized&sni=yahoo.com&sid=12345678&spx=%2F&flow=xtls-rprx-vision&packetEncoding=xudp#Iceland%20VLESS%20~tester-1",
);

async fn seed_dnstt_registry(dir: &TempDir) -> AppState {
    let mut state = seed_state(dir).await;
    let mut registry = Registry::new();
    registry.register_kernel(Box::new(SingBox::new())).unwrap();
    registry.register_kernel(Box::new(DnsttKernel)).unwrap();
    registry
        .register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    registry.register_protocol(Box::new(Dnstt)).unwrap();
    state.registry = Arc::new(registry);
    state.rate_limiter = Arc::new(vpnctld::rate_limit::RateLimiter::new(
        100.0,
        0.0,
        Duration::from_secs(60),
    ));
    state
}

async fn add_dnstt_server(state: &AppState, name: &str) -> ServerId {
    let id = ServerId(name.into());
    state
        .inv
        .add_server(&Server {
            id: id.clone(),
            address: "192.0.2.77".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("dnstt".into())],
            enabled_protocols: vec![ProtocolId("dnstt".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    let applied = format!("{DNS_DOMAIN}+{DNS_RESOLVER}+{NOISE_PUBLIC}");
    for (key, value) in [
        ("dnstt.domain", DNS_DOMAIN),
        ("dnstt.resolver", DNS_RESOLVER),
        ("dnstt.private_key", NOISE_PRIVATE),
        ("dnstt.public_key", NOISE_PUBLIC),
        ("dnstt.ssh_seed", SSH_SEED),
        ("observed.dnstt.ssh_host_key", SSH_HOST_KEY),
        ("observed.dnstt.applied", applied.as_str()),
    ] {
        state.inv.set_server_secret(&id, key, value).await.unwrap();
    }
    state
        .inv
        .grant(&UserId("tester-1".into()), &id)
        .await
        .unwrap();
    simulate_apply(state, &id).await;
    id
}

async fn simulate_apply(state: &AppState, id: &ServerId) {
    let server = state.inv.get_server(id).await.unwrap().unwrap();
    let secrets = state.inv.list_server_secrets(id).await.unwrap();
    let users = state
        .inv
        .users_for_server_protocol(id, &ProtocolId("dnstt".into()))
        .await
        .unwrap();
    let rendered = Dnstt
        .server_inbound(&RenderCtx::new(&server, &secrets), &users)
        .unwrap();
    let keys = rendered["authorized_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    state
        .inv
        .set_server_secret(id, "observed.dnstt.authorized_keys", &keys)
        .await
        .unwrap();
}

async fn get(
    state: &AppState,
    path: &str,
    ua: &str,
    capability: Option<&str>,
) -> (String, Vec<u8>) {
    let mut request = Request::builder().uri(path).header("user-agent", ua);
    if let Some(value) = capability {
        request = request.header("X-VPNRouter-Capabilities", value);
    }
    get_request(state, request).await
}

async fn get_request(state: &AppState, request: axum::http::request::Builder) -> (String, Vec<u8>) {
    let response = router(state.clone())
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response.headers()["content-type"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (content_type, bytes.to_vec())
}

#[tokio::test]
async fn dnstt_preserves_legacy_config_and_generic_subscription_bytes() {
    let dir = TempDir::new().unwrap();
    let state = seed_dnstt_registry(&dir).await;
    let user = UserId("tester-1".into());
    let token = state
        .inv
        .get_user(&user)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    let app_path = format!("/api/v1/app/config/{TEST_DEVICE_ID}");
    let sub_path = format!("/sub/{token}");
    let requests = [
        (app_path.as_str(), VPN_ROUTER_RAW_UA, None),
        (app_path.as_str(), VPN_ROUTER_RAW_UA, Some("dnstt-v10")),
        (app_path.as_str(), LEGACY_UA, Some(DNS_CAPABILITY)),
        (sub_path.as_str(), VPN_ROUTER_RAW_UA, Some(DNS_CAPABILITY)),
    ];
    let mut baseline = Vec::new();
    for (path, ua, capabilities) in requests {
        let response = get(&state, path, ua, capabilities).await;
        assert!(response.0.starts_with("text/plain"));
        baseline.push(response);
    }
    let frozen = STANDARD.encode(LEGACY_LINKS);
    for response in &baseline[..3] {
        assert_eq!(response.1, frozen.as_bytes());
    }
    assert!(
        STANDARD
            .decode(&baseline[3].1)
            .unwrap()
            .starts_with(b"vless://")
    );

    add_dnstt_server(&state, "dns-fixture").await;

    for ((path, ua, capabilities), expected) in requests.into_iter().zip(baseline) {
        assert_eq!(get(&state, path, ua, capabilities).await, expected);
    }
}
