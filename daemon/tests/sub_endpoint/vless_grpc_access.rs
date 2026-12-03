use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctld::{AppState, router};

#[path = "../fixtures/tls.rs"]
mod tls;

const ALICE_UUID: &str = "11111111-2222-4333-8444-555555555555";
const BOB_UUID: &str = "22222222-2222-4333-8444-555555555555";
const BOB_GRANT_UUID: &str = "33333333-2222-4333-8444-555555555555";

async fn subscription(state: &AppState, user: &UserId) -> Value {
    let token = state
        .inv
        .get_user(user)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();
    let response = router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!("/sub/{token}?format=sing-box"))
                .header("user-agent", "sing-box/1.14.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn server_config(state: &AppState, server: &Server) -> Value {
    let secrets = state.inv.list_server_secrets(&server.id).await.unwrap();
    let users = state.inv.users_for_server(&server.id).await.unwrap();
    let denials = state
        .inv
        .enabled_protocol_denials(&server.id)
        .await
        .unwrap();
    let ctx = RenderCtx::new(server, &secrets).with_protocol_denials(denials);
    let protocols: Vec<_> = server
        .enabled_protocols
        .iter()
        .map(|id| state.registry.protocol(id).unwrap())
        .collect();
    let kernel = state.registry.kernel(&server.kernels[0]).unwrap();
    serde_json::from_slice(&kernel.render_config(&ctx, &users, &protocols).unwrap()).unwrap()
}

fn grpc_profile(profiles: &[Value]) -> Option<&Value> {
    profiles
        .iter()
        .find(|profile| profile["type"] == "vless" && profile["transport"]["type"] == "grpc")
}

fn reality_profile(profiles: &[Value]) -> &Value {
    profiles
        .iter()
        .find(|profile| profile["type"] == "vless" && profile["tls"]["reality"]["enabled"] == true)
        .unwrap()
}

fn inbound_uuids(profile: &Value) -> Vec<&str> {
    let mut uuids: Vec<_> = profile["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|user| user["uuid"].as_str().unwrap())
        .collect();
    uuids.sort_unstable();
    uuids
}

#[tokio::test]
async fn explicit_grpc_deny_only_removes_the_matching_users_access_until_cleared() {
    let dir = TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(vpnctl_kernels::build_registry().unwrap());
    let grpc = ProtocolId("vless+grpc".into());
    let server = Server {
        id: ServerId("shared".into()),
        address: "203.0.113.21".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into()), grpc.clone()],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    let certificate = tls::pem("CERTIFICATE", tls::TLS_CERTIFICATE_DER);
    let key = tls::pem("PRIVATE KEY", tls::TLS_KEY_DER);
    for (setting, value) in [
        ("vlessgrpc.domain", "fixture.example.com"),
        ("vlessgrpc.certificate", certificate.as_str()),
        ("vlessgrpc.key", key.as_str()),
    ] {
        inv.set_server_secret(&server.id, setting, value)
            .await
            .unwrap();
    }
    vpnctl_inventory::bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();

    let alice = UserId("alice".into());
    let bob = UserId("bob".into());
    for (id, uuid) in [(&alice, ALICE_UUID), (&bob, BOB_UUID)] {
        inv.add_user(&User {
            id: id.clone(),
            uuid: uuid.into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        inv.grant(id, &server.id).await.unwrap();
    }
    inv.set_grant_client_uuid(&bob, &server.id, BOB_GRANT_UUID)
        .await
        .unwrap();
    let (state, _writer) = vpnctld::make_app_state_for_tests(inv, registry);

    let alice_before = subscription(&state, &alice).await;
    let bob_before = subscription(&state, &bob).await;
    let bob_profiles_before = bob_before["outbounds"].as_array().unwrap();
    let server_before = server_config(&state, &server).await;
    let inbounds_before = server_before["inbounds"].as_array().unwrap();
    assert_eq!(
        grpc_profile(alice_before["outbounds"].as_array().unwrap()).unwrap()["uuid"],
        ALICE_UUID
    );
    assert_eq!(
        grpc_profile(bob_profiles_before).unwrap()["uuid"],
        BOB_GRANT_UUID
    );
    assert_eq!(
        inbound_uuids(grpc_profile(inbounds_before).unwrap()),
        [ALICE_UUID, BOB_GRANT_UUID]
    );

    state
        .inv
        .set_grant_protocol_override(&bob, &server.id, &grpc, true)
        .await
        .unwrap();

    assert_eq!(subscription(&state, &alice).await, alice_before);
    let bob_denied = subscription(&state, &bob).await;
    let bob_profiles_denied = bob_denied["outbounds"].as_array().unwrap();
    assert!(grpc_profile(bob_profiles_denied).is_none());
    assert_eq!(
        reality_profile(bob_profiles_denied),
        reality_profile(bob_profiles_before)
    );
    let server_denied = server_config(&state, &server).await;
    let inbounds_denied = server_denied["inbounds"].as_array().unwrap();
    assert_eq!(
        inbound_uuids(grpc_profile(inbounds_denied).unwrap()),
        [ALICE_UUID]
    );
    assert_eq!(
        reality_profile(inbounds_denied),
        reality_profile(inbounds_before)
    );

    state
        .inv
        .set_grant_protocol_override(&bob, &server.id, &grpc, false)
        .await
        .unwrap();

    assert_eq!(subscription(&state, &alice).await, alice_before);
    assert_eq!(subscription(&state, &bob).await, bob_before);
    assert_eq!(server_config(&state, &server).await, server_before);
}
