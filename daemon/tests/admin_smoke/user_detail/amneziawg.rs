use crate::common::{mk_user, seed, state};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, ServerId, UserId};
use vpnctld::{AppState, router};

async fn fixture(dir: &TempDir, keys: bool) -> AppState {
    let state = state(dir).await;
    seed(&state.inv, 2, 0, &[]).await;
    let sid = ServerId("s0".into());
    let mut user = mk_user("awg-user", false);
    if keys {
        let (private, public) = vpnctl_crypto::gen_wireguard_keypair();
        user.wireguard_private = Some(private);
        user.wireguard_pubkey = Some(public);
    }
    state.inv.add_user(&user).await.unwrap();
    state.inv.grant(&user.id, &sid).await.unwrap();
    for version in [2, 3] {
        state
            .inv
            .add_server_protocol(&sid, &ProtocolId(format!("amneziawg{version}")))
            .await
            .unwrap();
        let (private, public) = vpnctl_crypto::gen_wireguard_keypair();
        for (name, value) in [
            ("server_private_key", private),
            ("server_public_key", public),
            ("profile_seed", STANDARD.encode([version; 32])),
        ] {
            state
                .inv
                .set_server_secret(&sid, &format!("amneziawg{version}.{name}"), &value)
                .await
                .unwrap();
        }
    }
    state
        .inv
        .set_server_secret(
            &sid,
            "amneziawg3.header_protection_key",
            &STANDARD.encode([3; 32]),
        )
        .await
        .unwrap();
    state
}

fn download(version: u8) -> String {
    format!("/admin/users/awg-user/amneziawg/{version}/conf/s0")
}

const AUTH_USER: &str = "awg-smoke";

const AUTH_PASSWORD: &str = "test-only-not-a-deployed-password";

async fn request(app: axum::Router, path: &str, authenticated: bool) -> Response {
    let mut request = Request::builder().uri(path).header("host", "localhost");
    if authenticated {
        request = request.header(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{AUTH_USER}:{AUTH_PASSWORD}"))
            ),
        );
    }
    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn text(response: Response) -> String {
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

fn mutate_test_database(dir: &TempDir, sql: &str) {
    let status = std::process::Command::new("python3")
        .args(["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.executescript(sys.argv[2]); c.commit(); c.close()"])
        .arg(dir.path().join("inv.db"))
        .arg(sql)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "temporary database fault injection failed"
    );
}

#[tokio::test]
async fn stale_urls_and_delivery_obey_every_visibility_gate() {
    for gate in [
        "missing-grant",
        "revoked",
        "disabled-user",
        "disabled-protocol",
        "hidden",
        "override",
        "suppressed",
        "detour",
        "detour-no-entry-grant",
        "wrong-kernel",
        "role",
    ] {
        let dir = TempDir::new().unwrap();
        let state = fixture(&dir, true).await;
        let sid = ServerId("s0".into());
        let uid = UserId("awg-user".into());
        let pid = ProtocolId("amneziawg2".into());
        let app = router(state.clone());
        assert_eq!(
            request(app.clone(), &download(2), true).await.status(),
            StatusCode::OK,
            "fixture: {gate}"
        );
        match gate {
            "missing-grant" | "revoked" => {
                state.inv.revoke(&uid, &sid).await.unwrap();
            }
            "disabled-user" => {
                state.inv.set_user_disabled(&uid, true).await.unwrap();
            }
            "disabled-protocol" => {
                state.inv.remove_server_protocol(&sid, &pid).await.unwrap();
            }
            "hidden" => {
                state
                    .inv
                    .set_server_protocol_hidden(&sid, &pid, true)
                    .await
                    .unwrap();
            }
            "override" => {
                state
                    .inv
                    .set_grant_protocol_override(&uid, &sid, &pid, true)
                    .await
                    .unwrap();
            }
            "suppressed" => {
                state
                    .inv
                    .set_server_auto_suppress(&sid, true)
                    .await
                    .unwrap();
                state.inv.set_server_suppressed(&sid, true).await.unwrap();
            }
            "detour" | "detour-no-entry-grant" => {
                let entry = ServerId("s1".into());
                if gate == "detour" {
                    state.inv.grant(&uid, &entry).await.unwrap();
                }
                state
                    .inv
                    .set_client_detour_via_as("test", &sid, Some(&entry))
                    .await
                    .unwrap();
            }
            "wrong-kernel" => {
                state
                    .inv
                    .remove_server_kernel(&sid, &KernelId("sing-box".into()))
                    .await
                    .unwrap();
            }
            "role" => {
                mutate_test_database(
                    &dir,
                    "DROP TRIGGER trg_workload_role_rejects_grants; UPDATE servers SET role = 'workload-only' WHERE id = 's0';",
                );
            }
            _ => unreachable!(),
        }
        let response = request(app.clone(), &download(2), true).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "gate: {gate}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(!text(response).await.contains("PrivateKey"));
        let page = text(request(app, "/admin/users/awg-user/delivery", true).await).await;
        assert!(!page.contains(&download(2)), "stale UI bypass: {gate}");
    }
}
