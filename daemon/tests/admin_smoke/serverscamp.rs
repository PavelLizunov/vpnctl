use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};

use crate::common::{add_same_origin, fetch_html, fetch_html_with_cookie, state};

async fn add_server(state: &vpnctld::AppState, id: &str, address: &str, hoster: &str) {
    state
        .inv
        .add_server(&Server {
            id: ServerId(id.into()),
            address: address.into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: hoster.into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn preserves_serverscamp_replacement_for_serverscamp_and_rejects_generic_servers() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    add_server(&state, "scamp", "203.0.113.10", "ServersCamp").await;
    add_server(&state, "generic", "203.0.113.11", "generic").await;
    let router = vpnctld::router(state.clone());
    let setup = fetch_html(router.clone(), "/admin/servers/scamp/setup").await;
    assert!(setup.contains("Replace ServersCamp VPS"));
    assert!(setup.contains("href=\"/admin/servers/scamp/serverscamp-replacement\""));
    let generic_setup = fetch_html(router.clone(), "/admin/servers/generic/setup").await;
    assert!(!generic_setup.contains("Replace ServersCamp VPS"));
    let page = "/admin/servers/generic/serverscamp-replacement";
    let generic = fetch_html(router.clone(), page).await;
    assert!(generic.contains("This VPS provider does not support managed replacement."));
    assert!(generic.contains("Check the Hosting provider field in server setup."));
    let ru = fetch_html_with_cookie(router.clone(), page, "vpnctl_lang=ru").await;
    assert!(ru.contains("Для этого провайдера замена VPS через vpnctl недоступна."));
    assert!(ru.contains("Проверьте поле «Хостер» в настройках сервера."));
    assert!(!ru.contains("This VPS provider does not support managed replacement."));
    for body in [&generic, &ru] {
        assert!(!body.contains(r#"name="action" value="start""#));
    }
    let request = Request::post("/admin/servers/scamp/serverscamp-replacement");
    let stale = router
        .oneshot(
            add_same_origin(request)
                .body(Body::from("action=start&source=203.0.113.12"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
    assert!(
        state
            .inv
            .serverscamp_job(&ServerId("scamp".into()))
            .await
            .unwrap()
            .is_none()
    );
}

const CLOUDING_REPLACEMENT: &str = "/admin/servers/cloud-node/serverscamp-replacement";

#[tokio::test]
async fn serverspace_setup_links_to_parallel_replacement_and_rejects_delete_first() {
    assert!(std::env::var_os("VPNCTLD_SERVERSPACE_TOKEN_FILE").is_none());
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    let id = ServerId("vstack-node".into());
    add_server(&state, &id.0, "93.184.216.35", "Serverspace").await;
    state
        .inv
        .update_trusted_fingerprint(&id, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await
        .unwrap();
    let router = vpnctld::router(state.clone());
    let page = "/admin/servers/vstack-node/serverscamp-replacement";
    let setup = fetch_html(router.clone(), "/admin/servers/vstack-node/setup").await;
    assert!(setup.contains("Replace Serverspace VPS"));
    assert!(setup.contains(&format!("href=\"{page}\"")));
    let replacement = fetch_html(router.clone(), page).await;
    assert!(replacement.contains("Serverspace requires room for a second VPS"));
    assert!(replacement.contains("Configure the Serverspace token file and project ID."));
    let ru = fetch_html_with_cookie(router.clone(), page, "vpnctl_lang=ru").await;
    assert!(
        ru.contains(
            "Для доступа к API Serverspace укажите файл с токеном и идентификатор проекта."
        )
    );
    assert!(!ru.contains("Configure the Serverspace token file and project ID."));
    assert!(!replacement.contains("name=\"delete_first\""));

    let request = add_same_origin(Request::post(page))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(
            "action=enable-auto&source=93.184.216.35&delete_first=1",
        ))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    assert!(
        std::str::from_utf8(&body)
            .unwrap()
            .contains("Serverspace replacement requires a free slot for parallel setup.")
    );
    assert!(state.inv.serverscamp_job(&id).await.unwrap().is_none());
    assert!(
        state
            .inv
            .serverscamp_auto_policy(&id)
            .await
            .unwrap()
            .is_none()
    );
}

async fn clouding_state_without_token(dir: &TempDir) -> vpnctld::AppState {
    assert!(
        std::env::var_os("VPNCTLD_CLOUDING_TOKEN_FILE").is_none(),
        "the offline Clouding fixture requires VPNCTLD_CLOUDING_TOKEN_FILE to be unset"
    );
    let state = state(dir).await;
    add_server(&state, "cloud-node", "203.0.113.20", "clouding").await;
    state
}

fn assert_clouding_credential_required(body: &str) {
    assert!(
        body.contains("Clouding API access is not configured.")
            || body.contains("VPNCTLD_CLOUDING_TOKEN_FILE")
            || body.to_ascii_lowercase().contains("clouding token"),
        "expected a message explaining the missing Clouding credential"
    );
}

#[tokio::test]
async fn clouding_setup_links_to_clouding_replacement_without_a_token() {
    let dir = TempDir::new().unwrap();
    let router = vpnctld::router(clouding_state_without_token(&dir).await);

    let setup = fetch_html(router.clone(), "/admin/servers/cloud-node/setup").await;
    assert!(setup.contains("Replace Clouding VPS"));
    assert!(setup.contains(&format!("href=\"{CLOUDING_REPLACEMENT}\"")));

    let alias = router
        .clone()
        .oneshot(
            Request::get("/admin/servers/cloud-node/replace-serverscamp")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alias.status(), StatusCode::NOT_FOUND);
    let ru = fetch_html_with_cookie(router.clone(), CLOUDING_REPLACEMENT, "vpnctl_lang=ru").await;
    assert!(ru.contains("Доступ к API Clouding не настроен."));
    assert!(ru.contains("Укажите ключ API Clouding для vpnctl и обновите страницу."));
    assert!(!ru.contains("Clouding API access is not configured."));
    let page = fetch_html(router, CLOUDING_REPLACEMENT).await;
    assert!(page.contains("Replace Clouding VPS"));
    assert!(page.contains("Clouding API access is not configured."));
}

#[tokio::test]
async fn clouding_start_without_a_token_leaves_no_replacement_job() {
    let dir = TempDir::new().unwrap();
    let state = clouding_state_without_token(&dir).await;
    let router = vpnctld::router(state.clone());
    let server_id = ServerId("cloud-node".into());

    let request = add_same_origin(Request::post(CLOUDING_REPLACEMENT))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("action=start&source=203.0.113.20"))
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    assert_clouding_credential_required(std::str::from_utf8(&body).unwrap());
    assert!(
        state
            .inv
            .serverscamp_job(&server_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn serverspace_keeps_existing_approval_when_management_moves_to_a_gateway() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    let edge = ServerId("vstack-edge".into());
    let gateway = ServerId("gateway".into());
    add_server(&state, &edge.0, "93.184.216.35", "Serverspace.io").await;
    add_server(&state, &gateway.0, "10.0.0.9", "generic").await;
    for id in [&edge, &gateway] {
        state
            .inv
            .update_trusted_fingerprint(id, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .await
            .unwrap();
    }
    state
        .inv
        .set_serverscamp_auto_policy(&edge, Some("{}"))
        .await
        .unwrap();
    state
        .inv
        .set_server_routing_policy_as(
            "test",
            &edge,
            vpnctl_inventory::ServerRole::VpnExit,
            Some(&gateway),
        )
        .await
        .unwrap();
    let router = vpnctld::router(state.clone());
    let page = "/admin/servers/vstack-edge/serverscamp-replacement";
    let html = fetch_html(router.clone(), page).await;
    assert!(html.contains("Configure the Serverspace token file and project ID."));
    assert!(html.contains("Recent VPN traffic data is unavailable"));
    assert!(html.contains("?check_route=1"));
    state
        .inv
        .record_vpn_stats(
            &edge,
            &[vpnctl_inventory::VpnStatsDelta {
                user_id: None,
                upload_bytes: 1,
                download_bytes: 0,
                active_connections: 0,
            }],
        )
        .await
        .unwrap();
    let html = fetch_html(router.clone(), &format!("{page}?check_route=1")).await;
    assert!(html.contains("VPN activity in the last six minutes"));
    assert!(html.contains("The client route could not be verified."));
    assert!(state.inv.serverscamp_job(&edge).await.unwrap().is_none());
    assert_eq!(
        state
            .inv
            .serverscamp_auto_policy(&edge)
            .await
            .unwrap()
            .unwrap()
            .data,
        "{}"
    );
    state
        .inv
        .set_client_detour_via_as("test", &edge, Some(&gateway))
        .await
        .unwrap();
    let html = fetch_html(router, page).await;
    assert!(html.contains("The source must use a direct client route."));
}

#[tokio::test]
async fn clouding_setup_accepts_a_pinned_gateway_for_automatic_replacement() {
    assert!(std::env::var_os("VPNCTLD_CLOUDING_TOKEN_FILE").is_none());
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    let edge = ServerId("cloud-pinned-gateway".into());
    let gateway = ServerId("gateway".into());
    add_server(&state, &edge.0, "93.184.216.34", "Clouding.io").await;
    add_server(&state, &gateway.0, "10.0.0.9", "generic").await;
    for id in [&edge, &gateway] {
        state
            .inv
            .update_trusted_fingerprint(id, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .await
            .unwrap();
    }
    state
        .inv
        .set_server_routing_policy_as(
            "test",
            &edge,
            vpnctl_inventory::ServerRole::VpnExit,
            Some(&gateway),
        )
        .await
        .unwrap();
    let router = vpnctld::router(state.clone());
    let setup = fetch_html(router.clone(), &format!("/admin/servers/{edge}/setup")).await;
    assert!(setup.contains("Replace Clouding VPS"));
    assert!(setup.contains("Automatic starts require a direct client route"));
    let replacement = format!("/admin/servers/{edge}/serverscamp-replacement");
    assert_clouding_credential_required(&fetch_html(router.clone(), &replacement).await);
    let request = add_same_origin(Request::post(replacement.as_str()))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("action=enable-auto&source=93.184.216.34"))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    assert_clouding_credential_required(std::str::from_utf8(&body).unwrap());
    assert!(
        state
            .inv
            .serverscamp_auto_policy(&edge)
            .await
            .unwrap()
            .is_none()
    );
    state
        .inv
        .set_client_detour_via_as("test", &edge, Some(&gateway))
        .await
        .unwrap();
    let page = fetch_html(router, &replacement).await;
    assert!(page.contains("The source must use a direct client route."));
}

#[tokio::test]
async fn clouding_keeps_existing_approval_when_management_moves_to_a_gateway() {
    assert!(std::env::var_os("VPNCTLD_CLOUDING_TOKEN_FILE").is_none());
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    let edge = ServerId("clouding-policy-edge".into());
    let gateway = ServerId("gateway".into());
    add_server(&state, &edge.0, "93.184.216.34", "Clouding").await;
    add_server(&state, &gateway.0, "10.0.0.9", "generic").await;
    for id in [&edge, &gateway] {
        state
            .inv
            .update_trusted_fingerprint(id, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .await
            .unwrap();
    }
    state
        .inv
        .set_serverscamp_auto_policy(&edge, Some("{}"))
        .await
        .unwrap();
    state
        .inv
        .set_server_routing_policy_as(
            "test",
            &edge,
            vpnctl_inventory::ServerRole::VpnExit,
            Some(&gateway),
        )
        .await
        .unwrap();
    let router = vpnctld::router(state.clone());
    let page = format!("/admin/servers/{edge}/serverscamp-replacement");
    let html = fetch_html(router.clone(), &page).await;
    assert!(html.contains("Automatic replacement is waiting for a valid plan."));
    assert!(html.contains("Recent VPN traffic data is unavailable. Automatic starts are paused."));
    assert!(html.contains("?check_route=1"));
    assert!(!html.contains("Allow up to 256 KiB"));
    assert_eq!(
        state
            .inv
            .serverscamp_auto_policy(&edge)
            .await
            .unwrap()
            .unwrap()
            .data,
        "{}"
    );
    let html = fetch_html(router.clone(), &format!("{page}?check_route=1")).await;
    assert!(html.contains("The client route could not be verified."));
    assert_eq!(
        state
            .inv
            .serverscamp_auto_policy(&edge)
            .await
            .unwrap()
            .unwrap()
            .data,
        "{}"
    );
    state
        .inv
        .set_client_detour_via_as("test", &edge, Some(&gateway))
        .await
        .unwrap();
    let html = fetch_html(router, &page).await;
    assert!(html.contains("The source must use a direct client route."));
    assert_eq!(
        state
            .inv
            .serverscamp_auto_policy(&edge)
            .await
            .unwrap()
            .unwrap()
            .data,
        "{}"
    );
}
