use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;
use url::form_urlencoded;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctld::{AppState, router};

use crate::common::*;

#[tokio::test]
async fn protocol_enable_rejects_conflicting_caddy_front_without_mutation_or_audit() {
    for (enabled, requested) in [("naive", "vless-ws"), ("vless-ws", "naive")] {
        let dir = TempDir::new().unwrap();
        let s = state(&dir).await;
        let server = Server {
            id: ServerId("caddy-conflict".into()),
            address: "203.0.113.7".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("caddy".into()), KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId(enabled.into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        s.inv.add_server(&server).await.unwrap();
        let before = s.inv.recent_audit(100).await.unwrap().len();
        let response = router(s.clone())
            .oneshot(
                add_same_origin(Request::builder().method("POST").uri(format!(
                    "/admin/servers/caddy-conflict/protocols/{requested}/enable"
                )))
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let message = std::str::from_utf8(&body).unwrap();
        assert!(message.contains("naive") && message.contains("vless-ws"));
        assert_eq!(
            s.inv
                .get_server(&server.id)
                .await
                .unwrap()
                .unwrap()
                .enabled_protocols,
            server.enabled_protocols
        );
        assert_eq!(s.inv.recent_audit(100).await.unwrap().len(), before);
    }
}

const VMESS_PROTOCOLS_PATH: &str = "/admin/servers/s0/protocols";
const VMESS_CONFIG_PATH: &str = "/admin/servers/s0/vmess-config";
const VMESS_DOMAIN: &str = "fixture.example.com";

#[path = "../../fixtures/tls.rs"]
mod tls;
use tls::{
    TLS_CERTIFICATE_DER as VMESS_CERTIFICATE_DER, TLS_KEY_DER as VMESS_KEY_DER, pem as vmess_pem,
};

async fn vmess_state(dir: &TempDir) -> AppState {
    let mut state = state(dir).await;
    state.registry = Arc::new(vpnctl_kernels::build_registry().unwrap());
    seed(&state.inv, 2, 0, &[]).await;
    state
}

fn protocol_settings_post(path: &str, fields: &[(&str, &str)]) -> Request<Body> {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish();
    add_same_origin(
        Request::builder()
            .method("POST")
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
    )
    .body(Body::from(body))
    .unwrap()
}

fn vmess_config_post(port: &str, certificate: &str, key: &str) -> Request<Body> {
    protocol_settings_post(
        VMESS_CONFIG_PATH,
        &[
            ("domain", VMESS_DOMAIN),
            ("listen_port", port),
            ("detour_via", "s1"),
            ("certificate", certificate),
            ("key", key),
        ],
    )
}

fn assert_vmess_tls_redacted(rendered: &str) {
    for encoded in [VMESS_CERTIFICATE_DER, VMESS_KEY_DER] {
        assert!(
            encoded.lines().all(|line| !rendered.contains(line)),
            "VMess TLS material leaked"
        );
    }
}

#[tokio::test]
async fn vmess_config_persists_settings_and_keeps_tls_material_out_of_ui_and_audit() {
    let dir = TempDir::new().unwrap();
    let state = vmess_state(&dir).await;
    let sid = ServerId("s0".into());
    let app = router(state.clone());
    let certificate = vmess_pem("CERTIFICATE", VMESS_CERTIFICATE_DER);
    let key = vmess_pem("PRIVATE KEY", VMESS_KEY_DER);
    let baseline = state.inv.recent_audit(100).await.unwrap().len();

    let response = app
        .clone()
        .oneshot(vmess_config_post("8443", &certificate, &key))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response.headers()[header::LOCATION].to_str().unwrap();
    assert_eq!(location.split('#').next(), Some(VMESS_PROTOCOLS_PATH));

    let settings = state.inv.list_server_secrets(&sid).await.unwrap();
    for (field, expected) in [
        ("vmess.domain", VMESS_DOMAIN),
        ("vmess.listen_port", "8443"),
        ("vmess.preferred_entry", "s1"),
        ("vmess.certificate", certificate.as_str()),
        ("vmess.key", key.as_str()),
    ] {
        assert!(
            settings.get(field).is_some_and(|value| value == expected),
            "{field}"
        );
    }

    let html = fetch_html(app.clone(), VMESS_PROTOCOLS_PATH).await;
    assert!(html.contains(VMESS_CONFIG_PATH));
    assert!(html.contains(VMESS_DOMAIN));
    assert_vmess_tls_redacted(&html);
    let after_save = state.inv.recent_audit(100).await.unwrap().len();
    assert!(after_save > baseline);

    let response = app
        .oneshot(vmess_config_post("9443", "", ""))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let updated = state.inv.list_server_secrets(&sid).await.unwrap();
    assert_eq!(updated["vmess.listen_port"], "9443");
    for field in ["vmess.certificate", "vmess.key"] {
        assert!(
            updated[field] == settings[field],
            "blank input overwrote {field}"
        );
    }

    let audit = state.inv.recent_audit(100).await.unwrap();
    assert!(audit.len() > after_save);
    let new_rows = &audit[..audit.len() - baseline];
    let (update_rows, save_rows) = new_rows.split_at(audit.len() - after_save);
    for rows in [save_rows, update_rows] {
        assert!(rows.iter().any(|row| row.target.as_deref() == Some("s0")));
    }
    for row in new_rows {
        if let Some(payload) = &row.payload {
            assert_vmess_tls_redacted(&payload.to_string());
        }
    }
}
