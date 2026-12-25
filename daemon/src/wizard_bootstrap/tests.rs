#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use super::*;
use vpnctl_core::{KernelId, ProtocolId, RenderCtx, Server, ServerId};

#[path = "../../tests/fixtures/tls.rs"]
mod tls;

#[test]
fn redact_password_replaces_substring_with_placeholder() {
    let stderr = "permission denied: password 'hunter2' rejected";
    assert_eq!(
        redact_password(stderr, "hunter2"),
        "permission denied: password '<redacted>' rejected"
    );
}

#[tokio::test]
async fn bootstrap_secrets_mints_then_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = vpnctl_inventory::SqliteInventory::open(&db).await.unwrap();
    let registry = crate::app::build_registry().unwrap();
    let server = Server {
        id: ServerId("test-server".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("vless+reality".into()),
            ProtocolId("hysteria2".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();

    let (secrets1, minted1) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    assert!(secrets1.contains_key("vless.private_key"));
    assert!(secrets1.contains_key("vless.public_key"));
    assert!(secrets1.contains_key("vless.short_id"));
    assert!(secrets1.contains_key("hysteria2.obfs.password"));
    assert!(!secrets1.contains_key("wireguard.server_public_key"));
    assert_eq!(minted1.len(), 3, "expected 3 mint labels, got {minted1:?}");

    let (secrets2, minted2) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    assert_eq!(secrets1, secrets2);
    assert!(
        minted2.is_empty(),
        "second call must mint nothing; got {minted2:?}"
    );
}

#[tokio::test]
async fn bootstrap_provides_every_secret_each_enabled_protocol_needs_to_render() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = vpnctl_inventory::SqliteInventory::open(&db).await.unwrap();
    let registry = crate::app::build_registry().unwrap();

    let sing_box = registry.kernel(&KernelId("sing-box".into())).unwrap();
    let enabled = sing_box.supported_protocols();
    let server = Server {
        id: ServerId("all-protos".into()),
        address: "203.0.113.9".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: enabled.clone(),
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();

    let grpc_certificate = tls::pem("CERTIFICATE", tls::TLS_CERTIFICATE_DER);
    let grpc_key = tls::pem("PRIVATE KEY", tls::TLS_KEY_DER);
    for (key, value) in [
        ("vmess.domain", "vmess.example.com"),
        (
            "vmess.certificate",
            "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----",
        ),
        (
            "vmess.key",
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nfixture\n-----END ",
                "PRIVATE KEY-----"
            ),
        ),
        ("vlessgrpc.domain", "fixture.example.com"),
        ("vlessgrpc.certificate", grpc_certificate.as_str()),
        ("vlessgrpc.key", grpc_key.as_str()),
    ] {
        inv.set_server_secret(&server.id, key, value).await.unwrap();
    }

    let (secrets, minted) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();

    assert!(
        minted
            .iter()
            .all(|key| !key.starts_with("vmess.") && !key.starts_with("vlessgrpc."))
    );

    let ctx = RenderCtx::new(&server, &secrets);
    for pid in &enabled {
        let proto = registry.protocol(pid).unwrap();
        let inbound = proto.server_inbound(&ctx, &[]);
        if pid.0 == "vless+grpc" {
            assert!(
                inbound.is_ok(),
                "VLESS gRPC must render after bootstrap: {inbound:?}"
            );
        }
        if let Err(vpnctl_core::CoreError::MissingSecret { key, .. }) = inbound {
            panic!("protocol {pid:?} still missing secret `{key}` after bootstrap — kg-class bug");
        }
    }

    for pid in &enabled {
        let proto = registry.protocol(pid).unwrap();
        for spec in proto.server_secret_specs() {
            use vpnctl_core::ServerSecretSpec as S;
            let keys: Vec<&'static str> = match spec {
                S::Required { key }
                | S::Password { key, .. }
                | S::Base64Key { key, .. }
                | S::ShortId { key } => {
                    vec![key]
                }
                S::X25519Keypair {
                    private_key,
                    public_key,
                }
                | S::WireguardKeypair {
                    private_key,
                    public_key,
                } => vec![private_key, public_key],
            };
            for k in keys {
                assert!(
                    secrets.contains_key(k),
                    "{pid:?} declares secret `{k}` but bootstrap returned without it"
                );
            }
        }
    }

    let psk = secrets
        .get("ss2022.psk")
        .expect("ss2022.psk must be minted for a server with shadowsocks-2022 enabled");
    assert_eq!(
        psk.len(),
        24,
        "aes-128 PSK = 24-char padded base64, got {psk:?}"
    );
    assert!(psk.ends_with("=="), "standard base64 of 16 bytes ends '=='");
    assert!(
        !psk.contains('-') && !psk.contains('_'),
        "PSK must be STANDARD base64 (sing-box StdEncoding), not url-safe"
    );
}

#[test]
fn deploy_guard_blocks_second_acquire_of_same_server() {
    let g1 = DeployGuard::try_acquire("gate-same-server");
    assert!(g1.is_some(), "first acquire must succeed");
    assert!(
        DeployGuard::try_acquire("gate-same-server").is_none(),
        "a second concurrent acquire of the same server must be refused"
    );
    drop(g1);
    assert!(
        DeployGuard::try_acquire("gate-same-server").is_some(),
        "must re-acquire after the holder drops (RAII release)"
    );
}

fn redeploy_test_server(id: &str, enabled_protocols: Vec<ProtocolId>) -> Server {
    Server {
        id: ServerId(id.into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols,
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn declared_secret_keys(registry: &vpnctl_core::Registry, protocol_id: &str) -> Vec<&'static str> {
    use vpnctl_core::ServerSecretSpec as S;

    let keys: Vec<_> = registry
        .protocol(&ProtocolId(protocol_id.into()))
        .unwrap()
        .server_secret_specs()
        .into_iter()
        .flat_map(|spec| match spec {
            S::Required { key }
            | S::Password { key, .. }
            | S::Base64Key { key, .. }
            | S::ShortId { key } => {
                vec![key]
            }
            S::X25519Keypair {
                private_key,
                public_key,
            }
            | S::WireguardKeypair {
                private_key,
                public_key,
            } => vec![private_key, public_key],
        })
        .collect();
    let namespace = format!("{protocol_id}.");
    assert!(
        !keys.is_empty(),
        "{protocol_id} must declare server secrets"
    );
    assert!(
        keys.iter().all(|key| key.starts_with(&namespace)),
        "{protocol_id} secret keys must be namespaced: {keys:?}"
    );
    keys
}

async fn collect_redeploy_bounded(
    snapshot: Server,
    inv: vpnctl_inventory::SqliteInventory,
    registry: Arc<vpnctl_core::Registry>,
    missing_key: PathBuf,
) -> Vec<BootstrapEvent> {
    use std::time::Duration;
    use tokio_stream::StreamExt;

    let mut stream = Box::pin(redeploy::run_redeploy_with_transport(
        snapshot,
        inv,
        registry,
        missing_key,
        Some(Arc::new(vpnctl_ssh::MockTransport::new())),
    ));
    let mut events = Vec::new();
    for _ in 0..32 {
        match tokio::time::timeout(Duration::from_secs(2), stream.next()).await {
            Ok(Some(event)) => events.push(event),
            Ok(None) => return events,
            Err(_) => panic!("redeploy stream did not terminate within the per-event bound"),
        }
    }
    panic!("redeploy stream exceeded the 32-event test bound");
}

fn terminal_error(events: &[BootstrapEvent]) -> &str {
    match events.last() {
        Some(BootstrapEvent::Error { message, .. }) => message,
        other => panic!("expected terminal Error event, got {other:?}"),
    }
}

#[tokio::test]
async fn run_redeploy_does_not_mint_secrets_for_protocol_removed_after_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(crate::app::build_registry().unwrap());
    let old = redeploy_test_server(
        "redeploy-refresh-awg-disable",
        vec![
            ProtocolId("amneziawg2".into()),
            ProtocolId("amneziawg3".into()),
        ],
    );
    inv.add_server(&old).await.unwrap();
    inv.remove_server_protocol(&old.id, &ProtocolId("amneziawg3".into()))
        .await
        .unwrap();

    let events = collect_redeploy_bounded(
        old.clone(),
        inv.clone(),
        Arc::clone(&registry),
        dir.path().join("missing-deploy-key"),
    )
    .await;
    assert!(
        terminal_error(&events).contains(DEPLOY_KEY_ABSENT_MSG),
        "nonexistent key must stop before SSH: {events:?}"
    );

    let secrets = inv.list_server_secrets(&old.id).await.unwrap();
    for key in declared_secret_keys(&registry, "amneziawg2") {
        assert!(
            secrets.contains_key(key),
            "enabled AWG2 secret `{key}` missing"
        );
    }
    for key in declared_secret_keys(&registry, "amneziawg3") {
        assert!(
            !secrets.contains_key(key),
            "removed AWG3 protocol must not mint `{key}`"
        );
    }
}

#[tokio::test]
async fn redeploy_firewall_failure_records_failed_audit_and_keeps_server_pending() {
    #[derive(Debug)]
    struct FirewallFailure;

    #[async_trait::async_trait]
    impl vpnctl_core::Kernel for FirewallFailure {
        fn id(&self) -> KernelId {
            KernelId("firewall-test".into())
        }
        fn supported_protocols(&self) -> Vec<ProtocolId> {
            vec![ProtocolId("vless+reality".into())]
        }
        async fn ensure_installed(
            &self,
            _: &dyn vpnctl_core::SshTransport,
        ) -> vpnctl_core::Result<()> {
            Ok(())
        }
        fn render_config(
            &self,
            _: &RenderCtx<'_>,
            _: &[vpnctl_core::User],
            _: &[&dyn vpnctl_core::Protocol],
        ) -> vpnctl_core::Result<Vec<u8>> {
            Ok(b"{}".to_vec())
        }
        async fn apply_config(
            &self,
            _: &dyn vpnctl_core::SshTransport,
            _: &[u8],
        ) -> vpnctl_core::Result<()> {
            Ok(())
        }
        async fn open_firewall(
            &self,
            _: &dyn vpnctl_core::SshTransport,
            _: &RenderCtx<'_>,
            _: &[&dyn vpnctl_core::Protocol],
        ) -> vpnctl_core::Result<()> {
            Err(vpnctl_core::CoreError::Transport("ufw allow failed".into()))
        }
        async fn restart(&self, _: &dyn vpnctl_core::SshTransport) -> vpnctl_core::Result<()> {
            panic!("redeploy uses apply_config")
        }
        async fn status(
            &self,
            _: &dyn vpnctl_core::SshTransport,
        ) -> vpnctl_core::Result<vpnctl_core::KernelStatus> {
            panic!("redeploy must not need status")
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut registry = vpnctl_core::Registry::new();
    registry.register_kernel(Box::new(FirewallFailure)).unwrap();
    registry
        .register_protocol(Box::new(vpnctl_protocols::VlessReality::new()))
        .unwrap();
    let mut server = redeploy_test_server(
        "redeploy-firewall-failure",
        vec![ProtocolId("vless+reality".into())],
    );
    server.kernels = vec![KernelId("firewall-test".into())];
    inv.add_server(&server).await.unwrap();
    inv.set_reserved_ports(&server.id, &[12345]).await.unwrap();
    assert!(inv.server_pending_deploy(&server.id).await.unwrap());
    let key = dir.path().join("unused-deploy-key");
    std::fs::write(&key, "fixture key for the injected SSH transport").unwrap();

    let events =
        collect_redeploy_bounded(server.clone(), inv.clone(), Arc::new(registry), key).await;
    assert!(terminal_error(&events).contains("firewall-test: open_firewall failed: "));
    assert!(terminal_error(&events).contains("ufw allow failed"));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, BootstrapEvent::Ok { .. }))
    );
    let audits = inv.audit_for_server(&server.id.0, 10).await.unwrap();
    let deploy = audits
        .iter()
        .find(|entry| entry.action.starts_with("server.deploy"))
        .unwrap();
    assert_eq!(deploy.action, "server.deploy.failed");
    let payload = deploy.payload.as_ref().unwrap();
    assert!(
        payload["ssh_errors"][0]
            .as_str()
            .unwrap()
            .contains("open_firewall failed")
    );
    assert_eq!(payload["configs_applied"], 1);
    assert!(inv.server_pending_deploy(&server.id).await.unwrap());
}
