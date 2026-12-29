#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use super::fleet::deploy_all_terminal;
use super::*;
use vpnctl_core::{KernelId, ProtocolId, RenderCtx, Server, ServerId};

#[path = "../../tests/fixtures/tls.rs"]
mod tls;

#[test]
fn derive_server_id_keeps_ipv4_unchanged() {
    assert_eq!(derive_server_id("198.51.100.42"), "198.51.100.42");
}

#[test]
fn derive_server_id_replaces_ipv6_colons() {
    assert_eq!(derive_server_id("2001:db8::1"), "2001-db8--1");
}

#[test]
fn derive_server_id_filters_non_alphabet_chars() {
    assert_eq!(derive_server_id("foo bar; rm -rf"), "foobarrm-rf");
}

#[test]
fn bootstrap_plan_constructible_outside_handler() {
    let plan = BootstrapPlan {
        server_id: "vps-test".into(),
        address: "203.0.113.7".into(),
        ssh_user: "debian".into(),
        ssh_port: 22,
        root_password: "redacted".into(),
        deploy_key_path: PathBuf::from("/tmp/k"),
        known_hosts_path: PathBuf::from("/tmp/kh"),
    };
    assert_eq!(plan.server_id, "vps-test");
    assert_eq!(plan.ssh_port, 22);
}

#[test]
fn redact_password_table() {
    let cases = [
        (
            "permission denied: password 'hunter2' rejected",
            "hunter2",
            "permission denied: password '<redacted>' rejected",
        ),
        (
            "ssh: connect to host 198.51.100.1: connection refused",
            "secret",
            "ssh: connect to host 198.51.100.1: connection refused",
        ),
        ("  hello world  ", "", "hello world"),
    ];
    for (stderr, password, expected) in cases {
        assert_eq!(
            redact_password(stderr, password),
            expected,
            "redact_password({stderr:?}, {password:?})"
        );
    }
}

#[test]
fn find_available_server_id_returns_base_when_free() {
    let existing = std::collections::HashSet::new();
    assert_eq!(
        find_available_server_id(&existing, "198.51.100.1").unwrap(),
        "198.51.100.1"
    );
}

#[test]
fn find_available_server_id_suffixes_2_on_first_collision() {
    let mut existing = std::collections::HashSet::new();
    existing.insert("198.51.100.1".into());
    assert_eq!(
        find_available_server_id(&existing, "198.51.100.1").unwrap(),
        "198.51.100.1-2"
    );
}

#[test]
fn find_available_server_id_walks_through_taken_suffixes() {
    let mut existing = std::collections::HashSet::new();
    existing.insert("a".into());
    existing.insert("a-2".into());
    existing.insert("a-3".into());
    existing.insert("a-4".into());
    assert_eq!(find_available_server_id(&existing, "a").unwrap(), "a-5");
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
async fn bootstrap_mints_reality_identity_for_an_xray_only_xhttp_server() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = vpnctl_inventory::SqliteInventory::open(&db).await.unwrap();
    let registry = crate::app::build_registry().unwrap();
    let server = Server {
        id: ServerId("xray-only".into()),
        address: "203.0.113.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("xray".into())],
        enabled_protocols: vec![vpnctl_core::ProtocolId("vless+xhttp".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();

    let (secrets, _minted) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    let ctx = RenderCtx::new(&server, &secrets);
    let proto = registry
        .protocol(&vpnctl_core::ProtocolId("vless+xhttp".into()))
        .unwrap();
    assert!(
        proto.server_inbound(&ctx, &[]).is_ok(),
        "xray-only vless+xhttp must render after bootstrap: {secrets:?}"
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
fn find_available_server_id_errors_when_1000_taken() {
    let mut existing = std::collections::HashSet::new();
    existing.insert("a".into());
    for n in 2u32..=1000u32 {
        existing.insert(format!("a-{n}"));
    }
    assert!(find_available_server_id(&existing, "a").is_err());
}

#[test]
fn bootstrap_event_serialises_with_kind_tag() {
    let step = BootstrapEvent::Step {
        phase: "probe",
        message: "ssh root@…".into(),
    };
    let json = serde_json::to_string(&step).unwrap();
    assert!(json.contains("\"kind\":\"step\""), "got: {json}");
    assert!(json.contains("\"phase\":\"probe\""), "got: {json}");

    let ok = BootstrapEvent::Ok {
        server_id: "vps-1".into(),
        redirect: "/admin/servers/vps-1".into(),
    };
    let json_ok = serde_json::to_string(&ok).unwrap();
    assert!(json_ok.contains("\"kind\":\"ok\""), "got: {json_ok}");
    assert!(json_ok.contains("\"redirect\""), "got: {json_ok}");

    let err = BootstrapEvent::Error {
        phase: "probe",
        message: "permission denied".into(),
    };
    let json_err = serde_json::to_string(&err).unwrap();
    assert!(json_err.contains("\"kind\":\"error\""), "got: {json_err}");
}

#[test]
fn deploy_audit_action_reserves_baseline_for_applied_success() {
    assert_eq!(
        deploy_audit_action(&[], 1, None, false, false),
        "server.deploy"
    );
    assert_eq!(
        deploy_audit_action(&[], 0, Some("deploy key absent"), false, false),
        "server.deploy.skipped"
    );
    assert_eq!(
        deploy_audit_action(&[], 0, None, false, false),
        "server.deploy.skipped"
    );
    assert_eq!(
        deploy_audit_action(&["sing-box failed".into()], 1, None, false, false),
        "server.deploy.failed"
    );
    assert_eq!(
        deploy_audit_action(&[], 1, None, true, false),
        "server.deploy.stale"
    );
}

#[tokio::test]
async fn shutdown_only_deploy_clears_pending_only_after_successful_reconciliation() {
    for failed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let server = redeploy_test_server("shutdown-only", vec![]);
        inv.add_server(&server).await.unwrap();
        inv.set_reserved_ports(&server.id, &[12345]).await.unwrap();
        let revision = inv.deploy_input_revision(&server.id).await.unwrap();
        assert!(inv.server_pending_deploy(&server.id).await.unwrap());
        let errors = if failed {
            vec!["kernel shutdown failed".into()]
        } else {
            vec![]
        };
        let action = super::audit::write_deploy_audit(
            &inv,
            &server,
            &[],
            &[],
            &errors,
            0,
            0,
            None,
            false,
            &revision,
            None,
        )
        .await;
        assert_eq!(
            action,
            if failed {
                "server.deploy.failed"
            } else {
                "server.deploy"
            }
        );
        assert_eq!(inv.server_pending_deploy(&server.id).await.unwrap(), failed);
        let audits = inv.audit_for_server(&server.id.0, 10).await.unwrap();
        let deploy = audits.iter().find(|entry| entry.action == action).unwrap();
        assert_eq!(deploy.payload.as_ref().unwrap()["configs_applied"], 0);
    }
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

#[test]
fn concurrent_status_reads_do_not_simulate_a_deployment() {
    let id = format!("gate-readers-{}", std::process::id());
    let ready = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                ready.wait();
                for _ in 0..128 {
                    assert!(!DeployGuard::is_active(&id));
                }
            });
        }
    });

    let external = vpnctl_inventory::NodeOperationLock::try_acquire(&id)
        .unwrap()
        .expect("readers must release the process lock");
    assert!(DeployGuard::is_active(&id));
    assert!(DeployGuard::try_acquire(&id).is_none());
    drop(external);
    assert!(!DeployGuard::is_active(&id));
}

#[test]
fn deploy_guard_allows_distinct_servers_concurrently() {
    let a = DeployGuard::try_acquire("gate-distinct-a");
    let b = DeployGuard::try_acquire("gate-distinct-b");
    assert!(
        a.is_some() && b.is_some(),
        "per-server lock must let unrelated nodes deploy in parallel"
    );
}

#[tokio::test]
async fn waiting_redeploy_reports_already_running_after_wait_limit() {
    use tokio_stream::StreamExt;
    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(crate::app::build_registry().unwrap());
    let server = Server {
        id: ServerId("gate-wait-redeploy".into()),
        address: "203.0.113.8".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    let _held = DeployGuard::try_acquire("gate-wait-redeploy").expect("hold permit");
    let events: Vec<BootstrapEvent> = redeploy::run_redeploy_after_wait(
        server,
        inv,
        registry,
        PathBuf::from("/nonexistent/key"),
        std::time::Duration::from_millis(50),
    )
    .collect()
    .await;
    assert!(
        matches!(&events[0], BootstrapEvent::Step { message, .. } if message.contains("waiting for it to finish")),
        "first event must announce the wait: {events:?}"
    );
    assert!(
        matches!(events.last(), Some(BootstrapEvent::Error { message, .. }) if message.contains("already running")),
        "a deploy still running after the wait limit must be reported: {events:?}"
    );
}

#[tokio::test]
async fn run_redeploy_reports_already_running_when_locked() {
    use tokio_stream::StreamExt;
    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(crate::app::build_registry().unwrap());
    let server = Server {
        id: ServerId("gate-run-redeploy".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    inv.add_server_protocol(&server.id, &ProtocolId("amneziawg2".into()))
        .await
        .unwrap();
    let _held = DeployGuard::try_acquire("gate-run-redeploy").expect("hold permit");
    let mut stream = Box::pin(run_redeploy(
        server.clone(),
        inv.clone(),
        registry,
        PathBuf::from("/nonexistent/key"),
    ));
    match stream.next().await {
        Some(BootstrapEvent::Error { message, .. }) => assert!(
            message.contains("already running"),
            "expected already-running error, got: {message}"
        ),
        other => panic!("expected one Error event, got {other:?}"),
    }
    assert!(
        stream.next().await.is_none(),
        "stream must close after the single already-running error"
    );
    assert!(
        inv.list_server_secrets(&server.id)
            .await
            .unwrap()
            .is_empty(),
        "guard rejection must happen before stored-server refresh/bootstrap"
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
async fn empty_sing_box_redeploy_reports_unreadable_live_inbounds() {
    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let server = redeploy_test_server("redeploy-empty-native", vec![]);
    inv.add_server(&server).await.unwrap();
    let key_path = dir.path().join("test-deploy-key");
    std::fs::write(&key_path, b"mock transport fixture").unwrap();

    let events = collect_redeploy_bounded(
        server.clone(),
        inv.clone(),
        Arc::new(crate::app::build_registry().unwrap()),
        key_path,
    )
    .await;
    assert!(terminal_error(&events).contains("could not inspect the live sing-box inbounds"));
    let audits = inv.audit_for_server(&server.id.0, 10).await.unwrap();
    assert!(
        audits
            .iter()
            .any(|entry| entry.action == "server.deploy.failed")
    );
    assert!(!audits.iter().any(|entry| entry.action == "server.deploy"));
}

#[tokio::test]
async fn run_redeploy_refreshes_enabled_awg_protocols_before_secret_bootstrap() {
    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(crate::app::build_registry().unwrap());
    let old = redeploy_test_server("redeploy-refresh-awg-enable", vec![]);
    inv.add_server(&old).await.unwrap();

    for protocol in ["amneziawg2", "amneziawg3"] {
        inv.add_server_protocol(&old.id, &ProtocolId(protocol.into()))
            .await
            .unwrap();
    }
    assert!(
        inv.list_server_secrets(&old.id).await.unwrap().is_empty(),
        "precondition: AWG secrets must be minted by run_redeploy"
    );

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
    for protocol in ["amneziawg2", "amneziawg3"] {
        for key in declared_secret_keys(&registry, protocol) {
            assert!(
                secrets.contains_key(key),
                "fresh stored {protocol} requires newly minted `{key}`; got {:?}",
                secrets.keys().collect::<Vec<_>>()
            );
        }
    }
    let repeated = collect_redeploy_bounded(
        old.clone(),
        inv.clone(),
        registry,
        dir.path().join("missing-deploy-key"),
    )
    .await;
    assert!(terminal_error(&repeated).contains(DEPLOY_KEY_ABSENT_MSG));
    assert_eq!(
        secrets,
        inv.list_server_secrets(&old.id).await.unwrap(),
        "retry must not rotate either AWG identity or profile"
    );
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
async fn run_redeploy_fails_for_removed_server_without_bootstrapping_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(crate::app::build_registry().unwrap());
    let old = redeploy_test_server(
        "redeploy-refresh-removed-server",
        vec![
            ProtocolId("amneziawg2".into()),
            ProtocolId("amneziawg3".into()),
        ],
    );
    inv.add_server(&old).await.unwrap();
    inv.remove_server(&old.id).await.unwrap();

    let events = collect_redeploy_bounded(
        old.clone(),
        inv.clone(),
        registry,
        dir.path().join("missing-deploy-key"),
    )
    .await;
    let message = terminal_error(&events);
    assert!(
        message.contains("removed")
            || message.contains("no longer exists")
            || message.contains("not found"),
        "removed server must fail as stale inventory, got: {message}"
    );
    assert!(
        !message.contains(DEPLOY_KEY_ABSENT_MSG),
        "server removal must be detected before the missing-key gate"
    );
    assert!(
        inv.list_server_secrets(&old.id).await.unwrap().is_empty(),
        "removed server must not receive bootstrapped secrets"
    );
}

#[tokio::test]
async fn deployment_validation_failure_is_available_after_reopening_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inv.db");
    let inv = vpnctl_inventory::SqliteInventory::open(&path)
        .await
        .unwrap();
    let server = redeploy_test_server(
        "invalid-config",
        vec![ProtocolId("unknown-protocol".into())],
    );
    inv.add_server(&server).await.unwrap();
    let events = collect_redeploy_bounded(
        server.clone(),
        inv,
        Arc::new(crate::app::build_registry().unwrap()),
        dir.path().join("unused"),
    )
    .await;
    assert!(terminal_error(&events).contains("config invalid"));
    let reopened = vpnctl_inventory::SqliteInventory::open(&path)
        .await
        .unwrap();
    let entry = reopened
        .latest_audit_for_target_action(&server.id.0, "server.deploy.failed")
        .await
        .unwrap()
        .unwrap();
    let payload = entry.payload.unwrap();
    assert_eq!(payload["phase"], "validate");
    assert_eq!(payload["error"], terminal_error(&events));
}

#[test]
fn verify_key_fail_copy_has_no_cat_on_node() {
    let hint = VERIFY_KEY_FAIL_HINT;
    assert!(
        !hint.contains("cat "),
        "verify-key hint must not tell the operator to cat on the node: {hint}"
    );
    assert!(
        !hint.contains("on the node"),
        "verify-key hint must not reference running things on the node: {hint}"
    );
    assert!(
        hint.contains("server page") || hint.contains("wizard"),
        "verify-key hint must point at the wizard / server page: {hint}"
    );
}

#[tokio::test]
async fn fleet_never_counts_an_interrupted_server_as_success() {
    for operation in [fleet::Operation::Deploy, fleet::Operation::UpdateKernels] {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let steps = tokio_stream::iter([BootstrapEvent::Step {
            phase: "status",
            message: "starting".into(),
        }]);
        assert!(
            !fleet::forward(&tx, "edge", operation, steps).await,
            "missing terminal event counted as success"
        );
        drop(tx);
        assert!(
            matches!(rx.recv().await, Some(BootstrapEvent::Step { message, .. }) if message == "edge: starting")
        );
        assert!(
            matches!(rx.recv().await, Some(BootstrapEvent::Step { message, .. }) if message.starts_with("✗ edge:"))
        );
        assert!(rx.recv().await.is_none());
    }
}

#[test]
fn deploy_all_terminal_ok_when_no_failures() {
    let ev = deploy_all_terminal(&[], "done — deployed all 3 server(s).".into());
    match ev {
        BootstrapEvent::Ok {
            server_id,
            redirect,
        } => {
            assert_eq!(server_id, "all");
            assert_eq!(redirect, "/admin/servers");
        }
        other => panic!("expected Ok terminal, got {other:?}"),
    }
}

#[test]
fn deploy_all_terminal_error_on_partial_failure() {
    let failed = vec!["nl".to_string()];
    let ev = deploy_all_terminal(&failed, "done — 2/3 deployed; failed: nl".into());
    match ev {
        BootstrapEvent::Error { phase, message } => {
            assert_eq!(phase, "done");
            assert!(message.contains("failed: nl"), "message: {message}");
        }
        other => panic!("expected Error terminal, got {other:?}"),
    }
}

#[tokio::test]
async fn run_bootstrap_fails_with_exact_dotted_pubkey_path_when_missing() {
    use tokio_stream::StreamExt;

    let dir = tempfile::tempdir().unwrap();
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let registry = Arc::new(crate::app::build_registry().unwrap());
    let dotted_key = dir.path().join("deploy.id.key");
    let plan = BootstrapPlan {
        server_id: "test-node".into(),
        address: "203.0.113.7".into(),
        ssh_user: "debian".into(),
        ssh_port: 22,
        root_password: "dummy".into(),
        deploy_key_path: dotted_key.clone(),
        known_hosts_path: dir.path().join("known_hosts"),
    };
    let mut stream = Box::pin(run_bootstrap(plan, inv, registry));

    let step = stream.next().await.expect("expected step event");
    match step {
        BootstrapEvent::Step { phase, message } => {
            assert_eq!(phase, "setup");
            assert!(message.contains("loading vpnctld deploy pubkey"));
        }
        other => panic!("expected setup Step event, got {other:?}"),
    }

    let err = stream.next().await.expect("expected error event");
    let expected_pub_path = dir.path().join("deploy.id.key.pub");
    match err {
        BootstrapEvent::Error { phase, message } => {
            assert_eq!(phase, "setup");
            let expected_prefix = format!("can't read {}:", expected_pub_path.display());
            assert!(
                message.starts_with(&expected_prefix),
                "expected message starting with '{expected_prefix}', got: '{message}'"
            );
            assert!(
                message.contains("Re-check daemon's deploy key (see /admin/settings)."),
                "expected remediation hint in '{message}'"
            );
            assert!(
                !message.contains("deploy.id.pub"),
                "dotted path must not be truncated to deploy.id.pub: '{message}'"
            );
        }
        other => panic!("expected setup Error event, got {other:?}"),
    }
}

#[test]
fn new_servers_enable_only_vless_reality_by_default() {
    let registry = crate::app::build_registry().unwrap();
    let supported = registry
        .kernel(&KernelId("sing-box".into()))
        .unwrap()
        .supported_protocols();
    assert!(supported.iter().any(|p| p.0 == "hysteria2"));
    assert!(supported.iter().any(|p| p.0 == "amneziawg3"));
    assert!(supported.iter().any(|p| p.0 == "trusttunnel"));
    assert!(supported.iter().any(|p| p.0 == "mieru"));
    for ssh_port in [22, 2222, 8388, 8643, 8843, 8443, 8444, 51821, 51822] {
        assert_eq!(
            super::default_server_protocols(ssh_port, supported.clone(), &registry),
            vec![ProtocolId("vless+reality".into())],
            "SSH port {ssh_port}",
        );
    }
}

#[test]
fn new_server_defaults_do_not_replace_reality_when_ssh_uses_443() {
    let registry = crate::app::build_registry().unwrap();
    let supported = registry
        .kernel(&KernelId("sing-box".into()))
        .unwrap()
        .supported_protocols();
    assert!(super::default_server_protocols(443, supported, &registry).is_empty());
}

#[test]
fn new_server_defaults_do_not_enable_an_unsupported_protocol() {
    let registry = crate::app::build_registry().unwrap();
    for supported in [vec![], vec![ProtocolId("hysteria2".into())]] {
        assert!(super::default_server_protocols(22, supported, &registry).is_empty());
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

#[tokio::test]
async fn redeploy_persists_observed_certificate_only_on_change_and_propagates_errors() {
    #[derive(Debug)]
    struct PinnedKernel(Arc<std::sync::Mutex<Option<String>>>);

    #[async_trait::async_trait]
    impl vpnctl_core::Kernel for PinnedKernel {
        fn id(&self) -> KernelId {
            KernelId("tls-test".into())
        }
        fn supported_protocols(&self) -> Vec<ProtocolId> {
            vec![ProtocolId("trojan".into())]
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
        async fn deployed_server_secrets(
            &self,
            _: &dyn vpnctl_core::SshTransport,
            _: &RenderCtx<'_>,
        ) -> vpnctl_core::Result<Vec<(String, String)>> {
            match self.0.lock().unwrap().as_ref() {
                Some(pin) => Ok(vec![("tls.cert_sha256".into(), pin.clone())]),
                None => Err(vpnctl_core::CoreError::Transport(
                    "certificate read failed".into(),
                )),
            }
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
    let observed = Arc::new(std::sync::Mutex::new(Some("ab".repeat(32))));
    let mut registry = vpnctl_core::Registry::new();
    registry
        .register_kernel(Box::new(PinnedKernel(Arc::clone(&observed))))
        .unwrap();
    registry
        .register_protocol(Box::new(vpnctl_protocols::Trojan::new()))
        .unwrap();
    let registry = Arc::new(registry);
    let mut server = redeploy_test_server("redeploy-tls-pin", vec![ProtocolId("trojan".into())]);
    server.kernels = vec![KernelId("tls-test".into())];
    inv.add_server(&server).await.unwrap();
    inv.set_reserved_ports(&server.id, &[12345]).await.unwrap();
    let key = dir.path().join("unused-deploy-key");
    std::fs::write(&key, "fixture key for the injected SSH transport").unwrap();
    for (pin, expected_count) in [(Some("ab"), 1), (Some("ab"), 1), (Some("cd"), 2), (None, 2)] {
        *observed.lock().unwrap() = pin.map(|pin| pin.repeat(32));
        let events = collect_redeploy_bounded(
            server.clone(),
            inv.clone(),
            Arc::clone(&registry),
            key.clone(),
        )
        .await;
        if pin.is_some() {
            assert!(matches!(events.last(), Some(BootstrapEvent::Ok { .. })));
            assert!(!inv.server_pending_deploy(&server.id).await.unwrap());
        } else {
            assert!(terminal_error(&events).contains("certificate read failed"));
        }
        let audits = inv.audit_for_server(&server.id.0, 100).await.unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|a| a.action == "server.deployed_secrets.set")
                .count(),
            expected_count
        );
        let deploy = audits
            .iter()
            .find(|a| a.action.starts_with("server.deploy"))
            .unwrap();
        assert_eq!(
            deploy.action,
            if pin.is_some() {
                "server.deploy"
            } else {
                "server.deploy.failed"
            }
        );
    }
    assert_eq!(
        inv.get_server_secret(&server.id, "tls.cert_sha256")
            .await
            .unwrap(),
        Some("cd".repeat(32))
    );
}
