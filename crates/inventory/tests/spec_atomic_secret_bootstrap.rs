#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use tempfile::TempDir;
use vpnctl_core::{
    KernelId, Protocol, ProtocolId, Registry, RenderCtx, Server, ServerId, ServerSecretSpec, User,
};
use vpnctl_inventory::{SqliteInventory, bootstrap_server_secrets};

const PRIVATE: &str = "fixture.private_key";
const PUBLIC: &str = "fixture.public_key";
const SEED: &str = "fixture.profile_seed";

#[derive(Debug, Default)]
struct SnapshotRendezvous {
    arrivals: Mutex<usize>,
    ready: Condvar,
}

impl SnapshotRendezvous {
    fn wait(&self) {
        let mut arrivals = self.arrivals.lock().expect("snapshot rendezvous lock");
        *arrivals += 1;
        self.ready.notify_all();
        let (arrivals, _) = self
            .ready
            .wait_timeout_while(arrivals, Duration::from_secs(5), |count| *count < 2)
            .expect("snapshot rendezvous wait");
        assert_eq!(
            *arrivals, 2,
            "concurrent bootstrap peer did not reach its snapshot within 5 seconds"
        );
    }
}

#[derive(Debug)]
struct DeclaredSecrets {
    specs: Vec<ServerSecretSpec>,
    snapshot_barrier: Option<Arc<SnapshotRendezvous>>,
}

impl Protocol for DeclaredSecrets {
    fn id(&self) -> ProtocolId {
        ProtocolId("fixture-declared-secrets".into())
    }

    fn server_secret_specs(&self) -> Vec<ServerSecretSpec> {
        if let Some(barrier) = &self.snapshot_barrier {
            barrier.wait();
        }
        self.specs.clone()
    }

    fn server_inbound(&self, _: &RenderCtx<'_>, _: &[User]) -> vpnctl_core::Result<Value> {
        unreachable!("bootstrap does not render")
    }

    fn client_config(&self, _: &RenderCtx<'_>, _: &User) -> vpnctl_core::Result<Value> {
        unreachable!("bootstrap does not render")
    }

    fn share_link(&self, _: &RenderCtx<'_>, _: &User) -> vpnctl_core::Result<String> {
        unreachable!("bootstrap does not render")
    }
}

fn specs() -> Vec<ServerSecretSpec> {
    vec![
        ServerSecretSpec::WireguardKeypair {
            private_key: PRIVATE,
            public_key: PUBLIC,
        },
        ServerSecretSpec::Base64Key {
            key: SEED,
            key_bytes: 32,
        },
    ]
}

fn registry(
    specs: Vec<ServerSecretSpec>,
    snapshot_barrier: Option<Arc<SnapshotRendezvous>>,
) -> Registry {
    let mut registry = Registry::new();
    registry
        .register_protocol(Box::new(DeclaredSecrets {
            specs,
            snapshot_barrier,
        }))
        .unwrap();
    registry
}

async fn fixture() -> (TempDir, SqliteInventory, Server) {
    let dir = TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let server = Server {
        id: ServerId("fixture-server".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("fixture-declared-secrets".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    (dir, inv, server)
}

async fn audit_ids(inv: &SqliteInventory) -> Vec<i64> {
    inv.recent_audit(100)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect()
}

async fn assert_secret_audits(inv: &SqliteInventory, server: &Server, expected_keys: &[&str]) {
    let rows = inv.recent_audit(100).await.unwrap();
    let rows: Vec<_> = rows
        .iter()
        .filter(|row| row.action == "server.secret.set")
        .collect();
    assert_eq!(rows.len(), expected_keys.len());
    for key in expected_keys {
        let expected = Some(json!({ "key": key }));
        assert_eq!(rows.iter().filter(|row| row.payload == expected).count(), 1);
    }
    for row in rows {
        assert_eq!(row.actor, "system");
        assert_eq!(row.target.as_deref(), Some(server.id.0.as_str()));
    }
}

#[tokio::test]
async fn repeated_bootstrap_and_reopen_preserve_every_byte_and_emit_no_noop_audit() {
    let (dir, inv, server) = fixture().await;
    let registry = registry(specs(), None);
    let (first, minted) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    assert_eq!(minted, vec![PRIVATE, SEED]);
    assert_eq!(first.len(), 3);
    for key in [PRIVATE, PUBLIC, SEED] {
        assert_eq!(first[key].len(), 44);
        assert!(first[key].ends_with('='));
    }
    assert_secret_audits(&inv, &server, &[PRIVATE, PUBLIC, SEED]).await;
    let audit_before = audit_ids(&inv).await;
    let (second, minted) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    assert!(first == second, "repeat rotated a secret");
    assert!(minted.is_empty());
    assert_eq!(audit_ids(&inv).await, audit_before);
    inv.close().await;

    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let (reopened, minted) = bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    assert!(first == reopened, "reopen rotated a secret");
    assert!(minted.is_empty());
    assert_eq!(audit_ids(&inv).await, audit_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_empty_snapshots_across_pools_return_one_coherent_winner() {
    let (dir, inv, server) = fixture().await;
    let other = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let barrier = Arc::new(SnapshotRendezvous::default());
    let first_registry = registry(specs(), Some(Arc::clone(&barrier)));
    let second_registry = registry(specs(), Some(barrier));
    let first_inv = inv.clone();
    let first_server = server.clone();
    let mut first = tokio::spawn(async move {
        bootstrap_server_secrets(&first_inv, &first_server, &first_registry).await
    });
    let second_server = server.clone();
    let mut second = tokio::spawn(async move {
        bootstrap_server_secrets(&other, &second_server, &second_registry).await
    });
    let joined = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(&mut first, &mut second)
    })
    .await;
    let (first_result, second_result) = match joined {
        Ok(results) => results,
        Err(_) => {
            first.abort();
            second.abort();
            panic!("concurrent bootstrap tasks did not finish within 15 seconds");
        }
    };
    let (first, first_minted) = first_result.expect("first bootstrap task").unwrap();
    let (second, second_minted) = second_result.expect("second bootstrap task").unwrap();
    let persisted = inv.list_server_secrets(&server.id).await.unwrap();
    assert_eq!(persisted.len(), 3);
    assert!(vpnctl_crypto::wireguard_keypair_matches(
        &persisted[PRIVATE],
        &persisted[PUBLIC]
    ));
    assert!(
        first == second,
        "concurrent bootstraps returned different secrets"
    );
    assert!(
        first == persisted,
        "bootstrap did not return the stored winner"
    );
    for key in [PRIVATE, SEED] {
        assert_eq!(
            first_minted
                .iter()
                .chain(&second_minted)
                .filter(|k| **k == key)
                .count(),
            1,
            "only one caller may report minting {key}"
        );
    }
    assert_secret_audits(&inv, &server, &[PRIVATE, PUBLIC, SEED]).await;
}
