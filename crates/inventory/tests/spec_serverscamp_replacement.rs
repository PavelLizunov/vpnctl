#![allow(clippy::unwrap_used)]

use std::net::Ipv4Addr;

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{ServersCampCutover, ServersCampJob, SqliteInventory};

const CANDIDATE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 23);
const OLD_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NEW_PIN: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const CLIENT_UUID: &str = "12345678-1234-4234-8234-123456789abc";
const SERVERSCAMP_VPS_ID: &str = "a1234567-1234-4234-8234-123456789abc";
const CLOUDING_VPS_ID: &str = "srv_Clouding-42";

fn server(id: &str, address: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: address.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: Some(OLD_PIN.into()),
        hoster: "serverscamp".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn fixture(hoster: &str) -> (TempDir, SqliteInventory, Server, User) {
    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let original = Server {
        hoster: hoster.into(),
        ..server("edge", "192.0.2.10")
    };
    let user = User {
        id: UserId("fixture-user".into()),
        uuid: "23456789-1234-4234-8234-123456789abc".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: Some("fixture-subscription-token".into()),
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_server(&original).await.unwrap();
    inv.add_user(&user).await.unwrap();
    inv.grant(&user.id, &original.id).await.unwrap();
    inv.set_grant_client_uuid(&user.id, &original.id, CLIENT_UUID)
        .await
        .unwrap();
    (dir, inv, original, user)
}

fn job(server: &Server, step: &str, active: bool, held: bool) -> ServersCampJob {
    ServersCampJob {
        server_id: server.id.clone(),
        data: format!(r#"{{"step":"{step}"}}"#),
        active,
        held,
    }
}

fn endpoint<'a>(original: &'a Server, revision: &'a str) -> ServersCampCutover<'a> {
    ServersCampCutover {
        original,
        candidate_ipv4: CANDIDATE,
        fingerprint: NEW_PIN,
        deploy_revision: revision,
        provider_vps_id: SERVERSCAMP_VPS_ID,
    }
}

fn assert_job(actual: Option<ServersCampJob>, expected: &ServersCampJob) {
    let actual = actual.unwrap();
    assert_eq!(actual.server_id, expected.server_id);
    assert_eq!(actual.data, expected.data);
    assert_eq!(actual.active, expected.active);
    assert_eq!(actual.held, expected.held);
}

async fn assert_delivery(
    inv: &SqliteInventory,
    user: &User,
    id: &ServerId,
    expected: Option<&str>,
) {
    for servers in [
        inv.subscription_servers_for_user(&user.id).await.unwrap(),
        inv.subscription_servers_for_client(&user.id, None)
            .await
            .unwrap(),
    ] {
        let endpoints: Vec<_> = servers
            .iter()
            .map(|s| (&s.id, s.address.as_str()))
            .collect();
        assert_eq!(
            endpoints,
            expected
                .map(|address| (id, address))
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
}

async fn assert_identity(inv: &SqliteInventory, user: &User, server: &Server) {
    let grants = inv.servers_for_user(&user.id).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].id, server.id);
    assert_eq!(
        inv.client_uuid_for(&user.id, &server.id)
            .await
            .unwrap()
            .as_deref(),
        Some(CLIENT_UUID)
    );
    assert_eq!(
        inv.get_user(&user.id).await.unwrap().unwrap().sub_token,
        user.sub_token
    );
}

#[tokio::test]
async fn only_one_server_can_own_the_active_job_and_stale_writers_cannot_release_it() {
    let (_dir, inv, original, _) = fixture("serverscamp").await;
    let other = server("other", "192.0.2.11");
    inv.add_server(&other).await.unwrap();
    let first = job(&original, "held", true, true);
    let second = job(&other, "queued", true, false);
    assert!(inv.save_serverscamp_job(&first, None).await.unwrap());
    assert!(!matches!(
        inv.save_serverscamp_job(&second, None).await,
        Ok(true)
    ));
    assert!(inv.serverscamp_job(&other.id).await.unwrap().is_none());
    let done = job(&original, "done", false, false);
    assert!(!inv.save_serverscamp_job(&done, Some("{}")).await.unwrap());
    assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &first);
    assert_job(inv.active_serverscamp_job().await.unwrap(), &first);
    assert!(
        inv.save_serverscamp_job(&done, Some(&first.data))
            .await
            .unwrap()
    );
    assert!(inv.active_serverscamp_job().await.unwrap().is_none());
    assert!(inv.save_serverscamp_job(&second, None).await.unwrap());
    assert_job(inv.active_serverscamp_job().await.unwrap(), &second);
}

#[tokio::test]
async fn hold_then_cutover_restores_delivery_at_new_address_with_existing_identity() {
    let (_dir, inv, original, user) = fixture("SeRvErScAmP").await;
    assert_delivery(&inv, &user, &original.id, Some(&original.address)).await;
    let held = job(&original, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    assert!(inv.is_server_auto_suppressed(&original.id).await.unwrap());
    assert_delivery(&inv, &user, &original.id, None).await;
    assert_identity(&inv, &user, &original).await;

    let done = job(&original, "done", false, false);
    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    assert!(
        inv.commit_serverscamp_cutover(&done, &held.data, endpoint(&original, &revision))
            .await
            .unwrap()
    );
    assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &done);
    let updated = inv.get_server(&original.id).await.unwrap().unwrap();
    assert_eq!(updated.id, original.id);
    assert_eq!(updated.address, CANDIDATE.to_string());
    assert_eq!(updated.trusted_host_fingerprint.as_deref(), Some(NEW_PIN));
    assert!(!inv.is_server_auto_suppressed(&original.id).await.unwrap());
    assert_delivery(&inv, &user, &original.id, Some(&updated.address)).await;
    assert_identity(&inv, &user, &original).await;
}

#[tokio::test]
async fn provider_vps_binding_tracks_successful_cutover_and_survives_job_replacement() {
    let (_dir, inv, original, _) = fixture("serverscamp").await;
    let missing = ServerId("missing".into());
    assert_eq!(
        inv.serverscamp_provider_vps_id(&missing).await.unwrap(),
        None
    );

    let held = job(&original, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id).await.unwrap(),
        None
    );

    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    let done = job(&original, "done", false, false);
    let stale = inv
        .commit_serverscamp_cutover(&done, "{}", endpoint(&original, &revision))
        .await;
    assert!(!matches!(stale, Ok(true)));
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id).await.unwrap(),
        None
    );

    let provider_vps_id = "b9876543-9876-4321-8765-abcdef123456";
    let cutover = ServersCampCutover {
        provider_vps_id,
        ..endpoint(&original, &revision)
    };
    assert!(
        inv.commit_serverscamp_cutover(&done, &held.data, cutover)
            .await
            .unwrap()
    );
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id)
            .await
            .unwrap()
            .as_deref(),
        Some(provider_vps_id)
    );

    let next = job(&original, "queued", true, false);
    assert!(
        inv.save_serverscamp_job(&next, Some(&done.data))
            .await
            .unwrap()
    );
    assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &next);
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id)
            .await
            .unwrap()
            .as_deref(),
        Some(provider_vps_id)
    );
}

#[tokio::test]
async fn cutover_binds_opaque_ids_for_both_clouding_hoster_names() {
    for hoster in ["ClOuDiNg", "Clouding.IO"] {
        let (_dir, inv, original, _) = fixture(hoster).await;
        let held = job(&original, "held", true, true);
        assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
        let done = job(&original, "done", false, false);
        let revision = inv.deploy_input_revision(&original.id).await.unwrap();
        let cutover = ServersCampCutover {
            provider_vps_id: CLOUDING_VPS_ID,
            ..endpoint(&original, &revision)
        };

        assert!(
            inv.commit_serverscamp_cutover(&done, &held.data, cutover)
                .await
                .unwrap(),
            "cutover failed for {hoster}"
        );
        assert_eq!(
            inv.serverscamp_provider_vps_id(&original.id)
                .await
                .unwrap()
                .as_deref(),
            Some(CLOUDING_VPS_ID)
        );
    }
}

#[tokio::test]
async fn cutover_rejects_invalid_provider_identities_without_mutation() {
    let oversized = "a".repeat(129);
    for (hoster, provider_vps_id) in [
        ("Clouding", ""),
        ("Clouding.io", "srv%2Fid"),
        ("Clouding", "srv_имя"),
        ("Clouding", oversized.as_str()),
        ("ServersCamp", CLOUDING_VPS_ID),
        ("unknown", SERVERSCAMP_VPS_ID),
    ] {
        let (_dir, inv, original, _) = fixture(hoster).await;
        let held = job(&original, "held", true, true);
        assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
        let done = job(&original, "done", false, false);
        let revision = inv.deploy_input_revision(&original.id).await.unwrap();
        let audit_count = inv.recent_audit(100).await.unwrap().len();
        let cutover = ServersCampCutover {
            provider_vps_id,
            ..endpoint(&original, &revision)
        };

        assert!(
            !inv.commit_serverscamp_cutover(&done, &held.data, cutover)
                .await
                .unwrap(),
            "accepted {provider_vps_id:?} for {hoster}"
        );
        let current = inv.get_server(&original.id).await.unwrap().unwrap();
        assert_eq!(current.address, original.address);
        assert_eq!(
            current.trusted_host_fingerprint,
            original.trusted_host_fingerprint
        );
        assert_job(inv.active_serverscamp_job().await.unwrap(), &held);
        assert!(
            inv.serverscamp_provider_vps_id(&original.id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);
    }
}

#[tokio::test]
async fn cutover_rolls_back_for_stale_revision_duplicate_address_or_stale_job() {
    for cause in ["revision", "address", "job"] {
        let (_dir, inv, original, user) = fixture("serverscamp").await;
        let held = job(&original, "held", true, true);
        assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
        if cause == "address" {
            inv.add_server(&server("other", &CANDIDATE.to_string()))
                .await
                .unwrap();
        }
        let revision = inv.deploy_input_revision(&original.id).await.unwrap();
        if cause == "revision" {
            inv.set_grant_client_uuid(
                &user.id,
                &original.id,
                "22345678-1234-4234-8234-123456789abc",
            )
            .await
            .unwrap();
            assert_ne!(
                inv.deploy_input_revision(&original.id).await.unwrap(),
                revision
            );
        }
        let prior = if cause == "job" { "{}" } else { &held.data };
        let done = job(&original, "done", false, false);
        let result = inv
            .commit_serverscamp_cutover(&done, prior, endpoint(&original, &revision))
            .await;
        assert!(
            !matches!(result, Ok(true)),
            "unexpected cutover for {cause}"
        );
        let current = inv.get_server(&original.id).await.unwrap().unwrap();
        assert_eq!(current.address, original.address);
        assert_eq!(
            current.trusted_host_fingerprint,
            original.trusted_host_fingerprint
        );
        assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &held);
        assert_job(inv.active_serverscamp_job().await.unwrap(), &held);
        assert!(inv.is_server_auto_suppressed(&original.id).await.unwrap());
        assert_delivery(&inv, &user, &original.id, None).await;
    }
}
