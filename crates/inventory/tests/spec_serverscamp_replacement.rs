#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr};

use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{
    MeteredBillingCadence, ServerMeteredBillingInput, ServerRole, ServersCampCutover,
    ServersCampJob, SqliteInventory,
};

const CANDIDATE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 23);
const OLD_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NEW_PIN: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
const CLIENT_UUID: &str = "12345678-1234-4234-8234-123456789abc";
const SERVERSCAMP_VPS_ID: &str = "a1234567-1234-4234-8234-123456789abc";
const CLOUDING_VPS_ID: &str = "srv_Clouding-42";
const SERVERSPACE_VPS_ID: &str = "VPS:Eu-West_42.v1";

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
        clear_jump_via: false,
        forwarding_verified: false,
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

async fn route_through_jump(inv: &SqliteInventory, target: &Server, jump: &Server) -> Server {
    inv.add_server(jump).await.unwrap();
    inv.set_server_routing_policy_as("admin", &target.id, ServerRole::VpnExit, Some(&jump.id))
        .await
        .unwrap();
    let saved = inv.get_server(&target.id).await.unwrap().unwrap();
    assert_eq!(saved.jump_via.as_ref(), Some(&jump.id));
    assert!(inv.resolve_jump_host(&saved).await.unwrap().is_some());
    saved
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
async fn serverspace_cutover_moves_the_direct_endpoint_and_keeps_identity_and_billing() {
    let (dir, inv, original, user) = fixture("SeRvErSpAcE.IO").await;
    let metered = inv
        .set_server_metered_billing(
            &original.id,
            &ServerMeteredBillingInput {
                currency: "USD".into(),
                monthly_estimate_micros: 5_765_431,
                hourly_rate_micros: None,
                cadence: MeteredBillingCadence::TenMinutes,
            },
        )
        .await
        .unwrap();
    assert_delivery(&inv, &user, &original.id, Some(&original.address)).await;

    let held = job(&original, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    let done = job(&original, "done", false, false);
    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    let cutover = || ServersCampCutover {
        provider_vps_id: SERVERSPACE_VPS_ID,
        ..endpoint(&original, &revision)
    };
    let audit_count = inv.recent_audit(100).await.unwrap().len();

    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new().filename(dir.path().join("inventory.db")),
    )
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER reject_cutover_audit BEFORE INSERT ON audit_log
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
    )
    .execute(&mut conn)
    .await
    .unwrap();

    let rejected = inv
        .commit_serverscamp_cutover(&done, &held.data, cutover())
        .await;
    assert!(!matches!(rejected, Ok(true)));
    let saved = inv.get_server(&original.id).await.unwrap().unwrap();
    assert_eq!(saved.address, original.address);
    assert_eq!(saved.trusted_host_fingerprint.as_deref(), Some(OLD_PIN));
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id).await.unwrap(),
        None
    );
    assert_job(inv.active_serverscamp_job().await.unwrap(), &held);
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);
    assert_delivery(&inv, &user, &original.id, None).await;

    sqlx::query("DROP TRIGGER reject_cutover_audit")
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(
        inv.commit_serverscamp_cutover(&done, &held.data, cutover())
            .await
            .unwrap()
    );

    let updated = inv.get_server(&original.id).await.unwrap().unwrap();
    assert_eq!(updated.id, original.id);
    assert_eq!(updated.hoster, original.hoster);
    assert_eq!(updated.address, CANDIDATE.to_string());
    assert_eq!(updated.trusted_host_fingerprint.as_deref(), Some(NEW_PIN));
    assert_eq!(updated.jump_via, None);
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id)
            .await
            .unwrap()
            .as_deref(),
        Some(SERVERSPACE_VPS_ID)
    );
    assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &done);
    assert!(inv.active_serverscamp_job().await.unwrap().is_none());
    assert!(inv.recent_audit(100).await.unwrap().len() > audit_count);
    assert_delivery(&inv, &user, &original.id, Some(&updated.address)).await;
    assert_identity(&inv, &user, &original).await;
    assert_eq!(
        inv.get_server_metered_billing(&original.id).await.unwrap(),
        Some(metered)
    );
}

#[tokio::test]
async fn clouding_jump_cutover_keeps_identity_and_billing_on_the_direct_candidate() {
    for hoster in ["ClOuDiNg", "Clouding.IO"] {
        let (_dir, inv, original, user) = fixture(hoster).await;
        let original = route_through_jump(&inv, &original, &server("jump", "192.0.2.11")).await;
        let protocol = &original.enabled_protocols[0];
        inv.set_server_protocol_hidden(&original.id, protocol, true)
            .await
            .unwrap();
        let metered = inv
            .set_server_metered_billing(
                &original.id,
                &ServerMeteredBillingInput {
                    currency: "EUR".into(),
                    monthly_estimate_micros: 8_123_457,
                    hourly_rate_micros: Some(11_200),
                    cadence: MeteredBillingCadence::Hourly,
                },
            )
            .await
            .unwrap();
        let held = job(&original, "held", true, true);
        assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
        let revision = inv.deploy_input_revision(&original.id).await.unwrap();
        let done = job(&original, "done", false, false);
        let cutover = ServersCampCutover {
            provider_vps_id: CLOUDING_VPS_ID,
            clear_jump_via: true,
            ..endpoint(&original, &revision)
        };

        assert!(
            inv.commit_serverscamp_cutover(&done, &held.data, cutover)
                .await
                .unwrap(),
            "jump cutover failed for {hoster}"
        );

        let updated = inv.get_server(&original.id).await.unwrap().unwrap();
        assert_eq!(updated.id, original.id);
        assert_eq!(updated.address, CANDIDATE.to_string());
        assert_eq!(updated.trusted_host_fingerprint.as_deref(), Some(NEW_PIN));
        assert_eq!(updated.jump_via, None);
        assert_eq!(updated.hoster, original.hoster);
        assert_eq!(updated.kernels, original.kernels);
        assert_eq!(updated.enabled_protocols, original.enabled_protocols);
        assert_eq!(
            inv.get_server_role(&original.id).await.unwrap(),
            ServerRole::VpnExit
        );
        assert_eq!(
            inv.resolved_ips_for_server(&original.id).await.unwrap(),
            vec![IpAddr::V4(CANDIDATE)]
        );
        assert!(
            inv.is_server_protocol_hidden(&original.id, protocol)
                .await
                .unwrap()
        );
        assert_eq!(
            inv.get_server_metered_billing(&original.id).await.unwrap(),
            Some(metered)
        );
        assert_eq!(
            inv.serverscamp_provider_vps_id(&original.id)
                .await
                .unwrap()
                .as_deref(),
            Some(CLOUDING_VPS_ID)
        );
        assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &done);
        assert!(inv.active_serverscamp_job().await.unwrap().is_none());
        assert_identity(&inv, &user, &original).await;
    }
}

#[tokio::test]
async fn cutover_requires_explicit_intent_and_an_eligible_route_to_clear_the_jump() {
    for (hoster, provider_vps_id, has_jump, clear_jump_via, applies) in [
        ("Clouding", CLOUDING_VPS_ID, true, false, true),
        ("Clouding.io", CLOUDING_VPS_ID, false, true, false),
        ("ServersCamp", SERVERSCAMP_VPS_ID, true, true, true),
        ("SeRvErSpAcE", SERVERSPACE_VPS_ID, true, false, false),
        ("SeRvErSpAcE", SERVERSPACE_VPS_ID, true, true, true),
        ("Serverspace.IO", SERVERSPACE_VPS_ID, true, true, true),
        ("Serverspace.IO", SERVERSPACE_VPS_ID, false, true, false),
    ] {
        let (_dir, inv, original, _) = fixture(hoster).await;
        let original = if has_jump {
            route_through_jump(&inv, &original, &server("jump", "192.0.2.11")).await
        } else {
            original
        };
        let held = job(&original, "held", true, true);
        assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
        let done = job(&original, "done", false, false);
        let revision = inv.deploy_input_revision(&original.id).await.unwrap();
        let audit_count = inv.recent_audit(100).await.unwrap().len();
        let cutover = ServersCampCutover {
            provider_vps_id,
            clear_jump_via,
            ..endpoint(&original, &revision)
        };

        assert_eq!(
            inv.commit_serverscamp_cutover(&done, &held.data, cutover)
                .await
                .unwrap(),
            applies,
            "{hoster}, has_jump={has_jump}, clear_jump_via={clear_jump_via}"
        );

        let saved = inv.get_server(&original.id).await.unwrap().unwrap();
        assert_eq!(
            saved.jump_via,
            if applies && clear_jump_via {
                None
            } else {
                original.jump_via.clone()
            }
        );
        let binding = inv.serverscamp_provider_vps_id(&original.id).await.unwrap();
        let saved_job = inv.serverscamp_job(&original.id).await.unwrap();
        if applies {
            assert_eq!(saved.address, CANDIDATE.to_string());
            assert_eq!(saved.trusted_host_fingerprint.as_deref(), Some(NEW_PIN));
            assert_eq!(binding.as_deref(), Some(provider_vps_id));
            assert_job(saved_job, &done);
        } else {
            assert_eq!(saved.address, original.address);
            assert_eq!(
                saved.trusted_host_fingerprint,
                original.trusted_host_fingerprint
            );
            assert_eq!(binding, None);
            assert_job(saved_job, &held);
            assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);
        }
    }
}

#[tokio::test]
async fn clouding_jump_cutover_rejects_stale_inputs_without_side_effects() {
    let (_dir, inv, original, user) = fixture("Clouding.io").await;
    let held = job(&original, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    let done = job(&original, "done", false, false);
    let bound_ip = Ipv4Addr::new(192, 0, 2, 20);
    let prior_cutover = ServersCampCutover {
        candidate_ipv4: bound_ip,
        provider_vps_id: CLOUDING_VPS_ID,
        ..endpoint(&original, &revision)
    };
    assert!(
        inv.commit_serverscamp_cutover(&done, &held.data, prior_cutover)
            .await
            .unwrap()
    );

    let direct = inv.get_server(&original.id).await.unwrap().unwrap();
    let previous = route_through_jump(&inv, &direct, &server("jump", "192.0.2.11")).await;
    assert!(
        inv.save_serverscamp_job(&held, Some(&done.data))
            .await
            .unwrap()
    );
    let current = route_through_jump(&inv, &previous, &server("new-jump", "192.0.2.12")).await;
    let stale_revision = inv.deploy_input_revision(&original.id).await.unwrap();
    inv.set_grant_client_uuid(
        &user.id,
        &original.id,
        "22345678-1234-4234-8234-123456789abc",
    )
    .await
    .unwrap();
    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    assert_ne!(revision, stale_revision);

    inv.upsert_dns_ptr(&current.address, Some("edge.example"))
        .await
        .unwrap();
    let dns_ips = [current.address.clone(), CANDIDATE.to_string()];
    let dns = inv.lookup_dns_ptr_bulk(&dns_ips).await.unwrap();
    let audit_count = inv.recent_audit(100).await.unwrap().len();
    let stale_address = Server {
        address: "192.0.2.19".into(),
        ..current.clone()
    };
    let stale_pin = Server {
        trusted_host_fingerprint: Some("SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA".into()),
        ..current.clone()
    };
    for (cause, snapshot, deploy_revision, prior) in [
        ("changed jump", &previous, &revision, &held.data),
        ("missing jump in snapshot", &direct, &revision, &held.data),
        ("stale revision", &current, &stale_revision, &held.data),
        ("stale address", &stale_address, &revision, &held.data),
        ("stale pin", &stale_pin, &revision, &held.data),
        ("stale job", &current, &revision, &done.data),
    ] {
        let cutover = ServersCampCutover {
            fingerprint: OLD_PIN,
            provider_vps_id: "srv_Clouding-43",
            clear_jump_via: true,
            ..endpoint(snapshot, deploy_revision)
        };
        let result = inv.commit_serverscamp_cutover(&done, prior, cutover).await;
        assert!(!matches!(result, Ok(true)), "cutover accepted {cause}");

        let saved = inv.get_server(&original.id).await.unwrap().unwrap();
        assert_eq!(saved.jump_via, current.jump_via);
        assert_eq!(saved.address, current.address);
        assert_eq!(
            saved.trusted_host_fingerprint,
            current.trusted_host_fingerprint
        );
        assert_eq!(
            inv.resolved_ips_for_server(&original.id).await.unwrap(),
            vec![IpAddr::V4(bound_ip)]
        );
        assert_eq!(inv.lookup_dns_ptr_bulk(&dns_ips).await.unwrap(), dns);
        assert_eq!(
            inv.serverscamp_provider_vps_id(&original.id)
                .await
                .unwrap()
                .as_deref(),
            Some(CLOUDING_VPS_ID)
        );
        assert_job(inv.serverscamp_job(&original.id).await.unwrap(), &held);
        assert_job(inv.active_serverscamp_job().await.unwrap(), &held);
        assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);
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
        ("SeRvErSpAcE", "node%2Fid"),
        ("SeRvErSpAcE", ".."),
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

#[tokio::test]
async fn replacing_an_ssh_gateway_requires_verified_forwarding_and_a_current_revision() {
    let (_temp, inv, original, user) = fixture("serverscamp").await;
    let dependent = server("ssh-dependent", "203.0.113.40");
    inv.add_server(&dependent).await.unwrap();
    inv.set_server_routing_policy_as(
        "admin",
        &dependent.id,
        ServerRole::VpnExit,
        Some(&original.id),
    )
    .await
    .unwrap();
    let held = job(&original, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    let done = job(&original, "done", false, false);
    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    let audit_count = inv.recent_audit(100).await.unwrap().len();

    assert!(
        !inv.commit_serverscamp_cutover(&done, &held.data, endpoint(&original, &revision))
            .await
            .unwrap()
    );
    let gateway = inv.get_server(&original.id).await.unwrap().unwrap();
    let routed = inv.get_server(&dependent.id).await.unwrap().unwrap();
    assert_eq!(gateway.address, original.address);
    assert_eq!(gateway.trusted_host_fingerprint.as_deref(), Some(OLD_PIN));
    assert_eq!(routed.address, dependent.address);
    assert_eq!(
        routed.trusted_host_fingerprint,
        dependent.trusted_host_fingerprint
    );
    assert_eq!(routed.jump_via.as_ref(), Some(&original.id));
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id)
            .await
            .unwrap()
            .as_deref(),
        None
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);

    inv.update_trusted_fingerprint(
        &dependent.id,
        "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA",
    )
    .await
    .unwrap();
    let current_revision = inv.deploy_input_revision(&original.id).await.unwrap();
    assert_ne!(current_revision, revision);
    let audit_count = inv.recent_audit(100).await.unwrap().len();
    let mut stale = endpoint(&original, &revision);
    stale.forwarding_verified = true;
    assert!(
        !inv.commit_serverscamp_cutover(&done, &held.data, stale)
            .await
            .unwrap()
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);

    let mut verified = endpoint(&original, &current_revision);
    verified.forwarding_verified = true;
    assert!(
        inv.commit_serverscamp_cutover(&done, &held.data, verified)
            .await
            .unwrap()
    );
    let replaced = inv.get_server(&original.id).await.unwrap().unwrap();
    let routed = inv.get_server(&dependent.id).await.unwrap().unwrap();
    assert_eq!(replaced.id, original.id);
    assert_eq!(replaced.address, CANDIDATE.to_string());
    assert_eq!(replaced.trusted_host_fingerprint.as_deref(), Some(NEW_PIN));
    assert_eq!(routed.address, dependent.address);
    assert_eq!(routed.jump_via.as_ref(), Some(&original.id));
    let resolved = inv.resolve_jump_host(&routed).await.unwrap().unwrap();
    assert_eq!(resolved.host, CANDIDATE.to_string());
    assert_eq!(resolved.jump_fingerprint, NEW_PIN);
    assert_eq!(
        inv.serverscamp_provider_vps_id(&original.id)
            .await
            .unwrap()
            .as_deref(),
        Some(SERVERSCAMP_VPS_ID)
    );
    assert_identity(&inv, &user, &original).await;
}

#[tokio::test]
async fn gateway_cutover_with_verified_forwarding_rejects_a_client_detour_dependency() {
    let (_temp, inv, original, _user) = fixture("serverscamp").await;
    let dependent = server("detour-dependent", "203.0.113.41");
    inv.add_server(&dependent).await.unwrap();
    inv.set_client_detour_via_as("admin", &dependent.id, Some(&original.id))
        .await
        .unwrap();
    let held = job(&original, "held", true, true);
    assert!(inv.save_serverscamp_job(&held, None).await.unwrap());
    let done = job(&original, "done", false, false);
    let revision = inv.deploy_input_revision(&original.id).await.unwrap();
    let mut verified = endpoint(&original, &revision);
    verified.forwarding_verified = true;
    let audit_count = inv.recent_audit(100).await.unwrap().len();

    assert!(
        !inv.commit_serverscamp_cutover(&done, &held.data, verified)
            .await
            .unwrap()
    );
    let gateway = inv.get_server(&original.id).await.unwrap().unwrap();
    assert_eq!(gateway.address, original.address);
    assert_eq!(gateway.trusted_host_fingerprint.as_deref(), Some(OLD_PIN));
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), audit_count);
}
