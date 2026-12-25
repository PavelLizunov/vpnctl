// Independent tests derived from docs/specs/corp-policy-store.md.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec {
    use std::{net::IpAddr, path::PathBuf};

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use sqlx::{Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions};
    use tempfile::TempDir;
    use vpnctl_core::{Server, ServerId, User, UserId};
    use vpnctl_inventory::{
        CorpCredentials, CorpPublication, CorpReaderToken, CorpSessionInput, CorpSetup,
        CorpSigningKey, CorpStatus, CorpStoreError, CorpVerifiedEgress, SqliteInventory,
    };

    const NOW: i64 = 1_794_657_600;
    const ACTOR: &str = "spec-operator";
    const PASSWORD: &str = "$argon2id$v=19$m=19456,t=2,p=1$c3BlYy1zYWx0$c3BlYy1wYXNzd29yZA";
    const READER: &str = "synthetic_reader_token_0123456789abcdef0123456789";
    const PRIVATE_KEY: &str = "c3ludGhldGljLXByaXZhdGUta2V5LWZvci1zdG9yYWdlLXRlc3Rz";
    const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    struct State {
        _dir: TempDir,
        path: PathBuf,
        inv: SqliteInventory,
    }

    fn user() -> User {
        User {
            id: UserId("corp-spec-user".to_owned()),
            uuid: "01234567-89ab-4cde-8fab-0123456789ab".to_owned(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        }
    }

    fn server() -> Server {
        Server {
            id: ServerId("corp-spec-server".to_owned()),
            address: "192.0.2.10".to_owned(),
            ssh_port: 22,
            ssh_user: "root".to_owned(),
            kernels: Vec::new(),
            enabled_protocols: Vec::new(),
            trusted_host_fingerprint: None,
            hoster: "synthetic".to_owned(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    fn credentials() -> CorpCredentials {
        CorpCredentials {
            password_phc: PASSWORD.to_owned(),
            reader_tokens: vec![CorpReaderToken {
                id: "reader-1".to_owned(),
                token: READER.to_owned(),
            }],
            signing_keys: vec![CorpSigningKey {
                id: "key-1".to_owned(),
                pkcs8: PRIVATE_KEY.to_owned(),
                spki: "c3ludGhldGljLXB1YmxpYy1rZXk=".to_owned(),
            }],
            active_key_id: "key-1".to_owned(),
        }
    }

    fn setup() -> CorpSetup {
        CorpSetup {
            user_id: user().id,
            policy_id: "spec-policy".to_owned(),
            credentials: credentials(),
        }
    }

    async fn state() -> State {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("inventory.db");
        let inv = SqliteInventory::open(&path).await.unwrap();
        inv.add_user(&user()).await.unwrap();
        State {
            _dir: dir,
            path,
            inv,
        }
    }

    async fn enabled_state() -> (State, CorpStatus) {
        let state = state().await;
        let status = state.inv.create_corp(&setup(), ACTOR).await.unwrap();
        let enabled = state
            .inv
            .update_corp_security(status.config_version, true, &credentials(), ACTOR)
            .await
            .unwrap();
        (state, enabled)
    }

    async fn sql_connection(state: &State) -> SqliteConnection {
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&state.path))
            .await
            .unwrap()
    }

    async fn audit_count(state: &State) -> i64 {
        let mut connection = sql_connection(state).await;
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log")
            .fetch_one(&mut connection)
            .await
            .unwrap()
    }

    fn status_snapshot(status: &CorpStatus) -> (String, String, bool, u64, u64, u64, String) {
        (
            status.user_id.0.clone(),
            status.policy_id.clone(),
            status.enabled,
            status.auth_generation,
            status.config_version,
            status.revision,
            status.active_key_id.clone(),
        )
    }

    fn session(number: u64, expires_at: i64) -> CorpSessionInput {
        CorpSessionInput {
            token_hash: format!("{number:064x}"),
            csrf_token: CSRF.to_owned(),
            expires_at,
        }
    }

    fn bind_publication_bytes(publication: &mut CorpPublication) {
        publication.payload_sha256 = format!("{:x}", Sha256::digest(&publication.payload));
        // Storage validates the byte binding; signature verification belongs to the daemon.
        publication.envelope = format!(
            " {{ \"signature\": \"{}\", \"payload\": \"{}\" }} ",
            STANDARD.encode([0xfb_u8; 64]),
            STANDARD.encode(&publication.payload),
        )
        .into_bytes();
    }

    fn publication(status: &CorpStatus) -> CorpPublication {
        let payload = format!(
            " {{\"schema\":1,\"policy_id\":\"{}\",\"key_id\":\"{}\",\"revision\":{},\"published_at\":{},\"apply\":\"now\",\"rules\":[]}} ",
            status.policy_id, status.active_key_id, status.revision + 1, NOW,
        ).into_bytes();
        let mut publication = CorpPublication {
            expected_revision: status.revision,
            expected_config_version: status.config_version,
            key_id: status.active_key_id.clone(),
            published_at: NOW,
            payload_sha256: String::new(),
            payload,
            envelope: Vec::new(),
        };
        bind_publication_bytes(&mut publication);
        publication
    }

    fn egress(ip: &str) -> CorpVerifiedEgress {
        CorpVerifiedEgress {
            server_id: server().id,
            ip: ip.parse::<IpAddr>().unwrap(),
            configuration_fingerprint: "a".repeat(64),
            verified_at: NOW,
        }
    }

    #[tokio::test]
    async fn egress_replacement_is_cas_canonicalizes_mapped_ip_and_revokes_sessions() {
        let (state, status) = enabled_state().await;
        state.inv.add_server(&server()).await.unwrap();
        assert!(state.inv.corp_verified_egress().await.unwrap().is_empty());
        let login = session(4, NOW + 3600);
        state
            .inv
            .issue_corp_session(status.auth_generation, &login, NOW, ACTOR)
            .await
            .unwrap();
        let before = audit_count(&state).await;
        let changed = state
            .inv
            .replace_corp_egress(status.config_version, &[egress("::ffff:192.0.2.25")], ACTOR)
            .await
            .unwrap();
        let stored = state.inv.corp_verified_egress().await.unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].ip, "192.0.2.25".parse::<IpAddr>().unwrap());
        assert_eq!(stored[0].configuration_fingerprint, "a".repeat(64));
        assert_eq!(stored[0].verified_at, NOW);
        assert_eq!(changed.config_version, status.config_version + 1);
        assert_eq!(changed.auth_generation, status.auth_generation + 1);
        assert!(
            state
                .inv
                .corp_session(&login.token_hash, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(audit_count(&state).await, before + 1);
        let same = state
            .inv
            .replace_corp_egress(changed.config_version, &[egress("192.0.2.25")], ACTOR)
            .await
            .unwrap();
        assert_eq!(status_snapshot(&same), status_snapshot(&changed));
        assert_eq!(audit_count(&state).await, before + 1);
        assert!(matches!(
            state
                .inv
                .replace_corp_egress(status.config_version, &[], ACTOR)
                .await,
            Err(CorpStoreError::Conflict)
        ));
        let cleared = state
            .inv
            .replace_corp_egress(changed.config_version, &[], ACTOR)
            .await
            .unwrap();
        assert_eq!(cleared.config_version, changed.config_version + 1);
        assert!(state.inv.corp_verified_egress().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sessions_enforce_expiration_boundaries_duplicate_digests_and_single_revoke_audit() {
        let (state, status) = enabled_state().await;
        assert!(
            state
                .inv
                .corp_session(&format!("{:064x}", 99), NOW)
                .await
                .unwrap()
                .is_none()
        );
        for (number, duration) in [(5, 1), (6, 86_400)] {
            let input = session(number, NOW + duration);
            state
                .inv
                .issue_corp_session(status.auth_generation, &input, NOW, ACTOR)
                .await
                .unwrap();
            let stored = state
                .inv
                .corp_session(&input.token_hash, NOW)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.auth_generation, status.auth_generation);
            assert_eq!(stored.config_version, status.config_version);
            assert_eq!(stored.csrf_token, CSRF);
            assert_eq!(stored.expires_at, NOW + duration);
            assert!(
                state
                    .inv
                    .corp_session(&input.token_hash, NOW + duration)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let input = session(7, NOW + 3600);
        state
            .inv
            .issue_corp_session(status.auth_generation, &input, NOW, ACTOR)
            .await
            .unwrap();
        assert!(matches!(
            state
                .inv
                .issue_corp_session(status.auth_generation, &input, NOW, ACTOR)
                .await,
            Err(CorpStoreError::Conflict)
        ));
        let before = audit_count(&state).await;
        assert!(
            state
                .inv
                .revoke_corp_session(&input.token_hash, ACTOR)
                .await
                .unwrap()
        );
        assert_eq!(audit_count(&state).await, before + 1);
        assert!(
            state
                .inv
                .corp_session(&input.token_hash, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !state
                .inv
                .revoke_corp_session(&input.token_hash, ACTOR)
                .await
                .unwrap()
        );
        assert_eq!(audit_count(&state).await, before + 1);
    }

    #[tokio::test]
    async fn disabled_user_invalidates_sessions_permanently_and_allows_secret_repair() {
        let (state, status) = enabled_state().await;
        let input = session(12, NOW + 3600);
        state
            .inv
            .issue_corp_session(status.auth_generation, &input, NOW, ACTOR)
            .await
            .unwrap();
        state.inv.set_user_disabled(&user().id, true).await.unwrap();
        assert!(
            state
                .inv
                .corp_session(&input.token_hash, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .inv
                .issue_corp_session(status.auth_generation, &session(13, NOW + 3600), NOW, ACTOR)
                .await
                .is_err()
        );
        let current = state.inv.corp_record().await.unwrap().unwrap().status;
        assert!(
            state
                .inv
                .update_corp_security(current.config_version, true, &credentials(), ACTOR)
                .await
                .is_err()
        );
        let mut repaired = credentials();
        repaired.password_phc.push('x');
        let disabled = state
            .inv
            .update_corp_security(current.config_version, false, &repaired, ACTOR)
            .await
            .unwrap();
        assert!(!disabled.enabled);
        state
            .inv
            .set_user_disabled(&user().id, false)
            .await
            .unwrap();
        assert!(
            state
                .inv
                .corp_session(&input.token_hash, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .inv
                .corp_record()
                .await
                .unwrap()
                .unwrap()
                .status
                .auth_generation
                > status.auth_generation
        );
    }

    #[tokio::test]
    async fn concurrent_publication_cas_allows_exactly_one_writer_and_one_audit() {
        let (state, status) = enabled_state().await;
        let first = publication(&status);
        let mut second = publication(&status);
        second.payload = String::from_utf8(second.payload)
            .unwrap()
            .replace("\"now\"", "\"next_connection\"")
            .into_bytes();
        bind_publication_bytes(&mut second);
        let before = audit_count(&state).await;
        let (a, b) = tokio::join!(
            state.inv.publish_corp_policy(&first, ACTOR),
            state.inv.publish_corp_policy(&second, ACTOR)
        );
        assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
        assert!(matches!(
            (&a, &b),
            (Ok(_), Err(CorpStoreError::Conflict)) | (Err(CorpStoreError::Conflict), Ok(_))
        ));
        assert_eq!(audit_count(&state).await, before + 1);
        assert_eq!(
            state
                .inv
                .corp_record()
                .await
                .unwrap()
                .unwrap()
                .status
                .revision,
            1
        );
        assert_eq!(state.inv.corp_history(100).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn user_deletion_preserves_identity_history_floor_and_prevents_silent_reenable() {
        let (state, status) = enabled_state().await;
        let published = state
            .inv
            .publish_corp_policy(&publication(&status), ACTOR)
            .await
            .unwrap();
        let login = session(14, NOW + 3600);
        state
            .inv
            .issue_corp_session(status.auth_generation, &login, NOW, ACTOR)
            .await
            .unwrap();
        let before = audit_count(&state).await;
        state.inv.remove_user(&user().id).await.unwrap();
        assert_eq!(audit_count(&state).await, before + 1);
        assert!(state.inv.get_user(&user().id).await.unwrap().is_none());
        let record = state.inv.corp_record().await.unwrap().unwrap();
        assert_eq!(record.status.user_id.0, status.user_id.0);
        assert_eq!(record.status.policy_id, status.policy_id);
        assert_eq!(record.status.revision, 1);
        assert!(!record.status.enabled);
        assert!(record.status.auth_generation > status.auth_generation);
        assert!(
            state
                .inv
                .corp_session(&login.token_hash, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            state
                .inv
                .corp_current_policy(record.status.config_version)
                .await,
            Err(CorpStoreError::Unavailable)
        ));
        assert_eq!(
            state.inv.corp_history(100).await.unwrap()[0].payload,
            published.payload
        );
        assert_eq!(
            state.inv.corp_revision(1).await.unwrap().unwrap().envelope,
            published.envelope
        );
        assert!(matches!(
            state.inv.create_corp(&setup(), ACTOR).await,
            Err(CorpStoreError::Conflict)
        ));
        assert!(
            state
                .inv
                .update_corp_security(record.status.config_version, true, &credentials(), ACTOR)
                .await
                .is_err()
        );
        let mut repaired = credentials();
        repaired.password_phc.push('x');
        let disabled = state
            .inv
            .update_corp_security(record.status.config_version, false, &repaired, ACTOR)
            .await
            .unwrap();
        assert!(!disabled.enabled);
        state.inv.add_user(&user()).await.unwrap();
        assert!(
            !state
                .inv
                .corp_record()
                .await
                .unwrap()
                .unwrap()
                .status
                .enabled
        );
        assert!(
            state
                .inv
                .corp_session(&login.token_hash, NOW)
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            state.inv.create_corp(&setup(), ACTOR).await,
            Err(CorpStoreError::Conflict)
        ));
        let enabled = state
            .inv
            .update_corp_security(disabled.config_version, true, &repaired, ACTOR)
            .await
            .unwrap();
        assert_eq!(
            state
                .inv
                .publish_corp_policy(&publication(&enabled), ACTOR)
                .await
                .unwrap()
                .revision,
            2
        );
    }

    #[tokio::test]
    async fn disabled_corp_blocks_login_current_reads_and_publication_but_keeps_operator_history() {
        let (state, status) = enabled_state().await;
        state
            .inv
            .publish_corp_policy(&publication(&status), ACTOR)
            .await
            .unwrap();
        let current = state.inv.corp_record().await.unwrap().unwrap().status;
        let disabled = state
            .inv
            .update_corp_security(current.config_version, false, &credentials(), ACTOR)
            .await
            .unwrap();
        assert!(matches!(
            state
                .inv
                .issue_corp_session(
                    disabled.auth_generation,
                    &session(15, NOW + 3600),
                    NOW,
                    ACTOR
                )
                .await,
            Err(CorpStoreError::Unavailable)
        ));
        assert!(matches!(
            state.inv.corp_current_policy(disabled.config_version).await,
            Err(CorpStoreError::Unavailable)
        ));
        assert!(matches!(
            state
                .inv
                .publish_corp_policy(&publication(&disabled), ACTOR)
                .await,
            Err(CorpStoreError::Unavailable)
        ));
        assert_eq!(state.inv.corp_history(100).await.unwrap().len(), 1);
        assert!(state.inv.corp_revision(1).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn audit_records_never_include_recoverable_credentials_csrf_or_policy_bodies() {
        let (state, status) = enabled_state().await;
        state
            .inv
            .issue_corp_session(status.auth_generation, &session(21, NOW + 3600), NOW, ACTOR)
            .await
            .unwrap();
        let mut input = publication(&status);
        let mut body: Value = serde_json::from_slice(&input.payload).unwrap();
        body["rules"] = json!([{"domain": "example.com", "action": "direct", "comment": "SENSITIVE_SYNTHETIC_RULE_COMMENT"}]);
        input.payload = serde_json::to_vec(&body).unwrap();
        bind_publication_bytes(&mut input);
        state.inv.publish_corp_policy(&input, ACTOR).await.unwrap();
        let mut connection = sql_connection(&state).await;
        let rows = sqlx::query("SELECT * FROM audit_log")
            .fetch_all(&mut connection)
            .await
            .unwrap();
        let mut text = String::new();
        for row in rows {
            for index in 0..row.columns().len() {
                if let Ok(value) = row.try_get::<String, _>(index) {
                    text.push_str(&value);
                }
            }
        }
        for secret in [
            PASSWORD,
            READER,
            PRIVATE_KEY,
            CSRF,
            "SENSITIVE_SYNTHETIC_RULE_COMMENT",
        ] {
            assert!(
                !text.contains(secret),
                "audit contains a synthetic secret or body"
            );
        }
    }
}
