// Independent fixtures and assertions derived only from corp-policy-eligibility.md.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec {
    use std::sync::Arc;

    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use tempfile::TempDir;
    use tokio::task::JoinHandle;
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
    use vpnctl_inventory::SqliteInventory;
    use vpnctld::{
        AppState, app,
        corp_portal::eligibility::{CorpEligibleServer, eligible_servers},
    };

    struct Fixture {
        _dir: TempDir,
        state: AppState,
        job: JoinHandle<()>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.job.abort();
        }
    }

    fn user(id: &str) -> User {
        User {
            id: UserId(id.to_owned()),
            uuid: if id == "other" {
                "22222222-2222-4222-8222-222222222222"
            } else {
                "11111111-1111-4111-8111-111111111111"
            }
            .to_owned(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        }
    }

    fn server(id: &str, address: &str, protocols: &[&str]) -> Server {
        Server {
            id: ServerId(id.to_owned()),
            address: address.to_owned(),
            ssh_port: 22,
            ssh_user: "root".to_owned(),
            kernels: vec![KernelId("xray".to_owned())],
            enabled_protocols: protocols
                .iter()
                .map(|id| ProtocolId((*id).to_owned()))
                .collect(),
            trusted_host_fingerprint: None,
            hoster: "synthetic".to_owned(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    impl Fixture {
        async fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
                .await
                .unwrap();
            inv.add_user(&user("bound")).await.unwrap();
            let (state, job) = app::make_app_state_for_tests(
                inv,
                Arc::new(vpnctl_kernels::build_registry().unwrap()),
            );
            Self {
                _dir: dir,
                state,
                job,
            }
        }

        async fn add(&self, server: &Server, grant: bool) {
            self.state.inv.add_server(server).await.unwrap();
            if grant {
                self.state
                    .inv
                    .grant(&user("bound").id, &server.id)
                    .await
                    .unwrap();
            }
        }

        async fn reality(&self, id: &ServerId) {
            self.state
                .inv
                .set_server_secret(id, "vless.public_key", &URL_SAFE_NO_PAD.encode([7_u8; 32]))
                .await
                .unwrap();
            self.state
                .inv
                .set_server_secret(id, "vless.short_id", "12345678")
                .await
                .unwrap();
            self.state
                .inv
                .set_server_secret(id, "vless.sni", "www.example.com")
                .await
                .unwrap();
        }

        async fn choices(&self) -> Vec<CorpEligibleServer> {
            eligible_servers(&self.state, &user("bound").id)
                .await
                .unwrap()
        }
    }

    #[tokio::test]
    async fn missing_disabled_and_ungranted_users_have_no_eligible_servers() {
        let fixture = Fixture::new().await;
        assert!(
            eligible_servers(&fixture.state, &UserId("missing".to_owned()))
                .await
                .unwrap()
                .is_empty()
        );
        let node = server("node", "192.0.2.10", &["vless+reality"]);
        fixture.add(&node, false).await;
        fixture.reality(&node.id).await;
        assert!(fixture.choices().await.is_empty());
        fixture
            .state
            .inv
            .grant(&user("bound").id, &node.id)
            .await
            .unwrap();
        assert_eq!(fixture.choices().await.len(), 1);
        fixture
            .state
            .inv
            .set_user_disabled(&user("bound").id, true)
            .await
            .unwrap();
        assert!(fixture.choices().await.is_empty());
        fixture
            .state
            .inv
            .set_user_disabled(&user("bound").id, false)
            .await
            .unwrap();
        assert_eq!(fixture.choices().await.len(), 1);
        fixture
            .state
            .inv
            .revoke(&user("bound").id, &node.id)
            .await
            .unwrap();
        assert!(fixture.choices().await.is_empty());
    }
}
