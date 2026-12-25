#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::extract::{ConnectInfo, State};
    use axum::http::{Request, StatusCode};
    use axum::response::Response;
    use axum::routing::any;
    use base64::Engine;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
    use vpnctl_inventory::{
        CorpCredentials, CorpReaderToken, CorpSessionInput, CorpSetup, CorpSigningKey,
        CorpVerifiedEgress, SqliteInventory,
    };
    use vpnctld::app;
    use vpnctld::corp_policy::PolicySigningKey;
    use vpnctld::corp_portal::{diagnostics::Client, eligibility};

    const HOST: &str = "admin.corp.ninitux.com";
    const ORIGIN: &str = "https://admin.corp.ninitux.com";
    const TOKEN: &str = "synthetic-service-token-01234567890123456789";
    const SESSION: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const CSRF: &str = "ccccccccccccccccccccccccccccccccccccccccccc";
    const REPORT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const EXIT: &str = "198.51.100.27";
    const PRIVATE_MARKER: &str = "PRIVATE_UPSTREAM_FIELD_MUST_NOT_ESCAPE";

    type Capture = Arc<Mutex<Vec<(String, axum::http::HeaderMap, Vec<u8>)>>>;

    struct Mock {
        url: String,
        requests: Capture,
        job: tokio::task::JoinHandle<()>,
    }
    impl Drop for Mock {
        fn drop(&mut self) {
            self.job.abort();
        }
    }
    async fn mock(status: StatusCode, body: String) -> Mock {
        async fn reply(
            State((capture, status, body)): State<(Capture, StatusCode, String)>,
            req: Request<Body>,
        ) -> Response {
            let (parts, stream) = req.into_parts();
            let bytes = to_bytes(stream, 65536).await.unwrap();
            capture
                .lock()
                .unwrap()
                .push((parts.uri.to_string(), parts.headers, bytes.to_vec()));
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        }
        let requests = Arc::new(Mutex::new(Vec::new()));
        let router =
            Router::new()
                .fallback(any(reply))
                .with_state((Arc::clone(&requests), status, body));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let job = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Mock { url, requests, job }
    }

    struct Fixture {
        router: Router,
        job: tokio::task::JoinHandle<()>,
        _dir: tempfile::TempDir,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.job.abort();
        }
    }
    async fn fixture(upstream: Option<&Mock>) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
            .await
            .unwrap();
        let user = User {
            id: UserId("diagnostics-spec-user".into()),
            uuid: "15450643-1c7b-4a5f-aa91-9454c13f84ae".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        };
        let server = Server {
            id: ServerId("diagnostics-spec-server".into()),
            address: "192.0.2.71".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![ProtocolId("vless+reality".into())],
            trusted_host_fingerprint: None,
            hoster: "synthetic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        };
        inv.add_user(&user).await.unwrap();
        inv.add_server(&server).await.unwrap();
        inv.grant(&user.id, &server.id).await.unwrap();
        let public = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        for (key, value) in [
            ("vless.public_key", public.as_str()),
            ("vless.short_id", "12345678"),
            ("vless.sni", "www.example.com"),
        ] {
            inv.set_server_secret(&server.id, key, value).await.unwrap();
        }
        let signer = PolicySigningKey::generate().unwrap();
        let creds = CorpCredentials {
            password_phc: "$argon2id$v=19$m=8192,t=1,p=1$c3ludGhldGljc2FsdDEyMw$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            reader_tokens: vec![CorpReaderToken { id: "reader".into(), token: "synthetic-reader-token-01234567890123456789".into() }],
            signing_keys: vec![CorpSigningKey { id: "signer".into(), pkcs8: base64::engine::general_purpose::STANDARD.encode(signer.export_pkcs8_der().unwrap().as_bytes()), spki: signer.spki_base64().unwrap() }],
            active_key_id: "signer".into(),
        };
        let created = inv
            .create_corp(
                &CorpSetup {
                    user_id: user.id.clone(),
                    policy_id: "diagnostics-spec".into(),
                    credentials: creds.clone(),
                },
                "spec",
            )
            .await
            .unwrap();
        inv.update_corp_security(created.config_version, true, &creds, "spec")
            .await
            .unwrap();
        let (mut state, job) = app::make_app_state_for_tests(
            inv.clone(),
            Arc::new(vpnctl_kernels::build_registry().unwrap()),
        );
        let candidates = eligibility::eligible_servers(&state, &user.id)
            .await
            .unwrap();
        assert_eq!(candidates.len(), 1);
        let status = inv.corp_record().await.unwrap().unwrap().status;
        let status = inv
            .replace_corp_egress(
                status.config_version,
                &[CorpVerifiedEgress {
                    server_id: server.id,
                    ip: EXIT.parse().unwrap(),
                    configuration_fingerprint: candidates[0].configuration_fingerprint.clone(),
                    verified_at: chrono::Utc::now().timestamp(),
                }],
                "spec",
            )
            .await
            .unwrap();
        inv.issue_corp_session(
            status.auth_generation,
            &CorpSessionInput {
                token_hash: format!("{:x}", Sha256::digest(SESSION.as_bytes())),
                csrf_token: CSRF.into(),
                expires_at: chrono::Utc::now().timestamp() + 3600,
            },
            chrono::Utc::now().timestamp(),
            "spec",
        )
        .await
        .unwrap();
        state.corp_diagnostics =
            upstream.map(|mock| Arc::new(Client::new(&mock.url, TOKEN).unwrap()));
        Fixture {
            router: app::router(state),
            job,
            _dir: dir,
        }
    }
    fn request(
        method: &str,
        path: &str,
        session: bool,
        peer: Option<&str>,
        csrf: Option<&str>,
        origin: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST);
        if session {
            builder = builder.header("cookie", format!("__Host-vpnctl_corp={SESSION}"));
        }
        if let Some(csrf) = csrf {
            builder = builder.header("x-corp-csrf", csrf);
        }
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        let mut req = builder
            .header("content-type", "application/json")
            .body(Body::from(if method == "POST" { "{}" } else { "" }))
            .unwrap();
        if let Some(ip) = peer {
            req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
                ip.parse::<IpAddr>().unwrap(),
                40123,
            )));
        }
        req
    }
    async fn body(response: Response) -> Value {
        serde_json::from_slice(&to_bytes(response.into_body(), 300_000).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn missing_session_peer_or_eligible_exit_never_contacts_upstream() {
        let upstream = mock(
            StatusCode::OK,
            json!({"schema":1,"reports":[],"next_cursor":null}).to_string(),
        )
        .await;
        let f = fixture(Some(&upstream)).await;
        for path in [
            "/api/corp/reports".to_owned(),
            format!("/api/corp/reports/{REPORT}"),
            format!("/api/corp/reports/{REPORT}/retry"),
        ] {
            let method = if path.ends_with("retry") {
                "POST"
            } else {
                "GET"
            };
            for (session, peer) in [
                (false, Some(EXIT)),
                (true, None),
                (true, Some("198.51.100.99")),
            ] {
                let response = f
                    .router
                    .clone()
                    .oneshot(request(
                        method,
                        &path,
                        session,
                        peer,
                        Some(CSRF),
                        Some(ORIGIN),
                    ))
                    .await
                    .unwrap();
                assert!(response.status().is_client_error());
            }
        }
        assert!(upstream.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_and_foreign_ids_have_identical_safe_not_found_responses() {
        let upstream = mock(
            StatusCode::NOT_FOUND,
            json!({"message":PRIVATE_MARKER,"archive_path":PRIVATE_MARKER}).to_string(),
        )
        .await;
        let f = fixture(Some(&upstream)).await;
        let mut replies = Vec::new();
        for id in ["d".repeat(64), "e".repeat(64)] {
            let response = f
                .router
                .clone()
                .oneshot(request(
                    "GET",
                    &format!("/api/corp/reports/{id}"),
                    true,
                    Some(EXIT),
                    None,
                    None,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            let result = body(response).await;
            assert!(result["message"].is_string());
            assert!(!result.to_string().contains(PRIVATE_MARKER));
            replies.push(result);
        }
        assert_eq!(replies[0], replies[1]);
    }
}
