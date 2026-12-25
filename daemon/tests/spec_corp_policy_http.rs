// Independent request-level tests derived only from the Corp HTTP, wire and storage contracts.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec {
    use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

    use argon2::{
        Algorithm, Argon2, Params, Version,
        password_hash::{PasswordHasher, SaltString},
    };
    use axum::{
        Router,
        body::Body,
        extract::ConnectInfo,
        http::{HeaderMap, HeaderValue, Request, StatusCode},
    };
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use tokio::task::JoinHandle;
    use tower::ServiceExt;
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
    use vpnctl_inventory::{
        CorpCredentials, CorpPublication, CorpReaderToken, CorpSetup, CorpSigningKey,
        CorpVerifiedEgress, SqliteInventory,
    };
    use vpnctld::{
        AppState, app,
        corp_policy::{PolicyPayload, PolicyRule, PolicySigningKey},
        corp_portal::eligibility::eligible_servers,
    };

    const HOST: &str = "admin.corp.ninitux.com";
    const ORIGIN: &str = "https://admin.corp.ninitux.com";
    const PASSWORD: &str = "synthetic-corp-password";
    const READER: &str = "synthetic_reader_0123456789abcdef0123456789";
    const OBSERVED_IP: &str = "198.51.100.20";

    struct Fixture {
        _dir: TempDir,
        state: AppState,
        router: Router,
        job: JoinHandle<()>,
        credentials: CorpCredentials,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.job.abort();
        }
    }

    fn user() -> User {
        User {
            id: UserId("http-spec-user".to_owned()),
            uuid: "12345678-9abc-4def-8abc-123456789abc".to_owned(),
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
            id: ServerId("http-spec-server".to_owned()),
            address: "192.0.2.10".to_owned(),
            ssh_port: 22,
            ssh_user: "root".to_owned(),
            kernels: vec![KernelId("sing-box".to_owned())],
            enabled_protocols: vec![ProtocolId("vless+reality".to_owned())],
            trusted_host_fingerprint: None,
            hoster: "synthetic".to_owned(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn credentials() -> CorpCredentials {
        let key = PolicySigningKey::generate().unwrap();
        let salt = SaltString::encode_b64(b"0123456789abcdef").unwrap();
        let argon = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(8192, 1, 1, Some(32)).unwrap(),
        );
        CorpCredentials {
            password_phc: argon
                .hash_password(PASSWORD.as_bytes(), &salt)
                .unwrap()
                .to_string(),
            reader_tokens: vec![CorpReaderToken {
                id: "reader-1".to_owned(),
                token: READER.to_owned(),
            }],
            signing_keys: vec![CorpSigningKey {
                id: "key-1".to_owned(),
                pkcs8: STANDARD.encode(key.export_pkcs8_der().unwrap().as_bytes()),
                spki: key.spki_base64().unwrap(),
            }],
            active_key_id: "key-1".to_owned(),
        }
    }

    impl Fixture {
        async fn new(binding: bool, eligible: bool) -> Self {
            let dir = TempDir::new().unwrap();
            let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
                .await
                .unwrap();
            inv.add_user(&user()).await.unwrap();
            let credentials = credentials();
            if binding {
                let created = inv
                    .create_corp(
                        &CorpSetup {
                            user_id: user().id,
                            policy_id: "http-spec-policy".to_owned(),
                            credentials: credentials.clone(),
                        },
                        "spec",
                    )
                    .await
                    .unwrap();
                inv.update_corp_security(created.config_version, true, &credentials, "spec")
                    .await
                    .unwrap();
            }
            let registry = Arc::new(vpnctl_kernels::build_registry().unwrap());
            let (state, job) = app::make_app_state_for_tests(inv, registry);
            if eligible {
                state.inv.add_server(&server()).await.unwrap();
                state.inv.grant(&user().id, &server().id).await.unwrap();
                state
                    .inv
                    .set_server_secret(
                        &server().id,
                        "vless.public_key",
                        &URL_SAFE_NO_PAD.encode([7_u8; 32]),
                    )
                    .await
                    .unwrap();
                state
                    .inv
                    .set_server_secret(&server().id, "vless.short_id", "12345678")
                    .await
                    .unwrap();
                state
                    .inv
                    .set_server_secret(&server().id, "vless.sni", "www.example.com")
                    .await
                    .unwrap();
                let candidates = eligible_servers(&state, &user().id).await.unwrap();
                assert_eq!(candidates.len(), 1);
                let status = state.inv.corp_record().await.unwrap().unwrap().status;
                state
                    .inv
                    .replace_corp_egress(
                        status.config_version,
                        &[CorpVerifiedEgress {
                            server_id: server().id,
                            ip: OBSERVED_IP.parse().unwrap(),
                            configuration_fingerprint: candidates[0]
                                .configuration_fingerprint
                                .clone(),
                            verified_at: now(),
                        }],
                        "spec",
                    )
                    .await
                    .unwrap();
            }
            let router = app::router(state.clone());
            Self {
                _dir: dir,
                state,
                router,
                job,
                credentials,
            }
        }

        async fn call(&self, request: Request<Body>) -> Response {
            let response = self.router.clone().oneshot(request).await.unwrap();
            let (parts, body) = response.into_parts();
            Response {
                status: parts.status,
                headers: parts.headers,
                bytes: body.collect().await.unwrap().to_bytes().to_vec(),
            }
        }

        async fn login(&self) -> (String, String) {
            let response = self
                .call(login_request(&format!(
                    "username=http-spec-user&password={PASSWORD}"
                )))
                .await;
            assert_eq!(response.status, StatusCode::SEE_OTHER);
            security_headers(&response);
            assert_eq!(response.headers["location"], "/");
            let cookie = response.headers["set-cookie"]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let state = self
                .call(browser_request(
                    "GET",
                    "/api/corp/state",
                    Body::empty(),
                    Some(&cookie),
                    None,
                ))
                .await;
            assert_eq!(state.status, StatusCode::OK);
            let csrf = state.json()["csrf"].as_str().unwrap().to_owned();
            (cookie, csrf)
        }

        async fn publish_direct(&self, rules: Vec<PolicyRule>, apply: &str) -> Vec<u8> {
            let status = self.state.inv.corp_record().await.unwrap().unwrap().status;
            let key = PolicySigningKey::from_pkcs8_der(
                &STANDARD
                    .decode(&self.credentials.signing_keys[0].pkcs8)
                    .unwrap(),
            )
            .unwrap();
            let signed = key
                .sign(&PolicyPayload {
                    schema: 1,
                    policy_id: status.policy_id,
                    key_id: status.active_key_id.clone(),
                    revision: status.revision + 1,
                    published_at: u64::try_from(now()).unwrap(),
                    apply: apply.to_owned(),
                    rules,
                })
                .unwrap();
            self.state
                .inv
                .publish_corp_policy(
                    &CorpPublication {
                        expected_revision: status.revision,
                        expected_config_version: status.config_version,
                        key_id: status.active_key_id,
                        published_at: i64::try_from(signed.payload.published_at).unwrap(),
                        payload_sha256: signed.payload_sha256.to_ascii_lowercase(),
                        payload: signed.payload_bytes,
                        envelope: signed.envelope.clone(),
                    },
                    "spec",
                )
                .await
                .unwrap();
            signed.envelope
        }
    }

    struct Response {
        status: StatusCode,
        headers: HeaderMap,
        bytes: Vec<u8>,
    }

    impl Response {
        fn json(&self) -> Value {
            serde_json::from_slice(&self.bytes).unwrap()
        }
        fn text(&self) -> &str {
            std::str::from_utf8(&self.bytes).unwrap()
        }
    }

    fn request(method: &str, path: &str, host: Option<&str>, body: Body) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(host) = host {
            builder = builder.header("host", host);
        }
        builder.body(body).unwrap()
    }

    fn browser_request(
        method: &str,
        path: &str,
        body: Body,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> Request<Body> {
        let mut request = request(method, path, Some(HOST), body);
        request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            OBSERVED_IP.parse().unwrap(),
            40123,
        )));
        if let Some(cookie) = cookie {
            request
                .headers_mut()
                .insert("cookie", HeaderValue::from_str(cookie).unwrap());
        }
        if let Some(csrf) = csrf {
            request
                .headers_mut()
                .insert("x-corp-csrf", HeaderValue::from_str(csrf).unwrap());
        }
        if method == "POST" {
            request
                .headers_mut()
                .insert("origin", HeaderValue::from_static(ORIGIN));
            request
                .headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
        }
        request
    }

    fn login_request(body: &str) -> Request<Body> {
        let mut request =
            browser_request("POST", "/login", Body::from(body.to_owned()), None, None);
        request.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        request
    }

    fn reader_request(host: Option<&str>, token: Option<&str>) -> Request<Body> {
        let mut request = request("GET", "/api/v1/corp/policy", host, Body::empty());
        if let Some(token) = token {
            request.headers_mut().insert(
                "authorization",
                HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
            );
        }
        request
    }

    fn security_headers(response: &Response) {
        assert!(
            response.headers["cache-control"]
                .to_str()
                .unwrap()
                .contains("no-store")
        );
        assert_eq!(response.headers["x-content-type-options"], "nosniff");
        assert_eq!(response.headers["x-frame-options"], "DENY");
        let html = response
            .headers
            .get("content-type")
            .is_some_and(|value| value.to_str().unwrap().starts_with("text/html"));
        let expected_referrer = if html
            && !response.status.is_redirection()
            && !response.headers.contains_key("content-disposition")
        {
            "same-origin"
        } else {
            "no-referrer"
        };
        assert_eq!(response.headers["referrer-policy"], expected_referrer);
        let robots = response.headers["x-robots-tag"].to_str().unwrap();
        assert!(robots.contains("noindex") && robots.contains("nofollow"));
        let csp = response.headers["content-security-policy"]
            .to_str()
            .unwrap();
        assert!(!csp.contains("'unsafe-inline'") && !csp.contains("'unsafe-eval'"));
        let directives: BTreeMap<_, _> = csp
            .split(';')
            .filter_map(|directive| {
                let mut words = directive.split_whitespace();
                words.next().map(|name| (name, words.collect::<Vec<_>>()))
            })
            .collect();
        for name in ["script-src", "style-src", "connect-src", "form-action"] {
            let values = directives
                .get(name)
                .or_else(|| directives.get("default-src"))
                .unwrap();
            assert_eq!(values, &["'self'"], "CSP {name}");
        }
        for name in ["object-src", "frame-src"] {
            let values = directives
                .get(name)
                .or_else(|| directives.get("default-src"))
                .unwrap();
            assert_eq!(values, &["'none'"], "CSP {name}");
        }
        if let Some(fonts) = directives.get("font-src") {
            assert!(
                fonts
                    .iter()
                    .all(|value| ["'self'", "'none'"].contains(value))
            );
        }
    }

    fn russian_api_error(response: &Response) {
        let body = response.json();
        let message = body["message"].as_str().unwrap();
        assert!(
            message
                .chars()
                .any(|c| ('А'..='я').contains(&c) || c == 'ё' || c == 'Ё')
        );
        for private in [
            PASSWORD,
            READER,
            "SQLITE",
            "sqlite",
            "password_phc",
            "pkcs8",
        ] {
            assert!(!response.text().contains(private));
        }
        security_headers(response);
    }

    #[tokio::test]
    async fn corp_host_is_case_insensitive_accepts_only_443_and_never_reaches_legacy_routes() {
        let fixture = Fixture::new(false, false).await;
        for host in [HOST, "ADMIN.CORP.NINITUX.COM", "admin.corp.ninitux.com:443"] {
            let response = fixture
                .call(request("GET", "/", Some(host), Body::empty()))
                .await;
            assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
            security_headers(&response);
            for path in [
                "/admin/",
                "/api/v1/health",
                "/api/v1/stats/sub-access",
                "/sub/fake-token",
                "/unknown",
            ] {
                let response = fixture
                    .call(request("GET", path, Some(host), Body::empty()))
                    .await;
                assert_eq!(response.status, StatusCode::NOT_FOUND, "{path}");
                security_headers(&response);
            }
        }
        for host in [
            "admin.corp.ninitux.com.",
            "admin.corp.ninitux.com:80",
            "admin.corp.ninitux.com:444",
            "admin.corp.ninitux.com:0443",
        ] {
            let response = fixture
                .call(request("GET", "/api/v1/health", Some(host), Body::empty()))
                .await;
            assert!(
                response.status.is_client_error(),
                "{host}: {}",
                response.status
            );
        }
        let mut duplicate = request("GET", "/api/v1/health", Some(HOST), Body::empty());
        duplicate
            .headers_mut()
            .append("host", HeaderValue::from_static(HOST));
        assert!(fixture.call(duplicate).await.status.is_client_error());
    }

    #[tokio::test]
    async fn reader_rejects_missing_wrong_duplicate_or_non_bearer_auth_and_query_credentials() {
        let fixture = Fixture::new(true, false).await;
        fixture.publish_direct(Vec::new(), "now").await;
        for token in [None, Some("wrong-token")] {
            let response = fixture.call(reader_request(Some(HOST), token)).await;
            assert_eq!(response.status, StatusCode::UNAUTHORIZED);
            russian_api_error(&response);
        }
        for auth in [
            format!("Basic {}", STANDARD.encode(format!("operator:{PASSWORD}"))),
            format!("Bearer {READER}, Bearer {READER}"),
            format!("Bearer {}", "a".repeat(513)),
        ] {
            let mut request = reader_request(Some(HOST), None);
            request
                .headers_mut()
                .insert("authorization", HeaderValue::from_str(&auth).unwrap());
            assert!(fixture.call(request).await.status.is_client_error());
        }
        let mut duplicate = reader_request(Some(HOST), Some(READER));
        duplicate.headers_mut().append(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {READER}")).unwrap(),
        );
        assert!(fixture.call(duplicate).await.status.is_client_error());
        let mut query = reader_request(Some(HOST), None);
        *query.uri_mut() = format!("/api/v1/corp/policy?token={READER}")
            .parse()
            .unwrap();
        assert_eq!(fixture.call(query).await.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn wrong_password_is_401_and_sixth_attempt_is_throttled_per_address() {
        let fixture = Fixture::new(true, true).await;
        for _ in 0..5 {
            let response = fixture
                .call(login_request("username=http-spec-user&password=wrong"))
                .await;
            assert_eq!(response.status, StatusCode::UNAUTHORIZED);
            assert!(!response.headers.contains_key("set-cookie"));
        }
        let response = fixture
            .call(login_request(&format!(
                "username=http-spec-user&password={PASSWORD}"
            )))
            .await;
        assert_eq!(response.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            response.headers["retry-after"]
                .to_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert!(!response.headers.contains_key("set-cookie"));
        security_headers(&response);
    }

    #[tokio::test]
    async fn browser_rechecks_grant_protocol_suppression_user_and_config_after_login() {
        for change in [
            "grant",
            "hidden",
            "override",
            "suppressed",
            "secret",
            "user",
            "corp",
        ] {
            let fixture = Fixture::new(true, true).await;
            let (cookie, _) = fixture.login().await;
            match change {
                "grant" => fixture
                    .state
                    .inv
                    .revoke(&user().id, &server().id)
                    .await
                    .unwrap(),
                "hidden" => fixture
                    .state
                    .inv
                    .set_server_protocol_hidden(
                        &server().id,
                        &ProtocolId("vless+reality".to_owned()),
                        true,
                    )
                    .await
                    .unwrap(),
                "override" => fixture
                    .state
                    .inv
                    .set_grant_protocol_override(
                        &user().id,
                        &server().id,
                        &ProtocolId("vless+reality".to_owned()),
                        true,
                    )
                    .await
                    .unwrap(),
                "suppressed" => {
                    fixture
                        .state
                        .inv
                        .set_server_auto_suppress(&server().id, true)
                        .await
                        .unwrap();
                    fixture
                        .state
                        .inv
                        .set_server_suppressed(&server().id, true)
                        .await
                        .unwrap();
                }
                "secret" => fixture
                    .state
                    .inv
                    .set_server_secret(&server().id, "vless.short_id", "abcdef12")
                    .await
                    .unwrap(),
                "user" => {
                    fixture
                        .state
                        .inv
                        .set_user_disabled(&user().id, true)
                        .await
                        .unwrap();
                }
                _ => {
                    let status = fixture
                        .state
                        .inv
                        .corp_record()
                        .await
                        .unwrap()
                        .unwrap()
                        .status;
                    fixture
                        .state
                        .inv
                        .update_corp_security(
                            status.config_version,
                            false,
                            &fixture.credentials,
                            "spec",
                        )
                        .await
                        .unwrap();
                }
            }
            let response = fixture
                .call(browser_request(
                    "GET",
                    "/api/corp/state",
                    Body::empty(),
                    Some(&cookie),
                    None,
                ))
                .await;
            assert!(!response.status.is_success(), "{change}");
            russian_api_error(&response);
        }
    }

    #[tokio::test]
    async fn synthetic_ui_pages_are_usable_and_optionally_exported_for_narrow_width_rendering() {
        let fixture = Fixture::new(true, true).await;
        let login = fixture
            .call(browser_request("GET", "/", Body::empty(), None, None))
            .await;
        assert_eq!(login.status, StatusCode::OK);
        let (cookie, csrf) = fixture.login().await;
        let editor = fixture
            .call(browser_request(
                "GET",
                "/",
                Body::empty(),
                Some(&cookie),
                None,
            ))
            .await;
        assert_eq!(editor.status, StatusCode::OK);
        let mut denied_request = browser_request("GET", "/", Body::empty(), None, None);
        denied_request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(
                "198.51.100.99".parse().unwrap(),
                40123,
            )));
        let denied = fixture.call(denied_request).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        let unconfigured = Fixture::new(false, false).await;
        let unavailable = unconfigured
            .call(request("GET", "/", Some(HOST), Body::empty()))
            .await;
        assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
        let pages = [
            ("login.html", login),
            ("editor.html", editor),
            ("denied.html", denied),
            ("unavailable.html", unavailable),
        ];
        for (_, page) in &pages {
            security_headers(page);
            assert!(
                page.headers["content-type"]
                    .to_str()
                    .unwrap()
                    .starts_with("text/html")
            );
            for secret in [
                PASSWORD,
                READER,
                &fixture.credentials.password_phc,
                &fixture.credentials.signing_keys[0].pkcs8,
            ] {
                assert!(!page.text().contains(secret));
            }
        }
        if let Some(directory) = std::env::var_os("CORP_UI_OUTPUT_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(directory.join("assets")).unwrap();
            for (name, page) in pages {
                let token = cookie.split_once('=').unwrap().1;
                let sanitized = page
                    .text()
                    .replace(&csrf, "SYNTHETIC_CSRF_FOR_RENDERING")
                    .replace(token, "SYNTHETIC_COOKIE_FOR_RENDERING");
                std::fs::write(directory.join(name), sanitized).unwrap();
                let mut headers = serde_json::Map::new();
                for name in [
                    "content-type",
                    "cache-control",
                    "x-content-type-options",
                    "x-frame-options",
                    "referrer-policy",
                    "x-robots-tag",
                    "content-security-policy",
                ] {
                    headers.insert(name.to_owned(), json!(page.headers[name].to_str().unwrap()));
                }
                let metadata = json!({"status": page.status.as_u16(), "headers": headers});
                let metadata_name = format!("{}.json", name.trim_end_matches(".html"));
                std::fs::write(
                    directory.join(metadata_name),
                    serde_json::to_vec_pretty(&metadata).unwrap(),
                )
                .unwrap();
            }
            for name in ["corp.css", "corp.js", "corp-phone.js"] {
                let asset = fixture
                    .call(request(
                        "GET",
                        &format!("/assets/{name}"),
                        Some(HOST),
                        Body::empty(),
                    ))
                    .await;
                assert_eq!(asset.status, StatusCode::OK);
                std::fs::write(directory.join("assets").join(name), asset.bytes).unwrap();
            }
        }
    }
}
