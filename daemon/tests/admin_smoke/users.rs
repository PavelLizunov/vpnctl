use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{User, UserId};
use vpnctld::router;

use super::common::*;

#[tokio::test]
async fn admin_users_empty_state_quotes_cli() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/users").await;

    assert!(
        html.contains("0 <em>users</em>"),
        "page header should announce 0 users"
    );
    assert!(html.contains("No users yet"), "empty-state copy missing");
    assert!(
        html.contains("grant server access"),
        "empty-state should hint the web grant workflow"
    );
    assert!(
        !html.contains(r#"class="ed-server""#),
        "no row-articles when there are no users"
    );
}

#[tokio::test]
async fn admin_users_populated_renders_rows_and_masks_secrets() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 3, &[(0, 0), (1, 0), (2, 0)]).await;

    let u0 = s.inv.get_user(&UserId("u0".into())).await.unwrap().unwrap();
    let token = u0.sub_token.expect("backfill should mint a sub_token");
    assert!(token.len() > 16, "sub_token unexpectedly short: {token:?}");

    let html = fetch_html(router(s), "/admin/users").await;

    assert!(html.contains(r#"aria-describedby="users-search-help""#));
    assert!(html.contains(r#"id="users-search-help">Full or partial ID</span>"#));
    assert_eq!(
        html.matches(r#"class="ed-grid__id""#).count(),
        3,
        "expected 3 user rows"
    );
    assert!(html.contains("3 <em>users</em>"));
    for id in ["u0", "u1", "u2"] {
        let href = format!(r#"href="/admin/users/{id}""#);
        assert!(
            html.contains(&href),
            "missing detail link for {id} ({href})"
        );
    }
    let head: String = token.chars().take(4).collect();
    let tail: String = token.chars().skip(token.len() - 4).collect();
    assert!(
        html.contains(&format!("{head}…{tail}")),
        "masked token preview should appear (first 4 + last 4)"
    );
    assert!(
        !html.contains(&token),
        "FULL sub_token leaked into the list page"
    );
    assert_eq!(
        html.matches(r#"<td class="num"><b>1</b></td>"#).count(),
        3,
        "each user row should show one granted server"
    );
}

#[tokio::test]
async fn admin_users_href_url_encodes_special_chars() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_user(&User {
            id: UserId("weird/id?x=1 #frag".into()),
            uuid: "00000000-0000-0000-0000-000000000099".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();

    let html = fetch_html(router(s), "/admin/users").await;

    assert!(
        html.contains("href=\"/admin/users/weird%2Fid%3Fx%3D1%20%23frag\""),
        "href must percent-encode `/`, `?`, `=`, ` `, `#` (snippet around href: {:?})",
        html.split("ed-server__cta").next().unwrap_or("?")
    );
    assert!(
        !html.contains("href=\"/admin/users/weird/id?x=1 #frag\""),
        "raw, unescaped id leaked into href"
    );
}

#[tokio::test]
async fn admin_users_list_deck_mentions_public_app_config_endpoint() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;

    let html = fetch_html(router(s), "/admin/users").await;
    assert!(
        (html.contains("/api/v1/app/config/&lt;device_id&gt;")
            || html.contains("/api/v1/app/config/<device_id>"))
            && !html.contains("ninitux.com"),
        "users-list deck must mention the app config URL shape without an owner domain"
    );
}

#[tokio::test]
async fn admin_users_renders_search_form_before_add_user_form() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_user(&vpnctl_core::User {
            id: vpnctl_core::UserId("seed".into()),
            uuid: "11111111-1111-1111-1111-111111111111".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: Some("seed-token".into()),
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
    let app = router(st);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/admin/users")
                .header("host", "localhost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let html = std::str::from_utf8(&body).unwrap();

    let search_idx = html
        .find(r#"method="get" action="/admin/users""#)
        .expect("search form (method=get) missing");
    let add_idx = html
        .find(r#"method="post" action="/admin/users""#)
        .expect("add-user form (method=post) missing");
    assert!(
        search_idx < add_idx,
        "search form (at {search_idx}) must appear BEFORE add-user form (at {add_idx}) — \
         else accidental Enter from search-flow creates a user (Pavel-2026-05-19 bug)"
    );
    assert!(
        html.contains("border-left: 1px dashed var(--acc)"),
        "add-user form must use a dashed accent divider"
    );
}

#[tokio::test]
async fn admin_users_filters_by_server_grant_and_preserves_search_and_sort() {
    use vpnctl_core::ServerId;
    use vpnctl_inventory::ServerRole;

    fn rows(html: &str) -> &str {
        let (_, table) = html.split_once("id=\"users-grid\"").expect("users table");
        let (_, tbody) = table.split_once("<tbody>").expect("table body");
        tbody.split_once("</tbody>").expect("end of table body").0
    }

    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 3, 4, &[(0, 0), (1, 0), (1, 1), (2, 1)]).await;
    s.inv
        .set_server_role(&ServerId("s2".into()), ServerRole::WorkloadOnly)
        .await
        .unwrap();
    s.inv
        .set_server_display_name(&ServerId("s0".into()), Some("North & West"))
        .await
        .unwrap();
    s.inv
        .set_user_disabled(&UserId("u1".into()), true)
        .await
        .unwrap();

    let app = router(s);
    let html = fetch_html(app.clone(), "/admin/users?sort=id-desc&server=s0").await;
    assert!(html.contains("name=\"server\""));
    assert!(html.contains("<option value=\"s0\" selected>North &amp; West · s0</option>"));
    assert!(!html.contains("<option value=\"s2\""));
    let filtered = rows(&html);
    assert!(
        filtered.find(">u1<").expect("disabled grantee shown") < filtered.find(">u0<").unwrap()
    );
    assert!(!filtered.contains(">u2<") && !filtered.contains(">u3<"));
    let u1_row = filtered
        .split("</tr>")
        .find(|row| row.contains(">u1<"))
        .expect("u1 row");
    assert!(u1_row.contains(r#"<td class="num"><b>2</b></td>"#));

    let html = fetch_html(app.clone(), "/admin/users?sort=id-desc&q=u1&server=s0").await;
    assert!(rows(&html).contains(">u1<") && !rows(&html).contains(">u0<"));
    assert!(html.contains("name=\"sort\" value=\"id-desc\""));
    assert!(html.contains("href=\"/admin/users?sort=id&amp;q=u1&amp;server=s0\""));
    assert!(html.contains("href=\"/admin/users?sort=id-desc\""));

    let html = fetch_html(app, "/admin/users?sort=id-desc&server=").await;
    let unfiltered = rows(&html);
    assert_eq!(unfiltered.matches("</tr>").count(), 4);
    assert!(unfiltered.find(">u3<").unwrap() < unfiltered.find(">u0<").unwrap());
}

#[tokio::test]
async fn admin_users_server_filter_shows_empty_and_unavailable_states() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 2, 1, &[(0, 0)]).await;
    let app = router(s);

    let html = fetch_html(app.clone(), "/admin/users?server=s1").await;
    assert!(html.contains("No users match the selected filters."));
    assert!(html.contains("<option value=\"s1\" selected>"));
    assert!(!html.contains("id=\"users-grid\""));

    let html = fetch_html(app, "/admin/users?server=removed%26node").await;
    assert!(html.contains("The selected server is unavailable."));
    assert!(html.contains(
        "<option value=\"removed&amp;node\" selected>Unavailable server · removed&amp;node</option>"
    ));
    assert!(!html.contains("id=\"users-grid\""));
}

#[tokio::test]
async fn admin_users_selected_server_scopes_traffic_sort_links_and_presence() {
    use vpnctl_core::ServerId;
    use vpnctl_inventory::VpnStatsDelta;
    use vpnctld::clash_api::{Connection, ConnectionMeta, Snapshot};

    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(
        &s.inv,
        2,
        3,
        &[(0, 0), (1, 0), (2, 0), (0, 1), (1, 1), (2, 1)],
    )
    .await;

    for (id, traffic, connected) in [
        ("s0", [4096, 0, 2048], vec!["u0"]),
        ("s1", [1024, 16384, 32768], vec!["u0", "u0", "u1"]),
    ] {
        let server = ServerId(id.into());
        let deltas: Vec<_> = traffic
            .into_iter()
            .enumerate()
            .filter(|(_, bytes)| *bytes > 0)
            .map(|(i, bytes)| VpnStatsDelta {
                user_id: Some(UserId(format!("u{i}"))),
                upload_bytes: 0,
                download_bytes: bytes,
                active_connections: 1,
            })
            .collect();
        s.inv.record_vpn_stats(&server, &deltas).await.unwrap();
        s.snapshot_cache.store(
            server,
            Snapshot {
                connections: connected
                    .into_iter()
                    .enumerate()
                    .map(|(i, user)| Connection {
                        id: i.to_string(),
                        upload: 0,
                        download: 0,
                        start: chrono::Utc::now().to_rfc3339(),
                        metadata: ConnectionMeta {
                            user: Some(user.to_owned()),
                            ..ConnectionMeta::default()
                        },
                    })
                    .collect(),
                ..Snapshot::default()
            },
        );
    }

    let app = router(s);
    let html = fetch_html(app.clone(), "/admin/users?sort=traffic&server=s0").await;
    let (_, table) = html.split_once("id=\"users-grid\"").unwrap();
    assert!(table.find(">u0<").unwrap() < table.find(">u2<").unwrap());
    assert!(table.find(">u2<").unwrap() < table.find(">u1<").unwrap());
    let u0 = table.split("</tr>").find(|r| r.contains(">u0<")).unwrap();
    let u1 = table.split("</tr>").find(|r| r.contains(">u1<")).unwrap();
    assert!(u0.contains("4.0 KiB"));
    assert!(u0.contains("online · 1 "));
    assert!(
        u1.contains("No user flows observed in sing-box")
            && !u1.contains("/admin/users/u1/traffic")
    );
    let traffic_href = u0
        .split("href=\"")
        .skip(1)
        .filter_map(|attrs| attrs.split_once('"').map(|(href, _)| href))
        .find(|href| href.starts_with("/admin/users/u0/traffic"))
        .expect("traffic link on the selected server");
    assert_eq!(
        traffic_href,
        "/admin/users/u0/traffic?vpn_window=24h&amp;vpn_server=s0"
    );
    let html = fetch_html(app.clone(), &traffic_href.replace("&amp;", "&")).await;
    assert!(html.contains(r#"name="vpn_window" value="24h""#));
    assert!(html.contains(r#"value="s0" selected"#));

    let html = fetch_html(app, "/admin/users?sort=traffic").await;
    let (_, table) = html.split_once("id=\"users-grid\"").unwrap();
    assert!(table.find(">u2<").unwrap() < table.find(">u1<").unwrap());
    assert!(table.find(">u1<").unwrap() < table.find(">u0<").unwrap());
    let u0 = table.split("</tr>").find(|r| r.contains(">u0<")).unwrap();
    assert!(u0.contains("5.0 KiB") && u0.contains("online · 3 "));
}

#[tokio::test]
async fn admin_user_create_happy_path() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    assert_eq!(s.inv.list_users().await.unwrap().len(), 0);

    let inv = s.inv.clone();
    let app = router(s);

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("id=alice"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::SEE_OTHER,
        "expected 303 redirect after create, got {:?}",
        resp.status()
    );
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/admin/users/alice",
        "redirect target must be the new user's detail page"
    );

    let user = inv
        .get_user(&UserId("alice".into()))
        .await
        .unwrap()
        .expect("user must be in inventory after create");
    assert_eq!(user.uuid.len(), 36, "uuid must be standard 36 chars");
    assert!(user.tuic_password.is_some(), "tuic_password must be minted");
    assert!(user.sub_token.is_some(), "sub_token backfilled by add_user");

    let entries = inv.recent_audit(10).await.unwrap();
    let add = entries
        .iter()
        .find(|e| e.action == "user.add")
        .expect("audit row for user.add missing");
    assert_eq!(add.actor, "admin");
    assert_eq!(add.target.as_deref(), Some("alice"));
    let payload = add.payload.as_ref().expect("payload must be present");
    // The UUID is a credential (R4-01): the row records that one was set.
    assert_eq!(payload["uuid_set"], serde_json::Value::Bool(true));
    assert!(payload.get("uuid").is_none());
}

#[tokio::test]
async fn admin_user_create_rejects_bad_id() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    for bad in [
        "alice with space",
        "alice/slash",
        "alice?query",
        "",
        "русский",
        "..",
        "user..name",
        ".leadingdot",
        "trailingdot.",
        "-leadingdash",
        "trailingdash-",
        "_leadingunderscore",
        "trailingunderscore_",
    ] {
        let body = format!("id={}", bad.replace(' ', "+"));
        let resp = app
            .clone()
            .oneshot(
                add_same_origin(
                    Request::builder()
                        .method("POST")
                        .uri("/admin/users")
                        .header("content-type", "application/x-www-form-urlencoded"),
                )
                .body(Body::from(body))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "id {bad:?} must be rejected, got {:?}",
            resp.status()
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.starts_with("vpnctl admin: invalid user id"),
            "400 body must start with the unified prefix, got: {text:?}"
        );
    }
}

#[tokio::test]
async fn admin_user_create_rejects_duplicate_id() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s);

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("id=u0"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "duplicate id must be 400, got {:?}",
        resp.status()
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.contains("already exists"),
        "duplicate body should mention 'already exists', got: {text:?}"
    );
    assert!(
        text.contains("pick a different id"),
        "duplicate body should suggest the fix, got: {text:?}"
    );
}

#[tokio::test]
async fn admin_users_page_renders_create_form() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/users").await;
    assert!(
        html.contains(r#"action="/admin/users""#),
        "form must POST to /admin/users"
    );
    assert!(
        html.contains(r#"name="id""#),
        "form must have a name=id input"
    );
    assert!(
        html.contains(">create<"),
        "submit button label drifted from 'create'"
    );
    assert!(
        html.contains("all keys are auto-generated"),
        "form helper drifted — should promise auto-gen so the operator doesn't go hunting"
    );
}

#[tokio::test]
async fn admin_user_delete_confirm_renders_form_with_match_id() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s);
    let html = fetch_html(app, "/admin/users/u0/delete-confirm").await;
    assert!(
        html.contains("delete forever"),
        "submit button label drifted"
    );
    assert!(
        html.contains(r#"action="/admin/users/u0/delete""#),
        "confirm form must POST to /admin/users/u0/delete"
    );
    assert!(html.contains(r#"name="confirm""#), "confirm input missing");
    assert!(html.contains(">u0<"), "operator must see what to type");
}

#[tokio::test]
async fn admin_user_delete_confirm_unknown_404() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let body = body_of(
        app,
        "GET",
        "/admin/users/no-such/delete-confirm",
        None,
        None,
    )
    .await;
    assert_eq!(body, "vpnctl admin: no such user 'no-such'\n");
}

#[tokio::test]
async fn admin_user_delete_happy_path() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;
    s.inv
        .log_sub_access(&UserId("u0".into()), "1.1.1.1", None, 200, 100)
        .await
        .unwrap();
    let inv = s.inv.clone();
    let app = router(s);

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/u0/delete")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("confirm=u0"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers().get("location").unwrap().to_str().unwrap(),
        "/admin/users",
        "redirect after delete must land on the users list"
    );

    assert!(
        inv.get_user(&UserId("u0".into())).await.unwrap().is_none(),
        "user must be removed"
    );
    assert_eq!(
        inv.servers_for_user(&UserId("u0".into()))
            .await
            .unwrap()
            .len(),
        0
    );
    let entries = inv.recent_audit(10).await.unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.action == "user.remove" && e.target.as_deref() == Some("u0")),
        "user.remove audit row missing"
    );
    let n = inv
        .distinct_ips_for_user(&UserId("u0".into()), 24)
        .await
        .unwrap();
    assert_eq!(
        n, 0,
        "deleted user's distinct IPs query returns 0 (FK was SET NULL — row survives orphaned)"
    );
}

#[tokio::test]
async fn admin_user_delete_mismatch_400() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let inv = s.inv.clone();
    let app = router(s);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/u0/delete")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("confirm=u1"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(inv.get_user(&UserId("u0".into())).await.unwrap().is_some());
}

#[tokio::test]
async fn admin_user_create_always_mints_server_generated_wireguard_pair() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from("id=alice"))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let u = inv
        .get_user(&UserId("alice".into()))
        .await
        .unwrap()
        .unwrap();
    let pk = u.wireguard_pubkey.as_deref().expect("pubkey auto-set");
    let priv_ = u.wireguard_private.as_deref().expect("private auto-set");
    assert_eq!(pk.len(), 44, "pubkey must be 44-char standard b64: {pk}");
    assert_eq!(priv_.len(), 44, "private must be 44-char standard b64");
    assert!(pk.ends_with('='));
    assert!(priv_.ends_with('='));
    assert_ne!(pk, priv_, "pub and priv must differ");
}

#[tokio::test]
async fn admin_user_create_ignores_stale_wireguard_pubkey_field() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let app = router(s);
    let attacker_pubkey = "AttackerKkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkAB=";
    let body = format!(
        "id=bob&wireguard_pubkey={}",
        attacker_pubkey.replace('=', "%3D")
    );
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(body))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let u = inv.get_user(&UserId("bob".into())).await.unwrap().unwrap();
    let pk = u.wireguard_pubkey.as_deref().unwrap();
    assert_ne!(
        pk, attacker_pubkey,
        "stale form field MUST be ignored; got {pk}"
    );
    assert!(u.wireguard_private.is_some(), "server-generated pair");
}

#[tokio::test]
async fn admin_users_page_form_is_one_field_one_button() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let html = fetch_html(app, "/admin/users").await;
    assert!(
        !html.contains(r#"name="wireguard_pubkey""#),
        "wireguard_pubkey input MUST NOT be in the creation form"
    );
    assert!(
        !html.contains(r#"name="gen_wireguard""#),
        "gen_wireguard checkbox MUST NOT be in the creation form"
    );
    assert!(
        html.contains("all keys are auto-generated"),
        "form helper must promise auto-gen so the operator doesn't go hunting for missing options"
    );
}

#[tokio::test]
async fn admin_users_search_filters_by_id_substring() {
    use vpnctl_core::{User, UserId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    for uid in ["alice", "bob", "alicia", "carol"] {
        s.inv
            .add_user(&User {
                id: UserId(uid.into()),
                uuid: format!("uuid-{uid}"),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
    }
    let app = router(s);
    let html = fetch_html(app, "/admin/users?q=ali").await;
    assert!(html.contains(">alice<"), "alice should appear");
    assert!(html.contains(">alicia<"), "alicia should appear");
    assert!(!html.contains(">bob<"), "bob must be filtered out");
    assert!(!html.contains(">carol<"), "carol must be filtered out");
    assert!(html.contains("showing 2 of 4"), "subset counter missing");
}

#[tokio::test]
async fn admin_users_sort_servers_orders_by_grants_count_ascending() {
    use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    for sid in ["s1", "s2", "s3"] {
        s.inv
            .add_server(&Server {
                id: ServerId(sid.into()),
                address: "203.0.113.7".into(),
                ssh_port: 22,
                ssh_user: "root".into(),
                kernels: vec![KernelId("sing-box".into())],
                enabled_protocols: vec![],
                trusted_host_fingerprint: None,
                hoster: "generic".into(),
                jump_via: None,
                usage_coefficient: 1.0,
            })
            .await
            .unwrap();
    }
    for uid in ["alice", "bob", "carol"] {
        s.inv
            .add_user(&User {
                id: UserId(uid.into()),
                uuid: format!("uuid-{uid}"),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
    }
    for sid in ["s1", "s2", "s3"] {
        s.inv
            .grant(&UserId("alice".into()), &ServerId(sid.into()))
            .await
            .unwrap();
    }
    s.inv
        .grant(&UserId("bob".into()), &ServerId("s1".into()))
        .await
        .unwrap();

    let html = fetch_html(router(s.clone()), "/admin/users?sort=servers").await;
    let pos_alice = html.find(">alice<").expect("alice rendered");
    let pos_bob = html.find(">bob<").expect("bob rendered");
    let pos_carol = html.find(">carol<").expect("carol rendered");
    assert!(
        pos_carol < pos_bob && pos_bob < pos_alice,
        "sort=servers (ascending) must render carol<bob<alice; got positions a={pos_alice} b={pos_bob} c={pos_carol}"
    );

    let html_desc = fetch_html(router(s), "/admin/users?sort=servers-desc").await;
    let pos_alice = html_desc.find(">alice<").expect("alice rendered");
    let pos_bob = html_desc.find(">bob<").expect("bob rendered");
    let pos_carol = html_desc.find(">carol<").expect("carol rendered");
    assert!(
        pos_alice < pos_bob && pos_bob < pos_carol,
        "sort=servers-desc (descending) must render alice<bob<carol; got positions a={pos_alice} b={pos_bob} c={pos_carol}"
    );
}

#[tokio::test]
async fn admin_users_sort_traffic_orders_by_24h_bytes_and_links_traffic_tab() {
    use vpnctl_core::{KernelId, Server, ServerId};
    use vpnctl_inventory::VpnStatsDelta;
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    s.inv
        .add_server(&Server {
            id: ServerId("s1".into()),
            address: "203.0.113.7".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    for uid in ["alice", "bob", "carol"] {
        s.inv
            .add_user(&User {
                id: UserId(uid.into()),
                uuid: format!("uuid-{uid}"),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
    }
    let delta = |uid: &str, bytes: u64| VpnStatsDelta {
        user_id: Some(UserId(uid.into())),
        upload_bytes: 0,
        download_bytes: bytes,
        active_connections: 1,
    };
    s.inv
        .record_vpn_stats(
            &ServerId("s1".into()),
            &[delta("alice", 1_000), delta("bob", 5_000_000)],
        )
        .await
        .unwrap();

    let html = fetch_html(router(s.clone()), "/admin/users?sort=traffic").await;
    let pos_alice = html.find(">alice<").expect("alice rendered");
    let pos_bob = html.find(">bob<").expect("bob rendered");
    let pos_carol = html.find(">carol<").expect("carol rendered");
    assert!(
        pos_bob < pos_alice && pos_alice < pos_carol,
        "sort=traffic must render bob<alice<carol; got a={pos_alice} b={pos_bob} c={pos_carol}"
    );
    assert!(
        html.contains("href=\"/admin/users/bob/traffic\""),
        "traffic cell must link straight to the user's traffic tab"
    );
    assert!(
        !html.contains("href=\"/admin/users/carol/traffic\""),
        "a user without traffic shows a dash, not a link"
    );
    assert!(html.contains("href=\"/admin/users?sort=traffic-asc\""));

    let html = fetch_html(router(s), "/admin/users?sort=traffic-asc&q=a").await;
    let pos_alice = html.find(">alice<").expect("alice rendered");
    let pos_carol = html.find(">carol<").expect("carol rendered");
    assert!(pos_alice < pos_carol);
    assert!(!html.contains(">bob<"));
    assert!(html.contains("href=\"/admin/users?sort=traffic&amp;q=a\""));
}

#[tokio::test]
async fn admin_users_shows_dates_in_msk_and_sorts_only_from_table_headers() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 2, &[]).await;
    let pool =
        sqlx::SqlitePool::connect(&format!("sqlite://{}", dir.path().join("inv.db").display()))
            .await
            .unwrap();
    sqlx::query("UPDATE users SET created_at = '2026-05-21T12:00:00.000Z' WHERE id = 'u0'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO sub_access_log (ts, user_id, ip, status, bytes)
         VALUES ('2026-05-22T09:30:00.000Z', 'u0', '1.1.1.1', 200, 100)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let html = fetch_html(router(s.clone()), "/admin/users").await;
    assert!(
        html.contains("2026-05-21 15:00 MSK"),
        "created column must show the creation instant in Moscow time"
    );
    assert!(
        html.contains("2026-05-22 12:30 MSK"),
        "last-activity column must show subscription access in Moscow time"
    );
    let (before_header, table) = html.split_once("<thead>").expect("users table header");
    let (headers, _) = table.split_once("</thead>").expect("end of users headers");
    for sort in [
        "id-desc",
        "created-desc",
        "activity-desc",
        "traffic",
        "servers-desc",
    ] {
        let link = format!("href=\"/admin/users?sort={sort}\"");
        assert!(headers.contains(&link), "missing sort link for {sort}");
    }
    assert!(!before_header.contains("href=\"/admin/users?sort="));
    assert_eq!(headers.matches("aria-sort=\"ascending\"").count(), 1);
    assert_eq!(
        headers.matches("aria-sort=\"none\"").count(),
        4,
        "only the user column drives the initial sort order"
    );
    assert!(headers.split("</th>").any(|header| {
        header.contains("aria-sort=\"ascending\"")
            && header.contains("href=\"/admin/users?sort=id-desc\"")
    }));

    let html = fetch_html(router(s), "/admin/users?sort=id-desc").await;
    assert!(html.find(">u1<").expect("u1 rendered") < html.find(">u0<").expect("u0 rendered"));
    assert!(html.split("</th>").any(|header| {
        header.contains("aria-sort=\"descending\"")
            && header.contains("href=\"/admin/users?sort=id\"")
    }));
}

#[tokio::test]
async fn admin_users_sort_created_respects_direction_ties_and_search() {
    use vpnctl_core::{User, UserId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    for uid in ["alice", "bob", "carol", "aaron"] {
        s.inv
            .add_user(&User {
                id: UserId(uid.into()),
                uuid: format!("uuid-{uid}"),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
    }
    let pool =
        sqlx::SqlitePool::connect(&format!("sqlite://{}", dir.path().join("inv.db").display()))
            .await
            .unwrap();
    for (uid, created) in [
        ("alice", "2026-03-01T00:00:00.000Z"),
        ("bob", "2026-03-01T00:00:00.000Z"),
        ("carol", "2026-02-01T00:00:00.000Z"),
        ("aaron", "2026-01-01T00:00:00.000Z"),
    ] {
        sqlx::query("UPDATE users SET created_at = ?1 WHERE id = ?2")
            .bind(created)
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
    }

    let html = fetch_html(router(s.clone()), "/admin/users?sort=created-desc").await;
    let order = |html: &str, id: &str| html.find(&format!(">{id}<"));
    let (alice, bob, carol, aaron) = (
        order(&html, "alice").expect("alice rendered"),
        order(&html, "bob").expect("bob rendered"),
        order(&html, "carol").expect("carol rendered"),
        order(&html, "aaron").expect("aaron rendered"),
    );
    assert!(
        alice < bob && bob < carol && carol < aaron,
        "created-desc must render newest first with id tie break; got alice={alice} bob={bob} carol={carol} aaron={aaron}"
    );
    assert!(
        html.contains("aria-sort=\"descending\""),
        "the active created header must expose aria-sort=descending"
    );

    let html = fetch_html(router(s.clone()), "/admin/users?sort=created").await;
    let (alice, bob, carol, aaron) = (
        order(&html, "alice").expect("alice rendered"),
        order(&html, "bob").expect("bob rendered"),
        order(&html, "carol").expect("carol rendered"),
        order(&html, "aaron").expect("aaron rendered"),
    );
    assert!(
        aaron < carol && carol < alice && alice < bob,
        "created ascending must render oldest first with id tie break; got alice={alice} bob={bob} carol={carol} aaron={aaron}"
    );
    assert!(
        html.contains("aria-sort=\"ascending\""),
        "the active created header must expose aria-sort=ascending"
    );

    let html = fetch_html(router(s), "/admin/users?sort=created-desc&q=car").await;
    assert!(
        html.contains(">carol<") && !html.contains(">alice<") && !html.contains(">bob<"),
        "created sort must preserve the q filter"
    );
    assert!(
        html.contains("href=\"/admin/users?sort=created&amp;q=car\""),
        "the opposite direction link must preserve the q filter"
    );
}

#[tokio::test]
async fn admin_users_sort_activity_keeps_missing_activity_last_in_both_directions() {
    use vpnctl_core::{User, UserId};
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    for uid in ["alice", "bob", "carol", "aaron"] {
        s.inv
            .add_user(&User {
                id: UserId(uid.into()),
                uuid: format!("uuid-{uid}"),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
    }
    let pool =
        sqlx::SqlitePool::connect(&format!("sqlite://{}", dir.path().join("inv.db").display()))
            .await
            .unwrap();
    for (uid, ts) in [
        ("alice", "2026-09-01T10:00:00.000Z"),
        ("bob", "2026-09-01T10:00:00.000Z"),
        ("carol", "2026-09-02T10:00:00.000Z"),
    ] {
        sqlx::query(
            "INSERT INTO sub_access_log (ts, user_id, ip, status, bytes)
             VALUES (?1, ?2, '1.1.1.1', 200, 100)",
        )
        .bind(ts)
        .bind(uid)
        .execute(&pool)
        .await
        .unwrap();
    }

    let html = fetch_html(router(s.clone()), "/admin/users?sort=activity-desc").await;
    let order = |html: &str, id: &str| html.find(&format!(">{id}<"));
    let (alice, bob, carol, aaron) = (
        order(&html, "alice").expect("alice rendered"),
        order(&html, "bob").expect("bob rendered"),
        order(&html, "carol").expect("carol rendered"),
        order(&html, "aaron").expect("aaron rendered"),
    );
    assert!(
        carol < alice && alice < bob && bob < aaron,
        "activity-desc must render newest first, id-tie alice<bob, and no-activity aaron last; got alice={alice} bob={bob} carol={carol} aaron={aaron}"
    );

    let html = fetch_html(router(s), "/admin/users?sort=activity").await;
    let (alice, bob, carol, aaron) = (
        order(&html, "alice").expect("alice rendered"),
        order(&html, "bob").expect("bob rendered"),
        order(&html, "carol").expect("carol rendered"),
        order(&html, "aaron").expect("aaron rendered"),
    );
    assert!(
        alice < bob && bob < carol && carol < aaron,
        "activity ascending must render oldest first with id tie break and keep no-activity aaron last; got alice={alice} bob={bob} carol={carol} aaron={aaron}"
    );
}

#[tokio::test]
async fn user_disable_then_enable_round_trip_flips_flag_and_audits() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    st.inv
        .add_user(&User {
            id: UserId("toggleable".into()),
            uuid: "00000000-0000-0000-0000-000000000061".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
    let app = router(st.clone());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/toggleable/disable")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let u = st
        .inv
        .get_user(&UserId("toggleable".into()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        u.disabled,
        "disabled flag must be true after POST .../disable"
    );
    let audit = st.inv.recent_audit(10).await.unwrap();
    assert!(
        audit.iter().any(|e| e.action == "user.disable"),
        "audit must contain user.disable row"
    );

    let pre = st.inv.recent_audit(10).await.unwrap().len();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/toggleable/disable")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let post = st.inv.recent_audit(10).await.unwrap().len();
    assert_eq!(
        pre, post,
        "no-op re-disable must NOT write audit (audit-on-actual-mutation contract)"
    );

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/toggleable/enable")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let u = st
        .inv
        .get_user(&UserId("toggleable".into()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        !u.disabled,
        "disabled flag must be false after POST .../enable"
    );
    let audit = st.inv.recent_audit(20).await.unwrap();
    assert!(
        audit.iter().any(|e| e.action == "user.enable"),
        "audit must contain user.enable row after the flip"
    );
}

#[tokio::test]
async fn user_create_audit_payload_includes_wg_keypair_provenance_and_pubkey_set() {
    let dir = TempDir::new().unwrap();
    let st = state(&dir).await;
    let app = router(st.clone());
    let _ = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from("id=alice"))
                .unwrap(),
        )
        .await
        .unwrap();
    let audit = st.inv.recent_audit(20).await.unwrap();
    let row = audit
        .iter()
        .find(|e| e.action == "user.add" && e.target.as_deref() == Some("alice"))
        .expect("user.add audit row must exist for alice");
    let payload = row.payload.as_ref().expect("payload required");
    assert_eq!(payload["uuid_set"], true);
    assert!(payload.get("uuid").is_none());
    let user = st
        .inv
        .get_user(&vpnctl_core::UserId("alice".into()))
        .await
        .unwrap()
        .unwrap();
    assert!(!payload.to_string().contains(&user.uuid));
    assert_eq!(
        payload.get("wg_pubkey_set").and_then(|v| v.as_bool()),
        Some(true),
        "web-create must report wg_pubkey_set=true (always generates a pair)"
    );
    assert_eq!(
        payload
            .get("wg_keypair_provenance")
            .and_then(|v| v.as_str()),
        Some("server-generated"),
        "web-create must report wg_keypair_provenance=server-generated"
    );
}

#[tokio::test]
async fn user_disable_unknown_user_returns_404() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/users/no-such/disable")
                .header("Origin", "http://127.0.0.1")
                .header("Host", "127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sharing_page_lists_all_flagged_users_and_filters() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 7, &[(0, 0)]).await;
    for i in 0..7 {
        s.inv
            .record_user_ip_concurrency(&[(UserId(format!("u{i}")), if i == 0 { 4 } else { 3 })])
            .await
            .unwrap();
    }
    let app = router(s);

    let all = fetch_html(app.clone(), "/admin/sharing").await;
    assert!(all.contains("Sharing-risk review"), "{all}");
    assert!(
        all.contains("heuristic, not a probability"),
        "the score must not be presented as a probability: {all}"
    );
    assert!(
        all.contains(r#"id="fleet-at-a-glance""#)
            && all.contains(r#"ed-tab--on" href="/admin/sharing""#)
            && all.contains(r#"href="/admin/overview""#)
            && all.contains(r#"href="/admin/activity""#),
        "sharing review must use the dashboard chrome and tab navigation: {all}"
    );
    for i in 0..7 {
        assert!(
            all.contains(&format!("/admin/users/u{i}/activity#source-ips")),
            "u{i} missing from full sharing page"
        );
    }

    let high = fetch_html(app.clone(), "/admin/sharing?level=high").await;
    assert!(
        high.contains("/admin/users/u0/activity#source-ips"),
        "{high}"
    );
    assert!(
        !high.contains("/admin/users/u1/activity#source-ips"),
        "{high}"
    );

    let search = fetch_html(app, "/admin/sharing?q=u3&min_score=40").await;
    assert!(
        search.contains("/admin/users/u3/activity#source-ips"),
        "{search}"
    );
    assert!(
        !search.contains("/admin/users/u2/activity#source-ips"),
        "{search}"
    );
}

#[tokio::test]
async fn sharing_page_invalid_or_empty_filters_stay_readable() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;
    s.inv
        .record_user_ip_concurrency(&[(UserId("u0".into()), 3)])
        .await
        .unwrap();
    let app = router(s);

    let invalid = fetch_html(app.clone(), "/admin/sharing?level=wat&min_score=wat").await;
    assert!(
        invalid.contains("/admin/users/u0/activity#source-ips"),
        "{invalid}"
    );

    let empty = fetch_html(app, "/admin/sharing?q=missing").await;
    assert!(
        empty.contains("No flagged users match these filters."),
        "{empty}"
    );
}

// ---- user admin-note contract -------------------------------------------------

fn form_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

async fn post_form(app: &axum::Router, path: &str, body: &str) -> (StatusCode, Option<String>) {
    let resp = app
        .clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(body.to_owned()))
            .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    (status, location)
}

/// Returns the raw (HTML-escaped) text between `<textarea name="admin_note">`
/// and its closing tag.
fn note_textarea(html: &str) -> String {
    let marker = if html.contains(r#"name="admin_note""#) {
        r#"name="admin_note""#
    } else {
        "name=admin_note"
    };
    let idx = html
        .find(marker)
        .unwrap_or_else(|| panic!("overview has no textarea {marker}"));
    let after_name = &html[idx + marker.len()..];
    let body_start = after_name
        .find('>')
        .expect("admin_note textarea start tag has no closing '>'")
        + 1;
    let body = &after_name[body_start..];
    let end = body
        .find("</textarea>")
        .expect("admin_note textarea has no closing tag");
    body[..end].to_owned()
}

async fn note_audit_rows(
    inv: &vpnctl_inventory::SqliteInventory,
) -> Vec<vpnctl_inventory::AuditEntry> {
    inv.recent_audit(200)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.action == "user.note.set")
        .collect()
}

#[tokio::test]
async fn admin_user_create_accepts_optional_admin_note() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let (status, _) = post_form(
        &app,
        "/admin/users",
        &format!("id=noted&admin_note={}", form_encode("vip customer")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "create with admin_note must still redirect with 303"
    );
    let html = fetch_html(app.clone(), "/admin/users/noted/overview").await;
    assert_eq!(
        note_textarea(&html),
        "vip customer",
        "note submitted on create must be the current note on the overview"
    );

    let (status, _) = post_form(&app, "/admin/users", "id=quiet").await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "create without admin_note must still redirect with 303"
    );
    let html = fetch_html(app, "/admin/users/quiet/overview").await;
    assert_eq!(
        note_textarea(&html),
        "",
        "create without admin_note must leave the note empty"
    );
}

#[tokio::test]
async fn recreated_user_does_not_inherit_the_deleted_users_note() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let app = router(s.clone());
    let (status, _) = post_form(&app, "/admin/users", "id=reused&admin_note=old+note").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    s.inv.remove_user(&UserId("reused".into())).await.unwrap();
    let (status, _) = post_form(&app, "/admin/users", "id=reused").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let html = fetch_html(app, "/admin/users/reused/overview").await;
    assert_eq!(note_textarea(&html), "");
}

#[tokio::test]
async fn admin_user_note_save_trims_outer_whitespace_and_normalizes_line_endings() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s);

    let (status, location) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode("  hello\r\nworld\rdone \n")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/admin/users/u0/overview#user-note"),
        "successful save must land on the note section of the overview"
    );

    let html = fetch_html(app, "/admin/users/u0/overview").await;
    assert_eq!(
        note_textarea(&html),
        "hello\nworld\ndone",
        "outer whitespace must be trimmed and CRLF/CR normalized to LF"
    );
}

#[tokio::test]
async fn admin_user_note_renders_current_value_as_escaped_plain_text() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s);

    let payload = "<script>alert(1)</script> & <b>x</b>";
    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(payload)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let html = fetch_html(app.clone(), "/admin/users/u0/overview").await;
    assert_eq!(
        note_textarea(&html),
        "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &lt;b&gt;x&lt;/b&gt;",
        "textarea content must be HTML-escaped plain text"
    );
    assert!(
        !html.contains(payload),
        "raw markup from the note leaked into the overview page"
    );
}

#[tokio::test]
async fn admin_user_note_empty_value_clears_the_note() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s);

    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode("temporary note")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let html = fetch_html(app.clone(), "/admin/users/u0/overview").await;
    assert_eq!(note_textarea(&html), "temporary note");

    let (status, location) = post_form(&app, "/admin/users/u0/note", "admin_note=").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/admin/users/u0/overview#user-note"),
        "clearing must redirect like any other successful save"
    );
    let html = fetch_html(app.clone(), "/admin/users/u0/overview").await;
    assert_eq!(note_textarea(&html), "", "empty value must clear the note");

    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode("second note")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode("   ")),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "whitespace-only notes trim to empty and are allowed"
    );
    let html = fetch_html(app, "/admin/users/u0/overview").await;
    assert_eq!(
        note_textarea(&html),
        "",
        "whitespace-only value must clear the note"
    );
}

#[tokio::test]
async fn admin_user_note_rejects_missing_nul_and_over_limit() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s);

    for body in ["", "other=1", "admin_note=abc%00def"] {
        let (status, _) = post_form(&app, "/admin/users/u0/note", body).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "note body {body:?} must be rejected with 400"
        );
    }

    let too_long = "я".repeat(2001);
    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(&too_long)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "2001 Unicode characters must be rejected (limit counts characters, not bytes)"
    );

    let at_limit = "🧭".repeat(2000);
    let (status, location) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(&at_limit)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SEE_OTHER,
        "2000 Unicode characters must be accepted"
    );
    assert_eq!(
        location.as_deref(),
        Some("/admin/users/u0/overview#user-note")
    );
    let html = fetch_html(app, "/admin/users/u0/overview").await;
    assert_eq!(note_textarea(&html), at_limit);
}

#[tokio::test]
async fn admin_user_note_unknown_user_returns_404() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);

    let (status, _) = post_form(&app, "/admin/users/no-such/note", "admin_note=hello").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admin_user_note_audit_writes_one_row_per_change_without_the_text() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let app = router(s.clone());

    let first = "audit-secret-alpha-51c0";
    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(first)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let rows = note_audit_rows(&s.inv).await;
    assert_eq!(
        rows.len(),
        1,
        "one changed note must write exactly one user.note.set row"
    );
    let payload = rows[0]
        .payload
        .as_ref()
        .expect("user.note.set row should carry a payload");
    let rendered = payload.to_string();
    assert!(
        !rendered.contains(first),
        "audit payload must not contain the note text, got: {rendered}"
    );

    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(first)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        note_audit_rows(&s.inv).await.len(),
        1,
        "saving the same note must not write another audit row"
    );

    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(&format!("  {first}  "))),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        note_audit_rows(&s.inv).await.len(),
        1,
        "a submission that normalizes to the current note is unchanged and must not write audit"
    );

    let second = "audit-secret-beta-9d2e";
    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(second)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        note_audit_rows(&s.inv).await.len(),
        2,
        "a changed note must write exactly one more audit row"
    );

    let (status, _) = post_form(&app, "/admin/users/u0/note", "admin_note=").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        note_audit_rows(&s.inv).await.len(),
        3,
        "clearing a set note must write one audit row"
    );

    let (status, _) = post_form(&app, "/admin/users/u0/note", "admin_note=").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        note_audit_rows(&s.inv).await.len(),
        3,
        "clearing an already empty note is unchanged and must not write audit"
    );
}

#[tokio::test]
async fn admin_user_note_does_not_leak_into_public_subscription() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 0, 1, &[]).await;
    let token = s
        .inv
        .get_user(&UserId("u0".into()))
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .expect("seed backfills a sub_token");
    let app = router(s);

    let note = "operator-only-note-4f8b1d";
    let (status, _) = post_form(
        &app,
        "/admin/users/u0/note",
        &format!("admin_note={}", form_encode(note)),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let overview = fetch_html(app.clone(), "/admin/users/u0/overview").await;
    assert_eq!(note_textarea(&overview), note);

    let sub = fetch_html(app, &format!("/sub/{token}")).await;
    assert!(
        !sub.contains(note),
        "operator-only note leaked into the user-facing subscription response"
    );
}

#[tokio::test]
async fn traffic_sort_orders_known_zero_and_leaves_missing_last_for_each_direction() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 4, &[(0, 0), (1, 0), (2, 0), (3, 0)]).await;
    s.inv
        .record_vpn_stats(
            &vpnctl_core::ServerId("s0".into()),
            &[
                vpnctl_inventory::VpnStatsDelta {
                    user_id: Some(UserId("u0".into())),
                    upload_bytes: 0,
                    download_bytes: 0,
                    active_connections: 3,
                },
                vpnctl_inventory::VpnStatsDelta {
                    user_id: Some(UserId("u1".into())),
                    upload_bytes: 7,
                    download_bytes: 0,
                    active_connections: 0,
                },
                vpnctl_inventory::VpnStatsDelta {
                    user_id: Some(UserId("u3".into())),
                    upload_bytes: 0,
                    download_bytes: 0,
                    active_connections: 0,
                },
            ],
        )
        .await
        .unwrap();
    let app = router(s);
    for (sort, order) in [
        ("traffic", ["u1", "u3", "u0", "u2"]),
        ("traffic-asc", ["u3", "u1", "u0", "u2"]),
    ] {
        let html = fetch_html(app.clone(), &format!("/admin/users?server=s0&sort={sort}")).await;
        let rows = html.split_once("id=\"users-grid\"").unwrap().1;
        let positions = order.map(|id| rows.find(&format!(">{id}<")).unwrap());
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            rows.contains(r#"href="/admin/users/u3/traffic?vpn_window=24h&amp;vpn_server=s0""#)
        );
        assert!(rows.contains(">0 B<"));
        assert!(!rows.contains("/admin/users/u0/traffic"));
        assert!(!rows.contains("/admin/users/u2/traffic"));
    }
}

#[tokio::test]
async fn users_russian_search_and_create_copy_does_not_focus_the_search_field() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 1, &[(0, 0)]).await;
    let html = fetch_html_with_cookie(router(s), "/admin/users?q=U0", "vpnctl_lang=ru").await;
    assert!(html.contains(r#"for="users-search">Поиск по ID пользователя"#));
    assert!(html.contains(r#"aria-describedby="users-search-help""#));
    assert!(html.contains(r#"id="users-search-help">Весь ID или его часть</span>"#));
    assert!(html.contains(r#"name="q" value="U0""#));
    assert!(html.contains("ID нового пользователя"));
    assert!(html.contains("Создать пользователя"));
    assert!(html.contains("Проверено 0 из 1"));
    assert!(html.contains("Открыть пользователя"));
    assert!(!html.contains("autofocus"));
    assert!(!html.contains("подстрока user id"));
}
