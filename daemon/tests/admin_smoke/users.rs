use axum::body::Body;
use axum::http::{Request, StatusCode};

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{User, UserId};
use vpnctld::router;

use super::common::*;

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
