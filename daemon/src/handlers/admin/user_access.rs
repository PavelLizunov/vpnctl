use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};

use super::grant_targets;
use super::helpers::{bad_request, internal_error, not_found, user_not_found};
use super::legacy::spawn_user_servers_redeploy;
use crate::AppState;
use crate::http_util::path_segment_encode;

enum AccessPage {
    User,
    Server,
}

enum Change {
    Grant,
    Revoke,
}

pub(crate) async fn user_grant_server(
    State(state): State<AppState>,
    Path((user_id, server_id)): Path<(String, String)>,
) -> Response {
    change_access(&state, user_id, server_id, AccessPage::User, Change::Grant)
        .await
        .into_response()
}

pub(crate) async fn user_revoke_server(
    State(state): State<AppState>,
    Path((user_id, server_id)): Path<(String, String)>,
) -> Response {
    change_access(&state, user_id, server_id, AccessPage::User, Change::Revoke)
        .await
        .into_response()
}

pub(crate) async fn server_grant_user(
    State(state): State<AppState>,
    Path((server_id, user_id)): Path<(String, String)>,
) -> Response {
    change_access(
        &state,
        user_id,
        server_id,
        AccessPage::Server,
        Change::Grant,
    )
    .await
    .into_response()
}

pub(crate) async fn server_revoke_user(
    State(state): State<AppState>,
    Path((server_id, user_id)): Path<(String, String)>,
) -> Response {
    change_access(
        &state,
        user_id,
        server_id,
        AccessPage::Server,
        Change::Revoke,
    )
    .await
    .into_response()
}

pub(crate) async fn server_grant_user_form(
    State(state): State<AppState>,
    Path(server_id_str): Path<String>,
    body: String,
) -> Response {
    let Some(user_id) = crate::http_util::form_field(&body, "user_id") else {
        return bad_request("missing form field 'user_id'");
    };
    let user_id = user_id.trim().to_string();
    if user_id.is_empty() {
        return bad_request("empty 'user_id'");
    }
    server_grant_user(State(state), Path((server_id_str, user_id))).await
}

async fn change_access(
    state: &AppState,
    user_id: String,
    server_id: String,
    page: AccessPage,
    change: Change,
) -> Result<Redirect, Response> {
    let uid = vpnctl_core::UserId(user_id);
    let sid = vpnctl_core::ServerId(server_id);
    let db_error = |err| internal_error(anyhow::Error::new(err));
    let check_user = async {
        state
            .inv
            .get_user(&uid)
            .await
            .map_err(db_error)?
            .map(|_| ())
            .ok_or_else(|| user_not_found(&uid.0))
    };
    let fetch_server = async {
        state
            .inv
            .get_server(&sid)
            .await
            .map_err(db_error)?
            .ok_or_else(|| not_found(&format!("no such server '{}'", sid.0)))
    };

    // Preserve which missing resource is reported first on each page.
    let (server, source, redirect) = match page {
        AccessPage::User => {
            check_user.await?;
            (
                fetch_server.await?,
                "user-detail",
                format!("/admin/users/{}/access", path_segment_encode(&uid.0)),
            )
        }
        AccessPage::Server => {
            let server = fetch_server.await?;
            check_user.await?;
            (
                server,
                "server-detail",
                format!("/admin/servers/{}/grants", path_segment_encode(&sid.0)),
            )
        }
    };

    let (changed, action) = match change {
        Change::Grant => {
            // Do not reinsert an observed grant if a concurrent revoke wins.
            // A no-op stays idempotent even after an SSH check goes stale.
            let granted = state.inv.servers_for_user(&uid).await.map_err(db_error)?;
            if granted.iter().any(|s| s.id == sid) {
                return Ok(Redirect::to(&redirect));
            }
            let readiness = grant_targets::read(state, &server).await;
            if !readiness.is_eligible() {
                return Err(bad_request(&grant_targets::blocked_message(
                    &server, readiness,
                )));
            }
            let changed = state
                .inv
                .grant_audited(&uid, &sid, "admin", source)
                .await
                .map_err(|err| match err {
                    vpnctl_inventory::SqliteInventoryError::Invalid(message) => {
                        bad_request(&message)
                    }
                    other => db_error(other),
                })?;
            (changed, "user.grant")
        }
        Change::Revoke => {
            let changed = state
                .inv
                .revoke_audited(&uid, &sid, "admin", source)
                .await
                .map_err(db_error)?;
            (changed, "user.revoke")
        }
    };
    if changed {
        spawn_user_servers_redeploy(state, vec![server], uid.0, action);
    }
    Ok(Redirect::to(&redirect))
}
