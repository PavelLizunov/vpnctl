//! Reject stale server forms before a handler can enqueue work or edit
//! configuration. The scheduler and the operation lock also guard non-HTTP paths.
use std::collections::HashMap;

use axum::RequestExt;
use axum::extract::{MatchedPath, Path, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use vpnctl_core::ServerId;

use super::helpers::{bad_request, error_resp, internal_error};
use crate::AppState;
use crate::i18n::{Locale, tr};

pub(crate) async fn check(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    // Match router templates, never the raw (possibly encoded) request URI.
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("", MatchedPath::as_str);
    let stream = route.ends_with("/sse");
    let guarded = (route.starts_with("/admin/servers/{id}/")
        || route.starts_with("/admin/servers/{sid}/"))
        && route != "/admin/servers/{id}/maintenance"
        && (request.method() == Method::POST || stream);
    if guarded {
        let Ok(Path(params)) = request
            .extract_parts::<Path<HashMap<String, String>>>()
            .await
        else {
            return bad_request("Invalid server");
        };
        let Some(id) = params.get("id").or_else(|| params.get("sid")) else {
            return bad_request("Missing server");
        };
        match state.inv.maintenance_paused(&ServerId(id.clone())).await {
            Ok(false) => {}
            Ok(true) => {
                // Consume even a denied start ticket. Reconnecting the stream
                // after resume must not start the previously rejected operation.
                if stream
                    && let Some(response) = super::legacy::refuse_without_ticket(request.uri())
                {
                    return response;
                }
                let lang = Locale::from_request(request.headers());
                return error_resp(
                    StatusCode::CONFLICT,
                    tr(
                        lang,
                        "Maintenance is paused. Resume it on the server page before continuing.",
                        "Обслуживание приостановлено. Сначала возобновите его на странице сервера.",
                    ),
                );
            }
            Err(e) => return internal_error(e.into()),
        }
    }
    next.run(request).await
}
