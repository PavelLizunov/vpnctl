use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Redirect, Response};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use maud::{Markup, html};
use ring::hmac;
use subtle::ConstantTimeEq;
use vpnctl_core::{Server, ServerId};
use vpnctl_inventory::SqliteInventoryError;

use super::super::helpers::{bad_request, error_resp, not_found};
use crate::AppState;
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};
use crate::wizard_bootstrap::DeployGuard;

pub(crate) fn paused_label(lang: Locale) -> &'static str {
    tr(lang, "Maintenance paused", "Обслуживание приостановлено")
}

fn unavailable(lang: Locale) -> Response {
    error_resp(
        StatusCode::INTERNAL_SERVER_ERROR,
        tr(
            lang,
            "Could not confirm the maintenance status. Reload the server page.",
            "Не удалось проверить состояние обслуживания. Обновите страницу сервера.",
        ),
    )
}

fn ssh_identity(server: &Server) -> serde_json::Value {
    serde_json::json!([
        server.id,
        server.address,
        server.ssh_port,
        server.ssh_user,
        server.trusted_host_fingerprint,
        server.jump_via,
    ])
}

async fn gateway(
    state: &AppState,
    server: &Server,
) -> Result<Option<Server>, SqliteInventoryError> {
    match &server.jump_via {
        Some(id) => state.inv.get_server(id).await,
        None => Ok(None),
    }
}

// The last pause also invalidates a form after a full pause/resume cycle.
async fn revision(
    state: &AppState,
    server: &Server,
    jump: Option<&Server>,
    paused: bool,
) -> Result<String, SqliteInventoryError> {
    let last_pause = state
        .inv
        .latest_audit_for_target_action(&server.id.0, "server.maintenance.pause")
        .await?
        .map(|event| event.id);
    let data = serde_json::json!([
        "vpnctl.admin.maintenance.v1",
        ssh_identity(server),
        jump.map(ssh_identity),
        paused,
        last_pause,
    ]);
    let key = hmac::Key::new(hmac::HMAC_SHA256, state.admin_session_secret.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(hmac::sign(&key, data.to_string().as_bytes())))
}

pub(crate) async fn section(
    state: &AppState,
    server: &Server,
    paused: bool,
    lang: Locale,
) -> Result<Markup, Response> {
    let jump = gateway(state, server)
        .await
        .map_err(|_| unavailable(lang))?;
    let needs_deploy = !paused
        && state
            .inv
            .resume_needs_deploy(&server.id)
            .await
            .map_err(|_| unavailable(lang))?;
    let revision = revision(state, server, jump.as_ref(), paused)
        .await
        .map_err(|_| unavailable(lang))?;
    let id = path_segment_encode(&server.id.0);
    Ok(html! {
        section.ed-card id="maintenance" {
            @if paused {
                h2 { (paused_label(lang)) }
                p { (tr(lang,
                    "The panel will try to sign in using the saved route and verify the server key. Checks and updates will resume only if both succeed. Protocols will stay hidden and access will stay unchanged.",
                    "Панель попробует войти на сервер по сохранённому маршруту и сверит его ключ. Проверки и обновления возобновятся только при успешном входе и совпадении ключа. Протоколы останутся скрытыми, права доступа не изменятся.")) }
            } @else {
                h2 { (tr(lang, "Checks and updates are enabled", "Проверки и обновления включены")) }
                @if needs_deploy {
                    p { (tr(lang,
                        "Apply the saved configuration before publishing protocols again. Changes made while maintenance was paused have not reached the server yet.",
                        "Примените настройки, прежде чем возвращать протоколы в подписки. Изменения, внесённые во время паузы, ещё не попали на сервер.")) }
                }
                p { (tr(lang,
                    "Pausing stops new checks and updates. Checks already running may finish. Access and history are preserved. The server keeps running and the rental continues. Access changes will only take effect there after you resume and apply the configuration.",
                    "На паузе панель пропускает сервер при проверках и обновлениях. Начатые проверки могут завершиться. История и права доступа сохранятся. Сервер продолжит работать, аренда сохранится. Изменения прав вступят в силу на нём после возобновления обслуживания и применения настроек.")) }
            }
            form method="post" action=(format!("/admin/servers/{id}/maintenance")) {
                input type="hidden" name="revision" value=(revision);
                input type="hidden" name="action" value=(if paused { "resume" } else { "pause" });
                @if paused {
                    button.ed-abtn.ed-abtn--recovery type="submit" {
                        (tr(lang, "Verify access and resume", "Проверить доступ и возобновить обслуживание"))
                    }
                } @else {
                    button.ed-abtn.ed-abtn--secondary type="submit" {
                        (tr(lang, "Pause checks and updates", "Приостановить проверки и обновления"))
                    }
                }
            }
        }
    })
}

fn submission(body: &[u8]) -> Option<(bool, String)> {
    let (mut pause, mut revision) = (None, None);
    for (key, value) in url::form_urlencoded::parse(body) {
        match key.as_ref() {
            "action" if pause.is_none() => {
                pause = Some(match value.as_ref() {
                    "pause" => true,
                    "resume" => false,
                    _ => return None,
                })
            }
            "revision" if revision.is_none() && !value.is_empty() => {
                revision = Some(value.into_owned())
            }
            _ => return None,
        }
    }
    Some((pause?, revision?))
}

pub(crate) async fn server_maintenance(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Redirect, Response> {
    let lang = Locale::from_request(&headers);
    let (pause, expected) = submission(&body).ok_or_else(|| {
        bad_request(tr(
            lang,
            "Choose pause or resume on the server page.",
            "На странице сервера выберите паузу или возобновление обслуживания.",
        ))
    })?;
    let _guard = DeployGuard::try_acquire(&id).ok_or_else(|| {
        error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "Another operation is running on the server. Try again later.",
                "На сервере уже выполняется другая операция. Повторите попытку позже.",
            ),
        )
    })?;
    let sid = ServerId(id);
    let server = state
        .inv
        .get_server(&sid)
        .await
        .map_err(|_| unavailable(lang))?
        .ok_or_else(|| not_found(tr(lang, "Server not found.", "Сервер не найден.")))?;
    let paused = state
        .inv
        .maintenance_paused(&sid)
        .await
        .map_err(|_| unavailable(lang))?;
    let stale = || {
        error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "The server or its maintenance status changed. Reload the server page.",
                "Настройки сервера или состояние обслуживания изменились. Обновите страницу сервера.",
            ),
        )
    };
    // Sign, verify and commit the very same snapshot of both endpoints.
    let jump = gateway(&state, &server)
        .await
        .map_err(|_| unavailable(lang))?;
    let current = revision(&state, &server, jump.as_ref(), paused)
        .await
        .map_err(|_| unavailable(lang))?;
    if pause == paused || !bool::from(current.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(stale());
    }
    if !pause
        && !crate::ssh_access::verify_resume(
            &state.inv,
            &crate::app::deploy_key_path(),
            &server,
            jump.as_ref(),
        )
        .await
    {
        return Err(error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "Could not verify access with the saved server key. Maintenance remains paused. Check the server in the hosting provider’s console.",
                "Не удалось подтвердить доступ с сохранённым ключом сервера. Пауза сохранена. Проверьте сервер в панели хостера.",
            ),
        ));
    }
    match state
        .inv
        .set_maintenance_paused_as("admin", &server, jump.as_ref(), pause)
        .await
    {
        Ok(true) => Ok(Redirect::to(&format!(
            "/admin/servers/{}/setup#maintenance",
            path_segment_encode(&sid.0)
        ))),
        Err(SqliteInventoryError::Invalid(_)) if pause => Err(error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "Could not pause maintenance. Reload the server page and check the protocols, routes, notifications, and replacement settings.",
                "Не удалось приостановить обслуживание. Обновите страницу сервера и проверьте протоколы, маршруты, уведомления и настройки замены.",
            ),
        )),
        Ok(false) | Err(SqliteInventoryError::Invalid(_)) => Err(stale()),
        Err(_) => Err(unavailable(lang)),
    }
}

#[cfg(test)]
#[tokio::test]
async fn stale_form_cannot_pause_the_server_again_after_resume() -> anyhow::Result<()> {
    use axum::response::IntoResponse;
    let dir = tempfile::tempdir()?;
    let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db")).await?;
    let (state, _writer) =
        crate::app::make_app_state_for_tests(inv.clone(), crate::app::build_registry()?.into());
    let server = Server {
        id: ServerId("maintenance-test".into()),
        address: "192.0.2.1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![],
        enabled_protocols: vec![],
        trusted_host_fingerprint: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await?;
    let send = |body: String| {
        server_maintenance(
            State(state.clone()),
            Path(server.id.0.clone()),
            HeaderMap::new(),
            body.into(),
        )
    };
    let pause = format!(
        "action=pause&revision={}",
        revision(&state, &server, None, false).await?
    );
    assert_eq!(
        send(pause.clone()).await.into_response().status(),
        StatusCode::SEE_OTHER
    );
    assert!(inv.maintenance_paused(&server.id).await?);
    inv.set_maintenance_paused_as("fixture", &server, None, false)
        .await?;
    assert_eq!(
        send(pause).await.into_response().status(),
        StatusCode::CONFLICT
    );
    assert!(!inv.maintenance_paused(&server.id).await?);
    Ok(())
}
