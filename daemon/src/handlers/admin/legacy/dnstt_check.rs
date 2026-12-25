use std::convert::Infallible;
use std::future::Future;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio_stream::wrappers::ReceiverStream;
use vpnctl_core::{ProtocolId, ServerId};
use vpnctl_inventory::{AssuranceState, ProtocolAssuranceSample};

use crate::AppState;
use crate::handlers::admin::helpers::{error_resp, internal_error, not_found};
use crate::i18n::{Locale, tr};

pub(crate) async fn dnstt_check(
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Response {
    if let Some(response) = super::sse_ticket::refuse_without_ticket(&uri) {
        return response;
    }
    let lang = Locale::from_request(&headers);
    let Some(runner) = state.dnstt_check_runner.clone() else {
        return not_found(tr(
            lang,
            "DNSTT transfer check is not configured.",
            "Проверка DNSTT не настроена.",
        ));
    };
    let sid = ServerId(id);
    let server = match state.inv.get_server(&sid).await {
        Ok(Some(server)) => server,
        Ok(None) => return not_found(tr(lang, "VPN server not found.", "VPN-сервер не найден.")),
        Err(error) => return internal_error(error.into()),
    };
    let protocol = ProtocolId("dnstt".into());
    if !server.enabled_protocols.contains(&protocol) {
        return error_resp(
            StatusCode::BAD_REQUEST,
            tr(
                lang,
                "DNSTT is disabled on this server.",
                "DNSTT выключен на этом сервере.",
            ),
        );
    }
    let Some(guard) = crate::wizard_bootstrap::DeployGuard::try_acquire(&sid.0) else {
        return error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "An operation is already running on this server.",
                "На сервере уже выполняется операция.",
            ),
        );
    };
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let sample = async {
            let registered = state
                .registry
                .protocol(&protocol)
                .ok_or_else(|| anyhow::anyhow!("DNSTT is not registered"))?;
            crate::protocol_assurance_poller::sample_dnstt_on_demand(&server, registered, &runner)
                .await
        };
        let event = match run_check(&state, &server, &protocol, sample, lang).await {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(target: "vpnctld::assurance", server = %sid, %error, "manual DNSTT check could not be recorded");
                Event::default().event("error").data(json!({
                    "message": tr(lang, "Could not record the DNSTT check.", "Не удалось сохранить результат проверки DNSTT."),
                }).to_string())
            }
        };
        drop(guard);
        let _ = sender.send(Ok::<_, Infallible>(event)).await;
    });
    Sse::new(ReceiverStream::new(receiver))
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn run_check(
    state: &AppState,
    server: &vpnctl_core::Server,
    protocol_id: &ProtocolId,
    sample: impl Future<Output = anyhow::Result<ProtocolAssuranceSample>>,
    lang: Locale,
) -> anyhow::Result<Event> {
    let sid = &server.id;
    let revision = state.inv.deploy_input_revision(sid).await?;
    let current = state.inv.get_server(sid).await?;
    anyhow::ensure!(
        current.is_some_and(|current| current.address == server.address
            && current.enabled_protocols.contains(protocol_id)),
        "DNSTT check target changed"
    );
    let sample = sample.await?;
    anyhow::ensure!(
        state.inv.deploy_input_revision(sid).await? == revision,
        "DNSTT check inputs changed"
    );
    state.inv.record_protocol_assurance_sample(&sample).await?;
    if let Err(error) = state
        .inv
        .audit(
            "admin",
            "server.dnstt.check",
            Some(&sid.0),
            Some(&json!({
                "stage": sample.stage.as_str(),
                "state": sample.state.as_str(),
                "failure_code": sample.failure_code,
            })),
        )
        .await
    {
        tracing::warn!(target: "vpnctld::assurance", server = %sid, %error, "manual DNSTT audit write failed");
    }
    let message = match sample.state {
        AssuranceState::Verified => tr(
            lang,
            "DNSTT transfer verified.",
            "Передача через DNSTT подтверждена.",
        ),
        AssuranceState::Blocked | AssuranceState::Degraded => tr(
            lang,
            "The DNSTT transfer check failed.",
            "Проверка передачи через DNSTT завершилась ошибкой.",
        ),
        _ => tr(
            lang,
            "The DNSTT check could not verify a transfer.",
            "Проверка не смогла подтвердить передачу через DNSTT.",
        ),
    };
    Ok(Event::default().event("ok").data(
        json!({
            "message": message,
        })
        .to_string(),
    ))
}
