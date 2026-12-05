use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
use vpnctl_core::ServerId;
use vpnctl_inventory::ServersCampJob;

use crate::AppState;
use crate::handlers::admin::helpers::{bad_request, error_resp, render_page, theme_accent_lang};
use crate::http_util::{form_field, path_segment_encode};
use crate::i18n::{Locale, tr};
use crate::wizard_bootstrap::DeployGuard;

use super::{
    Job, Phase, automatic, client, decode, order_expired, plan, reconcile_order, reset_order, save,
    source_for,
};

pub(crate) fn path(id: &ServerId) -> String {
    format!(
        "/admin/servers/{}/serverscamp-replacement",
        path_segment_encode(&id.0)
    )
}

fn title(lang: Locale) -> &'static str {
    tr(lang, "Replace ServersCamp VPS", "Заменить VPS ServersCamp")
}

fn phase(job: &Job, lang: Locale) -> &'static str {
    match job.phase {
        Phase::Preflight => tr(
            lang,
            "Checking balance, access and recovery",
            "Проверка баланса, доступа и восстановления",
        ),
        Phase::DeleteSource => tr(
            lang,
            "Waiting for the old VPS slot to be released",
            "Освобождение слота старого VPS",
        ),
        Phase::RestoreDns => tr(
            lang,
            "Restoring the original WebSocket address",
            "Восстановление прежнего WebSocket-адреса",
        ),
        Phase::Create => tr(lang, "Ordering the replacement", "Заказ нового VPS"),
        Phase::Wait => tr(
            lang,
            "Waiting for ServersCamp to start the VPS",
            "Ожидание запуска VPS",
        ),
        Phase::Stage => tr(
            lang,
            "Deploying and testing the replacement",
            "Развёртывание и проверка замены",
        ),
        Phase::Discard => tr(
            lang,
            "Replacing the failed candidate",
            "Замена кандидата, который не прошёл проверку",
        ),
        Phase::Publish => tr(lang, "Switching the address", "Переключение адреса"),
        Phase::Retire => tr(
            lang,
            "Checking the active node and retiring the old VPS",
            "Проверка нового узла и удаление старого VPS",
        ),
        Phase::Complete => tr(lang, "Replacement complete", "Замена завершена"),
        Phase::Cancelled => tr(lang, "Replacement cancelled", "Замена отменена"),
    }
}

fn status(job: &Job, row: &ServersCampJob, lang: Locale) -> Markup {
    let destination = path(&row.server_id);
    html! {
        h2 { (phase(job, lang)) }
        p {
            (tr(lang, "Plan", "Тариф")) " " (job.plan) " · "
            (format!("€{:.2}", job.monthly_eur)) " "
            (tr(lang, "per month, billed hourly", "в месяц, оплата почасовая"))
        }
        @if let Some(ip) = job.candidate_ip {
            p { (tr(lang, "New IPv4", "Новый IPv4")) " " (ip) }
        }
        @if row.held {
            p.ed-alert.ed-alert--warn {
                (tr(lang, "The endpoint is temporarily absent from fresh subscriptions.",
                    "Узел временно скрыт из новых ответов подписки."))
            }
        }
        @if let Some(error) = &job.error {
            p.ed-alert.ed-alert--warn role="status" { (error) }
            form method="post" action=(&destination) {
                input type="hidden" name="action" value="resume";
                input type="hidden" name="attempt" value=(&job.create_key);
                button.ed-abtn.ed-abtn--primary type="submit" {
                    (tr(lang, "Resume replacement", "Продолжить замену"))
                }
            }
            @if job.phase == Phase::Create && job.quota_blocked && !job.delete_first {
                form method="post" action=(&destination) {
                    input type="hidden" name="action" value="one-slot";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    p.ed-form-hint {
                        (tr(lang, "ServersCamp must delete the old disk and backups before ordering. Expect downtime.",
                            "Перед заказом ServersCamp удалит прежний диск и копии. Будет простой."))
                    }
                    button.ed-abtn.ed-abtn--danger type="submit" {
                        (tr(lang, "Approve one-slot replacement", "Подтвердить замену с одним слотом"))
                    }
                }
            }
            @if job.phase == Phase::Create && order_expired(job) {
                form method="post" action=(&destination) {
                    input type="hidden" name="action" value="retry-expired";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    p.ed-form-hint {
                        (tr(lang, "The retry window ended. Verify the previous order in the provider console. If the VPS list contains the candidate, this action will resume it.",
                            "Срок повтора истёк. Сверьте предыдущий заказ в панели провайдера. Если кандидат есть в списке VPS, операция продолжится с ним."))
                    }
                    button.ed-abtn.ed-abtn--danger type="submit" {
                        (tr(lang, "Authorize a new order if the previous VPS is absent", "Разрешить новый заказ при отсутствии прежнего VPS"))
                    }
                }
            }
            @if matches!(job.phase, Phase::Wait | Phase::Stage | Phase::Publish)
                && job.candidate_vps.is_some() && !job.dns_intent {
                form method="post" action=(&destination) {
                    input type="hidden" name="action" value="discard";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    p.ed-form-hint {
                        (tr(lang, "The candidate is billed hourly until deleted. Ordering another VPS starts a new charge.",
                            "Кандидат оплачивается почасово до удаления. Новый заказ начнёт отдельное списание."))
                    }
                    button.ed-abtn.ed-abtn--danger type="submit" {
                        (tr(lang, "Delete candidate and order another VPS", "Удалить кандидата и заказать другой VPS"))
                    }
                }
            }
        } @else if row.active {
            p { (tr(lang, "You can close this page while the task is running.", "Операция продолжится, если закрыть эту страницу.")) }
            a.ed-abtn.ed-abtn--secondary href=(&destination) {
                (tr(lang, "Refresh status", "Обновить статус"))
            }
        }
        @if row.active && can_cancel(job, row) {
            form method="post" action=(&destination) {
                input type="hidden" name="action" value="cancel";
                input type="hidden" name="attempt" value=(&job.create_key);
                button.ed-abtn.ed-abtn--secondary type="submit" {
                    (tr(lang, "Cancel replacement", "Отменить замену"))
                }
            }
        }
    }
}

fn can_cancel(job: &Job, row: &ServersCampJob) -> bool {
    if job.phase == Phase::DeleteSource {
        return row.held && !job.source_delete_intent;
    }
    !row.held
        && job.candidate_vps.is_none()
        && (job.phase == Phase::Preflight
            || job.phase == Phase::Create
                && (job.first_request.is_none() || job.quota_blocked || order_expired(job)))
}

pub(crate) async fn view(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let id = ServerId(id);
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let automatic_enabled = match state.inv.serverscamp_auto_policy(&id).await {
        Ok(policy) => policy.is_some(),
        Err(_) => return bad_request("Could not read automatic replacement settings."),
    };
    let existing = match state.inv.serverscamp_job(&id).await {
        Ok(Some(row)) => match decode(&row) {
            Ok(job) => Some((job, row)),
            Err(error) => return bad_request(&error.to_string()),
        },
        Ok(None) => None,
        Err(_) => return bad_request("Could not read replacement status."),
    };
    let pending = existing.as_ref().is_some_and(|(_, row)| row.active);
    let quoted = if pending {
        None
    } else {
        Some(match source_for(&state, &id).await {
            Ok(source) => plan(&state, source, false).await,
            Err(error) => Err(error),
        })
    };
    let body = html! {
        h1.ed-art-h1 { (title(lang)) }
        p.ed-art-deck {
            (tr(lang, "Replace the VPS while keeping the node's existing subscriptions and access.",
                "Замените VPS с сохранением текущих подписок и доступов узла."))
        }
        @if let Some((job, row)) = existing.as_ref() { (status(job, row, lang)) }
        @if automatic_enabled {
            p { (tr(lang, "Automatic replacement is enabled.", "Автоматическая замена включена.")) }
            form method="post" action=(path(&id)) {
                button.ed-abtn.ed-abtn--secondary type="submit" name="action" value="disable-auto" {
                    (tr(lang, "Disable automatic starts", "Выключить автозапуск"))
                }
            }
        }
        @if let Some(Ok(quote)) = quoted.as_ref() {
            p {
                (quote.source.address) " · " (quote.plan) " · " (quote.image) " · "
                (format!("€{:.2}", quote.monthly_eur)) " "
                (tr(lang, "per month, billed hourly", "в месяц, оплата почасовая"))
            }
            form.ed-form method="post" action=(path(&id)) {
                input type="hidden" name="source" value=(&quote.source.address);
                input type="hidden" name="provider_vps" value=(&quote.source_vps);
                input type="hidden" name="monthly" value=(quote.monthly_eur);
                input type="hidden" name="plan" value=(&quote.plan);
                input type="hidden" name="image" value=(&quote.image);
                label {
                    input type="checkbox" name="delete_first" value="1";
                    " " (tr(lang, "Only one VPS slot. Delete the old VPS first.",
                        "Доступен только один слот. Сначала удалить старый VPS."))
                }
                p.ed-form-hint {
                    (tr(lang, "With one slot, expect downtime during setup. ServersCamp deletes the old disk and provider backups.",
                        "При одном слоте будет простой. ServersCamp удалит диск и резервные копии старого VPS."))
                }
                button.ed-abtn.ed-abtn--primary type="submit" name="action" value="start" {
                    (tr(lang, "Start replacement", "Начать замену"))
                }
                @if !automatic_enabled {
                    p.ed-form-hint {
                        (tr(lang, "Enable future paid replacements at this price and in the selected mode after a confirmed outage. With one slot, this also allows deleting the original VPS before ordering.",
                            "Разрешите будущие платные замены по этой цене и в выбранном режиме после подтверждённого сбоя. При одном слоте это также разрешает удалить прежний VPS до заказа."))
                    }
                    button.ed-abtn.ed-abtn--secondary type="submit" name="action" value="enable-auto" {
                        (tr(lang, "Enable automatic replacement", "Включить автозамену"))
                    }
                }
            }
        }
        @if let Some(Err(error)) = quoted.as_ref() {
            p.ed-alert.ed-alert--warn { (error.to_string()) }
        }
        p {
            a.ed-abtn.ed-abtn--secondary href=(format!("/admin/servers/{}/setup", path_segment_encode(&id.0))) {
                (tr(lang, "Back to server setup", "К настройкам сервера"))
            }
        }
    };
    render_page(&state, "servers", &theme, &accent, lang, body)
        .await
        .into_response()
}

pub(crate) async fn submit(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let id = ServerId(id);
    let action = form_field(&body, "action");
    if action.as_deref() == Some("disable-auto") {
        return match state.inv.set_serverscamp_auto_policy(&id, None).await {
            Ok(()) => Redirect::to(&path(&id)).into_response(),
            Err(_) => bad_request("Could not disable automatic replacement."),
        };
    }
    let Some(_guard) = DeployGuard::try_acquire(&id.0) else {
        return Redirect::to(&path(&id)).into_response();
    };
    let existing = match state.inv.serverscamp_job(&id).await {
        Ok(row) => row,
        Err(_) => return bad_request("Could not read replacement status."),
    };
    match action.as_deref() {
        Some(action @ ("start" | "enable-auto")) => {
            if existing.as_ref().is_some_and(|row| row.active) {
                return Redirect::to(&path(&id)).into_response();
            }
            let source = match source_for(&state, &id).await {
                Ok(server) => server,
                Err(error) => return bad_request(&error.to_string()),
            };
            if form_field(&body, "source").as_deref() != Some(&source.address) {
                return bad_request("The source IPv4 changed. Open a new replacement plan.");
            }
            let delete_first = form_field(&body, "delete_first").as_deref() == Some("1");
            let job = match plan(&state, source, delete_first).await {
                Ok(job) => job,
                Err(error) => return bad_request(&error.to_string()),
            };
            if form_field(&body, "provider_vps").as_deref() != Some(&job.source_vps)
                || form_field(&body, "monthly").and_then(|value| value.parse::<f64>().ok())
                    != Some(job.monthly_eur)
                || form_field(&body, "plan").as_deref() != Some(&job.plan)
                || form_field(&body, "image").as_deref() != Some(&job.image)
            {
                return bad_request("The VPS or quoted plan changed. Open a new replacement plan.");
            }
            if action == "enable-auto" {
                if let Err(error) = automatic::enable(&state, &job).await {
                    return bad_request(&error.to_string());
                }
                return Redirect::to(&path(&id)).into_response();
            }
            let Ok(data) = serde_json::to_string(&job) else {
                return bad_request("Could not encode the replacement plan.");
            };
            let previous = existing.as_ref().map(|row| row.data.as_str());
            let row = ServersCampJob {
                server_id: id.clone(),
                active: true,
                held: false,
                data,
            };
            match state.inv.save_serverscamp_job(&row, previous).await {
                Ok(true) => {}
                Ok(false) => {
                    return error_resp(
                        axum::http::StatusCode::CONFLICT,
                        "Another ServersCamp replacement is active.",
                    );
                }
                Err(_) => return bad_request("Could not save the replacement plan."),
            }
        }
        Some(action @ ("resume" | "one-slot" | "discard" | "cancel" | "retry-expired")) => {
            let Some(row) = existing.filter(|row| row.active) else {
                return bad_request("There is no active replacement to resume.");
            };
            let Ok(mut job) = decode(&row) else {
                return bad_request("The saved replacement could not be read.");
            };
            if form_field(&body, "attempt").as_deref() != Some(&job.create_key) {
                return bad_request("The replacement attempt changed. Reload its status.");
            }
            if let Err(error) = recover(&state, &row, &mut job, action).await {
                return bad_request(&error.to_string());
            }
        }
        _ => return bad_request("Choose start or resume for this ServersCamp replacement."),
    }
    Redirect::to(&path(&id)).into_response()
}

async fn recover(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
    action: &str,
) -> anyhow::Result<()> {
    let allowed = match action {
        "cancel" => can_cancel(job, row),
        "one-slot" => job.phase == Phase::Create && job.quota_blocked && !job.delete_first,
        "retry-expired" => job.phase == Phase::Create && order_expired(job),
        "discard" => {
            matches!(job.phase, Phase::Wait | Phase::Stage | Phase::Publish)
                && job.candidate_vps.is_some()
                && !job.dns_intent
        }
        "resume" => true,
        _ => false,
    };
    anyhow::ensure!(
        allowed && (action == "cancel" || job.error.is_some()),
        "This action is unavailable at the current replacement step."
    );
    if matches!(action, "cancel" | "one-slot" | "retry-expired")
        && job.phase == Phase::Create
        && job.first_request.is_some()
        && reconcile_order(job, &client()?).await?
    {
        return save(state, row, job, row.held).await;
    }
    job.error = None;
    match action {
        "cancel" => {
            job.phase = super::cancellation_phase(job);
        }
        "one-slot" => {
            job.delete_first = true;
            reset_order(job);
            job.phase = Phase::Preflight;
        }
        "retry-expired" => reset_order(job),
        "discard" => job.phase = Phase::Discard,
        _ => {
            job.quota_blocked = false;
            if job.phase == Phase::Wait {
                job.wait_until = chrono::Utc::now().timestamp() + super::POLL_LIMIT;
            }
        }
    }
    save(state, row, job, row.held && job.phase != Phase::Cancelled).await
}
