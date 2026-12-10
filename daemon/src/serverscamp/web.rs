use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use hmac::{Hmac, Mac};
use maud::{Markup, html};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use vpnctl_core::ServerId;
use vpnctl_inventory::ServersCampJob;

use crate::AppState;
use crate::handlers::admin::helpers::{bad_request, error_resp, render_page, theme_accent_lang};
use crate::http_util::{form_field, path_segment_encode};
use crate::i18n::{Locale, tr};
use crate::wizard_bootstrap::DeployGuard;

use super::{
    Job, Phase, Provider, RetireRetry, automatic, client, decode, ensure_unowned_candidate_ip,
    order_expired, plan, reconcile_order, reset_order, save, serverspace_order_may_be_abandoned,
    source_for,
};

pub(crate) fn path(id: &ServerId) -> String {
    format!(
        "/admin/servers/{}/serverscamp-replacement",
        path_segment_encode(&id.0)
    )
}

pub(crate) fn title(lang: Locale, provider: Option<Provider>) -> &'static str {
    match provider {
        Some(Provider::ServersCamp) => {
            tr(lang, "Replace ServersCamp VPS", "Заменить VPS ServersCamp")
        }
        Some(Provider::Clouding) => tr(lang, "Replace Clouding VPS", "Заменить VPS Clouding"),
        Some(Provider::Serverspace) => {
            tr(lang, "Replace Serverspace VPS", "Заменить VPS Serverspace")
        }
        None => tr(lang, "Replace VPS", "Заменить VPS"),
    }
}

fn plan_fingerprint(secret: &str, job: &Job) -> anyhow::Result<String> {
    let provider = Provider::from_hoster(&job.source.hoster)
        .ok_or_else(|| anyhow::anyhow!("The VPS provider is unsupported."))?;
    let quote = serde_json::to_vec(&(
        provider.name(),
        &job.source,
        &job.source_vps,
        job.source_confirmed,
        &job.plan,
        &job.image,
        job.monthly_eur.to_bits(),
        job.hourly_eur.map(f64::to_bits),
        &job.clouding,
        &job.credential_id,
        &job.bootstrap_key_fingerprint,
        &job.ws_domain,
    ))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|_| anyhow::anyhow!("Could not sign the replacement plan."))?;
    mac.update(b"vpnctl:replacement-approval:v1\0");
    mac.update(&quote);
    if let Some(jump) = &job.source_jump {
        mac.update(b"\0vpnctl:replacement-approval:source-jump:v1\0");
        mac.update(&serde_json::to_vec(jump)?);
    }
    if let Some(profile) = &job.serverspace_profile {
        mac.update(b"\0vpnctl:replacement-approval:serverspace:v1\0");
        mac.update(&serde_json::to_vec(&(
            profile,
            &job.serverspace_monthly,
            &job.serverspace_source,
        ))?);
    }
    Ok(format!("{:x}", mac.finalize().into_bytes()))
}

fn price(job: &Job, lang: Locale) -> Markup {
    html! {
        @if let Some(monthly) = &job.serverspace_monthly {
            "€" (monthly) " " (tr(lang, "estimated per month, billed every 10 minutes",
                "ориентировочно в месяц, списание каждые 10 минут"))
        } @else if let Some(hourly) = job.hourly_eur {
            (format!("€{hourly}")) " " (tr(lang, "per hour", "в час")) " · "
            (format!("€{:.2}", job.monthly_eur)) " "
            (tr(lang, "estimated per month", "ориентировочно в месяц"))
        } @else {
            (format!("€{:.2}", job.monthly_eur)) " "
            (tr(lang, "per month, billed hourly", "в месяц, оплата почасовая"))
        }
    }
}

fn phase(job: &Job, lang: Locale) -> &'static str {
    let provider = Provider::from_hoster(&job.source.hoster);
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
        Phase::Wait if provider == Some(Provider::Serverspace) => tr(
            lang,
            "Waiting for Serverspace to start the VPS",
            "Ожидание запуска VPS в Serverspace",
        ),
        Phase::Wait if provider == Some(Provider::Clouding) => tr(
            lang,
            "Waiting for Clouding to start the VPS",
            "Ожидание запуска VPS в Clouding",
        ),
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
        Phase::Discard if provider == Some(Provider::Clouding) => tr(
            lang,
            "Deleting the unpublished Clouding VPS",
            "Удаление неопубликованного VPS Clouding",
        ),
        Phase::Discard if provider == Some(Provider::Serverspace) => tr(
            lang,
            "Deleting the unpublished Serverspace VPS",
            "Удаление неопубликованного VPS Serverspace",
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

fn requires_parallel(provider: Option<Provider>) -> bool {
    matches!(provider, Some(Provider::Clouding | Provider::Serverspace))
}

fn status(job: &Job, row: &ServersCampJob, lang: Locale) -> Markup {
    let destination = path(&row.server_id);
    let provider = Provider::from_hoster(&job.source.hoster);
    let clouding = provider == Some(Provider::Clouding);
    let parallel = requires_parallel(provider);
    let unresolved = parallel_order_unresolved(job);
    html! {
        h2 { (phase(job, lang)) }
        @if parallel {
            @if let Some(route) = job.automatic_route {
                p {
                    (tr(lang, "Automatic start after repeated SSH and VPN timeouts from probe route",
                        "Автозапуск после повторных тайм-аутов SSH и VPN с маршрута проверки")) " " (route)
                }
            } @else {
                p { (tr(lang, "Manual start", "Ручной запуск")) }
            }
            p { (tr(lang, "Original VPS ID", "ID исходного VPS")) " " code { (job.source_vps) } }
            @if let Some(id) = &job.candidate_vps {
                p { (tr(lang, "Candidate VPS ID", "ID нового VPS")) " " code { (id) } }
            }
            @if job.first_request.is_some() {
                p {
                    (tr(lang, "Order attempt name", "Имя попытки заказа")) " " code { (job.name) } " · "
                    @if clouding {
                        a href="https://panel.clouding.io/" {
                            (tr(lang, "Open Clouding console", "Открыть панель Clouding"))
                        }
                    } @else {
                        a href="https://my.serverspace.io/" {
                            (tr(lang, "Open Serverspace console", "Открыть панель Serverspace"))
                        }
                    }
                }
            }
            @if let Some(id) = &job.create_action_id {
                p { (tr(lang, "Create action ID", "ID операции создания")) " " code { (id) } }
            }
            @if let Some(id) = &job.retire_action_id {
                p { (tr(lang, "Retirement action ID", "ID операции удаления")) " " code { (id) } }
            }
        }
        p {
            (tr(lang, "Plan", "Тариф")) " " (job.plan) " · "
            (price(job, lang))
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
            @if row.active && !unresolved {
                form method="post" action=(&destination) {
                    input type="hidden" name="action" value="resume";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    button.ed-abtn.ed-abtn--primary type="submit" {
                        (tr(lang, "Resume replacement", "Продолжить замену"))
                    }
                }
            }
            @if provider == Some(Provider::ServersCamp)
                && job.phase == Phase::Create && job.quota_blocked && !job.delete_first {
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
            @if provider == Some(Provider::ServersCamp)
                && job.phase == Phase::Create && order_expired(job) {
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
            @if can_discard(job, row) {
                form method="post" action=(&destination) {
                    input type="hidden" name="action" value="discard";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    p.ed-form-hint {
                        @if clouding {
                            (tr(lang, "Clouding bills the new VPS until it is deleted. This action cancels the replacement and turns off automatic starts.",
                                "Clouding начисляет плату за новый VPS до его удаления. Это действие отменит замену и отключит автозапуск."))
                        } @else if parallel {
                            (tr(lang, "Serverspace bills the new VPS until it is deleted. This action cancels the replacement and turns off automatic starts.",
                                "Serverspace начисляет плату за новый VPS до его удаления. Это действие отменит замену и отключит автозапуск."))
                        } @else {
                            (tr(lang, "The candidate is billed hourly until deleted. Ordering another VPS starts a new charge.",
                                "Кандидат оплачивается почасово до удаления. Новый заказ начнёт отдельное списание."))
                        }
                    }
                    button.ed-abtn.ed-abtn--danger type="submit" {
                        @if parallel {
                            (tr(lang, "Delete the new VPS and cancel replacement", "Удалить новый VPS и отменить замену"))
                        } @else {
                            (tr(lang, "Delete candidate and order another VPS", "Удалить кандидата и заказать другой VPS"))
                        }
                    }
                }
            }
        } @else if row.active {
            p { (tr(lang, "You can close this page while the task is running.", "Операция продолжится, если закрыть эту страницу.")) }
            a.ed-abtn.ed-abtn--secondary href=(&destination) {
                (tr(lang, "Refresh status", "Обновить статус"))
            }
        }
        @if row.active && unresolved {
            form method="post" action=(&destination) {
                input type="hidden" name="action" value="read-back";
                input type="hidden" name="attempt" value=(&job.create_key);
                button.ed-abtn.ed-abtn--primary type="submit" {
                    @if clouding {
                        (tr(lang, "Check Clouding for this order", "Проверить заказ в Clouding"))
                    } @else {
                        (tr(lang, "Check Serverspace for this order", "Проверить заказ в Serverspace"))
                    }
                }
            }
            @if can_abandon_order(job, row) {
                form.ed-form method="post" action=(&destination) {
                    input type="hidden" name="action" value=(if clouding { "abandon-clouding" } else { "abandon-serverspace" });
                    input type="hidden" name="attempt" value=(&job.create_key);
                    @if !clouding {
                        label {
                            (tr(lang, "Order attempt name", "Имя попытки заказа"))
                            input.ed-field type="text" name="attempt_name" autocomplete="off" required;
                        }
                    }
                    label {
                        input type="checkbox" name="confirmed_absent" value="1" required;
                        " "
                        @if clouding {
                            (tr(lang, "I checked the Clouding console and confirmed there is no VPS for this attempt.",
                                "Я проверил панель Clouding и подтвердил, что VPS для этой попытки отсутствует."))
                        } @else {
                            (tr(lang, "I checked the Serverspace console and confirmed there is no VPS for this attempt.",
                                "Я проверил панель Serverspace и подтвердил, что VPS для этой попытки отсутствует."))
                        }
                    }
                    p.ed-form-hint {
                        @if clouding {
                            (tr(lang, "vpnctl checks Clouding again. If it finds the VPS, replacement resumes. If the VPS is absent, vpnctl closes the attempt and turns off automatic starts.",
                                "vpnctl снова проверит Clouding. Если VPS найдётся, замена продолжится. Если VPS отсутствует, vpnctl закроет попытку и отключит автозапуск."))
                        } @else {
                            (tr(lang, "vpnctl checks the saved attempt again before closing it and turning off automatic starts.",
                                "Перед закрытием попытки и отключением автозапуска vpnctl ещё раз сверит сохранённый заказ."))
                        }
                    }
                    button.ed-abtn.ed-abtn--danger type="submit" {
                        (tr(lang, "Abandon unresolved order", "Закрыть неподтверждённый заказ"))
                    }
                }
            } @else if clouding && !order_expired(job) {
                p.ed-form-hint {
                    (tr(lang, "If Clouding still shows no VPS for this attempt after 24 hours, you can confirm and close it here.",
                        "Если через 24 часа в Clouding по-прежнему не будет VPS для этой попытки, её можно будет закрыть здесь после подтверждения."))
                }
            } @else if !clouding && !order_expired(job) {
                p.ed-form-hint {
                    (tr(lang, "After 24 hours, you can close the attempt here if Serverspace confirms the create task failed and no VPS exists.",
                        "Через 24 часа попытку можно закрыть здесь, если Serverspace подтвердит сбой задачи создания и отсутствие VPS."))
                }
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

fn parallel_order_unresolved(job: &Job) -> bool {
    requires_parallel(Provider::from_hoster(&job.source.hoster))
        && job.phase == Phase::Create
        && job.first_request.is_some()
        && job.candidate_vps.is_none()
}

fn can_abandon_order(job: &Job, row: &ServersCampJob) -> bool {
    row.active
        && !row.held
        && !job.delete_first
        && !job.source_delete_intent
        && parallel_order_unresolved(job)
        && if Provider::from_hoster(&job.source.hoster) == Some(Provider::Serverspace) {
            super::serverspace::abandonment_window_open(job)
        } else {
            order_expired(job)
        }
}

fn can_discard(job: &Job, row: &ServersCampJob) -> bool {
    row.active
        && job.error.is_some()
        && matches!(job.phase, Phase::Wait | Phase::Stage | Phase::Publish)
        && job.candidate_vps.is_some()
        && !job.dns_intent
        && (!requires_parallel(Provider::from_hoster(&job.source.hoster))
            || (!row.held && !job.delete_first && !job.source_delete_intent))
}

fn can_cancel(job: &Job, row: &ServersCampJob) -> bool {
    if requires_parallel(Provider::from_hoster(&job.source.hoster)) {
        return !row.held
            && !job.delete_first
            && !job.source_delete_intent
            && job.candidate_vps.is_none()
            && matches!(job.phase, Phase::Preflight | Phase::Create)
            && job.first_request.is_none();
    }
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
    let (provider, quoted) = if pending {
        (
            existing
                .as_ref()
                .and_then(|(job, _)| Provider::from_hoster(&job.source.hoster)),
            None,
        )
    } else {
        match source_for(&state, &id, true).await {
            Ok((source, jump)) => {
                let provider = Provider::from_hoster(&source.hoster);
                let quoted = plan(&state, source, jump, false).await.and_then(|job| {
                    let fingerprint = plan_fingerprint(&state.admin_session_secret, &job)?;
                    Ok((job, fingerprint))
                });
                (provider, Some(quoted))
            }
            Err(error) => {
                let provider = state
                    .inv
                    .get_server(&id)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|source| Provider::from_hoster(&source.hoster));
                (provider, Some(Err(error)))
            }
        }
    };
    let body = html! {
        h1.ed-art-h1 { (title(lang, provider)) }
        p.ed-art-deck {
            (tr(lang, "Replace the VPS while keeping the node's existing subscriptions and access.",
                "Замените VPS с сохранением текущих подписок и доступов узла."))
        }
        @if provider == Some(Provider::Clouding) {
            p {
                (tr(lang, "Clouding requires a free VPS slot. The original VPS stays published until the replacement passes verification.",
                    "Clouding требует свободный слот VPS. Исходный VPS остаётся в подписках, пока замена не пройдёт проверку."))
            }
        } @else if provider == Some(Provider::Serverspace) {
            p {
                (tr(lang, "Serverspace requires room for a second VPS. The original VPS stays published until the replacement passes verification.",
                    "Для замены нужен свободный слот в Serverspace. Исходный VPS остаётся в подписках, пока замена не пройдёт проверку."))
            }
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
        @if let Some(Ok((quote, fingerprint))) = quoted.as_ref() {
            p {
                (quote.source.address) " · " (quote.plan) " · " (quote.image) " · "
                (price(quote, lang))
            }
            @if let Some(profile) = &quote.clouding {
                p {
                    (tr(lang, "Original VPS ID", "ID исходного VPS")) " " code { (quote.source_vps) }
                    " · " (tr(lang, "Disk", "Диск")) " " (profile.disk_gb) " GB"
                }
                @if !profile.firewall_ids.is_empty() {
                    p {
                        (tr(lang, "Public firewall IDs", "ID публичных брандмауэров")) " "
                        code { (profile.firewall_ids.join(", ")) }
                    }
                }
            }
            form.ed-form method="post" action=(path(&id)) {
                input type="hidden" name="source" value=(&quote.source.address);
                input type="hidden" name="provider_vps" value=(&quote.source_vps);
                input type="hidden" name="monthly" value=(quote.monthly_eur);
                input type="hidden" name="plan" value=(&quote.plan);
                input type="hidden" name="image" value=(&quote.image);
                input type="hidden" name="plan_fingerprint" value=(fingerprint);
                @if provider == Some(Provider::ServersCamp) {
                    label {
                        input type="checkbox" name="delete_first" value="1";
                        " " (tr(lang, "Only one VPS slot. Delete the old VPS first.",
                            "Доступен только один слот. Сначала удалить старый VPS."))
                    }
                    p.ed-form-hint {
                        (tr(lang, "With one slot, expect downtime during setup. ServersCamp deletes the old disk and provider backups.",
                            "При одном слоте будет простой. ServersCamp удалит диск и резервные копии старого VPS."))
                    }
                }
                button.ed-abtn.ed-abtn--primary type="submit" name="action" value="start" {
                    (tr(lang, "Start replacement", "Начать замену"))
                }
                @if quote.source_jump.is_some() && provider == Some(Provider::Clouding) {
                    p.ed-form-hint {
                        (tr(lang, "Automatic starts require direct SSH access to the original VPS.",
                            "Для автозапуска нужен прямой доступ по SSH к исходному VPS."))
                    }
                } @else if !automatic_enabled {
                    p.ed-form-hint {
                        @if provider == Some(Provider::Clouding) {
                            (tr(lang, "Approve future paid orders at the quoted hourly rate when repeated SSH and VPN timeouts confirm an outage and a slot is available.",
                                "Разрешите будущие платные заказы по указанной почасовой цене, если повторные тайм-ауты SSH и VPN подтвердят сбой и будет свободный слот."))
                        } @else if provider == Some(Provider::Serverspace) {
                            (tr(lang, "Approve future paid orders at the quoted rate when repeated SSH and VPN timeouts confirm an outage and a slot is available.",
                                "Разрешите будущие платные заказы по указанному тарифу, если повторные тайм-ауты SSH и VPN подтвердят сбой и будет свободный слот."))
                        } @else {
                            (tr(lang, "If direct SSH fails, vpnctld checks the original through available inventory gateways.",
                                "Если прямой SSH недоступен, vpnctld проверит исходный VPS через доступные шлюзы из списка серверов.")) " "
                            (tr(lang, "Enable future paid replacements at this price and in the selected mode after a confirmed outage. With one slot, this also allows deleting the original VPS before ordering.",
                                "Разрешите будущие платные замены по этой цене и в выбранном режиме после подтверждённого сбоя. При одном слоте это также разрешает удалить прежний VPS до заказа."))
                        }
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
        return match disable_automatic(&state, &id).await {
            Ok(()) => Redirect::to(&path(&id)).into_response(),
            Err(error) => bad_request(&error.to_string()),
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
            let (source, jump) = match source_for(&state, &id, action == "start").await {
                Ok(endpoint) => endpoint,
                Err(error) => return bad_request(&error.to_string()),
            };
            let delete_first = form_field(&body, "delete_first");
            if let Some(provider @ (Provider::Clouding | Provider::Serverspace)) =
                Provider::from_hoster(&source.hoster)
                && delete_first.is_some()
            {
                return bad_request(&format!(
                    "{} replacement requires a free slot for parallel setup.",
                    provider.name(),
                ));
            }
            if existing.as_ref().is_some_and(|row| row.active) {
                return Redirect::to(&path(&id)).into_response();
            }
            if form_field(&body, "source").as_deref() != Some(&source.address) {
                return bad_request("The source IPv4 changed. Open a new replacement plan.");
            }
            let delete_first = delete_first.as_deref() == Some("1");
            let job = match plan(&state, source, jump, delete_first).await {
                Ok(job) => job,
                Err(error) => return bad_request(&error.to_string()),
            };
            let Ok(fingerprint) = plan_fingerprint(&state.admin_session_secret, &job) else {
                return bad_request("Could not verify the replacement plan.");
            };
            if form_field(&body, "provider_vps").as_deref() != Some(&job.source_vps)
                || form_field(&body, "monthly").and_then(|value| value.parse::<f64>().ok())
                    != Some(job.monthly_eur)
                || form_field(&body, "plan").as_deref() != Some(&job.plan)
                || form_field(&body, "image").as_deref() != Some(&job.image)
                || !form_field(&body, "plan_fingerprint").is_some_and(|approved| {
                    bool::from(approved.as_bytes().ct_eq(fingerprint.as_bytes()))
                })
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
                        "Another VPS replacement is active.",
                    );
                }
                Err(_) => return bad_request("Could not save the replacement plan."),
            }
        }
        Some(
            action @ ("resume"
            | "one-slot"
            | "discard"
            | "cancel"
            | "retry-expired"
            | "read-back"
            | "abandon-clouding"
            | "abandon-serverspace"),
        ) => {
            let Some(row) = existing.filter(|row| row.active) else {
                return bad_request("There is no active replacement to resume.");
            };
            let Ok(mut job) = decode(&row) else {
                return bad_request("The saved replacement could not be read.");
            };
            if form_field(&body, "attempt").as_deref() != Some(&job.create_key) {
                return bad_request("The replacement attempt changed. Reload its status.");
            }
            if action == "abandon-clouding"
                && form_field(&body, "confirmed_absent").as_deref() != Some("1")
            {
                return bad_request(
                    "Confirm that the Clouding console has no VPS for this attempt.",
                );
            }
            if action == "abandon-serverspace"
                && (form_field(&body, "confirmed_absent").as_deref() != Some("1")
                    || form_field(&body, "attempt_name").as_deref() != Some(job.name.as_str()))
            {
                return bad_request(
                    "Confirm absence and enter the exact saved Serverspace attempt name.",
                );
            }
            if let Err(error) = recover(&state, &row, &mut job, action).await {
                return bad_request(&error.to_string());
            }
        }
        _ => return bad_request("Choose a replacement action shown on the setup page."),
    }
    Redirect::to(&path(&id)).into_response()
}

async fn disable_automatic(state: &AppState, id: &ServerId) -> anyhow::Result<()> {
    state
        .inv
        .set_serverscamp_auto_policy(id, None)
        .await
        .map_err(|_| anyhow::anyhow!("Could not disable automatic replacement."))
}

async fn recover(
    state: &AppState,
    row: &ServersCampJob,
    job: &mut Job,
    action: &str,
) -> anyhow::Result<()> {
    let provider = Provider::from_hoster(&job.source.hoster);
    let serverscamp = provider == Some(Provider::ServersCamp);
    let serverspace = provider == Some(Provider::Serverspace);
    let parallel = requires_parallel(provider);
    let allowed = match action {
        "cancel" => can_cancel(job, row),
        "one-slot" => {
            serverscamp && job.phase == Phase::Create && job.quota_blocked && !job.delete_first
        }
        "retry-expired" => serverscamp && job.phase == Phase::Create && order_expired(job),
        "discard" => can_discard(job, row),
        "resume" => !parallel_order_unresolved(job),
        "read-back" => parallel_order_unresolved(job),
        "abandon-clouding" => provider == Some(Provider::Clouding) && can_abandon_order(job, row),
        "abandon-serverspace" => serverspace && can_abandon_order(job, row),
        _ => false,
    };
    anyhow::ensure!(
        allowed
            && (matches!(
                action,
                "cancel" | "read-back" | "abandon-clouding" | "abandon-serverspace"
            ) || job.error.is_some()),
        "This action is unavailable at the current replacement step."
    );
    if matches!(
        action,
        "read-back" | "abandon-clouding" | "abandon-serverspace"
    ) {
        let api = client(&job.source).await?;
        if reconcile_order(job, &api).await? {
            return save(state, row, job, row.held).await;
        }
        if action == "read-back" {
            if serverspace {
                anyhow::bail!(
                    "Serverspace has not confirmed a VPS for this attempt. Check the Serverspace console and refresh the replacement page."
                );
            }
            anyhow::bail!(
                "Clouding does not yet list a VPS for this attempt. Check the Clouding console and refresh the replacement page."
            );
        }
        if action == "abandon-serverspace" {
            anyhow::ensure!(
                serverspace_order_may_be_abandoned(job, &api).await?,
                "Serverspace has not ruled out a VPS for this attempt. Leave the order open for reconciliation."
            );
        }
    }
    if matches!(action, "cancel" | "one-slot" | "retry-expired")
        && job.phase == Phase::Create
        && job.first_request.is_some()
        && reconcile_order(job, &client(&job.source).await?).await?
    {
        return save(state, row, job, row.held).await;
    }
    if action == "discard" {
        ensure_unowned_candidate_ip(state, job.candidate_ip).await?;
    }
    if parallel
        && matches!(
            action,
            "discard" | "abandon-clouding" | "abandon-serverspace"
        )
    {
        disable_automatic(state, &row.server_id).await?;
    }
    // Only an explicit operator Resume can authorize another deletion check.
    if action == "resume"
        && parallel
        && matches!(job.phase, Phase::Retire | Phase::Discard)
        && job.retire_requested_at.is_some()
        && job.retire_retry != RetireRetry::Requested
        && (!serverspace || job.retire_retry != RetireRetry::Used)
    {
        job.retire_retry = RetireRetry::Requested;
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
        "abandon-clouding" | "abandon-serverspace" => job.phase = Phase::Cancelled,
        _ => {
            job.quota_blocked = false;
            if job.phase == Phase::Wait {
                job.wait_until = chrono::Utc::now().timestamp() + super::POLL_LIMIT;
            }
        }
    }
    save(state, row, job, row.held && job.phase != Phase::Cancelled).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn clouding_fixture() -> (Job, ServersCampJob) {
        let row = ServersCampJob {
            server_id: ServerId("fixture-edge".into()),
            active: true,
            held: false,
            data: serde_json::json!({
                "source": {
                    "id": "fixture-edge",
                    "address": "192.0.2.10",
                    "ssh_port": 22,
                    "ssh_user": "root",
                    "kernels": [],
                    "enabled_protocols": [],
                    "hoster": "Clouding",
                    "usage_coefficient": 1.0
                },
                "source_vps": "fixture-vps",
                "credential_id": "fixture-account",
                "bootstrap_key_fingerprint": "fixture-key",
                "phase": "create",
                "plan": "fixture-flavor",
                "image": "fixture-image",
                "monthly_eur": 1.5,
                "hourly_eur": 0.002,
                "clouding": {
                    "disk_gb": 10,
                    "hostname": "fixture",
                    "firewall_ids": ["fixture-firewall"],
                    "strict_ddos": true
                },
                "name": "vpnctl-mini-fixture",
                "create_key": "fixture-attempt",
                "delete_first": false
            })
            .to_string(),
        };
        (decode(&row).unwrap(), row)
    }

    #[test]
    fn clouding_abandonment_requires_an_expired_unresolved_parallel_order() {
        let (mut job, mut row) = clouding_fixture();
        let now = chrono::Utc::now().timestamp();
        assert!(can_cancel(&job, &row));
        assert!(!can_abandon_order(&job, &row));

        job.first_request = Some(now);
        assert!(parallel_order_unresolved(&job));
        assert!(!can_cancel(&job, &row));
        assert!(!can_abandon_order(&job, &row));

        job.first_request = Some(now - super::super::CREATE_WINDOW - 60);
        assert!(!can_cancel(&job, &row));
        assert!(can_abandon_order(&job, &row));
        assert!(
            status(&job, &row, Locale::En)
                .into_string()
                .contains("closes the attempt and turns off automatic starts")
        );
        row.active = false;
        assert!(!can_abandon_order(&job, &row));
        row.active = true;
        row.held = true;
        assert!(!can_abandon_order(&job, &row));
        row.held = false;
        job.source_delete_intent = true;
        assert!(!can_abandon_order(&job, &row));
        job.source_delete_intent = false;
        job.delete_first = true;
        assert!(!can_abandon_order(&job, &row));
        job.delete_first = false;
        job.candidate_vps = Some("fixture-candidate".into());
        assert!(!can_abandon_order(&job, &row));
        job.candidate_vps = None;
        job.phase = Phase::Wait;
        assert!(!can_abandon_order(&job, &row));
        job.phase = Phase::Create;
        job.source.hoster = "ServersCamp".into();
        assert!(!can_abandon_order(&job, &row));
        assert!(can_cancel(&job, &row));
    }

    #[test]
    fn clouding_discard_requires_a_paused_unpublished_parallel_candidate() {
        let (mut job, mut row) = clouding_fixture();
        job.error = Some("fixture failure".into());
        job.candidate_vps = Some("fixture-candidate".into());
        for phase in [Phase::Wait, Phase::Stage, Phase::Publish] {
            job.phase = phase;
            assert!(can_discard(&job, &row));
        }
        for phase in [
            Phase::Preflight,
            Phase::DeleteSource,
            Phase::RestoreDns,
            Phase::Create,
            Phase::Discard,
            Phase::Retire,
            Phase::Complete,
            Phase::Cancelled,
        ] {
            job.phase = phase;
            assert!(!can_discard(&job, &row));
        }
        job.phase = Phase::Retire;
        let html = status(&job, &row, Locale::En).into_string();
        assert!(html.contains("fixture failure"));
        assert!(html.contains("name=\"action\" value=\"resume\""));

        job.phase = Phase::Stage;
        for (locale, label) in [
            (Locale::En, "Delete the new VPS and cancel replacement"),
            (Locale::Ru, "Удалить новый VPS и отменить замену"),
        ] {
            let html = status(&job, &row, locale).into_string();
            assert!(html.contains("name=\"action\" value=\"discard\""));
            assert!(html.contains(label));
        }
        row.active = false;
        assert!(!can_discard(&job, &row));
        row.active = true;
        let error = job.error.take();
        assert!(!can_discard(&job, &row));
        job.error = error;
        let candidate = job.candidate_vps.take();
        assert!(!can_discard(&job, &row));
        job.candidate_vps = candidate;
        job.dns_intent = true;
        assert!(!can_discard(&job, &row));
        job.dns_intent = false;
        job.delete_first = true;
        assert!(!can_discard(&job, &row));
        job.delete_first = false;
        job.source_delete_intent = true;
        assert!(!can_discard(&job, &row));
        job.source_delete_intent = false;
        row.held = true;
        assert!(!can_discard(&job, &row));
        let html = status(&job, &row, Locale::En).into_string();
        assert!(!html.contains("name=\"action\" value=\"discard\""));

        job.source.hoster = "ServersCamp".into();
        job.delete_first = true;
        job.source_delete_intent = true;
        assert!(can_discard(&job, &row));
        let html = status(&job, &row, Locale::En).into_string();
        assert!(html.contains("Delete candidate and order another VPS"));
    }

    #[test]
    fn clouding_plan_approval_detects_hourly_profile_and_identity_drift() {
        let (job, _) = clouding_fixture();
        let fingerprint = plan_fingerprint("fixture-signing-key", &job).unwrap();
        let mut changed = job.clone();
        changed.create_key = "fresh-attempt".into();
        assert_eq!(
            plan_fingerprint("fixture-signing-key", &changed).unwrap(),
            fingerprint
        );
        let edits: [fn(&mut Job); 5] = [
            |job| job.hourly_eur = Some(0.002001),
            |job| job.clouding.as_mut().unwrap().disk_gb = 20,
            |job| job.clouding.as_mut().unwrap().firewall_ids.clear(),
            |job| job.credential_id = "changed-account".into(),
            |job| job.bootstrap_key_fingerprint = Some("changed-key".into()),
        ];
        for edit in edits {
            let mut changed = job.clone();
            edit(&mut changed);
            assert_ne!(
                plan_fingerprint("fixture-signing-key", &changed).unwrap(),
                fingerprint
            );
        }
    }

    #[test]
    fn serverspace_quote_binds_exact_price_and_profile() {
        let (mut job, _) = clouding_fixture();
        job.source.hoster = "Serverspace".into();
        job.clouding = None;
        job.hourly_eur = None;
        job.monthly_eur = 4.63;
        job.serverspace_monthly = Some("4.63".into());
        job.serverspace_profile = Some(crate::provider_first_vps::serverspace::Profile {
            location_id: "fixture-location".into(),
            image_id: "fixture-image".into(),
            cpu: 1,
            ram_mb: 512,
            boot_mb: 10_240,
            bandwidth_mbps: 50,
        });
        let approval = plan_fingerprint("fixture-signing-key", &job).unwrap();
        let html = price(&job, Locale::En).into_string();
        assert!(html.contains("€4.63 estimated per month, billed every 10 minutes"));
        job.serverspace_monthly = Some("4.63001".into());
        assert_ne!(
            plan_fingerprint("fixture-signing-key", &job).unwrap(),
            approval
        );
        job.serverspace_monthly = Some("4.63".into());
        job.serverspace_profile.as_mut().unwrap().location_id = "other-location".into();
        assert_ne!(
            plan_fingerprint("fixture-signing-key", &job).unwrap(),
            approval
        );
    }

    #[test]
    fn unresolved_serverspace_order_offers_read_back_and_exact_name_after_expiry() {
        let (mut job, row) = clouding_fixture();
        job.source.hoster = "serverspace".into();
        let now = chrono::Utc::now().timestamp();
        assert!(can_cancel(&job, &row));

        job.first_request = Some(now);
        job.error = Some("fixture paused".into());
        let html = status(&job, &row, Locale::En).into_string();
        assert!(html.contains("Check Serverspace for this order"));
        assert!(!html.contains("value=\"cancel\""));
        assert!(!html.contains("value=\"resume\""));
        assert!(!html.contains("value=\"abandon-serverspace\""));

        job.serverspace_create_rejected = true;
        assert!(can_abandon_order(&job, &row));
        job.serverspace_create_rejected = false;

        job.first_request = Some(now - super::super::CREATE_WINDOW - 60);
        let html = status(&job, &row, Locale::En).into_string();
        assert!(html.contains("value=\"abandon-serverspace\""));
        assert!(html.contains("name=\"attempt_name\""));
        assert!(html.contains("name=\"confirmed_absent\""));
    }
}
