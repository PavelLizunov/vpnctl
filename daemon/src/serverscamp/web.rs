use axum::extract::{Path, RawQuery, State};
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
        Phase::Create if job.needs_purchase_approval() => tr(
            lang,
            "Waiting for purchase approval",
            "Ожидается подтверждение покупки",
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
    let expired = can_close_expired_serverscamp(job, row);
    let fresh_checks = needs_fresh_checks(job, row);
    html! {
        h2 { (phase(job, lang)) }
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
        } @else if let Some(id) = &job.serverspace_create_vps {
            p { (tr(lang, "VPS ID reported by Serverspace, awaiting confirmation", "ID VPS от Serverspace, ожидает подтверждения")) " " code { (id) } }
        }
        @if job.first_request.is_some() || can_approve_held_order(job, row) {
            p {
                (tr(lang, "Order attempt name", "Имя попытки заказа")) " " code { (job.name) } " · "
                @match provider {
                    Some(Provider::Clouding) => {
                        a href="https://panel.clouding.io/" {
                            (tr(lang, "Open Clouding console", "Открыть панель Clouding"))
                        }
                    }
                    Some(Provider::Serverspace) => {
                        a href="https://my.serverspace.io/" {
                            (tr(lang, "Open Serverspace console", "Открыть панель Serverspace"))
                        }
                    }
                    Some(Provider::ServersCamp) => {
                        a href="https://platform.serverscamp.com/" {
                            (tr(lang, "Open ServersCamp console", "Открыть панель ServersCamp"))
                        }
                    }
                    None => {}
                }
            }
        }
        @if let Some(id) = &job.create_action_id {
            p { (tr(lang, "Create action ID", "ID операции создания")) " " code { (id) } }
        }
        @if let Some(id) = &job.retire_action_id {
            p { (tr(lang, "Retirement action ID", "ID операции удаления")) " " code { (id) } }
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
        @if let Some(error) = &job.restore_error {
            p.ed-alert.ed-alert--warn role="status" {
                (tr(lang, "DNS restoration will retry automatically.", "Восстановление DNS повторится автоматически."))
                " " (error)
            }
        }
        @if fresh_checks {
            p.ed-alert.ed-alert--warn role="status" { (fresh_checks_message(lang)) }
        }
        @if let Some(error) = &job.error {
            @if error != super::PURCHASE_APPROVAL_REQUIRED || !can_approve_held_order(job, row) {
                p.ed-alert.ed-alert--warn role="status" { (error) }
            }
        }
        @if job.error.is_some() || fresh_checks {
            @if row.active && job.phase != Phase::RestoreDns && !unresolved && !expired && !fresh_checks && !job.needs_purchase_approval() {
                form method="post" action=(&destination) {
                    input type="hidden" name="action" value="resume";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    button.ed-abtn.ed-abtn--primary type="submit" {
                        (tr(lang, "Resume replacement", "Продолжить замену"))
                    }
                }
            }
            @if can_switch_to_one_slot(job, row) {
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
            @if expired {
                form.ed-form method="post" action=(&destination) autocomplete="off" {
                    input type="hidden" name="action" value="resolve-expired";
                    input type="hidden" name="attempt" value=(&job.create_key);
                    p.ed-form-hint {
                        (tr(lang, "The retry window ended. If vpnctl finds this VPS, it will resume the existing replacement.",
                            "Срок повтора истёк. Если vpnctl найдёт этот VPS, он продолжит текущую замену."))
                    }
                    (absence_confirmation(lang))
                    fieldset {
                        legend { (tr(lang, "If the VPS is absent", "Если VPS отсутствует")) }
                        @if !row.held {
                            label {
                                input type=(if fresh_checks { "checkbox" } else { "radio" }) name="resolution" value="close-expired" required;
                                " " (tr(lang, "Close the attempt and disable automatic starts", "Закрыть попытку и выключить автозапуск"))
                            }
                        }
                        @if !fresh_checks {
                            label {
                                input type=(if row.held { "checkbox" } else { "radio" }) name="resolution" value="retry-expired" required;
                                " " (tr(lang, "Authorize a new paid order", "Разрешить новый платный заказ"))
                            }
                        }
                    }
                    button.ed-abtn.ed-abtn--primary type="submit" {
                        (tr(lang, "Confirm selection", "Подтвердить выбор"))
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
        } @else if row.active && !job.needs_purchase_approval() {
            p { (tr(lang, "You can close this page while the task is running.", "Операция продолжится, если закрыть эту страницу.")) }
            a.ed-abtn.ed-abtn--secondary href=(&destination) {
                (tr(lang, "Refresh status", "Обновить статус"))
            }
        }
        @if row.active && (unresolved || (fresh_checks && job.first_request.is_some())) {
            form method="post" action=(&destination) {
                input type="hidden" name="action" value="read-back";
                input type="hidden" name="attempt" value=(&job.create_key);
                button.ed-abtn.ed-abtn--primary type="submit" {
                    @if fresh_checks {
                        (tr(lang, "Check ServersCamp for this order", "Проверить заказ в ServersCamp"))
                    } @else if clouding {
                        (tr(lang, "Check Clouding for this order", "Проверить заказ в Clouding"))
                    } @else {
                        (tr(lang, "Check Serverspace for this order", "Проверить заказ в Serverspace"))
                    }
                }
            }
        }
        @if row.active && unresolved {
            @if can_abandon_order(job, row) {
                form.ed-form method="post" action=(&destination) {
                    input type="hidden" name="action" value=(if clouding { "abandon-clouding" } else { "abandon-serverspace" });
                    input type="hidden" name="attempt" value=(&job.create_key);
                    (absence_confirmation(lang))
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

fn absence_confirmation(lang: Locale) -> Markup {
    html! {
        label {
            (tr(lang, "Enter the exact order attempt name shown above", "Введите точное имя попытки заказа, указанное выше"))
            input.ed-field type="text" name="attempt_name" autocomplete="off" spellcheck="false" required;
        }
        label {
            input type="checkbox" name="confirmed_absent" value="1" required;
            " " (tr(lang, "I verified in the original provider account or with support that no VPS exists for this attempt and no pending request can still create one.",
                "Я проверил в исходной учётной записи или через поддержку провайдера, что VPS для этой попытки отсутствует и ожидающий запрос уже не сможет его создать."))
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
                && (job.first_request.is_none() || unexpired_quota_order(job, row)))
}

fn needs_fresh_checks(job: &Job, row: &ServersCampJob) -> bool {
    row.active
        && !row.held
        && job.phase == Phase::Create
        && job.candidate_vps.is_none()
        && Provider::from_hoster(&job.source.hoster) == Some(Provider::ServersCamp)
        && job.automatic_route.is_some()
        && job.automatic_ports.is_empty()
}

fn fresh_checks_message(lang: Locale) -> &'static str {
    tr(
        lang,
        "This automatic replacement has no record of which VPN ports timed out. A new order or one-slot replacement requires fresh outage checks.",
        "Для этой автоматической замены не сохранились данные о том, какие порты VPN не ответили. Для нового заказа или замены с одним слотом нужно заново проверить доступность узла.",
    )
}

fn unexpired_quota_order(job: &Job, row: &ServersCampJob) -> bool {
    row.active
        && !row.held
        && Provider::from_hoster(&job.source.hoster) == Some(Provider::ServersCamp)
        && job.phase == Phase::Create
        && job.quota_blocked
        && !job.delete_first
        && !order_expired(job)
}

fn can_switch_to_one_slot(job: &Job, row: &ServersCampJob) -> bool {
    unexpired_quota_order(job, row) && !needs_fresh_checks(job, row)
}

fn can_close_expired_serverscamp(job: &Job, row: &ServersCampJob) -> bool {
    row.active
        && job.candidate_vps.is_none()
        && Provider::from_hoster(&job.source.hoster) == Some(Provider::ServersCamp)
        && job.phase == Phase::Create
        && order_expired(job)
}

fn can_approve_held_order(job: &Job, row: &ServersCampJob) -> bool {
    row.active
        && row.held
        && job.needs_purchase_approval()
        && job.source_confirmed
        && job.source_delete_intent
        && job.candidate_vps.is_none()
        && Provider::from_hoster(&job.source.hoster) == Some(Provider::ServersCamp)
}

fn held_order_form(job: &Job, lang: Locale, secret: &str) -> Markup {
    let Ok(fingerprint) = plan_fingerprint(secret, job) else {
        return html! {
            p.ed-alert.ed-alert--warn { (tr(lang, "Could not verify the replacement plan.", "Не удалось проверить план замены.")) }
        };
    };
    html! {
        form.ed-form method="post" action=(path(&job.source.id)) autocomplete="off" {
            input type="hidden" name="action" value="authorize-held-order";
            input type="hidden" name="attempt" value=(&job.create_key);
            input type="hidden" name="attempt_name" value=(&job.name);
            input type="hidden" name="plan_fingerprint" value=(fingerprint);
            p.ed-alert.ed-alert--warn role="status" {
                (tr(lang,
                    "The original VPS was removed. This automatic job has no saved VPN port checks. Delivery stays on hold until the replacement is verified.",
                    "Исходный VPS удалён. Для этой автоматической замены не сохранились результаты проверки портов VPN. Узел скрыт из подписок до проверки нового VPS."))
            }
            label {
                input type="checkbox" name="resolution" value="approve-purchase" required;
                " " (tr(lang, "I authorize one paid order for", "Я разрешаю один платный заказ по тарифу"))
                " " (job.plan) " · " (price(job, lang))
            }
            button.ed-abtn.ed-abtn--danger type="submit" {
                (tr(lang, "Approve paid replacement", "Подтвердить платную замену"))
            }
        }
    }
}

// Only reviewed, static text can reach the page. In particular, never forward
// a provider response, credential path or inventory diagnostic to the browser.
fn plan_unavailable(error: &anyhow::Error, lang: Locale) -> &'static str {
    use crate::provider_first_vps::serverspace::Error as ServerspaceError;
    use vpnctl_inventory::SqliteInventoryError;

    let access = tr(
        lang,
        "Could not verify provider API access. Check the API key and its account permissions, then reload this page.",
        "Не удалось подтвердить доступ к API провайдера. Проверьте ключ API и его права в учётной записи, затем обновите страницу.",
    );
    let unreadable_token = tr(
        lang,
        "Could not read the provider API token. Check the token file and whether vpnctl can read it.",
        "Не удалось прочитать токен API провайдера. Проверьте файл с токеном и права vpnctl на чтение.",
    );
    let provider_unavailable = tr(
        lang,
        "Could not get a valid response from the provider. Check the provider's service status and try again.",
        "Не удалось получить корректный ответ от провайдера. Проверьте состояние его сервисов и повторите попытку.",
    );
    let missing = tr(
        lang,
        "Server not found. Open the server list and select the current node.",
        "Сервер не найден. Откройте список серверов и выберите нужный узел.",
    );
    let fallback = tr(
        lang,
        "Could not verify the replacement plan. Check the server settings and reload this page.",
        "Не удалось проверить план замены. Проверьте настройки сервера и обновите страницу.",
    );
    if let Some(reason) = error.downcast_ref::<ServerspaceError>() {
        return match reason {
            ServerspaceError::NotConfigured => tr(
                lang,
                "Configure the Serverspace token file and project ID.",
                "Для доступа к API Serverspace укажите файл с токеном и идентификатор проекта.",
            ),
            ServerspaceError::CredentialFile => unreadable_token,
            ServerspaceError::InvalidCredential | ServerspaceError::ProjectMismatch => tr(
                lang,
                "Could not verify Serverspace API access. Check the token file and project ID.",
                "Не удалось подтвердить доступ к API Serverspace. Проверьте файл с токеном и идентификатор проекта.",
            ),
            ServerspaceError::Http(code) if matches!(code.as_u16(), 401 | 403) => access,
            ServerspaceError::Http(_)
            | ServerspaceError::Transport
            | ServerspaceError::BodyLimit
            | ServerspaceError::Response => provider_unavailable,
            ServerspaceError::ProjectBlocked => tr(
                lang,
                "The Serverspace project is blocked. Check the project status in the Serverspace console.",
                "Проект Serverspace заблокирован. Проверьте статус проекта в панели Serverspace.",
            ),
            ServerspaceError::InsufficientFunds => tr(
                lang,
                "The Serverspace project has no positive balance for the paid quote. Check the project balance.",
                "Для платной замены нужен положительный баланс проекта Serverspace. Проверьте баланс в панели провайдера.",
            ),
            ServerspaceError::ProfileUnavailable => tr(
                lang,
                "The selected Serverspace location, image, or configuration is unavailable. Check availability in the Serverspace console.",
                "Регион, образ или конфигурация VPS недоступны. Проверьте их доступность в панели Serverspace.",
            ),
            ServerspaceError::RecoveryData => tr(
                lang,
                "Serverspace reports backup service or recovery data for this server. Review the recovery settings in the Serverspace console.",
                "Для этого VPS включено резервное копирование или есть данные восстановления. Проверьте настройки восстановления в панели Serverspace.",
            ),
            _ => fallback,
        };
    }
    if error.downcast_ref::<super::CreateError>() == Some(&super::CreateError::Quota) {
        return tr(
            lang,
            "The provider reports that the account has no available VPS slot. Check the account limit in the provider console.",
            "Для нового VPS нет свободного слота. Проверьте лимит серверов в панели провайдера.",
        );
    }
    // Match the exact public-facing context before a nested inventory error.
    match error.to_string().as_str() {
        "This VPS provider does not support managed replacement."
        | "The VPS provider is unsupported." => tr(
            lang,
            "This VPS provider does not support managed replacement. Check the Hosting provider field in server setup.",
            "Для этого провайдера замена VPS через vpnctl недоступна. Проверьте поле «Хостер» в настройках сервера.",
        ),
        "Server not found." => missing,
        "Replacement requires IPv4, root and SSH port 22." => tr(
            lang,
            "Replacement requires IPv4, root and SSH port 22. Check the server connection settings.",
            "Для замены нужны IPv4, пользователь root и порт SSH 22. Проверьте настройки подключения к серверу.",
        ),
        "Serverspace replacement requires a public IPv4 and pinned SSH identity." => tr(
            lang,
            "Serverspace replacement requires a public IPv4 and pinned SSH identity. Check the address and host fingerprint in server setup.",
            "Для замены в Serverspace нужны публичный IPv4 и сохранённый отпечаток SSH. Проверьте их в настройках сервера.",
        ),
        "This replacement requires direct SSH access." => tr(
            lang,
            "This replacement requires direct SSH access. Check the SSH route in server setup.",
            "Для замены нужен прямой доступ по SSH. Проверьте маршрут SSH в настройках сервера.",
        ),
        "A source with an SSH gateway requires a public IPv4." => tr(
            lang,
            "A source with an SSH gateway requires a public IPv4. Check the address in server setup.",
            "Для замены через SSH-шлюз нужен публичный IPv4 исходного VPS. Проверьте адрес в настройках сервера.",
        ),
        "The original SSH route requires a single inventory gateway with verified host pins." => {
            tr(
                lang,
                "The original SSH route requires a single inventory gateway with verified host pins. Check the gateway and both host fingerprints in server setup.",
                "В маршруте SSH допустим только один шлюз из списка серверов. Проверьте шлюз и сохранённые отпечатки обоих серверов в настройках.",
            )
        }
        "Replacement requires a VPN exit node." => tr(
            lang,
            "Replacement requires a VPN exit node. Check the server role in setup.",
            "Заменить можно только выходной узел VPN. Проверьте роль сервера в настройках.",
        ),
        "The source must use a direct client route." => tr(
            lang,
            "The source must use a direct client route. Check the client route in server setup.",
            "Клиенты должны подключаться к исходному VPS напрямую. Проверьте маршрут клиентов в настройках сервера.",
        ),
        "Clouding API access is not configured." => tr(
            lang,
            "Clouding API access is not configured. Configure the Clouding API key for vpnctl and reload this page.",
            "Доступ к API Clouding не настроен. Укажите ключ API Clouding для vpnctl и обновите страницу.",
        ),
        "ServersCamp API access is not configured." => tr(
            lang,
            "ServersCamp API access is not configured. Configure the ServersCamp token for vpnctl and reload this page.",
            "Доступ к API ServersCamp не настроен. Укажите токен ServersCamp для vpnctl и обновите страницу.",
        ),
        "Clouding API token could not be read." | "ServersCamp API token could not be read." => {
            unreadable_token
        }
        "ServersCamp API token is invalid."
        | "Clouding API key is empty."
        | "Provider credential is invalid."
        | "ServersCamp API read returned HTTP 401."
        | "ServersCamp API read returned HTTP 403."
        | "Clouding API read returned HTTP 401."
        | "Clouding API read returned HTTP 403." => access,
        "ServersCamp API connection failed."
        | "Clouding API connection failed."
        | "ServersCamp API response was interrupted."
        | "Clouding API response was interrupted."
        | "ServersCamp returned an unexpected response."
        | "Clouding returned an unexpected response." => provider_unavailable,
        "The account does not contain the current VPS IPv4." => tr(
            lang,
            "The account does not contain the current VPS IPv4. Check the address and account in the provider console.",
            "В этой учётной записи нет VPS с текущим IPv4. Сверьте адрес и учётную запись в панели провайдера.",
        ),
        "The original Clouding VPS is absent." | "The original Serverspace VPS is absent." => tr(
            lang,
            "The original VPS was not found. Check its ID and address in the provider console.",
            "Исходный VPS не найден. Проверьте его идентификатор и адрес в панели провайдера.",
        ),
        "More than one VPS matches the current IPv4."
        | "The current IPv4 does not belong to the recorded provider VPS."
        | "The Clouding VPS address changed during planning."
        | "Serverspace did not confirm a unique VPS with the recorded name and IPv4." => tr(
            lang,
            "Could not uniquely identify the original VPS. Compare its ID and IPv4 with the provider console.",
            "Не удалось однозначно определить исходный VPS. Сверьте его идентификатор и IPv4 с данными в панели провайдера.",
        ),
        "The provider must report the source VPS running or stopped." => tr(
            lang,
            "The provider must report the source VPS running or stopped. Check its status in the provider console.",
            "Для замены исходный VPS должен быть запущен или остановлен. Проверьте его статус в панели провайдера.",
        ),
        "Serverspace did not confirm the original running VPS and root login." => tr(
            lang,
            "Serverspace did not confirm the original running VPS and root login. Check its name, IPv4, state and login in the Serverspace console.",
            "Serverspace не подтвердил данные исходного VPS. Проверьте в панели имя, IPv4, состояние сервера и пользователя root.",
        ),
        "The existing ServersCamp VPS plan could not be quoted."
        | "The VPS price is invalid."
        | "Clouding did not return a valid hourly and monthly price." => tr(
            lang,
            "Could not verify the price of the current VPS plan. Check the rate in the provider console and try again.",
            "Не удалось проверить стоимость текущего тарифа VPS. Сверьте цену в панели провайдера и повторите попытку.",
        ),
        "The existing VPS image is unavailable." => tr(
            lang,
            "The existing VPS image is unavailable. Check the image catalog in the provider console.",
            "Текущий образ VPS недоступен. Проверьте каталог образов в панели провайдера.",
        ),
        "The VPS plan is out of stock." => tr(
            lang,
            "The VPS plan is out of stock. Check availability in the provider console and try again later.",
            "Сейчас нет свободных VPS на этом тарифе. Проверьте наличие в панели провайдера и повторите попытку позже.",
        ),
        "ServersCamp requires enough balance for a full month of the plan." => tr(
            lang,
            "ServersCamp requires enough balance for a full month of the plan. Check the account balance.",
            "Для заказа в ServersCamp на счёте должна быть сумма за полный месяц по тарифу. Проверьте баланс.",
        ),
        _ => match error.downcast_ref::<SqliteInventoryError>() {
            Some(SqliteInventoryError::ServerNotFound) => missing,
            Some(_) => tr(
                lang,
                "Could not read the server configuration from inventory. Reopen the server from the server list.",
                "Не удалось прочитать настройки узла. Откройте его заново из списка серверов.",
            ),
            None => fallback,
        },
    }
}

pub(crate) async fn view(
    State(state): State<AppState>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let id = ServerId(id);
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let policy = match state.inv.serverscamp_auto_policy(&id).await {
        Ok(policy) => policy,
        Err(_) => {
            return bad_request(tr(
                lang,
                "Could not read automatic replacement settings. Reload this page.",
                "Не удалось прочитать настройки автозамены. Обновите страницу.",
            ));
        }
    };
    let automatic_enabled = policy.is_some();
    let existing = match state.inv.serverscamp_job(&id).await {
        Ok(Some(row)) => match decode(&row) {
            Ok(job) => Some((job, row)),
            Err(_) => {
                return bad_request(tr(
                    lang,
                    "Could not read the saved replacement record. Reopen the server from the server list.",
                    "Не удалось прочитать сохранённые данные о замене. Откройте сервер заново из списка серверов.",
                ));
            }
        },
        Ok(None) => None,
        Err(_) => {
            return bad_request(tr(
                lang,
                "Could not read replacement status. Reload this page.",
                "Не удалось прочитать статус замены. Обновите страницу.",
            ));
        }
    };
    let pending = existing.as_ref().is_some_and(|(_, row)| row.active);
    let mut route_check = None;
    let mut can_check_route = false;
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
                if provider == Some(Provider::Serverspace)
                    && let Some(policy) = &policy
                {
                    can_check_route = true;
                    if query.as_deref() == Some("check_route=1") {
                        route_check = Some(automatic::check_route(&state, &source, policy).await);
                    }
                }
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
    let setting = if pending {
        None
    } else {
        policy
            .as_ref()
            .zip(provider)
            .and_then(|(row, provider)| automatic::traffic_setting(row, provider))
    };
    let allow = matches!(setting, Some((_, true)));
    let recent_traffic = if can_check_route || setting.is_some() {
        automatic::traffic(&state, &id, allow)
            .await
            .unwrap_or(automatic::Traffic::Missing)
    } else {
        automatic::Traffic::Missing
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
        @if let Some((job, row)) = existing.as_ref() {
            (status(job, row, lang))
            @if can_approve_held_order(job, row) {
                (held_order_form(job, lang, &state.admin_session_secret))
            }
        }
        @if automatic_enabled {
            @if provider == Some(Provider::Serverspace) && matches!(quoted, Some(Err(_))) {
                p { (tr(lang, "Automatic replacement is waiting for a valid plan.", "Автозамена приостановлена. Не удалось подготовить план замены.")) }
            } @else if matches!(route_check, Some(Err(_) | Ok(automatic::RouteCheck::Changed(_)))) {
                p { (tr(lang, "Automatic replacement is waiting for route verification.", "Автозамена ожидает подтверждения маршрута.")) }
            } @else {
                p { (tr(lang, "Automatic replacement is enabled.", "Автоматическая замена включена.")) }
            }
            @if let Some((revision, _)) = &setting {
                p {
                    @if allow {
                        (tr(lang, "Traffic limit for six minutes: 256 KiB total. Any active connection or missing sample blocks replacement.",
                            "Лимит за шесть минут — 256 КиБ на весь сервер. Активное соединение или пропуск замеров остановят замену."))
                    } @else {
                        (tr(lang, "Automatic replacement requires zero traffic and no active connections for six minutes.",
                            "Для автозамены нужны шесть минут без трафика и активных соединений."))
                    }
                    " " (tr(lang, "The client route must still time out on SSH and all VPN ports three times in a row.",
                        "Из подтверждённой сети SSH и все порты VPN должны три раза подряд не ответить в срок."))
                }
                form method="post" action=(path(&id)) {
                    input type="hidden" name="policy_revision" value=(revision);
                    @if allow {
                        button.ed-abtn.ed-abtn--secondary type="submit" name="action" value="traffic-zero" {
                            (tr(lang, "Require zero traffic", "Требовать нулевой трафик"))
                        }
                    } @else {
                        p.ed-form-hint {
                            (tr(lang, "A short user session can fit within 256 KiB. Replacement may interrupt it.",
                                "Короткий сеанс пользователя может уложиться в 256 КиБ. Замена может его прервать."))
                        }
                        button.ed-abtn.ed-abtn--secondary type="submit" name="action" value="traffic-256" {
                            (tr(lang, "Allow up to 256 KiB in six minutes", "Разрешить до 256 КиБ за шесть минут"))
                        }
                    }
                }
            }
            @if can_check_route || setting.is_some() {
                p {
                    @match recent_traffic {
                        automatic::Traffic::Busy if allow => (tr(lang, "Traffic exceeded 256 KiB or a connection was active. Automatic starts are paused.",
                            "Трафик превысил 256 КиБ или были активные соединения. Автозамена приостановлена.")),
                        automatic::Traffic::Busy => (tr(lang, "VPN activity in the last six minutes prevents an automatic start.",
                            "За последние шесть минут был VPN-трафик или активные подключения. Автозамена ждёт прекращения активности.")),
                        automatic::Traffic::Allowed(bytes) if allow => {
                            (tr(lang, "Bytes counted in six minutes", "Учтено байт за шесть минут")) " — " (bytes) ". "
                            (tr(lang, "No active connections observed.", "Активных соединений не обнаружено."))
                        },
                        automatic::Traffic::Allowed(_) => (tr(lang, "No VPN activity in the last six minutes.",
                            "За последние шесть минут активности не было.")),
                        automatic::Traffic::Missing => (tr(lang, "Recent VPN traffic data is unavailable. Automatic starts are paused.",
                            "Недостаточно свежих данных о VPN-трафике. Автозапуск приостановлен.")),
                    }
                }
            }
            @if can_check_route {
                @if let Some(result) = &route_check {
                    p role="status" {
                        @match result {
                            Ok(automatic::RouteCheck::Changed(_)) => (tr(lang, "The client network's public IP changed. Review the price and approve the new route to resume automatic starts.",
                                "Внешний IP клиентской сети изменился. Для автозапуска проверьте цену и подтвердите новый маршрут.")),
                            Ok(automatic::RouteCheck::TimedOut) => (tr(lang, "The approved client route timed out on SSH and all VPN ports.",
                                "Из подтверждённой сети SSH и все VPN-порты не ответили в срок.")),
                            Ok(automatic::RouteCheck::Responding) => (tr(lang, "The approved client route did not confirm a complete outage.",
                                "Проверка из подтверждённой сети не выявила полной недоступности.")),
                            Err(_) => (tr(lang, "The client route could not be verified. Automatic starts require a successful route check.",
                                "Не удалось проверить клиентскую сеть. Для автозапуска нужна успешная проверка маршрута.")),
                        }
                    }
                }
                a.ed-abtn.ed-abtn--secondary href=(format!("{}?check_route=1", path(&id))) {
                    (tr(lang, "Check client route", "Проверить клиентскую сеть"))
                }
            }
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
                } @else if let Some(Ok(automatic::RouteCheck::Changed(digest))) = &route_check {
                    input type="hidden" name="checked_route" value=(digest);
                    button.ed-abtn.ed-abtn--secondary type="submit" name="action" value="enable-auto" {
                        (tr(lang, "Approve the current route and price for automatic replacement",
                            "Подтвердить текущий маршрут и цену для автозамены"))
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
            p.ed-alert.ed-alert--warn role="status" { (plan_unavailable(error, lang)) }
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

fn unique_field(body: &str, key: &str) -> Option<String> {
    let mut values = url::form_urlencoded::parse(body.as_bytes())
        .filter_map(|(name, value)| (name == key).then_some(value));
    let value = values.next()?;
    values.next().is_none().then(|| value.into_owned())
}

fn expired_resolution(body: &str, held: bool) -> Option<&'static str> {
    match unique_field(body, "resolution").as_deref() {
        Some("retry-expired") => Some("retry-expired"),
        Some("close-expired") if !held => Some("close-expired"),
        _ => None,
    }
}

pub(crate) async fn submit(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let id = ServerId(id);
    let lang = Locale::from_request(&headers);
    let action = unique_field(&body, "action");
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
        Some(action @ ("traffic-256" | "traffic-zero")) => {
            let revision = unique_field(&body, "policy_revision").unwrap_or_default();
            if revision.is_empty()
                || automatic::change_traffic_setting(
                    &state,
                    &id,
                    &revision,
                    action == "traffic-256",
                )
                .await
                .is_err()
            {
                return bad_request(tr(
                    lang,
                    "Could not update the traffic limit. Reload the replacement page.",
                    "Не удалось изменить лимит трафика. Обновите страницу замены сервера.",
                ));
            }
        }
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
                let checked_route = unique_field(&body, "checked_route");
                if let Err(error) = automatic::enable(&state, &job, checked_route.as_deref()).await
                {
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
            | "resolve-expired"
            | "authorize-held-order"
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
            if unique_field(&body, "attempt").as_deref() != Some(&job.create_key) {
                return bad_request(tr(
                    lang,
                    "The replacement attempt changed. Reload its status.",
                    "Попытка замены изменилась. Обновите страницу статуса.",
                ));
            }
            if matches!(
                action,
                "abandon-clouding" | "abandon-serverspace" | "resolve-expired"
            ) && (unique_field(&body, "confirmed_absent").as_deref() != Some("1")
                || unique_field(&body, "attempt_name").as_deref() != Some(job.name.as_str()))
            {
                return bad_request(tr(
                    lang,
                    "Confirm that the VPS is absent and enter the exact saved order attempt name.",
                    "Подтвердите отсутствие VPS и введите точное имя сохранённой попытки заказа.",
                ));
            }
            if action == "authorize-held-order" {
                if !can_approve_held_order(&job, &row)
                    || unique_field(&body, "attempt_name").as_deref() != Some(job.name.as_str())
                    || !plan_fingerprint(&state.admin_session_secret, &job).is_ok_and(|current| {
                        unique_field(&body, "plan_fingerprint").is_some_and(|approved| {
                            bool::from(approved.as_bytes().ct_eq(current.as_bytes()))
                        })
                    })
                {
                    return bad_request(tr(
                        lang,
                        "The order or quote changed. Reload the replacement page.",
                        "Заказ или цена изменились. Обновите страницу замены.",
                    ));
                }
                if unique_field(&body, "resolution").as_deref() != Some("approve-purchase") {
                    return bad_request(tr(
                        lang,
                        "Confirm the paid order for this attempt.",
                        "Подтвердите платный заказ для этой попытки.",
                    ));
                }
            }
            let action = if action == "resolve-expired" {
                let Some(choice) = expired_resolution(&body, row.held) else {
                    return bad_request(tr(
                        lang,
                        "Choose an action for the expired order attempt.",
                        "Выберите действие для попытки заказа с истёкшим сроком.",
                    ));
                };
                choice
            } else {
                action
            };
            if let Err(error) = recover(&state, &row, &mut job, action, lang).await {
                return bad_request(&error.to_string());
            }
        }
        _ => {
            return bad_request(tr(
                lang,
                "Choose a replacement action shown on the setup page.",
                "Выберите действие для замены на странице настройки.",
            ));
        }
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
    lang: Locale,
) -> anyhow::Result<()> {
    let provider = Provider::from_hoster(&job.source.hoster);
    let serverspace = provider == Some(Provider::Serverspace);
    let parallel = requires_parallel(provider);
    let fresh_checks = needs_fresh_checks(job, row);
    let allowed = match action {
        "cancel" => can_cancel(job, row),
        "one-slot" => can_switch_to_one_slot(job, row),
        "authorize-held-order" => can_approve_held_order(job, row),
        "retry-expired" => !fresh_checks && can_close_expired_serverscamp(job, row),
        "close-expired" => !row.held && can_close_expired_serverscamp(job, row),
        "discard" => can_discard(job, row),
        "resume" => {
            job.phase != Phase::RestoreDns
                && !fresh_checks
                && !job.needs_purchase_approval()
                && !parallel_order_unresolved(job)
                && !can_close_expired_serverscamp(job, row)
        }
        "read-back" => {
            parallel_order_unresolved(job) || (fresh_checks && job.first_request.is_some())
        }
        "abandon-clouding" => provider == Some(Provider::Clouding) && can_abandon_order(job, row),
        "abandon-serverspace" => serverspace && can_abandon_order(job, row),
        _ => false,
    };
    anyhow::ensure!(
        allowed
            && (matches!(
                action,
                "cancel"
                    | "read-back"
                    | "abandon-clouding"
                    | "abandon-serverspace"
                    | "authorize-held-order"
            ) || job.error.is_some()
                || (fresh_checks && action == "close-expired")),
        "{}",
        if fresh_checks {
            fresh_checks_message(lang)
        } else {
            "This action is unavailable at the current replacement step."
        }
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
            if fresh_checks {
                anyhow::bail!(
                    "{}",
                    tr(
                        lang,
                        "ServersCamp does not list a VPS for this attempt yet. Check the ServersCamp console before closing it.",
                        "В ServersCamp пока нет VPS для этой попытки. Перед закрытием попытки проверьте панель ServersCamp."
                    )
                );
            }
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
    if matches!(
        action,
        "cancel" | "one-slot" | "retry-expired" | "close-expired"
    ) && job.phase == Phase::Create
        && job.first_request.is_some()
        && reconcile_order(job, &client(&job.source).await?).await?
    {
        return save(state, row, job, row.held).await;
    }
    if action == "discard" {
        ensure_unowned_candidate_ip(state, job.candidate_ip).await?;
    }
    if action == "close-expired"
        || (parallel
            && matches!(
                action,
                "discard" | "abandon-clouding" | "abandon-serverspace"
            ))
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
        "authorize-held-order" => job.approved_purchase_key = Some(job.create_key.clone()),
        "retry-expired" => {
            reset_order(job);
            if job.needs_purchase_approval() {
                // The paid retry was explicitly selected for this new attempt.
                job.approved_purchase_key = Some(job.create_key.clone());
            }
        }
        "discard" => job.phase = Phase::Discard,
        "abandon-clouding" | "abandon-serverspace" | "close-expired" => {
            job.phase = Phase::Cancelled
        }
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

    #[test]
    fn replacement_plan_messages_hide_unreviewed_details_in_both_locales() {
        let unknown = anyhow::anyhow!("unrecognized provider response: <fixture-private>");
        let near_match = anyhow::anyhow!("Clouding API access is not configured. /fixture-private");
        let inventory = anyhow::Error::new(vpnctl_inventory::SqliteInventoryError::Invalid(
            "fixture-private".into(),
        ));
        for (lang, fallback, inventory_reason) in [
            (
                Locale::En,
                "Could not verify the replacement plan.",
                "Could not read the server configuration from inventory.",
            ),
            (
                Locale::Ru,
                "Не удалось проверить план замены.",
                "Не удалось прочитать настройки узла.",
            ),
        ] {
            for error in [&unknown, &near_match] {
                let message = plan_unavailable(error, lang);
                assert!(message.starts_with(fallback));
                assert!(!message.contains("fixture-private"));
            }
            let message = plan_unavailable(&inventory, lang);
            assert!(message.starts_with(inventory_reason));
            assert!(!message.contains("fixture-private"));
        }
        let route = inventory.context(
            "The original SSH route requires a single inventory gateway with verified host pins.",
        );
        assert!(plan_unavailable(&route, Locale::En).contains("Check the gateway"));
        let ru = plan_unavailable(&route, Locale::Ru);
        assert!(ru.contains("Проверьте шлюз"));
        assert!(!ru.contains("fixture-private"));
    }

    #[test]
    fn replacement_plan_messages_distinguish_missing_source_from_unverified_price() {
        let source = anyhow::anyhow!("The account does not contain the current VPS IPv4.");
        let price = anyhow::anyhow!("The existing ServersCamp VPS plan could not be quoted.");
        assert!(plan_unavailable(&source, Locale::En).contains("Check the address and account"));
        assert!(plan_unavailable(&source, Locale::Ru).contains("Сверьте адрес и учётную запись"));
        assert!(plan_unavailable(&price, Locale::En).contains("Check the rate"));
        assert!(plan_unavailable(&price, Locale::Ru).contains("Сверьте цену"));
    }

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
        let html = status(&job, &row, Locale::Ru).into_string();
        assert!(html.contains("name=\"attempt_name\""));
        assert!(html.contains("ожидающий запрос уже не сможет его создать"));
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
        assert!(!can_cancel(&job, &row));
    }

    #[test]
    fn expired_serverscamp_order_shows_the_exact_attempt_and_explicit_spending_choice() {
        let (mut job, mut row) = clouding_fixture();
        job.source.hoster = "ServersCamp".into();
        job.first_request = Some(chrono::Utc::now().timestamp() - super::super::CREATE_WINDOW - 1);
        job.error = Some("fixture order needs reconciliation".into());
        job.quota_blocked = true;

        let html = status(&job, &row, Locale::En).into_string();
        assert!(html.contains(&job.name));
        assert!(html.contains(&job.create_key));
        assert!(html.contains("name=\"attempt_name\""));
        assert!(html.contains("name=\"confirmed_absent\""));
        assert!(
            html.contains("type=\"radio\" name=\"resolution\" value=\"retry-expired\" required")
        );
        assert!(
            html.contains("type=\"radio\" name=\"resolution\" value=\"close-expired\" required")
        );
        assert!(!html.contains("value=\"cancel\""));
        assert!(!html.contains("value=\"resume\""));
        assert!(!html.contains("value=\"one-slot\""));

        row.held = true;
        job.delete_first = true;
        job.source_delete_intent = true;
        let held = status(&job, &row, Locale::Ru).into_string();
        assert!(held.contains("Разрешить новый платный заказ"));
        assert!(
            held.contains("type=\"checkbox\" name=\"resolution\" value=\"retry-expired\" required")
        );
        assert!(!held.contains("value=\"close-expired\""));
        for markup in [html, held] {
            assert!(markup.contains("name=\"action\" value=\"resolve-expired\""));
            assert!(!markup.contains(" checked"));
            assert_eq!(markup.matches("type=\"submit\"").count(), 1);
            let (_, button) = markup.split_once("<button").unwrap();
            let (attributes, _) = button.split_once('>').unwrap();
            assert!(attributes.contains("type=\"submit\""));
            assert!(!attributes.contains("name=") && !attributes.contains("value="));
            assert_eq!(markup.matches("value=\"retry-expired\"").count(), 1);
        }
    }

    #[test]
    fn expired_order_requires_one_available_resolution() {
        for held in [false, true] {
            assert_eq!(
                expired_resolution("resolution=retry-expired", held),
                Some("retry-expired")
            );
            assert_eq!(
                expired_resolution("resolution=close-expired", held),
                (!held).then_some("close-expired")
            );
            assert_eq!(expired_resolution("confirmed_absent=1", held), None);
            assert_eq!(
                expired_resolution("resolution=retry-expired&resolution=close-expired", held),
                None
            );
            assert_eq!(
                expired_resolution("resolution=retry-expired&%72esolution=close-expired", held),
                None
            );
            assert_eq!(
                expired_resolution("%72esolution=retry-expired&resolution=retry-expired", held),
                None
            );
            assert_eq!(
                expired_resolution("%72esolution=retry%2Dexpired", held),
                Some("retry-expired")
            );
        }
    }

    #[test]
    fn unexpired_quota_rejection_keeps_the_manual_one_slot_option() {
        let (mut job, row) = clouding_fixture();
        job.source.hoster = "ServersCamp".into();
        job.first_request = Some(chrono::Utc::now().timestamp());
        job.quota_blocked = true;
        job.error = Some("fixture quota rejection".into());
        assert!(can_switch_to_one_slot(&job, &row));
        assert!(can_cancel(&job, &row));
        let html = status(&job, &row, Locale::En).into_string();
        assert!(html.contains("value=\"one-slot\""));
        assert!(!html.contains("value=\"resolve-expired\""));
    }

    #[tokio::test]
    async fn unheld_legacy_orders_keep_read_back_and_exit_without_resetting_the_attempt() {
        use super::super::tests::{job_state, queued_job};
        use axum::http::StatusCode;

        for expired in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut job = queued_job();
            job.source.id = ServerId("fixture-legacy-order-controls".into());
            job.automatic_route = Some(std::net::Ipv4Addr::new(198, 51, 100, 2));
            job.quota_blocked = !expired;
            job.error = Some("fixture paused order".into());
            if expired {
                job.first_request =
                    Some(chrono::Utc::now().timestamp() - super::super::CREATE_WINDOW - 60);
            }
            let (state, row, writer) = job_state(&dir.path().join("inventory.db"), &job).await;
            for (lang, reason) in [
                (Locale::En, "fresh outage checks"),
                (Locale::Ru, "заново проверить доступность узла"),
            ] {
                let html = status(&job, &row, lang).into_string();
                assert!(html.contains(reason));
                assert!(html.contains("value=\"read-back\""));
                assert!(!html.contains("value=\"resume\""));
                assert!(!html.contains("value=\"one-slot\""));
                assert!(!html.contains("value=\"retry-expired\""));
                if expired {
                    assert!(html.contains("name=\"attempt_name\""));
                    assert!(html.contains("name=\"confirmed_absent\""));
                    assert!(html.contains(
                        "type=\"checkbox\" name=\"resolution\" value=\"close-expired\" required"
                    ));
                    assert!(!html.contains("value=\"cancel\""));
                } else {
                    assert!(html.contains("value=\"cancel\""));
                    assert!(!html.contains("value=\"resolve-expired\""));
                }
            }

            let blocked = if expired {
                format!(
                    "action=resolve-expired&confirmed_absent=1&attempt_name={}&resolution=retry-expired",
                    job.name
                )
            } else {
                "action=one-slot".to_owned()
            };
            for (action, locale) in [
                (blocked.as_str(), Locale::Ru),
                ("action=resume", Locale::En),
            ] {
                let mut headers = HeaderMap::new();
                headers.insert(
                    "cookie",
                    format!("vpnctl_lang={}", locale.cookie_value())
                        .parse()
                        .unwrap(),
                );
                let response = submit(
                    State(state.clone()),
                    Path(job.source.id.0.clone()),
                    headers,
                    format!("{action}&attempt={}", job.create_key),
                )
                .await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                assert!(
                    std::str::from_utf8(&body)
                        .unwrap()
                        .contains(fresh_checks_message(locale))
                );
                let saved = state.inv.active_serverscamp_job().await.unwrap().unwrap();
                assert!(!saved.held && saved.data == row.data);
            }

            job.automatic_ports = vec![443];
            let valid = status(&job, &row, Locale::En).into_string();
            assert!(!valid.contains("fresh outage checks"));
            assert!(valid.contains(if expired {
                "value=\"retry-expired\""
            } else {
                "value=\"one-slot\""
            }));
            writer.abort();
        }
    }

    #[test]
    fn held_legacy_order_keeps_explicit_paid_recovery() {
        let (mut job, mut row) = clouding_fixture();
        job.source.hoster = "ServersCamp".into();
        job.automatic_route = Some(std::net::Ipv4Addr::new(198, 51, 100, 2));
        job.source_confirmed = true;
        job.delete_first = true;
        job.source_delete_intent = true;
        job.error = Some("fixture paused order".into());
        row.held = true;
        assert!(can_approve_held_order(&job, &row));
        job.first_request = Some(chrono::Utc::now().timestamp() - super::super::CREATE_WINDOW - 60);
        let html = status(&job, &row, Locale::En).into_string();
        assert!(
            html.contains("type=\"checkbox\" name=\"resolution\" value=\"retry-expired\" required")
        );
        assert!(!html.contains("value=\"close-expired\""));
        assert!(!html.contains("fresh outage checks"));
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
