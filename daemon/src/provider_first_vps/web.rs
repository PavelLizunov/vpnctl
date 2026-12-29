use std::time::Duration;

use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use hmac::{Hmac, Mac};
use maud::{Markup, html};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use vpnctl_core::{Server, ServerId};

use super::order::{
    self, OrderApproval, OrderError, OrderPhase, OrderQuote, OrderState, ProviderKind, StepError,
};
use crate::AppState;
use crate::handlers::admin::helpers::{render_page, theme_accent_lang};
use crate::http_util::{form_field, path_segment_encode};
use crate::i18n::{Locale, tr};

pub(crate) const ORDERS_PATH: &str = "/admin/servers/order-vps";
pub(crate) const QUOTE_PATH: &str = "/admin/servers/order-vps/quote";
const QUOTE_DOMAIN: &[u8] = b"vpnctl-provider-first-vps-quote-v1";
const QUOTE_TTL_SECONDS: i64 = 600;
const RECOVERY_RESPONSE_WAIT: Duration = Duration::from_secs(12);
const MAX_QUOTE_TOKEN_BYTES: usize = 8 * 1024 - "quote=".len();

#[derive(Serialize, Deserialize)]
struct SignedQuote<T> {
    issued_at: i64,
    approval: T,
}

fn quote_key(secret: &str) -> Option<LessSafeKey> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(QUOTE_DOMAIN);
    UnboundKey::new(&aead::AES_256_GCM, &mac.finalize().into_bytes())
        .ok()
        .map(LessSafeKey::new)
}

fn sign_quote(secret: &str, approval: &OrderApproval, now: i64) -> Option<String> {
    let mut data = serde_json::to_vec(&SignedQuote {
        issued_at: now,
        approval,
    })
    .ok()?;
    let mut nonce = [0; aead::NONCE_LEN];
    getrandom::fill(&mut nonce).ok()?;
    quote_key(secret)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(QUOTE_DOMAIN),
            &mut data,
        )
        .ok()?;
    let mut payload = nonce.to_vec();
    payload.extend(data);
    let token = URL_SAFE_NO_PAD.encode(payload);
    (token.len() <= MAX_QUOTE_TOKEN_BYTES).then_some(token)
}

fn verify_quote(secret: &str, token: &str, now: i64) -> Option<(OrderApproval, i64)> {
    if token.len() > MAX_QUOTE_TOKEN_BYTES {
        return None;
    }
    let mut data = URL_SAFE_NO_PAD.decode(token).ok()?;
    let (nonce, payload) = data.split_at_mut_checked(aead::NONCE_LEN)?;
    let plaintext = quote_key(secret)?
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).ok()?,
            Aad::from(QUOTE_DOMAIN),
            payload,
        )
        .ok()?;
    let quote: SignedQuote<OrderApproval> = serde_json::from_slice(plaintext).ok()?;
    let expires_at = quote.issued_at.checked_add(QUOTE_TTL_SECONDS)?;
    (0..QUOTE_TTL_SECONDS)
        .contains(&now.checked_sub(quote.issued_at)?)
        .then_some((quote.approval, expires_at))
}

fn provider(value: &str) -> Option<ProviderKind> {
    match value {
        "clouding" => Some(ProviderKind::Clouding),
        "serverspace" => Some(ProviderKind::Serverspace),
        _ => None,
    }
}

fn provider_label(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Clouding => "Clouding",
        ProviderKind::Serverspace => "Serverspace",
    }
}

fn provider_path(kind: ProviderKind) -> String {
    format!("{ORDERS_PATH}?provider={}", kind.as_str())
}

fn order_path(id: &str) -> String {
    format!("{ORDERS_PATH}/{}", path_segment_encode(id))
}

fn eligible_jump(server: &Server) -> bool {
    server.jump_via.is_none()
        && server
            .trusted_host_fingerprint
            .as_deref()
            .and_then(vpnctl_host_fingerprint::canonicalize_sha256)
            .is_some()
}

async fn check_jump(state: &AppState, id: Option<&ServerId>) -> Result<(), StepError> {
    if let Some(id) = id {
        let selected = state
            .inv
            .get_server(id)
            .await
            .map_err(|_| StepError::SshUnavailable)?;
        if !selected.as_ref().is_some_and(eligible_jump) {
            return Err(StepError::SshUnavailable);
        }
    }
    Ok(())
}

fn route_label(jump: Option<&ServerId>, lang: Locale) -> &str {
    jump.map_or_else(|| tr(lang, "Direct", "Напрямую"), |id| id.0.as_str())
}

fn issue_label(issue: StepError, lang: Locale) -> &'static str {
    match issue {
        StepError::Unavailable => tr(
            lang,
            "The provider is temporarily unavailable. Try again later.",
            "Провайдер временно недоступен. Попробуйте позже.",
        ),
        StepError::CredentialUnavailable => tr(
            lang,
            "Provider credentials are missing or lack permission. Check provider access.",
            "Нет учётных данных провайдера или не хватает прав. Проверьте доступ.",
        ),
        StepError::AccountChanged | StepError::ProviderMismatch => tr(
            lang,
            "The provider account changed. Check the account before continuing.",
            "Учётная запись провайдера изменилась. Проверьте её перед продолжением.",
        ),
        StepError::QuoteChanged => tr(
            lang,
            "The provider price changed. Prepare a new quote.",
            "Цена у провайдера изменилась. Подготовьте новый расчёт.",
        ),
        StepError::QuoteExpired => tr(
            lang,
            "The approved quote expired before the order was sent. Prepare a new quote.",
            "Срок действия подтверждённого расчёта истёк до отправки заказа. Подготовьте новый расчёт.",
        ),
        StepError::SendWindowElapsed => tr(
            lang,
            "The send window ended before the paid request started. Prepare a fresh quote.",
            "Окно отправки закончилось до начала платного запроса. Подготовьте новый расчёт.",
        ),
        StepError::SshKeyChanged => tr(
            lang,
            "The deploy key changed. Prepare a new quote.",
            "Ключ деплоя изменился. Подготовьте новый расчёт.",
        ),
        StepError::InsufficientFunds => tr(
            lang,
            "The provider reports insufficient funds. Check the account balance.",
            "Провайдер сообщил о недостатке средств. Проверьте баланс.",
        ),
        StepError::ProfileUnavailable => tr(
            lang,
            "The selected configuration or location is unavailable. Choose another configuration.",
            "Выбранная конфигурация или регион недоступны. Выберите другую конфигурацию.",
        ),
        StepError::ResourceMismatch => tr(
            lang,
            "The VPS returned by the provider does not match the approved order. Check the attempt in the provider console.",
            "Данные VPS у провайдера расходятся с подтверждённым заказом. Проверьте попытку в панели провайдера.",
        ),
        StepError::ReconciliationRequired => tr(
            lang,
            "Check the saved attempt in the provider console, then reconcile the order.",
            "Проверьте сохранённую попытку в панели провайдера, затем сверьте заказ.",
        ),
        StepError::ProviderPresence => tr(
            lang,
            "The provider reports a VPS or a live or successful create task. Reconcile the saved attempt after checking it with the provider.",
            "Провайдер сообщает о VPS или об активной либо успешной задаче создания. Проверьте сохранённую попытку у провайдера и повторите сверку.",
        ),
        StepError::SshUnavailable => tr(
            lang,
            "The SSH route or deploy-key login could not be verified. Check the VPS and selected route.",
            "Не удалось проверить SSH-маршрут или вход по ключу деплоя. Проверьте VPS и выбранный маршрут.",
        ),
        StepError::RegistrationFailed => tr(
            lang,
            "Could not read or save the VPS registration in inventory. Resume setup to retry.",
            "Не удалось прочитать или сохранить запись о VPS в инвентаре. Продолжите настройку, чтобы повторить попытку.",
        ),
        StepError::InventoryConfigurationConflict => tr(
            lang,
            "The saved order and inventory configuration differ. Check the recorded server and its SSH route in the server list or Setup, then resume this order.",
            "Настройки инвентаря расходятся с сохранённым заказом. Проверьте записанный сервер и его SSH-маршрут в списке или настройках серверов, затем продолжите заказ.",
        ),
        StepError::DeploymentFailed => tr(
            lang,
            "Deployment failed. Resume setup to retry it on the registered server.",
            "Развёртывание не удалось. Продолжите настройку, чтобы повторить его на зарегистрированном сервере.",
        ),
        StepError::Rejected => tr(
            lang,
            "The provider rejected the order. Request a new quote to try again.",
            "Провайдер отклонил заказ. Запросите новый расчёт для повторной попытки.",
        ),
        StepError::TimedOut => tr(
            lang,
            "The operation timed out. Refresh the order status before retrying.",
            "Время ожидания истекло. Обновите статус заказа перед повторной попыткой.",
        ),
    }
}

fn public_issue(error: &anyhow::Error, fallback: &'static str, lang: Locale) -> &'static str {
    error
        .downcast_ref::<StepError>()
        .map_or(fallback, |issue| issue_label(*issue, lang))
}

fn phase_label(phase: OrderPhase, lang: Locale) -> &'static str {
    match phase {
        OrderPhase::Queued => tr(lang, "Queued", "В очереди"),
        OrderPhase::Submitting => tr(lang, "Submitting the order", "Отправка заказа"),
        OrderPhase::Reconciling => tr(lang, "Checking the provider", "Проверка у провайдера"),
        OrderPhase::NeedsReconciliation => tr(lang, "Reconciliation required", "Требуется сверка"),
        OrderPhase::AwaitingSsh => tr(
            lang,
            "Waiting for verified SSH access",
            "Ожидание подтверждённого доступа по SSH",
        ),
        OrderPhase::Registering => tr(lang, "Registering the server", "Регистрация сервера"),
        OrderPhase::Deploying => tr(lang, "Deploying the server", "Развёртывание сервера"),
        OrderPhase::Complete => tr(lang, "Ready for setup review", "Можно проверить настройки"),
        OrderPhase::PreflightFailed => tr(
            lang,
            "Preflight failed",
            "Предварительная проверка не пройдена",
        ),
        OrderPhase::Rejected => tr(lang, "Order rejected", "Заказ отклонён"),
        OrderPhase::ConfirmedAbsent => {
            tr(lang, "VPS absence confirmed", "Отсутствие VPS подтверждено")
        }
        OrderPhase::OperatorClosed => tr(
            lang,
            "Closed on operator attestation",
            "Закрыто по подтверждению оператора",
        ),
    }
}

fn price(quote: &OrderQuote, lang: Locale) -> Markup {
    let interval = match quote.interval.as_str() {
        "month" | "monthly" => tr(lang, "per month", "в месяц"),
        "hour" | "hourly" => tr(lang, "per hour", "в час"),
        "monthly_equivalent_billed_per_10_minutes" => tr(
            lang,
            "monthly equivalent, billed every 10 minutes",
            "в пересчёте на месяц, списание каждые 10 минут",
        ),
        interval => interval,
    };
    html! { (quote.amount) " " (quote.currency) " " (interval) }
}

fn back_to_servers(lang: Locale) -> Markup {
    html! {
        a.ed-abtn.ed-abtn--secondary href="/admin/servers" {
            (tr(lang, "Back to servers", "К списку серверов"))
        }
    }
}

fn alert(message: &str) -> Markup {
    html! { p.ed-alert.ed-alert--warn role="alert" { (message) } }
}

async fn page(state: &AppState, headers: &HeaderMap, status: StatusCode, body: Markup) -> Response {
    let (theme, accent, lang) = theme_accent_lang(headers);
    (
        status,
        render_page(state, "servers", &theme, &accent, lang, body).await,
    )
        .into_response()
}

async fn problem(
    state: &AppState,
    headers: &HeaderMap,
    status: StatusCode,
    message: &str,
    back: &str,
) -> Response {
    let (_, _, lang) = theme_accent_lang(headers);
    page(
        state,
        headers,
        status,
        html! {
            h1.ed-art-h1 { (tr(lang, "Order a VPS", "Заказать VPS")) }
            (alert(message))
            a.ed-abtn.ed-abtn--secondary href=(back) { (tr(lang, "Back", "Назад")) }
        },
    )
    .await
}

async fn active_orders(state: &AppState) -> anyhow::Result<Vec<OrderState>> {
    let mut orders = Vec::new();
    for row in state.inv.active_provider_vps_orders().await? {
        if let Some(job) = order::load(&state.inv, &row.id).await? {
            orders.push(job);
        }
    }
    Ok(orders)
}

fn active_jobs(orders: &[OrderState], lang: Locale) -> Markup {
    html! {
        @if !orders.is_empty() {
            h2 { (tr(lang, "Active orders", "Активные заказы")) }
            ul {
                @for job in orders {
                    li {
                        a href=(order_path(&job.approval.nonce)) {
                            (provider_label(job.approval.provider)) " · " (job.approval.request.location)
                        }
                        " · " (phase_label(job.phase, lang))
                    }
                }
            }
        }
    }
}

fn offer_form(
    kind: ProviderKind,
    offers: &[super::Offer],
    servers: &[Server],
    lang: Locale,
) -> Markup {
    html! {
        form.ed-form method="post" action=(QUOTE_PATH) {
            input type="hidden" name="provider" value=(kind.as_str());
            div.ed-form-grid {
                div.ed-form-row {
                    label.ed-form-label for="vps-offer" { (tr(lang, "Configuration", "Конфигурация")) }
                    select.ed-field id="vps-offer" name="offer" required {
                        @for offer in offers {
                            option value=(&offer.id) { (&offer.label) }
                        }
                    }
                }
                div.ed-form-row {
                    label.ed-form-label for="vps-jump" { (tr(lang, "SSH route", "SSH-маршрут")) }
                    select.ed-field id="vps-jump" name="ssh_jump" {
                        option value="" { (route_label(None, lang)) }
                        @for server in servers.iter().filter(|server| eligible_jump(server)) {
                            option value=(&server.id.0) { (&server.id.0) }
                        }
                    }
                }
            }
            div.ed-form-actions {
                button.ed-abtn.ed-abtn--primary type="submit" {
                    (tr(lang, "Prepare SSH key and exact quote", "Подготовить SSH-ключ и точный расчёт"))
                }
            }
        }
    }
}

pub(crate) async fn index(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let kind = query
        .as_deref()
        .and_then(|query| form_field(query, "provider"))
        .as_deref()
        .and_then(provider);
    let orders = active_orders(&state).await;
    let selected = match kind {
        Some(kind) => Some(match super::offers(kind).await {
            Ok(offers) if offers.is_empty() => {
                alert(issue_label(StepError::ProfileUnavailable, lang))
            }
            Ok(offers) => match state.inv.list_scheduled_servers().await {
                Ok(servers) => offer_form(kind, &offers, &servers, lang),
                Err(_) => alert(tr(
                    lang,
                    "Could not load the SSH routes. Try again.",
                    "Не удалось загрузить SSH-маршруты. Повторите попытку.",
                )),
            },
            Err(error) => alert(public_issue(
                &error,
                tr(
                    lang,
                    "Could not load provider configurations. Try again.",
                    "Не удалось загрузить конфигурации провайдера. Повторите попытку.",
                ),
                lang,
            )),
        }),
        None => None,
    };
    page(&state, &headers, StatusCode::OK, html! {
        h1.ed-art-h1 { (tr(lang, "Order a VPS", "Заказать VPS")) }
        p.ed-art-deck { (tr(lang, "Ordering starts after you approve the quote.", "Заказ отправится после подтверждения цены.")) }
        @match orders {
            Ok(orders) => { (active_jobs(&orders, lang)) }
            Err(_) => { (alert(tr(lang, "Could not load active VPS orders. Refresh to try again.", "Не удалось загрузить активные заказы VPS. Обновите страницу."))) }
        }
        form.ed-form method="get" action=(ORDERS_PATH) {
            div.ed-form-row.ed-form-row--inline {
                label.ed-form-label for="vps-provider" { (tr(lang, "Provider", "Провайдер")) }
                select.ed-field id="vps-provider" name="provider" {
                    @for candidate in [ProviderKind::Clouding, ProviderKind::Serverspace] {
                        option value=(candidate.as_str()) selected[kind == Some(candidate)] { (provider_label(candidate)) }
                    }
                }
                button.ed-abtn.ed-abtn--secondary type="submit" {
                    (tr(lang, "Show configurations", "Показать конфигурации"))
                }
            }
        }
        @if let Some(selected) = selected { (selected) }
        (back_to_servers(lang))
    }).await
}

fn order_details(approval: &OrderApproval, lang: Locale) -> Markup {
    let request = &approval.request;
    html! {
        p {
            (provider_label(approval.provider)) " · " (request.location) " · " (request.image)
        }
        p {
            (f64::from(request.vcpu_millis) / 1000.0) " vCPU · "
            (request.ram_mib) " " (tr(lang, "MiB RAM", "МиБ ОЗУ")) " · "
            (request.boot_mib) " " (tr(lang, "MiB boot disk", "МиБ системного диска")) " · "
            @if let Some(bandwidth) = request.bandwidth_mbps {
                (bandwidth) " " (tr(lang, "Mbit/s", "Мбит/с")) " · "
            }
            (tr(lang, "Public IPv4", "Публичный IPv4"))
        }
        p { (tr(lang, "SSH route", "SSH-маршрут")) " · " (route_label(approval.ssh_jump.as_ref(), lang)) }
    }
}

pub(crate) async fn quote(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let input = form_field(&body, "provider")
        .as_deref()
        .and_then(provider)
        .zip(form_field(&body, "offer").filter(|offer| !offer.is_empty()));
    let Some((kind, offer)) = input else {
        return problem(
            &state,
            &headers,
            StatusCode::BAD_REQUEST,
            tr(
                lang,
                "Choose a provider and configuration.",
                "Выберите провайдера и конфигурацию.",
            ),
            ORDERS_PATH,
        )
        .await;
    };
    let back = provider_path(kind);
    let jump = form_field(&body, "ssh_jump")
        .filter(|id| !id.is_empty())
        .map(ServerId);
    if check_jump(&state, jump.as_ref()).await.is_err() {
        return problem(
            &state,
            &headers,
            StatusCode::BAD_REQUEST,
            tr(
                lang,
                "Choose direct SSH or a server with a pinned SSH host key.",
                "Выберите прямое подключение по SSH или сервер с закреплённым ключом хоста.",
            ),
            &back,
        )
        .await;
    }
    let approval = match super::quote_approval(&state, kind, &offer, jump).await {
        Ok(approval) => approval,
        Err(error) => {
            return problem(
                &state,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                public_issue(
                    &error,
                    tr(
                        lang,
                        "Could not prepare the SSH key and provider quote. Try again.",
                        "Не удалось подготовить SSH-ключ и расчёт провайдера. Повторите попытку.",
                    ),
                    lang,
                ),
                &back,
            )
            .await;
        }
    };
    let Some(token) = sign_quote(
        &state.admin_session_secret,
        &approval,
        Utc::now().timestamp(),
    ) else {
        return problem(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            tr(
                lang,
                "Could not protect the quote. Prepare a new quote.",
                "Не удалось защитить расчёт. Подготовьте новый расчёт.",
            ),
            &back,
        )
        .await;
    };
    page(&state, &headers, StatusCode::OK, html! {
        h1.ed-art-h1 { (tr(lang, "Approve VPS order", "Подтвердить заказ VPS")) }
        (order_details(&approval, lang))
        form.ed-form method="post" action=(ORDERS_PATH) {
            input type="hidden" name="quote" value=(token);
            p.ed-form-hint {
                (tr(lang, "This quote is valid for 10 minutes. Approval authorizes a paid VPS order.", "Расчёт действует 10 минут. Подтверждение разрешает платный заказ VPS."))
            }
            div.ed-form-actions {
                button.ed-abtn.ed-abtn--primary type="submit" {
                    (price(&approval.quote, lang)) " · " (tr(lang, "Approve paid order", "Подтвердить платный заказ"))
                }
                a.ed-abtn.ed-abtn--secondary href=(back) { (tr(lang, "Change selection", "Изменить выбор")) }
            }
        }
    }).await
}

pub(crate) async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let Some((approval, expires_at)) = form_field(&body, "quote").and_then(|token| {
        verify_quote(&state.admin_session_secret, &token, Utc::now().timestamp())
    }) else {
        return problem(
            &state,
            &headers,
            StatusCode::BAD_REQUEST,
            tr(
                lang,
                "The quote expired or is invalid. Prepare a new quote.",
                "Срок расчёта истёк или расчёт недействителен. Подготовьте новый расчёт.",
            ),
            ORDERS_PATH,
        )
        .await;
    };
    let back = provider_path(approval.provider);
    match order::approve(&state.inv, approval, expires_at).await {
        Ok(job) => Redirect::to(&order_path(&job.approval.nonce)).into_response(),
        Err(OrderError::Conflict) => problem(
            &state,
            &headers,
            StatusCode::CONFLICT,
            tr(
                lang,
                "This approval conflicts with an existing VPS order. Review active orders.",
                "Подтверждение конфликтует с существующим заказом VPS. Проверьте активные заказы.",
            ),
            ORDERS_PATH,
        )
        .await,
        Err(OrderError::InvalidApproval) => {
            problem(
                &state,
                &headers,
                StatusCode::BAD_REQUEST,
                tr(
                    lang,
                    "The quote is invalid. Prepare a new quote.",
                    "Расчёт недействителен. Подготовьте новый расчёт.",
                ),
                &back,
            )
            .await
        }
        Err(_) => problem(
            &state,
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            tr(
                lang,
                "Could not save the order. Review active orders before retrying.",
                "Не удалось сохранить заказ. Перед повторной попыткой проверьте активные заказы.",
            ),
            ORDERS_PATH,
        )
        .await,
    }
}

fn server_setup(id: &ServerId, lang: Locale) -> Markup {
    html! {
        a.ed-abtn.ed-abtn--primary href=(format!("/admin/servers/{}/setup", path_segment_encode(&id.0))) {
            (tr(lang, "Open server setup", "Открыть настройки сервера"))
        }
    }
}

fn actions(job: &OrderState, recorded_server_exists: bool, lang: Locale) -> Markup {
    use OrderPhase::{
        AwaitingSsh, Complete, ConfirmedAbsent, Deploying, NeedsReconciliation, OperatorClosed,
        PreflightFailed, Queued, Reconciling, Registering, Rejected, Submitting,
    };

    let path = order_path(&job.approval.nonce);
    html! {
        @match job.phase {
            NeedsReconciliation | Reconciling | Submitting => {
                form.ed-form method="post" action=(&path) {
                    div.ed-form-actions {
                        button.ed-abtn.ed-abtn--primary type="submit" name="action" value="reconcile" {
                            (tr(lang, "Reconcile order", "Сверить заказ"))
                        }
                    }
                }
                @if job.can_confirm_absence(Utc::now().timestamp()) {
                    form.ed-form method="post" action=(&path) {
                        div.ed-form-row {
                            label.ed-form-label for="vps-attempt-name" {
                                (tr(lang, "Enter the exact provider attempt name shown above", "Введите точное имя попытки у провайдера, указанное выше"))
                            }
                            input.ed-field #vps-attempt-name type="text" name="attempt_name"
                                autocomplete="off" autocapitalize="none" spellcheck="false"
                                aria-describedby="vps-close-hint" required;
                            p.ed-form-hint #vps-close-hint {
                                (tr(lang, "Check the attempt in the original provider account first. vpnctl will try a fresh provider read. A later order needs a fresh quote.", "Сначала проверьте попытку в исходной учётной записи провайдера. vpnctl попробует повторить проверку. Для нового заказа нужен новый расчёт."))
                            }
                        }
                        @if job.operator_closure_blocked() {
                            p.ed-form-hint {
                                (tr(lang, "Earlier provider evidence requires a fresh verified result from the original account. Check the saved VPS or task with the provider.", "Для ранее полученных данных нужна новая подтверждённая проверка в исходной учётной записи. Уточните состояние VPS или задачи у провайдера."))
                            }
                        } @else {
                            label.ed-form-check {
                                input type="checkbox" name="absence_attested" value="yes";
                                (tr(lang, "I verified in the original provider account or with provider support that no VPS exists for this attempt and no pending create can still produce one.", "Я проверил в исходной учётной записи или через поддержку провайдера, что VPS для этой попытки отсутствует и ни одна ожидающая задача создания уже не сможет его создать."))
                            }
                        }
                        div.ed-form-actions {
                            button.ed-abtn.ed-abtn--secondary type="submit" name="action" value="confirm-absent" {
                                (tr(lang, "Close if provider verifies absence", "Закрыть при подтверждении отсутствия провайдером"))
                            }
                            @if !job.operator_closure_blocked() {
                                button.ed-abtn.ed-abtn--danger type="submit" name="action" value="operator-close" {
                                    (tr(lang, "Close on my attestation", "Закрыть по моему подтверждению"))
                                }
                            }
                        }
                    }
                } @else if job.phase == NeedsReconciliation {
                    p.ed-form-hint {
                        (tr(lang, "You can close an unresolved order 24 hours after its send window ends.", "Неразрешённый заказ можно закрыть через 24 часа после окончания окна отправки."))
                    }
                }
            }
            AwaitingSsh => {
                form.ed-form method="post" action=(&path) {
                    div.ed-form-actions {
                        button.ed-abtn.ed-abtn--primary type="submit" name="action" value="reconcile" {
                            (tr(lang, "Retry SSH", "Повторить проверку SSH"))
                        }
                    }
                }
            }
            Registering | Deploying => {
                @if job.issue == Some(StepError::InventoryConfigurationConflict) {
                    @if let Some(id) = job.selected_server_id.as_ref().filter(|_| recorded_server_exists) {
                        (server_setup(id, lang))
                    } @else {
                        (back_to_servers(lang))
                    }
                }
                form.ed-form method="post" action=(&path) {
                    div.ed-form-actions {
                        button.ed-abtn.ed-abtn--primary type="submit" name="action" value="resume" {
                            (tr(lang, "Resume setup", "Продолжить настройку"))
                        }
                    }
                }
            }
            Complete => {
                @if let Some(id) = &job.selected_server_id {
                    (server_setup(id, lang))
                }
            }
            PreflightFailed | Rejected | ConfirmedAbsent | OperatorClosed => {
                a.ed-abtn.ed-abtn--primary href=(provider_path(job.approval.provider)) {
                    (tr(lang, "Get a new quote", "Получить новый расчёт"))
                }
            }
            Queued => {}
        }
        div.ed-form-actions {
            @if !matches!(job.phase, Complete | PreflightFailed | Rejected | ConfirmedAbsent | OperatorClosed) {
                a.ed-abtn.ed-abtn--secondary href=(&path) { (tr(lang, "Refresh status", "Обновить статус")) }
            }
            a.ed-abtn.ed-abtn--secondary href=(ORDERS_PATH) { (tr(lang, "VPS orders", "Заказы VPS")) }
        }
    }
}

pub(crate) async fn view(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let job = match order::load(&state.inv, &id).await {
        Ok(Some(job)) => job,
        Ok(None) => {
            return problem(
                &state,
                &headers,
                StatusCode::NOT_FOUND,
                tr(lang, "VPS order not found.", "Заказ VPS не найден."),
                ORDERS_PATH,
            )
            .await;
        }
        Err(_) => {
            return problem(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                tr(
                    lang,
                    "Could not load the VPS order. Refresh to try again.",
                    "Не удалось загрузить заказ VPS. Обновите страницу.",
                ),
                ORDERS_PATH,
            )
            .await;
        }
    };
    let recorded_server_exists = if job.issue == Some(StepError::InventoryConfigurationConflict)
        && let Some(id) = &job.selected_server_id
    {
        state
            .inv
            .get_server(id)
            .await
            .is_ok_and(|row| row.is_some())
    } else {
        false
    };
    page(&state, &headers, StatusCode::OK, html! {
        h1.ed-art-h1 { (tr(lang, "VPS order", "Заказ VPS")) }
        p.ed-art-deck role="status" { (phase_label(job.phase, lang)) }
        @if let Some(issue) = job.issue {
            @if job.phase == OrderPhase::Queued && matches!(issue, StepError::Unavailable | StepError::TimedOut) {
                (alert(tr(lang, "Preflight could not finish. vpnctl will retry automatically if the quote is still valid.", "Предварительная проверка прервалась. vpnctl автоматически повторит её, если расчёт ещё действует.")))
            } @else {
                (alert(issue_label(issue, lang)))
            }
        }
        (order_details(&job.approval, lang))
        p { (tr(lang, "Approved price", "Подтверждённая цена")) " · " (price(&job.approval.quote, lang)) }
        @if let Some(attempt) = &job.attempt {
            p { (tr(lang, "Provider attempt", "Попытка у провайдера")) " · " (attempt.name) }
            @if let Some(id) = &attempt.ids.action_id {
                p { (tr(lang, "Provider task ID", "ID задачи у провайдера")) " · " (id) }
            }
        }
        @if let Some(resource) = &job.resource {
            p { (tr(lang, "Provider VPS ID", "ID VPS у провайдера")) " · " (resource.id) }
            @if let Some(ip) = resource.public_ipv4 {
                p { (tr(lang, "Public IPv4", "Публичный IPv4")) " · " (ip) }
            }
        } @else if let Some(id) = job.attempt.as_ref().and_then(|attempt| attempt.ids.resource_id.as_deref()) {
            p { (tr(lang, "Provider VPS ID", "ID VPS у провайдера")) " · " (id) }
        }
        @if job.ssh.is_some() {
            p { (tr(lang, "Deploy-key login verified", "Вход по ключу деплоя проверен")) }
        }
        @if job.phase == OrderPhase::Complete {
            p { (tr(lang, "Review protocol visibility and who has access in the server setup.", "В настройках сервера проверьте видимость протоколов и список пользователей с доступом.")) }
        }
        @if matches!(job.phase, OrderPhase::ConfirmedAbsent | OrderPhase::OperatorClosed) {
            p { (tr(lang, "A later order needs a fresh quote and approval.", "Для нового заказа нужны новый расчёт и подтверждение.")) }
        }
        (actions(&job, recorded_server_exists, lang))
    }).await
}

pub(crate) async fn recover(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let path = order_path(&id);
    let action = form_field(&body, "action");
    let Some(action @ ("reconcile" | "confirm-absent" | "operator-close" | "resume")) =
        action.as_deref()
    else {
        return problem(
            &state,
            &headers,
            StatusCode::BAD_REQUEST,
            tr(
                lang,
                "Choose an order recovery action.",
                "Выберите действие для восстановления заказа.",
            ),
            ORDERS_PATH,
        )
        .await;
    };
    let action = action.to_owned();
    let attempt_name = form_field(&body, "attempt_name");
    let attested = form_field(&body, "absence_attested").as_deref() == Some("yes");
    let recovery_state = state.clone();
    // The Admin HTTP deadline is shorter than a provider read or deployment.
    let recovery = tokio::spawn(async move {
        super::recover_order(
            &recovery_state,
            &id,
            &action,
            attempt_name.as_deref(),
            attested,
        )
        .await
    });
    let result = match tokio::time::timeout(RECOVERY_RESPONSE_WAIT, recovery).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => Err(error.into()),
        Err(_) => return Redirect::to(&path).into_response(),
    };
    match result {
        Ok(_) => Redirect::to(&path).into_response(),
        Err(error) => {
            if matches!(
                error.downcast_ref::<OrderError>(),
                Some(OrderError::NotFound)
            ) {
                return problem(
                    &state,
                    &headers,
                    StatusCode::NOT_FOUND,
                    tr(lang, "VPS order not found.", "Заказ VPS не найден."),
                    ORDERS_PATH,
                )
                .await;
            }
            if matches!(error.downcast_ref::<OrderError>(), Some(OrderError::Busy)) {
                return Redirect::to(&path).into_response();
            }
            let message = match error.downcast_ref::<OrderError>() {
                Some(OrderError::AbandonUnavailable) => tr(
                    lang,
                    "Only an order that needs reconciliation can be closed after the 24-hour wait.",
                    "Через 24 часа можно закрыть только заказ, который всё ещё требует сверки.",
                ),
                Some(OrderError::AttemptNameMismatch) => tr(
                    lang,
                    "Enter the exact saved provider attempt name.",
                    "Введите точное сохранённое имя попытки у провайдера.",
                ),
                Some(OrderError::AttestationRequired) => tr(
                    lang,
                    "Attest that you verified with the original account or provider support that no VPS exists and no pending create can still produce one.",
                    "Подтвердите, что проверили в исходной учётной записи или через поддержку провайдера, что VPS отсутствует и ни одна ожидающая задача уже не сможет его создать.",
                ),
                _ => public_issue(
                    &error,
                    tr(
                        lang,
                        "Could not continue the order. Refresh its status before retrying.",
                        "Не удалось продолжить заказ. Обновите его статус перед повторной попыткой.",
                    ),
                    lang,
                ),
            };
            problem(&state, &headers, StatusCode::CONFLICT, message, &path).await
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::provider_first_vps::order::{AccountIdentity, OrderRequest};

    const SECRET: &str = "test-only-quote-key";
    const ISSUED_AT: i64 = 1_800_000_000;

    fn approval() -> OrderApproval {
        OrderApproval {
            nonce: "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa".into(),
            provider: ProviderKind::Serverspace,
            identity: AccountIdentity {
                account: "fixture-account".into(),
                credential_fingerprint: "fixture-credential-fingerprint".into(),
            },
            request: OrderRequest {
                location: "fixture-location".into(),
                image: "debian-12".into(),
                vcpu_millis: 1000,
                ram_mib: 1024,
                boot_mib: 20_480,
                bandwidth_mbps: Some(100),
                clouding_firewall: None,
                ssh_key_id: "fixture-key-id".into(),
            },
            quote: OrderQuote {
                amount: "4.50".into(),
                currency: "EUR".into(),
                interval: "monthly_equivalent_billed_per_10_minutes".into(),
            },
            ssh_key_fingerprint: "fixture-controller-key".into(),
            ssh_jump: Some(ServerId("fixture-jump".into())),
        }
    }

    #[test]
    fn quote_round_trips_the_entire_approval_within_ten_minutes() {
        let approval = approval();
        let token = sign_quote(SECRET, &approval, ISSUED_AT).unwrap();
        let expires_at = ISSUED_AT + QUOTE_TTL_SECONDS;
        assert_eq!(
            verify_quote(SECRET, &token, expires_at - 1),
            Some((approval, expires_at))
        );
        assert!(verify_quote(SECRET, &token, ISSUED_AT + QUOTE_TTL_SECONDS).is_none());
        assert!(verify_quote(SECRET, &token, ISSUED_AT - 1).is_none());
    }

    #[test]
    fn quote_rejects_corruption_wrong_keys_and_oversize_input() {
        let mut approval = approval();
        let token = sign_quote(SECRET, &approval, ISSUED_AT).unwrap();
        let mut raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let same_quote = sign_quote(SECRET, &approval, ISSUED_AT).unwrap();
        let other_raw = URL_SAFE_NO_PAD.decode(same_quote).unwrap();
        assert_ne!(raw[..aead::NONCE_LEN], other_raw[..aead::NONCE_LEN]);
        let account = approval.identity.account.as_bytes();
        assert!(!raw.windows(account.len()).any(|window| window == account));
        raw[aead::NONCE_LEN] ^= 1;
        assert!(verify_quote(SECRET, &URL_SAFE_NO_PAD.encode(raw), ISSUED_AT).is_none());
        assert!(verify_quote("different-key", &token, ISSUED_AT).is_none());
        assert!(verify_quote(SECRET, "invalid!", ISSUED_AT).is_none());
        assert!(verify_quote(SECRET, &"A".repeat(MAX_QUOTE_TOKEN_BYTES + 1), ISSUED_AT).is_none());
        approval.request.image = "A".repeat(MAX_QUOTE_TOKEN_BYTES);
        assert!(sign_quote(SECRET, &approval, ISSUED_AT).is_none());
    }

    #[tokio::test]
    async fn inventory_drift_links_to_the_recorded_server_setup() {
        let dir = tempfile::tempdir().unwrap();
        let inventory = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let mut job = order::approve(&inventory, approval(), ISSUED_AT)
            .await
            .unwrap();
        job.phase = OrderPhase::Deploying;
        job.selected_server_id = Some(ServerId("recorded-server".into()));
        job.issue = Some(StepError::InventoryConfigurationConflict);
        let markup = actions(&job, true, Locale::En).into_string();
        assert!(markup.contains(r#"href="/admin/servers/recorded-server/setup""#));
        assert!(markup.contains("Resume setup"));

        job.issue = Some(StepError::RegistrationFailed);
        assert!(
            !actions(&job, true, Locale::En)
                .into_string()
                .contains("/recorded-server/setup")
        );
    }

    #[test]
    fn prices_keep_exact_amount_and_billing_interval() {
        let mut quote = approval().quote;
        assert_eq!(
            price(&quote, Locale::En).into_string(),
            "4.50 EUR monthly equivalent, billed every 10 minutes",
        );
        assert_eq!(
            price(&quote, Locale::Ru).into_string(),
            "4.50 EUR в пересчёте на месяц, списание каждые 10 минут",
        );
        quote.interval = "hourly".into();
        assert_eq!(price(&quote, Locale::En).into_string(), "4.50 EUR per hour");
    }
}
