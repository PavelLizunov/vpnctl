use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, FromRequest, Request, State, rejection::JsonRejection};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use vpnctl_inventory::{
    SqliteInventory, SuflyorP100Claim, SuflyorP100ClaimNotices, SuflyorP100CreateNotices,
    SuflyorP100Decision, SuflyorP100DecisionNotices, SuflyorP100OutboxDraft, SuflyorP100Request,
    SuflyorP100RequestState, TelegramConfig,
};

use super::client_nodes::limits;
use super::nina_assistant::{ApiError, AuthorizedAccount, authorized_account};
use crate::app::AppState;
use crate::i18n::Locale;

const REQUEST_PATH: &str = "/api/v1/suflyor/p100/request";
const WEBHOOK_PATH: &str = "/api/v1/suflyor/p100/telegram/webhook";
const SECRET_HEADER: &str = "x-telegram-bot-api-secret-token";

const OWNER_ID_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_OWNER_ID";
const USERNAME_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_BOT_USERNAME";
const TOKEN_FILE_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_TOKEN_FILE";
const SECRET_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET";
const SECRET_FILE_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET_FILE";
const PROXY_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_PROXY";
const LEGACY_PROXY_ENV: &str = "VPNCTLD_HTTPS_PROXY";
const API_BASE_ENV: &str = "VPNCTLD_SUFLYOR_P100_TELEGRAM_API_BASE";
const TTL_ENV: &str = "VPNCTLD_SUFLYOR_P100_REQUEST_TTL_SECS";

const DEFAULT_API_BASE: &str = "https://api.telegram.org";
const DEFAULT_TTL_SECS: i64 = 7 * 24 * 60 * 60;
const SECRET_FILE_MAX_BYTES: u64 = 4096;
const MIN_TTL_SECS: i64 = 60 * 60;
const MAX_TTL_SECS: i64 = 30 * 24 * 60 * 60;
const REQUEST_BODY_LIMIT: usize = 2 * 1024;
const UPDATE_BODY_LIMIT: usize = 8 * 1024;
const MAX_TELEGRAM_RESPONSE: usize = 64 * 1024;
const OUTBOX_LEASE_SECONDS: i64 = 60;
const OUTBOX_WAIT: Duration = Duration::from_secs(5);

/// Resolved P100 Telegram settings. Production builds it from inventory and
/// env on every request; tests inject it through `router_with_runtime`.
#[derive(Clone)]
pub(crate) struct P100Runtime {
    pub(crate) token: String,
    pub(crate) owner_id: i64,
    pub(crate) username: String,
    pub(crate) webhook_secret: String,
    pub(crate) api_base: Url,
    pub(crate) proxy: Option<Url>,
    pub(crate) locale: Locale,
    pub(crate) ttl: ChronoDuration,
}

impl fmt::Debug for P100Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P100Runtime")
            .field("token", &"<redacted>")
            .field("owner_id", &self.owner_id)
            .field("username", &self.username)
            .field("webhook_secret", &"<redacted>")
            .field("api_base", &"<configured>")
            .field("proxy", &self.proxy.as_ref().map(|_| "<configured>"))
            .field("locale", &self.locale)
            .field("ttl_secs", &self.ttl.num_seconds())
            .finish()
    }
}

impl P100Runtime {
    async fn load(inventory: &SqliteInventory) -> anyhow::Result<Option<Self>> {
        let config = inventory.get_telegram_config().await?;
        let token_file = std::env::var_os(TOKEN_FILE_ENV);
        let Some(token) = resolve_token(
            token_file.as_deref(),
            config.as_ref().and_then(|config| config.token.as_deref()),
        ) else {
            if token_file.is_some() {
                tracing::warn!(
                    target = "vpnctld::p100_telegram",
                    setting = TOKEN_FILE_ENV,
                    "P100 Telegram token file is unavailable or invalid; the bot stays unavailable"
                );
            }
            return Ok(None);
        };
        let Some(owner_id) = owner_id(config.as_ref()) else {
            return Ok(None);
        };
        let Some(username) = bot_username() else {
            return Ok(None);
        };
        let secret_file = std::env::var_os(SECRET_FILE_ENV);
        let env_secret = std::env::var(SECRET_ENV).ok();
        let Some(webhook_secret) =
            resolve_webhook_secret(secret_file.as_deref(), env_secret.as_deref())
        else {
            if secret_file.is_some() {
                tracing::warn!(
                    target = "vpnctld::p100_telegram",
                    setting = SECRET_FILE_ENV,
                    "P100 Telegram webhook secret file is unavailable or invalid; the bot stays unavailable"
                );
            }
            return Ok(None);
        };
        let Some(api_base) = api_base() else {
            return Ok(None);
        };
        let proxy = match configured_proxy() {
            Ok(proxy) => proxy,
            Err(()) => {
                tracing::warn!(
                    target = "vpnctld::p100_telegram",
                    setting = PROXY_ENV,
                    "P100 Telegram proxy is invalid; the bot stays unavailable"
                );
                return Ok(None);
            }
        };
        Ok(Some(Self {
            token: token.to_owned(),
            owner_id,
            username,
            webhook_secret,
            api_base,
            proxy,
            locale: Locale::from_lang_code(
                config
                    .as_ref()
                    .and_then(|config| config.language.as_deref()),
            ),
            ttl: request_ttl(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn for_tests(
        token: &str,
        owner_id: i64,
        username: &str,
        webhook_secret: &str,
        api_base: Url,
    ) -> Self {
        Self {
            token: token.to_owned(),
            owner_id,
            username: username.to_owned(),
            webhook_secret: webhook_secret.to_owned(),
            api_base,
            proxy: None,
            locale: Locale::En,
            ttl: ChronoDuration::seconds(3600),
        }
    }
}

fn positive_id(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    (!raw.is_empty() && raw.len() <= 19 && raw.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| raw.parse::<i64>().ok())
        .flatten()
        .filter(|id| *id > 0)
}

fn owner_id(config: Option<&TelegramConfig>) -> Option<i64> {
    match std::env::var(OWNER_ID_ENV) {
        Ok(raw) => positive_id(&raw),
        Err(_) => config
            .and_then(|config| config.chat_id.as_deref())
            .and_then(positive_id),
    }
}

fn read_secret_file(path: &OsStr) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader = file.take(SECRET_FILE_MAX_BYTES + 1);
    let mut value = String::new();
    reader.read_to_string(&mut value).ok()?;
    if value.len() as u64 > SECRET_FILE_MAX_BYTES {
        return None;
    }
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn resolve_token(token_file: Option<&OsStr>, inventory_token: Option<&str>) -> Option<String> {
    match token_file {
        Some(path) => read_secret_file(path)
            .filter(|token| crate::alert_sink::valid_telegram_bot_token(token)),
        None => inventory_token
            .filter(|token| crate::alert_sink::valid_telegram_bot_token(token))
            .map(str::to_owned),
    }
}

fn valid_bot_username(name: &str) -> bool {
    (5..=32).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && name[name.len() - 3..].eq_ignore_ascii_case("bot")
}

fn bot_username() -> Option<String> {
    let raw = std::env::var(USERNAME_ENV).ok()?;
    let name = raw.trim();
    let name = name.strip_prefix('@').unwrap_or(name);
    valid_bot_username(name).then(|| name.to_owned())
}

fn valid_webhook_secret(secret: &str) -> Option<String> {
    let secret = secret.trim();
    ((1..=256).contains(&secret.len())
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
    .then(|| secret.to_owned())
}

fn resolve_webhook_secret(secret_file: Option<&OsStr>, env_secret: Option<&str>) -> Option<String> {
    match secret_file {
        Some(path) => read_secret_file(path).and_then(|secret| valid_webhook_secret(&secret)),
        None => env_secret.and_then(valid_webhook_secret),
    }
}

fn api_base() -> Option<Url> {
    match std::env::var(API_BASE_ENV) {
        Ok(raw) if !raw.trim().is_empty() => {
            let url = Url::parse(raw.trim()).ok()?;
            let loopback = matches!(url.host_str(), Some("127.0.0.1" | "::1" | "[::1]"));
            let allowed = (url.scheme() == "https" && url.host_str() == Some("api.telegram.org"))
                || (url.scheme() == "http" && loopback);
            (allowed
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && matches!(url.path(), "" | "/"))
            .then_some(url)
        }
        Ok(_) | Err(_) => Url::parse(DEFAULT_API_BASE).ok(),
    }
}

fn configured_proxy() -> Result<Option<Url>, ()> {
    let raw = std::env::var(PROXY_ENV)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            std::env::var(LEGACY_PROXY_ENV)
                .ok()
                .filter(|value| !value.trim().is_empty())
        });
    let Some(raw) = raw else {
        return Ok(None);
    };
    let url = Url::parse(raw.trim()).map_err(|_| ())?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(());
    }
    Ok(Some(url))
}

fn request_ttl() -> ChronoDuration {
    let seconds = std::env::var(TTL_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .map_or(DEFAULT_TTL_SECS, |seconds| {
            seconds.clamp(MIN_TTL_SECS, MAX_TTL_SECS)
        });
    ChronoDuration::seconds(seconds)
}

pub(crate) fn router() -> Router<AppState> {
    routes(None)
}

#[cfg(test)]
pub(crate) fn router_with_runtime(runtime: P100Runtime) -> Router<AppState> {
    routes(Some(Arc::new(runtime)))
}

fn routes(runtime: Option<Arc<P100Runtime>>) -> Router<AppState> {
    Router::new()
        .route(
            REQUEST_PATH,
            post(create_request).layer(DefaultBodyLimit::max(REQUEST_BODY_LIMIT)),
        )
        .route(
            WEBHOOK_PATH,
            post(webhook).layer(DefaultBodyLimit::max(UPDATE_BODY_LIMIT)),
        )
        .route_layer(Extension(runtime))
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            ),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyRequest {}

#[derive(Debug, Serialize)]
struct RequestReply {
    request_state: String,
    telegram_url: Option<String>,
}

#[derive(Debug)]
enum P100Error {
    Unauthorized,
    SubscriptionDisabled,
    SubscriptionExpired,
    InvalidRequest,
    TooLarge,
    Quota(Option<u64>),
    Unavailable,
}

impl IntoResponse for P100Error {
    fn into_response(self) -> Response {
        let (status, code, retry) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", None),
            Self::SubscriptionDisabled => (StatusCode::FORBIDDEN, "subscription_disabled", None),
            Self::SubscriptionExpired => (StatusCode::FORBIDDEN, "subscription_expired", None),
            Self::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid_request", None),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", None),
            Self::Quota(retry) => (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded", retry),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable", None),
        };
        let mut response = (status, Json(json!({ "error": code }))).into_response();
        if let Some(retry) = retry
            && let Ok(retry) = HeaderValue::from_str(&retry.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, retry);
        }
        response
    }
}

async fn active_runtime(
    state: &AppState,
    injected: Option<&P100Runtime>,
) -> Result<P100Runtime, P100Error> {
    if let Some(runtime) = injected {
        return Ok(runtime.clone());
    }
    P100Runtime::load(&state.inv)
        .await
        .map_err(|_| P100Error::Unavailable)?
        .ok_or(P100Error::Unavailable)
}

fn map_auth_error(error: &ApiError) -> P100Error {
    match error {
        ApiError::Unauthorized => P100Error::Unauthorized,
        ApiError::Disabled => P100Error::SubscriptionDisabled,
        ApiError::Quota(retry) => P100Error::Quota(*retry),
        _ => P100Error::Unavailable,
    }
}

fn enforce_meta_ip(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
) -> Result<(), P100Error> {
    if let Some(axum::extract::ConnectInfo(peer)) =
        extensions.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
    {
        let ip = crate::real_ip::resolve_peer_real_ip(headers, peer.ip());
        limits::acquire(&state.rate_limiter, b"p100:meta:ip", &ip.to_string(), 120)
            .map_err(|retry| P100Error::Quota(Some(retry)))?;
    }
    Ok(())
}

/// Validate the subscriber credential for the request endpoint.
///
/// This validates `Authorization` + `X-Vpnctl-Identity` against inventory and
/// maps disabled/unknown accounts. It deliberately does not apply the source-IP
/// or per-account quota; the caller handles IP separately and then applies its
/// own subscription/limit checks.
async fn authorize_subscriber(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthorizedAccount, P100Error> {
    let extensions = Extensions::new();
    authorized_account(state, headers, &extensions, b"p100:meta:ip")
        .await
        .map_err(|error| map_auth_error(&error))
}

fn json_error(rejection: &JsonRejection) -> P100Error {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        P100Error::TooLarge
    } else {
        P100Error::InvalidRequest
    }
}

async fn create_request(
    State(state): State<AppState>,
    Extension(runtime): Extension<Option<Arc<P100Runtime>>>,
    request: Request,
) -> Result<Json<RequestReply>, P100Error> {
    let runtime = active_runtime(&state, runtime.as_deref()).await?;
    enforce_meta_ip(&state, request.headers(), request.extensions())?;
    let account = authorize_subscriber(&state, request.headers()).await?;
    if !state
        .inv
        .p100_subscription_active(&vpnctl_core::UserId(account.id.clone()))
        .await
        .map_err(|_| P100Error::Unavailable)?
    {
        return Err(P100Error::SubscriptionExpired);
    }
    limits::acquire(&state.rate_limiter, b"p100:request:user", &account.id, 6)
        .map_err(|retry| P100Error::Quota(Some(retry)))?;
    let Json(EmptyRequest {}) = Json::<EmptyRequest>::from_request(request, &state)
        .await
        .map_err(|rejection| json_error(&rejection))?;

    let now = Utc::now();
    let request_id = vpnctl_crypto::gen_uuid();
    let start_token = vpnctl_crypto::gen_password(24).map_err(|_| P100Error::Unavailable)?;
    let expired_text = subscriber_expired_template(runtime.locale);
    let outcome = state
        .inv
        .suflyor_p100_create_request(
            &account.id,
            &request_id,
            &start_token,
            now,
            now + runtime.ttl,
            SuflyorP100CreateNotices {
                expired_text: Some(expired_text),
            },
        )
        .await
        .map_err(|_| P100Error::Unavailable)?;
    if let Some(expired_request_id) = outcome.expired_request_id.as_deref()
        && let Err(error) = flush_outbox(&state, &runtime, expired_request_id).await
    {
        tracing::warn!(
            target = "vpnctld::p100_telegram",
            "Could not deliver the expired-request notice: {error:?}"
        );
    }
    Ok(Json(reply_for(&outcome.request, &runtime)))
}

fn reply_for(request: &SuflyorP100Request, runtime: &P100Runtime) -> RequestReply {
    RequestReply {
        request_state: request.state.as_str().to_owned(),
        telegram_url: (request.state == SuflyorP100RequestState::Pending).then(|| {
            format!(
                "https://t.me/{}?start={}",
                runtime.username, request.start_token
            )
        }),
    }
}

/// Contract with the sibling model gateway: `none`, `pending`, `approved` or
/// `denied`. Expired pending requests become `denied` before this returns.
pub(crate) async fn request_state(state: &AppState, account_id: &str) -> anyhow::Result<String> {
    let Some(request) = state.inv.suflyor_p100_request(account_id).await? else {
        return Ok("none".to_owned());
    };
    if request.state == SuflyorP100RequestState::Pending && request.expires_at <= Utc::now() {
        let now = Utc::now();
        let _ = state.inv.suflyor_p100_expire(&request.id, now).await?;
        if let Some(latest) = state.inv.suflyor_p100_request(account_id).await? {
            if latest.state == SuflyorP100RequestState::Pending && latest.expires_at <= now {
                return Ok("denied".to_owned());
            }
            return Ok(latest.state.as_str().to_owned());
        }
        return Ok("denied".to_owned());
    }
    Ok(request.state.as_str().to_owned())
}

async fn webhook(
    State(state): State<AppState>,
    Extension(runtime): Extension<Option<Arc<P100Runtime>>>,
    request: Request,
) -> Response {
    match process_webhook(state, runtime, request).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => error.into_response(),
    }
}

async fn process_webhook(
    state: AppState,
    runtime: Option<Arc<P100Runtime>>,
    request: Request,
) -> Result<(), P100Error> {
    let runtime = active_runtime(&state, runtime.as_deref()).await?;
    let presented =
        single_header(request.headers(), SECRET_HEADER).ok_or(P100Error::Unauthorized)?;
    if !secret_matches(presented, &runtime.webhook_secret) {
        return Err(P100Error::Unauthorized);
    }
    let Json(update) = Json::<TelegramUpdate>::from_request(request, &state)
        .await
        .map_err(|rejection| json_error(&rejection))?;
    process_update(&state, &runtime, update).await
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn secret_matches(presented: &str, expected: &str) -> bool {
    let presented = Sha256::digest(presented.as_bytes());
    let expected = Sha256::digest(expected.as_bytes());
    bool::from(presented.ct_eq(&expected))
}

async fn process_update(
    state: &AppState,
    runtime: &P100Runtime,
    update: TelegramUpdate,
) -> Result<(), P100Error> {
    let update_id = update.update_id;
    if let Some(message) = update.message {
        return process_message(state, runtime, update_id, &message).await;
    }
    if let Some(callback) = update.callback_query {
        return process_callback(state, runtime, update_id, &callback).await;
    }
    record_update(state, update_id, None).await
}

async fn record_update(
    state: &AppState,
    update_id: i64,
    request_id: Option<&str>,
) -> Result<(), P100Error> {
    state
        .inv
        .suflyor_p100_record_update(update_id, request_id)
        .await
        .map(|_| ())
        .map_err(|_| P100Error::Unavailable)
}

async fn process_message(
    state: &AppState,
    runtime: &P100Runtime,
    update_id: i64,
    message: &TelegramMessage,
) -> Result<(), P100Error> {
    let Some(from_id) = message.from.as_ref().map(|from| from.id) else {
        return record_update(state, update_id, None).await;
    };
    let Some(text) = message.text.as_deref() else {
        return record_update(state, update_id, None).await;
    };
    let Some((command, argument)) = parse_command(text) else {
        return record_update(state, update_id, None).await;
    };
    if command.eq_ignore_ascii_case("/start") {
        return handle_start(
            state,
            runtime,
            update_id,
            message.chat.id,
            message.chat.kind.as_str(),
            from_id,
            argument,
        )
        .await;
    }
    if command.eq_ignore_ascii_case("/approve") || command.eq_ignore_ascii_case("/deny") {
        return handle_owner_command(
            state,
            runtime,
            update_id,
            from_id,
            command.eq_ignore_ascii_case("/approve"),
            argument,
        )
        .await;
    }
    record_update(state, update_id, None).await
}

async fn handle_start(
    state: &AppState,
    runtime: &P100Runtime,
    update_id: i64,
    chat_id: i64,
    chat_kind: &str,
    from_id: i64,
    argument: Option<&str>,
) -> Result<(), P100Error> {
    if chat_kind != "private" || chat_id != from_id {
        return record_update(state, update_id, None).await;
    }
    if let Some(argument) = argument
        && valid_start_token(argument)
    {
        return claim_start(state, runtime, update_id, chat_id, from_id, argument).await;
    }
    record_update(state, update_id, None).await?;
    let text = if argument.is_some() {
        invalid_link_text(runtime.locale)
    } else {
        start_help_text(runtime.locale)
    };
    send_direct(runtime, chat_id, &text).await
}

async fn claim_start(
    state: &AppState,
    runtime: &P100Runtime,
    update_id: i64,
    chat_id: i64,
    from_id: i64,
    start_token: &str,
) -> Result<(), P100Error> {
    let Some(request) = state
        .inv
        .suflyor_p100_request_by_token(start_token)
        .await
        .map_err(|_| P100Error::Unavailable)?
    else {
        record_update(state, update_id, None).await?;
        return send_direct(runtime, chat_id, &invalid_link_text(runtime.locale)).await;
    };
    if request.state != SuflyorP100RequestState::Pending {
        record_update(state, update_id, Some(&request.id)).await?;
        return send_direct(
            runtime,
            chat_id,
            &final_state_text(&request.id, request.state, runtime.locale),
        )
        .await;
    }
    let owner_payload = message_payload(
        runtime.owner_id,
        &owner_request_text(&request, runtime.locale),
        Some(decision_markup(&request.id, runtime.locale)),
    );
    let subscriber_payload = message_payload(
        chat_id,
        &subscriber_pending_text(&request.id, runtime.locale),
        None,
    );
    let expired_payload = message_payload(
        chat_id,
        &subscriber_expired_text(&request.id, runtime.locale),
        None,
    );
    let unavailable_payload = message_payload(
        chat_id,
        &subscriber_unavailable_text(&request.id, runtime.locale),
        None,
    );
    let claimed_drafts = [
        SuflyorP100OutboxDraft {
            chat_id: runtime.owner_id,
            kind: "owner_request",
            payload: owner_payload.as_str(),
        },
        SuflyorP100OutboxDraft {
            chat_id,
            kind: "subscriber_pending",
            payload: subscriber_payload.as_str(),
        },
    ];
    let expired_drafts = [SuflyorP100OutboxDraft {
        chat_id,
        kind: "subscriber_expired",
        payload: expired_payload.as_str(),
    }];
    let unavailable_drafts = [SuflyorP100OutboxDraft {
        chat_id,
        kind: "subscriber_unavailable",
        payload: unavailable_payload.as_str(),
    }];
    let outcome = state
        .inv
        .suflyor_p100_claim(
            update_id,
            start_token,
            chat_id,
            from_id,
            Utc::now(),
            SuflyorP100ClaimNotices {
                claimed: &claimed_drafts,
                expired: &expired_drafts,
                claimed_by_other: &unavailable_drafts,
            },
        )
        .await
        .map_err(|_| P100Error::Unavailable)?;
    match outcome {
        SuflyorP100Claim::Duplicate {
            request_id: Some(request_id),
        } => flush_outbox(state, runtime, &request_id).await,
        SuflyorP100Claim::Duplicate { request_id: None } => {
            send_direct(runtime, chat_id, &invalid_link_text(runtime.locale)).await
        }
        SuflyorP100Claim::NotFound => {
            send_direct(runtime, chat_id, &invalid_link_text(runtime.locale)).await
        }
        SuflyorP100Claim::Expired { request_id }
        | SuflyorP100Claim::ClaimedByOther { request_id } => {
            flush_outbox(state, runtime, &request_id).await
        }
        SuflyorP100Claim::AlreadyFinal { request_id, state } => {
            send_direct(
                runtime,
                chat_id,
                &final_state_text(&request_id, state, runtime.locale),
            )
            .await
        }
        SuflyorP100Claim::Claimed { request } => flush_outbox(state, runtime, &request.id).await,
    }
}

async fn handle_owner_command(
    state: &AppState,
    runtime: &P100Runtime,
    update_id: i64,
    from_id: i64,
    approve: bool,
    argument: Option<&str>,
) -> Result<(), P100Error> {
    if from_id != runtime.owner_id {
        return record_update(state, update_id, None).await;
    }
    let Some(request_id) = argument.filter(|value| vpnctl_crypto::is_valid_uuid(value)) else {
        return record_update(state, update_id, None).await;
    };
    let result = apply_decision(state, runtime, update_id, request_id, approve, true).await?;
    match result {
        DecisionResult::NotFound => {
            send_direct(runtime, from_id, &unknown_request_text(runtime.locale)).await?;
        }
        DecisionResult::AlreadyFinal(state) => {
            send_direct(
                runtime,
                from_id,
                &final_state_text(request_id, state, runtime.locale),
            )
            .await?;
        }
        DecisionResult::Expired => {
            send_direct(
                runtime,
                from_id,
                &subscriber_expired_text(request_id, runtime.locale),
            )
            .await?;
        }
        DecisionResult::Applied | DecisionResult::Duplicate => {}
    }
    Ok(())
}

async fn process_callback(
    state: &AppState,
    runtime: &P100Runtime,
    update_id: i64,
    callback: &TelegramCallback,
) -> Result<(), P100Error> {
    let Some((approve, request_id)) = callback.data.as_deref().and_then(parse_callback) else {
        record_update(state, update_id, None).await?;
        return answer_callback(runtime, &callback.id, "Unsupported action").await;
    };
    if callback.from.id != runtime.owner_id {
        record_update(state, update_id, None).await?;
        return answer_callback(runtime, &callback.id, "Not authorized").await;
    }
    let result = apply_decision(state, runtime, update_id, request_id, approve, false).await?;
    answer_callback(runtime, &callback.id, &callback_answer(&result)).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecisionResult {
    Applied,
    AlreadyFinal(SuflyorP100RequestState),
    Expired,
    Duplicate,
    NotFound,
}

async fn apply_decision(
    state: &AppState,
    runtime: &P100Runtime,
    update_id: i64,
    request_id: &str,
    approve: bool,
    ack_owner: bool,
) -> Result<DecisionResult, P100Error> {
    let Some(request) = state
        .inv
        .suflyor_p100_request_by_id(request_id)
        .await
        .map_err(|_| P100Error::Unavailable)?
    else {
        record_update(state, update_id, Some(request_id)).await?;
        return Ok(DecisionResult::NotFound);
    };
    let subscriber_chat =
        if request.state == SuflyorP100RequestState::Pending || request.expired_at.is_some() {
            let Some(chat_id) = request.telegram_chat_id else {
                record_update(state, update_id, Some(request_id)).await?;
                return Ok(DecisionResult::NotFound);
            };
            Some(chat_id)
        } else {
            None
        };
    let decided_payload = subscriber_chat.map(|chat_id| {
        message_payload(
            chat_id,
            &subscriber_decision_text(approve, request_id, runtime.locale),
            None,
        )
    });
    let expired_payload = subscriber_chat.map(|chat_id| {
        message_payload(
            chat_id,
            &subscriber_expired_text(request_id, runtime.locale),
            None,
        )
    });
    let owner_ack_payload = ack_owner.then(|| {
        message_payload(
            runtime.owner_id,
            &owner_ack_text(approve, request_id, runtime.locale),
            None,
        )
    });
    let mut decided_drafts = Vec::new();
    if let (Some(chat_id), Some(payload)) = (subscriber_chat, decided_payload.as_deref()) {
        decided_drafts.push(SuflyorP100OutboxDraft {
            chat_id,
            kind: "subscriber_decision",
            payload,
        });
    }
    if let Some(payload) = owner_ack_payload.as_deref() {
        decided_drafts.push(SuflyorP100OutboxDraft {
            chat_id: runtime.owner_id,
            kind: "owner_ack",
            payload,
        });
    }
    let mut expired_drafts = Vec::new();
    if let (Some(chat_id), Some(payload)) = (subscriber_chat, expired_payload.as_deref()) {
        expired_drafts.push(SuflyorP100OutboxDraft {
            chat_id,
            kind: "subscriber_expired",
            payload,
        });
    }
    let outcome = state
        .inv
        .suflyor_p100_decide(
            update_id,
            request_id,
            approve,
            runtime.owner_id,
            Utc::now(),
            SuflyorP100DecisionNotices {
                decided: &decided_drafts,
                expired: &expired_drafts,
            },
        )
        .await
        .map_err(|_| P100Error::Unavailable)?;
    match outcome {
        SuflyorP100Decision::Updated { request } => {
            flush_outbox(state, runtime, &request.id).await?;
            Ok(DecisionResult::Applied)
        }
        SuflyorP100Decision::Expired { request } => {
            flush_outbox(state, runtime, &request.id).await?;
            Ok(DecisionResult::Expired)
        }
        SuflyorP100Decision::AlreadyFinal { request } => {
            flush_outbox(state, runtime, &request.id).await?;
            Ok(DecisionResult::AlreadyFinal(request.state))
        }
        SuflyorP100Decision::Duplicate { request_id } => {
            if let Some(request_id) = request_id {
                flush_outbox(state, runtime, &request_id).await?;
            }
            Ok(DecisionResult::Duplicate)
        }
        SuflyorP100Decision::NotFound => Ok(DecisionResult::NotFound),
    }
}

async fn flush_outbox(
    state: &AppState,
    runtime: &P100Runtime,
    request_id: &str,
) -> Result<(), P100Error> {
    let api = TelegramApi::new(runtime)?;
    let deadline = std::time::Instant::now() + OUTBOX_WAIT;
    let lease_until = loop {
        if let Some(lease_until) = state
            .inv
            .suflyor_p100_acquire_outbox_lease(request_id, Utc::now(), OUTBOX_LEASE_SECONDS)
            .await
            .map_err(|_| P100Error::Unavailable)?
        {
            break lease_until;
        }
        if !state
            .inv
            .suflyor_p100_has_pending_outbox(request_id)
            .await
            .map_err(|_| P100Error::Unavailable)?
        {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(P100Error::Unavailable);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    let result = flush_outbox_locked(&state.inv, &api, request_id).await;
    let _ = state
        .inv
        .suflyor_p100_release_outbox_lease(request_id, lease_until)
        .await;
    result
}

async fn flush_outbox_locked(
    inventory: &SqliteInventory,
    api: &TelegramApi,
    request_id: &str,
) -> Result<(), P100Error> {
    // Only this request's lease holder drains the queue, but another /start can
    // still append a notice. Check for work first: a notice appended after an
    // empty check belongs to the next flush, not a failed delivery in this one.
    while inventory
        .suflyor_p100_has_pending_outbox(request_id)
        .await
        .map_err(|_| P100Error::Unavailable)?
    {
        let item = inventory
            .suflyor_p100_claim_outbox(request_id, Utc::now(), OUTBOX_LEASE_SECONDS)
            .await
            .map_err(|_| P100Error::Unavailable)?
            .ok_or(P100Error::Unavailable)?;
        match api.send_message(item.chat_id, &item.payload).await {
            Ok(()) => {
                inventory
                    .suflyor_p100_mark_outbox_sent(item.id, Utc::now())
                    .await
                    .map_err(|_| P100Error::Unavailable)?;
            }
            Err(error) => {
                tracing::warn!(
                    target = "vpnctld::p100_telegram",
                    kind = %item.kind,
                    "Telegram Bot API delivery failed: {error}"
                );
                let _ = inventory
                    .suflyor_p100_mark_outbox_failed(item.id, Utc::now(), &error.to_string())
                    .await;
                return Err(P100Error::Unavailable);
            }
        }
    }
    Ok(())
}

async fn send_direct(runtime: &P100Runtime, chat_id: i64, text: &str) -> Result<(), P100Error> {
    let api = TelegramApi::new(runtime)?;
    let payload = message_payload(chat_id, text, None);
    api.send_message(chat_id, &payload).await.map_err(|error| {
        tracing::warn!(
            target = "vpnctld::p100_telegram",
            "Telegram Bot API delivery failed: {error}"
        );
        P100Error::Unavailable
    })
}

async fn answer_callback(
    runtime: &P100Runtime,
    callback_id: &str,
    text: &str,
) -> Result<(), P100Error> {
    TelegramApi::new(runtime)?
        .answer_callback_query(callback_id, text)
        .await
        .map_err(|error| {
            tracing::warn!(
                target = "vpnctld::p100_telegram",
                "Telegram callback answer failed: {error}"
            );
            P100Error::Unavailable
        })
}

fn callback_answer(result: &DecisionResult) -> String {
    match result {
        DecisionResult::Applied => "Decision recorded".to_owned(),
        DecisionResult::AlreadyFinal(state) => format!("Already {state}"),
        DecisionResult::Expired => "Request expired".to_owned(),
        DecisionResult::Duplicate => "Already processed".to_owned(),
        DecisionResult::NotFound => "Unknown request".to_owned(),
    }
}

fn message_payload(chat_id: i64, text: &str, reply_markup: Option<Value>) -> String {
    let mut body = json!({
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": true,
    });
    if let Some(reply_markup) = reply_markup {
        body["reply_markup"] = reply_markup;
    }
    body.to_string()
}

fn decision_markup(request_id: &str, locale: Locale) -> Value {
    let (approve, deny) = match locale {
        Locale::Ru => ("Одобрить", "Отклонить"),
        Locale::En => ("Approve", "Deny"),
    };
    json!({
        "inline_keyboard": [[
            {
                "text": approve,
                "callback_data": format!("p100:approve:{request_id}")
            },
            {
                "text": deny,
                "callback_data": format!("p100:deny:{request_id}")
            }
        ]]
    })
}

fn owner_request_text(request: &SuflyorP100Request, locale: Locale) -> String {
    match locale {
        Locale::Ru => format!(
            "Новая заявка на вычисления P100.\nАккаунт: {}\nЗаявка: {}\n\n/approve {}\n/deny {}",
            request.account_id, request.id, request.id, request.id
        ),
        Locale::En => format!(
            "New P100 compute request.\nAccount: {}\nRequest: {}\n\n/approve {}\n/deny {}",
            request.account_id, request.id, request.id, request.id
        ),
    }
}

fn subscriber_pending_text(request_id: &str, locale: Locale) -> String {
    match locale {
        Locale::Ru => {
            format!("Заявка {request_id} на вычисления P100 принята. Владелец получил уведомление.")
        }
        Locale::En => {
            format!("P100 compute request {request_id} received. The owner has been notified.")
        }
    }
}

fn subscriber_decision_text(approve: bool, request_id: &str, locale: Locale) -> String {
    match (approve, locale) {
        (true, Locale::Ru) => format!(
            "Владелец согласовал заявку {request_id}. Suflyor подключится к P100, когда \
             вычислитель освободится; одобрение не прерывает активный запрос."
        ),
        (true, Locale::En) => format!(
            "The owner approved request {request_id}. Suflyor will connect to P100 when it \
             becomes free; approval does not preempt an active request."
        ),
        (false, Locale::Ru) => format!(
            "Владелец отклонил заявку {request_id}. Это решение относится только к этой заявке."
        ),
        (false, Locale::En) => format!(
            "The owner denied request {request_id}. This decision applies only to this request."
        ),
    }
}

fn subscriber_expired_template(locale: Locale) -> &'static str {
    match locale {
        Locale::Ru => "Срок заявки {request_id} истёк. Создай новую заявку в приложении Suflyor.",
        Locale::En => "Request {request_id} expired. Create a new request in Suflyor.",
    }
}

fn subscriber_expired_text(request_id: &str, locale: Locale) -> String {
    subscriber_expired_template(locale).replace("{request_id}", request_id)
}

fn subscriber_unavailable_text(request_id: &str, locale: Locale) -> String {
    match locale {
        Locale::Ru => {
            format!("Ссылка на заявку {request_id} уже привязана к другому Telegram-аккаунту.")
        }
        Locale::En => format!(
            "The link for request {request_id} is already bound to another Telegram account."
        ),
    }
}

fn start_help_text(locale: Locale) -> String {
    match locale {
        Locale::Ru => "Открой ссылку из приложения Suflyor, чтобы отправить заявку.".to_owned(),
        Locale::En => "Open the link from the Suflyor app to submit a request.".to_owned(),
    }
}

fn invalid_link_text(locale: Locale) -> String {
    match locale {
        Locale::Ru => "Ссылка недействительна.".to_owned(),
        Locale::En => "This link is invalid.".to_owned(),
    }
}

fn final_state_text(request_id: &str, state: SuflyorP100RequestState, locale: Locale) -> String {
    match (state, locale) {
        (SuflyorP100RequestState::Approved, Locale::Ru) => {
            format!("Заявка {request_id} уже одобрена.")
        }
        (SuflyorP100RequestState::Approved, Locale::En) => {
            format!("Request {request_id} is already approved.")
        }
        (SuflyorP100RequestState::Denied, Locale::Ru) => {
            format!("Заявка {request_id} отклонена.")
        }
        (SuflyorP100RequestState::Denied, Locale::En) => {
            format!("Request {request_id} was denied.")
        }
        (SuflyorP100RequestState::Pending, Locale::Ru) => {
            format!("Заявка {request_id} ожидает решения.")
        }
        (SuflyorP100RequestState::Pending, Locale::En) => {
            format!("Request {request_id} is pending.")
        }
    }
}

fn unknown_request_text(locale: Locale) -> String {
    match locale {
        Locale::Ru => "Заявка не найдена.".to_owned(),
        Locale::En => "Request not found.".to_owned(),
    }
}

fn owner_ack_text(approve: bool, request_id: &str, locale: Locale) -> String {
    match (approve, locale) {
        (true, Locale::Ru) => format!("Заявка {request_id} одобрена."),
        (true, Locale::En) => format!("Request {request_id} approved."),
        (false, Locale::Ru) => format!("Заявка {request_id} отклонена."),
        (false, Locale::En) => format!("Request {request_id} denied."),
    }
}

fn valid_start_token(value: &str) -> bool {
    (16..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn parse_command(text: &str) -> Option<(&str, Option<&str>)> {
    let text = text.trim();
    if !text.starts_with('/') {
        return None;
    }
    let mut parts = text.split_whitespace();
    let command = parts.next()?.split('@').next()?;
    let argument = parts.next();
    if parts.next().is_some() {
        return None;
    }
    Some((command, argument))
}

fn parse_callback(data: &str) -> Option<(bool, &str)> {
    let rest = data.strip_prefix("p100:")?;
    let (decision, request_id) = rest.split_once(':')?;
    let approve = match decision {
        "approve" => true,
        "deny" => false,
        _ => return None,
    };
    vpnctl_crypto::is_valid_uuid(request_id).then_some((approve, request_id))
}

#[derive(Debug, Deserialize)]
struct TelegramUpdate {
    update_id: i64,
    message: Option<TelegramMessage>,
    callback_query: Option<TelegramCallback>,
}

#[derive(Debug, Deserialize)]
struct TelegramMessage {
    chat: TelegramChat,
    from: Option<TelegramUser>,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelegramChat {
    id: i64,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Deserialize)]
struct TelegramUser {
    id: i64,
}

#[derive(Debug, Deserialize)]
struct TelegramCallback {
    id: String,
    from: TelegramUser,
    data: Option<String>,
}

#[derive(Clone, Copy)]
enum TelegramMethod {
    SendMessage { chat_id: i64 },
    AnswerCallbackQuery,
}

impl TelegramMethod {
    fn name(self) -> &'static str {
        match self {
            Self::SendMessage { .. } => "sendMessage",
            Self::AnswerCallbackQuery => "answerCallbackQuery",
        }
    }

    fn check_response(self, status: StatusCode, bytes: &[u8]) -> Result<(), TelegramError> {
        let payload: Value = serde_json::from_slice(bytes)
            .map_err(|_| TelegramError::InvalidResponse(status.as_u16()))?;
        if !status.is_success() || payload.get("ok").and_then(Value::as_bool) != Some(true) {
            // Descriptions can echo private request data. Keep only bounded numeric codes.
            let code = payload
                .get("error_code")
                .and_then(Value::as_i64)
                .filter(|code| (100..=599).contains(code));
            return Err(TelegramError::Api {
                status: status.as_u16(),
                code,
            });
        }
        let result = &payload["result"];
        let valid = match self {
            Self::SendMessage { chat_id } => {
                result
                    .get("message_id")
                    .and_then(Value::as_i64)
                    .is_some_and(|id| id > 0)
                    && result
                        .get("chat")
                        .is_none_or(|chat| chat.get("id").and_then(Value::as_i64) == Some(chat_id))
            }
            Self::AnswerCallbackQuery => result.as_bool() == Some(true),
        };
        if !valid {
            return Err(TelegramError::InvalidResponse(status.as_u16()));
        }
        Ok(())
    }
}

struct TelegramApi {
    client: reqwest::Client,
    token: String,
    base: Url,
}

impl TelegramApi {
    fn new(runtime: &P100Runtime) -> Result<Self, P100Error> {
        let mut builder = reqwest::Client::builder()
            // Only the explicitly configured P100 proxy may egress. Ambient
            // HTTP(S)_PROXY values must not silently route the Bot API.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(12));
        if let Some(proxy) = &runtime.proxy {
            let proxy = reqwest::Proxy::all(proxy.as_str()).map_err(|_| P100Error::Unavailable)?;
            builder = builder.proxy(proxy);
        }
        let client = builder.build().map_err(|_| P100Error::Unavailable)?;
        Ok(Self {
            client,
            token: runtime.token.clone(),
            base: runtime.api_base.clone(),
        })
    }

    fn method_url(&self, method: &str) -> Result<Url, TelegramError> {
        let base = self.base.as_str().trim_end_matches('/');
        Url::parse(&format!("{base}/bot{}/{}", self.token, method))
            .map_err(|_| TelegramError::InvalidRequest)
    }

    async fn call(&self, method: TelegramMethod, body: &Value) -> Result<(), TelegramError> {
        let url = self.method_url(method.name())?;
        let body = serde_json::to_vec(body).map_err(|_| TelegramError::InvalidRequest)?;
        let response = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| TelegramError::Transport)?;
        let status = response.status();
        let bytes = read_body(response).await?;
        method.check_response(status, &bytes)
    }

    async fn send_message(&self, chat_id: i64, payload: &str) -> Result<(), TelegramError> {
        let body: Value =
            serde_json::from_str(payload).map_err(|_| TelegramError::InvalidRequest)?;
        if body.get("chat_id").and_then(Value::as_i64) != Some(chat_id) {
            return Err(TelegramError::InvalidRequest);
        }
        self.call(TelegramMethod::SendMessage { chat_id }, &body)
            .await
    }

    async fn answer_callback_query(
        &self,
        callback_id: &str,
        text: &str,
    ) -> Result<(), TelegramError> {
        self.call(
            TelegramMethod::AnswerCallbackQuery,
            &json!({ "callback_query_id": callback_id, "text": text }),
        )
        .await
    }
}

async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, TelegramError> {
    let mut body = Vec::new();
    let status = response.status().as_u16();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| TelegramError::InvalidResponse(status))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_TELEGRAM_RESPONSE {
            return Err(TelegramError::InvalidResponse(status));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug)]
enum TelegramError {
    Transport,
    InvalidRequest,
    InvalidResponse(u16),
    Api { status: u16, code: Option<i64> },
}

impl fmt::Display for TelegramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport => f.write_str("telegram transport error"),
            Self::InvalidRequest => f.write_str("invalid Telegram request"),
            Self::InvalidResponse(status) => write!(f, "invalid Telegram response (HTTP {status})"),
            Self::Api { status, code } => {
                write!(f, "Telegram request failed (HTTP {status}")?;
                if let Some(code) = code {
                    write!(f, ", API code {code}")?;
                }
                f.write_str(")")
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const TOKEN: &str = "1234567890:AAH_synthetic_bot_token";

    fn runtime() -> P100Runtime {
        P100Runtime::for_tests(
            TOKEN,
            42,
            "suflyor_test_bot",
            "synthetic-webhook-secret",
            Url::parse("http://127.0.0.1:18081").unwrap(),
        )
    }

    fn request(state: SuflyorP100RequestState) -> SuflyorP100Request {
        let now = Utc::now();
        SuflyorP100Request {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            account_id: "alice".to_owned(),
            state,
            start_token: "synthetic-start-token-0001".to_owned(),
            created_at: now,
            expires_at: now + ChronoDuration::days(7),
            claimed_at: None,
            telegram_chat_id: None,
            telegram_user_id: None,
            decided_at: None,
            decided_by: None,
            expired_at: None,
        }
    }

    #[test]
    fn router_seam_accepts_injected_settings() {
        let _ = router_with_runtime(runtime());
    }

    #[test]
    fn pending_reply_carries_a_deep_link_and_final_replies_carry_null() {
        let runtime = runtime();
        let pending = reply_for(&request(SuflyorP100RequestState::Pending), &runtime);
        assert_eq!(pending.request_state, "pending");
        assert_eq!(
            pending.telegram_url.as_deref(),
            Some("https://t.me/suflyor_test_bot?start=synthetic-start-token-0001")
        );
        for state in [
            SuflyorP100RequestState::Approved,
            SuflyorP100RequestState::Denied,
        ] {
            let finished = reply_for(&request(state), &runtime);
            assert_eq!(finished.request_state, state.as_str());
            assert!(finished.telegram_url.is_none());
        }
    }

    #[test]
    fn callback_and_start_payloads_are_strict() {
        let id = "11111111-1111-4111-8111-111111111111";
        assert_eq!(
            parse_callback(&format!("p100:approve:{id}")),
            Some((true, id))
        );
        assert_eq!(
            parse_callback(&format!("p100:deny:{id}")),
            Some((false, id))
        );
        assert!(parse_callback("p100:approve:not-a-uuid").is_none());
        assert!(parse_callback("other:approve:not-a-uuid").is_none());
        assert!(valid_start_token("synthetic-start-token-0001"));
        assert!(!valid_start_token("short"));
        assert!(!valid_start_token(
            "synthetic-start-token-with-a-very-long-suffix-that-exceeds-sixty-four"
        ));
    }

    #[test]
    fn command_parsing_accepts_telegram_bot_suffix_and_one_argument() {
        assert_eq!(
            parse_command("/start@SuflyorBot opaque-token"),
            Some(("/start", Some("opaque-token")))
        );
        assert_eq!(parse_command("/start"), Some(("/start", None)));
        assert_eq!(parse_command("/start a b"), None);
        assert_eq!(parse_command("hello"), None);
    }

    #[test]
    fn bot_username_and_webhook_secret_validation_rejects_unsafe_values() {
        assert!(valid_bot_username("suflyor_test_bot"));
        assert!(valid_bot_username("abcdebot"));
        assert!(!valid_bot_username("bot"));
        assert!(!valid_bot_username("suflyor-bot"));
        assert!(!valid_bot_username("suflyor_test"));
        assert!(secret_matches("synthetic-secret", "synthetic-secret"));
        assert!(!secret_matches("synthetic-secret", "synthetic-secret2"));
    }

    #[test]
    fn separate_token_file_wins_and_missing_or_invalid_files_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p100-bot-token");
        let file_token = "9876543210:AAH_file_synthetic_token";
        let global_token = "1234567890:AAH_global_synthetic_token";
        std::fs::write(&path, format!("{file_token}\n")).unwrap();
        assert_eq!(
            resolve_token(Some(path.as_os_str()), Some(global_token)).as_deref(),
            Some(file_token)
        );
        assert_eq!(
            resolve_token(None, Some(global_token)).as_deref(),
            Some(global_token)
        );

        let missing = dir.path().join("missing-token");
        assert_eq!(
            resolve_token(Some(missing.as_os_str()), Some(global_token)),
            None,
            "a specified but missing file must not fall back to the global bot"
        );
        std::fs::write(&path, "not-a-token").unwrap();
        assert_eq!(
            resolve_token(Some(path.as_os_str()), Some(global_token)),
            None,
            "a specified but invalid file must not fall back to the global bot"
        );
        assert_eq!(resolve_token(None, Some("not-a-token")), None);
    }

    #[test]
    fn webhook_secret_file_wins_and_missing_or_invalid_files_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p100-webhook-secret");
        std::fs::write(&path, "file-secret_123\n").unwrap();
        assert_eq!(
            resolve_webhook_secret(Some(path.as_os_str()), Some("env-secret_123")).as_deref(),
            Some("file-secret_123")
        );
        assert_eq!(
            resolve_webhook_secret(None, Some("env-secret_123")).as_deref(),
            Some("env-secret_123")
        );

        let missing = dir.path().join("missing-secret");
        assert_eq!(
            resolve_webhook_secret(Some(missing.as_os_str()), Some("env-secret_123")),
            None,
            "a specified but missing secret file must not fall back to env"
        );
        std::fs::write(&path, "bad secret!").unwrap();
        assert_eq!(
            resolve_webhook_secret(Some(path.as_os_str()), Some("env-secret_123")),
            None,
            "a specified but invalid secret file must not fall back to env"
        );
        assert_eq!(resolve_webhook_secret(None, Some("bad secret!")), None);
    }

    #[test]
    fn telegram_api_errors_never_expose_the_bot_api_url_or_token() {
        let method = TelegramMethod::SendMessage { chat_id: 42 };
        let private = "synthetic-private-message";
        for code in [
            json!(429),
            json!(99),
            json!(600),
            json!(123456789),
            json!(private),
        ] {
            let reply = json!({
                "ok": false,
                "error_code": code,
                "description": format!("{private} https://api.telegram.org/bot{TOKEN}/sendMessage"),
            });
            let error = method
                .check_response(
                    StatusCode::BAD_GATEWAY,
                    &serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap_err();
            let expected = if code == 429 {
                "Telegram request failed (HTTP 502, API code 429)"
            } else {
                "Telegram request failed (HTTP 502)"
            };
            assert_eq!(error.to_string(), expected);
            let debug = format!("{error:?}");
            for sensitive in [private, TOKEN, "api.telegram.org", "123456789"] {
                assert!(!debug.contains(sensitive));
            }
        }
        let debug = format!("{:?}", runtime());
        assert!(!debug.contains(TOKEN));
        assert!(!debug.contains("synthetic-webhook-secret"));
    }

    #[test]
    fn send_receipt_requires_a_positive_integer_and_checks_any_returned_chat() {
        let method = TelegramMethod::SendMessage { chat_id: 42 };
        let minimal = br#"{"ok":true,"result":{"message_id":1}}"#;
        method.check_response(StatusCode::OK, minimal).unwrap();
        assert!(
            method
                .check_response(StatusCode::BAD_GATEWAY, minimal)
                .is_err()
        );
        for body in [
            br#"{"ok":true,"result":{"message_id":0}}"#.as_slice(),
            br#"{"ok":true,"result":{"message_id":-1}}"#,
            br#"{"ok":true,"result":{"message_id":1.5}}"#,
            br#"{"ok":true,"result":{"message_id":"1"}}"#,
            br#"{"ok":true,"result":{"message_id":9223372036854775808}}"#,
            br#"{"ok":true,"result":{"message_id":1,"chat":null}}"#,
            br#"{"ok":true,"result":{"message_id":1,"chat":{}}}"#,
            br#"{"ok":true,"result":{"message_id":1,"chat":{"id":"42"}}}"#,
            br#"{"ok":false,"result":{"message_id":1}}"#,
            br#"{"result":{"message_id":1}}"#,
            b"not JSON",
        ] {
            assert!(method.check_response(StatusCode::OK, body).is_err());
        }
    }

    #[test]
    fn decision_messages_identify_the_cycle_and_do_not_promise_immediate_access() {
        let id = "11111111-1111-4111-8111-111111111111";
        let approved = subscriber_decision_text(true, id, Locale::Ru);
        assert!(approved.contains(id));
        assert!(approved.contains("освободится"));
        assert!(approved.contains("не прерывает"));
        assert!(!approved.contains("Доступ к вычислениям P100 открыт"));

        let denied = subscriber_decision_text(false, id, Locale::Ru);
        assert!(denied.contains(id));
        assert!(denied.contains("только к этой заявке"));
        assert_ne!(
            subscriber_decision_text(true, id, Locale::En),
            subscriber_decision_text(true, "22222222-2222-4222-8222-222222222222", Locale::En)
        );

        let expired = subscriber_expired_text(id, Locale::En);
        assert!(expired.contains(id));
        assert!(expired.contains("expired"));
        assert!(subscriber_expired_template(Locale::En).contains("{request_id}"));
    }

    #[test]
    fn owner_message_does_not_embed_the_deep_link_token() {
        let request = request(SuflyorP100RequestState::Pending);
        let text = owner_request_text(&request, Locale::En);
        assert!(text.contains("alice"));
        assert!(text.contains(&request.id));
        assert!(!text.contains(&request.start_token));
    }
}
