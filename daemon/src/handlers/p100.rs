//! Shared P100 inference gateway.
//!
//! The client pins the OpenAI-compatible base
//! `https://ninitux.com/api/v1/suflyor/p100/v1`. Status and connect use the
//! guided-setup subscription/device identity; inference uses only the stable
//! `p100_v1_…` token issued by connect. A P100 token is never accepted by any
//! other route, and subscription/device tokens are never accepted for
//! inference.
//!
//! Entitlement is the current inventory account resolved by
//! `authorized_account`: an existing, enabled user with a personally or
//! administratively issued VPNRouter subscription (`sub_token`) or device id
//! is eligible, with or without a Boosty link. A Boosty-linked account with
//! `boosty_lapsed_since` set is blocked, including `lapsed_pending` accounts
//! that are still VPN-enabled during grace. This is not a Boosty-payment-only
//! check.

mod upstream;

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use upstream::RouterTestOptions;
pub(crate) use upstream::{Admission, P100, SwapPolicy};
use upstream::{CapacityState, CatalogModel, ChatOutcome};

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

const URL_ENV: &str = "VPNCTLD_P100_LLAMA_URL";
const ACTIVE_URLS_ENV: &str = "VPNCTLD_P100_ACTIVE_LLAMA_URLS";
const ROUTER_URL_ENV: &str = "VPNCTLD_P100_ROUTER_URL";
const MODEL_ENV: &str = "VPNCTLD_P100_MODEL";
const MODEL_ALIAS_ENV: &str = "VPNCTLD_P100_MODEL_ALIAS";
const ALLOWED_MODELS_ENV: &str = "VPNCTLD_P100_ALLOWED_MODELS";
const EXCLUDED_MODELS_ENV: &str = "VPNCTLD_P100_EXCLUDED_MODELS";
const SWAP_POLICY_ENV: &str = "VPNCTLD_P100_SWAP_POLICY";
const SWAP_COOLDOWN_ENV: &str = "VPNCTLD_P100_SWAP_COOLDOWN_SECS";
const SWAP_TIMEOUT_ENV: &str = "VPNCTLD_P100_SWAP_TIMEOUT_SECS";
const KEY_FILE_ENV: &str = "VPNCTLD_P100_LLAMA_KEY_FILE";

use axum::body::{Body, BodyDataStream, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_stream::wrappers::ReceiverStream;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use vpnctl_inventory::is_p100_token;

use super::client_nodes::limits;
use super::nina_assistant::{ApiError, AuthorizedAccount, authorized_account, read_report};
use crate::app::AppState;

const STATUS_PATH: &str = "/api/v1/suflyor/p100/status";
const CATALOG_PATH: &str = "/api/v1/suflyor/p100/catalog";
const CONNECT_PATH: &str = "/api/v1/suflyor/p100/connect";
const MODELS_PATH: &str = "/api/v1/suflyor/p100/v1/models";
const MODELS_PATH_TRAILING: &str = "/api/v1/suflyor/p100/v1/models/";
const CHAT_PATH: &str = "/api/v1/suflyor/p100/v1/chat/completions";
const CHAT_PATH_TRAILING: &str = "/api/v1/suflyor/p100/v1/chat/completions/";
const TELEGRAM_WEBHOOK_PATH: &str = "/api/v1/suflyor/p100/telegram/webhook";
const TELEGRAM_SECRET_HEADER: &str = "x-telegram-bot-api-secret-token";
const STREAM_TIMEOUT_EVENT: &[u8] = b"data: {\"error\":{\"message\":\"P100 upstream stream idle timeout\",\"type\":\"upstream_timeout\",\"code\":\"upstream_timeout\"}}\n\n";

const MAX_CHAT_BODY: usize = 256 * 1024;
const CHAT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
const META_BODY_LIMIT: usize = 4 * 1024;
const META_TIMEOUT: Duration = Duration::from_secs(15);
const STATUS_ACCOUNT_LIMIT: u32 = 120;
const CONNECT_ACCOUNT_LIMIT: u32 = 12;
const INFERENCE_IP_LIMIT: u32 = 240;
const INFERENCE_TOKEN_LIMIT: u32 = 60;
const MODELS_TOKEN_LIMIT: u32 = 120;

#[derive(Debug)]
pub(crate) enum P100Error {
    Unauthorized,
    Disabled,
    Lapsed,
    Expired,
    Busy(u64),
    ModelNotLoaded,
    Offline,
    Unknown,
    Unavailable,
    Invalid,
    ModelNotAvailable,
    TooLarge,
    BodyTimeout,
    Timeout,
    Quota(Option<u64>),
    Upstream,
}

impl IntoResponse for P100Error {
    fn into_response(self) -> Response {
        let (status, code, retry) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", None),
            Self::Disabled => (StatusCode::FORBIDDEN, "subscription_disabled", None),
            Self::Lapsed => (StatusCode::FORBIDDEN, "subscription_lapsed", None),
            Self::Expired => (StatusCode::FORBIDDEN, "subscription_expired", None),
            Self::Busy(retry) => (StatusCode::CONFLICT, "p100_busy", Some(retry)),
            Self::ModelNotLoaded => (StatusCode::CONFLICT, "model_not_loaded", None),
            Self::Offline => (StatusCode::SERVICE_UNAVAILABLE, "p100_offline", None),
            Self::Unknown => (StatusCode::SERVICE_UNAVAILABLE, "p100_unknown", None),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable", None),
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid_request", None),
            Self::ModelNotAvailable => (StatusCode::BAD_REQUEST, "model_not_available", None),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", None),
            Self::BodyTimeout => (StatusCode::REQUEST_TIMEOUT, "request_timeout", None),
            Self::Timeout => (StatusCode::GATEWAY_TIMEOUT, "upstream_timeout", None),
            Self::Quota(retry) => (StatusCode::TOO_MANY_REQUESTS, "quota_exceeded", retry),
            Self::Upstream => (StatusCode::BAD_GATEWAY, "upstream_error", None),
        };
        let mut response = (status, Json(json!({"error": code}))).into_response();
        if let Some(retry) = retry {
            insert_retry_after(&mut response, retry);
        }
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

#[derive(Clone, Copy)]
enum StatusFormat {
    Compact,
    LegacyCompact,
    Catalog,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum StatusState {
    Loading,
    #[serde(untagged)]
    Capacity(CapacityState),
}

#[derive(Serialize)]
struct StatusResponse {
    state: StatusState,
    model: String,
    request_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    models: Option<Vec<CatalogModel>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_policy: Option<SwapPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    swap_cooldown_remaining_secs: Option<u64>,
}

#[derive(Serialize)]
struct ConnectResponse {
    model: String,
    access_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusRequest {
    #[serde(default)]
    include_models: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectRequest {
    #[serde(default)]
    model: Option<String>,
}

#[derive(Serialize)]
struct ModelList {
    object: &'static str,
    data: Vec<ModelCard>,
}

#[derive(Serialize)]
struct ModelCard {
    id: String,
    object: &'static str,
    created: i64,
    owned_by: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    loaded: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slots: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_slots: Option<usize>,
}

pub(crate) fn router(state: AppState) -> Router {
    // Keep middleware off the fallback that Axum merges into the legacy router.
    let meta = Router::new()
        .route(STATUS_PATH, post(status))
        .route(CATALOG_PATH, post(catalog))
        .route(CONNECT_PATH, post(connect))
        .route_layer(RequestBodyLimitLayer::new(META_BODY_LIMIT))
        .route_layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            META_TIMEOUT,
        ));
    let inference = Router::new()
        .route(MODELS_PATH, get(models))
        .route(MODELS_PATH_TRAILING, get(models))
        .route(CHAT_PATH, post(chat_completions))
        .route(CHAT_PATH_TRAILING, post(chat_completions))
        .route_layer(RequestBodyLimitLayer::new(MAX_CHAT_BODY));
    // Production selector: the bot loads its runtime from inventory per request.
    // Tests use p100_telegram::router_with_runtime instead.
    let telegram = super::p100_telegram::router()
        .route_layer(axum::middleware::from_fn(guard_telegram_upload));
    meta.merge(inference)
        .merge(telegram)
        .with_state(state)
        .route_layer(SetResponseHeaderLayer::if_not_present(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .route_layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .route_layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
}

async fn status(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<StatusResponse>, P100Error> {
    let headers = request.headers().clone();
    let extensions = request.extensions().clone();
    let account = authorize_meta(
        &state,
        &headers,
        &extensions,
        b"p100:status:user",
        STATUS_ACCOUNT_LIMIT,
    )
    .await?;
    let body: StatusRequest = read_meta(request, &state).await?;
    let format = if body.include_models {
        StatusFormat::Catalog
    } else if headers
        .get(header::USER_AGENT)
        .is_some_and(|ua| ua == "Suflyor/0.1.0")
    {
        // This guided setup client rejects unknown capacity enum variants.
        StatusFormat::LegacyCompact
    } else {
        StatusFormat::Compact
    };
    build_status_response(&state, &account.id, format).await
}

async fn catalog(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<StatusResponse>, P100Error> {
    let headers = request.headers().clone();
    let extensions = request.extensions().clone();
    let account = authorize_meta(
        &state,
        &headers,
        &extensions,
        b"p100:status:user",
        STATUS_ACCOUNT_LIMIT,
    )
    .await?;
    let _: Empty = read_meta(request, &state).await?;
    build_status_response(&state, &account.id, StatusFormat::Catalog).await
}

async fn build_status_response(
    state: &AppState,
    account_id: &str,
    format: StatusFormat,
) -> Result<Json<StatusResponse>, P100Error> {
    let (snapshot, request_state) = tokio::join!(
        state.p100.status_snapshot(),
        super::p100_telegram::request_state(state, account_id)
    );
    let request_state = match request_state {
        Ok(state) if matches!(state.as_str(), "none" | "pending" | "approved" | "denied") => state,
        Ok(_) | Err(_) => "none".to_owned(),
    };
    let (models, swap_policy, swap_cooldown_remaining_secs) =
        if matches!(format, StatusFormat::Catalog) {
            (
                Some(snapshot.models),
                Some(snapshot.swap_policy),
                Some(snapshot.swap_cooldown_remaining_secs),
            )
        } else {
            (None, None, None)
        };
    let (state, model) = match snapshot.loading_model {
        Some(model) if matches!(format, StatusFormat::LegacyCompact) => {
            (StatusState::Capacity(CapacityState::Busy), model)
        }
        Some(model) => (StatusState::Loading, model),
        None => (
            StatusState::Capacity(snapshot.capacity.state),
            snapshot.capacity.model,
        ),
    };
    Ok(Json(StatusResponse {
        state,
        model,
        request_state,
        models,
        swap_policy,
        swap_cooldown_remaining_secs,
    }))
}

async fn connect(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<ConnectResponse>, P100Error> {
    let headers = request.headers().clone();
    let extensions = request.extensions().clone();
    let account = authorize_meta(
        &state,
        &headers,
        &extensions,
        b"p100:connect:user",
        CONNECT_ACCOUNT_LIMIT,
    )
    .await?;
    let body: ConnectRequest = read_meta(request, &state).await?;
    let user = vpnctl_core::UserId(account.id.clone());
    let existing = state
        .inv
        .p100_token_for_user(&user)
        .await
        .map_err(|_| P100Error::Unavailable)?;
    let model = state.p100.connect_model(body.model.as_deref()).await?;
    let access_token = match existing {
        Some(token) => token,
        None => state
            .inv
            .issue_p100_token(&user)
            .await
            .map_err(|_| P100Error::Unavailable)?,
    };
    Ok(Json(ConnectResponse {
        model,
        access_token,
    }))
}

async fn models(State(state): State<AppState>, request: Request) -> Response {
    if let Err(error) = authorize_inference(
        &state,
        request.headers(),
        request.extensions(),
        b"p100:models:token",
        MODELS_TOKEN_LIMIT,
    )
    .await
    {
        return openai_error(&error);
    }
    let models = match state.p100.models().await {
        Ok(models) => models,
        Err(error) => return openai_error(&error),
    };
    let created = chrono::Utc::now().timestamp();
    Json(ModelList {
        object: "list",
        data: models
            .into_iter()
            .map(|entry| ModelCard {
                id: entry.id,
                object: "model",
                created,
                owned_by: "suflyor",
                loaded: entry.loaded,
                slots: entry.slots,
                idle_slots: entry.idle_slots,
            })
            .collect(),
    })
    .into_response()
}

async fn chat_completions(State(state): State<AppState>, request: Request) -> Response {
    if let Err(error) = authorize_inference(
        &state,
        request.headers(),
        request.extensions(),
        b"p100:inference:token",
        INFERENCE_TOKEN_LIMIT,
    )
    .await
    {
        return openai_error(&error);
    }
    let body: Value =
        match tokio::time::timeout(CHAT_BODY_READ_TIMEOUT, read_report(request, &state)).await {
            Ok(Ok(body)) => body,
            Ok(Err(error)) => return openai_error(&map_read_error(&error)),
            Err(_) => return openai_error(&P100Error::BodyTimeout),
        };
    match state.p100.chat(body).await {
        Ok(ChatOutcome::Json { body }) => json_response(body),
        Ok(ChatOutcome::Stream {
            response,
            admission,
        }) => stream_response(response, admission, state.p100.sse_idle_timeout()),
        Err(error) => openai_error(&error),
    }
}

async fn authorize_meta(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
    account_bucket: &[u8],
    account_limit: u32,
) -> Result<AuthorizedAccount, P100Error> {
    let account = authorized_account(state, headers, extensions, b"p100:meta:ip")
        .await
        .map_err(|error| map_auth_error(&error))?;
    if !state
        .inv
        .p100_subscription_active(&vpnctl_core::UserId(account.id.clone()))
        .await
        .map_err(|_| P100Error::Unavailable)?
    {
        return Err(P100Error::Lapsed);
    }
    enforce_account_limit(state, account_bucket, &account.id, account_limit)?;
    Ok(account)
}

fn enforce_account_limit(
    state: &AppState,
    bucket: &[u8],
    account_id: &str,
    capacity: u32,
) -> Result<(), P100Error> {
    limits::acquire(&state.rate_limiter, bucket, account_id, capacity)
        .map_err(|retry| P100Error::Quota(Some(retry)))
}

async fn authorize_inference(
    state: &AppState,
    headers: &HeaderMap,
    extensions: &Extensions,
    account_bucket: &[u8],
    account_limit: u32,
) -> Result<String, P100Error> {
    if let Some(ConnectInfo(peer)) = extensions.get::<ConnectInfo<SocketAddr>>() {
        let ip = crate::real_ip::resolve_peer_real_ip(headers, peer.ip());
        limits::acquire(
            &state.rate_limiter,
            b"p100:inference:ip",
            &ip.to_string(),
            INFERENCE_IP_LIMIT,
        )
        .map_err(|retry| P100Error::Quota(Some(retry)))?;
    }
    let token = bearer_token(headers).ok_or(P100Error::Unauthorized)?;
    if !is_p100_token(token) {
        return Err(P100Error::Unauthorized);
    }
    let user = state
        .inv
        .find_user_by_p100_token(token)
        .await
        .map_err(|_| P100Error::Unavailable)?
        .ok_or(P100Error::Unauthorized)?;
    if user.disabled {
        return Err(P100Error::Disabled);
    }
    if !state
        .inv
        .p100_subscription_active(&user.id)
        .await
        .map_err(|_| P100Error::Unavailable)?
    {
        return Err(P100Error::Expired);
    }
    limits::acquire(&state.rate_limiter, account_bucket, token, account_limit)
        .map_err(|retry| P100Error::Quota(Some(retry)))?;
    Ok(user.id.0)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let values = headers.get_all(header::AUTHORIZATION);
    let mut values = values.iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

async fn read_meta<T: serde::de::DeserializeOwned>(
    request: Request,
    state: &AppState,
) -> Result<T, P100Error> {
    read_report::<T>(request, state)
        .await
        .map_err(|error| map_read_error(&error))
}

async fn guard_telegram_upload(request: Request, next: axum::middleware::Next) -> Response {
    if request.uri().path() == TELEGRAM_WEBHOOK_PATH
        && !request.headers().contains_key(TELEGRAM_SECRET_HEADER)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let request = request.map(|body| {
        Body::from_stream(TimedTelegramUpload {
            body: body.into_data_stream(),
            deadline: Some(Box::pin(tokio::time::sleep(CHAT_BODY_READ_TIMEOUT))),
        })
    });
    next.run(request).await
}

struct TimedTelegramUpload {
    body: BodyDataStream,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Stream for TimedTelegramUpload {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let Some(deadline) = &mut self.deadline else {
            return Poll::Ready(None);
        };
        if deadline.as_mut().poll(cx).is_ready() {
            self.deadline = None;
            let error = std::io::Error::new(std::io::ErrorKind::TimedOut, "request body timed out");
            return Poll::Ready(Some(Err(axum::Error::new(error))));
        }
        Pin::new(&mut self.body).poll_next(cx)
    }
}

fn map_read_error(error: &ApiError) -> P100Error {
    match error {
        ApiError::TooLarge => P100Error::TooLarge,
        ApiError::Quota(retry) => P100Error::Quota(*retry),
        _ => P100Error::Invalid,
    }
}

fn map_auth_error(error: &ApiError) -> P100Error {
    match error {
        ApiError::Unauthorized => P100Error::Unauthorized,
        ApiError::Disabled => P100Error::Disabled,
        ApiError::Quota(retry) => P100Error::Quota(*retry),
        _ => P100Error::Unavailable,
    }
}

fn json_response(body: Value) -> Response {
    let mut response = Json(body).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

struct GuardedStream {
    inner: ReceiverStream<Result<Bytes, std::io::Error>>,
    timed_out: Arc<AtomicBool>,
}

impl Stream for GuardedStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(None) if self.timed_out.swap(false, Ordering::AcqRel) => {
                Poll::Ready(Some(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "P100 stream timed out",
                ))))
            }
            other => other,
        }
    }
}

fn stream_response(upstream: reqwest::Response, admission: Admission, idle: Duration) -> Response {
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let timed_out = Arc::new(AtomicBool::new(false));
    let task_timed_out = Arc::clone(&timed_out);
    tokio::spawn(async move {
        let _admission = admission;
        let mut upstream = upstream;
        loop {
            let (frame, terminal) = tokio::select! {
                _ = sender.closed() => break,
                result = tokio::time::timeout(idle, upstream.chunk()) => match result {
                    Err(_) => (Ok(Bytes::from_static(STREAM_TIMEOUT_EVENT)), true),
                    Ok(Ok(Some(chunk))) => (Ok(chunk), false),
                    Ok(Ok(None)) => break,
                    Ok(Err(_)) => (Err(std::io::Error::other("P100 upstream stream interrupted")), true),
                },
            };
            match tokio::time::timeout(idle, sender.send(frame)).await {
                Ok(Ok(())) => {
                    if terminal {
                        break;
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    task_timed_out.store(true, Ordering::Release);
                    break;
                }
            }
        }
    });
    let body = Body::from_stream(GuardedStream {
        inner: ReceiverStream::new(receiver),
        timed_out,
    });
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

fn openai_error(error: &P100Error) -> Response {
    let (status, message, code, retry) = match error {
        P100Error::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "unauthorized",
            None,
        ),
        P100Error::Disabled => (
            StatusCode::FORBIDDEN,
            "Subscription disabled",
            "subscription_disabled",
            None,
        ),
        P100Error::Lapsed => (
            StatusCode::FORBIDDEN,
            "Subscription lapsed",
            "subscription_lapsed",
            None,
        ),
        P100Error::Expired => (
            StatusCode::FORBIDDEN,
            "Subscription expired",
            "subscription_expired",
            None,
        ),
        P100Error::Busy(retry) => (
            StatusCode::CONFLICT,
            "P100 is busy",
            "p100_busy",
            Some(*retry),
        ),
        P100Error::ModelNotLoaded => (
            StatusCode::CONFLICT,
            "Requested model is not currently loaded",
            "model_not_loaded",
            None,
        ),
        P100Error::Offline => (
            StatusCode::SERVICE_UNAVAILABLE,
            "P100 is offline",
            "p100_offline",
            None,
        ),
        P100Error::Unknown => (
            StatusCode::SERVICE_UNAVAILABLE,
            "P100 capacity is unknown",
            "p100_unknown",
            None,
        ),
        P100Error::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "P100 is unavailable",
            "unavailable",
            None,
        ),
        P100Error::Invalid => (
            StatusCode::BAD_REQUEST,
            "Invalid request",
            "invalid_request",
            None,
        ),
        P100Error::ModelNotAvailable => (
            StatusCode::BAD_REQUEST,
            "Model is not available",
            "model_not_available",
            None,
        ),
        P100Error::TooLarge => (
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request is too large",
            "request_too_large",
            None,
        ),
        P100Error::BodyTimeout => (
            StatusCode::REQUEST_TIMEOUT,
            "Request body timed out",
            "request_timeout",
            None,
        ),
        P100Error::Timeout => (
            StatusCode::GATEWAY_TIMEOUT,
            "P100 upstream timed out",
            "upstream_timeout",
            None,
        ),
        P100Error::Quota(retry) => (
            StatusCode::TOO_MANY_REQUESTS,
            "Quota exceeded",
            "quota_exceeded",
            *retry,
        ),
        P100Error::Upstream => (
            StatusCode::BAD_GATEWAY,
            "P100 upstream failed",
            "upstream_error",
            None,
        ),
    };
    let mut response = (
        status,
        Json(json!({
            "error": {
                "message": message,
                "type": code,
                "param": null,
                "code": code,
            }
        })),
    )
        .into_response();
    if let Some(retry) = retry {
        insert_retry_after(&mut response, retry);
    }
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn insert_retry_after(response: &mut Response, seconds: u64) {
    let seconds = seconds.clamp(1, 86_400);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
}
