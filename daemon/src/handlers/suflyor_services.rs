use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use vpnctl_core::UserId;
use vpnctl_inventory::sqlite::ScopedSubscriptionState;
use zeroize::Zeroizing;

use super::client_nodes::{Identity, limits};
use super::nina_assistant::{AuthorizedAccount, read_report};
use super::p100::{P100Error, authorize_meta, bearer_token, map_read_error};
use crate::app::AppState;

mod upstream;
use upstream::{Input, Upstream};

const VERSION: u8 = 1;
const SETTINGS: &str = "VPNCTLD_SUFLYOR_SERVICES_JSON";
const TOKEN_PREFIX: &str = "suflyor_v1_";
const TOKEN_SUFFIX_BYTES: usize = 43;
const TTL: Duration = Duration::from_secs(90);
const MAX_CONFIG: usize = 64 * 1024;
const MAX_SCOPES: usize = 1024;
const META_LIMIT: usize = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(27);
const GROSS_ACCOUNT_LIMIT: u32 = 96;
const JSON: &str = "application/json";
const WAV: &str = "audio/wav";

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Answers,
    Stt,
    Tts,
}

impl Operation {
    fn account_limit(self) -> u32 {
        match self {
            Self::Answers | Self::Tts => 12,
            Self::Stt => 60,
        }
    }

    fn connect_bucket(self) -> &'static [u8] {
        match self {
            Self::Answers => b"suflyor:services:connect:answers:user",
            Self::Stt => b"suflyor:services:connect:stt:user",
            Self::Tts => b"suflyor:services:connect:tts:user",
        }
    }

    fn data_bucket(self) -> &'static [u8] {
        match self {
            Self::Answers => b"suflyor:services:data:answers:user",
            Self::Stt => b"suflyor:services:data:stt:user",
            Self::Tts => b"suflyor:services:data:tts:user",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Setting {
    operation: Operation,
    id: String,
    name: String,
    processor: Option<String>,
    endpoint: String,
    model: String,
    key_file: std::path::PathBuf,
    voice: Option<String>,
    #[serde(default)]
    active_boosty: bool,
    #[serde(default)]
    accounts: Vec<String>,
}

struct Alias {
    operation: Operation,
    id: String,
    name: String,
    processor: Option<String>,
    active_boosty: bool,
    accounts: HashSet<String>,
    upstream: Upstream,
}

impl Alias {
    fn allows(&self, account: &str, active_boosty: bool) -> bool {
        if self.active_boosty {
            active_boosty
        } else {
            self.accounts.contains(account)
        }
    }

    fn visible_to(&self, account: &AuthorizedAccount, active_boosty: bool) -> bool {
        self.allows(&account.id, active_boosty)
            && [&self.id, &self.name]
                .into_iter()
                .chain(self.processor.iter())
                .all(|value| public_for_account(value, account))
    }
}

fn public_for_account(value: &str, account: &AuthorizedAccount) -> bool {
    !value.contains(account.presented.as_str())
        && account
            .alternate
            .as_ref()
            .is_none_or(|secret| secret.is_empty() || !value.contains(secret.as_str()))
}

#[derive(Clone)]
struct Scope {
    account: String,
    alias: String,
    operation: Operation,
    identity: Identity,
    fingerprint: [u8; 32],
    deadline: Instant,
    expires_at: u64,
}

pub(crate) struct Services {
    aliases: Vec<Alias>,
    scopes: Mutex<HashMap<[u8; 32], Scope>>,
    in_flight: Semaphore,
}

impl Default for Services {
    fn default() -> Self {
        Self {
            aliases: Vec::new(),
            scopes: Mutex::default(),
            in_flight: Semaphore::new(4),
        }
    }
}

impl std::fmt::Debug for Services {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Services").finish_non_exhaustive()
    }
}

impl Services {
    pub(crate) fn from_env() -> Self {
        match std::env::var(SETTINGS) {
            Err(std::env::VarError::NotPresent) => return Self::default(),
            Ok(raw) if raw.trim().is_empty() => return Self::default(),
            Ok(raw) => {
                if let Some(services) = Self::parse(&raw) {
                    return services;
                }
            }
            Err(_) => {}
        }
        tracing::warn!(
            setting = SETTINGS,
            "Suflyor scoped services are disabled: invalid settings"
        );
        Self::default()
    }

    fn parse(raw: &str) -> Option<Self> {
        if raw.len() > MAX_CONFIG {
            return None;
        }
        let settings: Vec<Setting> = serde_json::from_str(raw).ok()?;
        let mut services = Self::default();
        let mut counts = HashMap::new();
        for item in settings {
            let count = counts.entry(item.operation).or_insert(0);
            *count += 1;
            if *count
                > if item.operation == Operation::Answers {
                    7
                } else {
                    8
                }
                || !valid_id(&item.id)
                || item.id.eq_ignore_ascii_case("p100")
                || !valid_name(&item.name)
                || services.find(item.operation, &item.id).is_some()
                || if item.active_boosty {
                    item.operation != Operation::Answers || !item.accounts.is_empty()
                } else {
                    item.accounts.is_empty()
                }
                || item.accounts.len() > 256
                || !item
                    .accounts
                    .iter()
                    .all(|id| vpnctl_core::valid_user_id(id))
                || match (item.operation, &item.processor) {
                    (Operation::Answers, None) => false,
                    (Operation::Stt | Operation::Tts, Some(value)) => !valid_name(value),
                    _ => true,
                }
            {
                return None;
            }
            let provider = Upstream::from_setting(&item)?;
            services.aliases.push(Alias {
                operation: item.operation,
                id: item.id,
                name: item.name,
                processor: item.processor,
                active_boosty: item.active_boosty,
                accounts: item.accounts.into_iter().collect(),
                upstream: provider,
            });
        }
        if services.aliases.iter().any(|alias| {
            [&alias.id, &alias.name]
                .into_iter()
                .chain(alias.processor.iter())
                .any(|value| services.contains_provider_key(value.as_bytes()))
        }) {
            return None;
        }
        Some(services)
    }

    fn find(&self, operation: Operation, id: &str) -> Option<&Alias> {
        self.aliases
            .iter()
            .find(|alias| alias.operation == operation && alias.id == id)
    }

    fn contains_provider_key(&self, bytes: &[u8]) -> bool {
        self.aliases
            .iter()
            .any(|alias| alias.upstream.contains_key(bytes))
    }

    pub(super) fn is_configured(&self) -> bool {
        !self.aliases.is_empty()
    }

    pub(super) async fn catalogue(
        &self,
        state: &AppState,
        account: &AuthorizedAccount,
        p100: bool,
    ) -> Value {
        let active_boosty = self.aliases.iter().any(|alias| alias.active_boosty)
            && boosty_bundle(state, &account.id).await;
        let mut answers = Vec::new();
        let mut stt = Vec::new();
        let mut tts = Vec::new();
        if p100 && public_for_account("p100", account) && public_for_account("P100", account) {
            answers.push(json!({"id": "p100", "name": "P100"}));
        }
        for alias in self
            .aliases
            .iter()
            .filter(|alias| alias.visible_to(account, active_boosty))
        {
            match (alias.operation, &alias.processor) {
                (Operation::Answers, None) => {
                    answers.push(json!({"id": alias.id, "name": alias.name}));
                }
                (Operation::Stt, Some(processor)) => {
                    stt.push(json!({"id": alias.id, "name": alias.name, "processor": processor}));
                }
                (Operation::Tts, Some(processor)) => {
                    tts.push(json!({"id": alias.id, "name": alias.name, "processor": processor}));
                }
                _ => {}
            }
        }
        json!({"version": VERSION, "answers": answers, "stt": stt, "tts": tts})
    }

    fn issue(&self, account: &AuthorizedAccount, alias: &Alias) -> Result<Json<Value>> {
        let processor = match alias.operation {
            Operation::Answers => None,
            Operation::Stt | Operation::Tts => {
                Some(alias.processor.as_deref().ok_or(P100Error::Unavailable)?)
            }
        };
        let secret =
            Zeroizing::new(vpnctl_crypto::gen_sub_token().map_err(|_| P100Error::Unavailable)?);
        let token = Zeroizing::new(format!("{TOKEN_PREFIX}{}", secret.as_str()));
        if secret.as_str() == account.presented.as_str()
            || token.as_str() == account.presented.as_str()
            || (account.presented.len() >= 8 && token.contains(account.presented.as_str()))
        {
            return Err(P100Error::Unavailable.into());
        }
        let now = Instant::now();
        let deadline = now + TTL;
        let expires_at = unix_now()?.saturating_add(TTL.as_secs());
        let mut scopes = self.scopes.lock().map_err(|_| P100Error::Unavailable)?;
        scopes.retain(|_, item| item.deadline > now);
        let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if scopes.len() >= MAX_SCOPES || scopes.contains_key(&key) {
            return Err(P100Error::Quota(Some(TTL.as_secs())).into());
        }
        scopes.insert(
            key,
            Scope {
                account: account.id.clone(),
                alias: alias.id.clone(),
                operation: alias.operation,
                identity: account.identity,
                fingerprint: fingerprint(
                    token.as_str(),
                    account.presented.as_str(),
                    account.alternate.as_deref().map(String::as_str),
                ),
                deadline,
                expires_at,
            },
        );
        let mut reply = json!({"version": VERSION, "operation": alias.operation,
            "id": alias.id, "expires_at": expires_at, "access_token": token.as_str()});
        if let Some(processor) = processor {
            reply["processor"] = json!(processor);
        }
        Ok(Json(reply))
    }

    fn scope(&self, bearer: &str) -> Result<Scope> {
        let key: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
        let scopes = self.scopes.lock().map_err(|_| P100Error::Unavailable)?;
        let scope = scopes.get(&key).ok_or(P100Error::Unauthorized)?;
        scope.check_time()?;
        Ok(scope.clone())
    }
}

impl Scope {
    fn check_time(&self) -> Result<()> {
        if self.deadline <= Instant::now() || self.expires_at <= unix_now()? {
            return Err(P100Error::Unauthorized.into());
        }
        Ok(())
    }
}

type Result<T> = std::result::Result<T, ServiceError>;

enum ServiceError {
    Gateway(P100Error),
    NotGranted,
}

impl From<P100Error> for ServiceError {
    fn from(value: P100Error) -> Self {
        Self::Gateway(value)
    }
}

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        match self {
            Self::Gateway(error) => error.into_response(),
            Self::NotGranted => {
                (StatusCode::FORBIDDEN, Json(json!({"error": "not_granted"}))).into_response()
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connect {
    version: u8,
    operation: Operation,
    id: String,
}

pub(super) fn routes() -> Router<AppState> {
    let meta = Router::new()
        .route("/api/v1/suflyor/subscription/connect", post(connect))
        .route_layer(RequestBodyLimitLayer::new(META_LIMIT));
    meta.merge(
        Router::new()
            .route("/api/v1/suflyor/subscription/answers", post(answers))
            .route("/api/v1/suflyor/subscription/stt", post(stt))
            .route("/api/v1/suflyor/subscription/tts", post(tts))
            .route_layer(RequestBodyLimitLayer::new(upstream::MAX_STT_BYTES)),
    )
    .route_layer(TimeoutLayer::with_status_code(
        StatusCode::REQUEST_TIMEOUT,
        REQUEST_TIMEOUT,
    ))
}

async fn connect(State(state): State<AppState>, request: Request) -> Result<Json<Value>> {
    let account = authorize_meta(
        &state,
        request.headers(),
        request.extensions(),
        b"suflyor:services:connect:ip",
        b"suflyor:services:connect:user",
        GROSS_ACCOUNT_LIMIT,
    )
    .await?;
    let body: Connect = read_report(request, &state)
        .await
        .map_err(|error| map_read_error(&error))?;
    if body.version != VERSION || !valid_id(&body.id) {
        return Err(P100Error::Invalid.into());
    }
    let alias = state
        .suflyor_services
        .find(body.operation, &body.id)
        .ok_or(ServiceError::NotGranted)?;
    let active_boosty = alias.active_boosty && boosty_bundle(&state, &account.id).await;
    if !alias.visible_to(&account, active_boosty) {
        return Err(ServiceError::NotGranted);
    }
    quota(
        &state,
        alias.operation.connect_bucket(),
        &account.id,
        alias.operation.account_limit(),
    )?;
    state.suflyor_services.issue(&account, alias)
}

async fn answers(State(state): State<AppState>, request: Request) -> Result<Response> {
    serve(state, Operation::Answers, request).await
}

async fn stt(State(state): State<AppState>, request: Request) -> Result<Response> {
    serve(state, Operation::Stt, request).await
}

async fn tts(State(state): State<AppState>, request: Request) -> Result<Response> {
    serve(state, Operation::Tts, request).await
}

async fn serve(state: AppState, operation: Operation, request: Request) -> Result<Response> {
    if let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
        let ip = crate::real_ip::resolve_peer_real_ip(request.headers(), peer.ip());
        quota(&state, b"suflyor:services:data:ip", &ip.to_string(), 120)?;
    }
    let bearer = bearer_token(request.headers())
        .filter(|value| valid_scope_token(value))
        .map(|value| Zeroizing::new(value.to_owned()))
        .ok_or(P100Error::Unauthorized)?;
    let scope = state.suflyor_services.scope(bearer.as_str())?;
    if scope.operation != operation {
        return Err(ServiceError::NotGranted);
    }
    let alias = state
        .suflyor_services
        .find(operation, &scope.alias)
        .ok_or(ServiceError::NotGranted)?;
    quota(
        &state,
        operation.data_bucket(),
        &scope.account,
        operation.account_limit(),
    )?;
    quota(
        &state,
        b"suflyor:services:data:user",
        &scope.account,
        GROSS_ACCOUNT_LIMIT,
    )?;
    let _permit = state
        .suflyor_services
        .in_flight
        .try_acquire()
        .map_err(|_| P100Error::Quota(Some(1)))?;
    let input = read_input(operation, request).await?;
    let credentials = live_credentials(&state, &scope, alias, bearer.as_str()).await?;
    let private = [
        Some(bearer.as_str()),
        credentials.0.as_deref().map(String::as_str),
        credentials.1.as_deref().map(String::as_str),
    ];
    if contains_private(input.bytes(), &private)
        || state.suflyor_services.contains_provider_key(input.bytes())
    {
        return Err(P100Error::Invalid.into());
    }
    let output = alias.upstream.complete(input).await?;
    if contains_private(output.bytes(), &private)
        || state.suflyor_services.contains_provider_key(output.bytes())
    {
        return Err(P100Error::Upstream.into());
    }
    live_credentials(&state, &scope, alias, bearer.as_str()).await?;
    Ok(output.into_response())
}

type Secrets = (Option<Zeroizing<String>>, Option<Zeroizing<String>>);

async fn boosty_bundle(state: &AppState, account: &str) -> bool {
    matches!(
        state
            .inv
            .has_active_boosty_bundle(&UserId(account.to_owned()))
            .await,
        Ok(true)
    )
}

async fn live_credentials(
    state: &AppState,
    scope: &Scope,
    alias: &Alias,
    bearer: &str,
) -> Result<Secrets> {
    let account = UserId(scope.account.clone());
    let entitlement = state
        .inv
        .scoped_subscription_state(&account)
        .await
        .map_err(|_| P100Error::Unavailable)?;
    let (subscription, device) = match entitlement {
        Some(ScopedSubscriptionState::Active {
            subscription,
            device,
        }) => (subscription.map(Zeroizing::new), device.map(Zeroizing::new)),
        Some(ScopedSubscriptionState::Disabled) => return Err(P100Error::Disabled.into()),
        Some(ScopedSubscriptionState::Lapsed) => return Err(P100Error::Lapsed.into()),
        None => return Err(P100Error::Unauthorized.into()),
    };
    let (presented, alternate) = match scope.identity {
        Identity::Subscription => (&subscription, &device),
        Identity::Device => (&device, &subscription),
    };
    let presented = presented.as_deref().ok_or(P100Error::Unauthorized)?;
    let current = fingerprint(bearer, presented, alternate.as_deref().map(String::as_str));
    if !bool::from(current.ct_eq(&scope.fingerprint)) {
        return Err(P100Error::Unauthorized.into());
    }
    let active_boosty = alias.active_boosty && boosty_bundle(state, &scope.account).await;
    if !alias.allows(&scope.account, active_boosty) {
        return Err(ServiceError::NotGranted);
    }
    scope.check_time()?;
    Ok((subscription, device))
}

fn quota(state: &AppState, bucket: &[u8], value: &str, limit: u32) -> Result<()> {
    limits::acquire(&state.rate_limiter, bucket, value, limit)
        .map_err(|retry| P100Error::Quota(Some(retry)).into())
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| P100Error::Unavailable)?
        .as_secs())
}

fn fingerprint(token: &str, presented: &str, alternate: Option<&str>) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(token);
    digest.update(presented.len().to_be_bytes());
    digest.update(presented);
    if let Some(other) = alternate {
        digest.update([1]);
        digest.update(other);
    }
    digest.finalize().into()
}

fn valid_scope_token(value: &str) -> bool {
    value.strip_prefix(TOKEN_PREFIX).is_some_and(|suffix| {
        suffix.len() == TOKEN_SUFFIX_BYTES
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

fn contains_private(bytes: &[u8], secrets: &[Option<&str>]) -> bool {
    secrets
        .iter()
        .flatten()
        .any(|value| value.len() >= 8 && contains_bytes(bytes, value.as_bytes()))
}

fn contains_bytes(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

fn valid_id(value: &str) -> bool {
    value.len() <= 96
        && value.split(['/', ':']).all(|part| {
            part.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
        && public_metadata(value)
}

fn valid_name(value: &str) -> bool {
    value.len() <= 96
        && value.trim() == value
        && value.chars().any(char::is_alphanumeric)
        && value.chars().all(|ch| {
            ch.is_alphanumeric() || matches!(ch, ' ' | '-' | '_' | '.' | '+' | '(' | ')' | '&')
        })
        && public_metadata(value)
}

fn public_metadata(value: &str) -> bool {
    !value.to_ascii_lowercase().contains("bearer ")
        && !value
            .split(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_')))
            .any(|part| {
                let lowered = part.to_ascii_lowercase();
                (part.len() >= 12
                    && [
                        "sk-",
                        "sk_",
                        "gsk_",
                        "hf_",
                        "xai-",
                        "p100_v1_",
                        "suflyor_v1_",
                        "eyj",
                    ]
                    .iter()
                    .any(|prefix| lowered.starts_with(*prefix)))
                    || (part.len() >= 32
                        && (part.bytes().all(|byte| byte.is_ascii_alphanumeric())
                            || (part.bytes().any(|byte| byte.is_ascii_uppercase())
                                && part.bytes().any(|byte| byte.is_ascii_lowercase())
                                && part.bytes().any(|byte| byte.is_ascii_digit()))))
            })
}

fn has_type(headers: &HeaderMap, expected: &str) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let value = values.next().and_then(|value| value.to_str().ok());
    values.next().is_none()
        && value
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum AnswerThinking {
    #[default]
    Default,
    Disabled,
}

const MAX_ANSWER_TOKENS: u32 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerInput {
    version: u8,
    prompt: String,
    #[serde(default)]
    thinking: AnswerThinking,
    #[serde(default)]
    max_tokens: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TtsInput {
    version: u8,
    text: String,
}

async fn read_input(operation: Operation, request: Request) -> Result<Input> {
    let (media, limit) = match operation {
        Operation::Answers => (JSON, upstream::MAX_PROMPT * 6 + 128),
        Operation::Stt => (WAV, upstream::MAX_STT_BYTES),
        Operation::Tts => (JSON, upstream::MAX_TTS_INPUT * 6 + 128),
    };
    if !has_type(request.headers(), media) {
        return Err(P100Error::Invalid.into());
    }
    let body = to_bytes(request.into_body(), limit)
        .await
        .map_err(|_| P100Error::TooLarge)?;
    match operation {
        Operation::Answers => {
            let value: AnswerInput =
                serde_json::from_slice(&body).map_err(|_| P100Error::Invalid)?;
            if value.version == VERSION
                && upstream::valid_text(&value.prompt, upstream::MAX_PROMPT)
                && value
                    .max_tokens
                    .is_none_or(|limit| (1..=MAX_ANSWER_TOKENS).contains(&limit))
            {
                return Ok(Input::Answer(
                    value.prompt,
                    value.thinking,
                    value.max_tokens,
                ));
            }
        }
        Operation::Stt => {
            if upstream::valid_wav(&body, 16_000, 16_000, 60) {
                return Ok(Input::Stt(body.to_vec()));
            }
        }
        Operation::Tts => {
            let value: TtsInput = serde_json::from_slice(&body).map_err(|_| P100Error::Invalid)?;
            if value.version == VERSION
                && upstream::valid_text(&value.text, upstream::MAX_TTS_INPUT)
            {
                return Ok(Input::Tts(value.text));
            }
        }
    }
    Err(P100Error::Invalid.into())
}

#[cfg(test)]
mod tests;
