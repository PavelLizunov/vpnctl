use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderValue, StatusCode, header};
use reqwest::redirect;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use super::{KEY_FILE_ENV, MODEL_ENV, P100Error, URL_ENV};
use serde::Serialize;

pub(super) const DEFAULT_MAX_OUTPUT_TOKENS: u64 = 2048;
pub(super) const MAX_OUTPUT_TOKENS: u64 = 4096;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_BODY_LIMIT: usize = 256 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HEADERS_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_NONSTREAM_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The only model profiles whose chat template is known to accept these
/// reasoning controls. Add another entry only after a live verification on the
/// actual P100 profile; do not guess for arbitrary models.
const VERIFIED_REASONING_MODELS: &[&str] =
    &["Qwen3.8-Flash-Next-UD-IQ2_XS", "qwen3.8-flash-next-iq2_xs"];
const VERIFIED_QWEN4: &str = "Qwen4-35B-A3B-Q8_0-BF16";

#[derive(Clone, Copy, Debug)]
struct Timeouts {
    headers: Duration,
    nonstream: Duration,
    sse_idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            headers: DEFAULT_HEADERS_TIMEOUT,
            nonstream: DEFAULT_NONSTREAM_TIMEOUT,
            sse_idle: DEFAULT_SSE_IDLE_TIMEOUT,
        }
    }
}

/// Fresh upstream capacity translated into the public status values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum CapacityState {
    Available,
    Busy,
    Offline,
    Unknown,
}

#[derive(Clone, Debug)]
pub(super) struct Capacity {
    pub(super) state: CapacityState,
    pub(super) model: String,
}

/// Held for the whole non-streaming read or moved into the SSE forwarding task
/// for streaming responses. Dropping it (including client disconnect) releases
/// the single P100 admission slot.
pub(crate) struct Admission {
    _permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Admission")
    }
}

pub(super) enum ChatOutcome {
    Json {
        body: Value,
    },
    Stream {
        response: reqwest::Response,
        admission: Admission,
    },
}

pub(crate) struct P100 {
    upstream: Option<Upstream>,
    model: Option<String>,
    admission: Arc<Semaphore>,
    timeouts: Timeouts,
}

impl std::fmt::Debug for P100 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P100")
            .field("configured", &self.is_configured())
            .field("model", &self.model)
            .field("available_permits", &self.admission.available_permits())
            .finish()
    }
}

impl P100 {
    pub(crate) fn from_env() -> Arc<Self> {
        let url = env_nonempty(URL_ENV);
        let model = env_nonempty(MODEL_ENV);
        let key_path = env_nonempty(KEY_FILE_ENV);
        if url.is_none() && model.is_none() && key_path.is_none() {
            return Self::disabled();
        }
        let Some(url) = url else {
            tracing::warn!("P100 is disabled: {} is missing", URL_ENV);
            return Arc::new(Self {
                upstream: None,
                model,
                admission: Arc::new(Semaphore::new(1)),
                timeouts: Timeouts::default(),
            });
        };
        let Some(model) = model else {
            tracing::warn!("P100 is disabled: {} is missing", MODEL_ENV);
            return Self::disabled();
        };
        let key = match key_path {
            Some(path) => match std::fs::read_to_string(&path) {
                Ok(key) => Some(Zeroizing::new(key)),
                Err(_) => {
                    tracing::warn!("P100 is disabled: {} is unreadable", KEY_FILE_ENV);
                    return Arc::new(Self {
                        upstream: None,
                        model: Some(model),
                        admission: Arc::new(Semaphore::new(1)),
                        timeouts: Timeouts::default(),
                    });
                }
            },
            None => None,
        };
        match Upstream::new(&url, &model, key.as_ref().map(|key| key.as_str().trim())) {
            Ok(upstream) => Arc::new(Self {
                upstream: Some(upstream),
                model: Some(model),
                admission: Arc::new(Semaphore::new(1)),
                timeouts: Timeouts::default(),
            }),
            Err(_) => {
                tracing::warn!("P100 is disabled: upstream settings are invalid");
                Arc::new(Self {
                    upstream: None,
                    model: Some(model),
                    admission: Arc::new(Semaphore::new(1)),
                    timeouts: Timeouts::default(),
                })
            }
        }
    }

    pub(crate) fn disabled() -> Arc<Self> {
        Arc::new(Self {
            upstream: None,
            model: None,
            admission: Arc::new(Semaphore::new(1)),
            timeouts: Timeouts::default(),
        })
    }

    pub(super) fn is_configured(&self) -> bool {
        self.upstream.is_some()
    }

    pub(super) fn model(&self) -> String {
        self.model.clone().unwrap_or_default()
    }

    pub(super) fn sse_idle_timeout(&self) -> Duration {
        self.timeouts.sse_idle
    }

    /// Combine the live upstream slot signal with the local admission slot.
    pub(super) async fn capacity(&self) -> Capacity {
        let mut capacity = self.probe().await;
        if capacity.state == CapacityState::Available && self.admission.available_permits() == 0 {
            capacity.state = CapacityState::Busy;
        }
        capacity
    }

    /// Atomically reserve the single local slot, then confirm the upstream slot
    /// is freshly idle. The permit is released on error and returned on success.
    async fn admit(&self) -> Result<Admission, P100Error> {
        if self.upstream.is_none() {
            return Err(P100Error::Offline);
        }
        let permit = Arc::clone(&self.admission)
            .try_acquire_owned()
            .map_err(|_| P100Error::Busy)?;
        let capacity = self.probe().await;
        match capacity.state {
            CapacityState::Available => Ok(Admission { _permit: permit }),
            CapacityState::Busy => Err(P100Error::Busy),
            CapacityState::Offline => Err(P100Error::Offline),
            CapacityState::Unknown => Err(P100Error::Unknown),
        }
    }

    pub(super) async fn chat(&self, body: Value) -> Result<ChatOutcome, P100Error> {
        let prepared = prepare_chat(body, &self.model())?;
        let admission = self.admit().await?;
        let upstream = self.upstream.as_ref().ok_or(P100Error::Offline)?;
        let payload = serde_json::to_vec(&prepared.body).map_err(|_| P100Error::Invalid)?;
        let response = upstream.post("v1/chat/completions")?.body(payload);
        let response = tokio::time::timeout(self.timeouts.headers, response.send())
            .await
            .map_err(|_| P100Error::Timeout)?
            .map_err(|_| P100Error::Offline)?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(upstream_error(status, &response));
        }
        if prepared.stream {
            let content_type = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            if !content_type.starts_with("text/event-stream") {
                return Err(P100Error::Upstream);
            }
            Ok(ChatOutcome::Stream {
                response,
                admission,
            })
        } else {
            let bytes = tokio::time::timeout(
                self.timeouts.nonstream,
                read_at_most(response, MAX_RESPONSE_BYTES),
            )
            .await
            .map_err(|_| P100Error::Timeout)??;
            let mut value: Value =
                serde_json::from_slice(&bytes).map_err(|_| P100Error::Upstream)?;
            match &mut value {
                Value::Object(map) => {
                    map.insert("model".to_owned(), Value::String(self.model()));
                }
                _ => return Err(P100Error::Upstream),
            }
            drop(admission);
            Ok(ChatOutcome::Json { body: value })
        }
    }

    async fn probe(&self) -> Capacity {
        let expected = self.model();
        let Some(upstream) = &self.upstream else {
            return Capacity {
                state: CapacityState::Offline,
                model: expected,
            };
        };
        let (health, slots) = tokio::join!(upstream.health(), upstream.slots());
        let health = match health {
            Ok(health) => health,
            Err(FetchError::Invalid) => {
                return Capacity {
                    state: CapacityState::Unknown,
                    model: expected,
                };
            }
            Err(FetchError::Transport | FetchError::Status) => {
                return Capacity {
                    state: CapacityState::Offline,
                    model: expected,
                };
            }
        };
        let observed = health
            .model
            .as_deref()
            .map(str::trim)
            .filter(|model| is_valid_model(model))
            .map(str::to_owned);
        match health.status.as_deref() {
            Some("ok") => {}
            Some(_) => {
                return Capacity {
                    state: CapacityState::Offline,
                    model: observed.unwrap_or(expected),
                };
            }
            None => {
                return Capacity {
                    state: CapacityState::Unknown,
                    model: observed.unwrap_or(expected),
                };
            }
        }
        if health.loaded == Some(false) {
            return Capacity {
                state: CapacityState::Offline,
                model: observed.unwrap_or(expected),
            };
        }
        let model = match observed {
            Some(model) => model,
            None => match upstream.models().await {
                Ok(Some(model)) => model,
                Ok(None) | Err(_) => {
                    return Capacity {
                        state: CapacityState::Unknown,
                        model: expected,
                    };
                }
            },
        };
        if model != upstream.model {
            return Capacity {
                state: CapacityState::Offline,
                model,
            };
        }
        let slots = match slots {
            Ok(slots) if !slots.is_empty() => slots,
            Ok(_) | Err(_) => {
                return Capacity {
                    state: CapacityState::Unknown,
                    model,
                };
            }
        };
        let mut processing = false;
        for slot in slots {
            match slot.is_processing {
                Some(true) => processing = true,
                Some(false) => {}
                None => {
                    return Capacity {
                        state: CapacityState::Unknown,
                        model,
                    };
                }
            }
        }
        Capacity {
            state: if processing {
                CapacityState::Busy
            } else {
                CapacityState::Available
            },
            model,
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn is_valid_model(model: &str) -> bool {
    !model.is_empty() && model.len() <= 128 && model.bytes().all(|byte| byte.is_ascii_graphic())
}

struct Upstream {
    base: Url,
    client: Client,
    model: String,
    authorization: Option<HeaderValue>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("model", &self.model)
            .field("authorized", &self.authorization.is_some())
            .finish_non_exhaustive()
    }
}

impl Upstream {
    fn new(raw: &str, model: &str, key: Option<&str>) -> anyhow::Result<Self> {
        let mut base = Url::parse(raw)?;
        anyhow::ensure!(
            matches!(base.scheme(), "http" | "https")
                && base.host().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none()
                && matches!(base.path(), "" | "/"),
            "invalid P100 upstream URL"
        );
        if base.path().is_empty() {
            base.set_path("/");
        }
        anyhow::ensure!(is_valid_model(model), "invalid P100 model");
        let authorization = match key {
            Some(key) => {
                anyhow::ensure!(
                    !key.is_empty()
                        && key.len() <= 512
                        && key.bytes().all(|byte| byte.is_ascii_graphic()),
                    "invalid P100 upstream key"
                );
                let mut value = HeaderValue::from_str(&format!("Bearer {key}"))?;
                value.set_sensitive(true);
                Some(value)
            }
            None => None,
        };
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .build()?;
        Ok(Self {
            base,
            client,
            model: model.to_owned(),
            authorization,
        })
    }

    fn probe_request(&self, path: &str) -> Result<reqwest::RequestBuilder, FetchError> {
        let url = self.base.join(path).map_err(|_| FetchError::Invalid)?;
        let mut request = self
            .client
            .get(url)
            .header(header::ACCEPT, HeaderValue::from_static("application/json"))
            .timeout(PROBE_TIMEOUT);
        if let Some(authorization) = &self.authorization {
            request = request.header(header::AUTHORIZATION, authorization.clone());
        }
        Ok(request)
    }

    fn post(&self, path: &str) -> Result<reqwest::RequestBuilder, P100Error> {
        let url = self.base.join(path).map_err(|_| P100Error::Upstream)?;
        let mut request = self
            .client
            .post(url)
            .header(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )
            .header(
                header::ACCEPT,
                HeaderValue::from_static("application/json, text/event-stream"),
            );
        if let Some(authorization) = &self.authorization {
            request = request.header(header::AUTHORIZATION, authorization.clone());
        }
        Ok(request)
    }

    async fn health(&self) -> Result<HealthPayload, FetchError> {
        self.fetch_json("health").await
    }

    async fn slots(&self) -> Result<Vec<Slot>, FetchError> {
        self.fetch_json("slots").await
    }

    async fn models(&self) -> Result<Option<String>, FetchError> {
        let payload: ModelsPayload = self.fetch_json("v1/models").await?;
        let mut fallback = None;
        for entry in payload.data {
            let model = entry.id.trim();
            if !is_valid_model(model) {
                continue;
            }
            if model == self.model.as_str() {
                return Ok(Some(model.to_owned()));
            }
            if fallback.is_none() {
                fallback = Some(model.to_owned());
            }
        }
        Ok(fallback)
    }

    async fn fetch_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, FetchError> {
        let response = self
            .probe_request(path)?
            .send()
            .await
            .map_err(|_| FetchError::Transport)?;
        if response.status() != StatusCode::OK {
            return Err(FetchError::Status);
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| FetchError::Transport)? {
            if chunk.len() > PROBE_BODY_LIMIT.saturating_sub(bytes.len()) {
                return Err(FetchError::Invalid);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| FetchError::Invalid)
    }
}

#[derive(Clone, Copy, Debug)]
enum FetchError {
    Transport,
    Status,
    Invalid,
}

#[derive(Deserialize)]
struct HealthPayload {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    loaded: Option<bool>,
}

#[derive(Deserialize)]
struct Slot {
    #[serde(default)]
    is_processing: Option<bool>,
}

#[derive(Deserialize)]
struct ModelsPayload {
    #[serde(default)]
    data: Vec<ModelEntry>,
}

#[derive(Deserialize)]
struct ModelEntry {
    id: String,
}

pub(super) struct PreparedChat {
    pub(super) body: Value,
    pub(super) stream: bool,
}

const ALLOWED_FIELDS: &[&str] = &[
    "audio",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "metadata",
    "modalities",
    "parallel_tool_calls",
    "prediction",
    "presence_penalty",
    "reasoning_effort",
    "response_format",
    "seed",
    "service_tier",
    "stop",
    "stream_options",
    "temperature",
    "tool_choice",
    "tools",
    "top_logprobs",
    "top_p",
    "verbosity",
    "web_search_options",
];

/// Fields a client must never use to redirect the server-side backend or leak
/// provider credentials. They are rejected rather than silently forwarded.
const FORBIDDEN_FIELDS: &[&str] = &[
    "api_base",
    "api_key",
    "api-key",
    "authorization",
    "backend",
    "base_url",
    "endpoint",
    "headers",
    "host",
    "key",
    "proxy",
    "url",
];

pub(super) fn prepare_chat(body: Value, expected_model: &str) -> Result<PreparedChat, P100Error> {
    if expected_model.is_empty() {
        return Err(P100Error::Offline);
    }
    let Value::Object(mut object) = body else {
        return Err(P100Error::Invalid);
    };
    if FORBIDDEN_FIELDS
        .iter()
        .any(|field| object.contains_key(*field))
    {
        return Err(P100Error::Invalid);
    }
    let messages = object.remove("messages").ok_or(P100Error::Invalid)?;
    if !messages
        .as_array()
        .is_some_and(|messages| !messages.is_empty())
    {
        return Err(P100Error::Invalid);
    }
    if let Some(value) = object.remove("model") {
        let model = value.as_str().ok_or(P100Error::Invalid)?;
        if model != expected_model {
            return Err(P100Error::ModelNotAvailable);
        }
    }
    let stream = match object.remove("stream") {
        None => false,
        Some(Value::Bool(stream)) => stream,
        Some(_) => return Err(P100Error::Invalid),
    };
    let max_tokens = match (
        object.remove("max_tokens"),
        object.remove("max_completion_tokens"),
    ) {
        (None, None) => DEFAULT_MAX_OUTPUT_TOKENS,
        (Some(value), None) | (None, Some(value)) => token_limit(&value)?,
        (Some(left), Some(right)) => token_limit(&left)?.min(token_limit(&right)?),
    };
    let force_n_one = match object.remove("n") {
        None => false,
        Some(value) => {
            value.as_u64().ok_or(P100Error::Invalid)?;
            true
        }
    };

    let mut prepared = Map::new();
    for field in ALLOWED_FIELDS {
        if let Some(value) = object.remove(*field) {
            prepared.insert((*field).to_owned(), value);
        }
    }
    prepared.insert("model".to_owned(), Value::String(expected_model.to_owned()));
    prepared.insert("messages".to_owned(), messages);
    prepared.insert("stream".to_owned(), Value::Bool(stream));
    prepared.insert(
        "max_tokens".to_owned(),
        json!(max_tokens.clamp(1, MAX_OUTPUT_TOKENS)),
    );
    if force_n_one {
        prepared.insert("n".to_owned(), json!(1));
    }
    let requested_qwen4_off = expected_model == VERIFIED_QWEN4
        && object.get("chat_template_kwargs") == Some(&json!({"enable_thinking": false}))
        && object
            .get("reasoning_budget_tokens")
            .and_then(Value::as_u64)
            == Some(0);
    if requested_qwen4_off {
        prepared.remove("reasoning_effort");
    }
    if requested_qwen4_off || requires_reasoning_disabled(expected_model) {
        prepared.insert(
            "chat_template_kwargs".to_owned(),
            json!({"enable_thinking": false}),
        );
        prepared.insert("reasoning_budget_tokens".to_owned(), json!(0));
    }
    Ok(PreparedChat {
        body: Value::Object(prepared),
        stream,
    })
}

fn token_limit(value: &Value) -> Result<u64, P100Error> {
    let limit = value.as_u64().ok_or(P100Error::Invalid)?;
    if limit == 0 {
        return Err(P100Error::Invalid);
    }
    Ok(limit.min(MAX_OUTPUT_TOKENS))
}

fn requires_reasoning_disabled(model: &str) -> bool {
    VERIFIED_REASONING_MODELS.contains(&model)
}

fn upstream_error(status: StatusCode, response: &reqwest::Response) -> P100Error {
    match status {
        StatusCode::TOO_MANY_REQUESTS => P100Error::Quota(Some(upstream_retry_after(response))),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => P100Error::Invalid,
        StatusCode::CONFLICT => P100Error::Busy,
        StatusCode::SERVICE_UNAVAILABLE => P100Error::Offline,
        _ => P100Error::Upstream,
    }
}

fn upstream_retry_after(response: &reqwest::Response) -> u64 {
    response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(60, |seconds| seconds.clamp(1, 86_400))
}

async fn read_at_most(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, P100Error> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| P100Error::Upstream)? {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(P100Error::Upstream);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
impl P100 {
    /// Loopback mock-upstream constructor for `p100_spec_tests`.
    #[allow(dead_code)]
    pub(crate) fn for_tests(base: &str, model: &str) -> Arc<Self> {
        Self::for_tests_with_timeouts(
            base,
            model,
            DEFAULT_HEADERS_TIMEOUT,
            DEFAULT_NONSTREAM_TIMEOUT,
            DEFAULT_SSE_IDLE_TIMEOUT,
        )
    }

    /// Short-timeout constructor for controlled timeout tests.
    #[allow(dead_code)]
    pub(crate) fn for_tests_with_timeouts(
        base: &str,
        model: &str,
        headers: Duration,
        nonstream: Duration,
        sse_idle: Duration,
    ) -> Arc<Self> {
        match Upstream::new(base, model, None) {
            Ok(upstream) => Arc::new(Self {
                upstream: Some(upstream),
                model: Some(model.to_owned()),
                admission: Arc::new(Semaphore::new(1)),
                timeouts: Timeouts {
                    headers,
                    nonstream,
                    sse_idle,
                },
            }),
            Err(_) => Self::disabled(),
        }
    }

    /// Occupy the local admission slot without touching the upstream.
    #[allow(dead_code)]
    pub(crate) async fn hold_admission_for_tests(&self) -> Admission {
        loop {
            if let Ok(permit) = Arc::clone(&self.admission).try_acquire_owned() {
                return Admission { _permit: permit };
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[allow(dead_code)]
    pub(crate) fn admission_available_for_tests(&self) -> usize {
        self.admission.available_permits()
    }
}
