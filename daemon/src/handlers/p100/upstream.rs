use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::http::{HeaderValue, StatusCode, header};
use reqwest::redirect;
use reqwest::{Client, Url};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use super::{ACTIVE_URLS_ENV, KEY_FILE_ENV, MODEL_ENV, P100Error, URL_ENV};
use serde::Serialize;

pub(super) const DEFAULT_MAX_OUTPUT_TOKENS: u64 = 2048;
pub(super) const MAX_OUTPUT_TOKENS: u64 = 4096;
const MAX_STREAMS: usize = 4;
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
    slots: usize,
    idle: usize,
}

impl Capacity {
    fn closed(state: CapacityState, model: String) -> Self {
        Self {
            state,
            model,
            slots: 0,
            idle: 0,
        }
    }

    // A stream already running here can also appear in /slots. Do not charge
    // it twice. Claims concurrent with this probe share its observed openings.
    fn limit(&self, active_before_probe: usize) -> usize {
        self.slots
            .min(MAX_STREAMS)
            .min(active_before_probe + self.idle)
    }
}

/// Held for the whole non-streaming read or moved into the SSE forwarding task
/// for streaming responses. Dropping it (including client disconnect) releases
/// one P100 admission slot.
pub(crate) struct Admission {
    active: Arc<AtomicUsize>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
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
    upstreams: Vec<Upstream>,
    pinned_model: Option<String>,
    active: Arc<AtomicUsize>,
    timeouts: Timeouts,
}

impl std::fmt::Debug for P100 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P100")
            .field("upstream_count", &self.upstreams.len())
            .field("pinned_model", &self.pinned_model)
            .field("active", &self.active.load(Ordering::Relaxed))
            .finish()
    }
}

impl P100 {
    pub(crate) fn from_env() -> Arc<Self> {
        let url = env_nonempty(URL_ENV);
        let active_urls = env_nonempty(ACTIVE_URLS_ENV);
        let pinned_model = env_nonempty(MODEL_ENV);
        let key_path = env_nonempty(KEY_FILE_ENV);
        if url.is_none() && active_urls.is_none() && pinned_model.is_none() && key_path.is_none() {
            return Self::disabled();
        }
        let urls: Vec<&str> = match (
            active_urls.as_deref(),
            url.as_deref(),
            pinned_model.as_deref(),
        ) {
            (Some(urls), None, None) => urls.split_ascii_whitespace().collect(),
            (Some(_), _, _) => {
                tracing::warn!(
                    "P100 is disabled: {} conflicts with the pinned upstream settings",
                    ACTIVE_URLS_ENV
                );
                return Self::new(Vec::new(), pinned_model, Timeouts::default());
            }
            (None, Some(url), Some(model)) if is_valid_model(model) => vec![url],
            (None, None, _) => {
                tracing::warn!("P100 is disabled: {} is missing", URL_ENV);
                return Self::new(Vec::new(), pinned_model, Timeouts::default());
            }
            (None, Some(_), _) => {
                tracing::warn!("P100 is disabled: {} is missing or invalid", MODEL_ENV);
                return Self::new(Vec::new(), pinned_model, Timeouts::default());
            }
        };
        let key = match key_path {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(key) => Some(Zeroizing::new(key)),
                Err(_) => {
                    tracing::warn!("P100 is disabled: {} is unreadable", KEY_FILE_ENV);
                    return Self::new(Vec::new(), pinned_model, Timeouts::default());
                }
            },
            None => None,
        };
        let authorization = key.as_ref().map(|key| key.as_str().trim());
        match urls
            .into_iter()
            .map(|url| Upstream::new(url, authorization))
            .collect::<anyhow::Result<Vec<_>>>()
        {
            Ok(upstreams) => Self::new(upstreams, pinned_model, Timeouts::default()),
            Err(_) => {
                tracing::warn!("P100 is disabled: upstream settings are invalid");
                Self::new(Vec::new(), pinned_model, Timeouts::default())
            }
        }
    }

    fn new(
        mut upstreams: Vec<Upstream>,
        pinned_model: Option<String>,
        timeouts: Timeouts,
    ) -> Arc<Self> {
        let mut urls = HashSet::new();
        upstreams.retain(|upstream| urls.insert(upstream.base.clone()));
        Arc::new(Self {
            upstreams,
            pinned_model,
            active: Arc::new(AtomicUsize::new(0)),
            timeouts,
        })
    }

    pub(crate) fn disabled() -> Arc<Self> {
        Self::new(Vec::new(), None, Timeouts::default())
    }

    pub(super) async fn model(&self) -> Result<String, P100Error> {
        if let Some(model) = &self.pinned_model {
            return Ok(model.clone());
        }
        let (capacity, upstream) = self.probe().await;
        if upstream.is_some() {
            return Ok(capacity.model);
        }
        match capacity.state {
            CapacityState::Offline => Err(P100Error::Offline),
            _ => Err(P100Error::Unknown),
        }
    }

    pub(super) fn sse_idle_timeout(&self) -> Duration {
        self.timeouts.sse_idle
    }

    pub(super) async fn capacity(&self) -> Capacity {
        let before = self.active.load(Ordering::Relaxed);
        let (mut capacity, _) = self.probe().await;
        if capacity.state == CapacityState::Available
            && self.active.load(Ordering::Relaxed) >= capacity.limit(before)
        {
            capacity.state = CapacityState::Busy;
        }
        capacity
    }

    fn reserve(&self, limit: usize) -> Result<Admission, P100Error> {
        // Only this counter is shared. No lock is held over an HTTP exchange.
        let mut used = self.active.load(Ordering::Relaxed);
        while used < limit {
            match self.active.compare_exchange_weak(
                used,
                used + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(Admission {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(current) => used = current,
            }
        }
        Err(P100Error::Busy)
    }

    async fn admit(&self) -> Result<(Admission, &Upstream, String), P100Error> {
        if self.upstreams.is_empty() {
            return Err(P100Error::Offline);
        }
        let before = self.active.load(Ordering::Relaxed);
        if before >= MAX_STREAMS {
            return Err(P100Error::Busy);
        }
        let (capacity, upstream) = self.probe().await;
        match (capacity.state, upstream) {
            (CapacityState::Available, Some(upstream)) => {
                let admission = self.reserve(capacity.limit(before))?;
                Ok((admission, upstream, capacity.model))
            }
            (CapacityState::Busy, _) => Err(P100Error::Busy),
            (CapacityState::Offline, _) => Err(P100Error::Offline),
            _ => Err(P100Error::Unknown),
        }
    }

    pub(super) async fn chat(&self, body: Value) -> Result<ChatOutcome, P100Error> {
        if self.upstreams.is_empty() && self.pinned_model.is_none() {
            return Err(P100Error::Offline);
        }
        let prepared = parse_chat(body, self.pinned_model.as_deref())?;
        let (admission, upstream, model) = self.admit().await?;
        let prepared = prepared.for_model(&model);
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
                    map.insert("model".to_owned(), Value::String(model));
                }
                _ => return Err(P100Error::Upstream),
            }
            drop(admission);
            Ok(ChatOutcome::Json { body: value })
        }
    }

    async fn probe(&self) -> (Capacity, Option<&Upstream>) {
        if let (Some(expected), [upstream]) =
            (self.pinned_model.as_deref(), self.upstreams.as_slice())
        {
            return (upstream.probe(Some(expected)).await, Some(upstream));
        }
        let mut probes = JoinSet::new();
        for (index, upstream) in self.upstreams.iter().cloned().enumerate() {
            probes.spawn(async move { (index, upstream.probe(None).await) });
        }
        let mut active = None;
        while let Some(result) = probes.join_next().await {
            let Ok((index, capacity)) = result else {
                return (
                    Capacity::closed(CapacityState::Unknown, String::new()),
                    None,
                );
            };
            if capacity.state == CapacityState::Offline {
                continue;
            }
            if active.is_some() || capacity.model.is_empty() {
                return (
                    Capacity::closed(CapacityState::Unknown, String::new()),
                    None,
                );
            }
            active = Some((capacity, self.upstreams.get(index)));
        }
        active.unwrap_or_else(|| {
            (
                Capacity::closed(
                    CapacityState::Offline,
                    self.pinned_model.clone().unwrap_or_default(),
                ),
                None,
            )
        })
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

#[derive(Clone)]
struct Upstream {
    base: Url,
    client: Client,
    authorization: Option<HeaderValue>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("authorized", &self.authorization.is_some())
            .finish_non_exhaustive()
    }
}

impl Upstream {
    fn new(raw: &str, key: Option<&str>) -> anyhow::Result<Self> {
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

    async fn probe(&self, expected: Option<&str>) -> Capacity {
        let (health, slots) = tokio::join!(self.health(), self.slots());
        let health = match health {
            Ok(health) => health,
            Err(FetchError::Invalid) => {
                return Capacity::closed(
                    CapacityState::Unknown,
                    expected.unwrap_or_default().to_owned(),
                );
            }
            Err(FetchError::Transport | FetchError::Status) => {
                return Capacity::closed(
                    CapacityState::Offline,
                    expected.unwrap_or_default().to_owned(),
                );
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
                return Capacity::closed(
                    CapacityState::Offline,
                    expected
                        .map(|expected| observed.unwrap_or_else(|| expected.to_owned()))
                        .unwrap_or_default(),
                );
            }
            None => {
                return Capacity::closed(
                    CapacityState::Unknown,
                    expected
                        .map(|expected| observed.unwrap_or_else(|| expected.to_owned()))
                        .unwrap_or_default(),
                );
            }
        }
        if health.loaded == Some(false) {
            return Capacity::closed(
                CapacityState::Offline,
                expected
                    .map(|expected| observed.unwrap_or_else(|| expected.to_owned()))
                    .unwrap_or_default(),
            );
        }
        let model = match observed {
            Some(model) => model,
            None => match self.models(expected).await {
                Ok(Some(model)) => model,
                Ok(None) | Err(_) => {
                    return Capacity::closed(
                        CapacityState::Unknown,
                        expected.unwrap_or_default().to_owned(),
                    );
                }
            },
        };
        if expected.is_some_and(|expected| model != expected) {
            return Capacity::closed(CapacityState::Offline, model);
        }
        let slots = match slots {
            Ok(slots) if !slots.is_empty() => slots,
            Ok(_) | Err(_) => {
                return Capacity::closed(CapacityState::Unknown, model);
            }
        };
        let total = slots.len();
        let mut idle = 0;
        for slot in slots {
            match slot.is_processing {
                Some(true) => {}
                Some(false) => idle += 1,
                None => {
                    return Capacity::closed(CapacityState::Unknown, model);
                }
            }
        }
        Capacity {
            slots: total,
            idle,
            state: if idle == 0 {
                CapacityState::Busy
            } else {
                CapacityState::Available
            },
            model,
        }
    }

    async fn health(&self) -> Result<HealthPayload, FetchError> {
        self.fetch_json("health").await
    }

    async fn slots(&self) -> Result<Vec<Slot>, FetchError> {
        self.fetch_json("slots").await
    }

    async fn models(&self, expected: Option<&str>) -> Result<Option<String>, FetchError> {
        let payload: ModelsPayload = self.fetch_json("v1/models").await?;
        let mut fallback = None;
        for entry in payload.data {
            let model = entry.id.trim();
            if !is_valid_model(model) {
                continue;
            }
            if Some(model) == expected {
                return Ok(Some(model.to_owned()));
            }
            if expected.is_none() && fallback.as_deref().is_some_and(|first| first != model) {
                return Ok(None);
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
    pub(super) body: Map<String, Value>,
    pub(super) stream: bool,
}

impl PreparedChat {
    fn for_model(mut self, model: &str) -> Self {
        self.body
            .insert("model".to_owned(), Value::String(model.to_owned()));
        if requires_reasoning_disabled(model) {
            self.body.insert(
                "chat_template_kwargs".to_owned(),
                json!({"enable_thinking": false}),
            );
            self.body
                .insert("reasoning_budget_tokens".to_owned(), json!(0));
        }
        self
    }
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

#[cfg(test)]
pub(super) fn prepare_chat(body: Value, model: &str) -> Result<PreparedChat, P100Error> {
    Ok(parse_chat(body, Some(model))?.for_model(model))
}

fn parse_chat(body: Value, pinned_model: Option<&str>) -> Result<PreparedChat, P100Error> {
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
        match pinned_model {
            Some(expected) if model != expected => return Err(P100Error::ModelNotAvailable),
            None if !is_valid_model(model) => return Err(P100Error::Invalid),
            _ => {}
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
    prepared.insert("messages".to_owned(), messages);
    prepared.insert("stream".to_owned(), Value::Bool(stream));
    prepared.insert(
        "max_tokens".to_owned(),
        json!(max_tokens.clamp(1, MAX_OUTPUT_TOKENS)),
    );
    if force_n_one {
        prepared.insert("n".to_owned(), json!(1));
    }
    Ok(PreparedChat {
        body: prepared,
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
        match Upstream::new(base, None) {
            Ok(upstream) => Self::new(
                vec![upstream],
                Some(model.to_owned()),
                Timeouts {
                    headers,
                    nonstream,
                    sse_idle,
                },
            ),
            Err(_) => Self::disabled(),
        }
    }

    pub(crate) fn follow_active_for_tests(urls: &[&str]) -> Arc<Self> {
        let upstreams = urls
            .iter()
            .map(|url| Upstream::new(url, None))
            .collect::<anyhow::Result<Vec<_>>>();
        match upstreams {
            Ok(upstreams) => Self::new(upstreams, None, Timeouts::default()),
            Err(_) => Self::disabled(),
        }
    }

    /// Occupy the local admission slot without touching the upstream.
    #[allow(dead_code)]
    pub(crate) async fn hold_admission_for_tests(&self) -> Admission {
        loop {
            if let Ok(admission) = self.reserve(1) {
                return admission;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[allow(dead_code)]
    pub(crate) fn active_streams_for_tests(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
}
