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

use super::{
    ACTIVE_URLS_ENV, KEY_FILE_ENV, MODEL_ALIAS_ENV, MODEL_ENV, P100Error, ROUTER_URL_ENV, URL_ENV,
};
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

enum Mode {
    Disabled {
        fallback_model: Option<String>,
    },
    Pinned {
        upstream: Upstream,
        model: String,
    },
    ActiveWorkers {
        upstreams: Vec<Upstream>,
    },
    Router {
        upstream: Upstream,
        alias: Option<String>,
    },
}

#[derive(Default)]
pub(super) struct EnvConfig {
    pub(super) llama_url: Option<String>,
    pub(super) active_urls: Option<String>,
    pub(super) router_url: Option<String>,
    pub(super) pinned_model: Option<String>,
    pub(super) model_alias: Option<String>,
    pub(super) key_path: Option<String>,
}

pub(crate) struct P100 {
    mode: Mode,
    active: Arc<AtomicUsize>,
    timeouts: Timeouts,
}

impl std::fmt::Debug for P100 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (mode, upstream_count, pinned_model, alias) = match &self.mode {
            Mode::Disabled { fallback_model } => ("disabled", 0, fallback_model.as_deref(), None),
            Mode::Pinned { model, .. } => ("pinned", 1, Some(model.as_str()), None),
            Mode::ActiveWorkers { upstreams } => ("active_workers", upstreams.len(), None, None),
            Mode::Router { alias, .. } => ("router", 1, None, alias.as_deref()),
        };
        f.debug_struct("P100")
            .field("mode", &mode)
            .field("upstream_count", &upstream_count)
            .field("pinned_model", &pinned_model)
            .field("alias", &alias)
            .field("active", &self.active.load(Ordering::Relaxed))
            .finish()
    }
}

impl P100 {
    pub(crate) fn from_env() -> Arc<Self> {
        Self::from_config(EnvConfig {
            llama_url: env_nonempty(URL_ENV),
            active_urls: env_nonempty(ACTIVE_URLS_ENV),
            router_url: env_nonempty(ROUTER_URL_ENV),
            pinned_model: env_nonempty(MODEL_ENV),
            model_alias: env_nonempty(MODEL_ALIAS_ENV),
            key_path: env_nonempty(KEY_FILE_ENV),
        })
    }

    pub(super) fn from_config(cfg: EnvConfig) -> Arc<Self> {
        let EnvConfig {
            llama_url,
            active_urls,
            router_url,
            pinned_model,
            model_alias,
            key_path,
        } = cfg;
        if llama_url.is_none()
            && active_urls.is_none()
            && router_url.is_none()
            && pinned_model.is_none()
            && model_alias.is_none()
            && key_path.is_none()
        {
            return Self::disabled();
        }
        if let Some(router_url) = router_url.as_deref() {
            if active_urls.is_some() || llama_url.is_some() || pinned_model.is_some() {
                tracing::warn!(
                    "P100 is disabled: {} conflicts with other upstream settings",
                    ROUTER_URL_ENV
                );
                return Self::disabled();
            }
            if model_alias
                .as_deref()
                .is_some_and(|alias| !is_valid_model(alias))
            {
                tracing::warn!("P100 is disabled: {} is invalid", MODEL_ALIAS_ENV);
                return Self::disabled();
            }
            let Ok(key) = read_key_file(key_path.as_deref()) else {
                return Self::disabled();
            };
            let authorization = key.as_ref().map(|key| key.as_str().trim());
            return match Upstream::new(router_url, authorization) {
                Ok(upstream) => Self::with_mode(
                    Mode::Router {
                        upstream,
                        alias: model_alias,
                    },
                    Timeouts::default(),
                ),
                Err(_) => {
                    tracing::warn!("P100 is disabled: upstream settings are invalid");
                    Self::disabled()
                }
            };
        }
        if model_alias.is_some() {
            tracing::warn!(
                "P100 is disabled: {} requires {}",
                MODEL_ALIAS_ENV,
                ROUTER_URL_ENV
            );
            return Self::disabled();
        }
        let urls: Vec<&str> = match (
            active_urls.as_deref(),
            llama_url.as_deref(),
            pinned_model.as_deref(),
        ) {
            (Some(urls), None, None) => urls.split_ascii_whitespace().collect(),
            (Some(_), _, _) => {
                tracing::warn!(
                    "P100 is disabled: {} conflicts with the pinned upstream settings",
                    ACTIVE_URLS_ENV
                );
                return Self::disabled_with(pinned_model);
            }
            (None, Some(url), Some(model)) if is_valid_model(model) => vec![url],
            (None, None, _) => {
                tracing::warn!("P100 is disabled: {} is missing", URL_ENV);
                return Self::disabled_with(pinned_model);
            }
            (None, Some(_), _) => {
                tracing::warn!("P100 is disabled: {} is missing or invalid", MODEL_ENV);
                return Self::disabled_with(pinned_model);
            }
        };
        let Ok(key) = read_key_file(key_path.as_deref()) else {
            return Self::disabled_with(pinned_model);
        };
        let authorization = key.as_ref().map(|key| key.as_str().trim());
        match urls
            .into_iter()
            .map(|url| Upstream::new(url, authorization))
            .collect::<anyhow::Result<Vec<_>>>()
        {
            Ok(upstreams) => match (pinned_model, upstreams) {
                (Some(model), upstreams) => match upstreams.into_iter().next() {
                    Some(upstream) => {
                        Self::with_mode(Mode::Pinned { upstream, model }, Timeouts::default())
                    }
                    None => Self::disabled_with(Some(model)),
                },
                (None, upstreams) => Self::active_workers(upstreams, Timeouts::default()),
            },
            Err(_) => {
                tracing::warn!("P100 is disabled: upstream settings are invalid");
                Self::disabled_with(pinned_model)
            }
        }
    }

    fn with_mode(mode: Mode, timeouts: Timeouts) -> Arc<Self> {
        Arc::new(Self {
            mode,
            active: Arc::new(AtomicUsize::new(0)),
            timeouts,
        })
    }

    fn active_workers(mut upstreams: Vec<Upstream>, timeouts: Timeouts) -> Arc<Self> {
        let mut urls = HashSet::new();
        upstreams.retain(|upstream| urls.insert(upstream.base.clone()));
        if upstreams.is_empty() {
            return Self::with_mode(
                Mode::Disabled {
                    fallback_model: None,
                },
                timeouts,
            );
        }
        Self::with_mode(Mode::ActiveWorkers { upstreams }, timeouts)
    }

    fn disabled_with(fallback_model: Option<String>) -> Arc<Self> {
        Self::with_mode(Mode::Disabled { fallback_model }, Timeouts::default())
    }

    pub(crate) fn disabled() -> Arc<Self> {
        Self::disabled_with(None)
    }

    fn pinned_model(&self) -> Option<&str> {
        match &self.mode {
            Mode::Pinned { model, .. } => Some(model.as_str()),
            Mode::Disabled { fallback_model } => fallback_model.as_deref(),
            Mode::ActiveWorkers { .. } | Mode::Router { .. } => None,
        }
    }

    fn is_configured(&self) -> bool {
        !matches!(self.mode, Mode::Disabled { .. })
    }

    pub(super) async fn models(&self) -> Result<Vec<String>, P100Error> {
        match &self.mode {
            Mode::Pinned { model, .. } => Ok(vec![model.clone()]),
            Mode::Disabled { fallback_model } => match fallback_model {
                Some(model) => Ok(vec![model.clone()]),
                None => Err(P100Error::Offline),
            },
            Mode::ActiveWorkers { .. } => {
                let (capacity, upstream) = self.probe().await;
                if upstream.is_some() {
                    return Ok(vec![capacity.model]);
                }
                match capacity.state {
                    CapacityState::Offline => Err(P100Error::Offline),
                    _ => Err(P100Error::Unknown),
                }
            }
            Mode::Router { alias, .. } => {
                let (capacity, upstream) = self.probe().await;
                if upstream.is_some() {
                    let model = capacity.model;
                    let mut list = Vec::with_capacity(2);
                    if let Some(alias) = alias
                        && model != *alias
                    {
                        list.push(model);
                        list.push(alias.clone());
                    } else {
                        list.push(model);
                    }
                    return Ok(list);
                }
                match capacity.state {
                    CapacityState::Offline => Err(P100Error::Offline),
                    _ => Err(P100Error::Unknown),
                }
            }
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
        if !self.is_configured() {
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
        if !self.is_configured() && self.pinned_model().is_none() {
            return Err(P100Error::Offline);
        }
        let prepared = parse_chat(body, self.pinned_model())?;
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
        match &self.mode {
            Mode::Disabled { fallback_model } => (
                Capacity::closed(
                    CapacityState::Offline,
                    fallback_model.clone().unwrap_or_default(),
                ),
                None,
            ),
            Mode::Pinned { upstream, model } => {
                (upstream.probe(Some(model.as_str())).await, Some(upstream))
            }
            Mode::ActiveWorkers { upstreams } => {
                let mut probes = JoinSet::new();
                for (index, upstream) in upstreams.iter().cloned().enumerate() {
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
                    active = Some((capacity, upstreams.get(index)));
                }
                active.unwrap_or_else(|| {
                    (
                        Capacity::closed(CapacityState::Offline, String::new()),
                        None,
                    )
                })
            }
            Mode::Router { upstream, alias } => {
                let (capacity, identified) = upstream.probe_router(alias.as_deref()).await;
                (capacity, identified.then_some(upstream))
            }
        }
    }
}

fn read_key_file(key_path: Option<&str>) -> Result<Option<Zeroizing<String>>, ()> {
    match key_path {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(key) => Ok(Some(Zeroizing::new(key))),
            Err(_) => {
                tracing::warn!("P100 is disabled: {} is unreadable", KEY_FILE_ENV);
                Err(())
            }
        },
        None => Ok(None),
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

/// Router model IDs are embedded into `/upstream/<model>/{health,slots}`.
/// Reject path traversal, query/fragment injection, percent-encoding tricks,
/// and empty segments before constructing upstream URLs.
pub(super) fn is_safe_router_model(model: &str) -> bool {
    if !is_valid_model(model)
        || model
            .bytes()
            .any(|byte| matches!(byte, b'?' | b'#' | b'%' | b'\\'))
    {
        return false;
    }
    model
        .split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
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

    fn probe_request_url(&self, url: Url) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .get(url)
            .header(header::ACCEPT, HeaderValue::from_static("application/json"))
            .timeout(PROBE_TIMEOUT);
        if let Some(authorization) = &self.authorization {
            request = request.header(header::AUTHORIZATION, authorization.clone());
        }
        request
    }

    fn upstream_url(&self, model: &str, leaf: &str) -> Result<Url, FetchError> {
        if !is_safe_router_model(model) {
            return Err(FetchError::Invalid);
        }
        let mut url = self.base.clone();
        {
            let mut segments = url.path_segments_mut().map_err(|_| FetchError::Invalid)?;
            segments.pop_if_empty();
            segments.push("upstream");
            for part in model.split('/') {
                segments.push(part);
            }
            segments.push(leaf);
        }
        Ok(url)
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
        evaluate_slots(slots, model)
    }

    /// Probe a `llama-swap` router without ever starting or swapping a model.
    /// Returns the observed capacity plus whether an active healthy model was
    /// uniquely identified (allowing `/v1/models` to report it even when slot
    /// state is temporarily unknown).
    async fn probe_router(&self, alias: Option<&str>) -> (Capacity, bool) {
        let (running, models) = match alias {
            Some(_) => {
                let (running, models) = tokio::join!(
                    self.fetch_json::<RunningPayload>("running"),
                    self.fetch_json::<RouterModelsPayload>("v1/models"),
                );
                (running, Some(models))
            }
            None => (self.fetch_json::<RunningPayload>("running").await, None),
        };
        let running = match running {
            Ok(running) => running,
            Err(FetchError::Invalid) => {
                return (
                    Capacity::closed(CapacityState::Unknown, String::new()),
                    false,
                );
            }
            Err(FetchError::Transport | FetchError::Status) => {
                return (
                    Capacity::closed(CapacityState::Offline, String::new()),
                    false,
                );
            }
        };
        let target = match select_router_model(
            &running,
            models
                .as_ref()
                .map(|result| result.as_ref().map_err(|err| *err)),
            alias,
        ) {
            RouterSelection::Selected(target) => target,
            RouterSelection::Offline => {
                return (
                    Capacity::closed(CapacityState::Offline, String::new()),
                    false,
                );
            }
            RouterSelection::Unknown => {
                return (
                    Capacity::closed(CapacityState::Unknown, String::new()),
                    false,
                );
            }
        };
        let (Ok(health_url), Ok(slots_url)) = (
            self.upstream_url(&target, "health"),
            self.upstream_url(&target, "slots"),
        ) else {
            return (
                Capacity::closed(CapacityState::Unknown, String::new()),
                false,
            );
        };
        let (health, slots) = tokio::join!(
            self.fetch_json_url::<HealthPayload>(health_url),
            self.fetch_json_url::<Vec<Slot>>(slots_url),
        );
        let health = match health {
            Ok(health) => health,
            Err(FetchError::Invalid) => {
                return (
                    Capacity::closed(CapacityState::Unknown, String::new()),
                    false,
                );
            }
            Err(FetchError::Transport | FetchError::Status) => {
                return (
                    Capacity::closed(CapacityState::Offline, String::new()),
                    false,
                );
            }
        };
        match health.status.as_deref() {
            Some("ok") => {}
            Some(_) => {
                return (
                    Capacity::closed(CapacityState::Offline, String::new()),
                    false,
                );
            }
            None => {
                return (
                    Capacity::closed(CapacityState::Unknown, String::new()),
                    false,
                );
            }
        }
        if health.loaded == Some(false) {
            return (
                Capacity::closed(CapacityState::Offline, String::new()),
                false,
            );
        }
        (evaluate_slots(slots, target), true)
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
        let url = self.base.join(path).map_err(|_| FetchError::Invalid)?;
        self.fetch_json_url(url).await
    }

    async fn fetch_json_url<T: DeserializeOwned>(&self, url: Url) -> Result<T, FetchError> {
        let response = self
            .probe_request_url(url)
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

fn evaluate_slots(slots: Result<Vec<Slot>, FetchError>, model: String) -> Capacity {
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

#[derive(Clone, Copy, Debug)]
pub(super) enum FetchError {
    Transport,
    Status,
    Invalid,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum RouterSelection {
    Selected(String),
    Offline,
    Unknown,
}

#[derive(Deserialize)]
pub(super) struct RunningPayload {
    pub(super) running: Vec<RunningEntry>,
}

#[derive(Deserialize)]
pub(super) struct RunningEntry {
    pub(super) model: String,
    pub(super) state: String,
}

#[derive(Deserialize)]
pub(super) struct RouterModelsPayload {
    pub(super) data: Vec<RouterModelEntry>,
}

#[derive(Deserialize)]
pub(super) struct RouterModelEntry {
    pub(super) id: String,
    #[serde(default)]
    pub(super) meta: Option<RouterModelMeta>,
}

#[derive(Deserialize)]
pub(super) struct RouterModelMeta {
    #[serde(default)]
    pub(super) llamaswap: Option<LlamaSwapMeta>,
}

#[derive(Deserialize)]
pub(super) struct LlamaSwapMeta {
    #[serde(default)]
    pub(super) aliases: Vec<String>,
}

pub(super) fn select_router_model(
    running: &RunningPayload,
    models: Option<Result<&RouterModelsPayload, FetchError>>,
    alias: Option<&str>,
) -> RouterSelection {
    let mut ready = Vec::new();
    for entry in &running.running {
        if entry.state.trim() != "ready" {
            continue;
        }
        let model = entry.model.trim();
        if !is_safe_router_model(model) {
            return RouterSelection::Unknown;
        }
        if !ready.iter().any(|existing: &String| existing == model) {
            ready.push(model.to_owned());
        }
    }
    if ready.is_empty() {
        return RouterSelection::Offline;
    }
    let Some(alias) = alias else {
        return match ready.as_slice() {
            [single] => RouterSelection::Selected(single.clone()),
            _ => RouterSelection::Unknown,
        };
    };
    let Some(Ok(payload)) = models else {
        return match ready.as_slice() {
            [single] if single == alias => RouterSelection::Selected(single.clone()),
            _ => RouterSelection::Unknown,
        };
    };
    let mut alias_matches = Vec::new();
    let mut id_matches = Vec::new();
    for entry in &payload.data {
        let id = entry.id.trim();
        if !is_valid_model(id) {
            continue;
        }
        let has_alias = entry
            .meta
            .as_ref()
            .and_then(|meta| meta.llamaswap.as_ref())
            .is_some_and(|llamaswap| {
                llamaswap
                    .aliases
                    .iter()
                    .any(|candidate| candidate.trim() == alias)
            });
        if has_alias && !alias_matches.iter().any(|existing: &String| existing == id) {
            alias_matches.push(id.to_owned());
        }
        if id == alias && !id_matches.iter().any(|existing: &String| existing == id) {
            id_matches.push(id.to_owned());
        }
    }
    let mapped = if !alias_matches.is_empty() {
        alias_matches
    } else {
        id_matches
    };
    match mapped.as_slice() {
        [target] => {
            if !is_safe_router_model(target) {
                RouterSelection::Unknown
            } else if ready.iter().any(|model| model == target) {
                RouterSelection::Selected(target.clone())
            } else {
                RouterSelection::Offline
            }
        }
        [] => match ready.as_slice() {
            [single] => RouterSelection::Selected(single.clone()),
            _ => RouterSelection::Unknown,
        },
        _ => RouterSelection::Unknown,
    }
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
            Ok(upstream) => Self::with_mode(
                Mode::Pinned {
                    upstream,
                    model: model.to_owned(),
                },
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
            Ok(upstreams) => Self::active_workers(upstreams, Timeouts::default()),
            Err(_) => Self::disabled(),
        }
    }

    /// Router-mode constructor for `p100_spec_tests` against a loopback mock
    /// `llama-swap` server.
    #[allow(dead_code)]
    pub(crate) fn router_for_tests(base: &str, alias: Option<&str>) -> Arc<Self> {
        if alias.is_some_and(|alias| !is_valid_model(alias)) {
            return Self::disabled();
        }
        match Upstream::new(base, None) {
            Ok(upstream) => Self::with_mode(
                Mode::Router {
                    upstream,
                    alias: alias.map(str::to_owned),
                },
                Timeouts::default(),
            ),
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
