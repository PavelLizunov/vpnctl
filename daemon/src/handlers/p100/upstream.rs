use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{HeaderValue, StatusCode, header};
use reqwest::redirect;
use reqwest::{Client, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use super::{
    ACTIVE_URLS_ENV, ALLOWED_MODELS_ENV, EXCLUDED_MODELS_ENV, KEY_FILE_ENV, MODEL_ALIAS_ENV,
    MODEL_ENV, P100Error, ROUTER_URL_ENV, SWAP_COOLDOWN_ENV, SWAP_POLICY_ENV, SWAP_TIMEOUT_ENV,
    URL_ENV,
};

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
const DEFAULT_BUSY_RETRY_SECS: u64 = 5;
const SWAP_IN_FLIGHT_RETRY_SECS: u64 = 15;
const DEFAULT_SWAP_COOLDOWN_SECS: u64 = 180;
const MAX_SWAP_COOLDOWN_SECS: u64 = 3600;
const DEFAULT_SWAP_TIMEOUT_SECS: u64 = 180;
const MIN_SWAP_TIMEOUT_SECS: u64 = 30;
const MAX_SWAP_TIMEOUT_SECS: u64 = 600;

/// Reasoning-suppression controls verified live on the actual P100 profiles.
/// Add another entry only after a live verification on the actual P100 profile;
/// do not guess for arbitrary models.
#[derive(Clone, Copy)]
struct ReasoningDisableProfile {
    model: &'static str,
    reasoning_effort_none: bool,
    disable_chat_template_thinking: bool,
}

const VERIFIED_REASONING_MODELS: &[ReasoningDisableProfile] = &[
    ReasoningDisableProfile {
        model: "Qwen3.8-Flash-Next-UD-IQ2_XS",
        reasoning_effort_none: false,
        disable_chat_template_thinking: true,
    },
    ReasoningDisableProfile {
        model: "qwen3.8-flash-next-iq2_xs",
        reasoning_effort_none: false,
        disable_chat_template_thinking: true,
    },
    ReasoningDisableProfile {
        model: "NemoChonk-Nano-95B-A7B-GSQ-RCO-IQ3_S",
        reasoning_effort_none: true,
        disable_chat_template_thinking: false,
    },
    ReasoningDisableProfile {
        model: "Qwen4-35B-A3B-GSQ-RCO-Q3_K",
        reasoning_effort_none: true,
        disable_chat_template_thinking: true,
    },
];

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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SwapPolicy {
    Deny,
    OnDemand,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum CatalogModelState {
    Available,
    Busy,
    Unloaded,
    Loading,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct CatalogModel {
    pub(super) id: String,
    pub(super) loaded: bool,
    pub(super) state: CatalogModelState,
    pub(super) slots: Option<usize>,
    pub(super) idle_slots: Option<usize>,
}

impl CatalogModel {
    fn unloaded(item: &RouterCatalogItem, loading: bool) -> Self {
        Self {
            id: item.id.clone(),
            loaded: false,
            state: if loading {
                CatalogModelState::Loading
            } else {
                CatalogModelState::Unloaded
            },
            slots: item.configured_slots.map(|slots| slots.min(MAX_STREAMS)),
            idle_slots: None,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct StatusSnapshot {
    pub(super) capacity: Capacity,
    pub(super) models: Vec<CatalogModel>,
    pub(super) swap_policy: SwapPolicy,
    pub(super) swap_cooldown_remaining_secs: u64,
    // A loading target never grants admission, even if the old worker reports idle.
    pub(super) loading_model: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ModelListEntry {
    pub(super) id: String,
    pub(super) loaded: Option<bool>,
    pub(super) slots: Option<usize>,
    pub(super) idle_slots: Option<usize>,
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
        self.active.fetch_sub(1, Ordering::SeqCst);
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

#[derive(Debug, Default)]
struct SwapState {
    in_flight: Option<CatalogModel>,
    last_swap_finished: Option<Instant>,
}

#[derive(Debug, Default)]
struct SwapCoordinator {
    state: Arc<Mutex<SwapState>>,
    // A worker URL can start a model. Drain old observations before switching,
    // without blocking read-only router discovery during the long model load.
    probes: tokio::sync::RwLock<()>,
}

struct SwapGuard {
    state: Arc<Mutex<SwapState>>,
    record_cooldown: bool,
}

impl SwapGuard {
    fn arm_cooldown(&mut self) {
        self.record_cooldown = true;
    }
}

impl Drop for SwapGuard {
    fn drop(&mut self) {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        guard.in_flight = None;
        if self.record_cooldown {
            guard.last_swap_finished = Some(Instant::now());
        }
    }
}

impl SwapCoordinator {
    fn is_in_flight(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .in_flight
            .is_some()
    }

    fn in_flight_model(&self) -> Option<CatalogModel> {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .in_flight
            .clone()
    }

    fn cooldown_remaining_secs(&self, cooldown: Duration) -> u64 {
        let guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let cooldown_rem = guard.last_swap_finished.map_or(0, |at| {
            remaining_secs(cooldown.saturating_sub(at.elapsed()))
        });
        if guard.in_flight.is_some() {
            cooldown_rem.max(SWAP_IN_FLIGHT_RETRY_SECS)
        } else {
            cooldown_rem
        }
    }

    fn check_ready_for_swap(&self, cooldown: Duration) -> Result<(), P100Error> {
        let guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if guard.in_flight.is_some() {
            return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
        }
        if let Some(at) = guard.last_swap_finished {
            let rem = remaining_secs(cooldown.saturating_sub(at.elapsed()));
            if rem > 0 {
                return Err(P100Error::Busy(rem));
            }
        }
        Ok(())
    }

    fn try_begin(
        &self,
        target: &RouterCatalogItem,
        cooldown: Duration,
    ) -> Result<SwapGuard, P100Error> {
        let mut guard = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if guard.in_flight.is_some() {
            return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
        }
        if let Some(at) = guard.last_swap_finished {
            let rem = remaining_secs(cooldown.saturating_sub(at.elapsed()));
            if rem > 0 {
                return Err(P100Error::Busy(rem));
            }
        }
        guard.in_flight = Some(CatalogModel::unloaded(target, true));
        Ok(SwapGuard {
            state: Arc::clone(&self.state),
            record_cooldown: false,
        })
    }
}

fn remaining_secs(rem: Duration) -> u64 {
    if rem.is_zero() {
        0
    } else {
        rem.as_secs() + u64::from(rem.subsec_nanos() > 0)
    }
}

struct RouterBackend {
    upstream: Upstream,
    alias: Option<String>,
    allowed_models: Vec<String>,
    excluded_models: Vec<String>,
    swap_policy: SwapPolicy,
    swap_cooldown: Duration,
    swap_timeout: Duration,
    swap: SwapCoordinator,
}

impl RouterBackend {
    fn is_explicitly_excluded(&self, id: &str) -> bool {
        self.excluded_models.iter().any(|model| model == id)
    }

    // Callers hold a probe read guard through any subsequent worker queries.
    // If a swap finished during discovery, the reply can still name a worker
    // that has just been unloaded. Read metadata once more before probing.
    // No new swap can pass its write barrier while this guard is held.
    async fn inspect_for_probe(&self) -> (RouterInspection, Option<CatalogModel>) {
        let was_loading = self.swap.is_in_flight();
        let snapshot = self.inspect().await;
        let target = self.swap.in_flight_model();
        if was_loading && target.is_none() {
            return (self.inspect().await, self.swap.in_flight_model());
        }
        (snapshot, target)
    }

    async fn inspect(&self) -> RouterInspection {
        let (running, models) = tokio::join!(
            self.upstream.fetch_json::<RunningPayload>("running"),
            self.upstream.fetch_json::<RouterModelsPayload>("v1/models"),
        );
        let running = match running {
            Ok(running) => running,
            Err(FetchError::Invalid) => return RouterInspection::Unknown,
            Err(FetchError::Transport | FetchError::Status) => return RouterInspection::Offline,
        };
        let models = match models {
            Ok(models) => models,
            Err(_) => {
                // Fail closed when /v1/models cannot be read unless no filter
                // is configured and the sole ready model matches the alias.
                if self.allowed_models.is_empty()
                    && self.excluded_models.is_empty()
                    && self.alias.is_some()
                {
                    let ready: Vec<String> = running
                        .running
                        .iter()
                        .filter(|entry| entry.state.trim() == "ready")
                        .map(|entry| entry.model.trim().to_owned())
                        .collect();
                    if let [single] = ready.as_slice()
                        && is_safe_router_model(single)
                        && self.alias.as_deref() == Some(single.as_str())
                    {
                        return RouterInspection::Ready(Box::new(RouterSnapshot {
                            running_entries: running.running,
                            eligible_models: vec![RouterCatalogItem {
                                id: single.clone(),
                                aliases: Vec::new(),
                                configured_slots: None,
                            }],
                            disallowed_models: HashSet::new(),
                            ready_eligible: vec![single.clone()],
                            starting_eligible: HashSet::new(),
                            active_selection: RouterSelection::Selected(single.clone()),
                        }));
                    }
                }
                return RouterInspection::Unknown;
            }
        };
        build_router_snapshot(
            running,
            &models,
            self.alias.as_deref(),
            &self.allowed_models,
            &self.excluded_models,
        )
    }

    async fn probe_loaded_worker(&self, model: &str) -> (Capacity, bool) {
        let (Ok(health_url), Ok(slots_url)) = (
            self.upstream.upstream_url(model, "health"),
            self.upstream.upstream_url(model, "slots"),
        ) else {
            return (
                Capacity::closed(CapacityState::Unknown, String::new()),
                false,
            );
        };
        let (health, slots) = tokio::join!(
            self.upstream.fetch_json_url::<HealthPayload>(health_url),
            self.upstream.fetch_json_url::<Vec<Slot>>(slots_url),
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
        (evaluate_slots(slots, model.to_owned()), true)
    }

    /// Before triggering an on-demand model swap, confirm that NO model on the
    /// router (including excluded models used by other tools) is mid-transition
    /// or actively processing a request.
    async fn ensure_running_workers_idle(
        &self,
        running_entries: &[RunningEntry],
    ) -> Result<(), P100Error> {
        let mut ready_models = Vec::new();
        for entry in running_entries {
            let state = entry.state.trim();
            if state != "ready" {
                return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
            }
            let model = entry.model.trim();
            if !is_safe_router_model(model) {
                return Err(P100Error::Unknown);
            }
            if !ready_models
                .iter()
                .any(|existing: &String| existing == model)
            {
                ready_models.push(model.to_owned());
            }
        }
        for model in ready_models {
            let slots_url = self
                .upstream
                .upstream_url(&model, "slots")
                .map_err(|_| P100Error::Unknown)?;
            let slots = self
                .upstream
                .fetch_json_url::<Vec<Slot>>(slots_url)
                .await
                .map_err(|_| P100Error::Busy(DEFAULT_BUSY_RETRY_SECS))?;
            if slots.is_empty() || slots.iter().any(|slot| slot.is_processing != Some(false)) {
                return Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS));
            }
        }
        Ok(())
    }
}

enum Mode {
    Disabled { fallback_model: Option<String> },
    Pinned { upstream: Upstream, model: String },
    ActiveWorkers { upstreams: Vec<Upstream> },
    Router(Box<RouterBackend>),
}

#[derive(Default)]
pub(super) struct EnvConfig {
    pub(super) llama_url: Option<String>,
    pub(super) active_urls: Option<String>,
    pub(super) router_url: Option<String>,
    pub(super) pinned_model: Option<String>,
    pub(super) model_alias: Option<String>,
    pub(super) allowed_models: Option<String>,
    pub(super) excluded_models: Option<String>,
    pub(super) swap_policy: Option<String>,
    pub(super) swap_cooldown_secs: Option<String>,
    pub(super) swap_timeout_secs: Option<String>,
    pub(super) key_path: Option<String>,
}

pub(crate) struct P100 {
    mode: Mode,
    active: Arc<AtomicUsize>,
    timeouts: Timeouts,
}

impl std::fmt::Debug for P100 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (mode, upstream_count, pinned_model, alias, swap_policy) = match &self.mode {
            Mode::Disabled { fallback_model } => {
                ("disabled", 0, fallback_model.as_deref(), None, None)
            }
            Mode::Pinned { model, .. } => ("pinned", 1, Some(model.as_str()), None, None),
            Mode::ActiveWorkers { upstreams } => {
                ("active_workers", upstreams.len(), None, None, None)
            }
            Mode::Router(router) => (
                "router",
                1,
                None,
                router.alias.as_deref(),
                Some(router.swap_policy),
            ),
        };
        f.debug_struct("P100")
            .field("mode", &mode)
            .field("upstream_count", &upstream_count)
            .field("pinned_model", &pinned_model)
            .field("alias", &alias)
            .field("swap_policy", &swap_policy)
            .field("active", &self.active.load(Ordering::Relaxed))
            .finish()
    }
}

struct ChatDispatch<'a> {
    admission: Admission,
    upstream: &'a Upstream,
    model: String,
    headers_timeout: Duration,
    swap_guard: Option<SwapGuard>,
}

impl P100 {
    pub(crate) fn from_env() -> Arc<Self> {
        Self::from_config(EnvConfig {
            llama_url: env_nonempty(URL_ENV),
            active_urls: env_nonempty(ACTIVE_URLS_ENV),
            router_url: env_nonempty(ROUTER_URL_ENV),
            pinned_model: env_nonempty(MODEL_ENV),
            model_alias: env_nonempty(MODEL_ALIAS_ENV),
            allowed_models: env_nonempty(ALLOWED_MODELS_ENV),
            excluded_models: env_nonempty(EXCLUDED_MODELS_ENV),
            swap_policy: env_nonempty(SWAP_POLICY_ENV),
            swap_cooldown_secs: env_nonempty(SWAP_COOLDOWN_ENV),
            swap_timeout_secs: env_nonempty(SWAP_TIMEOUT_ENV),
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
            allowed_models,
            excluded_models,
            swap_policy,
            swap_cooldown_secs,
            swap_timeout_secs,
            key_path,
        } = cfg;
        let has_router_only = model_alias.is_some()
            || allowed_models.is_some()
            || excluded_models.is_some()
            || swap_policy.is_some()
            || swap_cooldown_secs.is_some()
            || swap_timeout_secs.is_some();
        if llama_url.is_none()
            && active_urls.is_none()
            && router_url.is_none()
            && pinned_model.is_none()
            && !has_router_only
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
            let Ok(allowed_models) =
                parse_router_model_list(allowed_models.as_deref(), ALLOWED_MODELS_ENV)
            else {
                return Self::disabled();
            };
            let Ok(excluded_models) =
                parse_router_model_list(excluded_models.as_deref(), EXCLUDED_MODELS_ENV)
            else {
                return Self::disabled();
            };
            let Ok(swap_policy) = parse_swap_policy(swap_policy.as_deref()) else {
                return Self::disabled();
            };
            let Ok(swap_cooldown) = parse_bounded_secs(
                swap_cooldown_secs.as_deref(),
                SWAP_COOLDOWN_ENV,
                DEFAULT_SWAP_COOLDOWN_SECS,
                0,
                MAX_SWAP_COOLDOWN_SECS,
            ) else {
                return Self::disabled();
            };
            let Ok(swap_timeout) = parse_bounded_secs(
                swap_timeout_secs.as_deref(),
                SWAP_TIMEOUT_ENV,
                DEFAULT_SWAP_TIMEOUT_SECS,
                MIN_SWAP_TIMEOUT_SECS,
                MAX_SWAP_TIMEOUT_SECS,
            ) else {
                return Self::disabled();
            };
            let Ok(key) = read_key_file(key_path.as_deref()) else {
                return Self::disabled();
            };
            let authorization = key.as_ref().map(|key| key.as_str().trim());
            return match Upstream::new(router_url, authorization) {
                Ok(upstream) => Self::with_mode(
                    Mode::Router(Box::new(RouterBackend {
                        upstream,
                        alias: model_alias,
                        allowed_models,
                        excluded_models,
                        swap_policy,
                        swap_cooldown,
                        swap_timeout,
                        swap: SwapCoordinator::default(),
                    })),
                    Timeouts::default(),
                ),
                Err(_) => {
                    tracing::warn!("P100 is disabled: upstream settings are invalid");
                    Self::disabled()
                }
            };
        }
        if has_router_only {
            let offending = if model_alias.is_some() {
                MODEL_ALIAS_ENV
            } else if allowed_models.is_some() {
                ALLOWED_MODELS_ENV
            } else if excluded_models.is_some() {
                EXCLUDED_MODELS_ENV
            } else if swap_policy.is_some() {
                SWAP_POLICY_ENV
            } else if swap_cooldown_secs.is_some() {
                SWAP_COOLDOWN_ENV
            } else {
                SWAP_TIMEOUT_ENV
            };
            tracing::warn!(
                "P100 is disabled: {} requires {}",
                offending,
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
            Mode::ActiveWorkers { .. } | Mode::Router(_) => None,
        }
    }

    fn is_configured(&self) -> bool {
        !matches!(self.mode, Mode::Disabled { .. })
    }

    pub(super) fn sse_idle_timeout(&self) -> Duration {
        self.timeouts.sse_idle
    }

    #[cfg(test)]
    pub(super) async fn capacity(&self) -> Capacity {
        self.status_snapshot().await.capacity
    }

    pub(super) async fn status_snapshot(&self) -> StatusSnapshot {
        let before = self.active.load(Ordering::SeqCst);
        match &self.mode {
            Mode::Router(router) => self.router_status_snapshot(router, before).await,
            _ => {
                let (mut capacity, _) = self.probe_non_router().await;
                let used = self.active.load(Ordering::SeqCst);
                let effective_limit = capacity.limit(before);
                if capacity.state == CapacityState::Available && used >= effective_limit {
                    capacity.state = CapacityState::Busy;
                }
                let models = if capacity.model.is_empty() {
                    Vec::new()
                } else {
                    let (loaded, state, slots, idle_slots) = match capacity.state {
                        CapacityState::Available => (
                            true,
                            CatalogModelState::Available,
                            Some(capacity.slots.min(MAX_STREAMS)),
                            Some(effective_limit.saturating_sub(used)),
                        ),
                        CapacityState::Busy => (
                            true,
                            CatalogModelState::Busy,
                            Some(capacity.slots.min(MAX_STREAMS)),
                            Some(0),
                        ),
                        CapacityState::Offline => (false, CatalogModelState::Unloaded, None, None),
                        CapacityState::Unknown => (false, CatalogModelState::Unknown, None, None),
                    };
                    vec![CatalogModel {
                        id: capacity.model.clone(),
                        loaded,
                        state,
                        slots,
                        idle_slots,
                    }]
                };
                StatusSnapshot {
                    capacity,
                    models,
                    swap_policy: SwapPolicy::Deny,
                    swap_cooldown_remaining_secs: 0,
                    loading_model: None,
                }
            }
        }
    }

    async fn router_status_snapshot(
        &self,
        router: &RouterBackend,
        before: usize,
    ) -> StatusSnapshot {
        let _probe = router.swap.probes.read().await;
        let (inspection, target) = router.inspect_for_probe().await;
        let swap_in_flight = target.as_ref().map(|item| item.id.clone());
        let cooldown_rem = router.swap.cooldown_remaining_secs(router.swap_cooldown);
        let RouterInspection::Ready(snap) = inspection else {
            // Discovery can disappear during a swap. Keep only the already
            // admitted target, without advertising any available capacity.
            let state = if target.is_some() {
                CapacityState::Busy
            } else if matches!(inspection, RouterInspection::Offline) {
                CapacityState::Offline
            } else {
                CapacityState::Unknown
            };
            return StatusSnapshot {
                capacity: Capacity::closed(state, String::new()),
                models: target.into_iter().collect(),
                swap_policy: router.swap_policy,
                swap_cooldown_remaining_secs: cooldown_rem,
                loading_model: swap_in_flight,
            };
        };

        let mut probed: Vec<(String, Capacity, bool)> = Vec::new();
        for model in &snap.ready_eligible {
            if let Some(target) = &swap_in_flight {
                // The router can still report the previous worker, or already
                // report the target ready before the initiating chat has headers.
                if model != target {
                    let busy = Capacity::closed(CapacityState::Busy, model.clone());
                    probed.push((model.clone(), busy, true));
                }
                continue;
            }
            let (cap, identified) = router.probe_loaded_worker(model).await;
            probed.push((model.clone(), cap, identified));
        }

        let used = self.active.load(Ordering::SeqCst);
        let active_capacity = match &snap.active_selection {
            RouterSelection::Selected(active) => probed
                .iter()
                .find(|(id, _, _)| id == active)
                .map(|(_, cap, _)| {
                    let mut cap = cap.clone();
                    if cap.state == CapacityState::Available && used >= cap.limit(before) {
                        cap.state = CapacityState::Busy;
                    }
                    cap
                })
                .unwrap_or_else(|| Capacity::closed(CapacityState::Offline, String::new())),
            RouterSelection::Offline => Capacity::closed(CapacityState::Offline, String::new()),
            RouterSelection::Unknown => Capacity::closed(CapacityState::Unknown, String::new()),
        };

        let mut models = Vec::with_capacity(snap.eligible_models.len());
        for item in &snap.eligible_models {
            if let Some((_, cap, identified)) = probed.iter().find(|(id, _, _)| id == &item.id)
                && *identified
            {
                let effective_slots = if cap.slots > 0 {
                    Some(cap.slots.min(MAX_STREAMS))
                } else {
                    item.configured_slots.map(|slots| slots.min(MAX_STREAMS))
                };
                let (state, idle_slots) = match cap.state {
                    CapacityState::Available | CapacityState::Busy => {
                        let idle = cap.limit(before).saturating_sub(used);
                        let state = if idle == 0 {
                            CatalogModelState::Busy
                        } else {
                            CatalogModelState::Available
                        };
                        (state, Some(idle))
                    }
                    CapacityState::Unknown => (CatalogModelState::Unknown, None),
                    CapacityState::Offline => (CatalogModelState::Unloaded, None),
                };
                models.push(CatalogModel {
                    id: item.id.clone(),
                    loaded: true,
                    state,
                    slots: effective_slots,
                    idle_slots,
                });
            } else {
                let loading = swap_in_flight.as_deref() == Some(item.id.as_str())
                    || snap.starting_eligible.contains(&item.id);
                models.push(CatalogModel::unloaded(item, loading));
            }
        }
        if let Some(target) = target
            && !models.iter().any(|item| item.id == target.id)
        {
            models.push(target);
        }
        // Order: active loaded model first, then other loaded models, then unloaded in router order.
        let active_id = match &snap.active_selection {
            RouterSelection::Selected(active) => Some(active.as_str()),
            _ => None,
        };
        models.sort_by_key(|entry| {
            if Some(entry.id.as_str()) == active_id && entry.loaded {
                0u8
            } else if entry.loaded {
                1u8
            } else {
                2u8
            }
        });

        let loading_model = swap_in_flight.or_else(|| {
            if snap.ready_eligible.is_empty() && snap.starting_eligible.len() == 1 {
                snap.starting_eligible.iter().next().cloned()
            } else {
                None
            }
        });

        StatusSnapshot {
            capacity: active_capacity,
            models,
            swap_policy: router.swap_policy,
            swap_cooldown_remaining_secs: cooldown_rem,
            loading_model,
        }
    }

    pub(super) async fn connect_model(&self, requested: Option<&str>) -> Result<String, P100Error> {
        if let Some(model) = requested
            && !is_valid_model(model)
        {
            return Err(P100Error::Invalid);
        }
        match &self.mode {
            Mode::Router(router) => self.connect_router_model(router, requested).await,
            Mode::Pinned { model, .. } => {
                if let Some(req) = requested
                    && req != model
                {
                    return Err(P100Error::ModelNotAvailable);
                }
                let snapshot = self.status_snapshot().await;
                match snapshot.capacity.state {
                    CapacityState::Available => Ok(snapshot.capacity.model),
                    CapacityState::Busy => Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS)),
                    CapacityState::Offline => Err(P100Error::Offline),
                    CapacityState::Unknown => Err(P100Error::Unknown),
                }
            }
            _ => {
                let snapshot = self.status_snapshot().await;
                match snapshot.capacity.state {
                    CapacityState::Available => Ok(snapshot.capacity.model),
                    CapacityState::Busy => Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS)),
                    CapacityState::Offline => Err(P100Error::Offline),
                    CapacityState::Unknown => Err(P100Error::Unknown),
                }
            }
        }
    }

    async fn connect_router_model(
        &self,
        router: &RouterBackend,
        requested: Option<&str>,
    ) -> Result<String, P100Error> {
        if let Some(req) = requested
            && router.is_explicitly_excluded(req)
        {
            return Err(P100Error::ModelNotAvailable);
        }
        // An accepted target remains known during a temporary gap in the catalog.
        if let Some(target) = router.swap.in_flight_model()
            && requested.is_none_or(|id| Some(id) == router.alias.as_deref() || id == target.id)
        {
            return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
        }
        let Some(req) = requested.filter(|req| router.alias.as_deref() != Some(*req)) else {
            let snapshot = self.status_snapshot().await;
            if snapshot.loading_model.is_some() {
                return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
            }
            return match snapshot.capacity.state {
                CapacityState::Available => Ok(snapshot.capacity.model),
                CapacityState::Busy => Err(P100Error::Busy(
                    snapshot
                        .swap_cooldown_remaining_secs
                        .max(DEFAULT_BUSY_RETRY_SECS),
                )),
                CapacityState::Offline => Err(P100Error::Offline),
                CapacityState::Unknown => Err(P100Error::Unknown),
            };
        };

        if !is_model_eligible(req, &router.allowed_models, &router.excluded_models) {
            return Err(P100Error::ModelNotAvailable);
        }
        let _probe = router.swap.probes.read().await;
        let before = self.active.load(Ordering::SeqCst);
        let (inspection, loading) = router.inspect_for_probe().await;
        if loading.as_ref().is_some_and(|target| target.id == req) {
            return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
        }
        let snap = match inspection {
            RouterInspection::Ready(snap) => snap,
            _ if loading.is_some() || router.swap.is_in_flight() => {
                return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
            }
            RouterInspection::Offline => return Err(P100Error::Offline),
            RouterInspection::Unknown => return Err(P100Error::Unknown),
        };
        if snap.disallowed_models.contains(req)
            || !snap.eligible_models.iter().any(|item| item.id == req)
        {
            return Err(P100Error::ModelNotAvailable);
        }
        if loading.is_some() || router.swap.is_in_flight() {
            return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
        }
        if snap.ready_eligible.iter().any(|model| model == req) {
            let (mut cap, _) = router.probe_loaded_worker(req).await;
            if cap.state == CapacityState::Available
                && self.active.load(Ordering::SeqCst) >= cap.limit(before)
            {
                cap.state = CapacityState::Busy;
            }
            return match cap.state {
                CapacityState::Available => Ok(req.to_owned()),
                CapacityState::Busy => Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS)),
                CapacityState::Offline => Err(P100Error::Offline),
                CapacityState::Unknown => Err(P100Error::Unknown),
            };
        }
        // Requested eligible model is currently unloaded.
        if router.swap_policy != SwapPolicy::OnDemand {
            return Err(P100Error::ModelNotLoaded);
        }
        if self.active.load(Ordering::SeqCst) > 0 {
            return Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS));
        }
        router.swap.check_ready_for_swap(router.swap_cooldown)?;
        router
            .ensure_running_workers_idle(&snap.running_entries)
            .await?;
        Ok(req.to_owned())
    }

    pub(super) async fn models(&self) -> Result<Vec<ModelListEntry>, P100Error> {
        match &self.mode {
            Mode::Pinned { model, .. } => Ok(vec![ModelListEntry {
                id: model.clone(),
                loaded: None,
                slots: None,
                idle_slots: None,
            }]),
            Mode::Disabled { fallback_model } => match fallback_model {
                Some(model) => Ok(vec![ModelListEntry {
                    id: model.clone(),
                    loaded: None,
                    slots: None,
                    idle_slots: None,
                }]),
                None => Err(P100Error::Offline),
            },
            Mode::ActiveWorkers { .. } => {
                let (capacity, upstream) = self.probe_non_router().await;
                if upstream.is_some() {
                    return Ok(vec![ModelListEntry {
                        id: capacity.model,
                        loaded: None,
                        slots: None,
                        idle_slots: None,
                    }]);
                }
                match capacity.state {
                    CapacityState::Offline => Err(P100Error::Offline),
                    _ => Err(P100Error::Unknown),
                }
            }
            Mode::Router(router) => {
                let snapshot = self.status_snapshot().await;
                let has_loaded = snapshot.models.iter().any(|model| model.loaded);
                if !has_loaded {
                    if snapshot.capacity.state == CapacityState::Unknown {
                        return Err(P100Error::Unknown);
                    }
                    if router.swap_policy != SwapPolicy::OnDemand || snapshot.models.is_empty() {
                        return Err(P100Error::Offline);
                    }
                } else if snapshot.capacity.model.is_empty()
                    && snapshot.capacity.state == CapacityState::Unknown
                {
                    return Err(P100Error::Unknown);
                }
                let active_card = snapshot.models.first().filter(|model| model.loaded);
                let active_slots = active_card.and_then(|model| model.slots);
                let active_idle = active_card.and_then(|model| model.idle_slots);
                let mut list: Vec<ModelListEntry> = snapshot
                    .models
                    .into_iter()
                    .map(|model| ModelListEntry {
                        id: model.id,
                        loaded: Some(model.loaded),
                        slots: model.slots,
                        idle_slots: model.idle_slots,
                    })
                    .collect();
                if let Some(alias) = &router.alias
                    && !list.iter().any(|entry| entry.id == *alias)
                {
                    list.push(ModelListEntry {
                        id: alias.clone(),
                        loaded: Some(has_loaded),
                        slots: active_slots,
                        idle_slots: active_idle,
                    });
                }
                Ok(list)
            }
        }
    }

    fn reserve(&self, limit: usize) -> Result<Admission, P100Error> {
        // Only this counter is shared. No lock is held over an HTTP exchange.
        let mut used = self.active.load(Ordering::SeqCst);
        while used < limit {
            match self.active.compare_exchange_weak(
                used,
                used + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Ok(Admission {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(current) => used = current,
            }
        }
        Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS))
    }

    fn reserve_exclusive(&self) -> Result<Admission, P100Error> {
        self.active
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| Admission {
                active: Arc::clone(&self.active),
            })
            .map_err(|_| P100Error::Busy(DEFAULT_BUSY_RETRY_SECS))
    }

    async fn admit_chat(&self, client_model: Option<&str>) -> Result<ChatDispatch<'_>, P100Error> {
        match &self.mode {
            Mode::Router(router) => self.admit_router_chat(router, client_model).await,
            _ => {
                if !self.is_configured() {
                    return Err(P100Error::Offline);
                }
                let before = self.active.load(Ordering::SeqCst);
                if before >= MAX_STREAMS {
                    return Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS));
                }
                let (capacity, upstream) = self.probe_non_router().await;
                match (capacity.state, upstream) {
                    (CapacityState::Available, Some(upstream)) => {
                        let admission = self.reserve(capacity.limit(before))?;
                        Ok(ChatDispatch {
                            admission,
                            upstream,
                            model: capacity.model,
                            headers_timeout: self.timeouts.headers,
                            swap_guard: None,
                        })
                    }
                    (CapacityState::Busy, _) => Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS)),
                    (CapacityState::Offline, _) => Err(P100Error::Offline),
                    _ => Err(P100Error::Unknown),
                }
            }
        }
    }

    async fn admit_router_chat<'a>(
        &'a self,
        router: &'a RouterBackend,
        client_model: Option<&str>,
    ) -> Result<ChatDispatch<'a>, P100Error> {
        if let Some(req) = client_model
            && router.is_explicitly_excluded(req)
        {
            return Err(P100Error::ModelNotAvailable);
        }
        let probe = router.swap.probes.read().await;
        if router.swap.is_in_flight() {
            return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
        }
        let before = self.active.load(Ordering::SeqCst);
        if before >= MAX_STREAMS {
            return Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS));
        }
        let snap = match router.inspect().await {
            RouterInspection::Offline => return Err(P100Error::Offline),
            RouterInspection::Unknown => return Err(P100Error::Unknown),
            RouterInspection::Ready(snap) => snap,
        };
        if let Some(req) = client_model {
            if snap.disallowed_models.contains(req) {
                return Err(P100Error::ModelNotAvailable);
            }
            if router.alias.as_deref() != Some(req)
                && let Some(target) = snap.eligible_models.iter().find(|item| item.id == req)
            {
                if snap.ready_eligible.iter().any(|model| model == req) {
                    return self.admit_loaded_router_model(router, req, before).await;
                }
                // Explicitly requested unloaded catalog model: never collapse into another model.
                if router.swap_policy != SwapPolicy::OnDemand {
                    return Err(P100Error::ModelNotLoaded);
                }
                if self.active.load(Ordering::SeqCst) > 0 {
                    return Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS));
                }
                let mut swap_guard = router.swap.try_begin(target, router.swap_cooldown)?;
                let admission = self.reserve_exclusive()?;
                // New readers now see the swap. Let any reader using an older
                // /running snapshot finish before a worker can be unloaded.
                drop(probe);
                drop(router.swap.probes.write().await);
                router
                    .ensure_running_workers_idle(&snap.running_entries)
                    .await?;
                swap_guard.arm_cooldown();
                return Ok(ChatDispatch {
                    admission,
                    upstream: &router.upstream,
                    model: req.to_owned(),
                    headers_timeout: router.swap_timeout,
                    swap_guard: Some(swap_guard),
                });
            }
        }
        // Alias, omitted model, or legacy/unknown client model name: transparently
        // remap to the currently loaded eligible model without ever triggering a swap.
        match snap.active_selection {
            RouterSelection::Selected(active) => {
                self.admit_loaded_router_model(router, &active, before)
                    .await
            }
            RouterSelection::Offline => Err(P100Error::Offline),
            RouterSelection::Unknown => Err(P100Error::Unknown),
        }
    }

    async fn admit_loaded_router_model<'a>(
        &'a self,
        router: &'a RouterBackend,
        target: &str,
        before: usize,
    ) -> Result<ChatDispatch<'a>, P100Error> {
        let (capacity, identified) = router.probe_loaded_worker(target).await;
        match (capacity.state, identified) {
            (CapacityState::Available, true) => {
                let admission = self.reserve(capacity.limit(before))?;
                // Dekker check against a racing on-demand swap.
                if router.swap.is_in_flight() {
                    drop(admission);
                    return Err(P100Error::Busy(SWAP_IN_FLIGHT_RETRY_SECS));
                }
                Ok(ChatDispatch {
                    admission,
                    upstream: &router.upstream,
                    model: capacity.model,
                    headers_timeout: self.timeouts.headers,
                    swap_guard: None,
                })
            }
            (CapacityState::Busy, _) => Err(P100Error::Busy(DEFAULT_BUSY_RETRY_SECS)),
            (CapacityState::Offline, _) => Err(P100Error::Offline),
            _ => Err(P100Error::Unknown),
        }
    }

    pub(super) async fn chat(&self, body: Value) -> Result<ChatOutcome, P100Error> {
        if !self.is_configured() && self.pinned_model().is_none() {
            return Err(P100Error::Offline);
        }
        let (prepared, client_model) = parse_chat(body, self.pinned_model())?;
        let ChatDispatch {
            admission,
            upstream,
            model,
            headers_timeout,
            swap_guard,
        } = self.admit_chat(client_model.as_deref()).await?;
        let prepared = prepared.for_model(&model);
        let payload = serde_json::to_vec(&prepared.body).map_err(|_| P100Error::Invalid)?;
        let response = upstream.post("v1/chat/completions")?.body(payload);
        let response = tokio::time::timeout(headers_timeout, response.send())
            .await
            .map_err(|_| P100Error::Timeout)?
            .map_err(|_| P100Error::Offline)?;
        let status = response.status();
        // Once the router has responded with headers, the swap phase is complete
        // and the cooldown clock begins while `admission` stays held for the body.
        drop(swap_guard);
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

    async fn probe_non_router(&self) -> (Capacity, Option<&Upstream>) {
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
            Mode::Router(_) => (
                Capacity::closed(CapacityState::Unknown, String::new()),
                None,
            ),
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

fn parse_router_model_list(raw: Option<&str>, env_name: &str) -> Result<Vec<String>, ()> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut models = Vec::new();
    for entry in raw.split_ascii_whitespace() {
        if !is_safe_router_model(entry) {
            tracing::warn!("P100 is disabled: {} contains an invalid model", env_name);
            return Err(());
        }
        if !models.iter().any(|existing: &String| existing == entry) {
            models.push(entry.to_owned());
        }
    }
    Ok(models)
}

fn parse_swap_policy(raw: Option<&str>) -> Result<SwapPolicy, ()> {
    match raw {
        None => Ok(SwapPolicy::Deny),
        Some("deny") => Ok(SwapPolicy::Deny),
        Some("on_demand") => Ok(SwapPolicy::OnDemand),
        Some(_) => {
            tracing::warn!("P100 is disabled: {} is invalid", SWAP_POLICY_ENV);
            Err(())
        }
    }
}

fn parse_bounded_secs(
    raw: Option<&str>,
    env_name: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<Duration, ()> {
    let Some(raw) = raw else {
        return Ok(Duration::from_secs(default));
    };
    match raw.parse::<u64>() {
        Ok(secs) if (min..=max).contains(&secs) => Ok(Duration::from_secs(secs)),
        _ => {
            tracing::warn!("P100 is disabled: {} is invalid", env_name);
            Err(())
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
        let client = vpnctl_http::client_builder()?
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

#[derive(Clone, Debug)]
struct RouterCatalogItem {
    id: String,
    aliases: Vec<String>,
    configured_slots: Option<usize>,
}

struct RouterSnapshot {
    running_entries: Vec<RunningEntry>,
    eligible_models: Vec<RouterCatalogItem>,
    disallowed_models: HashSet<String>,
    ready_eligible: Vec<String>,
    starting_eligible: HashSet<String>,
    active_selection: RouterSelection,
}

enum RouterInspection {
    Offline,
    Unknown,
    Ready(Box<RouterSnapshot>),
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
    #[serde(default)]
    pub(super) slots: Option<usize>,
}

#[derive(Deserialize)]
pub(super) struct LlamaSwapMeta {
    #[serde(default)]
    pub(super) aliases: Vec<String>,
    #[serde(default, rename = "type")]
    pub(super) kind: Option<String>,
    #[serde(default)]
    pub(super) slots: Option<usize>,
}

fn is_model_eligible(id: &str, allowed: &[String], excluded: &[String]) -> bool {
    !excluded.iter().any(|model| model == id)
        && (allowed.is_empty() || allowed.iter().any(|model| model == id))
}

fn build_router_snapshot(
    running: RunningPayload,
    models: &RouterModelsPayload,
    alias: Option<&str>,
    allowed: &[String],
    excluded: &[String],
) -> RouterInspection {
    // Collect alias names declared on real models so synthetic alias entries
    // emitted when `includeAliasesInList: true` are never mistaken for distinct models.
    let mut declared_aliases: HashSet<&str> = HashSet::new();
    for entry in &models.data {
        if let Some(ls) = entry.meta.as_ref().and_then(|meta| meta.llamaswap.as_ref()) {
            for candidate in &ls.aliases {
                let candidate = candidate.trim();
                if !candidate.is_empty() {
                    declared_aliases.insert(candidate);
                }
            }
        }
    }

    let mut eligible_models: Vec<RouterCatalogItem> = Vec::new();
    let mut disallowed_models: HashSet<String> = excluded.iter().cloned().collect();
    for entry in &models.data {
        let id = entry.id.trim();
        if !is_safe_router_model(id) {
            continue;
        }
        let ls = entry.meta.as_ref().and_then(|meta| meta.llamaswap.as_ref());
        let is_synthetic_alias = ls.and_then(|ls| ls.kind.as_deref()) == Some("alias")
            || (ls.is_none_or(|ls| ls.aliases.is_empty()) && declared_aliases.contains(id));
        if is_synthetic_alias {
            continue;
        }
        if !is_model_eligible(id, allowed, excluded) {
            disallowed_models.insert(id.to_owned());
            continue;
        }
        if eligible_models.iter().any(|item| item.id == id) {
            continue;
        }
        let aliases = ls
            .map(|ls| {
                ls.aliases
                    .iter()
                    .map(|candidate| candidate.trim().to_owned())
                    .filter(|candidate| !candidate.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let configured_slots = ls
            .and_then(|ls| ls.slots)
            .or_else(|| entry.meta.as_ref().and_then(|meta| meta.slots))
            .filter(|&slots| slots > 0);
        eligible_models.push(RouterCatalogItem {
            id: id.to_owned(),
            aliases,
            configured_slots,
        });
    }

    let mut ready_eligible = Vec::new();
    let mut starting_eligible = HashSet::new();
    for entry in &running.running {
        let state = entry.state.trim();
        let model = entry.model.trim();
        if state == "ready" {
            if !is_safe_router_model(model) {
                return RouterInspection::Unknown;
            }
            if is_model_eligible(model, allowed, excluded) {
                if !ready_eligible
                    .iter()
                    .any(|existing: &String| existing == model)
                {
                    ready_eligible.push(model.to_owned());
                }
                if !eligible_models.iter().any(|item| item.id == model) {
                    eligible_models.push(RouterCatalogItem {
                        id: model.to_owned(),
                        aliases: Vec::new(),
                        configured_slots: None,
                    });
                }
            }
        } else if state == "starting"
            && is_safe_router_model(model)
            && is_model_eligible(model, allowed, excluded)
        {
            starting_eligible.insert(model.to_owned());
        }
    }

    let active_selection = select_active_eligible(&ready_eligible, &eligible_models, alias);
    RouterInspection::Ready(Box::new(RouterSnapshot {
        running_entries: running.running,
        eligible_models,
        disallowed_models,
        ready_eligible,
        starting_eligible,
        active_selection,
    }))
}

fn select_active_eligible(
    ready_eligible: &[String],
    eligible_models: &[RouterCatalogItem],
    alias: Option<&str>,
) -> RouterSelection {
    match ready_eligible {
        [] => RouterSelection::Offline,
        [single] => RouterSelection::Selected(single.clone()),
        many => {
            let Some(alias) = alias else {
                return RouterSelection::Unknown;
            };
            let mut alias_matches = Vec::new();
            let mut id_matches = Vec::new();
            for item in eligible_models {
                if !many.iter().any(|ready| ready == &item.id) {
                    continue;
                }
                if item.aliases.iter().any(|candidate| candidate == alias)
                    && !alias_matches
                        .iter()
                        .any(|existing: &String| existing == &item.id)
                {
                    alias_matches.push(item.id.clone());
                }
                if item.id == alias
                    && !id_matches
                        .iter()
                        .any(|existing: &String| existing == &item.id)
                {
                    id_matches.push(item.id.clone());
                }
            }
            let mapped = if !alias_matches.is_empty() {
                alias_matches
            } else {
                id_matches
            };
            match mapped.as_slice() {
                [target] => RouterSelection::Selected(target.clone()),
                _ => RouterSelection::Unknown,
            }
        }
    }
}

#[cfg(test)]
pub(super) fn select_router_model(
    running: &RunningPayload,
    models: Option<Result<&RouterModelsPayload, FetchError>>,
    alias: Option<&str>,
    allowed: &[String],
    excluded: &[String],
) -> RouterSelection {
    let running_copy = RunningPayload {
        running: running
            .running
            .iter()
            .map(|entry| RunningEntry {
                model: entry.model.clone(),
                state: entry.state.clone(),
            })
            .collect(),
    };
    let Some(Ok(payload)) = models else {
        let mut ready = Vec::new();
        for entry in &running_copy.running {
            if entry.state.trim() != "ready" {
                continue;
            }
            let model = entry.model.trim();
            if !is_safe_router_model(model) {
                return RouterSelection::Unknown;
            }
            if is_model_eligible(model, allowed, excluded)
                && !ready.iter().any(|existing: &String| existing == model)
            {
                ready.push(model.to_owned());
            }
        }
        if ready.is_empty() {
            return RouterSelection::Offline;
        }
        if models.is_none() && allowed.is_empty() && excluded.is_empty() && alias.is_none() {
            return match ready.as_slice() {
                [single] => RouterSelection::Selected(single.clone()),
                _ => RouterSelection::Unknown,
            };
        }
        return match (ready.as_slice(), alias) {
            ([single], Some(alias))
                if allowed.is_empty() && excluded.is_empty() && single == alias =>
            {
                RouterSelection::Selected(single.clone())
            }
            _ => RouterSelection::Unknown,
        };
    };
    match build_router_snapshot(running_copy, payload, alias, allowed, excluded) {
        RouterInspection::Offline => RouterSelection::Offline,
        RouterInspection::Unknown => RouterSelection::Unknown,
        RouterInspection::Ready(snap) => snap.active_selection,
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
        if let Some(profile) = reasoning_disable_profile(model) {
            if profile.reasoning_effort_none {
                self.body
                    .insert("reasoning_effort".to_owned(), json!("none"));
            }
            if profile.disable_chat_template_thinking {
                self.body.insert(
                    "chat_template_kwargs".to_owned(),
                    json!({"enable_thinking": false}),
                );
            }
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
    Ok(parse_chat(body, Some(model))?.0.for_model(model))
}

fn parse_chat(
    body: Value,
    pinned_model: Option<&str>,
) -> Result<(PreparedChat, Option<String>), P100Error> {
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
    let mut client_model = None;
    if let Some(value) = object.remove("model") {
        let model = value.as_str().ok_or(P100Error::Invalid)?;
        match pinned_model {
            Some(expected) if model != expected => return Err(P100Error::ModelNotAvailable),
            None if !is_valid_model(model) => return Err(P100Error::Invalid),
            _ => {}
        }
        client_model = Some(model.to_owned());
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
    Ok((
        PreparedChat {
            body: prepared,
            stream,
        },
        client_model,
    ))
}

fn token_limit(value: &Value) -> Result<u64, P100Error> {
    let limit = value.as_u64().ok_or(P100Error::Invalid)?;
    if limit == 0 {
        return Err(P100Error::Invalid);
    }
    Ok(limit.min(MAX_OUTPUT_TOKENS))
}

fn reasoning_disable_profile(model: &str) -> Option<ReasoningDisableProfile> {
    VERIFIED_REASONING_MODELS
        .iter()
        .copied()
        .find(|profile| profile.model == model)
}

fn upstream_error(status: StatusCode, response: &reqwest::Response) -> P100Error {
    match status {
        StatusCode::TOO_MANY_REQUESTS => P100Error::Quota(Some(upstream_retry_after(response))),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => P100Error::Invalid,
        StatusCode::CONFLICT => P100Error::Busy(DEFAULT_BUSY_RETRY_SECS),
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
#[derive(Clone, Copy)]
pub(crate) struct RouterTestOptions<'a> {
    pub(crate) alias: Option<&'a str>,
    pub(crate) allowed_models: &'a [&'a str],
    pub(crate) excluded_models: &'a [&'a str],
    pub(crate) swap_policy: SwapPolicy,
    pub(crate) swap_cooldown: Duration,
    pub(crate) swap_timeout: Duration,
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
        Self::router_with_options_for_tests(
            base,
            RouterTestOptions {
                alias,
                allowed_models: &[],
                excluded_models: &[],
                swap_policy: SwapPolicy::Deny,
                swap_cooldown: Duration::from_secs(DEFAULT_SWAP_COOLDOWN_SECS),
                swap_timeout: Duration::from_secs(DEFAULT_SWAP_TIMEOUT_SECS),
            },
        )
    }

    /// Router-mode constructor with explicit allow/exclude lists and swap policy.
    #[allow(dead_code)]
    pub(crate) fn router_with_options_for_tests(
        base: &str,
        options: RouterTestOptions<'_>,
    ) -> Arc<Self> {
        if options.alias.is_some_and(|alias| !is_valid_model(alias))
            || options
                .allowed_models
                .iter()
                .any(|model| !is_safe_router_model(model))
            || options
                .excluded_models
                .iter()
                .any(|model| !is_safe_router_model(model))
        {
            return Self::disabled();
        }
        match Upstream::new(base, None) {
            Ok(upstream) => Self::with_mode(
                Mode::Router(Box::new(RouterBackend {
                    upstream,
                    alias: options.alias.map(str::to_owned),
                    allowed_models: options
                        .allowed_models
                        .iter()
                        .map(|model| (*model).to_owned())
                        .collect(),
                    excluded_models: options
                        .excluded_models
                        .iter()
                        .map(|model| (*model).to_owned())
                        .collect(),
                    swap_policy: options.swap_policy,
                    swap_cooldown: options.swap_cooldown,
                    swap_timeout: options.swap_timeout,
                    swap: SwapCoordinator::default(),
                })),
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
        self.active.load(Ordering::SeqCst)
    }
}
