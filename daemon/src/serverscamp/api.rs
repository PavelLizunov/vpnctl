use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, anyhow, bail, ensure};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::provider_first_vps::serverspace as vstack;

pub(crate) mod clouding;
pub(super) use clouding::Profile as CloudingProfile;

const BASE: &str = "https://platform.serverscamp.com/api/v1";
const CLOUDING_BASE: &str = "https://api.clouding.io";
const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provider {
    ServersCamp,
    Clouding,
    Serverspace,
}

impl Provider {
    pub(super) fn supports_auto_gateway(self) -> bool {
        matches!(self, Self::ServersCamp | Self::Clouding | Self::Serverspace)
    }

    pub(crate) fn from_hoster(hoster: &str) -> Option<Self> {
        if hoster.eq_ignore_ascii_case("serverscamp") {
            Some(Self::ServersCamp)
        } else if hoster.eq_ignore_ascii_case("clouding")
            || hoster.eq_ignore_ascii_case("clouding.io")
        {
            Some(Self::Clouding)
        } else if hoster.eq_ignore_ascii_case("serverspace")
            || hoster.eq_ignore_ascii_case("serverspace.io")
        {
            Some(Self::Serverspace)
        } else {
            None
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ServersCamp => "ServersCamp",
            Self::Clouding => "Clouding",
            Self::Serverspace => "Serverspace",
        }
    }

    pub(super) fn valid_id(self, id: &str) -> bool {
        match self {
            Self::ServersCamp => vpnctl_crypto::is_valid_uuid(id),
            Self::Clouding => clouding::valid_id(id),
            Self::Serverspace => vpnctl_core::valid_serverspace_id(id),
        }
    }
}

pub(super) struct Api {
    pub(super) provider: Provider,
    backend: Backend,
    credential_id: String,
}

enum Backend {
    Legacy { http: Client, base: String },
    Serverspace(vstack::Api),
}

#[derive(Deserialize)]
pub(super) struct Vps {
    #[serde(rename = "vps_uuid")]
    pub(super) id: String,
    pub(super) name: String,
    pub(super) plan_id: String,
    pub(super) image: String,
    pub(super) status: String,
    pub(super) ipv4: Option<Ipv4Addr>,
    #[serde(skip)]
    pub(super) disk_gb: Option<u32>,
    #[serde(skip)]
    pub(super) clouding: Option<CloudingProfile>,
    #[serde(skip)]
    pub(super) serverspace: Option<vstack::Server>,
}

impl From<vstack::Server> for Vps {
    fn from(server: vstack::Server) -> Self {
        use vstack::ServerState;
        let status = match (&server.state, server.is_power_on) {
            (ServerState::Active, Some(true)) => "running",
            (ServerState::Active, Some(false)) => "stopped",
            (ServerState::New | ServerState::Busy, _) => "creating",
            (ServerState::Blocked, _) => "error",
            _ => "unknown",
        };
        let (plan_id, image) = server
            .replacement_profile()
            .map(|profile| (profile.location_id, profile.image_id))
            .unwrap_or_default();
        Self {
            id: server.id.clone(),
            name: server.name.clone().unwrap_or_default(),
            plan_id,
            image,
            status: status.into(),
            ipv4: server.public_ipv4(),
            disk_gb: None,
            clouding: None,
            serverspace: Some(server),
        }
    }
}

pub(super) struct Quote {
    pub(super) monthly_eur: f64,
    pub(super) hourly_eur: Option<f64>,
}

#[derive(Clone, Deserialize, serde::Serialize)]
#[serde(untagged)]
pub(super) enum SshKeyId {
    ServersCamp(u64),
    Clouding(String),
    Serverspace { serverspace: i32 },
}

pub(super) struct Order {
    pub(super) id: String,
    pub(super) action_id: Option<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum ActionStatus {
    Pending,
    InProgress,
    Completed,
    Errored,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CreateError {
    Quota,
    Stock,
    Funds,
    InvalidName,
    Ambiguous,
    Rejected,
}

impl std::fmt::Display for CreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Quota => "The provider reports that the account has no available VPS slot.",
            Self::Stock => "The provider reports that the VPS plan is out of stock.",
            Self::Funds => "The provider requires more account balance for this order.",
            Self::InvalidName => "ServersCamp rejected the VPS name.",
            Self::Ambiguous => {
                "The provider did not confirm the result. Resume to reconcile the same order."
            }
            Self::Rejected => "The provider rejected the order. Check the API access and plan.",
        })
    }
}

impl std::error::Error for CreateError {}

#[derive(Deserialize)]
#[serde(untagged)]
enum List<T> {
    Wrapped { items: Vec<T> },
    Array(Vec<T>),
}

impl<T> List<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::Wrapped { items } | Self::Array(items) => items,
        }
    }
}

#[derive(Deserialize)]
struct SshKey {
    id: u64,
    #[serde(alias = "key", default)]
    public_key: String,
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> anyhow::Result<T> {
    serde_json::from_slice(body)
        .map_err(|_| anyhow!("ServersCamp returned an unexpected response."))
}

fn detail_path(id: &str) -> anyhow::Result<String> {
    ensure!(
        vpnctl_crypto::is_valid_uuid(id),
        "ServersCamp VPS identifier is invalid."
    );
    Ok(format!("/vps/{id}"))
}

fn classify(status: StatusCode, body: &[u8]) -> CreateError {
    if status == StatusCode::PAYMENT_REQUIRED {
        return CreateError::Funds;
    }
    if status == StatusCode::BAD_REQUEST
        && serde_json::from_slice::<Value>(body).is_ok_and(|response| {
            response["detail"].as_str()
                == Some(
                    "Name: 3 to 24 lowercase letters, digits and hyphens, starting with a letter.",
                )
        })
    {
        return CreateError::InvalidName;
    }
    if matches!(status, StatusCode::FORBIDDEN | StatusCode::CONFLICT) {
        let reason = String::from_utf8_lossy(body).to_ascii_lowercase();
        return if [
            "vps_limit_reached",
            "vps_quota_exceeded",
            "vps limit reached",
            "virtual private servers limit reached",
            "vps limit of the account is reached",
            "vps quota exceeded",
        ]
        .into_iter()
        .any(|message| reason.contains(message))
        {
            CreateError::Quota
        } else if status == StatusCode::FORBIDDEN {
            CreateError::Rejected
        } else if reason.contains("stock") || reason.contains("capacity") {
            CreateError::Stock
        } else {
            CreateError::Ambiguous
        };
    }
    if status.is_server_error()
        || matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
        )
    {
        CreateError::Ambiguous
    } else {
        CreateError::Rejected
    }
}

impl Api {
    pub(super) fn new(provider: Provider, token: &str) -> anyhow::Result<Self> {
        let mut headers = HeaderMap::new();
        let (auth_header, auth_value, base) = match provider {
            Provider::ServersCamp => {
                ensure!(
                    token.starts_with("sc_"),
                    "ServersCamp API token is invalid."
                );
                (AUTHORIZATION, format!("Bearer {token}"), BASE)
            }
            Provider::Clouding => {
                ensure!(!token.is_empty(), "Clouding API key is empty.");
                (
                    reqwest::header::HeaderName::from_static("x-api-key"),
                    token.to_owned(),
                    CLOUDING_BASE,
                )
            }
            Provider::Serverspace => bail!("Serverspace requires a configured project."),
        };
        let mut auth =
            HeaderValue::from_str(&auth_value).context("Provider credential is invalid.")?;
        auth.set_sensitive(true);
        headers.insert(auth_header, auth);
        headers.insert(
            reqwest::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        let mut builder = vpnctl_http::client_builder()?
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(12))
            .default_headers(headers);
        if provider == Provider::Clouding {
            // Clouding catalog responses can stall on a reused connection.
            builder = builder
                .pool_max_idle_per_host(0)
                .retry(reqwest::retry::never());
        }
        Ok(Self {
            provider,
            backend: Backend::Legacy {
                http: builder
                    .build()
                    .map_err(|_| anyhow!("The provider HTTPS client could not be initialized."))?,
                base: base.into(),
            },
            credential_id: super::stage::digest(token),
        })
    }

    pub(super) fn from_serverspace(api: vstack::Api) -> Self {
        Self {
            provider: Provider::Serverspace,
            credential_id: format!("{}:{}", api.project_id(), api.credential_id()),
            backend: Backend::Serverspace(api),
        }
    }

    pub(super) fn serverspace(&self) -> anyhow::Result<&vstack::Api> {
        match &self.backend {
            Backend::Serverspace(api) => Ok(api),
            Backend::Legacy { .. } => bail!("The replacement requires a Serverspace project."),
        }
    }

    pub(super) fn credential_id(&self) -> &str {
        &self.credential_id
    }

    #[cfg(test)]
    pub(super) fn fixture(address: std::net::SocketAddr) -> anyhow::Result<Self> {
        Self::fixture_for(Provider::ServersCamp, address)
    }

    #[cfg(test)]
    pub(super) fn fixture_for(
        provider: Provider,
        address: std::net::SocketAddr,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            provider,
            backend: Backend::Legacy {
                http: vpnctl_http::client_builder()?
                    .no_proxy()
                    .retry(reqwest::retry::never())
                    .timeout(Duration::from_secs(3))
                    .build()?,
                base: format!("http://{address}"),
            },
            credential_id: "fixture-credential".into(),
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> anyhow::Result<(StatusCode, Vec<u8>)> {
        let Backend::Legacy { http, base } = &self.backend else {
            bail!("This provider operation requires ServersCamp or Clouding.");
        };
        let mut request = http.request(method, format!("{base}{path}"));
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&body)?);
        }
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| anyhow!("{} API connection failed.", self.provider.name()))?;
        let status = response.status();
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow!("{} API response was interrupted.", self.provider.name()))?
        {
            ensure!(
                data.len() + chunk.len() <= MAX_BODY,
                "{} API response exceeded its limit.",
                self.provider.name()
            );
            data.extend_from_slice(&chunk);
        }
        Ok((status, data))
    }

    async fn read<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let (status, data) = self.send(Method::GET, path, None, None).await?;
        ensure!(
            status.is_success(),
            "{} API read returned HTTP {}.",
            self.provider.name(),
            status.as_u16()
        );
        serde_json::from_slice(&data)
            .map_err(|_| anyhow!("{} returned an unexpected response.", self.provider.name()))
    }

    pub(super) async fn list(&self) -> anyhow::Result<Vec<Vps>> {
        match self.provider {
            Provider::Clouding => clouding::list(self).await,
            Provider::ServersCamp => Ok(self.read::<List<Vps>>("/vps").await?.into_vec()),
            Provider::Serverspace => {
                let listing = self.serverspace()?.servers().await?;
                ensure!(
                    listing.complete,
                    "Serverspace returned an incomplete VPS list."
                );
                Ok(listing.servers.into_iter().map(Vps::from).collect())
            }
        }
    }

    pub(super) async fn get(&self, id: &str) -> anyhow::Result<Option<Vps>> {
        match self.provider {
            Provider::Clouding => return clouding::get(self, id).await,
            Provider::Serverspace => {
                return Ok(self.serverspace()?.server(id).await?.map(Vps::from));
            }
            Provider::ServersCamp => {}
        }
        let (status, data) = self
            .send(Method::GET, &detail_path(id)?, None, None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure!(
            status.is_success(),
            "ServersCamp VPS lookup returned HTTP {}.",
            status.as_u16()
        );
        let vm: Vps = parse(&data)?;
        ensure!(
            vm.id == id,
            "ServersCamp returned a different VPS identifier."
        );
        Ok(Some(vm))
    }

    pub(super) async fn preflight(
        &self,
        plan: &str,
        image: &str,
        profile: Option<&CloudingProfile>,
    ) -> anyhow::Result<Quote> {
        if self.provider == Provider::Clouding {
            return clouding::quote(
                self,
                plan,
                image,
                profile.context("Clouding source settings are incomplete.")?,
                true,
            )
            .await;
        }
        #[derive(Deserialize)]
        struct Plan {
            id: String,
            price_monthly: f64,
        }
        #[derive(Deserialize)]
        struct Image {
            id: String,
        }
        #[derive(Deserialize)]
        struct Summary {
            paid_balance_eur: f64,
        }
        let (plans, images, stock, summary) = tokio::try_join!(
            self.read::<List<Plan>>("/vps/plans"),
            self.read::<List<Image>>("/vps/images"),
            self.read::<Value>("/vps/stock"),
            self.read::<Summary>("/vps/summary"),
        )?;
        let monthly_eur = plans
            .into_vec()
            .into_iter()
            .find(|item| item.id == plan)
            .map(|item| item.price_monthly)
            .filter(|price| price.is_finite() && *price > 0.0)
            .context("The existing ServersCamp VPS plan could not be quoted.")?;
        ensure!(
            images.into_vec().iter().any(|entry| entry.id == image),
            "The existing VPS image is unavailable."
        );
        ensure!(
            matches!(stock["items"][plan].as_str(), Some("in" | "low")),
            "The VPS plan is out of stock."
        );
        ensure!(
            summary.paid_balance_eur.is_finite() && summary.paid_balance_eur >= monthly_eur,
            "ServersCamp requires enough balance for a full month of the plan."
        );
        Ok(Quote {
            monthly_eur,
            hourly_eur: None,
        })
    }

    pub(super) async fn ssh_key(&self, public_key: &str) -> anyhow::Result<SshKeyId> {
        let parts = |value: &str| {
            value
                .split_ascii_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let normalized = parts(public_key);
        if self.provider == Provider::Serverspace {
            let serverspace = self
                .serverspace()?
                .ensure_ssh_key("vpnctl-deploy", &normalized)
                .await?;
            return Ok(SshKeyId::Serverspace { serverspace });
        }
        if self.provider == Provider::Clouding {
            return clouding::ssh_key(self, &normalized)
                .await
                .map(SshKeyId::Clouding);
        }
        ensure!(
            normalized.starts_with("ssh-ed25519 "),
            "The deploy public key is not Ed25519."
        );
        let keys = self.read::<List<SshKey>>("/ssh-keys").await?.into_vec();
        if let Some(key) = keys.iter().find(|key| parts(&key.public_key) == normalized) {
            return Ok(SshKeyId::ServersCamp(key.id));
        }
        let (status, data) = self
            .send(
                Method::POST,
                "/ssh-keys",
                Some(json!({
                    "name": "vpnctl-deploy",
                    "public_key": normalized,
                })),
                None,
            )
            .await?;
        if status.is_success() {
            let key: SshKey = parse(&data)?;
            return Ok(SshKeyId::ServersCamp(key.id));
        }
        let keys = self.read::<List<SshKey>>("/ssh-keys").await?.into_vec();
        keys.into_iter()
            .find(|key| parts(&key.public_key) == normalized)
            .map(|key| SshKeyId::ServersCamp(key.id))
            .with_context(|| {
                format!(
                    "ServersCamp could not register the controller deploy key (HTTP {}).",
                    status.as_u16()
                )
            })
    }

    pub(super) async fn create(&self, job: &super::Job) -> Result<Order, CreateError> {
        let ssh_key = job.ssh_key.as_ref().ok_or(CreateError::Rejected)?;
        let ssh_key = match (self.provider, ssh_key) {
            (Provider::Clouding, SshKeyId::Clouding(id)) => {
                let profile = job.clouding.as_ref().ok_or(CreateError::Rejected)?;
                return clouding::create(self, &job.name, &job.plan, &job.image, profile, id).await;
            }
            (Provider::ServersCamp, SshKeyId::ServersCamp(id)) => id,
            _ => return Err(CreateError::Rejected),
        };
        let (status, data) = self
            .send(
                Method::POST,
                "/vps",
                Some(json!({
                    "name": job.name, "plan_id": job.plan, "image": job.image, "backups": false,
                    "ssh_key_ids": [ssh_key],
                })),
                Some(&job.create_key),
            )
            .await
            .map_err(|_| CreateError::Ambiguous)?;
        if !status.is_success() {
            return Err(classify(status, &data));
        }
        #[derive(Deserialize)]
        struct Ordered {
            vps_uuid: String,
        }
        parse::<Ordered>(&data)
            .ok()
            .map(|order| order.vps_uuid)
            .filter(|id| vpnctl_crypto::is_valid_uuid(id))
            .map(|id| Order {
                id,
                action_id: None,
            })
            .ok_or(CreateError::Ambiguous)
    }

    pub(super) async fn action_status(
        &self,
        id: &str,
        kind: &str,
        server_id: &str,
    ) -> anyhow::Result<Option<ActionStatus>> {
        ensure!(
            self.provider == Provider::Clouding,
            "Provider action lookup is unsupported."
        );
        clouding::action_status(self, id, kind, server_id).await
    }

    pub(super) async fn delete_action_since(
        &self,
        server_id: &str,
        requested_at: i64,
        previously_failed: &[String],
    ) -> anyhow::Result<Option<(String, ActionStatus)>> {
        ensure!(
            self.provider == Provider::Clouding,
            "Provider action lookup is unsupported."
        );
        clouding::delete_action_since(self, server_id, requested_at, previously_failed).await
    }

    pub(super) async fn delete(&self, id: &str) -> anyhow::Result<Option<String>> {
        match self.provider {
            Provider::Clouding => return clouding::delete(self, id).await,
            Provider::Serverspace => return Ok(self.serverspace()?.delete(id).await?),
            Provider::ServersCamp => {}
        }
        let (status, _) = self
            .send(Method::DELETE, &detail_path(id)?, None, None)
            .await?;
        if status == StatusCode::CONFLICT {
            bail!("ServersCamp reports that the VPS is busy. Resume once the provider finishes.");
        }
        ensure!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "ServersCamp VPS deletion returned HTTP {}.",
            status.as_u16()
        );
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_conflicts_distinguish_stock_from_slot_quota_and_ambiguity() {
        assert_eq!(
            classify(StatusCode::CONFLICT, b"VPS limit reached"),
            CreateError::Quota
        );
        assert_eq!(
            classify(StatusCode::CONFLICT, b"out of stock"),
            CreateError::Stock
        );
        assert_eq!(classify(StatusCode::CONFLICT, b""), CreateError::Ambiguous);
        let exhausted = br#"{"detail":"Virtual private servers limit reached (1/1)."}"#;
        assert_eq!(
            classify(StatusCode::CONFLICT, exhausted),
            CreateError::Quota
        );
        assert_eq!(
            classify(
                StatusCode::FORBIDDEN,
                br#"{"message":"Rate limit exceeded"}"#
            ),
            CreateError::Rejected
        );
        assert_eq!(
            classify(StatusCode::CONFLICT, b"IP address quota exceeded"),
            CreateError::Ambiguous
        );
        assert_eq!(
            classify(StatusCode::FORBIDDEN, b"Forbidden"),
            CreateError::Rejected
        );
        assert_eq!(
            classify(StatusCode::PAYMENT_REQUIRED, b""),
            CreateError::Funds
        );
        assert!(detail_path("../../vps").is_err());
    }

    #[test]
    fn bad_request_without_the_name_error_is_a_generic_rejection() {
        let other = br#"{"detail":"Invalid SSH key."}"#;
        assert_eq!(
            classify(StatusCode::BAD_REQUEST, other),
            CreateError::Rejected
        );
    }
}
