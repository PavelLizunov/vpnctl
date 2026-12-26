use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Client, Method, Response, StatusCode, Url};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use vpnctl_core::valid_serverspace_id as valid_id;
use zeroize::Zeroizing;

const BASE: &str = "https://api.serverspace.io/api/v1/";
const TOKEN_FILE: &str = "VPNCTLD_SERVERSPACE_TOKEN_FILE";
const PROJECT_ID: &str = "VPNCTLD_SERVERSPACE_PROJECT_ID";
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

// The price endpoint quotes a monthly equivalent. Serverspace charges for
// running resources in 10-minute intervals.
const CHARGE_INTERVAL_MINUTES: u32 = 10;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum Error {
    #[error("Configure the Serverspace token file and project ID.")]
    NotConfigured,
    #[error("The Serverspace token file could not be read.")]
    CredentialFile,
    #[error("The Serverspace API key or project ID is invalid.")]
    InvalidCredential,
    #[error("The Serverspace API key belongs to a different project.")]
    ProjectMismatch,
    #[error("The Serverspace project is blocked.")]
    ProjectBlocked,
    #[error("The Serverspace project has no positive balance for the paid quote.")]
    InsufficientFunds,
    #[error("The Serverspace API connection failed.")]
    Transport,
    #[error("The Serverspace API response exceeded its size limit.")]
    BodyLimit,
    #[error("Serverspace returned an unexpected response.")]
    Response,
    #[error("Serverspace returned HTTP {0}.")]
    Http(StatusCode),
    #[error("The selected Serverspace location, image, or configuration is unavailable.")]
    ProfileUnavailable,
    #[error("The Serverspace order name or SSH key is invalid.")]
    InvalidOrder,
    #[error("Serverspace did not confirm one exact SSH public key.")]
    SshKeyMismatch,
    #[error("The Serverspace resource ID is invalid.")]
    InvalidId,
    #[error("Serverspace returned a conflicting resource or task identity.")]
    ResourceMismatch,
    #[error("Serverspace reports backup service or recovery data for this server.")]
    RecoveryData,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum CreateError {
    #[error("{0}")]
    Rejected(Error),
    #[error("Serverspace did not confirm the create result. Reconcile the saved attempt.")]
    Ambiguous,
}

pub(crate) struct Api {
    http: Client,
    base: Url,
    project_id: i32,
    credential_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Project {
    pub(crate) id: i32,
    pub(crate) currency: String,
    pub(crate) balance: String,
    pub(crate) active: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct Location {
    pub(super) id: String,
    pub(super) system_volume_min: Option<i32>,
    pub(super) volume_max: Option<i32>,
    pub(super) bandwidth_min: Option<i32>,
    pub(super) bandwidth_max: Option<i32>,
    pub(super) cpu_quantity_options: Option<Vec<i32>>,
    pub(super) ram_size_options: Option<Vec<i32>>,
    #[serde(default)]
    allow_creating_servers: bool,
    #[serde(default)]
    allow_public_network: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct Image {
    pub(super) id: String,
    pub(super) os_version: Option<String>,
    location_id: Option<String>,
    #[serde(rename = "type")]
    os_type: String,
    architecture: String,
    #[serde(default)]
    allow_ssh_keys: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Profile {
    pub(crate) location_id: String,
    pub(crate) image_id: String,
    pub(crate) cpu: i32,
    pub(crate) ram_mb: i32,
    pub(crate) boot_mb: i32,
    pub(crate) bandwidth_mbps: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(crate) struct Quote {
    pub(crate) month_equivalent: String,
    pub(crate) currency: String,
    pub(crate) charge_interval_minutes: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Submission {
    pub(crate) task_id: String,
    pub(crate) server_id: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Task {
    pub(crate) id: String,
    pub(crate) server_id: Option<String>,
    pub(crate) location_id: Option<String>,
    pub(crate) kind: String,
    pub(crate) state: TaskState,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(crate) enum TaskState {
    New,
    InProgress,
    Completed,
    Failed,
    Canceled,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Server {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
    location_id: Option<String>,
    image_id: Option<String>,
    cpu: Option<i32>,
    ram_mb: Option<i32>,
    pub(crate) login: Option<String>,
    #[serde(default)]
    pub(crate) state: ServerState,
    pub(crate) is_power_on: Option<bool>,
    pub(crate) ssh_key_ids: Option<Vec<i32>>,
    application_ids: Option<Vec<String>>,
    #[serde(
        default,
        rename = "application_installations",
        deserialize_with = "has_items"
    )]
    has_application_installations: bool,
    #[serde(default, rename = "tags", deserialize_with = "has_items")]
    has_tags: bool,
    affinity_group_id: Option<IgnoredAny>,
    volumes: Option<Vec<Volume>>,
    nics: Option<Vec<Nic>>,
}

#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
pub(crate) enum ServerState {
    New,
    Active,
    Busy,
    Blocked,
    #[default]
    #[serde(other)]
    Unknown,
}

#[derive(Debug)]
pub(crate) struct ServerListing {
    pub(crate) servers: Vec<Server>,
    pub(crate) complete: bool,
}

#[derive(Debug, Deserialize)]
struct Volume {
    name: Option<String>,
    size_mb: Option<i32>,
    #[serde(
        default,
        rename = "sector_size",
        deserialize_with = "is_default_sector"
    )]
    default_sector: bool,
}

#[derive(Debug, Deserialize)]
struct Nic {
    network_type: Option<String>,
    ip_address: Option<String>,
    bandwidth_mbps: Option<i32>,
}

impl Nic {
    fn public_ipv4(&self) -> Option<Ipv4Addr> {
        if self.network_type.as_deref() != Some("PublicShared") {
            return None;
        }
        let ip: Ipv4Addr = self.ip_address.as_deref()?.parse().ok()?;
        let [a, b, c, d] = ip.octets();
        let reserved = matches!(
            (a, b, c),
            (0 | 127 | 240..=255, _, _)
                | (100, 64..=127, _)
                | (192, 0, 2)
                | (192, 88, 99)
                | (198, 18 | 19, _)
                | (198, 51, 100)
                | (203, 0, 113)
        );
        let protocol_assignment = (a, b, c) == (192, 0, 0) && !matches!(d, 9 | 10);
        (!reserved
            && !protocol_assignment
            && !ip.is_private()
            && !ip.is_link_local()
            && !ip.is_multicast())
        .then_some(ip)
    }
}

impl Server {
    pub(crate) fn public_ipv4(&self) -> Option<Ipv4Addr> {
        let mut addresses = self.nics.as_ref()?.iter().filter_map(Nic::public_ipv4);
        let ip = addresses.next()?;
        addresses.next().is_none().then_some(ip)
    }

    /// Reconciliation by name requires the entire ordered profile to be visible.
    /// Completion still requires a detail read and pinned deploy-key login.
    pub(crate) fn matches_order(
        &self,
        profile: &Profile,
        name: &str,
        ssh_key_id: i32,
    ) -> Option<bool> {
        let ([boot], [nic]) = (self.volumes.as_deref()?, self.nics.as_deref()?) else {
            return Some(false);
        };
        Some(
            self.name.as_deref()? == name
                && self.location_id.as_deref()? == profile.location_id
                && self.image_id.as_deref()? == profile.image_id
                && self.cpu? == profile.cpu
                && self.ram_mb? == profile.ram_mb
                && self.ssh_key_ids.as_deref()? == [ssh_key_id]
                && self.application_ids.as_ref().is_none_or(Vec::is_empty)
                && boot.name.as_deref()? == "boot"
                && boot.size_mb? == profile.boot_mb
                && nic.network_type.as_deref()? == "PublicShared"
                && nic.bandwidth_mbps? == profile.bandwidth_mbps,
        )
    }

    pub(crate) fn replacement_profile(&self) -> Option<Profile> {
        let ([boot], [nic]) = (self.volumes.as_deref()?, self.nics.as_deref()?) else {
            return None;
        };
        let location_id = self.location_id.as_deref().filter(|id| valid_id(id))?;
        let image_id = self.image_id.as_deref().filter(|id| valid_id(id))?;
        if !valid_id(&self.id)
            || self.has_tags
            || self.affinity_group_id.is_some()
            || self.has_application_installations
            || self
                .application_ids
                .as_ref()
                .is_some_and(|ids| !ids.is_empty())
            || boot.name.as_deref() != Some("boot")
            || !boot.default_sector
            || nic.network_type.as_deref() != Some("PublicShared")
        {
            return None;
        }
        Some(Profile {
            location_id: location_id.to_owned(),
            image_id: image_id.to_owned(),
            cpu: self.cpu.filter(|cpu| *cpu > 0)?,
            ram_mb: self.ram_mb.filter(|ram| *ram > 0)?,
            boot_mb: boot.size_mb.filter(|size| *size > 0)?,
            bandwidth_mbps: nic.bandwidth_mbps.filter(|bandwidth| *bandwidth > 0)?,
        })
    }
}

// Additional profile fields are only used to decide replacement eligibility.
// Keep malformed values ineligible without affecting first-order read-back.
fn has_items<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    let field = <&RawValue>::deserialize(deserializer)?;
    Ok(
        !serde_json::from_str::<Option<Vec<IgnoredAny>>>(field.get())
            .is_ok_and(|items| items.is_none_or(|items| items.is_empty())),
    )
}

fn is_default_sector<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(<&RawValue>::deserialize(deserializer)?.get() == "512")
}

impl Profile {
    fn price_body(&self) -> Value {
        json!({
            "location_id": self.location_id,
            "image_id": self.image_id,
            "cpu": self.cpu,
            "ram_mb": self.ram_mb,
            "volumes": [{"size_mb": self.boot_mb}],
            "networks": [{"bandwidth_mbps": self.bandwidth_mbps}],
        })
    }

    fn create_body(&self, name: &str, ssh_key_id: i32) -> Value {
        json!({
            "location_id": self.location_id,
            "image_id": self.image_id,
            "cpu": self.cpu,
            "ram_mb": self.ram_mb,
            "volumes": [{"name": "boot", "size_mb": self.boot_mb}],
            "networks": [{"bandwidth_mbps": self.bandwidth_mbps}],
            "name": name,
            "ssh_key_ids": [ssh_key_id],
            "applications": [],
            "tags": [],
            "backup": null,
        })
    }
}

impl Api {
    pub(crate) async fn from_env() -> Result<Self, Error> {
        let path = std::env::var_os(TOKEN_FILE).ok_or(Error::NotConfigured)?;
        let project_id = std::env::var(PROJECT_ID)
            .map_err(|_| Error::NotConfigured)?
            .trim()
            .parse()
            .map_err(|_| Error::InvalidCredential)?;
        let token = tokio::task::spawn_blocking(move || read_token(Path::new(&path)))
            .await
            .map_err(|_| Error::CredentialFile)??;
        Self::connect(
            Url::parse(BASE).map_err(|_| Error::InvalidCredential)?,
            token.trim(),
            project_id,
            true,
        )
        .await
    }

    async fn connect(
        base: Url,
        token: &str,
        project_id: i32,
        https_only: bool,
    ) -> Result<Self, Error> {
        if project_id <= 0
            || token.is_empty()
            || token.len() > MAX_TOKEN_BYTES
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(Error::InvalidCredential);
        }
        let mut api_key = HeaderValue::from_str(token).map_err(|_| Error::InvalidCredential)?;
        api_key.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", api_key);
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let http = vpnctl_http::client_builder()
            .map_err(|_| Error::Transport)?
            .https_only(https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(12))
            .default_headers(headers)
            .build()
            .map_err(|_| Error::Transport)?;
        let api = Self {
            http,
            base,
            project_id,
            credential_id: format!("{:x}", Sha256::digest(token.as_bytes())),
        };
        api.project().await?;
        Ok(api)
    }

    pub(crate) fn credential_id(&self) -> &str {
        &self.credential_id
    }

    pub(crate) fn project_id(&self) -> i32 {
        self.project_id
    }

    pub(crate) async fn project(&self) -> Result<Project, Error> {
        #[derive(Deserialize)]
        struct WireProject {
            id: i32,
            currency: String,
            balance: Box<RawValue>,
            state: String,
        }

        #[derive(Deserialize)]
        struct Envelope {
            project: WireProject,
        }

        let response: Envelope = self.get(&["project"], &[]).await?;
        let project = response.project;
        if project.id != self.project_id {
            return Err(Error::ProjectMismatch);
        }
        if project.currency.len() != 3 || !project.currency.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(Error::Response);
        }
        let active = match project.state.as_str() {
            "Active" => true,
            "Blocked" => false,
            _ => return Err(Error::Response),
        };
        Ok(Project {
            id: project.id,
            currency: project.currency,
            balance: decimal(&project.balance)?,
            active,
        })
    }

    pub(super) async fn locations(&self) -> Result<Vec<Location>, Error> {
        #[derive(Deserialize)]
        struct Envelope {
            locations: Vec<Location>,
        }

        let response: Envelope = self.get(&["locations"], &[]).await?;
        unique_ids(
            response
                .locations
                .iter()
                .map(|location| location.id.as_str()),
        )?;
        Ok(response
            .locations
            .into_iter()
            .filter(|location| location.allow_creating_servers && location.allow_public_network)
            .collect())
    }

    pub(super) async fn images(&self, location_id: &str) -> Result<Vec<Image>, Error> {
        #[derive(Deserialize)]
        struct Envelope {
            images: Vec<Image>,
        }

        if !valid_id(location_id) {
            return Err(Error::InvalidId);
        }
        let response: Envelope = self
            .get(&["images"], &[("location_id", location_id)])
            .await?;
        let images: Vec<_> = response
            .images
            .into_iter()
            .filter(|image| {
                image.allow_ssh_keys
                    && image.architecture == "X64"
                    && image.os_type == "Debian"
                    && image.location_id.as_deref() == Some(location_id)
                    && image.os_version.as_deref().is_some_and(|version| {
                        matches!(version.split('.').next(), Some("12" | "13"))
                    })
            })
            .collect();
        unique_ids(images.iter().map(|image| image.id.as_str()))?;
        Ok(images)
    }

    async fn validate_profile(&self, profile: &Profile) -> Result<(), Error> {
        fn fits(value: i32, min: Option<i32>, max: Option<i32>) -> bool {
            value > 0
                && min.is_none_or(|min| min == 0 || value >= min)
                && max.is_none_or(|max| max == 0 || value <= max)
        }

        let location = self
            .locations()
            .await?
            .into_iter()
            .find(|location| location.id == profile.location_id)
            .ok_or(Error::ProfileUnavailable)?;
        if profile.cpu <= 0
            || profile.ram_mb <= 0
            || !location
                .cpu_quantity_options
                .is_some_and(|options| options.contains(&profile.cpu))
            || !location
                .ram_size_options
                .is_some_and(|options| options.contains(&profile.ram_mb))
            || !fits(
                profile.boot_mb,
                location.system_volume_min,
                location.volume_max,
            )
            || !fits(
                profile.bandwidth_mbps,
                location.bandwidth_min,
                location.bandwidth_max,
            )
            || profile.bandwidth_mbps % 10 != 0
            || !self
                .images(&profile.location_id)
                .await?
                .iter()
                .any(|image| image.id == profile.image_id)
        {
            return Err(Error::ProfileUnavailable);
        }
        Ok(())
    }

    pub(crate) async fn quote(&self, profile: &Profile) -> Result<Quote, Error> {
        #[derive(Deserialize)]
        struct Price {
            price: Box<RawValue>,
        }

        let project = self.project().await?;
        if !project.active {
            return Err(Error::ProjectBlocked);
        }
        self.validate_profile(profile).await?;
        let response = self
            .post(&["servers", "price"], profile.price_body())
            .await?;
        let price: Price = decode(response, StatusCode::OK).await?;
        let month_equivalent = decimal(&price.price)?;
        if month_equivalent.starts_with('-') {
            return Err(Error::Response);
        }
        if month_equivalent != "0" && (project.balance == "0" || project.balance.starts_with('-')) {
            return Err(Error::InsufficientFunds);
        }
        Ok(Quote {
            month_equivalent,
            currency: project.currency,
            charge_interval_minutes: CHARGE_INTERVAL_MINUTES,
        })
    }

    pub(crate) async fn ensure_ssh_key(&self, name: &str, public_key: &str) -> Result<i32, Error> {
        #[derive(Deserialize)]
        struct Envelope {
            ssh_keys: Vec<SshKey>,
        }

        if !valid_order_name(name) || !valid_public_key(public_key) {
            return Err(Error::InvalidOrder);
        }
        let keys: Envelope = self.get(&["ssh-keys"], &[]).await?;
        let mut ids = HashSet::new();
        if keys
            .ssh_keys
            .iter()
            .any(|key| key.id <= 0 || !ids.insert(key.id))
        {
            return Err(Error::SshKeyMismatch);
        }
        let mut matches = keys
            .ssh_keys
            .into_iter()
            .filter(|key| key.public_key.as_deref() == Some(public_key));
        if let Some(key) = matches.next() {
            return if matches.next().is_none() {
                Ok(key.id)
            } else {
                Err(Error::SshKeyMismatch)
            };
        }

        let response = self
            .post(
                &["ssh-keys"],
                json!({"name": name, "public_key": public_key}),
            )
            .await?;
        let key: SshKey = decode(response, StatusCode::CREATED).await?;
        if key.id <= 0 || ids.contains(&key.id) {
            return Err(Error::SshKeyMismatch);
        }
        match key.public_key.as_deref() {
            Some(bytes) if bytes == public_key => Ok(key.id),
            Some(_) => Err(Error::SshKeyMismatch),
            None => {
                #[derive(Deserialize)]
                struct KeyEnvelope {
                    ssh_key: SshKey,
                }

                let id = key.id.to_string();
                let readback: KeyEnvelope = self.get(&["ssh-keys", &id], &[]).await?;
                if readback.ssh_key.id != key.id
                    || readback.ssh_key.public_key.as_deref() != Some(public_key)
                {
                    return Err(Error::SshKeyMismatch);
                }
                Ok(key.id)
            }
        }
    }

    /// Invoke once, after durably recording the intent with this exact attempt
    /// name, configuration and SSH key. An ambiguous result needs read-back.
    pub(crate) async fn create(
        &self,
        profile: &Profile,
        name: &str,
        ssh_key_id: i32,
    ) -> Result<Submission, CreateError> {
        validate_order_identity(name, ssh_key_id)?;
        let project = self.project().await.map_err(CreateError::Rejected)?;
        if !project.active {
            return Err(CreateError::Rejected(Error::ProjectBlocked));
        }
        self.validate_profile(profile)
            .await
            .map_err(CreateError::Rejected)?;
        self.submit_confirmed_create(profile, name, ssh_key_id)
            .await
    }

    /// The caller has verified the project and exact profile immediately before
    /// persisting the order intent. Send the single POST without another preflight.
    pub(crate) async fn submit_confirmed_create(
        &self,
        profile: &Profile,
        name: &str,
        ssh_key_id: i32,
    ) -> Result<Submission, CreateError> {
        #[derive(Deserialize)]
        struct TaskRef {
            task_id: String,
            server_id: Option<String>,
        }

        validate_order_identity(name, ssh_key_id)?;
        let response = self
            .post(&["servers"], profile.create_body(name, ssh_key_id))
            .await
            .map_err(|_| CreateError::Ambiguous)?;
        match response.status() {
            StatusCode::CREATED => {}
            status @ (StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::TOO_MANY_REQUESTS) => {
                return Err(CreateError::Rejected(Error::Http(status)));
            }
            _ => return Err(CreateError::Ambiguous),
        }
        let result: TaskRef = decode(response, StatusCode::CREATED)
            .await
            .map_err(|_| CreateError::Ambiguous)?;
        if !valid_id(&result.task_id) || result.server_id.as_deref().is_some_and(|id| !valid_id(id))
        {
            return Err(CreateError::Ambiguous);
        }
        Ok(Submission {
            task_id: result.task_id,
            server_id: result.server_id,
        })
    }

    pub(crate) async fn task(&self, id: &str) -> Result<Option<Task>, Error> {
        #[derive(Deserialize)]
        struct Resource {
            #[serde(rename = "type")]
            kind: Option<String>,
            id: Option<String>,
        }

        #[derive(Deserialize)]
        struct WireTask {
            id: String,
            server_id: Option<String>,
            location_id: Option<String>,
            #[serde(rename = "type")]
            kind: String,
            is_completed: TaskState,
            resources: Option<Vec<Resource>>,
        }

        #[derive(Deserialize)]
        struct Envelope {
            task: WireTask,
        }

        let Some(Envelope { task }) = self.detail(&["tasks", id], id).await? else {
            return Ok(None);
        };
        if task.id != id {
            return Err(Error::ResourceMismatch);
        }
        let mut server_id = task.server_id;
        for resource in task.resources.into_iter().flatten() {
            if resource
                .kind
                .as_deref()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("server"))
            {
                let resource_id = resource.id.ok_or(Error::Response)?;
                if server_id.as_ref().is_some_and(|id| id != &resource_id) {
                    return Err(Error::ResourceMismatch);
                }
                server_id = Some(resource_id);
            }
        }
        if server_id.as_deref().is_some_and(|id| !valid_id(id)) {
            return Err(Error::ResourceMismatch);
        }
        Ok(Some(Task {
            id: task.id,
            server_id,
            location_id: task.location_id,
            kind: task.kind,
            state: task.is_completed,
        }))
    }

    pub(crate) async fn server(&self, id: &str) -> Result<Option<Server>, Error> {
        #[derive(Deserialize)]
        struct Envelope {
            server: Server,
        }

        let response: Option<Envelope> = self.detail(&["servers", id], id).await?;
        let server = response.map(|envelope| envelope.server);
        if server.as_ref().is_some_and(|server| server.id != id) {
            return Err(Error::ResourceMismatch);
        }
        Ok(server)
    }

    pub(crate) async fn servers(&self) -> Result<ServerListing, Error> {
        // Pagination or an unexpected envelope prevents an absence claim.
        #[derive(Deserialize)]
        struct Envelope {
            servers: Vec<Server>,
            #[serde(flatten)]
            extra: std::collections::HashMap<String, serde::de::IgnoredAny>,
        }

        let response = self.request(Method::GET, &["servers"], &[], None).await?;
        let paginated = has_pagination(response.headers());
        let response: Envelope = decode(response, StatusCode::OK).await?;
        unique_ids(response.servers.iter().map(|server| server.id.as_str()))
            .map_err(|_| Error::ResourceMismatch)?;
        Ok(ServerListing {
            complete: !paginated && response.extra.is_empty(),
            servers: response.servers,
        })
    }

    pub(crate) async fn verify_no_recovery_data(&self, id: &str) -> Result<(), Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Backup {
            enabled: bool,
            schedule: Option<IgnoredAny>,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RestorePoints {
            #[serde(deserialize_with = "Deserialize::deserialize")]
            restore_points: Option<Vec<IgnoredAny>>,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Snapshots {
            #[serde(deserialize_with = "Deserialize::deserialize")]
            snapshots: Option<Vec<IgnoredAny>>,
        }

        if !valid_id(id) {
            return Err(Error::InvalidId);
        }
        let backup: Backup = self.recovery_detail(&["servers", id, "backup"]).await?;
        if backup.enabled || backup.schedule.is_some() {
            return Err(Error::RecoveryData);
        }
        let restore_points: RestorePoints = self
            .recovery_detail(&["servers", id, "backup", "restore-points"])
            .await?;
        if restore_points
            .restore_points
            .is_some_and(|items| !items.is_empty())
        {
            return Err(Error::RecoveryData);
        }
        let snapshots: Snapshots = self.recovery_detail(&["servers", id, "snapshots"]).await?;
        if snapshots.snapshots.is_some_and(|items| !items.is_empty()) {
            return Err(Error::RecoveryData);
        }
        Ok(())
    }

    async fn recovery_detail<T: DeserializeOwned>(&self, path: &[&str]) -> Result<T, Error> {
        let response = self.request(Method::GET, path, &[], None).await?;
        if response.status() == StatusCode::OK && has_pagination(response.headers()) {
            return Err(Error::Response);
        }
        let JsonObject(data) = decode(response, StatusCode::OK).await?;
        Ok(data)
    }

    /// Send one removal request. A 404 still requires caller read-back.
    pub(crate) async fn delete(&self, id: &str) -> Result<Option<String>, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TaskRef {
            task_id: String,
        }

        if !valid_id(id) {
            return Err(Error::InvalidId);
        }
        let response = self
            .request(
                Method::DELETE,
                &["servers", id],
                &[("return_task", "true")],
                None,
            )
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let JsonObject(task): JsonObject<TaskRef> = decode(response, StatusCode::OK).await?;
        if !valid_id(&task.task_id) {
            return Err(Error::Response);
        }
        Ok(Some(task.task_id))
    }

    async fn detail<T: DeserializeOwned>(
        &self,
        path: &[&str],
        id: &str,
    ) -> Result<Option<T>, Error> {
        if !valid_id(id) {
            return Err(Error::InvalidId);
        }
        let response = self.request(Method::GET, path, &[], None).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        decode(response, StatusCode::OK).await.map(Some)
    }

    async fn get<T: DeserializeOwned>(
        &self,
        path: &[&str],
        query: &[(&str, &str)],
    ) -> Result<T, Error> {
        let response = self.request(Method::GET, path, query, None).await?;
        decode(response, StatusCode::OK).await
    }

    async fn post(&self, path: &[&str], body: Value) -> Result<Response, Error> {
        self.request(Method::POST, path, &[], Some(body)).await
    }

    async fn request(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Response, Error> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| Error::InvalidId)?
            .pop_if_empty()
            .extend(path.iter().copied());
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query.iter().copied());
        }
        let mut request = self.http.request(method, url);
        if let Some(body) = body {
            request = request
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_string());
        }
        request.send().await.map_err(|_| Error::Transport)
    }

    #[cfg(test)]
    pub(crate) async fn fixture(base: Url, token: &str, project_id: i32) -> Result<Self, Error> {
        Self::connect(base, token, project_id, false).await
    }
}

fn has_pagination(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        matches!(
            name.as_str(),
            "link"
                | "content-range"
                | "x-pagination"
                | "x-page"
                | "x-per-page"
                | "x-next-page"
                | "x-total-count"
                | "x-total-pages"
        )
    })
}

fn read_token(path: &Path) -> Result<Zeroizing<String>, Error> {
    if !path.is_absolute() {
        return Err(Error::CredentialFile);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::CredentialFile)?;
    let metadata = file.metadata().map_err(|_| Error::CredentialFile)?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::CredentialFile);
    }
    let mut token = Zeroizing::new(String::new());
    file.take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_string(&mut token)
        .map_err(|_| Error::CredentialFile)?;
    if token.len() > MAX_TOKEN_BYTES {
        return Err(Error::InvalidCredential);
    }
    Ok(token)
}

#[derive(Deserialize)]
struct SshKey {
    id: i32,
    public_key: Option<String>,
}

struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Serde also accepts positional arrays for derived structs.
        let raw = <&RawValue>::deserialize(deserializer)?.get();
        if !raw.starts_with('{') {
            return Err(serde::de::Error::custom("expected a JSON object"));
        }
        serde_json::from_str(raw)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

async fn decode<T: DeserializeOwned>(
    mut response: Response,
    expected: StatusCode,
) -> Result<T, Error> {
    if response.status() != expected {
        return Err(Error::Http(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_BODY_BYTES as u64)
    {
        return Err(Error::BodyLimit);
    }
    // Server responses can contain account passwords. Only deserialize the
    // allowed fields and clear the wire buffer on exit.
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transport)? {
        if chunk.len() > MAX_BODY_BYTES - body.len() {
            return Err(Error::BodyLimit);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| Error::Response)
}

fn unique_ids<'a>(ids: impl Iterator<Item = &'a str>) -> Result<(), Error> {
    let mut seen = HashSet::new();
    for id in ids {
        if !valid_id(id) || !seen.insert(id) {
            return Err(Error::Response);
        }
    }
    Ok(())
}

fn validate_order_identity(name: &str, ssh_key_id: i32) -> Result<(), CreateError> {
    if !valid_order_name(name) || ssh_key_id <= 0 {
        return Err(CreateError::Rejected(Error::InvalidOrder));
    }
    Ok(())
}

fn valid_order_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_public_key(public_key: &str) -> bool {
    use base64::Engine as _;

    if public_key.len() > 4096
        || !public_key
            .bytes()
            .all(|b| b == b' ' || b.is_ascii_graphic())
    {
        return false;
    }
    let Some((algorithm, data)) = public_key.split_once(' ') else {
        return false;
    };
    if !matches!(
        algorithm,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
    ) {
        return false;
    }
    let Some(encoded) = data.split_ascii_whitespace().next() else {
        return false;
    };
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .is_ok_and(|key| {
            let algorithm_length = (algorithm.len() as u32).to_be_bytes();
            key.len() > algorithm.len() + 4
                && key.starts_with(&algorithm_length)
                && key[4..].starts_with(algorithm.as_bytes())
        })
}

// Read the original JSON number to avoid merging close prices through binary
// floating point. Normalize equivalent spellings for storage and fingerprints.
fn decimal(raw: &RawValue) -> Result<String, Error> {
    let raw = raw.get();
    if raw.len() > 96
        || !raw
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
    {
        return Err(Error::Response);
    }
    let negative = raw.starts_with('-');
    let raw = raw.trim_start_matches('-');
    let (mantissa, exponent) = match raw.split_once(['e', 'E']) {
        Some((mantissa, exp)) => (mantissa, exp.parse::<i32>().map_err(|_| Error::Response)?),
        None => (raw, 0),
    };
    if !(-64..=64).contains(&exponent) {
        return Err(Error::Response);
    }
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{integer}{fraction}");
    let point = integer.len() as i32 + exponent;
    let (integer, fraction) = if point <= 0 {
        (
            "0".to_owned(),
            format!("{}{digits}", "0".repeat((-point) as usize)),
        )
    } else if point as usize >= digits.len() {
        (
            format!("{digits}{}", "0".repeat(point as usize - digits.len())),
            String::new(),
        )
    } else {
        let (integer, fraction) = digits.split_at(point as usize);
        (integer.to_owned(), fraction.to_owned())
    };
    let integer = integer.trim_start_matches('0');
    let fraction = fraction.trim_end_matches('0');
    let sign = if negative && !(integer.is_empty() && fraction.is_empty()) {
        "-"
    } else {
        ""
    };
    let integer = if integer.is_empty() { "0" } else { integer };
    if fraction.is_empty() {
        Ok(format!("{sign}{integer}"))
    } else {
        Ok(format!("{sign}{integer}.{fraction}"))
    }
}

#[cfg(test)]
#[path = "serverspace_tests.rs"]
mod tests;
