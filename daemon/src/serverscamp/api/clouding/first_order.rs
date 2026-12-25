use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::provider_first_vps::Offer;
use crate::provider_first_vps::order::{
    AccountIdentity, CloudingFirewall, Observation, OrderApproval, OrderProvider, OrderQuote,
    OrderRequest, ProviderIds, ProviderKind, ProviderResource, StepError, SubmitError,
};
use crate::provider_first_vps::platform::{
    clouding_bootstrap_path, clouding_public_key, deploy_public_key,
};
use crate::wizard_bootstrap::authorized_key_push_cmd;

use super::{
    Action, ActionStatus, Api as RawApi, Cost, CreateError, Created, Image, Limit, Profile,
    SERVERS, Server, Values, classify, decode, detail_path, endpoint, find_key, normalize_status,
    pages, rsa_key, ssh_key, valid_id, volume,
};
use crate::serverscamp::{CLOUDING_TOKEN_FILE, Provider};

const LOCATION: &str = "Barcelona";
const FIREWALLS: &str = "/v1/firewalls";
const MAX_TOKEN_BYTES: u64 = 4096;
const LISTING_TIMEOUT: Duration = Duration::from_secs(36);

const FLAVORS: [Flavor; 2] = [
    Flavor {
        id: "0.5x1",
        vcpu_millis: 500,
        ram_mib: 1024,
    },
    Flavor {
        id: "1x2",
        vcpu_millis: 1000,
        ram_mib: 2048,
    },
];

#[derive(Clone, Copy)]
struct Flavor {
    id: &'static str,
    vcpu_millis: u32,
    ram_mib: u32,
}

impl Flavor {
    fn from_request(request: &OrderRequest) -> Result<Self, StepError> {
        FLAVORS
            .into_iter()
            .find(|flavor| {
                request.vcpu_millis == flavor.vcpu_millis && request.ram_mib == flavor.ram_mib
            })
            .ok_or(StepError::ProfileUnavailable)
    }
}

#[derive(Deserialize)]
struct CatalogImage {
    #[serde(flatten)]
    image: Image,
    name: String,
}

impl CatalogImage {
    fn supports_order(&self) -> bool {
        let mut words = self.name.split_ascii_whitespace();
        words
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("debian"))
            && words
                .next()
                .is_some_and(|version| version.split('.').next() == Some("12"))
            && matches!(
                self.image.access_methods.ssh_key.as_str(),
                "optional" | "required"
            )
            && matches!(
                self.image.access_methods.password.as_str(),
                "optional" | "not-supported"
            )
    }
}

#[derive(Deserialize)]
struct ListingFlavor {
    id: String,
    #[serde(rename = "vCores")]
    vcores: f64,
    #[serde(rename = "ramGb")]
    ram_gb: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VolumeSize {
    storage_type: String,
    size_gb: u32,
}

struct Catalog {
    images: Vec<CatalogImage>,
    flavors: Vec<ListingFlavor>,
    volumes: Vec<VolumeSize>,
}

impl Catalog {
    fn has_flavor(&self, flavor: Flavor) -> bool {
        self.flavors.iter().any(|listed| {
            listed.id == flavor.id
                && listed.vcores == f64::from(flavor.vcpu_millis) / 1000.0
                && listed.ram_gb == f64::from(flavor.ram_mib) / 1024.0
        })
    }

    fn has_disk(&self, disk: u32) -> bool {
        self.volumes
            .iter()
            .any(|volume| volume.storage_type == "ssd" && volume.size_gb == disk)
    }

    fn smallest_image_and_disk(&self) -> Option<(&CatalogImage, u32)> {
        self.images
            .iter()
            .filter(|image| image.supports_order())
            .flat_map(|image| {
                self.volumes
                    .iter()
                    .filter(move |volume| {
                        volume.storage_type == "ssd"
                            && volume.size_gb >= 5.max(image.image.minimum_size_gb)
                            && volume.size_gb <= u32::MAX / 1024
                    })
                    .map(move |volume| (image, volume.size_gb))
            })
            .min_by(|(a, a_disk), (b, b_disk)| {
                a_disk.cmp(b_disk).then_with(|| a.image.id.cmp(&b.image.id))
            })
    }

    fn supports(&self, request: &OrderRequest, flavor: Flavor, disk: u32) -> bool {
        self.has_flavor(flavor)
            && self.has_disk(disk)
            && self.images.iter().any(|image| {
                image.image.id == request.image
                    && image.supports_order()
                    && disk >= image.image.minimum_size_gb
            })
    }
}

#[derive(Deserialize)]
struct Firewall {
    id: String,
    name: String,
    description: Option<String>,
    rules: Option<Vec<FirewallRule>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FirewallRule {
    source_ip: String,
    protocol: String,
    port_range_min: Option<u16>,
    port_range_max: Option<u16>,
    enabled: bool,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct NormalizedRule {
    source: String,
    protocol: String,
    min_port: Option<u16>,
    max_port: Option<u16>,
    enabled: bool,
}

impl FirewallRule {
    fn normalize(&self) -> Option<NormalizedRule> {
        let source = self.source_ip.trim();
        let (address, prefix) = source.split_once('/').unwrap_or((source, ""));
        let ip: IpAddr = address.parse().ok()?;
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = if source.contains('/') {
            prefix.parse::<u8>().ok().filter(|n| *n <= bits)?
        } else {
            bits
        };
        let network = match ip {
            IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(
                u32::from(ip) & u32::MAX.checked_shl(u32::from(bits - prefix)).unwrap_or(0),
            )),
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(
                u128::from(ip) & u128::MAX.checked_shl(u32::from(bits - prefix)).unwrap_or(0),
            )),
        };
        let protocol = self.protocol.trim().to_ascii_lowercase();
        let protocol = match protocol.parse::<u8>() {
            Ok(6) => "tcp".to_owned(),
            Ok(17) => "udp".to_owned(),
            Ok(number) => number.to_string(),
            Err(_) if !protocol.is_empty() => protocol,
            Err(_) => return None,
        };
        if self.port_range_min > self.port_range_max {
            return None;
        }
        Some(NormalizedRule {
            source: format!("{network}/{prefix}"),
            protocol,
            min_port: self.port_range_min,
            max_port: self.port_range_max,
            enabled: self.enabled,
        })
    }
}

impl Firewall {
    fn is_default(&self) -> bool {
        matches!(
            self.name.trim().to_ascii_lowercase().as_str(),
            "default" | "default firewall" | "default public firewall"
        )
    }

    fn approval(&self) -> Result<CloudingFirewall, StepError> {
        if !valid_id(&self.id) || !self.is_default() {
            return Err(StepError::ResourceMismatch);
        }
        let mut rules: Vec<_> = self
            .rules
            .as_ref()
            .ok_or(StepError::Unavailable)?
            .iter()
            .map(FirewallRule::normalize)
            .collect::<Option<_>>()
            .ok_or(StepError::ResourceMismatch)?;
        if !rules.iter().any(|rule| {
            rule.enabled
                && rule.source == "0.0.0.0/0"
                && rule.protocol == "tcp"
                && matches!((rule.min_port, rule.max_port), (Some(min), Some(max)) if min <= 22 && max >= 22)
        }) {
            return Err(StepError::ResourceMismatch);
        }
        rules.sort_unstable();
        // Attachments change as servers are created and are outside the firewall policy.
        let policy = serde_json::to_vec(&(
            self.name.trim(),
            self.description.as_deref().unwrap_or_default().trim(),
            rules,
        ))
        .map_err(|_| StepError::Unavailable)?;
        Ok(CloudingFirewall {
            id: self.id.clone(),
            revision: format!("{:x}", Sha256::digest(policy)),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerDetail {
    #[serde(flatten)]
    server: Server,
    ssh_key_id: Option<String>,
}

#[derive(Deserialize)]
struct NamedServer {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ServerRead {
    Detail(Box<ServerDetail>),
    Identified(NamedServer),
}

pub(crate) struct Api(RawApi);

impl Api {
    pub(crate) async fn from_env() -> Result<Self, StepError> {
        let path = std::env::var_os(CLOUDING_TOKEN_FILE)
            .map(PathBuf::from)
            .ok_or(StepError::CredentialUnavailable)?;
        tokio::task::spawn_blocking(move || {
            let metadata = path
                .symlink_metadata()
                .map_err(|_| StepError::CredentialUnavailable)?;
            if !path.is_absolute()
                || !metadata.is_file()
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(StepError::CredentialUnavailable);
            }
            let mut token = Zeroizing::new(String::new());
            std::fs::File::open(path)
                .and_then(|file| file.take(MAX_TOKEN_BYTES + 1).read_to_string(&mut token))
                .map_err(|_| StepError::CredentialUnavailable)?;
            if token.len() as u64 > MAX_TOKEN_BYTES {
                return Err(StepError::CredentialUnavailable);
            }
            RawApi::new(Provider::Clouding, token.trim())
                .map(Self)
                .map_err(|_| StepError::CredentialUnavailable)
        })
        .await
        .map_err(|_| StepError::CredentialUnavailable)?
    }

    async fn catalog(&self) -> Result<Catalog, StepError> {
        #[derive(Deserialize)]
        struct Images {
            images: Vec<CatalogImage>,
        }

        #[derive(Deserialize)]
        struct Flavors {
            flavors: Vec<ListingFlavor>,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Volumes {
            volume_sizes: Vec<VolumeSize>,
        }

        // The shared paginator validates opaque IDs. Map catalog keys to that alphabet.
        let flavors = pages(
            &self.0,
            "/v1/sizes/flavors",
            |page: Flavors| {
                page.flavors
                    .into_iter()
                    .map(|flavor| (URL_SAFE_NO_PAD.encode(&flavor.id), flavor))
                    .collect()
            },
            |(key, _)| key.as_str(),
        );
        let volumes = pages(
            &self.0,
            "/v1/sizes/volumes",
            |page: Volumes| {
                page.volume_sizes
                    .into_iter()
                    .map(|size| (format!("{}-{}", size.storage_type, size.size_gb), size))
                    .collect()
            },
            |(key, _)| key.as_str(),
        );
        let images = pages(
            &self.0,
            "/v1/images",
            |page: Images| page.images,
            |entry| &entry.image.id,
        );
        let (images, flavors, volumes) =
            tokio::try_join!(images, flavors, volumes).map_err(|_| StepError::Unavailable)?;
        Ok(Catalog {
            images,
            flavors: flavors.into_iter().map(|(_, flavor)| flavor).collect(),
            volumes: volumes.into_iter().map(|(_, size)| size).collect(),
        })
    }

    pub(crate) async fn offers(&self) -> Result<Vec<Offer>, StepError> {
        let catalog = self.catalog().await?;
        let Some((_, disk)) = catalog.smallest_image_and_disk() else {
            return Ok(Vec::new());
        };
        Ok(FLAVORS
            .into_iter()
            .filter(|flavor| catalog.has_flavor(*flavor))
            .map(|flavor| Offer {
                id: flavor.id.into(),
                label: format!(
                    "{LOCATION} · Debian 12 · {} vCPU · {} GiB RAM · {disk} GB SSD",
                    f64::from(flavor.vcpu_millis) / 1000.0,
                    flavor.ram_mib / 1024
                ),
            })
            .collect())
    }

    pub(crate) async fn prepare(
        &self,
        offer_id: &str,
    ) -> Result<(OrderRequest, OrderQuote), StepError> {
        let flavor = FLAVORS
            .into_iter()
            .find(|flavor| flavor.id == offer_id)
            .ok_or(StepError::ProfileUnavailable)?;
        let (catalog, firewall) = tokio::try_join!(self.catalog(), self.default_firewall())?;
        let (image, disk) = catalog
            .smallest_image_and_disk()
            .filter(|_| catalog.has_flavor(flavor))
            .ok_or(StepError::ProfileUnavailable)?;
        let quote = self.price(flavor, &image.image.id, disk).await?;
        let public_key = clouding_public_key(&clouding_bootstrap_path()?).await?;
        let key_id = ssh_key(&self.0, &public_key)
            .await
            .map_err(|_| StepError::CredentialUnavailable)?;
        let request = OrderRequest {
            location: LOCATION.into(),
            image: image.image.id.clone(),
            vcpu_millis: flavor.vcpu_millis,
            ram_mib: flavor.ram_mib,
            boot_mib: disk * 1024,
            bandwidth_mbps: None,
            clouding_firewall: Some(firewall),
            ssh_key_id: key_id,
        };
        Ok((request, quote))
    }

    fn account_identity(&self) -> AccountIdentity {
        // The Clouding API exposes account limits and scopes reads to the key.
        let credential = self.0.credential_id();
        AccountIdentity {
            account: format!("clouding:{credential}"),
            credential_fingerprint: credential.into(),
        }
    }

    fn verify_identity(&self, approval: &OrderApproval) -> Result<(), StepError> {
        if approval.provider != ProviderKind::Clouding {
            return Err(StepError::ProviderMismatch);
        }
        if approval.identity != self.account_identity() {
            return Err(StepError::AccountChanged);
        }
        Ok(())
    }

    async fn default_firewall(&self) -> Result<CloudingFirewall, StepError> {
        let firewalls = pages(
            &self.0,
            FIREWALLS,
            |page: Values<Firewall>| page.values,
            |firewall| &firewall.id,
        )
        .await
        .map_err(|_| StepError::Unavailable)?;
        let mut defaults = firewalls.iter().filter(|firewall| firewall.is_default());
        let firewall = defaults.next().ok_or(StepError::ProfileUnavailable)?;
        if defaults.next().is_some() {
            return Err(StepError::ProfileUnavailable);
        }
        self.firewall(&firewall.id)
            .await?
            .ok_or(StepError::Unavailable)?
            .approval()
            .map_err(|issue| match issue {
                StepError::ResourceMismatch => StepError::ProfileUnavailable,
                issue => issue,
            })
    }

    async fn firewall(&self, id: &str) -> Result<Option<Firewall>, StepError> {
        let result: Option<Firewall> = self.get(&format!("{FIREWALLS}/{id}")).await?;
        if result.as_ref().is_some_and(|firewall| firewall.id != id) {
            return Err(StepError::ResourceMismatch);
        }
        Ok(result)
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>, StepError> {
        let (status, body) = self
            .0
            .send(Method::GET, path, None, None)
            .await
            .map_err(|_| StepError::Unavailable)?;
        match status {
            StatusCode::OK => decode(&body).map(Some).map_err(|_| StepError::Unavailable),
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(read_error(status, &body)),
        }
    }

    async fn price(&self, flavor: Flavor, image: &str, disk: u32) -> Result<OrderQuote, StepError> {
        let limit: Limit = self
            .get("/v1/account/limits/server")
            .await?
            .ok_or(StepError::Unavailable)?;
        limit
            .check()
            .map_err(|error| match error.downcast_ref::<CreateError>() {
                Some(CreateError::Quota) => StepError::ProfileUnavailable,
                _ => StepError::Unavailable,
            })?;
        let (status, body) = self
            .0
            .send(
                Method::POST,
                "/v1/servers/cost",
                Some(json!({
                    "flavorId": flavor.id,
                    "volume": volume(image, disk),
                    "backupPreferences": null,
                    "isArchived": false,
                })),
                None,
            )
            .await
            .map_err(|_| StepError::Unavailable)?;
        if status != StatusCode::OK {
            return Err(read_error(status, &body));
        }
        let cost: Cost = decode(&body).map_err(|_| StepError::Unavailable)?;
        if !cost.price_per_hour.is_finite() || cost.price_per_hour <= 0.0 {
            return Err(StepError::Unavailable);
        }
        Ok(OrderQuote {
            amount: cost.price_per_hour.to_string(),
            currency: "EUR".into(),
            interval: "hourly".into(),
        })
    }

    async fn verify_firewall(&self, expected: &CloudingFirewall) -> Result<bool, StepError> {
        let Some(firewall) = self.firewall(&expected.id).await? else {
            return Ok(false);
        };
        match firewall.approval() {
            Ok(current) if current == *expected => Ok(true),
            Err(StepError::Unavailable) => Ok(false),
            _ => Err(StepError::ResourceMismatch),
        }
    }

    async fn send_order(
        &self,
        request: &OrderRequest,
        flavor: Flavor,
        profile: &Profile,
        name: &str,
        user_data: &str,
    ) -> Result<ProviderIds, SubmitError> {
        let (status, body) = self
            .0
            .send(
                Method::POST,
                SERVERS,
                Some(json!({
                    "name": name,
                    "hostname": profile.hostname,
                    "flavorId": flavor.id,
                    "accessConfiguration": {"sshKeyId": request.ssh_key_id},
                    "volume": volume(&request.image, profile.disk_gb),
                    "enableStrictAntiDDoSFiltering": profile.strict_ddos,
                    "backupPreferences": profile.backups,
                    "userData": user_data,
                    "vpcs": [],
                    "publicPortFirewallIds": profile.firewall_ids,
                })),
                None,
            )
            .await
            .map_err(|_| SubmitError::Ambiguous)?;
        if status != StatusCode::ACCEPTED {
            return Err(match classify(status, &body) {
                CreateError::Ambiguous => SubmitError::Ambiguous,
                CreateError::Funds => SubmitError::Rejected(StepError::InsufficientFunds),
                _ if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
                    SubmitError::Rejected(StepError::CredentialUnavailable)
                }
                _ => SubmitError::Rejected(StepError::Rejected),
            });
        }
        let order = decode::<Created>(&body)
            .map_err(|_| SubmitError::Ambiguous)?
            .order(name, flavor.id, &request.image, profile.disk_gb)
            .map_err(|_| SubmitError::Ambiguous)?;
        Ok(ProviderIds {
            resource_id: Some(order.id),
            action_id: order.action_id,
        })
    }
}

fn read_error(status: StatusCode, body: &[u8]) -> StepError {
    match classify(status, body) {
        CreateError::Funds => StepError::InsufficientFunds,
        _ if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => {
            StepError::CredentialUnavailable
        }
        _ if matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ) =>
        {
            StepError::ProfileUnavailable
        }
        _ => StepError::Unavailable,
    }
}

fn request_parts(request: &OrderRequest) -> Result<(Flavor, u32, &CloudingFirewall), StepError> {
    let flavor = Flavor::from_request(request)?;
    let disk = request.boot_mib / 1024;
    if request.location != LOCATION
        || !valid_id(&request.image)
        || request.bandwidth_mbps.is_some()
        || disk < 5
        || !request.boot_mib.is_multiple_of(1024)
    {
        return Err(StepError::ProfileUnavailable);
    }
    if !valid_id(&request.ssh_key_id) {
        return Err(StepError::SshKeyChanged);
    }
    let firewall = request
        .clouding_firewall
        .as_ref()
        .filter(|firewall| {
            valid_id(&firewall.id)
                && firewall.revision.len() == 64
                && firewall
                    .revision
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
        })
        .ok_or(StepError::ProfileUnavailable)?;
    Ok((flavor, disk, firewall))
}

fn first_boot_script(key: &str, expected_fingerprint: &str) -> Result<String, StepError> {
    let mut fields = key.split_ascii_whitespace();
    if fields.next() != Some("ssh-ed25519") {
        return Err(StepError::SshKeyChanged);
    }
    let blob = fields.next().ok_or(StepError::SshKeyChanged)?;
    let decoded = STANDARD
        .decode(blob)
        .map_err(|_| StepError::SshKeyChanged)?;
    const ED25519_HEADER: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
    if decoded.len() != ED25519_HEADER.len() + 32 || !decoded.starts_with(ED25519_HEADER) {
        return Err(StepError::SshKeyChanged);
    }
    let fingerprint = STANDARD_NO_PAD.encode(Sha256::digest(&decoded));
    if expected_fingerprint.strip_prefix("SHA256:") != Some(fingerprint.as_str()) {
        return Err(StepError::SshKeyChanged);
    }
    let command = authorized_key_push_cmd(&format!("ssh-ed25519 {blob}"));
    Ok(format!("#!/bin/sh\nexport HOME=/root\n{command}\n"))
}

fn observe_detail(
    detail: &ServerDetail,
    request: &OrderRequest,
    attempt_name: &str,
    id: &str,
) -> Result<Option<Ipv4Addr>, StepError> {
    let (flavor, disk, firewall) = request_parts(request)?;
    let server = &detail.server;
    if server.id != id
        || server.name != attempt_name
        || server
            .hostname
            .as_deref()
            .is_some_and(|hostname| hostname != attempt_name)
        || server.image.id != request.image
        || server.flavor != flavor.id
        || server.volume_size_gb != disk
        || detail
            .ssh_key_id
            .as_ref()
            .is_some_and(|key| key != &request.ssh_key_id)
        || server
            .features
            .as_ref()
            .is_some_and(|features| !features.is_empty())
        || server
            .vpc_ports
            .as_ref()
            .is_some_and(|ports| !ports.is_empty())
        || server
            .private_ip
            .as_deref()
            .is_some_and(|ip| !ip.is_empty())
        || server.backup_preferences.is_some()
        || server.public_ports.len() > 1
    {
        return Err(StepError::ResourceMismatch);
    }
    let [port] = &server.public_ports[..] else {
        return Ok(None);
    };
    if port.firewalls.as_ref().is_some_and(
        |firewalls| !matches!(&firewalls[..], [attached] if attached.id == firewall.id),
    ) {
        return Err(StepError::ResourceMismatch);
    }
    if port.ip_address.is_empty() {
        return Ok(None);
    }
    let address = endpoint(&server.public_ports)
        .filter(|ip| {
            let [a, b, ..] = ip.octets();
            a != 0
                && a < 240
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 198 && matches!(b, 18 | 19))
                && !ip.is_documentation()
        })
        .ok_or(StepError::ResourceMismatch)?;
    if normalize_status(&server.status, server.power_state.as_deref()) != "running"
        || server.hostname.is_none()
        || server.features.is_none()
        || server.vpc_ports.is_none()
        || detail.ssh_key_id.is_none()
        || port.firewalls.is_none()
    {
        return Ok(None);
    }
    Ok(Some(address))
}

#[async_trait]
impl OrderProvider for Api {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Clouding
    }

    async fn identity(&self) -> Result<AccountIdentity, StepError> {
        Ok(self.account_identity())
    }

    async fn quote(&self, request: &OrderRequest) -> Result<OrderQuote, StepError> {
        let (flavor, disk, firewall) = request_parts(request)?;
        let (catalog, current, public_key) =
            tokio::try_join!(self.catalog(), self.default_firewall(), async {
                clouding_public_key(&clouding_bootstrap_path()?).await
            },)?;
        if current != *firewall {
            return Err(StepError::QuoteChanged);
        }
        if !catalog.supports(request, flavor, disk) {
            return Err(StepError::ProfileUnavailable);
        }
        let blob = rsa_key(&public_key).ok_or(StepError::SshKeyChanged)?;
        if find_key(&self.0, blob)
            .await
            .map_err(|_| StepError::Unavailable)?
            .as_deref()
            != Some(request.ssh_key_id.as_str())
        {
            return Err(StepError::SshKeyChanged);
        }
        self.price(flavor, &request.image, disk).await
    }

    async fn submit(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
    ) -> Result<ProviderIds, SubmitError> {
        self.verify_identity(approval)
            .map_err(SubmitError::Rejected)?;
        let (flavor, disk_gb, firewall) =
            request_parts(&approval.request).map_err(SubmitError::Rejected)?;
        if attempt_name != format!("vpnctl-{}", approval.nonce.replace('-', ""))
            || !valid_id(attempt_name)
        {
            return Err(SubmitError::Rejected(StepError::ProfileUnavailable));
        }
        let firewall_matches =
            self.verify_firewall(firewall)
                .await
                .map_err(|issue| match issue {
                    StepError::ResourceMismatch => SubmitError::Rejected(StepError::QuoteChanged),
                    issue => SubmitError::Rejected(issue),
                })?;
        if !firewall_matches {
            return Err(SubmitError::Rejected(StepError::ProfileUnavailable));
        }
        let script = deploy_public_key()
            .and_then(|key| first_boot_script(&key, &approval.ssh_key_fingerprint))
            .map_err(SubmitError::Rejected)?;
        let profile = Profile {
            disk_gb,
            hostname: attempt_name.into(),
            firewall_ids: vec![firewall.id.clone()],
            strict_ddos: false,
            backups: None,
        };
        self.send_order(&approval.request, flavor, &profile, attempt_name, &script)
            .await
    }

    async fn observe(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
        ids: &ProviderIds,
    ) -> Result<Observation, StepError> {
        self.verify_identity(approval)?;
        let (_, _, firewall) = request_parts(&approval.request)?;
        let mut known = ids.clone();
        let mut present = false;
        let result = async {
            let mut may_be_unlisted = ids.action_id.is_none();
            let mut read_issue = None;
            if let Some(action_id) = &ids.action_id {
                if !valid_id(action_id) {
                    return Err(StepError::ResourceMismatch);
                }
                if let Some(action) = Observation::try_other_reads(
                    self.get::<Action>(&format!("/v1/actions/{action_id}"))
                        .await,
                    &mut read_issue,
                )? {
                    if action.id != *action_id
                        || action.kind != "create"
                        || action
                            .resource_type
                            .as_deref()
                            .is_some_and(|kind| kind != "server")
                        || action.resource_id.as_ref().is_some_and(|id| {
                            !valid_id(id)
                                || known
                                    .resource_id
                                    .as_ref()
                                    .is_some_and(|known_id| id != known_id)
                        })
                    {
                        return Err(StepError::ResourceMismatch);
                    }
                    let server_action = action.resource_type.as_deref() == Some("server");
                    let active = matches!(
                        action.status,
                        ActionStatus::Pending | ActionStatus::InProgress
                    );
                    present = active
                        || action.resource_id.is_some()
                        || (server_action && action.status == ActionStatus::Completed);
                    may_be_unlisted = server_action && action.status == ActionStatus::Errored;
                    if server_action {
                        known.resource_id = action.resource_id.or(known.resource_id.take());
                    }
                    if active {
                        return Ok(Observation::Present(known.clone()));
                    }
                }
            }

            let direct = if let Some(id) = &known.resource_id {
                let path = detail_path(id).map_err(|_| StepError::ResourceMismatch)?;
                Observation::try_other_reads(self.get::<ServerRead>(&path).await, &mut read_issue)?
                    .map(|detail| (id.clone(), detail))
            } else {
                None
            };
            let (id, detail) = if let Some(direct) = direct {
                direct
            } else {
                // Keep exact candidates even if a later page fails or times out.
                let mut candidate: Option<String> = None;
                let mut conflict = false;
                let servers = tokio::time::timeout(
                    LISTING_TIMEOUT,
                    pages(
                        &self.0,
                        SERVERS,
                        |page: Values<NamedServer>| {
                            for server in &page.values {
                                if server.name != attempt_name
                                    && known.resource_id.as_ref() != Some(&server.id)
                                {
                                    continue;
                                }
                                if candidate.is_some()
                                    || !valid_id(&server.id)
                                    || server.name != attempt_name
                                    || known
                                        .resource_id
                                        .as_ref()
                                        .is_some_and(|id| id != &server.id)
                                {
                                    conflict = true;
                                } else {
                                    candidate = Some(server.id.clone());
                                }
                            }
                            page.values
                        },
                        |server| &server.id,
                    ),
                )
                .await;
                if conflict {
                    return Err(StepError::ResourceMismatch);
                }
                let had_known_id = known.resource_id.is_some();
                if let Some(id) = &candidate {
                    present = true;
                    known.resource_id = Some(id.clone());
                }
                let servers = servers
                    .map_err(|_| StepError::TimedOut)?
                    .map_err(|_| StepError::Unavailable)?;
                let Some(id) = candidate else {
                    if let Some(issue) = read_issue {
                        return Err(issue);
                    }
                    let all_named = servers.iter().all(|server| !server.name.trim().is_empty());
                    return Ok(if may_be_unlisted && all_named {
                        Observation::NotListed(known.clone())
                    } else {
                        Observation::unresolved(known.clone(), present)
                    });
                };
                if had_known_id {
                    return Ok(Observation::Present(known.clone()));
                }
                let path = detail_path(&id).map_err(|_| StepError::ResourceMismatch)?;
                let Some(detail) = self.get::<ServerRead>(&path).await? else {
                    return Ok(Observation::Present(known.clone()));
                };
                (id, detail)
            };
            present = true;
            let detail = match detail {
                ServerRead::Detail(detail) => detail,
                ServerRead::Identified(server) => {
                    if server.id != id || server.name != attempt_name {
                        return Err(StepError::ResourceMismatch);
                    }
                    return Ok(Observation::Present(known.clone()));
                }
            };
            let Some(address) = observe_detail(&detail, &approval.request, attempt_name, &id)?
            else {
                return Ok(Observation::Present(known.clone()));
            };
            if !self.verify_firewall(firewall).await? {
                return Ok(Observation::Present(known.clone()));
            }
            Ok(Observation::Found(ProviderResource {
                id,
                name: attempt_name.into(),
                request: approval.request.clone(),
                public_ipv4: Some(address),
            }))
        }
        .await;
        Observation::retain_evidence(result, ids, known, present)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::{Arc, Mutex};

    use axum::body::to_bytes;
    use axum::extract::{Request, State};
    use axum::{Json, Router};
    use serde_json::Value;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;

    const NONCE: &str = "10000000-0000-4000-8000-000000000001";
    const ATTEMPT: &str = "vpnctl-10000000000040008000000000000001";

    fn firewall() -> Value {
        json!({
            "id": "fw1", "name": "Default", "description": "Default policy",
            "rules": [
                {"protocol": "tcp", "portRangeMin": 22, "portRangeMax": 22,
                 "sourceIp": "0.0.0.0/0", "enabled": true},
                {"protocol": "udp", "portRangeMin": 443, "portRangeMax": 443,
                 "sourceIp": "2001:db8::/32", "enabled": false}
            ]
        })
    }

    fn revision(value: Value) -> Result<CloudingFirewall, StepError> {
        serde_json::from_value::<Firewall>(value)
            .unwrap()
            .approval()
    }

    fn request() -> OrderRequest {
        OrderRequest {
            location: LOCATION.into(),
            image: "debian12".into(),
            vcpu_millis: 500,
            ram_mib: 1024,
            boot_mib: 5120,
            bandwidth_mbps: None,
            clouding_firewall: Some(revision(firewall()).unwrap()),
            ssh_key_id: "key1".into(),
        }
    }

    type Calls = Arc<Mutex<Vec<(Method, String, Value)>>>;

    struct Fixture {
        api: Api,
        calls: Calls,
        task: JoinHandle<()>,
    }

    impl Fixture {
        async fn start(
            respond: impl Fn(&Method, &str) -> (StatusCode, Value) + Send + Sync + 'static,
        ) -> Self {
            let calls: Calls = Arc::default();
            let respond = Arc::new(respond);
            let app = Router::new()
                .fallback(move |State(calls): State<Calls>, incoming: Request| {
                    let respond = Arc::clone(&respond);
                    async move {
                        let (parts, body) = incoming.into_parts();
                        let path = parts.uri.path_and_query().unwrap().as_str().to_owned();
                        let body = to_bytes(body, 4096).await.unwrap();
                        let body = if body.is_empty() {
                            Value::Null
                        } else {
                            serde_json::from_slice(&body).unwrap()
                        };
                        let (status, response) = respond(&parts.method, &path);
                        calls.lock().unwrap().push((parts.method, path, body));
                        (status, Json(response))
                    }
                })
                .with_state(Arc::clone(&calls));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = Api(
                RawApi::fixture_for(Provider::Clouding, listener.local_addr().unwrap()).unwrap(),
            );
            let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self { api, calls, task }
        }

        async fn approval(&self) -> OrderApproval {
            OrderApproval {
                nonce: NONCE.into(),
                provider: ProviderKind::Clouding,
                identity: self.api.identity().await.unwrap(),
                request: request(),
                quote: OrderQuote {
                    amount: "0.00412".into(),
                    currency: "EUR".into(),
                    interval: "hourly".into(),
                },
                ssh_key_fingerprint: "fixture".into(),
                ssh_jump: None,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[tokio::test]
    async fn an_ambiguous_paid_post_is_sent_once_with_first_boot_data() {
        let fixture = Fixture::start(|_, _| (StatusCode::SERVICE_UNAVAILABLE, Value::Null)).await;
        let profile = Profile {
            hostname: ATTEMPT.into(),
            disk_gb: 5,
            firewall_ids: vec!["fw1".into()],
            strict_ddos: false,
            backups: None,
        };
        let script = "#!/bin/sh\ntrue\n";
        let result = fixture
            .api
            .send_order(&request(), FLAVORS[0], &profile, ATTEMPT, script)
            .await;
        assert!(matches!(result, Err(SubmitError::Ambiguous)));
        let calls = fixture.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let (method, path, body) = &calls[0];
        assert_eq!(method, Method::POST);
        assert_eq!(path, SERVERS);
        assert_eq!(body["userData"], script);
        assert_eq!(body["publicPortFirewallIds"], json!(["fw1"]));
        assert_eq!(body["vpcs"], json!([]));
        assert_eq!(body["accessConfiguration"], json!({"sshKeyId": "key1"}));
    }
}
