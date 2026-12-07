use std::collections::HashSet;
use std::net::Ipv4Addr;

use anyhow::{Context, Result, anyhow, ensure};
use chrono::DateTime;
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(super) use vpnctl_core::valid_clouding_id as valid_id;

use super::{ActionStatus, Api, CreateError, Order, Quote, Vps};

pub(crate) mod first_order;

const SERVERS: &str = "/v1/servers";
const KEYPAIRS: &str = "/v1/keypairs";
const PAGE_SIZE: usize = 200;
const MAX_PAGES: usize = 100;
const ACTION_CLOCK_SKEW_SECS: i64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::serverscamp) struct Profile {
    pub(in crate::serverscamp) disk_gb: u32,
    pub(in crate::serverscamp) hostname: String,
    pub(in crate::serverscamp) firewall_ids: Vec<String>,
    pub(in crate::serverscamp) strict_ddos: bool,
    pub(in crate::serverscamp) backups: Option<BackupPreferences>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::serverscamp) struct BackupPreferences {
    slots: u32,
    frequency: BackupFrequency,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum BackupFrequency {
    #[serde(alias = "OneDay")]
    OneDay,
    #[serde(alias = "TwoDays")]
    TwoDays,
    #[serde(alias = "ThreeDays")]
    ThreeDays,
    #[serde(alias = "FourDays")]
    FourDays,
    #[serde(alias = "FiveDays")]
    FiveDays,
    #[serde(alias = "SixDays")]
    SixDays,
    #[serde(alias = "OneWeek")]
    OneWeek,
}

#[derive(Deserialize)]
struct Page<T> {
    #[serde(flatten)]
    entries: T,
    links: PageLinks,
    meta: PageMeta,
}

#[derive(Deserialize)]
struct Values<T> {
    #[serde(alias = "servers")]
    values: Vec<T>,
}

#[derive(Deserialize)]
struct PageLinks {
    next: Option<String>,
}

#[derive(Deserialize)]
struct PageMeta {
    total: usize,
}

async fn pages<T, E: DeserializeOwned>(
    api: &Api,
    path: &str,
    mut entries: impl FnMut(E) -> Vec<T>,
    id: impl Fn(&T) -> &str,
) -> Result<Vec<T>> {
    let mut all = Vec::new();
    let mut total = None;
    for page_number in 1..=MAX_PAGES {
        // Links indicate whether the listing continues. Requests always use the configured origin.
        let path = format!("{path}?page={page_number}&pageSize={PAGE_SIZE}");
        let Page {
            entries: items,
            links,
            meta,
        } = api.read(&path).await?;
        let values = entries(items);
        let more = page_has_more(&links, &meta, values.len(), all.len(), total)?;
        total = Some(meta.total);
        all.extend(values);
        if !more {
            let mut ids = HashSet::new();
            ensure!(
                all.iter().map(id).all(|id| valid_id(id) && ids.insert(id)),
                "Clouding returned invalid or repeated identifiers in a listing."
            );
            return Ok(all);
        }
    }
    Err(anyhow!("The Clouding listing exceeded its page limit."))
}

fn page_has_more(
    links: &PageLinks,
    meta: &PageMeta,
    count: usize,
    seen: usize,
    total: Option<usize>,
) -> Result<bool> {
    let next = links.next.is_some();
    let end = seen + count;
    ensure!(
        total.is_none_or(|total| total == meta.total)
            && end <= meta.total
            && count <= PAGE_SIZE
            && next == (end < meta.total)
            && (!next || count != 0),
        "Clouding returned an inconsistent listing. Read it again before continuing."
    );
    Ok(next)
}

#[derive(Deserialize)]
struct Identifier {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublicPort {
    ip_address: String,
    firewalls: Option<Vec<Identifier>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Server {
    id: String,
    name: String,
    flavor: String,
    image: Identifier,
    volume_size_gb: u32,
    status: String,
    power_state: Option<String>,
    hostname: Option<String>,
    features: Option<Vec<String>>,
    backup_preferences: Option<BackupPreferences>,
    private_ip: Option<String>,
    vpc_ports: Option<Vec<Value>>,
    #[serde(default)]
    public_ports: Vec<PublicPort>,
}

fn valid_flavor(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| anyhow!("Clouding returned an unexpected response."))
}

fn detail_path(id: &str) -> Result<String> {
    ensure!(valid_id(id), "The Clouding server identifier is invalid.");
    Ok(format!("{SERVERS}/{id}"))
}

fn normalize_status(status: &str, power: Option<&str>) -> &'static str {
    match (status, power) {
        ("Active" | "Running", Some("Running")) => "running",
        ("Stopped", _) => "stopped",
        ("Creating" | "Spawning" | "Pending", _) => "creating",
        ("Deleting", _) => "deleting",
        ("Deleted", _) => "deleted",
        ("Error", _) => "error",
        _ => "unknown",
    }
}

fn endpoint(ports: &[PublicPort]) -> Option<Ipv4Addr> {
    let [port] = ports else {
        return None;
    };
    let ip = port.ip_address.parse::<Ipv4Addr>().ok()?;
    (!ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_unspecified())
    .then_some(ip)
}

impl Profile {
    fn validate(&self) -> Result<()> {
        ensure!(
            (5..=i32::MAX as u32).contains(&self.disk_gb) && !self.hostname.trim().is_empty(),
            "Clouding did not report a reproducible disk size and hostname."
        );
        ensure!(
            !self.firewall_ids.is_empty()
                && self.firewall_ids.iter().all(|id| valid_id(id))
                && self.firewall_ids.iter().collect::<HashSet<_>>().len()
                    == self.firewall_ids.len(),
            "Clouding requires at least one valid public firewall for server installation."
        );
        ensure!(
            self.backups
                .as_ref()
                .is_none_or(|b| (2..=30).contains(&b.slots)),
            "The Clouding backup retention cannot be reproduced."
        );
        Ok(())
    }
}

impl Server {
    fn profile(&self) -> Result<Profile> {
        let features = self
            .features
            .as_deref()
            .context("Clouding omitted the server features.")?;
        let vpc_ports = self
            .vpc_ports
            .as_deref()
            .context("Clouding omitted the server VPC ports.")?;
        ensure!(
            vpc_ports.is_empty()
                && self.private_ip.as_deref().is_none_or(str::is_empty)
                && features
                    .iter()
                    .all(|f| matches!(f.as_str(), "Backups" | "AntiDDoSNetworkFilter")),
            "The Clouding server has a VPC, SMTP-out, or another unsupported feature."
        );
        let has_feature = |name: &str| features.iter().any(|feature| feature == name);
        ensure!(
            has_feature("Backups") == self.backup_preferences.is_some(),
            "Clouding did not confirm the server's backup preferences."
        );
        ensure!(
            endpoint(&self.public_ports).is_some(),
            "The Clouding server must have one unambiguous public IPv4 port."
        );
        let firewalls = self.public_ports[0]
            .firewalls
            .as_ref()
            .context("Clouding omitted the public port's firewall configuration.")?;
        let profile = Profile {
            disk_gb: self.volume_size_gb,
            hostname: self.hostname.clone().unwrap_or_default(),
            firewall_ids: firewalls
                .iter()
                .map(|firewall| firewall.id.clone())
                .collect(),
            strict_ddos: has_feature("AntiDDoSNetworkFilter"),
            backups: self.backup_preferences.clone(),
        };
        profile.validate()?;
        Ok(profile)
    }

    fn normalize(self, detail: bool) -> Result<Vps> {
        ensure!(
            valid_id(&self.id) && valid_flavor(&self.flavor) && valid_id(&self.image.id),
            "Clouding returned an invalid server, flavor or image identifier."
        );
        let status = normalize_status(&self.status, self.power_state.as_deref());
        let profile = if detail && matches!(status, "running" | "stopped") {
            Some(self.profile()?)
        } else {
            None
        };
        Ok(Vps {
            id: self.id,
            name: self.name,
            plan_id: self.flavor,
            image: self.image.id,
            status: status.into(),
            ipv4: endpoint(&self.public_ports),
            disk_gb: Some(self.volume_size_gb),
            clouding: profile,
            serverspace: None,
        })
    }
}

pub(super) async fn list(api: &Api) -> Result<Vec<Vps>> {
    pages(
        api,
        SERVERS,
        |page: Values<Server>| page.values,
        |server| &server.id,
    )
    .await?
    .into_iter()
    .map(|server| server.normalize(false))
    .collect()
}

pub(super) async fn get(api: &Api, id: &str) -> Result<Option<Vps>> {
    let (status, body) = api.send(Method::GET, &detail_path(id)?, None, None).await?;
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    require_success(status, "server lookup")?;
    let server: Server = decode(&body)?;
    ensure!(
        server.id == id,
        "Clouding returned a different server identifier."
    );
    Ok(Some(server.normalize(true)?))
}

fn require_success(status: StatusCode, operation: &str) -> Result<()> {
    ensure!(
        status.is_success(),
        "Clouding {operation} returned HTTP {}.",
        status.as_u16()
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Image {
    id: String,
    minimum_size_gb: u32,
    access_methods: AccessMethods,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessMethods {
    ssh_key: String,
    password: String,
}

#[derive(Deserialize)]
struct Limit {
    name: String,
    limit: f64,
    usage: f64,
}

impl Limit {
    fn check(&self) -> Result<()> {
        ensure!(
            self.name.eq_ignore_ascii_case("server")
                && self.usage.is_finite()
                && self.limit.is_finite()
                && self.usage >= 0.0
                && self.limit >= 0.0
                && self.usage.fract() == 0.0
                && self.limit.fract() == 0.0,
            "Clouding did not report a valid server slot limit."
        );
        if self.usage >= self.limit {
            return Err(CreateError::Quota.into());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cost {
    price_per_hour: f64,
    price_per_month_approx: f64,
}

fn volume(image: &str, disk_gb: u32) -> Value {
    json!({"source": "image", "id": image, "ssdGb": disk_gb})
}

pub(super) async fn quote(
    api: &Api,
    plan: &str,
    image: &str,
    profile: &Profile,
    require_slot: bool,
) -> Result<Quote> {
    ensure!(
        valid_flavor(plan) && valid_id(image),
        "The Clouding flavor or image is invalid."
    );
    profile.validate()?;
    let available: Image = api.read(&format!("/v1/images/{image}")).await?;
    ensure!(
        available.id == image && profile.disk_gb >= available.minimum_size_gb,
        "Clouding did not confirm the approved image and disk size."
    );
    ensure!(
        matches!(
            available.access_methods.ssh_key.as_str(),
            "optional" | "required"
        ) && matches!(
            available.access_methods.password.as_str(),
            "optional" | "not-supported"
        ),
        "The Clouding image must support installation using only the controller public key."
    );
    if require_slot {
        api.read::<Limit>("/v1/account/limits/server")
            .await?
            .check()?;
    }
    let (status, body) = api
        .send(
            Method::POST,
            "/v1/servers/cost",
            Some(json!({
                "flavorId": plan,
                "volume": volume(image, profile.disk_gb),
                "backupPreferences": profile.backups,
                "isArchived": false,
            })),
            None,
        )
        .await?;
    require_success(status, "price estimate")?;
    let cost: Cost = decode(&body)?;
    ensure!(
        cost.price_per_hour.is_finite()
            && cost.price_per_hour > 0.0
            && cost.price_per_month_approx.is_finite()
            && cost.price_per_month_approx > 0.0,
        "Clouding did not return a valid hourly and monthly price."
    );
    Ok(Quote {
        monthly_eur: cost.price_per_month_approx,
        hourly_eur: Some(cost.price_per_hour),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKey {
    id: String,
    public_key: String,
}

fn rsa_key(public_key: &str) -> Option<&str> {
    let mut parts = public_key.split_ascii_whitespace();
    let scheme = parts.next()?;
    let blob = parts.next()?;
    (scheme == "ssh-rsa" && blob.starts_with("AAAAB3NzaC1yc2E")).then_some(blob)
}

async fn find_key(api: &Api, blob: &str) -> Result<Option<String>> {
    Ok(pages(
        api,
        KEYPAIRS,
        |page: Values<SshKey>| page.values,
        |key| &key.id,
    )
    .await?
    .into_iter()
    .find(|key| rsa_key(&key.public_key) == Some(blob))
    .map(|key| key.id))
}

pub(super) async fn ssh_key(api: &Api, public_key: &str) -> Result<String> {
    let blob = rsa_key(public_key).context("Clouding requires an RSA controller public key.")?;
    if let Some(id) = find_key(api, blob).await? {
        return Ok(id);
    }
    let response = api
        .send(
            Method::POST,
            KEYPAIRS,
            Some(json!({
                "name": "vpnctl-deploy",
                "publicKey": format!("ssh-rsa {blob}"),
            })),
            None,
        )
        .await;
    if let Ok((StatusCode::CREATED, body)) = response
        && let Ok(key) = decode::<SshKey>(&body)
        && valid_id(&key.id)
        && rsa_key(&key.public_key) == Some(blob)
    {
        return Ok(key.id);
    }
    find_key(api, blob)
        .await?
        .context("Clouding did not confirm registration of the controller public key.")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Action {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    status: ActionStatus,
    resource_id: Option<String>,
    resource_type: Option<String>,
}

impl Action {
    fn matches(&self, kind: &str, server_id: &str) -> bool {
        valid_id(&self.id)
            && self.kind == kind
            && self.resource_id.as_deref() == Some(server_id)
            && self.resource_type.as_deref() == Some("server")
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListedAction {
    #[serde(flatten)]
    action: Action,
    started_at: Option<String>,
    completed_at: Option<String>,
}

#[derive(Deserialize)]
struct ActionEntries {
    actions: Vec<ListedAction>,
}

fn action_timestamp(value: Option<&str>) -> Result<i64> {
    value
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|date| date.timestamp())
        .context("Clouding did not confirm when a server deletion action occurred.")
}

pub(super) async fn delete_action_since(
    api: &Api,
    server_id: &str,
    requested_at: i64,
    previously_failed: &[String],
) -> Result<Option<(String, ActionStatus)>> {
    let path = format!("{}/actions", detail_path(server_id)?);
    let actions = pages(
        api,
        &path,
        |page: ActionEntries| page.actions,
        |item| &item.action.id,
    )
    .await?;
    let earliest = requested_at.saturating_sub(ACTION_CLOCK_SKEW_SECS);
    let mut found = None;
    for ListedAction {
        action,
        started_at,
        completed_at,
    } in actions
    {
        if action.kind != "delete" {
            continue;
        }
        ensure!(
            action.matches("delete", server_id),
            "Clouding returned a deletion action for a different resource."
        );
        let started = action_timestamp(started_at.as_deref())?;
        if action.status == ActionStatus::Errored {
            ensure!(
                action_timestamp(completed_at.as_deref())? >= started,
                "Clouding did not confirm that the server deletion action finished."
            );
        }
        if previously_failed.contains(&action.id) {
            ensure!(
                action.status != ActionStatus::Unknown,
                "Clouding returned an unrecognized status for an earlier deletion."
            );
            ensure!(
                action.status == ActionStatus::Errored,
                "Clouding changed the reported outcome of an earlier deletion."
            );
            continue;
        }
        if started < earliest {
            // Even a historical deletion can still prevent a retry if it is not terminal.
            ensure!(
                matches!(
                    action.status,
                    ActionStatus::Completed | ActionStatus::Errored
                ) && action_timestamp(completed_at.as_deref())? < earliest,
                "Clouding could not distinguish an earlier server deletion action."
            );
            continue;
        }
        ensure!(
            found.is_none(),
            "Clouding returned several deletion actions for the same VPS since the saved request."
        );
        found = Some((action.id, action.status));
    }
    Ok(found)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Created {
    id: String,
    name: String,
    flavor: String,
    image: Identifier,
    volume_size_gb: u32,
    action: Option<Action>,
}

impl Created {
    fn order(
        self,
        name: &str,
        plan: &str,
        image: &str,
        disk_gb: u32,
    ) -> Result<Order, CreateError> {
        if valid_id(&self.id)
            && self.name == name
            && self.flavor == plan
            && self.image.id == image
            && self.volume_size_gb == disk_gb
            && self
                .action
                .as_ref()
                .is_none_or(|action| action.matches("create", &self.id))
        {
            Ok(Order {
                id: self.id,
                action_id: self.action.map(|action| action.id),
            })
        } else {
            Err(CreateError::Ambiguous)
        }
    }
}

fn classify(status: StatusCode, body: &[u8]) -> CreateError {
    #[derive(Deserialize)]
    struct Problem {
        reason: Option<String>,
    }

    if status == StatusCode::PAYMENT_REQUIRED
        || (status == StatusCode::FORBIDDEN
            && decode::<Problem>(body)
                .ok()
                .and_then(|problem| problem.reason)
                .as_deref()
                == Some("insufficient_credit"))
    {
        CreateError::Funds
    } else if matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::UNPROCESSABLE_ENTITY
    ) {
        CreateError::Rejected
    } else {
        CreateError::Ambiguous
    }
}

pub(super) async fn create(
    api: &Api,
    name: &str,
    plan: &str,
    image: &str,
    profile: &Profile,
    key_id: &str,
) -> Result<Order, CreateError> {
    if name.trim().is_empty()
        || !valid_flavor(plan)
        || !valid_id(image)
        || !valid_id(key_id)
        || profile.validate().is_err()
    {
        return Err(CreateError::Rejected);
    }
    let (status, body) = api
        .send(
            Method::POST,
            SERVERS,
            Some(json!({
                "name": name,
                "hostname": profile.hostname,
                "flavorId": plan,
                "accessConfiguration": {"sshKeyId": key_id},
                "volume": volume(image, profile.disk_gb),
                "enableStrictAntiDDoSFiltering": profile.strict_ddos,
                "backupPreferences": profile.backups,
                "vpcs": [],
                "publicPortFirewallIds": profile.firewall_ids,
            })),
            None,
        )
        .await
        .map_err(|_| CreateError::Ambiguous)?;
    if status != StatusCode::ACCEPTED {
        return Err(classify(status, &body));
    }
    decode::<Created>(&body)
        .map_err(|_| CreateError::Ambiguous)?
        .order(name, plan, image, profile.disk_gb)
}

pub(super) async fn action_status(
    api: &Api,
    id: &str,
    kind: &str,
    server_id: &str,
) -> Result<Option<ActionStatus>> {
    ensure!(
        valid_id(id) && valid_id(server_id),
        "The Clouding action or server identifier is invalid."
    );
    let (status, body) = api
        .send(Method::GET, &format!("/v1/actions/{id}"), None, None)
        .await?;
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        status == StatusCode::OK,
        "Clouding action lookup returned HTTP {}.",
        status.as_u16()
    );
    let action: Action = decode(&body)?;
    ensure!(
        action.id == id && action.matches(kind, server_id),
        "Clouding returned an action for a different request."
    );
    Ok(Some(action.status))
}

pub(super) async fn delete(api: &Api, id: &str) -> Result<Option<String>> {
    let (status, body) = api
        .send(Method::DELETE, &detail_path(id)?, None, None)
        .await?;
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        status == StatusCode::ACCEPTED,
        "Clouding server deletion returned HTTP {}.",
        status.as_u16()
    );
    let action: Action = decode(&body)?;
    ensure!(
        action.matches("delete", id),
        "Clouding did not confirm deletion of the requested server."
    );
    Ok(Some(action.id))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn server() -> Value {
        json!({
            "id": "testServer1",
            "name": "test-vpn-mini",
            "hostname": "vpn.example.invalid",
            "flavor": "1x2",
            "volumeSizeGb": 15,
            "image": {"id": "testImage1"},
            "status": "Active",
            "powerState": "Running",
            "features": ["Backups", "AntiDDoSNetworkFilter"],
            "dnsAddress": "placeholder.example.invalid",
            "publicIp": "192.0.2.99",
            "publicPorts": [{
                "ipAddress": "192.0.2.10",
                "firewalls": [{"id": "fw2"}, {"id": "fw1"}],
            }],
            "vpcPorts": [],
            "backupPreferences": {"slots": 4, "frequency": "OneDay"},
        })
    }

    fn normalize(fixture: Value, detail: bool) -> Result<Vps> {
        serde_json::from_value::<Server>(fixture)?.normalize(detail)
    }

    #[test]
    fn detail_preserves_profile_and_uses_the_public_port() {
        let vm = normalize(server(), true).unwrap();
        assert_eq!(vm.ipv4, Some(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(vm.status, "running");
        assert_eq!(vm.disk_gb, Some(15));
        let profile = vm.clouding.unwrap();
        assert_eq!(profile.hostname, "vpn.example.invalid");
        assert_eq!(profile.firewall_ids, ["fw2", "fw1"]);
        assert!(profile.strict_ddos);
        assert_eq!(
            serde_json::to_value(profile.backups).unwrap(),
            json!({
                "slots": 4, "frequency": "oneDay"
            })
        );
    }

    #[test]
    fn list_keeps_identity_without_a_complete_profile() {
        let mut fixture = server();
        fixture["backupPreferences"] = Value::Null;
        fixture["publicPorts"][0]["firewalls"] = Value::Null;
        let vm = normalize(fixture.clone(), false).unwrap();
        assert_eq!(vm.id, "testServer1");
        assert_eq!(vm.plan_id, "1x2");
        assert_eq!(vm.image, "testImage1");
        assert_eq!(vm.disk_gb, Some(15));
        assert!(vm.clouding.is_none());
        assert!(normalize(fixture, true).is_err());
    }

    #[test]
    fn unsupported_features_and_ambiguous_ports_cannot_make_a_profile() {
        for feature in ["PrivateNetwork", "AllowSmtpOut", "PendingUpgrade"] {
            let mut fixture = server();
            fixture["features"] = json!([feature]);
            assert!(normalize(fixture, true).is_err());
        }

        let mut fixture = server();
        fixture["publicPorts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"ipAddress": "192.0.2.11"}));
        assert!(normalize(fixture.clone(), false).unwrap().ipv4.is_none());
        assert!(normalize(fixture, true).is_err());

        let mut fixture = server();
        fixture["publicPorts"] = json!([]);
        assert!(normalize(fixture, false).unwrap().ipv4.is_none());
    }

    #[test]
    fn status_normalization_requires_running_power() {
        assert_eq!(normalize_status("Active", Some("Paused")), "unknown");
        assert_eq!(normalize_status("Active", None), "unknown");
        assert_eq!(normalize_status("Stopped", None), "stopped");
        assert_eq!(normalize_status("Creating", None), "creating");
        assert_eq!(normalize_status("Spawning", None), "creating");
        assert_eq!(normalize_status("Deleting", None), "deleting");
        assert_eq!(normalize_status("Error", None), "error");
    }

    #[test]
    fn accepted_order_must_match_the_request_and_action_resource() {
        fn result(resource: &str, disk: u32) -> Result<Order, CreateError> {
            let response = json!({
                "id": "testServer2",
                "name": "test-vpn-mini",
                "flavor": "1x2",
                "image": {"id": "testImage1"},
                "volumeSizeGb": disk,
                "action": {"id": "testAction1", "status": "inProgress", "type": "create", "resourceId": resource, "resourceType": "server"},
            });
            serde_json::from_value::<Created>(response).unwrap().order(
                "test-vpn-mini",
                "1x2",
                "testImage1",
                15,
            )
        }

        let order = result("testServer2", 15).unwrap();
        assert_eq!(order.id, "testServer2");
        assert_eq!(order.action_id.as_deref(), Some("testAction1"));
        assert!(matches!(
            result("otherServer", 15),
            Err(CreateError::Ambiguous)
        ));
        assert!(matches!(
            result("testServer2", 10),
            Err(CreateError::Ambiguous)
        ));
        assert!(!valid_id("escaped%2Fid"));
        assert!(!valid_id("../server"));
    }

    #[tokio::test]
    async fn listing_uses_local_paths_for_all_pages() {
        use axum::extract::RawQuery;
        use axum::routing::get;

        let app = axum::Router::new().route(
            SERVERS,
            get(|RawQuery(query): RawQuery| async move {
                let mut fixture = server();
                let next = match query.as_deref() {
                    Some("page=1&pageSize=200") => Some("https://example.invalid/untrusted"),
                    Some("page=2&pageSize=200") => {
                        fixture["id"] = json!("testServer2");
                        None
                    }
                        _ => return (StatusCode::BAD_REQUEST, axum::Json(Value::Null)),
                };
                    (StatusCode::OK, axum::Json(
                    json!({"servers": [fixture], "links": {"next": next}, "meta": {"total": 2}}),
                    ))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::fixture_for(
            super::super::Provider::Clouding,
            listener.local_addr().unwrap(),
        )
        .unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let ids: Vec<_> = list(&api)
            .await
            .unwrap()
            .into_iter()
            .map(|vm| vm.id)
            .collect();
        task.abort();
        assert_eq!(ids, ["testServer1", "testServer2"]);
    }

    #[test]
    fn listing_detects_inconsistent_counts() {
        let page: Page<Values<Identifier>> = serde_json::from_value(json!({
            "values": [{"id": "testKey1"}],
            "links": {"next": null},
            "meta": {"total": 2},
        }))
        .unwrap();
        let count = page.entries.values.len();
        assert!(page_has_more(&page.links, &page.meta, count, 0, None).is_err());
        assert!(page_has_more(&page.links, &page.meta, count, 1, Some(3)).is_err());
        assert!(!page_has_more(&page.links, &page.meta, count, 1, Some(2)).unwrap());
    }

    #[test]
    fn quota_requires_a_valid_server_limit_and_one_free_slot() {
        let mut limit = decode::<Limit>(br#"{"name":"server","limit":10,"usage":9}"#).unwrap();
        assert!(limit.check().is_ok());
        limit.usage = 10.0;
        let error = limit.check().unwrap_err();
        assert_eq!(
            error.downcast_ref::<CreateError>(),
            Some(&CreateError::Quota)
        );
        limit.usage = 9.5;
        assert!(limit.check().is_err());
    }
}
