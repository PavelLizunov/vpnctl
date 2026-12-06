use std::sync::Arc;

use async_trait::async_trait;
use tokio::task::JoinSet;

use super::Offer;
use super::order::{
    AccountIdentity, Observation, OrderApproval, OrderProvider, OrderQuote, OrderRequest,
    ProviderIds, ProviderKind, ProviderResource, StepError, SubmitError,
};
use super::platform::deploy_public_key;
use super::serverspace::{
    Api, CreateError, Error, Location, Profile, Server, ServerState, TaskState,
};

const KEY_NAME: &str = "vpnctl-deploy";
const PRICE_INTERVAL: &str = "monthly_equivalent_billed_per_10_minutes";

impl From<Error> for StepError {
    fn from(error: Error) -> Self {
        match error {
            Error::NotConfigured | Error::CredentialFile | Error::InvalidCredential => {
                Self::CredentialUnavailable
            }
            Error::ProjectMismatch => Self::AccountChanged,
            Error::InsufficientFunds => Self::InsufficientFunds,
            Error::ProjectBlocked | Error::ProfileUnavailable | Error::InvalidOrder => {
                Self::ProfileUnavailable
            }
            Error::SshKeyMismatch => Self::SshKeyChanged,
            Error::InvalidId | Error::ResourceMismatch => Self::ResourceMismatch,
            Error::Http(code) if matches!(code.as_u16(), 401 | 403) => Self::CredentialUnavailable,
            _ => Self::Unavailable,
        }
    }
}

fn profile_for(request: &OrderRequest) -> Result<Profile, StepError> {
    if !request.vcpu_millis.is_multiple_of(1000) {
        return Err(StepError::ProfileUnavailable);
    }
    let integer = |value| i32::try_from(value).map_err(|_| StepError::ProfileUnavailable);
    Ok(Profile {
        location_id: request.location.clone(),
        image_id: request.image.clone(),
        cpu: integer(request.vcpu_millis / 1000)?,
        ram_mb: integer(request.ram_mib)?,
        boot_mb: integer(request.boot_mib)?,
        bandwidth_mbps: integer(
            request
                .bandwidth_mbps
                .ok_or(StepError::ProfileUnavailable)?,
        )?,
    })
}

fn ssh_key_id(request: &OrderRequest) -> Result<i32, StepError> {
    request
        .ssh_key_id
        .parse::<i32>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or(StepError::SshKeyChanged)
}

async fn preset(api: &Api, location: Location) -> Result<Option<(Profile, String)>, StepError> {
    let images = api.images(&location.id).await?;
    let Some(image) = images.iter().min_by(|left, right| {
        left.os_version
            .cmp(&right.os_version)
            .then_with(|| left.id.cmp(&right.id))
    }) else {
        return Ok(None);
    };
    let minimum = |choices: Option<Vec<i32>>| choices?.into_iter().filter(|n| *n > 0).min();
    let (Some(cpu), Some(ram_mb), Some(boot_mb), Some(bandwidth_mbps)) = (
        minimum(location.cpu_quantity_options),
        minimum(location.ram_size_options),
        location.system_volume_min.filter(|size| *size > 0),
        location.bandwidth_min.filter(|speed| *speed > 0),
    ) else {
        return Ok(None);
    };
    let profile = Profile {
        location_id: location.id,
        image_id: image.id.clone(),
        cpu,
        ram_mb,
        boot_mb,
        bandwidth_mbps,
    };
    let version = image.os_version.as_deref().unwrap_or_default();
    let label = format!(
        "{} · Debian {version} · {cpu} vCPU · {ram_mb} MiB RAM · {boot_mb} MiB SSD · {bandwidth_mbps} Mbps",
        profile.location_id
    );
    Ok(Some((profile, label)))
}

pub(super) async fn offers(api: Arc<Api>) -> Result<Vec<Offer>, StepError> {
    let mut jobs = JoinSet::new();
    for location in api.locations().await? {
        let api = Arc::clone(&api);
        jobs.spawn(async move { preset(&api, location).await });
    }
    let mut offers = Vec::new();
    while let Some(result) = jobs.join_next().await {
        if let Some((profile, label)) = result.map_err(|_| StepError::Unavailable)?? {
            offers.push(Offer {
                id: profile.location_id,
                label,
            });
        }
    }
    offers.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok(offers)
}

pub(super) async fn prepare(
    api: &Api,
    offer: &str,
) -> Result<(OrderRequest, OrderQuote), StepError> {
    let location = api
        .locations()
        .await?
        .into_iter()
        .find(|location| location.id == offer)
        .ok_or(StepError::ProfileUnavailable)?;
    let (profile, _) = preset(api, location)
        .await?
        .ok_or(StepError::ProfileUnavailable)?;
    let quote = api.quote(&profile).await?;
    let key_id = api.ensure_ssh_key(KEY_NAME, &deploy_public_key()?).await?;
    let unsigned = |value| u32::try_from(value).map_err(|_| StepError::ProfileUnavailable);
    let request = OrderRequest {
        location: profile.location_id,
        image: profile.image_id,
        vcpu_millis: unsigned(profile.cpu)?
            .checked_mul(1000)
            .ok_or(StepError::ProfileUnavailable)?,
        ram_mib: unsigned(profile.ram_mb)?,
        boot_mib: unsigned(profile.boot_mb)?,
        bandwidth_mbps: Some(unsigned(profile.bandwidth_mbps)?),
        clouding_firewall: None,
        ssh_key_id: key_id.to_string(),
    };
    Ok((request, ordered_quote(quote)?))
}

fn ordered_quote(quote: super::serverspace::Quote) -> Result<OrderQuote, StepError> {
    if quote.charge_interval_minutes != 10 {
        return Err(StepError::ProfileUnavailable);
    }
    Ok(OrderQuote {
        amount: quote.month_equivalent,
        currency: quote.currency,
        interval: PRICE_INTERVAL.into(),
    })
}

#[async_trait]
impl OrderProvider for Api {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Serverspace
    }

    async fn identity(&self) -> Result<AccountIdentity, StepError> {
        let project = self.project().await?;
        Ok(AccountIdentity {
            account: project.id.to_string(),
            credential_fingerprint: self.credential_id().to_owned(),
        })
    }

    async fn quote(&self, request: &OrderRequest) -> Result<OrderQuote, StepError> {
        let key_id = self.ensure_ssh_key(KEY_NAME, &deploy_public_key()?).await?;
        if key_id != ssh_key_id(request)? {
            return Err(StepError::SshKeyChanged);
        }
        ordered_quote(self.quote(&profile_for(request)?).await?)
    }

    async fn submit(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
    ) -> Result<ProviderIds, SubmitError> {
        let request = &approval.request;
        let profile = profile_for(request).map_err(SubmitError::Rejected)?;
        let key_id = ssh_key_id(request).map_err(SubmitError::Rejected)?;
        let result =
            self.create(&profile, attempt_name, key_id)
                .await
                .map_err(|error| match error {
                    CreateError::Rejected(error) => SubmitError::Rejected(error.into()),
                    CreateError::Ambiguous => SubmitError::Ambiguous,
                })?;
        Ok(ProviderIds {
            resource_id: result.server_id,
            action_id: Some(result.task_id),
        })
    }

    async fn observe(
        &self,
        approval: &OrderApproval,
        attempt_name: &str,
        ids: &ProviderIds,
    ) -> Result<Observation, StepError> {
        let mut known = ids.clone();
        let mut present = false;
        let result = async {
            let mut may_be_unlisted = ids.action_id.is_none();
            let mut read_issue = None;
            if let Some(action) = &ids.action_id
                && let Some(task) = Observation::try_other_reads(
                    self.task(action).await.map_err(StepError::from),
                    &mut read_issue,
                )?
            {
                if task.id != *action
                    || !matches!(task.kind.as_str(), "ServerCreate" | "CreateServer")
                    || task
                        .location_id
                        .as_ref()
                        .is_some_and(|location| location != &approval.request.location)
                    || matches!((&known.resource_id, &task.server_id), (Some(a), Some(b)) if a != b)
                {
                    return Err(StepError::ResourceMismatch);
                }
                present = task.server_id.is_some();
                known.resource_id = task.server_id.or(known.resource_id.take());
                match task.state {
                    TaskState::New | TaskState::InProgress => {
                        return Ok(Observation::Present(known.clone()));
                    }
                    TaskState::Failed | TaskState::Canceled => may_be_unlisted = true,
                    TaskState::Completed => present = true,
                }
            }
            if let Some(id) = &known.resource_id
                && let Some(server) = Observation::try_other_reads(
                    self.server(id).await.map_err(StepError::from),
                    &mut read_issue,
                )?
            {
                present = true;
                return observe_resource(server, approval, attempt_name, &known);
            }

            let listing = self.servers().await?;
            let mut matching = listing.servers.iter().filter(|server| {
                server.name.as_deref() == Some(attempt_name)
                    || known.resource_id.as_ref() == Some(&server.id)
            });
            let Some(server) = matching.next() else {
                if let Some(issue) = read_issue {
                    return Err(issue);
                }
                let all_named = listing.servers.iter().all(|server| {
                    server
                        .name
                        .as_deref()
                        .is_some_and(|name| !name.trim().is_empty())
                });
                return Ok(if may_be_unlisted && listing.complete && all_named {
                    Observation::NotListed(known.clone())
                } else {
                    Observation::unresolved(known.clone(), present)
                });
            };
            if matching.next().is_some()
                || known
                    .resource_id
                    .as_ref()
                    .is_some_and(|id| id != &server.id)
                || server
                    .name
                    .as_deref()
                    .is_some_and(|name| name != attempt_name)
            {
                return Err(StepError::ResourceMismatch);
            }
            if known.resource_id.is_some() {
                return Ok(Observation::Present(known.clone()));
            }
            known.resource_id = Some(server.id.clone());
            present = true;
            match self.server(&server.id).await? {
                Some(detail) => observe_resource(detail, approval, attempt_name, &known),
                None => Ok(Observation::Present(known.clone())),
            }
        }
        .await;
        Observation::retain_evidence(result, ids, known, present)
    }
}

fn observe_resource(
    server: Server,
    approval: &OrderApproval,
    attempt_name: &str,
    known: &ProviderIds,
) -> Result<Observation, StepError> {
    if server
        .name
        .as_deref()
        .is_some_and(|name| name != attempt_name)
        || server.login.as_deref().is_some_and(|login| login != "root")
    {
        return Err(StepError::ResourceMismatch);
    }
    if matches!(server.state, ServerState::New | ServerState::Busy) {
        return Ok(Observation::Present(known.clone()));
    }
    let profile = profile_for(&approval.request)?;
    match server.matches_order(&profile, attempt_name, ssh_key_id(&approval.request)?) {
        Some(true) => {}
        Some(false) => return Err(StepError::ResourceMismatch),
        None => return Ok(Observation::Present(known.clone())),
    }
    let address = server.public_ipv4();
    if server.state != ServerState::Active || server.is_power_on != Some(true) || address.is_none()
    {
        return Ok(Observation::Present(known.clone()));
    }
    Ok(Observation::Found(ProviderResource {
        id: server.id,
        name: attempt_name.into(),
        request: approval.request.clone(),
        public_ipv4: address,
    }))
}
