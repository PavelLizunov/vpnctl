pub(crate) mod order;
pub(crate) mod platform;
pub(crate) mod serverspace;
mod serverspace_flow;
pub(crate) mod web;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::task::{Id, JoinSet};
use tokio::time::{MissedTickBehavior, interval};
use vpnctl_core::ServerId;

use crate::AppState;
use crate::serverscamp::api::clouding::first_order as clouding_flow;

use self::order::{
    AccountIdentity, Observation, OrderApproval, OrderProvider, OrderQuote, OrderRequest,
    OrderState, ProviderIds, ProviderKind, StepError, SubmitError,
};
use self::platform::{Platform, pinned_gateway};

pub(crate) struct Offer {
    pub(crate) id: String,
    pub(crate) label: String,
}

pub(crate) async fn offers(kind: ProviderKind) -> anyhow::Result<Vec<Offer>> {
    let offers = match kind {
        ProviderKind::Clouding => clouding_flow::Api::from_env().await?.offers().await?,
        ProviderKind::Serverspace => {
            serverspace_flow::offers(Arc::new(
                serverspace::Api::from_env()
                    .await
                    .map_err(StepError::from)?,
            ))
            .await?
        }
    };
    Ok(offers)
}

pub(crate) async fn quote_approval(
    state: &AppState,
    kind: ProviderKind,
    offer_id: &str,
    ssh_jump: Option<ServerId>,
) -> anyhow::Result<OrderApproval> {
    use order::OrderPlatform as _;
    if let Some(id) = &ssh_jump {
        pinned_gateway(state, id).await?;
    }
    let key = Platform(state).ssh_key_fingerprint().await?;
    let (identity, (request, quote)) = match kind {
        ProviderKind::Clouding => {
            let api = clouding_flow::Api::from_env().await?;
            (api.identity().await?, api.prepare(offer_id).await?)
        }
        ProviderKind::Serverspace => {
            let api = serverspace::Api::from_env()
                .await
                .map_err(StepError::from)?;
            (
                api.identity().await?,
                serverspace_flow::prepare(&api, offer_id).await?,
            )
        }
    };
    Ok(OrderApproval {
        nonce: vpnctl_crypto::gen_uuid(),
        provider: kind,
        identity,
        request,
        quote,
        ssh_key_fingerprint: key,
        ssh_jump,
    })
}

pub(crate) async fn recover_order(
    state: &AppState,
    id: &str,
    action: &str,
    attempt_name: Option<&str>,
    attested: bool,
) -> anyhow::Result<OrderState> {
    let job = order::load(&state.inv, id)
        .await?
        .ok_or(order::OrderError::NotFound)?;
    let kind = job.approval.provider;
    let api = client(kind)
        .await
        .unwrap_or_else(|issue| Box::new(UnavailableProvider(kind, issue)));
    let result = match action {
        "reconcile" => order::reconcile(&state.inv, id, api.as_ref()).await?,
        "confirm-absent" => {
            let attempt_name = attempt_name.ok_or(order::OrderError::AttemptNameMismatch)?;
            order::confirm_absent(&state.inv, id, api.as_ref(), attempt_name).await?
        }
        "operator-close" => {
            let attempt_name = attempt_name.ok_or(order::OrderError::AttemptNameMismatch)?;
            order::close_by_operator(&state.inv, id, api.as_ref(), attempt_name, attested).await?
        }
        "resume" => order::resume_setup(&state.inv, id, api.as_ref(), &Platform(state)).await?,
        _ => return Err(order::OrderError::InvalidState.into()),
    };
    Ok(result)
}

async fn client(kind: ProviderKind) -> Result<Box<dyn OrderProvider>, StepError> {
    match kind {
        ProviderKind::Clouding => Ok(Box::new(clouding_flow::Api::from_env().await?)),
        ProviderKind::Serverspace => Ok(Box::new(serverspace::Api::from_env().await?)),
    }
}

pub(crate) fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut clock = interval(Duration::from_secs(10));
        clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut jobs = JoinSet::new();
        let mut running = HashMap::<Id, String>::new();
        loop {
            tokio::select! {
                _ = clock.tick() => {
                    let Ok(rows) = state.inv.active_provider_vps_orders().await else {
                        continue;
                    };
                    for row in rows {
                        if running.values().any(|id| id == &row.id) {
                            continue;
                        }
                        let state = state.clone();
                        let id = row.id;
                        let order_id = id.clone();
                        let task = jobs.spawn(async move {
                            if let Err(error) = background_step(&state, &order_id).await {
                                tracing::debug!(%error, "VPS order could not advance");
                            }
                        });
                        running.insert(task.id(), id);
                    }
                }
                result = jobs.join_next_with_id(), if !jobs.is_empty() => {
                    match result {
                        Some(Ok((id, ()))) => { running.remove(&id); }
                        Some(Err(error)) => { running.remove(&error.id()); }
                        None => {}
                    }
                }
            }
        }
    });
}

async fn background_step(state: &AppState, id: &str) -> anyhow::Result<()> {
    let Some(job) = order::load(&state.inv, id).await? else {
        return Ok(());
    };
    if job.phase == order::OrderPhase::NeedsReconciliation
        || (job.issue.is_some()
            && matches!(
                job.phase,
                order::OrderPhase::Registering | order::OrderPhase::Deploying
            ))
    {
        return Ok(());
    }
    let kind = job.approval.provider;
    let api = client(kind)
        .await
        .unwrap_or_else(|issue| Box::new(UnavailableProvider(kind, issue)));
    order::advance(&state.inv, id, api.as_ref(), &Platform(state)).await?;
    Ok(())
}

struct UnavailableProvider(ProviderKind, StepError);

#[async_trait]
impl OrderProvider for UnavailableProvider {
    fn kind(&self) -> ProviderKind {
        self.0
    }

    async fn identity(&self) -> Result<AccountIdentity, StepError> {
        Err(self.1)
    }

    async fn quote(&self, _: &OrderRequest) -> Result<OrderQuote, StepError> {
        Err(self.1)
    }

    async fn submit(&self, _: &OrderApproval, _: &str) -> Result<ProviderIds, SubmitError> {
        Err(SubmitError::Rejected(self.1))
    }

    async fn observe(
        &self,
        _: &OrderApproval,
        _: &str,
        _: &ProviderIds,
    ) -> Result<Observation, StepError> {
        Err(self.1)
    }
}
