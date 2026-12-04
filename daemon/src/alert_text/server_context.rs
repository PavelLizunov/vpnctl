use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use vpnctl_core::ServerId;
use vpnctl_inventory::{BillingCycle, ServerBilling, SqliteInventory};

use crate::geoip::GeoLookup;
use crate::handlers::{admin, vpn_router::server_display_label};
use crate::i18n::Locale;

use super::formatting::{code, esc};

pub(crate) static TELEGRAM_GEO: LazyLock<GeoLookup> = LazyLock::new(GeoLookup::from_env);

pub(crate) struct ServerContext {
    id: ServerId,
    pub(crate) name: String,
    address: Option<String>,
    location: Option<String>,
    hoster: Option<String>,
    cost: Option<(i64, String, BillingCycle)>,
}

impl ServerContext {
    fn fallback(id: &ServerId) -> Self {
        Self {
            id: id.clone(),
            name: server_display_label(&id.0, None),
            address: None,
            location: None,
            hoster: None,
            cost: None,
        }
    }

    fn set_inventory(
        &mut self,
        geo: &GeoLookup,
        display_name: Option<&str>,
        server: Option<(String, String)>,
        billing: Option<ServerBilling>,
    ) {
        if let Some(name) = display_name {
            self.name = server_display_label(&self.id.0, Some(name));
        }
        if let Some((address, hoster)) = server {
            self.location = address
                .parse()
                .ok()
                .and_then(|ip| geo.lookup(ip))
                .and_then(|info| match (info.city, info.country_iso) {
                    (Some(city), Some(country)) => Some(format!("{city}, {country}")),
                    (city, country) => city.or(country),
                });
            self.address = Some(address);
            self.hoster = admin::servers::configured_hoster(&hoster).map(str::to_owned);
        }
        self.cost = billing.map(|b| (b.amount_cents, b.currency, b.billing_cycle));
    }

    pub(crate) async fn load(inv: &SqliteInventory, geo: &GeoLookup, id: &ServerId) -> Self {
        let (server, name, billing) = tokio::join!(
            inv.get_server(id),
            inv.server_display_name(id),
            inv.get_server_billing(id),
        );
        let mut context = Self::fallback(id);
        context.set_inventory(
            geo,
            name.ok().flatten().as_deref(),
            server.ok().flatten().map(|s| (s.address, s.hoster)),
            billing.ok().flatten(),
        );
        context
    }

    pub(crate) async fn load_many<'a>(
        inv: &SqliteInventory,
        geo: &GeoLookup,
        ids: impl Iterator<Item = &'a ServerId>,
    ) -> HashMap<ServerId, Self> {
        let ids: HashSet<_> = ids.cloned().collect();
        if ids.is_empty() {
            return HashMap::new();
        }
        match inv.list_fleet_billing().await {
            Ok(items) => {
                let mut contexts: HashMap<_, _> = ids
                    .into_iter()
                    .map(|id| {
                        let ctx = Self::fallback(&id);
                        (id, ctx)
                    })
                    .collect();
                for item in items {
                    if let Some(ctx) = contexts.get_mut(&item.server_id) {
                        ctx.set_inventory(
                            geo,
                            item.display_name.as_deref(),
                            Some((item.address, item.hoster)),
                            item.billing,
                        );
                    }
                }
                contexts
            }
            Err(_) => {
                let mut contexts = HashMap::with_capacity(ids.len());
                for id in ids {
                    let ctx = Self::load(inv, geo, &id).await;
                    contexts.insert(id, ctx);
                }
                contexts
            }
        }
    }

    pub(crate) fn details(&self, loc: Locale) -> String {
        let cost = self.cost.as_ref().map(|(cents, currency, cycle)| {
            let period = admin::billing::cycle_label(*cycle, loc);
            format!("{:.2} {currency} / {period}", *cents as f64 / 100.0)
        });
        [
            self.address.as_deref(),
            self.location.as_deref(),
            self.hoster.as_deref(),
            cost.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
    }

    pub(crate) fn telegram_line(&self, loc: Locale) -> String {
        let id = code(&self.id.0);
        let mut line = if self.name == self.id.0 {
            id
        } else {
            format!("{} · {id}", esc(&self.name))
        };
        let details = self.details(loc);
        if !details.is_empty() {
            line.push_str(" · ");
            line.push_str(&esc(&details));
        }
        line
    }
}
