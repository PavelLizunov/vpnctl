use std::collections::{HashMap, HashSet};

use maud::Markup;
use vpnctl_core::ServerId;
use vpnctl_inventory::{BillingCycle, ServerBilling, SqliteInventory};

use crate::geoip::GeoLookup;
use crate::handlers::admin;
use crate::handlers::admin::helpers::{
    operator_panel_name, operator_server_identity, operator_server_reference, operator_server_title,
};
use crate::i18n::{Locale, tr};

use super::formatting::esc;

pub(crate) use crate::geoip::SHARED_GEO as TELEGRAM_GEO;

pub(crate) struct ServerContext {
    id: ServerId,
    name: Option<String>,
    address: String,
    location: Option<String>,
    hoster: String,
    cost: Option<(i64, String, BillingCycle)>,
}

impl ServerContext {
    fn fallback(id: &ServerId) -> Self {
        Self {
            id: id.clone(),
            name: None,
            address: String::new(),
            location: None,
            hoster: String::new(),
            cost: None,
        }
    }

    fn set_inventory(
        &mut self,
        geo: &GeoLookup,
        display_name: Option<String>,
        server: Option<(String, String)>,
        billing: Option<ServerBilling>,
    ) {
        if let Some(name) = display_name {
            self.name = Some(name);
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
            self.address = address;
            self.hoster = hoster;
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
            geo.ready().await,
            name.ok().flatten(),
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
                let geo = geo.ready().await;
                for item in items {
                    if let Some(ctx) = contexts.get_mut(&item.server_id) {
                        ctx.set_inventory(
                            geo,
                            item.display_name,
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

    pub(crate) fn operator_identity(&self, loc: Locale) -> Markup {
        operator_server_identity(
            &self.id,
            self.name.as_deref(),
            &self.address,
            &self.hoster,
            loc,
        )
    }

    pub(crate) fn operator_title(&self, loc: Locale) -> String {
        let title = operator_server_title(&self.address, &self.hoster);
        if title.is_empty() {
            self.panel_name()
                .map_or_else(|| operator_server_reference(&self.id, loc), str::to_owned)
        } else {
            title
        }
    }

    pub(crate) fn event_title(&self, payload: &serde_json::Value, loc: Locale) -> String {
        if self.address.trim().is_empty()
            && let Some(ip) = payload.get("ip").and_then(serde_json::Value::as_str)
            && let Ok(address) = ip.parse::<std::net::IpAddr>()
        {
            return operator_server_title(&address.to_string(), &self.hoster);
        }
        self.operator_title(loc)
    }

    fn panel_name(&self) -> Option<&str> {
        operator_panel_name(&self.id, self.name.as_deref(), &self.address)
    }

    pub(crate) fn details(&self, loc: Locale) -> String {
        let cost = self.cost.as_ref().map(|(cents, currency, cycle)| {
            let period = admin::billing::cycle_label(*cycle, loc);
            format!("{:.2} {currency} / {period}", *cents as f64 / 100.0)
        });
        [self.location.as_deref(), cost.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ")
    }

    pub(crate) fn telegram_details(&self, title: &str, loc: Locale) -> String {
        let name = self
            .panel_name()
            .filter(|name| *name != title)
            .map(|name| format!("{}{name}", tr(loc, "Name in panel · ", "Имя в панели · ")));
        let details = self.details(loc);
        let line = [
            name.as_deref(),
            (!details.is_empty()).then_some(details.as_str()),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        esc(&line)
    }
}
