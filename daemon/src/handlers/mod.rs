pub(crate) mod admin;
#[cfg(test)]
mod assistant_spec_support;
pub(crate) mod auth;
pub(crate) mod auto_hints;
pub(crate) mod client_nodes;
pub(crate) mod csrf;
pub(crate) mod health;
pub(crate) mod nina_assistant;
#[cfg(test)]
mod nina_assistant_spec_tests;
pub(crate) mod p100;
#[cfg(test)]
mod p100_spec_tests;
pub(crate) mod p100_telegram;
pub(crate) mod stats;
pub(crate) mod sub;
pub(crate) mod suflyor_assistant;
#[cfg(test)]
mod suflyor_assistant_spec_tests;
pub(crate) mod vpn_router;
pub(crate) mod vpnrouter_assistant;
#[cfg(test)]
mod vpnrouter_assistant_spec_tests;
mod vpnrouter_assistant_step;
pub(crate) mod vpnrouter_probes;
pub(crate) mod vpnrouter_quality;
mod vpnrouter_reports;
pub(crate) mod vpnrouter_source_catalog;
pub(crate) mod vpnrouter_source_diagnosis;
