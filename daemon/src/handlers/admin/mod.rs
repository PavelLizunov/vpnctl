#![allow(clippy::result_large_err)]

pub(crate) mod alerts;
pub(crate) mod audit;
pub(crate) mod backup;
pub(crate) mod billing;
pub(crate) mod boosty;
pub(crate) mod cheburcheck_checks;
pub(crate) mod grant_targets;
pub(crate) mod helpers;
pub(crate) mod icons;
pub(crate) mod legacy;
mod live_telemetry;
pub(crate) mod monitoring;
mod path_availability;
pub(crate) mod private_checks;
pub(crate) mod search;
pub(crate) mod server_actions;
pub(crate) mod server_security;
pub(crate) mod servers;
pub(crate) mod ssh_access;
mod topology;
pub(crate) mod traffic;
mod turnrelay;
pub(crate) mod ui;
pub(crate) mod user_access;
pub(crate) mod user_actions;
pub(crate) mod user_detail;
pub(crate) mod users;

pub(crate) use alerts::*;
pub(crate) use audit::*;
pub(crate) use backup::*;
pub(crate) use billing::*;
pub(crate) use boosty::*;
pub(crate) use cheburcheck_checks::{cheburcheck_overview, cheburcheck_page, cheburcheck_run};
pub(crate) use helpers::*;
pub(crate) use legacy::*;
pub(crate) use monitoring::*;
pub(crate) use private_checks::*;
pub(crate) use search::*;
pub(crate) use server_actions::*;
pub(crate) use servers::*;
pub(crate) use user_access::*;
pub(crate) use user_actions::*;
pub(crate) use user_detail::*;
pub(crate) use users::*;

pub(crate) mod nic_traffic;
