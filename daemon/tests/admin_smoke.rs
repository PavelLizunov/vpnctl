#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/isolated.rs"]
mod isolated;

#[path = "admin_smoke/common.rs"]
mod common;

#[path = "admin_smoke/alerts_health.rs"]
mod alerts_health;
#[path = "admin_smoke/dashboard.rs"]
mod dashboard;
#[path = "admin_smoke/dashboard_path.rs"]
mod dashboard_path;
#[path = "admin_smoke/deploy_actions.rs"]
mod deploy_actions;
#[path = "admin_smoke/grants.rs"]
mod grants;
#[path = "admin_smoke/history_retention.rs"]
mod history_retention;
#[path = "admin_smoke/hysteria2_device.rs"]
mod hysteria2_device;
#[path = "admin_smoke/icon_fixtures.rs"]
mod icon_fixtures;
#[path = "admin_smoke/maintenance_pause.rs"]
mod maintenance_pause;
#[path = "admin_smoke/monitoring.rs"]
mod monitoring;
#[path = "admin_smoke/private_checks.rs"]
mod private_checks;
#[path = "admin_smoke/provider_first_vps.rs"]
mod provider_first_vps;
#[path = "admin_smoke/provisioning_delivery.rs"]
mod provisioning_delivery;
#[path = "admin_smoke/readiness_quality_spec.rs"]
mod readiness_quality_spec;
#[path = "admin_smoke/server_detail.rs"]
mod server_detail;
#[path = "admin_smoke/server_names.rs"]
mod server_names;
#[path = "admin_smoke/server_security.rs"]
mod server_security;
#[path = "admin_smoke/servers.rs"]
mod servers;
#[path = "admin_smoke/serverscamp.rs"]
mod serverscamp;
#[path = "admin_smoke/settings_integrations.rs"]
mod settings_integrations;
#[path = "admin_smoke/shell_nav.rs"]
mod shell_nav;
#[path = "admin_smoke/ssh_access.rs"]
mod ssh_access;
#[path = "admin_smoke/user_detail.rs"]
mod user_detail;
#[path = "admin_smoke/users.rs"]
mod users;
#[path = "admin_smoke/wizard.rs"]
mod wizard;

#[path = "admin_smoke/server_traffic.rs"]
mod server_traffic;

#[path = "admin_smoke/full_nic_surfaces.rs"]
mod full_nic_surfaces;

#[path = "admin_smoke/qol_deploy_contract.rs"]
mod qol_deploy_contract;
#[path = "admin_smoke/qol_traffic_contract.rs"]
mod qol_traffic_contract;
