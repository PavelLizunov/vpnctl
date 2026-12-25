#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "admin_smoke/common.rs"]
mod common;

#[path = "admin_smoke/deploy_actions.rs"]
mod deploy_actions;
#[path = "admin_smoke/grants.rs"]
mod grants;
#[path = "admin_smoke/hysteria2_device.rs"]
mod hysteria2_device;

#[path = "admin_smoke/provider_first_vps.rs"]
mod provider_first_vps;
#[path = "admin_smoke/provisioning_delivery.rs"]
mod provisioning_delivery;

#[path = "admin_smoke/server_detail.rs"]
mod server_detail;

#[path = "admin_smoke/server_security.rs"]
mod server_security;
#[path = "admin_smoke/servers.rs"]
mod servers;

#[path = "admin_smoke/settings_integrations.rs"]
mod settings_integrations;
#[path = "admin_smoke/shell_nav.rs"]
mod shell_nav;

#[path = "admin_smoke/user_detail.rs"]
mod user_detail;
#[path = "admin_smoke/users.rs"]
mod users;
#[path = "admin_smoke/wizard.rs"]
mod wizard;
