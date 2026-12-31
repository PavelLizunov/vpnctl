# Codebase Inventory & Project Map

<!-- Generated deterministically by scripts/project-map.py. Do not edit directly. -->

## Overview

- **Workspace Crates:** 11
- **Tracked Rust Files:** 712 (416 prod / 296 test)
- **Total Rust LOC:** 302,846 (146,334 prod / 156,512 test)
- Counts classify whole files. Inline tests in production files stay in the production total.
- **Database Migrations:** 90
- **`daemon/src/app/routes.rs` `.route(...)` Registrations:** 180

## Workspace Crates & Targets

| Crate | Path | Version | Targets | Prod LOC (Files) | Test LOC (Files) | Total LOC |
|---|---|---|---|---|---|---|
| `vpnctl` | `cli` | 0.11.0-rc.1 | bin, 2 tests | 6,909 (20) | 1,631 (3) | **8,540** |
| `vpnctl-boosty-bridge` | `crates/boosty-bridge` | 0.11.0-rc.1 | lib, 2 tests | 1,483 (6) | 1,476 (2) | **2,959** |
| `vpnctl-core` | `crates/core` | 0.11.0-rc.1 | lib, 2 tests | 1,359 (13) | 68 (2) | **1,427** |
| `vpnctl-crypto` | `crates/crypto` | 0.11.0-rc.1 | lib, 1 test | 318 (1) | 125 (1) | **443** |
| `vpnctl-host-fingerprint` | `crates/host-fingerprint` | 0.11.0-rc.1 | lib, 2 tests | 193 (1) | 281 (2) | **474** |
| `vpnctl-http` | `crates/http` | 0.11.0-rc.1 | lib, 1 test | 18 (1) | 135 (1) | **153** |
| `vpnctl-inventory` | `crates/inventory` | 0.11.0-rc.1 | lib, 7 tests | 21,742 (77) | 42,042 (98) | **63,784** |
| `vpnctl-kernels` | `crates/kernels` | 0.11.0-rc.1 | lib, 1 test, 1 examples | 4,458 (17) | 7,038 (13) | **11,496** |
| `vpnctl-protocols` | `crates/protocols` | 0.11.0-rc.1 | lib, 1 test | 4,698 (27) | 9,355 (23) | **14,053** |
| `vpnctl-ssh` | `crates/ssh` | 0.11.0-rc.1 | lib, 4 tests | 3,854 (6) | 1,531 (7) | **5,385** |
| `vpnctld` | `daemon` | 0.11.0-rc.1 | lib, bin, 34 tests | 101,302 (247) | 92,830 (144) | **194,132** |
| **Total** | | | | **146,334 (416)** | **156,512 (296)** | **302,846** |

## Largest Rust Modules (Top 25)

| File | LOC | Crate | Role |
|---|---|---|---|
| `daemon/tests/admin_smoke/settings_integrations.rs` | 4,604 | `daemon` | Test |
| `daemon/src/handlers/p100_spec_tests.rs` | 4,077 | `daemon` | Test |
| `daemon/src/serverscamp/tests.rs` | 2,611 | `daemon` | Test |
| `daemon/tests/admin_smoke/servers.rs` | 2,576 | `daemon` | Test |
| `crates/inventory/tests/services/spec_corp_policy.rs` | 2,574 | `crates/inventory` | Test |
| `daemon/src/handlers/p100/upstream.rs` | 2,448 | `daemon` | Prod |
| `daemon/tests/spec_corp_policy_http.rs` | 2,363 | `daemon` | Test |
| `crates/kernels/src/sing_box/tests.rs` | 2,249 | `crates/kernels` | Test |
| `daemon/src/serverscamp.rs` | 2,240 | `daemon` | Prod |
| `crates/inventory/src/sqlite/tests.rs` | 2,234 | `crates/inventory` | Test |
| `crates/ssh/src/subprocess.rs` | 2,089 | `crates/ssh` | Prod |
| `daemon/tests/spec_corp_operator.rs` | 2,072 | `daemon` | Test |
| `daemon/src/serverscamp/web.rs` | 1,881 | `daemon` | Prod |
| `daemon/src/health_monitor/tests.rs` | 1,851 | `daemon` | Test |
| `daemon/tests/admin_smoke/users.rs` | 1,805 | `daemon` | Test |
| `daemon/src/node_probe_poller/alerts.rs` | 1,780 | `daemon` | Prod |
| `vendor/sqlx-sqlite/src/connection/explain.rs` | 1,779 | `other` | Prod |
| `crates/kernels/src/caddy/tests.rs` | 1,760 | `crates/kernels` | Test |
| `daemon/src/handlers/admin/boosty.rs` | 1,688 | `daemon` | Prod |
| `daemon/src/handlers/p100_telegram.rs` | 1,670 | `daemon` | Prod |
| `daemon/tests/admin_smoke/user_detail/traffic_activity.rs` | 1,613 | `daemon` | Test |
| `daemon/tests/admin_smoke/server_detail/setup_config.rs` | 1,597 | `daemon` | Test |
| `daemon/src/handlers/vpnrouter_assistant_spec_tests.rs` | 1,581 | `daemon` | Test |
| `daemon/tests/admin_smoke/alerts_health.rs` | 1,573 | `daemon` | Test |
| `daemon/src/handlers/admin/legacy/server_detail/config_protocols.rs` | 1,557 | `daemon` | Prod |

## Database Migrations (90)

| Version | Migration Name | File | Lines |
|---|---|---|---|
| `0001` | init | `crates/inventory/migrations/0001_init.sql` | 64 |
| `0002` | sub token | `crates/inventory/migrations/0002_sub_token.sql` | 17 |
| `0003` | sub access log | `crates/inventory/migrations/0003_sub_access_log.sql` | 46 |
| `0004` | sub access keep after user delete | `crates/inventory/migrations/0004_sub_access_keep_after_user_delete.sql` | 54 |
| `0005` | sub rate bans | `crates/inventory/migrations/0005_sub_rate_bans.sql` | 44 |
| `0006` | vpn connection stats | `crates/inventory/migrations/0006_vpn_connection_stats.sql` | 62 |
| `0007` | node health | `crates/inventory/migrations/0007_node_health.sql` | 67 |
| `0008` | users wireguard private | `crates/inventory/migrations/0008_users_wireguard_private.sql` | 29 |
| `0009` | server kernels | `crates/inventory/migrations/0009_server_kernels.sql` | 49 |
| `0010` | user traffic limits | `crates/inventory/migrations/0010_user_traffic_limits.sql` | 43 |
| `0011` | admin alerts | `crates/inventory/migrations/0011_admin_alerts.sql` | 108 |
| `0012` | admin alerts unacked index | `crates/inventory/migrations/0012_admin_alerts_unacked_index.sql` | 19 |
| `0013` | admin alerts unique unacked | `crates/inventory/migrations/0013_admin_alerts_unique_unacked.sql` | 60 |
| `0014` | notification settings | `crates/inventory/migrations/0014_notification_settings.sql` | 48 |
| `0015` | notification proxy via server | `crates/inventory/migrations/0015_notification_proxy_via_server.sql` | 37 |
| `0016` | grants per server uuid | `crates/inventory/migrations/0016_grants_per_server_uuid.sql` | 64 |
| `0017` | users vpn router device id | `crates/inventory/migrations/0017_users_vpn_router_device_id.sql` | 31 |
| `0018` | protocol visibility | `crates/inventory/migrations/0018_protocol_visibility.sql` | 72 |
| `0019` | sub access log richer metadata | `crates/inventory/migrations/0019_sub_access_log_richer_metadata.sql` | 47 |
| `0020` | sub access log tls fingerprint | `crates/inventory/migrations/0020_sub_access_log_tls_fingerprint.sql` | 42 |
| `0021` | sub access log vpn egress | `crates/inventory/migrations/0021_sub_access_log_vpn_egress.sql` | 84 |
| `0022` | vpn user daily | `crates/inventory/migrations/0022_vpn_user_daily.sql` | 72 |
| `0023` | dns ptr cache | `crates/inventory/migrations/0023_dns_ptr_cache.sql` | 45 |
| `0024` | vpn user destinations | `crates/inventory/migrations/0024_vpn_user_destinations.sql` | 54 |
| `0025` | vpn user sessions | `crates/inventory/migrations/0025_vpn_user_sessions.sql` | 50 |
| `0026` | users disabled | `crates/inventory/migrations/0026_users_disabled.sql` | 31 |
| `0027` | display settings | `crates/inventory/migrations/0027_display_settings.sql` | 30 |
| `0028` | servers reserved ports | `crates/inventory/migrations/0028_servers_reserved_ports.sql` | 28 |
| `0029` | servers display name | `crates/inventory/migrations/0029_servers_display_name.sql` | 15 |
| `0030` | servers auto suppress | `crates/inventory/migrations/0030_servers_auto_suppress.sql` | 22 |
| `0031` | servers udp pair enabled | `crates/inventory/migrations/0031_servers_udp_pair_enabled.sql` | 9 |
| `0032` | vpn connection stats ts index | `crates/inventory/migrations/0032_vpn_connection_stats_ts_index.sql` | 25 |
| `0033` | node health kernel versions | `crates/inventory/migrations/0033_node_health_kernel_versions.sql` | 56 |
| `0034` | vpn user source ips | `crates/inventory/migrations/0034_vpn_user_source_ips.sql` | 58 |
| `0035` | vpn user ip concurrency | `crates/inventory/migrations/0035_vpn_user_ip_concurrency.sql` | 39 |
| `0036` | notification language | `crates/inventory/migrations/0036_notification_language.sql` | 8 |
| `0037` | admin alerts telegram message id | `crates/inventory/migrations/0037_admin_alerts_telegram_message_id.sql` | 6 |
| `0038` | node health nic bytes | `crates/inventory/migrations/0038_node_health_nic_bytes.sql` | 13 |
| `0039` | grants granted at | `crates/inventory/migrations/0039_grants_granted_at.sql` | 5 |
| `0040` | boosty bridge | `crates/inventory/migrations/0040_boosty_bridge.sql` | 60 |
| `0041` | boosty multi user | `crates/inventory/migrations/0041_boosty_multi_user.sql` | 22 |
| `0042` | node health nrestarts | `crates/inventory/migrations/0042_node_health_nrestarts.sql` | 12 |
| `0043` | vpn server hourly | `crates/inventory/migrations/0043_vpn_server_hourly.sql` | 52 |
| `0044` | boosty automation | `crates/inventory/migrations/0044_boosty_automation.sql` | 11 |
| `0045` | reset sharing network peaks | `crates/inventory/migrations/0045_reset_sharing_network_peaks.sql` | 5 |
| `0046` | server resolved addresses | `crates/inventory/migrations/0046_server_resolved_addresses.sql` | 23 |
| `0047` | boosty sync lease | `crates/inventory/migrations/0047_boosty_sync_lease.sql` | 2 |
| `0048` | server quality samples | `crates/inventory/migrations/0048_server_quality_samples.sql` | 30 |
| `0049` | remove wgturn | `crates/inventory/migrations/0049_remove_wgturn.sql` | 45 |
| `0050` | remove dns tunnel | `crates/inventory/migrations/0050_remove_dns_tunnel.sql` | 46 |
| `0051` | node health sample id | `crates/inventory/migrations/0051_node_health_sample_id.sql` | 79 |
| `0052` | protocol assurance | `crates/inventory/migrations/0052_protocol_assurance.sql` | 22 |
| `0053` | server role | `crates/inventory/migrations/0053_server_role.sql` | 37 |
| `0054` | client detour | `crates/inventory/migrations/0054_client_detour.sql` | 38 |
| `0055` | vpn counter baselines | `crates/inventory/migrations/0055_vpn_counter_baselines.sql` | 21 |
| `0056` | quality measurement population | `crates/inventory/migrations/0056_quality_measurement_population.sql` | 24 |
| `0057` | server billing | `crates/inventory/migrations/0057_server_billing.sql` | 16 |
| `0058` | currency exchange | `crates/inventory/migrations/0058_currency_exchange.sql` | 78 |
| `0059` | public base url | `crates/inventory/migrations/0059_public_base_url.sql` | 6 |
| `0060` | retired user uuids | `crates/inventory/migrations/0060_retired_user_uuids.sql` | 38 |
| `0061` | audit payload server name | `crates/inventory/migrations/0061_audit_payload_server_name.sql` | 4 |
| `0062` | retention indexes | `crates/inventory/migrations/0062_retention_indexes.sql` | 8 |
| `0063` | user last activity | `crates/inventory/migrations/0063_user_last_activity.sql` | 54 |
| `0064` | node health server seq | `crates/inventory/migrations/0064_node_health_server_seq.sql` | 3 |
| `0065` | admin session secret | `crates/inventory/migrations/0065_admin_session_secret.sql` | 6 |
| `0066` | grant wg octet | `crates/inventory/migrations/0066_grant_wg_octet.sql` | 23 |
| `0067` | vpn server hourly seed fix | `crates/inventory/migrations/0067_vpn_server_hourly_seed_fix.sql` | 50 |
| `0068` | vpn cumulative generation | `crates/inventory/migrations/0068_vpn_cumulative_generation.sql` | 18 |
| `0069` | alert delivery state | `crates/inventory/migrations/0069_alert_delivery_state.sql` | 15 |
| `0070` | server traffic limits | `crates/inventory/migrations/0070_server_traffic_limits.sql` | 8 |
| `0071` | corp policy | `crates/inventory/migrations/0071_corp_policy.sql` | 68 |
| `0072` | service path incidents | `crates/inventory/migrations/0072_service_path_incidents.sql` | 16 |
| `0073` | ssh access | `crates/inventory/migrations/0073_ssh_access.sql` | 7 |
| `0074` | corp telephony | `crates/inventory/migrations/0074_corp_telephony.sql` | 14 |
| `0075` | corp companies | `crates/inventory/migrations/0075_corp_companies.sql` | 97 |
| `0076` | server security reports | `crates/inventory/migrations/0076_server_security_reports.sql` | 6 |
| `0077` | new server bandwidth default | `crates/inventory/migrations/0077_new_server_bandwidth_default.sql` | 5 |
| `0078` | desktop subscription core | `crates/inventory/migrations/0078_desktop_subscription_core.sql` | 1 |
| `0079` | user admin note | `crates/inventory/migrations/0079_user_admin_note.sql` | 4 |
| `0080` | p100 tokens | `crates/inventory/migrations/0080_p100_tokens.sql` | 9 |
| `0081` | suflyor p100 requests | `crates/inventory/migrations/0081_suflyor_p100_requests.sql` | 94 |
| `0082` | server legacy subscription label | `crates/inventory/migrations/0082_server_legacy_subscription_label.sql` | 1 |
| `0083` | serverscamp replacement | `crates/inventory/migrations/0083_serverscamp_replacement.sql` | 10 |
| `0084` | serverscamp auto policy | `crates/inventory/migrations/0084_serverscamp_auto_policy.sql` | 17 |
| `0085` | provider vps orders | `crates/inventory/migrations/0085_provider_vps_orders.sql` | 18 |
| `0086` | server metered billing | `crates/inventory/migrations/0086_server_metered_billing.sql` | 14 |
| `0087` | server subscription audience | `crates/inventory/migrations/0087_server_subscription_audience.sql` | 6 |
| `0088` | vpn user daily zero sample | `crates/inventory/migrations/0088_vpn_user_daily_zero_sample.sql` | 5 |
| `0089` | user access plan | `crates/inventory/migrations/0089_user_access_plan.sql` | 21 |
| `0090` | history retention | `crates/inventory/migrations/0090_history_retention.sql` | 55 |

## `daemon/src/app/routes.rs` `.route(...)` Registrations (180)

| Method | Path | Handler |
|---|---|---|
| `GET` | `/admin` | `admin::dashboard` |
| `GET` | `/admin/` | `admin::dashboard` |
| `GET` | `/admin/activity` | `admin::dashboard_activity` |
| `GET` | `/admin/alerts` | `admin::alerts` |
| `GET` | `/admin/alerts/` | `admin::alerts` |
| `POST` | `/admin/alerts/ack-all` | `admin::alert_ack_all` |
| `POST` | `/admin/alerts/ack-family/{prefix}` | `admin::alert_ack_family` |
| `POST` | `/admin/alerts/{id}/ack` | `admin::alert_ack` |
| `GET` | `/admin/audit` | `admin::audit` |
| `GET` | `/admin/audit.csv` | `admin::audit_csv` |
| `GET` | `/admin/audit/` | `admin::audit` |
| `GET` | `/admin/backup/download/{name}` | `admin::backup_download` |
| `POST` | `/admin/backup/self-test` | `admin::backup_self_test` |
| `POST` | `/admin/backup/snapshot` | `admin::backup_snapshot_now` |
| `GET` | `/admin/boosty` | `admin::boosty_page` |
| `POST` | `/admin/boosty/author/refresh` | `admin::boosty_author_refresh` |
| `POST` | `/admin/boosty/author/refresh-conversation` | `admin::boosty_author_refresh_conversation` |
| `POST` | `/admin/boosty/disable/{user}` | `admin::boosty_disable` |
| `POST` | `/admin/boosty/inbox/action` | `admin::boosty_inbox_action` |
| `POST` | `/admin/boosty/link` | `admin::boosty_link` |
| `POST` | `/admin/boosty/settings` | `admin::boosty_settings_save` |
| `POST` | `/admin/boosty/sync` | `admin::boosty_sync_now` |
| `POST` | `/admin/boosty/unlink/{user}` | `admin::boosty_unlink` |
| `GET` | `/admin/live` | `admin::dashboard_live` |
| `GET` | `/admin/live/snapshot` | `admin::live_snapshot` |
| `POST` | `/admin/logout` | `admin::logout` |
| `GET` | `/admin/monitoring` | `admin::monitoring` |
| `GET` | `/admin/monitoring/` | `admin::monitoring` |
| `GET` | `/admin/monitoring/cheburcheck` | `admin::cheburcheck_overview` |
| `GET` | `/admin/monitoring/private-checks` | `admin::private_checks_page` |
| `POST` | `/admin/monitoring/private-checks` | `admin::private_checks_run` |
| `POST` | `/admin/monitoring/probe-all` | `admin::monitoring_probe_all` |
| `GET` | `/admin/monitoring/security` | `admin::server_security::fleet` |
| `GET` | `/admin/overview` | `admin::dashboard` |
| `GET` | `/admin/search` | `admin::search` |
| `GET` | `/admin/servers` | `admin::servers` |
| `GET` | `/admin/servers/` | `admin::servers` |
| `GET` | `/admin/servers/billing` | `admin::servers_billing` |
| `GET` | `/admin/servers/billing/` | `admin::servers_billing` |
| `POST` | `/admin/servers/billing/refresh-rates` | `admin::billing_refresh_rates` |
| `POST` | `/admin/servers/billing/settings` | `admin::billing_update_settings` |
| `GET` | `/admin/servers/deploy-all/sse` | `admin::servers_deploy_all_sse` |
| `GET` | `/admin/servers/new` | `admin::wizard_new` |
| `POST` | `/admin/servers/new` | `admin::wizard_new_submit` |
| `GET` | `/admin/servers/new/` | `admin::wizard_new` |
| `POST` | `/admin/servers/new/` | `admin::wizard_new_submit` |
| `GET` | `/admin/servers/new/step-2` | `admin::wizard_step2_stub` |
| `GET` | `/admin/servers/new/step-2/` | `admin::wizard_step2_stub` |
| `GET` | `/admin/servers/new/step-2/sse` | `admin::wizard_step2_sse` |
| `GET` | `/admin/servers/order-vps/{id}` | `crate::provider_first_vps::web::view` |
| `POST` | `/admin/servers/order-vps/{id}` | `crate::provider_first_vps::web::recover` |
| `POST` | `/admin/servers/quick-add` | `admin::server_quick_add` |
| `GET` | `/admin/servers/update-kernels-all/sse` | `admin::servers_update_kernels_all_sse` |
| `GET` | `/admin/servers/{id}` | `admin::server_detail` |
| `GET` | `/admin/servers/{id}/` | `admin::server_detail` |
| `GET` | `/admin/servers/{id}/activity` | `admin::server_detail_activity` |
| `POST` | `/admin/servers/{id}/auto-suppress` | `admin::server_set_auto_suppress` |
| `POST` | `/admin/servers/{id}/billing` | `admin::server_set_billing` |
| `POST` | `/admin/servers/{id}/billing/advance` | `admin::server_advance_billing` |
| `GET` | `/admin/servers/{id}/cheburcheck` | `admin::cheburcheck_page` |
| `POST` | `/admin/servers/{id}/cheburcheck` | `admin::cheburcheck_run` |
| `POST` | `/admin/servers/{id}/client-detour` | `admin::server_set_client_detour_via` |
| `POST` | `/admin/servers/{id}/delete` | `admin::server_delete` |
| `GET` | `/admin/servers/{id}/delete-confirm` | `admin::server_delete_confirm` |
| `POST` | `/admin/servers/{id}/deploy` | `admin::server_deploy` |
| `GET` | `/admin/servers/{id}/deploy/sse` | `admin::server_deploy_sse` |
| `POST` | `/admin/servers/{id}/desktop-subscription` | `admin::server_set_desktop_subscription` |
| `POST` | `/admin/servers/{id}/direct-ipv6` | `admin::server_set_direct_ipv6` |
| `POST` | `/admin/servers/{id}/display-name` | `admin::server_set_display_name` |
| `GET` | `/admin/servers/{id}/dnstt-check/sse` | `admin::dnstt_check` |
| `POST` | `/admin/servers/{id}/dnstt-config` | `admin::server_set_dnstt_config` |
| `GET` | `/admin/servers/{id}/grants` | `admin::server_detail_grants_tab` |
| `POST` | `/admin/servers/{id}/grants` | `admin::server_grant_user_form` |
| `POST` | `/admin/servers/{id}/grants/_grant-all` | `admin::server_grant_all_users` |
| `POST` | `/admin/servers/{id}/grants/_revoke-all` | `admin::server_revoke_all_users` |
| `POST` | `/admin/servers/{id}/hoster` | `admin::server_set_hoster` |
| `POST` | `/admin/servers/{id}/hysteria2-obfs-rotate` | `admin::server_rotate_hysteria2_obfs` |
| `POST` | `/admin/servers/{id}/kernels/{kernel}/disable` | `admin::server_disable_kernel` |
| `POST` | `/admin/servers/{id}/kernels/{kernel}/enable` | `admin::server_enable_kernel` |
| `POST` | `/admin/servers/{id}/maintenance` | `admin::server_maintenance` |
| `POST` | `/admin/servers/{id}/mieru-config` | `admin::server_set_mieru_config` |
| `POST` | `/admin/servers/{id}/naive-config` | `admin::server_set_naive_config` |
| `GET` | `/admin/servers/{id}/protocols` | `admin::server_detail_protocols_tab` |
| `POST` | `/admin/servers/{id}/protocols/{proto}/disable` | `admin::server_disable_protocol` |
| `POST` | `/admin/servers/{id}/protocols/{proto}/enable` | `admin::server_enable_protocol` |
| `POST` | `/admin/servers/{id}/push-deploy-key` | `admin::server_push_deploy_key` |
| `POST` | `/admin/servers/{id}/quic-tls-config` | `admin::server_set_quic_tls_config` |
| `POST` | `/admin/servers/{id}/reality-config` | `admin::server_set_reality_config` |
| `POST` | `/admin/servers/{id}/reserved-ports` | `admin::server_set_reserved_ports` |
| `POST` | `/admin/servers/{id}/routing-policy` | `admin::server_set_routing_policy` |
| `GET` | `/admin/servers/{id}/security` | `admin::server_security::detail` |
| `POST` | `/admin/servers/{id}/security/apply` | `admin::server_security::apply` |
| `POST` | `/admin/servers/{id}/security/check` | `admin::server_security::check` |
| `GET` | `/admin/servers/{id}/serverscamp-replacement` | `crate::serverscamp::web::view` |
| `POST` | `/admin/servers/{id}/serverscamp-replacement` | `crate::serverscamp::web::submit` |
| `POST` | `/admin/servers/{id}/set-fingerprint` | `admin::server_set_fingerprint` |
| `GET` | `/admin/servers/{id}/setup` | `admin::server_detail_setup` |
| `POST` | `/admin/servers/{id}/ss2022-mode` | `admin::server_set_ss2022_mode` |
| `POST` | `/admin/servers/{id}/ssh-check` | `admin::ssh_access::recheck` |
| `GET` | `/admin/servers/{id}/status` | `admin::server_detail` |
| `POST` | `/admin/servers/{id}/subscription-audience` | `admin::server_set_subscription_audience` |
| `POST` | `/admin/servers/{id}/traffic-limit` | `admin::server_set_traffic_limit` |
| `POST` | `/admin/servers/{id}/trusttunnel-config` | `admin::server_set_trusttunnel_config` |
| `POST` | `/admin/servers/{id}/turnrelay-config` | `admin::server_set_turnrelay_config` |
| `POST` | `/admin/servers/{id}/turnrelay-relay-config` | `admin::server_set_turnrelay_relay_config` |
| `POST` | `/admin/servers/{id}/udp-pair` | `admin::server_set_udp_pair` |
| `GET` | `/admin/servers/{id}/update-kernels/sse` | `admin::server_update_kernels_sse` |
| `POST` | `/admin/servers/{id}/user-bandwidth` | `admin::server_set_user_bandwidth` |
| `POST` | `/admin/servers/{id}/user-bandwidth-default` | `admin::server_set_new_server_bandwidth_default` |
| `POST` | `/admin/servers/{id}/vlessgrpc-config` | `admin::server_set_vlessgrpc_config` |
| `POST` | `/admin/servers/{id}/vlessws-config` | `admin::server_set_vlessws_config` |
| `POST` | `/admin/servers/{id}/vmess-config` | `admin::server_set_vmess_config` |
| `POST` | `/admin/servers/{id}/vpn-check` | `admin::vpn_check::save` |
| `POST` | `/admin/servers/{sid}/grants/{uid}` | `admin::server_grant_user` |
| `POST` | `/admin/servers/{sid}/grants/{uid}/revoke` | `admin::server_revoke_user` |
| `POST` | `/admin/servers/{sid}/protocols/{pid}/hide` | `admin::server_protocol_hide` |
| `POST` | `/admin/servers/{sid}/protocols/{pid}/unhide` | `admin::server_protocol_unhide` |
| `GET` | `/admin/settings` | `admin::settings` |
| `GET` | `/admin/settings/` | `admin::settings` |
| `GET` | `/admin/settings/appearance` | `admin::settings` |
| `GET` | `/admin/settings/backups` | `admin::settings_backups` |
| `POST` | `/admin/settings/digest-now` | `admin::settings_digest_now` |
| `GET` | `/admin/settings/geoip/update-now` | `admin::settings_geoip_update_now_sse` |
| `POST` | `/admin/settings/notification-language` | `admin::settings_notification_language` |
| `GET` | `/admin/settings/notifications` | `admin::settings_notifications` |
| `POST` | `/admin/settings/public-url` | `admin::settings_public_url_set` |
| `GET` | `/admin/settings/system` | `admin::settings_system` |
| `POST` | `/admin/settings/telegram` | `admin::settings_telegram` |
| `POST` | `/admin/settings/telegram/test` | `admin::settings_telegram_test` |
| `POST` | `/admin/settings/timezone` | `admin::settings_timezone_set` |
| `GET` | `/admin/sharing` | `admin::sharing` |
| `GET` | `/admin/sharing/` | `admin::sharing` |
| `POST` | `/admin/sse-ticket` | `admin::sse_ticket` |
| `POST` | `/admin/tweak/{kind}` | `admin::set_tweak` |
| `GET` | `/admin/users` | `admin::users` |
| `POST` | `/admin/users` | `admin::user_create` |
| `GET` | `/admin/users/` | `admin::users` |
| `POST` | `/admin/users/` | `admin::user_create` |
| `GET` | `/admin/users/{id}` | `admin::user_detail` |
| `GET` | `/admin/users/{id}/` | `admin::user_detail` |
| `GET` | `/admin/users/{id}/access` | `admin::user_detail_access` |
| `POST` | `/admin/users/{id}/access-plan` | `admin::user_set_access_plan` |
| `GET` | `/admin/users/{id}/access.csv` | `admin::user_access_csv` |
| `GET` | `/admin/users/{id}/activity` | `admin::user_detail_activity` |
| `GET` | `/admin/users/{id}/amneziawg/{version}/conf/{server_id}` | `admin::user_amneziawg_conf_download` |
| `POST` | `/admin/users/{id}/delete` | `admin::user_delete` |
| `GET` | `/admin/users/{id}/delete-confirm` | `admin::user_delete_confirm` |
| `GET` | `/admin/users/{id}/delivery` | `admin::user_detail_delivery` |
| `GET` | `/admin/users/{id}/deploy-pending/sse` | `admin::user_deploy_pending_sse` |
| `POST` | `/admin/users/{id}/disable` | `admin::user_set_disabled_true` |
| `POST` | `/admin/users/{id}/enable` | `admin::user_set_disabled_false` |
| `POST` | `/admin/users/{id}/grants/{server_id}` | `admin::user_grant_server` |
| `POST` | `/admin/users/{id}/grants/{server_id}/revoke` | `admin::user_revoke_server` |
| `POST` | `/admin/users/{id}/note` | `admin::user_set_note` |
| `GET` | `/admin/users/{id}/overview` | `admin::user_detail` |
| `POST` | `/admin/users/{id}/sub-token/regenerate` | `admin::user_regen_sub_token` |
| `GET` | `/admin/users/{id}/traffic` | `admin::user_detail_traffic` |
| `POST` | `/admin/users/{id}/traffic-limit` | `admin::user_set_traffic_limit` |
| `POST` | `/admin/users/{id}/tuic-password/mint` | `admin::user_mint_tuic_password` |
| `POST` | `/admin/users/{id}/uuid/rotate` | `admin::user_rotate_uuid` |
| `GET` | `/admin/users/{id}/wireguard/conf/{server_id}` | `admin::user_wireguard_conf_download` |
| `POST` | `/admin/users/{id}/wireguard/regenerate` | `admin::user_regen_wireguard` |
| `POST` | `/admin/users/{uid}/grants/{sid}/protocols/{pid}/disable` | `admin::grant_protocol_disable` |
| `POST` | `/admin/users/{uid}/grants/{sid}/protocols/{pid}/enable` | `admin::grant_protocol_enable` |
| `ANY` | `/admin/{*unmatched}` | `axum::routing::any(|| async { admin::not_found("page not found") })` |
| `GET` | `/api/v1/app/config` | `handlers::vpn_router::get_config_root_catchall` |
| `GET` | `/api/v1/app/config/` | `handlers::vpn_router::get_config_root_catchall` |
| `GET` | `/api/v1/app/config/{*tail}` | `handlers::vpn_router::get_config` |
| `GET` | `/api/v1/app/node-status/device` | `handlers::client_nodes::unauthorized_nodes` |
| `GET` | `/api/v1/app/node-status/device/` | `handlers::client_nodes::unauthorized_nodes` |
| `GET` | `/api/v1/app/node-status/device/{*tail}` | `handlers::client_nodes::get_device_nodes` |
| `GET` | `/api/v1/app/node-status/subscription` | `handlers::client_nodes::unauthorized_nodes` |
| `GET` | `/api/v1/app/node-status/subscription/` | `handlers::client_nodes::unauthorized_nodes` |
| `GET` | `/api/v1/app/node-status/subscription/{*tail}` | `handlers::client_nodes::get_subscription_nodes` |
| `GET` | `/api/v1/health` | `handlers::health::get` |
| `GET` | `/api/v1/stats/sub-access` | `handlers::stats::sub_access` |
| `GET` | `/api/v1/sub/{token}` | `handlers::sub::get_mihomo` |
| `POST` | `/api/v1/vpnrouter/probes` | `handlers::vpnrouter_probes::receive` |
| `POST` | `/api/v1/vpnrouter/quality` | `handlers::vpnrouter_quality::receive` |
| `GET` | `/sub/{token}` | `handlers::sub::get` |
