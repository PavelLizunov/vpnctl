use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::extract::MatchedPath;
use axum::http::Request;
use axum::routing::{get, post};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::services::ServeDir;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::info_span;

use crate::handlers;
use crate::handlers::auth::{AuthConfigError, BasicAuth};

use super::state::AppState;

const ADMIN_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
    script-src 'self'; \
    style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; \
    font-src 'self' https://fonts.gstatic.com; \
    connect-src 'self'; \
    frame-ancestors 'none'; \
    object-src 'none'; \
    base-uri 'self'; \
    form-action 'self'";
// A percent-encoded four-byte Unicode character can take twelve form bytes.
const ADMIN_NOTE_FORM_BYTES: usize = 32 * 1024;

pub fn router(state: AppState) -> Router {
    let auth = BasicAuth::from_env(&state.admin_session_secret);
    let config = crate::corp_operator::OperatorConfig::from_auth(
        auth.as_ref().ok().cloned().flatten(),
        std::env::var("VPNCTLD_CORP_OPERATOR_ORIGIN").ok(),
    );
    router_with_admin_auth(state, config, auth)
}

pub fn router_with_corp_operator(
    state: AppState,
    config: crate::corp_operator::OperatorConfig,
) -> Router {
    let auth = BasicAuth::from_env(&state.admin_session_secret);
    router_with_admin_auth(state, config, auth)
}

fn router_with_admin_auth(
    state: AppState,
    mut config: crate::corp_operator::OperatorConfig,
    auth: Result<Option<BasicAuth>, AuthConfigError>,
) -> Router {
    if let Ok(Some(admin)) = &auth {
        config.share_admin_sessions(admin);
    }
    let allow_legacy_alias_redirects = !matches!(auth, Ok(None));
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
        let matched = req
            .extensions()
            .get::<MatchedPath>()
            .map_or("<unknown>", MatchedPath::as_str);
        info_span!("http", method = %req.method(), path = matched)
    });

    let admin_router = admin_router(state.clone(), auth);
    let p100_router = handlers::p100::router(state.clone());

    let public_router = Router::new()
        .merge(handlers::nina_assistant::from_env())
        .merge(handlers::suflyor_assistant::from_env())
        .merge(handlers::vpnrouter_assistant::from_env())
        .route(
            "/api/v1/app/node-status/device/{*tail}",
            get(handlers::client_nodes::get_device_nodes),
        )
        .route(
            "/api/v1/app/node-status/subscription/{*tail}",
            get(handlers::client_nodes::get_subscription_nodes),
        )
        .route(
            "/api/v1/app/node-status/device",
            get(handlers::client_nodes::unauthorized_nodes),
        )
        .route(
            "/api/v1/app/node-status/device/",
            get(handlers::client_nodes::unauthorized_nodes),
        )
        .route(
            "/api/v1/app/node-status/subscription",
            get(handlers::client_nodes::unauthorized_nodes),
        )
        .route(
            "/api/v1/app/node-status/subscription/",
            get(handlers::client_nodes::unauthorized_nodes),
        )
        .route("/api/v1/health", get(handlers::health::get))
        .route("/sub/{token}", get(handlers::sub::get))
        .route("/api/v1/sub/{token}", get(handlers::sub::get_mihomo))
        .route(
            "/api/v1/app/config/{*tail}",
            get(handlers::vpn_router::get_config),
        )
        .route(
            "/api/v1/app/config",
            get(handlers::vpn_router::get_config_root_catchall),
        )
        .route(
            "/api/v1/app/config/",
            get(handlers::vpn_router::get_config_root_catchall),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                axum::http::HeaderValue::from_static("nosniff"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::X_FRAME_OPTIONS,
                axum::http::HeaderValue::from_static("DENY"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::REFERRER_POLICY,
                axum::http::HeaderValue::from_static("no-referrer"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::HeaderName::from_static("permissions-policy"),
                axum::http::HeaderValue::from_static(
                    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), \
                 magnetometer=(), microphone=(), payment=(), usb=()",
                ),
            ),
        );

    let reports_router = Router::new()
        .route(
            "/api/v1/vpnrouter/quality",
            post(handlers::vpnrouter_quality::receive),
        )
        .route(
            "/api/v1/vpnrouter/probes",
            post(handlers::vpnrouter_probes::receive),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                axum::http::HeaderValue::from_static("nosniff"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::X_FRAME_OPTIONS,
                axum::http::HeaderValue::from_static("DENY"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::REFERRER_POLICY,
                axum::http::HeaderValue::from_static("no-referrer"),
            ),
        )
        .with_state(state.clone());

    let legacy = public_router
        .with_state(state.clone())
        .layer(RequestBodyLimitLayer::new(8 * 1024))
        .merge(reports_router)
        .merge(admin_router)
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(15),
        ));

    let legacy = legacy.merge(p100_router);
    let operator =
        crate::corp_operator::isolate(legacy, state.clone(), config, allow_legacy_alias_redirects);
    // Keep host isolation, timeouts and request limits on both receivers.
    // Do not create request spans or emit TraceLayer events for reports.
    use axum::response::IntoResponse;
    use tower::{Layer, ServiceExt};
    crate::corp_portal::isolate(operator, state).layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let trace = trace_layer.clone();
            async move {
                if matches!(
                    request.uri().path(),
                    "/api/v1/vpnrouter/quality" | "/api/v1/vpnrouter/probes"
                ) {
                    return next.run(request).await;
                }
                let Ok(response) = trace.layer(next).oneshot(request).await;
                response.into_response()
            }
        },
    ))
}

pub(crate) fn admin_assets_dir() -> PathBuf {
    [
        PathBuf::from("assets"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets"),
        PathBuf::from("daemon/assets"),
    ]
    .into_iter()
    .find(|p| p.exists())
    .unwrap_or_else(|| PathBuf::from("daemon/assets"))
}

pub(super) fn validate_admin_assets(dir: &Path) -> anyhow::Result<()> {
    for name in ["admin.js", "admin.css", "icons.svg", "favicon.svg"] {
        let path = dir.join(name);
        let file = std::fs::File::open(&path).with_context(|| {
            format!(
                "vpnctld refuses to start: required admin asset {} is missing or unreadable",
                path.display()
            )
        })?;
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "vpnctld refuses to start: required admin asset {} is not a regular file",
            path.display()
        );
    }
    Ok(())
}

fn admin_router(state: AppState, auth: Result<Option<BasicAuth>, AuthConfigError>) -> Router {
    use crate::handlers::admin;

    let assets_dir = admin_assets_dir();

    let with_admin = Router::new()
        .route(
            "/api/v1/stats/sub-access",
            get(handlers::stats::sub_access).layer(
                tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                ),
            ),
        )
        .route("/admin", get(admin::dashboard))
        .route("/admin/", get(admin::dashboard))
        .route("/admin/overview", get(admin::dashboard))
        .route("/admin/live", get(admin::dashboard_live))
        .route("/admin/live/snapshot", get(admin::live_snapshot))
        .route("/admin/activity", get(admin::dashboard_activity))
        .route("/admin/sharing", get(admin::sharing))
        .route("/admin/sharing/", get(admin::sharing))
        .route("/admin/monitoring", get(admin::monitoring))
        .route("/admin/monitoring/", get(admin::monitoring))
        .route(
            "/admin/monitoring/cheburcheck",
            get(admin::cheburcheck_overview),
        )
        .route(
            "/admin/servers/{id}/cheburcheck",
            get(admin::cheburcheck_page).post(admin::cheburcheck_run),
        )
        .route(
            "/admin/monitoring/probe-all",
            post(admin::monitoring_probe_all),
        )
        .route(
            "/admin/monitoring/private-checks",
            get(admin::private_checks_page).post(admin::private_checks_run),
        )
        .route("/admin/servers", get(admin::servers))
        .route("/admin/servers/", get(admin::servers))
        .route(
            crate::provider_first_vps::web::ORDERS_PATH,
            get(crate::provider_first_vps::web::index)
                .post(crate::provider_first_vps::web::approve),
        )
        .route(
            crate::provider_first_vps::web::QUOTE_PATH,
            post(crate::provider_first_vps::web::quote),
        )
        .route(
            "/admin/servers/order-vps/{id}",
            get(crate::provider_first_vps::web::view).post(crate::provider_first_vps::web::recover),
        )
        .route(
            "/admin/monitoring/security",
            get(admin::server_security::fleet),
        )
        .route(
            "/admin/servers/{id}/security",
            get(admin::server_security::detail),
        )
        .route(
            "/admin/servers/{id}/security/check",
            post(admin::server_security::check),
        )
        .route(
            "/admin/servers/{id}/security/apply",
            post(admin::server_security::apply),
        )
        .route("/admin/servers/billing", get(admin::servers_billing))
        .route("/admin/servers/billing/", get(admin::servers_billing))
        .route(
            "/admin/servers/billing/settings",
            post(admin::billing_update_settings),
        )
        .route(
            "/admin/servers/billing/refresh-rates",
            post(admin::billing_refresh_rates),
        )
        .route(
            "/admin/servers/{id}/billing",
            post(admin::server_set_billing),
        )
        .route(
            "/admin/servers/{id}/billing/advance",
            post(admin::server_advance_billing),
        )
        .route("/admin/servers/{id}", get(admin::server_detail))
        .route("/admin/servers/{id}/", get(admin::server_detail))
        .route("/admin/servers/{id}/status", get(admin::server_detail))
        .route(
            "/admin/servers/{id}/activity",
            get(admin::server_detail_activity),
        )
        .route(
            "/admin/servers/{id}/protocols",
            get(admin::server_detail_protocols_tab),
        )
        .route(
            "/admin/servers/{id}/grants",
            get(admin::server_detail_grants_tab).post(admin::server_grant_user_form),
        )
        .route("/admin/servers/{id}/setup", get(admin::server_detail_setup))
        .route(
            "/admin/servers/{id}/serverscamp-replacement",
            get(crate::serverscamp::web::view).post(crate::serverscamp::web::submit),
        )
        .route(
            "/admin/servers/{id}/vpn-check",
            post(admin::vpn_check::save),
        )
        .route(
            "/admin/servers/{id}/ssh-check",
            post(admin::ssh_access::recheck),
        )
        .route(
            "/admin/servers/{id}/set-fingerprint",
            post(admin::server_set_fingerprint),
        )
        .route(
            "/admin/servers/{id}/routing-policy",
            post(admin::server_set_routing_policy),
        )
        .route(
            "/admin/servers/{id}/client-detour",
            post(admin::server_set_client_detour_via),
        )
        .route(
            "/admin/servers/{id}/direct-ipv6",
            post(admin::server_set_direct_ipv6),
        )
        .route(
            "/admin/servers/{id}/desktop-subscription",
            post(admin::server_set_desktop_subscription),
        )
        .route(
            "/admin/servers/{id}/subscription-audience",
            post(admin::server_set_subscription_audience),
        )
        .route(
            "/admin/servers/{id}/display-name",
            post(admin::server_set_display_name),
        )
        .route("/admin/servers/{id}/hoster", post(admin::server_set_hoster))
        .route(
            "/admin/servers/{id}/naive-config",
            post(admin::server_set_naive_config),
        )
        .route(
            "/admin/servers/{id}/vlessws-config",
            post(admin::server_set_vlessws_config),
        )
        .route(
            "/admin/servers/{id}/reality-config",
            post(admin::server_set_reality_config),
        )
        .route(
            "/admin/servers/{id}/quic-tls-config",
            post(admin::server_set_quic_tls_config),
        )
        .route(
            "/admin/servers/{id}/hysteria2-obfs-rotate",
            post(admin::server_rotate_hysteria2_obfs),
        )
        .route(
            "/admin/servers/{id}/vmess-config",
            post(admin::server_set_vmess_config),
        )
        .route(
            "/admin/servers/{id}/vlessgrpc-config",
            post(admin::server_set_vlessgrpc_config),
        )
        .route(
            "/admin/servers/{id}/trusttunnel-config",
            post(admin::server_set_trusttunnel_config),
        )
        .route(
            "/admin/servers/{id}/mieru-config",
            post(admin::server_set_mieru_config),
        )
        .route(
            "/admin/servers/{id}/dnstt-config",
            post(admin::server_set_dnstt_config),
        )
        .route(
            "/admin/servers/{id}/turnrelay-config",
            post(admin::server_set_turnrelay_config),
        )
        .route(
            "/admin/servers/{id}/turnrelay-relay-config",
            post(admin::server_set_turnrelay_relay_config),
        )
        .route(
            "/admin/servers/{id}/dnstt-check/sse",
            get(admin::dnstt_check),
        )
        .route(
            "/admin/servers/{id}/user-bandwidth",
            post(admin::server_set_user_bandwidth),
        )
        .route(
            "/admin/servers/{id}/user-bandwidth-default",
            post(admin::server_set_new_server_bandwidth_default),
        )
        .route(
            "/admin/servers/{id}/ss2022-mode",
            post(admin::server_set_ss2022_mode),
        )
        .route(
            "/admin/servers/{id}/auto-suppress",
            post(admin::server_set_auto_suppress),
        )
        .route(
            "/admin/servers/{id}/udp-pair",
            post(admin::server_set_udp_pair),
        )
        .route(
            "/admin/servers/{id}/delete-confirm",
            get(admin::server_delete_confirm),
        )
        .route("/admin/servers/{id}/delete", post(admin::server_delete))
        .route(
            "/admin/servers/{id}/reserved-ports",
            post(admin::server_set_reserved_ports),
        )
        .route("/admin/servers/quick-add", post(admin::server_quick_add))
        .route("/admin/sse-ticket", post(admin::sse_ticket))
        .route("/admin/servers/{id}/deploy", post(admin::server_deploy))
        .route(
            "/admin/servers/{id}/deploy/sse",
            get(admin::server_deploy_sse),
        )
        .route(
            "/admin/servers/deploy-all/sse",
            get(admin::servers_deploy_all_sse),
        )
        .route(
            "/admin/servers/{id}/update-kernels/sse",
            get(admin::server_update_kernels_sse),
        )
        .route(
            "/admin/servers/update-kernels-all/sse",
            get(admin::servers_update_kernels_all_sse),
        )
        .route(
            "/admin/servers/{sid}/protocols/{pid}/hide",
            post(admin::server_protocol_hide),
        )
        .route(
            "/admin/servers/{sid}/protocols/{pid}/unhide",
            post(admin::server_protocol_unhide),
        )
        .route(
            "/admin/users/{uid}/grants/{sid}/protocols/{pid}/disable",
            post(admin::grant_protocol_disable),
        )
        .route(
            "/admin/users/{uid}/grants/{sid}/protocols/{pid}/enable",
            post(admin::grant_protocol_enable),
        )
        .route(
            "/admin/servers/{sid}/grants/{uid}",
            post(admin::server_grant_user),
        )
        .route(
            "/admin/servers/{sid}/grants/{uid}/revoke",
            post(admin::server_revoke_user),
        )
        .route(
            "/admin/servers/{id}/protocols/{proto}/enable",
            post(admin::server_enable_protocol),
        )
        .route(
            "/admin/servers/{id}/protocols/{proto}/disable",
            post(admin::server_disable_protocol),
        )
        .route(
            "/admin/servers/{id}/kernels/{kernel}/enable",
            post(admin::server_enable_kernel),
        )
        .route(
            "/admin/servers/{id}/kernels/{kernel}/disable",
            post(admin::server_disable_kernel),
        )
        .route("/admin/servers/new", get(admin::wizard_new))
        .route("/admin/servers/new/", get(admin::wizard_new))
        .route("/admin/servers/new", post(admin::wizard_new_submit))
        .route("/admin/servers/new/", post(admin::wizard_new_submit))
        .route("/admin/servers/new/step-2", get(admin::wizard_step2_stub))
        .route("/admin/servers/new/step-2/", get(admin::wizard_step2_stub))
        .route(
            "/admin/servers/new/step-2/sse",
            get(admin::wizard_step2_sse),
        )
        .route("/admin/users", get(admin::users))
        .route("/admin/users/", get(admin::users))
        .route("/admin/users", post(admin::user_create))
        .route("/admin/users/", post(admin::user_create))
        .route("/admin/users/{id}", get(admin::user_detail))
        .route("/admin/users/{id}/", get(admin::user_detail))
        .route("/admin/users/{id}/overview", get(admin::user_detail))
        .route(
            "/admin/users/{id}/delivery",
            get(admin::user_detail_delivery),
        )
        .route("/admin/users/{id}/access", get(admin::user_detail_access))
        .route("/admin/users/{id}/access.csv", get(admin::user_access_csv))
        .route(
            "/admin/users/{id}/deploy-pending/sse",
            get(admin::user_deploy_pending_sse),
        )
        .route(
            "/admin/users/{id}/activity",
            get(admin::user_detail_activity),
        )
        .route("/admin/users/{id}/traffic", get(admin::user_detail_traffic))
        .route(
            "/admin/users/{id}/sub-token/regenerate",
            post(admin::user_regen_sub_token),
        )
        .route(
            "/admin/users/{id}/uuid/rotate",
            post(admin::user_rotate_uuid),
        )
        .route(
            "/admin/users/{id}/tuic-password/mint",
            post(admin::user_mint_tuic_password),
        )
        .route(
            "/admin/users/{id}/wireguard/regenerate",
            post(admin::user_regen_wireguard),
        )
        .route(
            "/admin/users/{id}/wireguard/conf/{server_id}",
            get(admin::user_wireguard_conf_download),
        )
        .route(
            "/admin/users/{id}/amneziawg/{version}/conf/{server_id}",
            get(admin::user_amneziawg_conf_download),
        )
        .route(
            "/admin/users/{id}/traffic-limit",
            post(admin::user_set_traffic_limit),
        )
        .route(
            "/admin/users/{id}/grants/{server_id}",
            post(admin::user_grant_server),
        )
        .route(
            "/admin/users/{id}/grants/{server_id}/revoke",
            post(admin::user_revoke_server),
        )
        .route(
            "/admin/users/{id}/delete-confirm",
            get(admin::user_delete_confirm),
        )
        .route("/admin/users/{id}/delete", post(admin::user_delete))
        .route(
            "/admin/servers/{id}/grants/_grant-all",
            post(admin::server_grant_all_users),
        )
        .route(
            "/admin/servers/{id}/grants/_revoke-all",
            post(admin::server_revoke_all_users),
        )
        .route(
            "/admin/users/{id}/disable",
            post(admin::user_set_disabled_true),
        )
        .route(
            "/admin/users/{id}/enable",
            post(admin::user_set_disabled_false),
        )
        .route("/admin/search", get(admin::search))
        .route("/admin/audit", get(admin::audit))
        .route("/admin/audit/", get(admin::audit))
        .route("/admin/audit.csv", get(admin::audit_csv))
        .route("/admin/alerts", get(admin::alerts))
        .route("/admin/alerts/", get(admin::alerts))
        .route("/admin/alerts/{id}/ack", post(admin::alert_ack))
        .route("/admin/alerts/ack-all", post(admin::alert_ack_all))
        .route(
            "/admin/alerts/ack-family/{prefix}",
            post(admin::alert_ack_family),
        )
        .route("/admin/settings", get(admin::settings))
        .route("/admin/settings/", get(admin::settings))
        .route("/admin/settings/appearance", get(admin::settings))
        .route("/admin/settings/backups", get(admin::settings_backups))
        .route(
            "/admin/settings/notifications",
            get(admin::settings_notifications),
        )
        .route("/admin/settings/system", get(admin::settings_system))
        .route("/admin/boosty", get(admin::boosty_page))
        .route(
            "/admin/boosty/author/refresh",
            post(admin::boosty_author_refresh),
        )
        .route(
            "/admin/boosty/author/refresh-conversation",
            post(admin::boosty_author_refresh_conversation),
        )
        .route("/admin/boosty/settings", post(admin::boosty_settings_save))
        .route("/admin/boosty/sync", post(admin::boosty_sync_now))
        .route("/admin/boosty/link", post(admin::boosty_link))
        .route("/admin/boosty/unlink/{user}", post(admin::boosty_unlink))
        .route("/admin/boosty/disable/{user}", post(admin::boosty_disable))
        .route(
            "/admin/settings/timezone",
            post(admin::settings_timezone_set),
        )
        .route(
            "/admin/settings/public-url",
            post(admin::settings_public_url_set),
        )
        .route(
            "/admin/settings/geoip/update-now",
            get(admin::settings_geoip_update_now_sse),
        )
        .route("/admin/settings/telegram", post(admin::settings_telegram))
        .route(
            "/admin/settings/notification-language",
            post(admin::settings_notification_language),
        )
        .route(
            "/admin/settings/digest-now",
            post(admin::settings_digest_now),
        )
        .route(
            "/admin/settings/telegram/test",
            post(admin::settings_telegram_test),
        )
        .route(
            "/admin/servers/{id}/push-deploy-key",
            post(admin::server_push_deploy_key),
        )
        .route("/admin/backup/snapshot", post(admin::backup_snapshot_now))
        .route("/admin/backup/download/{name}", get(admin::backup_download))
        .route("/admin/backup/self-test", post(admin::backup_self_test))
        .route("/admin/tweak/{kind}", post(admin::set_tweak))
        .route(
            "/admin/servers/{id}/traffic-limit",
            post(admin::server_set_traffic_limit),
        )
        .route(
            "/admin/users/{id}/access-plan",
            post(admin::user_set_access_plan),
        )
        .route("/admin/logout", post(admin::logout))
        .route(
            "/admin/{*unmatched}",
            axum::routing::any(|| async { admin::not_found("page not found") }),
        )
        .route_layer(RequestBodyLimitLayer::new(8 * 1024))
        .route(
            "/admin/users/{id}/note",
            post(admin::user_set_note).layer(RequestBodyLimitLayer::new(ADMIN_NOTE_FORM_BYTES)),
        )
        .route(
            "/admin/boosty/inbox/action",
            post(admin::boosty_inbox_action).layer(RequestBodyLimitLayer::new(64 * 1024)),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            admin::html_error_pages,
        ))
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("no-store"),
            ),
        )
        .nest_service(
            "/admin/assets",
            tower::ServiceBuilder::new()
                .layer(axum::middleware::from_fn(
                    crate::handlers::admin::asset_cache_control,
                ))
                .layer(RequestBodyLimitLayer::new(8 * 1024))
                .service(ServeDir::new(assets_dir)),
        )
        .with_state(state);

    let with_csrf = with_admin.route_layer(axum::middleware::from_fn(
        crate::handlers::csrf::require_same_origin,
    ));

    let with_security_headers = with_csrf
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::CONTENT_SECURITY_POLICY,
                axum::http::HeaderValue::from_static(ADMIN_CONTENT_SECURITY_POLICY),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                axum::http::HeaderValue::from_static("nosniff"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::X_FRAME_OPTIONS,
                axum::http::HeaderValue::from_static("DENY"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::header::REFERRER_POLICY,
                axum::http::HeaderValue::from_static("same-origin"),
            ),
        )
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::HeaderName::from_static("permissions-policy"),
                axum::http::HeaderValue::from_static(
                    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), \
                 magnetometer=(), microphone=(), payment=(), usb=()",
                ),
            ),
        )
        // Disallow web crawlers and search engine indexing on the admin panel.
        .route_layer(
            tower_http::set_header::SetResponseHeaderLayer::if_not_present(
                axum::http::HeaderName::from_static("x-robots-tag"),
                axum::http::HeaderValue::from_static("noindex, nofollow"),
            ),
        );

    match auth {
        Ok(Some(auth)) => with_security_headers.route_layer(axum::middleware::from_fn_with_state(
            auth,
            crate::handlers::auth::require_basic_auth,
        )),
        Ok(None) => with_security_headers.route_layer(axum::middleware::from_fn(
            crate::handlers::csrf::require_loopback_host,
        )),
        Err(e) => {
            tracing::error!(
                target = "vpnctld::auth",
                error = %e,
                "admin auth config malformed — locking admin tree (fail closed)"
            );
            with_security_headers.route_layer(axum::middleware::from_fn(
                crate::handlers::auth::deny_all_misconfigured,
            ))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn logout_revokes_the_corp_session_across_both_admin_surfaces() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use base64::{Engine, engine::general_purpose::STANDARD};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let (state, _handle) = crate::app::make_app_state_for_tests(
            inv,
            std::sync::Arc::new(crate::app::build_registry().unwrap()),
        );
        let user = "owner";
        let password = "fixture-password";
        let origin = "https://operator.example.test";
        let host = "operator.example.test";
        let corp = "/admin/corp/assets/operator.css";
        let config = crate::corp_operator::OperatorConfig::from_parts(
            Some(user.into()),
            Some(password.into()),
            Some(origin.into()),
            &state.admin_session_secret,
        );
        let auth = BasicAuth::from_parts(
            Some(user.into()),
            Some(password.into()),
            &state.admin_session_secret,
        );
        let app = router_with_admin_auth(state, config, auth);
        let basic = format!("Basic {}", STANDARD.encode(format!("{user}:{password}")));
        let request = Request::builder()
            .uri(corp)
            .header(header::HOST, host)
            .header(header::AUTHORIZATION, basic)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();

        let get = |path| {
            Request::builder()
                .uri(path)
                .header(header::HOST, host)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap()
        };
        for path in ["/admin/assets/icons.svg", corp] {
            let response = app.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert!(!response.headers().contains_key(header::SET_COOKIE));
        }

        let logout = Request::builder()
            .method("POST")
            .uri("/admin/logout")
            .header(header::HOST, host)
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(logout).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        for path in ["/admin/assets/icons.svg", corp] {
            let response = app.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[tokio::test]
    async fn credential_free_admin_requires_a_loopback_host_for_get_and_post() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let (state, _handle) = crate::app::make_app_state_for_tests(
            inv,
            std::sync::Arc::new(crate::app::build_registry().unwrap()),
        );
        let config = crate::corp_operator::OperatorConfig::from_auth(None, None);
        let app = router_with_admin_auth(state, config, Ok(None));
        for (method, path, success) in [
            ("GET", "/admin/", StatusCode::OK),
            ("GET", "/admin/assets/icons.svg", StatusCode::OK),
            ("GET", "/api/v1/stats/sub-access", StatusCode::OK),
            ("POST", "/admin/tweak/theme", StatusCode::SEE_OTHER),
        ] {
            for (hosts, expected) in [
                (&["127.0.0.1:18402"][..], success),
                (&["localhost:18402"][..], success),
                (&["LOCALHOST"][..], success),
                (&["[::1]:18402"][..], success),
                (&["attacker.example:18402"][..], StatusCode::FORBIDDEN),
                (&["localhost:bad"][..], StatusCode::FORBIDDEN),
                (&["localhost:65536"][..], StatusCode::FORBIDDEN),
                (&["localhost:"][..], StatusCode::FORBIDDEN),
                (&["localhost@127.0.0.1"][..], StatusCode::FORBIDDEN),
                (&["localhost", "localhost"][..], StatusCode::BAD_REQUEST),
                (&[][..], StatusCode::FORBIDDEN),
            ] {
                let mut request = Request::builder().method(method).uri(path);
                for &host in hosts {
                    request = request.header(header::HOST, host);
                }
                if let Some(host) = hosts.first() {
                    request = request.header(header::ORIGIN, format!("http://{host}"));
                }
                let request = request
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("value=foxed"))
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), expected, "{method} {path} {hosts:?}");
            }
        }
        let ambiguous = Request::builder()
            .uri("http://attacker.example:18402/admin/")
            .header(header::HOST, "localhost:18402")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(ambiguous).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn validate_admin_assets_accepts_complete_directory_and_rejects_directory_as_file() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["admin.js", "admin.css", "icons.svg", "favicon.svg"] {
            std::fs::write(dir.path().join(name), "test asset").unwrap();
        }
        validate_admin_assets(dir.path()).unwrap();

        let js = dir.path().join("admin.js");
        std::fs::remove_file(&js).unwrap();
        std::fs::create_dir(&js).unwrap();
        let err = validate_admin_assets(dir.path()).unwrap_err().to_string();
        assert!(err.contains("admin.js"), "{err}");
    }

    #[tokio::test]
    async fn public_endpoints_include_permissions_policy_header() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let (state, _handle) = crate::app::state::make_app_state_for_tests(
            inv,
            std::sync::Arc::new(crate::app::build_registry().unwrap()),
        );

        let app = router(state);
        let req = Request::builder()
            .uri("/api/v1/health")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key("permissions-policy"));
        assert_eq!(
            resp.headers()["permissions-policy"],
            "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
        );
    }

    #[tokio::test]
    async fn production_router_keeps_public_paths_and_protects_p100_routes() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let (state, _handle) = crate::app::make_app_state_for_tests(
            inv,
            std::sync::Arc::new(crate::app::build_registry().unwrap()),
        );
        let app = router(state);

        let health = Request::builder()
            .uri("/api/v1/health")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(health).await.unwrap().status(),
            StatusCode::OK,
            "ordinary public paths must stay reachable after the p100 merge"
        );

        for path in [
            "/api/v1/suflyor/p100/status",
            "/api/v1/suflyor/p100/connect",
        ] {
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(response.headers()["cache-control"], "no-store");
        }

        let missing = Request::builder()
            .uri("/not-a-route")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(missing).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        for header in ["cache-control", "x-content-type-options", "x-frame-options"] {
            assert!(!response.headers().contains_key(header), "{header}");
        }

        let webhook = Request::builder()
            .method("POST")
            .uri("/api/v1/suflyor/p100/telegram/webhook")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let response = app.oneshot(webhook).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()["cache-control"], "no-store");
    }
}
