use std::collections::HashSet;

use crate::handlers::admin::icons::icon;
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};

use super::tabs;
use super::tabs::activity::LOG_PAGE_SIZE;
use super::types::{UserDetailQuery, UserTab};
use crate::AppState;
use crate::handlers::admin::helpers::{
    internal_error, render_page, theme_accent_lang, user_not_found,
};
use crate::handlers::admin::legacy::{
    app_config_url, collect_amnezia_links, collect_awg_links, collect_share_links, detail_tabs,
    mihomo_sub_url, public_base, sub_url, user_online_badge,
};
use crate::http_util::path_segment_encode;

pub(super) const DEPLOY_SERVER_LIST_STYLE: &str = "display: grid; \
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 9rem), 1fr)); \
    gap: 6px 12px; list-style: none; margin: 6px 0 0; padding: 0;";

async fn activity_log(
    inv: &vpnctl_inventory::SqliteInventory,
    uid: &vpnctl_core::UserId,
    page: i64,
) -> vpnctl_inventory::sqlite::Result<(Vec<vpnctl_inventory::SubAccessEntry>, u64)> {
    let offset = page * LOG_PAGE_SIZE;
    let (mut entries, total) = tokio::try_join!(
        inv.recent_sub_access_paged(uid, LOG_PAGE_SIZE, offset),
        inv.sub_access_count_for_user(uid),
    )?;
    // The count may have seen the first insert on this page after the page read.
    // Retry that empty page once, propagating decode and database failures.
    if entries.is_empty() && total > offset as u64 {
        entries = inv
            .recent_sub_access_paged(uid, LOG_PAGE_SIZE, offset)
            .await?;
    }
    Ok((entries, total))
}

pub(crate) async fn user_detail_render(
    headers: HeaderMap,
    state: AppState,
    user_id_str: String,
    query: UserDetailQuery,
    tab: UserTab,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let uid = vpnctl_core::UserId(user_id_str.clone());

    let user = state
        .inv
        .get_user(&uid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let Some(user) = user else {
        return Err(user_not_found(&user_id_str));
    };
    let plan = state
        .inv
        .user_access_plan(&uid)
        .await
        .map_err(|e| internal_error(e.into()))?
        .ok_or_else(|| user_not_found(&user_id_str))?;
    let admin_note = if tab == UserTab::Overview {
        state
            .inv
            .user_admin_note(&uid)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
            .ok_or_else(|| user_not_found(&user_id_str))?
    } else {
        String::new()
    };

    let servers = state
        .inv
        .subscription_servers_for_inspection(&uid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;

    let pending_deploy_result = state
        .inv
        .servers_pending_deploy_for_user(
            &uid,
            &servers.iter().map(|s| s.id.clone()).collect::<Vec<_>>(),
        )
        .await;
    let pending_deploy_known = pending_deploy_result.is_ok();
    let pending_deploy_servers = pending_deploy_result.unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", user = %uid.0, error = %e, "servers_pending_deploy_for_user failed");

            Vec::new()
        });

    let deploy_evidence_result = if tab == UserTab::Delivery {
        state.inv.servers_deployed_since_grant(&uid).await
    } else {
        Ok(HashSet::new())
    };
    let delivery_history_known = pending_deploy_known && deploy_evidence_result.is_ok();
    let deploy_evidence = deploy_evidence_result.unwrap_or_else(|error| {
        tracing::warn!(target = "vpnctld::admin", user = %uid, %error, "delivery readiness: deploy evidence read failed");
        HashSet::new()
    });

    let all_servers = state
        .inv
        .list_fleet_servers()
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let names = crate::handlers::admin::helpers::server_names(&state.inv, &all_servers).await?;
    let granted_ids: HashSet<vpnctl_core::ServerId> =
        servers.iter().map(|s| s.id.clone()).collect();

    let mut secrets_per_server = std::collections::HashMap::new();
    let mut peers_per_server = std::collections::HashMap::new();
    let mut hidden_per_server: std::collections::HashMap<
        vpnctl_core::ServerId,
        std::collections::HashMap<vpnctl_core::ProtocolId, bool>,
    > = std::collections::HashMap::new();
    for s in &servers {
        if tab == UserTab::Delivery {
            let secrets = state
                .inv
                .list_server_secrets(&s.id)
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?;
            secrets_per_server.insert(s.id.clone(), secrets);
            let peers = state
                .inv
                .users_for_server(&s.id)
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?;
            peers_per_server.insert(s.id.clone(), peers);
        }
        if tab == UserTab::Access {
            let hidden = state
                .inv
                .list_server_protocols_with_hidden(&s.id)
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?;
            hidden_per_server.insert(s.id.clone(), hidden);
        }
    }
    let mut direct_link_servers = Vec::with_capacity(servers.len());
    let mut chain_routes = Vec::new();
    if tab == UserTab::Delivery {
        for server in &servers {
            match state
                .inv
                .client_detour_via(&server.id)
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?
            {
                Some(entry) => {
                    if granted_ids.contains(&entry) {
                        chain_routes.push((server.id.clone(), entry));
                    }
                }
                None => direct_link_servers.push(server.clone()),
            }
        }
    }

    let user_overrides = if tab == UserTab::Access {
        state
            .inv
            .list_protocol_overrides_for_user(&uid)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        Default::default()
    };

    let grant_readiness = if tab == UserTab::Access {
        crate::handlers::admin::grant_targets::read_many(&state, &all_servers).await
    } else {
        Default::default()
    };

    let share_links = if tab == UserTab::Delivery {
        collect_share_links(
            &state,
            &user,
            &direct_link_servers,
            &secrets_per_server,
            &peers_per_server,
        )
        .await
    } else {
        Default::default()
    };

    let amnezia_links = if tab == UserTab::Delivery {
        collect_amnezia_links(
            &state,
            &user,
            &direct_link_servers,
            &secrets_per_server,
            &peers_per_server,
        )
        .await
    } else {
        Default::default()
    };

    let awg_links = if tab == UserTab::Delivery {
        collect_awg_links(
            &state,
            &user,
            &direct_link_servers,
            &secrets_per_server,
            &peers_per_server,
        )
        .await
    } else {
        Default::default()
    };

    let mut amnezia_files = Vec::new();
    if tab == UserTab::Delivery {
        for server in &servers {
            let (Some(secrets), Some(peers)) = (
                secrets_per_server.get(&server.id),
                peers_per_server.get(&server.id),
            ) else {
                continue;
            };
            for version in [2, 3] {
                if crate::handlers::admin::user_actions::amnezia_conf_available(
                    &state, &user, server, peers, version,
                )
                .await
                .map_err(|_| {
                    internal_error(anyhow::anyhow!(
                        "Unable to verify AmneziaWG delivery settings"
                    ))
                })? {
                    let ctx = vpnctl_core::RenderCtx::with_peers(server, secrets, peers);
                    let ready =
                        crate::handlers::admin::user_actions::amnezia_user_keypair_valid(&user)
                            && crate::handlers::admin::user_actions::amnezia_server_keypair_valid(
                                version, secrets,
                            )
                            && vpnctl_protocols::render_amnezia_conf(version, &ctx, &user).is_ok();
                    amnezia_files.push((server.id.clone(), version, ready));
                }
            }
        }
    }
    let sub_token = user.sub_token.clone();
    let configured_base = if matches!(tab, UserTab::Overview | UserTab::Delivery) {
        state
            .inv
            .get_public_base_url()
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        Default::default()
    };

    let public_base_configured = configured_base
        .as_deref()
        .is_some_and(|url| !url.trim().is_empty());
    let base = public_base(&headers, configured_base.as_deref());
    let sub_url_str = sub_token.as_deref().map(|t| sub_url(&headers, t));
    let mihomo_sub_url_str = sub_token.as_deref().map(|t| mihomo_sub_url(&base, t));
    // Public base, not the request Host: the QRs are scanned off-LAN.
    let flow_a_sub_url_str = sub_token.as_deref().map(|t| format!("{base}/sub/{t}"));
    let chain_sub_url_str = if chain_routes.is_empty() {
        None
    } else {
        sub_token
            .as_deref()
            .map(|t| format!("{}?format=sing-box", mihomo_sub_url(&base, t)))
    };
    let pending_set: HashSet<vpnctl_core::ServerId> =
        pending_deploy_servers.iter().cloned().collect();
    // The primary subscription uses the audience policy in both cases, plus
    // the desktop-core policy for plain token subscriptions.
    let delivery_subscription_ids: Option<HashSet<_>> = if tab == UserTab::Delivery {
        let result = if sub_token.is_some() {
            state.inv.subscription_servers_for_client(&uid, None).await
        } else {
            state.inv.subscription_servers_for_user(&uid).await
        };
        match result {
            Ok(servers) => Some(servers.into_iter().map(|server| server.id).collect()),
            Err(error) => {
                tracing::warn!(
                    target = "vpnctld::admin",
                    user = %uid.0,
                    error = %error,
                    "delivery readiness: subscription server read failed"
                );
                Some(HashSet::new())
            }
        }
    } else {
        None
    };
    let renderable_on_applied = |sid: &vpnctl_core::ServerId| {
        deploy_evidence.contains(sid)
            && !pending_set.contains(sid)
            && delivery_subscription_ids
                .as_ref()
                .is_none_or(|ids| ids.contains(sid))
    };
    // Chain-only targets stay available in their own card below, but must not
    // make the primary `/sub/<token>` recommendation look non-empty.
    let has_renderable_applied_grants = tab == UserTab::Delivery
        && (share_links
            .iter()
            .any(|(sid, _, _)| renderable_on_applied(sid))
            || amnezia_links
                .iter()
                .any(|(sid, _)| renderable_on_applied(sid))
            || awg_links.iter().any(|(sid, _)| renderable_on_applied(sid))
            || amnezia_files
                .iter()
                .any(|(sid, _, ready)| *ready && renderable_on_applied(sid)));
    let device_url = if tab == UserTab::Delivery
        && delivery_history_known
        && !user.disabled
        && let Some(url) = mihomo_sub_url_str.as_deref()
        && direct_link_servers.iter().any(|server| {
            renderable_on_applied(&server.id)
                && server.enabled_protocols.iter().any(|p| p.0 == "hysteria2")
        })
        && crate::handlers::sub::has_device_routes(&state, &user).await
    {
        Some(format!("{url}?format=sing-box-tun"))
    } else {
        None
    };
    let mut chain_route_labels = Vec::with_capacity(chain_routes.len());
    for (target, entry) in &chain_routes {
        let target_name = state
            .inv
            .server_display_name(target)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
            .map(|custom| {
                crate::handlers::vpn_router::server_display_label(&target.0, Some(&custom))
            })
            .unwrap_or_else(|| crate::handlers::vpn_router::server_display_label(&target.0, None));
        let entry_name = state
            .inv
            .server_display_name(entry)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
            .map(|custom| {
                crate::handlers::vpn_router::server_display_label(&entry.0, Some(&custom))
            })
            .unwrap_or_else(|| crate::handlers::vpn_router::server_display_label(&entry.0, None));
        chain_route_labels.push(format!("{target_name} via {entry_name}"));
    }
    let chain_route_summary = chain_route_labels.join(", ");
    let app_device_id = user.vpn_router_device_id.clone();
    let app_config_url_str = app_device_id
        .as_deref()
        .and_then(|id| app_config_url(&base, id));

    let wg_capable_granted: Vec<&vpnctl_core::ServerId> = servers
        .iter()
        .filter(|s| s.enabled_protocols.iter().any(|p| p.0 == "wireguard"))
        .map(|s| &s.id)
        .collect();
    let wg_capable_inventory: Vec<&vpnctl_core::ServerId> = all_servers
        .iter()
        .filter(|s| s.enabled_protocols.iter().any(|p| p.0 == "wireguard"))
        .map(|s| &s.id)
        .collect();

    let last_seen_result = if tab == UserTab::Overview {
        state.inv.user_last_seen(&uid).await
    } else {
        Ok(None)
    };
    const ACTIVITY_WINDOW_DAYS: u32 = 30;
    let access_aggregates = if matches!(tab, UserTab::Overview | UserTab::Activity) {
        state
            .inv
            .sub_access_aggregates_for_user(&uid, ACTIVITY_WINDOW_DAYS)
            .await
            .inspect_err(
                |error| tracing::warn!(%error, "could not read subscription activity totals"),
            )
            .ok()
    } else {
        None
    };

    let ua_clusters = if tab == UserTab::Overview {
        state.inv.ua_clusters_for_user(&uid, 24).await.unwrap_or_else(|e| {
        tracing::warn!(target = "vpnctld::admin", user = %uid, error = %e, "ua_clusters_for_user (verdict) failed");
        Vec::new()
    })
    } else {
        Default::default()
    };

    const SOURCE_IPS_LIMIT: u32 = 20;
    let source_ips = if tab == UserTab::Activity {
        state
            .inv
            .top_source_ips_for_user(&uid, ACTIVITY_WINDOW_DAYS, SOURCE_IPS_LIMIT)
            .await
            .inspect_err(|error| tracing::warn!(%error, "could not read VPN source IPs"))
            .ok()
    } else {
        None
    };

    let source_ip_geo = if let Some(source_ips) = &source_ips {
        let ips: Vec<String> = source_ips.iter().map(|r| r.source_ip.clone()).collect();
        let mut map = state.inv.geo_labels_for_ips(&ips).await.unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", user = %uid, error = %e, "geo_labels_for_ips failed");
            std::collections::HashMap::new()
        });
        for ip_str in &ips {
            if let Ok(ip) = ip_str.parse::<std::net::IpAddr>()
                && let Some(info) = state.geo.lookup(ip)
            {
                let country = info.country_iso.clone();
                let asn = info.asn_label();
                if country.is_some() || asn.is_some() {
                    let e = map.entry(ip_str.clone()).or_insert((None, None));
                    if country.is_some() {
                        e.0 = country;
                    }
                    if asn.is_some() {
                        e.1 = asn;
                    }
                }
            }
        }
        map
    } else {
        Default::default()
    };

    let lifecycle = if tab == UserTab::Overview {
        state
            .inv
            .user_lifecycle(&uid)
            .await
            .inspect_err(|error| tracing::warn!(%error, "could not read user lifecycle"))
            .ok()
    } else {
        None
    };

    let online_badge = user_online_badge(&state, &uid, &all_servers, &names, lang);

    let log_page = query.log_page();
    const IMPOSSIBLE_TRAVEL_HOURS: f64 = 2.0;
    let (log, sharing, proxy_masked) = if tab == UserTab::Activity {
        let log = activity_log(&state.inv, &uid, log_page)
            .await
            .inspect_err(|error| tracing::warn!(%error, "could not read subscription activity log"))
            .ok();
        let sharing = state
            .inv
            .sharing_signals_for_user(&uid, ACTIVITY_WINDOW_DAYS, IMPOSSIBLE_TRAVEL_HOURS)
            .await
            .inspect_err(|error| tracing::warn!(%error, "could not read user sharing signals"))
            .map(|signals| signals.as_ref().map(crate::sharing_score::score));
        let proxy_masked = state
            .inv
            .sub_access_proxy_masked_stats(&uid, ACTIVITY_WINDOW_DAYS)
            .await
            .inspect_err(
                |error| tracing::warn!(%error, "could not read masked subscription activity"),
            )
            .ok();
        (log, sharing, proxy_masked)
    } else {
        (None, Ok(None), None)
    };
    let (user_grant_dates, access_protos) = if tab == UserTab::Access {
        let dates: std::collections::HashMap<
            vpnctl_core::ServerId,
            Option<chrono::DateTime<chrono::Utc>>,
        > = state
            .inv
            .grant_dates_for_user(&uid)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        let mut protos: std::collections::HashMap<vpnctl_core::ServerId, Vec<String>> =
            std::collections::HashMap::new();
        for srv in &all_servers {
            let v = state
                .inv
                .visible_protocols_for_subscription(&uid, &srv.id)
                .await
                .unwrap_or_default();
            protos.insert(srv.id.clone(), v.into_iter().map(|p| p.0).collect());
        }
        (dates, protos)
    } else {
        Default::default()
    };

    let body = html! {
            nav.ed-crumb {
                a href="/admin/users" style="color: var(--mute); text-decoration: none;" {
                    (icon("arrow-left")) (crate::i18n::tr(lang, "all users", "все пользователи"))
                }
            }
            div.ed-headrow {
                h1.ed-sumbar__h { (user.id.0) }
                (online_badge)
                div.ed-headrow__actions {
                    a href=(format!("/admin/users/{}/delete-confirm", path_segment_encode(&user.id.0)))
                      class="ed-abtn ed-abtn--danger ed-abtn--sm" {
                        (icon("trash-2")) (crate::i18n::tr(lang, "delete…", "удалить…"))
                    }
                }
            }
            div.ed-detail-meta { "uuid " (user.uuid) }

            @if !pending_deploy_servers.is_empty() {
                section.ed-alert.ed-alert--warn aria-labelledby="user-deploy-heading"
                        style="display: flex; align-items: center; flex-wrap: wrap; gap: 10px 16px; font-size: 13px;" {
                    div style="flex: 10 1 26rem; min-width: 0;" {
                        strong #user-deploy-heading style="display: flex; align-items: center; gap: 6px; color: var(--warm);" {
                            (icon("triangle-alert"))
                            (crate::i18n::tr(lang, "Config not yet deployed to:", "Настройки доступа ещё не применены"))
                        }
                        ul #user-deploy-servers style=(DEPLOY_SERVER_LIST_STYLE) {
                            @for sid in &pending_deploy_servers {
                                li style="min-width: 0;" {
                                    a href=(format!("/admin/servers/{}#deploy-button", path_segment_encode(&sid.0)))
                                      style="display: flex; overflow-wrap: anywhere; color: var(--acc); font-family: var(--mono); font-weight: 600;" {
                                        (crate::handlers::admin::helpers::named_server(sid, &names))
                                    }
                                }
                            }
                        }
                        p #user-deploy-risk title=(crate::i18n::tr(
                            lang,
                            "For example, the REALITY handshake can succeed while sing-box rejects the user’s VLESS credentials.",
                            "Например, соединение REALITY может установиться, даже если sing-box отклонит данные пользователя при проверке VLESS.",
                        )) {
                            (crate::i18n::tr(
                                lang,
                                "The VPN app may say “Connected” even when no traffic gets through. Apply settings to the listed servers.",
                                "Приложение может показывать «Подключено», хотя трафик не проходит. Примените настройки на этих серверах.",
                            ))
                        }
                    }
                    button type="button"
                           data-sse-url=(format!("/admin/users/{}/deploy-pending/sse", path_segment_encode(&user.id.0)))
                           data-log="user-deploy-log"
                           data-reload-self="true"
                           data-busy-label=(crate::i18n::tr(lang, "Applying settings…", "Применение настроек…"))
                           data-retry-label=(crate::i18n::tr(lang, "retry deploy", "Повторить применение настроек"))
                           aria-describedby="user-deploy-servers user-deploy-risk"
                           aria-controls="user-deploy-log"
                           title=(crate::i18n::tr(
                               lang,
                               "Apply saved settings only on servers with pending changes for this user. Follow progress in the log. The page reloads on success.",
                               "Панель применит настройки только на серверах с изменениями для этого пользователя. Ход работы появится в журнале. После успешного применения страница обновится.",
                           ))
                           class="ed-abtn ed-abtn--warning ed-abtn--sm"
                           style="flex: 1 1 auto; min-width: 0; overflow-wrap: anywhere;" {
                        (icon("upload"))
                        span data-icon-label {
                            (crate::i18n::tr(lang, "deploy pending ", "Применить настройки "))
                            "(" (pending_deploy_servers.len()) ")"
                        }
                    }
                }
                pre id="user-deploy-log" hidden role="log"
                    aria-label=(crate::i18n::tr(lang, "Deployment log", "Журнал применения настроек"))
                    style="margin: -8px 0 16px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; max-height: 320px; overflow-y: auto; white-space: pre-wrap;" {}
            }

    @let tab_base = format!("/admin/users/{}", path_segment_encode(&user.id.0));
    @let access_tab_label = format!("{} · {}", crate::i18n::tr(lang, "Access", "Доступ"), servers.len());
    (detail_tabs(&tab_base, tab.slug(), &[("overview", crate::i18n::tr(lang, "Overview", "Обзор")), ("delivery", crate::i18n::tr(lang, "Delivery", "Выдача")), ("access", access_tab_label.as_str()), ("activity", crate::i18n::tr(lang, "Activity", "Активность")), ("traffic", crate::i18n::tr(lang, "Traffic", "Трафик"))], lang))
    @match tab {
        UserTab::Overview => {
            form #user-access-plan.ed-inbar method="post" action=(format!("{tab_base}/access-plan")) {
                (crate::handlers::admin::plan_picker(plan,lang))
                button.ed-abtn.ed-abtn--secondary.ed-abtn--sm type="submit" { (crate::i18n::tr(lang,"Save plan","Сохранить тариф")) }
                span.ed-grid__mut { (crate::i18n::tr(lang,"AI only blocks all VPN grants. This setting does not change AI access.","«Только AI» запрещает выдачу VPN. Настройка не меняет доступ к ИИ.")) }
            }
            (tabs::overview::render_admin_note(&tab_base, &admin_note, lang))
            (tabs::overview::render_overview_tab(
                &state,
                &user,
                &app_device_id,
                &app_config_url_str,
                &sub_token,
                &sub_url_str,
                lifecycle.as_ref(),
                last_seen_result,
                access_aggregates.as_ref().unwrap_or(&vpnctl_inventory::SubAccessAggregates::default()),
                &ua_clusters,
                if plan == vpnctl_inventory::sqlite::AccessPlan::Ai { &[] } else { &all_servers },
                &granted_ids,
                &names,
                lang,
            ).await)
        }
        UserTab::Delivery | UserTab::Access if plan == vpnctl_inventory::sqlite::AccessPlan::Ai => {
            p { (crate::i18n::tr(lang,"AI only. VPN access is disabled for this plan.","Только AI. На этом тарифе доступ к VPN закрыт.")) }
        }
        UserTab::Delivery => {
            (tabs::delivery::render_delivery_tab(
                &state,
                &user,
                &servers,
                &pending_deploy_servers,
                delivery_history_known,
                &deploy_evidence,
                public_base_configured,
                has_renderable_applied_grants,
                device_url.as_deref(),
                app_config_url_str.as_deref(),
                flow_a_sub_url_str.as_deref(),
                sub_token.as_deref(),
                mihomo_sub_url_str.as_deref(),
                &chain_route_summary,
                chain_sub_url_str.as_deref(),
                &amnezia_links,
                &awg_links,
                &amnezia_files,
                &share_links,
                &wg_capable_granted,
                &wg_capable_inventory,
                &names,
                lang,
            ))
        }
        UserTab::Access => {
            (tabs::access::render_access_tab(
                &state,
                &user,
                &all_servers,
                &granted_ids,
                &pending_deploy_servers,
                pending_deploy_known,
                &user_grant_dates,
                &access_protos,
                &grant_readiness,
                &hidden_per_server,
                &user_overrides,
                &names,
                lang,
            ))
        }
        UserTab::Activity => {
            (tabs::activity::render_activity_tab(
                &state,
                &uid,
                proxy_masked.as_ref(),
                sharing.as_ref().map(Option::as_ref),
                access_aggregates.as_ref(),
                log.as_ref().map(|(entries, total)| (entries.as_slice(), *total)),
                log_page,
                ACTIVITY_WINDOW_DAYS,
                source_ips.as_deref(),
                &source_ip_geo,
                lang,
            ).await)
        }
        UserTab::Traffic => {
            (tabs::traffic::render_traffic_tab(
                &state,
                &uid,
                &query,
                &all_servers,
                lang,
            ).await)
        }
    }
        };
    Ok(render_page(&state, "users", &theme, &accent, lang, body).await)
}
