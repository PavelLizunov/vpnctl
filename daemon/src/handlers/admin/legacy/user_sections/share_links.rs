use std::collections::HashMap;

use axum::http::{HeaderMap, header};
use maud::{Markup, html};

use crate::AppState;
use crate::handlers::admin::users::mask_secret;
use crate::i18n::{Locale, tr};

fn request_base(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:18402");
    format!("http://{host}")
}

pub(crate) fn sub_url(headers: &HeaderMap, sub_token: &str) -> String {
    format!("{}/sub/{sub_token}", request_base(headers))
}

pub(crate) fn public_base(headers: &HeaderMap, configured: Option<&str>) -> String {
    match configured.map(|url| url.trim_end_matches('/')) {
        Some(url) if !url.is_empty() => url.to_string(),
        _ => request_base(headers),
    }
}

pub(crate) fn app_config_url(base: &str, device_id: &str) -> Option<String> {
    if !vpnctl_crypto::is_valid_vpn_router_device_id(device_id) {
        return None;
    }
    Some(format!("{base}/api/v1/app/config/{device_id}"))
}

pub(crate) fn mihomo_sub_url(base: &str, sub_token: &str) -> String {
    let encoded_token = crate::http_util::path_segment_encode(sub_token);
    format!("{base}/api/v1/sub/{encoded_token}")
}

const QR_DISPLAY_PX: u32 = 220;

pub(crate) fn qr_svg(url: &str) -> Markup {
    use qrcode::QrCode;
    use qrcode::render::svg;

    match QrCode::new(url.as_bytes()) {
        Ok(code) => {
            let svg_str = code
                .render::<svg::Color<'_>>()
                .min_dimensions(QR_DISPLAY_PX, QR_DISPLAY_PX)
                .quiet_zone(true)
                .dark_color(svg::Color("#1a1611"))
                .light_color(svg::Color("#f5efe6"))
                .build();
            let card_px = QR_DISPLAY_PX + 26;
            let wrapper_style = format!(
                "display: inline-block; padding: 12px; background: var(--paper); \
                 border: 1px solid var(--rule); width: min(100%, {card_px}px); \
                 box-sizing: border-box; flex: none; align-self: flex-start;"
            );
            html! {
                div style=(wrapper_style) {
                    style {
                        ".vpnctl-qr-frame svg { \
                          width: 100% !important; \
                          height: 100% !important; \
                          display: block; \
                        }"
                    }
                    div class="vpnctl-qr-frame" style="width: 100%; aspect-ratio: 1;" {
                        (maud::PreEscaped(svg_str))
                    }
                }
            }
        }
        Err(e) => html! {
            div style="font-family: var(--mono); color: var(--red); font-size: 12px;" {
                "QR generation failed: " (e.to_string())
            }
        },
    }
}

pub(crate) fn share_link_card(link: &str, footnote: &Markup, lang: Locale) -> Markup {
    html! {
        div style="display: flex; flex-wrap: wrap; gap: 14px; align-items: flex-start; margin-bottom: 14px;" {
            (qr_svg(link))
            div style="flex: 1 1 170px; display: flex; flex-direction: column; gap: 6px; min-width: 0;" {
                div style="font-family: var(--mono); font-size: 11px; color: var(--soft); white-space: nowrap; overflow: hidden; text-overflow: ellipsis;"
                     title=(mask_secret(link)) {
                    (mask_secret(link))
                }
                textarea readonly="readonly" rows="3"
                         data-select-on-click
                         aria-label=(tr(lang, "Import link", "Ссылка для импорта"))
                         title=(tr(lang, "Click to select the full link, then copy it.", "Нажмите, чтобы выделить всю ссылку, затем скопируйте её."))
                         style="width: 100%; padding: 8px 10px; font-family: var(--mono); font-size: 10px; line-height: 1.45; color: var(--ink); background: var(--paper); border: 1px solid var(--rule); resize: vertical; word-break: break-all; box-sizing: border-box;" {
                    (link)
                }
                div style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; line-height: 1.5;" {
                    (footnote)
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct DeliveryLinks {
    pub(crate) protocols: Vec<(vpnctl_core::ServerId, vpnctl_core::ProtocolId, String)>,
    pub(crate) amnezia: Vec<(vpnctl_core::ServerId, String)>,
    pub(crate) awg: Vec<(vpnctl_core::ServerId, String)>,
}

pub(crate) async fn collect_share_links(
    state: &AppState,
    user: &vpnctl_core::User,
    servers: &[vpnctl_core::Server],
    secrets_per_server: &HashMap<vpnctl_core::ServerId, HashMap<String, String>>,
    peers_per_server: &HashMap<vpnctl_core::ServerId, Vec<vpnctl_core::User>>,
) -> Result<DeliveryLinks, vpnctl_inventory::SqliteInventoryError> {
    let mut links = DeliveryLinks::default();
    if user.disabled {
        return Ok(links);
    }
    for server in servers {
        let Some(peers) = peers_per_server.get(&server.id) else {
            continue;
        };
        // This later read contains the grant-specific UUID and only enabled
        // accounts. A revoke between the two reads must not expose a global UUID.
        let Some(per_server_user) = peers.iter().find(|p| p.id == user.id && !p.disabled) else {
            continue;
        };
        if state.inv.is_server_auto_suppressed(&server.id).await? {
            continue;
        }
        let Some(secrets) = secrets_per_server.get(&server.id) else {
            tracing::warn!(target = "vpnctld::admin", server = %server.id, "secrets missing for granted server");
            continue;
        };
        let wg_octets = match state.inv.wg_octets_for_server(&server.id).await {
            Ok(octets) => octets,
            Err(e) => {
                tracing::warn!(target = "vpnctld::admin", server = %server.id, error = %e, "WireGuard address assignment failed");
                continue;
            }
        };
        let visible_set: std::collections::HashSet<_> = state
            .inv
            .visible_protocols_for_granted_peer(per_server_user, &server.id)
            .await?
            .into_iter()
            .collect();
        let ctx =
            vpnctl_core::RenderCtx::with_peers(server, secrets, peers).with_wg_octets(wg_octets);
        for pid in &server.enabled_protocols {
            if !visible_set.contains(pid) {
                continue;
            }
            let Some(proto) = state.registry.protocol(pid) else {
                tracing::warn!(target = "vpnctld::admin", protocol = %pid, "protocol not registered");
                continue;
            };
            match proto.share_link(&ctx, per_server_user) {
                Ok(link) => links.protocols.push((server.id.clone(), pid.clone(), link)),
                Err(vpnctl_core::CoreError::ShareLinkUnavailable(_)) => continue,
                Err(e) => {
                    tracing::warn!(
                        target = "vpnctld::admin",
                        server = %server.id,
                        protocol = %pid,
                        error = %e,
                        "share_link failed, skipping"
                    );
                }
            }
        }
        let wireguard = vpnctl_core::ProtocolId("wireguard".into());
        if !server.enabled_protocols.contains(&wireguard) || !visible_set.contains(&wireguard) {
            continue;
        }
        match vpnctl_protocols::amnezia_share_link(&ctx, per_server_user) {
            Ok(link) => links.amnezia.push((server.id.clone(), link)),
            Err(e) => {
                tracing::warn!(
                    target = "vpnctld::admin",
                    server = %server.id,
                    user = %user.id,
                    error = %e,
                    "amnezia_share_link failed, skipping Flow C entry"
                );
            }
        }
        if !server.kernels.iter().any(|k| k.0 == "amneziawg") {
            continue;
        }
        match vpnctl_protocols::awg_share_link(&ctx, per_server_user) {
            Ok(link) => links.awg.push((server.id.clone(), link)),
            Err(e) => {
                tracing::debug!(
                    target = "vpnctld::admin",
                    server = %server.id,
                    user = %user.id,
                    error = %e,
                    "awg_share_link skipped (no obfs / no server-gen privkey)"
                );
            }
        }
    }
    Ok(links)
}
