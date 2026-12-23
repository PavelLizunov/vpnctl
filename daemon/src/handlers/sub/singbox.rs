use serde_json::{Value, json};
use vpnctl_core::{RenderCtx, ServerId, User, UserId};
use vpnctl_inventory::sqlite::direct_ipv6::Profile;

use super::handler::{SubError, supports_core_version, ua_product_version};
use crate::app::AppState;

#[derive(Clone, Copy, Debug)]
enum Compatibility {
    Legacy,
    Stock,
    Device,
    Mihomo,
}

pub(super) async fn render_singbox(
    state: &AppState,
    user: &User,
    stock_only: bool,
    user_agent: Option<&str>,
    current_callsigns: bool,
) -> Result<(UserId, Value), SubError> {
    let quic_pinning = sing_box_supports_quic_pinning(user_agent, stock_only);
    let compatibility = if stock_only {
        Compatibility::Stock
    } else {
        Compatibility::Legacy
    };
    render_singbox_with(state, user, compatibility, quic_pinning, current_callsigns).await
}

fn sing_box_supports_quic_pinning(user_agent: Option<&str>, explicit_native: bool) -> bool {
    match ua_product_version(user_agent) {
        Some((product, version))
            if product.eq_ignore_ascii_case("sing-box")
                || product.eq_ignore_ascii_case("singbox") =>
        {
            supports_core_version(version, (1, 13, 0))
        }
        _ => explicit_native,
    }
}

/// Use the actual subscription renderer for the Delivery card, including
/// visibility, individual protocol denials, pinning and live suppression.
pub(crate) async fn has_device_routes(state: &AppState, user: &User) -> bool {
    matches!(
        render_device_profile(state, user, None).await,
        Ok((_, config)) if config["route"]["final"] == "proxy"
    )
}

pub(super) async fn render_device_profile(
    state: &AppState,
    user: &User,
    user_agent: Option<&str>,
) -> Result<(UserId, Value), SubError> {
    let (uid, mut config) = render_singbox_with(
        state,
        user,
        Compatibility::Device,
        sing_box_supports_quic_pinning(user_agent, true),
        state.current_subscription_callsigns,
    )
    .await?;
    if config["route"]["final"] != "proxy" {
        // A refresh after revocation must not leave the old credentials in use
        // or silently send requests through a direct outbound.
        config = json!({"route": {"rules": [{"action": "reject"}]}});
    }
    config["log"] = json!({"disabled": true});
    config["inbounds"] = json!([{
        "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "mtu": 1500, "auto_route": true, "strict_route": true
    }]);
    Ok((uid, config))
}

pub(super) async fn render_singbox_for_mihomo(
    state: &AppState,
    user: &User,
    quic_pinning: bool,
) -> Result<(UserId, Value), SubError> {
    render_singbox_with(
        state,
        user,
        Compatibility::Mihomo,
        quic_pinning,
        state.current_subscription_callsigns,
    )
    .await
}

async fn render_singbox_with(
    state: &AppState,
    user: &User,
    compatibility: Compatibility,
    quic_pinning: bool,
    current_callsigns: bool,
) -> Result<(UserId, Value), SubError> {
    let user_id = user.id.clone();

    if user.disabled {
        tracing::info!(
            target = "vpnctld::sub",
            user = %user_id.0,
            "user is disabled — returning empty config"
        );
        return Ok((user_id, empty_singbox_config()));
    }

    let servers = state
        .inv
        .subscription_servers_for_client(&user.id, None)
        .await
        .map_err(|e| SubError::Internal(format!("inventory: {e}")))?;

    let applied = if matches!(compatibility, Compatibility::Device) {
        let ids = servers.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
        let mut deployed = state
            .inv
            .servers_deployed_since_grant(&user.id)
            .await
            .map_err(|e| SubError::Internal(format!("deployment history: {e}")))?;
        for pending in state
            .inv
            .servers_pending_deploy_for_user(&user.id, &ids)
            .await
            .map_err(|e| SubError::Internal(format!("pending deployments: {e}")))?
        {
            deployed.remove(&pending);
        }
        Some(deployed)
    } else {
        None
    };

    let mut rendered = Vec::new();
    let mut detours: std::collections::HashMap<ServerId, Option<ServerId>> =
        std::collections::HashMap::new();

    for server in &servers {
        let detour = state
            .inv
            .client_detour_via(&server.id)
            .await
            .map_err(|e| SubError::Internal(format!("inventory: {e}")))?;
        if applied
            .as_ref()
            .is_some_and(|ids| detour.is_some() || !ids.contains(&server.id))
        {
            continue;
        }
        if detour.is_none()
            && state
                .inv
                .is_server_auto_suppressed(&server.id)
                .await
                .map_err(|e| SubError::Internal(format!("inventory: {e}")))?
        {
            continue;
        }

        let secrets = state
            .inv
            .list_server_secrets(&server.id)
            .await
            .map_err(|e| SubError::Internal(format!("inventory: {e}")))?;
        detours.insert(server.id.clone(), detour.clone());
        let ctx = RenderCtx::new(server, &secrets);

        let per_server_user = state
            .inv
            .user_with_per_server_uuid(user, &server.id)
            .await
            .map_err(|e| SubError::Internal(format!("inventory: {e}")))?;

        let visible_protocols = state
            .inv
            .visible_protocols_for_subscription(&user.id, &server.id)
            .await
            .map_err(|e| SubError::Internal(format!("inventory: {e}")))?;
        let visible_set: std::collections::HashSet<&vpnctl_core::ProtocolId> =
            visible_protocols.iter().collect();

        let custom_name = state
            .inv
            .server_subscription_display_name(&server.id, current_callsigns)
            .await
            .map_err(|e| SubError::Internal(format!("server_subscription_display_name: {e}")))?;
        let server_display =
            crate::handlers::vpn_router::server_display_label(&server.id.0, custom_name.as_deref());

        for pid in &server.enabled_protocols {
            if !visible_set.contains(pid) {
                continue;
            }
            let Some(proto) = state.registry.protocol(pid) else {
                tracing::warn!(
                    target = "vpnctld::sub",
                    protocol = %pid,
                    "protocol not registered, skipping"
                );
                continue;
            };
            let requires_pin = matches!(pid.0.as_str(), "hysteria2" | "tuic-v5");
            if requires_pin && !quic_pinning {
                continue;
            }
            let fingerprint = secrets.get("tls.cert_sha256").filter(|pin| {
                !requires_pin
                    || (pin.len() == 64 && pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
            });
            let compatible = match compatibility {
                Compatibility::Legacy => proto.appears_in_sing_box_sub(),
                Compatibility::Stock => proto.appears_in_stock_sing_box_sub(),
                Compatibility::Device => {
                    pid.0 == "hysteria2" && proto.appears_in_stock_sing_box_sub()
                }
                Compatibility::Mihomo => {
                    matches!(pid.0.as_str(), "vless+reality" | "vless+grpc" | "vless-ws")
                        || (fingerprint.is_some()
                            && (requires_pin || matches!(pid.0.as_str(), "trojan" | "anytls")))
                }
            };
            if !compatible {
                tracing::debug!(
                    target = "vpnctld::sub",
                    server = %server.id,
                    protocol = %pid,
                    ?compatibility,
                    "protocol incompatible with requested subscription format; skipping"
                );
                continue;
            }
            match proto.client_config(&ctx, &per_server_user) {
                Ok(mut value) => {
                    if requires_pin
                        && !matches!(compatibility, Compatibility::Mihomo)
                        && value
                            .pointer("/tls/certificate_public_key_sha256")
                            .is_none()
                    {
                        continue;
                    }
                    let proto_display = protocol_display_name(&pid.0);
                    let tag = format!(
                        "{server_display} {proto_display} ~{user_id}",
                        user_id = user.id.0
                    );
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("tag".into(), json!(tag));
                        // Internal Mihomo conversion metadata; never exported as sing-box JSON.
                        if matches!(compatibility, Compatibility::Mihomo)
                            && matches!(
                                pid.0.as_str(),
                                "trojan" | "anytls" | "hysteria2" | "tuic-v5"
                            )
                            && let Some(pin) = fingerprint
                        {
                            obj.insert("fingerprint".into(), json!(pin));
                        }
                    }
                    let ipv6 = match pid.0.as_str() {
                        "vless+reality" => Some(Profile::Reality),
                        "vless+grpc" => Some(Profile::Grpc),
                        _ => None,
                    }
                    .and_then(|profile| profile.alternate(server, detour.as_ref(), &secrets))
                    .map(|ip| {
                        (
                            ip,
                            format!("{server_display} IPv6 {proto_display} ~{}", user.id.0),
                        )
                    });
                    rendered.push((server.id.clone(), value, tag, ipv6));
                }
                Err(e) => {
                    tracing::warn!(
                        target = "vpnctld::sub",
                        server = %server.id,
                        protocol = %pid,
                        error = %e,
                        "client_config failed, skipping"
                    );
                }
            }
        }
    }

    let rendered_servers: std::collections::HashSet<ServerId> = rendered
        .iter()
        .map(|(server_id, _, _, _)| server_id.clone())
        .collect();
    let mut seen_tags = std::collections::HashSet::new();
    let mut duplicate_tags = std::collections::HashSet::new();
    for (server_id, value, tag, _) in &rendered {
        if let Some(Some(entry_id)) = detours.get(server_id)
            && (!rendered_servers.contains(entry_id) || !value.is_object())
        {
            continue;
        }
        if !seen_tags.insert(tag.clone()) {
            duplicate_tags.insert(tag.clone());
        }
    }
    // Reserve every original tag so disambiguation cannot rename a unique tag.
    let mut used_tags: std::collections::HashSet<String> =
        rendered.iter().map(|(_, _, tag, _)| tag.clone()).collect();
    // Subscription servers are ordered by ID; retain that order in the output.
    for (server_id, value, tag, _) in &mut rendered {
        if !duplicate_tags.contains(tag.as_str()) {
            continue;
        }
        let mut candidate = format!("{tag} ({})", server_id.0);
        let mut suffix = 2;
        while !used_tags.insert(candidate.clone()) {
            candidate = format!("{tag} ({}:{suffix})", server_id.0);
            suffix += 1;
        }
        *tag = candidate;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("tag".into(), json!(tag));
        }
    }

    let mut first_tag_by_server: std::collections::HashMap<ServerId, String> =
        std::collections::HashMap::new();
    let mut first_udp_tag_by_server: std::collections::HashMap<ServerId, String> =
        std::collections::HashMap::new();
    for (server_id, value, tag, _) in &rendered {
        if !value.is_object() || !matches!(detours.get(server_id), Some(None)) {
            continue;
        }
        first_tag_by_server
            .entry(server_id.clone())
            .or_insert_with(|| tag.clone());
        if outbound_supports_udp(value) {
            first_udp_tag_by_server
                .entry(server_id.clone())
                .or_insert_with(|| tag.clone());
        }
    }

    let mut outbounds: Vec<Value> = Vec::with_capacity(rendered.len());
    let mut tags: Vec<String> = Vec::with_capacity(rendered.len());
    for (server_id, mut value, tag, ipv6) in rendered {
        if let Some(Some(entry_id)) = detours.get(&server_id) {
            let entry_tags = if matches!(
                value.get("type").and_then(Value::as_str),
                Some("hysteria2" | "tuic" | "wireguard")
            ) {
                &first_udp_tag_by_server
            } else {
                &first_tag_by_server
            };
            let Some(entry_tag) = entry_tags.get(entry_id) else {
                tracing::warn!(
                    target = "vpnctld::sub",
                    user = %user.id,
                    server = %server_id,
                    entry_server = %entry_id,
                    "client detour entry has no usable outbound; omitting target"
                );
                continue;
            };
            let Some(obj) = value.as_object_mut() else {
                tracing::warn!(
                    target = "vpnctld::sub",
                    user = %user.id,
                    server = %server_id,
                    "client detour target rendered a non-object outbound; omitting target"
                );
                continue;
            };
            obj.insert("detour".into(), json!(entry_tag));
        }
        // An alternate never participates in entry selection. First finish
        // validating and tagging the ordinary route, including its detour.
        if let Some((ip, name)) = ipv6
            && let Some(obj) = value.as_object_mut()
            && used_tags.insert(name.clone())
        {
            if matches!(compatibility, Compatibility::Mihomo) {
                obj.insert("direct_ipv6".into(), json!([ip, name]));
            } else {
                let mut direct = obj.clone();
                direct.remove("detour");
                direct.insert("server".into(), json!(ip));
                direct.insert("tag".into(), json!(name));
                outbounds.push(value);
                tags.push(tag);
                outbounds.push(Value::Object(direct));
                tags.push(name);
                continue;
            }
        }
        outbounds.push(value);
        tags.push(tag);
    }

    let cfg = build_client_envelope(user, outbounds, &tags);
    Ok((user_id, cfg))
}

fn outbound_supports_udp(value: &Value) -> bool {
    match value.get("type").and_then(Value::as_str) {
        // VLESS carries UDP (xudp) over every transport, including WS/XHTTP.
        Some(
            "vless" | "hysteria2" | "tuic" | "shadowsocks" | "trojan" | "anytls" | "wireguard",
        ) => true,
        _ => false,
    }
}

pub(super) fn protocol_display_name(protocol_id: &str) -> String {
    match protocol_id {
        "vless+reality" => "VLESS".into(),
        "vmess" => "VMess".into(),
        "tuic-v5" => "TUIC".into(),
        "hysteria2" => "HY2".into(),
        "shadowsocks-2022" => "SS-22".into(),
        "trojan" => "Trojan".into(),
        "anytls" => "AnyTLS".into(),
        "wireguard" => "WireGuard".into(),
        "vless+grpc" => "VLESS gRPC".into(),
        other => other.to_ascii_uppercase(),
    }
}

fn build_client_envelope(_user: &User, mut outbounds: Vec<Value>, tags: &[String]) -> Value {
    if tags.is_empty() {
        return empty_singbox_config();
    }
    let selector_outbounds: Vec<Value> = tags.iter().map(|t| json!(t)).collect();
    outbounds.insert(
        0,
        json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": selector_outbounds,
            "default": tags.first(),
        }),
    );
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({ "type": "block",  "tag": "block"  }));

    json!({
        "log": { "level": "info", "timestamp": true },
        "dns": {
            "servers": [
                {
                    "tag": "vpn-dns",
                    "type": "https",
                    "server": "1.1.1.1",
                    "path": "/dns-query",
                    "detour": "proxy"
                },
                {
                    "tag": "local-dns",
                    "type": "local"
                }
            ],
            "final": "vpn-dns"
        },
        "outbounds": outbounds,
        "route": {
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" }
            ],
            "final": "proxy",
            "auto_detect_interface": true,
            "default_domain_resolver": "local-dns"
        }
    })
}

fn empty_singbox_config() -> Value {
    json!({
        "log": { "level": "info", "timestamp": true },
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "block",  "tag": "block"  },
        ],
        "route": {
            "rules": [
                { "protocol": "dns", "outbound": "block" }
            ],
            "final": "block",
            "auto_detect_interface": true
        }
    })
}
