use serde::Serialize;
use serde_json::{Value, json};
use vpnctl_core::{User, UserId};

use super::handler::{SubError, supports_core_version, ua_product_version};
use super::singbox::render_singbox_for_mihomo;
use crate::app::AppState;

#[derive(Serialize)]
struct MihomoConfig {
    proxies: Vec<Value>,
    #[serde(rename = "proxy-groups")]
    proxy_groups: Vec<ProxyGroup>,
    rules: Vec<String>,
}

#[derive(Serialize)]
struct ProxyGroup {
    name: String,
    #[serde(rename = "type")]
    group_type: String,
    proxies: Vec<String>,
}

struct CandidateProxy {
    tag: String,
    detour: Option<String>,
    direct_ipv6: Option<(String, String)>,
    val: Value,
}

fn mihomo_supports_quic_pinning(user_agent: Option<&str>) -> bool {
    // v1.19.20 also verifies hostname and chain validity for a non-leaf match.
    ua_product_version(user_agent).is_some_and(|(client, version)| {
        ["mihomo", "clashmeta", "clash.meta"]
            .iter()
            .any(|name| client.eq_ignore_ascii_case(name))
            && supports_core_version(version, (1, 19, 20))
    })
}

fn vless_candidate(outbound: &Value) -> Option<CandidateProxy> {
    let field = |key: &str| outbound.get(key)?.as_str().filter(|s| !s.is_empty());
    let tag = field("tag")?;
    let server = field("server")?;
    let port = outbound
        .get("server_port")?
        .as_u64()
        .filter(|n| (1..=65535).contains(n))?;
    let uuid = field("uuid")?;
    let tls = outbound.get("tls")?;
    let mut map = serde_json::Map::new();
    map.insert("name".to_string(), json!(tag));
    map.insert("type".to_string(), json!("vless"));
    map.insert("server".to_string(), json!(server));
    map.insert("port".to_string(), json!(port));
    map.insert("uuid".to_string(), json!(uuid));
    map.insert("udp".to_string(), json!(true));
    map.insert("tls".to_string(), json!(true));

    let servername = tls.get("server_name").and_then(Value::as_str);
    let allow_ipv6;
    if let Some(reality) = tls.get("reality") {
        allow_ipv6 = true;
        if !reality.get("enabled")?.as_bool()? {
            return None;
        }
        let public_key = reality.get("public_key")?.as_str()?;
        let short_id = reality.get("short_id")?.as_str()?;
        map.insert("network".to_string(), json!("tcp"));
        if let Some(sn) = servername {
            map.insert("servername".to_string(), json!(sn));
        }
        if let Some(flow) = field("flow") {
            map.insert("flow".to_string(), json!(flow));
        }
        map.insert(
            "reality-opts".to_string(),
            json!({
                "public-key": public_key,
                "short-id": short_id,
            }),
        );
        if let Some(pe) = field("packet_encoding") {
            map.insert("packet-encoding".to_string(), json!(pe));
        }
    } else {
        if !tls.get("enabled")?.as_bool()?
            || tls
                .get("insecure")
                .is_some_and(|v| v.as_bool() != Some(false))
        {
            return None;
        }
        let name = servername.filter(|s| !s.is_empty())?;
        map.insert("servername".to_string(), json!(name));
        map.insert("skip-cert-verify".to_string(), json!(false));
        let transport = outbound.get("transport")?;
        match transport.get("type")?.as_str()? {
            "grpc" => {
                allow_ipv6 = outbound.get("detour").is_none();
                let service = transport
                    .get("service_name")?
                    .as_str()
                    .filter(|s| !s.is_empty())?;
                let alpn = tls.get("alpn")?.as_array()?;
                if !alpn.iter().all(Value::is_string) || !alpn.iter().any(|v| v == "h2") {
                    return None;
                }
                map.insert("network".to_string(), json!("grpc"));
                map.insert(
                    "grpc-opts".to_string(),
                    json!({ "grpc-service-name": service }),
                );
                map.insert("alpn".to_string(), json!(alpn));
            }
            "ws" => {
                allow_ipv6 = false;
                let path = transport
                    .get("path")?
                    .as_str()
                    .filter(|s| s.starts_with('/'))?;
                let host = transport
                    .pointer("/headers/Host")?
                    .as_str()
                    .filter(|s| !s.is_empty())?;
                map.insert("network".to_string(), json!("ws"));
                map.insert(
                    "ws-opts".to_string(),
                    json!({ "path": path, "headers": { "Host": host } }),
                );
            }
            _ => return None,
        }
    }

    if let Some(fp) = tls.pointer("/utls/fingerprint").and_then(Value::as_str) {
        let fp = if fp == "randomized" { "random" } else { fp };
        map.insert("client-fingerprint".to_string(), json!(fp));
    }
    let detour = match outbound.get("detour") {
        Some(_) => Some(field("detour")?.to_owned()),
        None => None,
    };
    Some(CandidateProxy {
        tag: tag.to_owned(),
        detour,
        direct_ipv6: outbound
            .get("direct_ipv6")
            .filter(|_| allow_ipv6)
            .and_then(|pair| {
                Some((
                    pair.get(0)?.as_str()?.to_owned(),
                    pair.get(1)?.as_str()?.to_owned(),
                ))
            }),
        val: Value::Object(map),
    })
}

pub(super) async fn render_mihomo(
    state: &AppState,
    user: &User,
    user_agent: Option<&str>,
    include_hints: bool,
) -> Result<(UserId, String, Vec<(String, String)>), SubError> {
    let quic_pinning = mihomo_supports_quic_pinning(user_agent);
    let (user_id, singbox_cfg) = render_singbox_for_mihomo(state, user, quic_pinning).await?;

    let mut candidates: Vec<CandidateProxy> = Vec::new();

    if let Some(outbounds) = singbox_cfg.get("outbounds").and_then(Value::as_array) {
        for outbound in outbounds {
            let Some(out_type) = outbound.get("type").and_then(Value::as_str) else {
                continue;
            };

            match out_type {
                "vless" => {
                    if let Some(candidate) = vless_candidate(outbound) {
                        candidates.push(candidate);
                    }
                }
                "hysteria2" | "trojan" | "anytls" | "tuic" => {
                    let Some(tag) = outbound.get("tag").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(server) = outbound.get("server").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(port) = outbound.get("server_port").and_then(Value::as_u64) else {
                        continue;
                    };
                    let Some(password) = outbound.get("password").and_then(Value::as_str) else {
                        continue;
                    };

                    let tls_obj = outbound.get("tls");
                    let skip_cert_verify = tls_obj
                        .and_then(|t| t.get("insecure"))
                        .and_then(Value::as_bool);
                    let sni = tls_obj
                        .and_then(|t| t.get("server_name"))
                        .and_then(Value::as_str);
                    let alpn = tls_obj
                        .and_then(|t| t.get("alpn"))
                        .and_then(Value::as_array);

                    let obfs_obj = outbound.get("obfs");
                    let obfs_type = obfs_obj.and_then(|o| o.get("type")).and_then(Value::as_str);
                    let obfs_password = obfs_obj
                        .and_then(|o| o.get("password"))
                        .and_then(Value::as_str);

                    let detour = outbound.get("detour").and_then(Value::as_str);

                    let mut map = serde_json::Map::new();
                    map.insert("name".to_string(), json!(tag));
                    map.insert("type".to_string(), json!(out_type));
                    map.insert("server".to_string(), json!(server));
                    map.insert("port".to_string(), json!(port));
                    map.insert("password".to_string(), json!(password));
                    map.insert("udp".to_string(), json!(true));

                    if let Some(pin) = outbound.get("fingerprint").and_then(Value::as_str) {
                        map.insert("fingerprint".to_string(), json!(pin));
                    }
                    if out_type == "tuic" {
                        let Some(uuid) = outbound.get("uuid").and_then(Value::as_str) else {
                            continue;
                        };
                        map.insert("uuid".to_string(), json!(uuid));
                        for (source, target) in [
                            ("congestion_control", "congestion-controller"),
                            ("udp_relay_mode", "udp-relay-mode"),
                        ] {
                            if let Some(value) = outbound.get(source).and_then(Value::as_str) {
                                map.insert(target.to_string(), json!(value));
                            }
                        }
                    }

                    if let Some(scv) = skip_cert_verify {
                        map.insert("skip-cert-verify".to_string(), json!(scv));
                    }
                    if let Some(sn) = sni {
                        map.insert("sni".to_string(), json!(sn));
                    }
                    if let Some(al) = alpn {
                        map.insert("alpn".to_string(), json!(al));
                    }
                    if let Some(ot) = obfs_type {
                        map.insert("obfs".to_string(), json!(ot));
                    }
                    if let Some(op) = obfs_password {
                        map.insert("obfs-password".to_string(), json!(op));
                    }

                    candidates.push(CandidateProxy {
                        tag: tag.to_string(),
                        direct_ipv6: None,
                        detour: detour.map(str::to_string),
                        val: Value::Object(map),
                    });
                }
                _ => {}
            }
        }
    }

    let candidate_map: std::collections::HashMap<&str, &CandidateProxy> =
        candidates.iter().map(|c| (c.tag.as_str(), c)).collect();

    let mut final_proxies: Vec<Value> = Vec::new();
    let mut proxy_names: Vec<String> = Vec::new();

    for candidate in &candidates {
        let mut proxy = candidate.val.clone();
        if let Some(upstream_name) = &candidate.detour {
            let Some(upstream) = candidate_map.get(upstream_name.as_str()) else {
                tracing::debug!(target = "vpnctld::sub", tag = %candidate.tag, "missing upstream, omitting target");
                continue;
            };
            if upstream_name == &candidate.tag || upstream.detour.is_some() {
                tracing::debug!(target = "vpnctld::sub", tag = %candidate.tag, "invalid upstream, omitting target");
                continue;
            }
            proxy["dialer-proxy"] = json!(upstream_name);
        }
        proxy_names.push(candidate.tag.clone());
        final_proxies.push(proxy);
        if let Some((ip, name)) = &candidate.direct_ipv6 {
            let mut direct = candidate.val.clone();
            direct["name"] = json!(name);
            direct["server"] = json!(ip);
            proxy_names.push(name.clone());
            final_proxies.push(direct);
        }
    }

    let proxy_group_proxies = if proxy_names.is_empty() {
        vec!["REJECT".to_string()]
    } else {
        proxy_names
    };

    let config = MihomoConfig {
        proxies: final_proxies,
        proxy_groups: vec![ProxyGroup {
            name: "VPN".to_string(),
            group_type: "select".to_string(),
            proxies: proxy_group_proxies,
        }],
        rules: vec!["MATCH,VPN".to_string()],
    };

    let yaml = serde_saphyr::to_string(&config)
        .map_err(|_| SubError::Internal("yaml serialization failed".to_string()))?;

    let issued = if include_hints {
        crate::handlers::auto_hints::issued::from_profiles(&config.proxies)
    } else {
        Vec::new()
    };
    Ok((user_id, yaml, issued))
}

#[cfg(test)]
mod tests {
    use super::{json, vless_candidate};

    #[test]
    fn vless_transport_must_be_complete_and_verified() {
        let grpc = json!({
            "tag": "edge", "server": "vpn.example", "server_port": 8445,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": { "enabled": true, "server_name": "vpn.example", "alpn": ["h2"] },
            "transport": { "type": "grpc", "service_name": "service" }
        });
        assert!(vless_candidate(&grpc).is_some());
        for (field, invalid) in [
            ("/tls/enabled", json!(false)),
            ("/tls/server_name", json!("")),
            ("/tls/alpn", json!(["http/1.1"])),
            ("/transport/type", json!("xhttp")),
            ("/transport/service_name", json!("")),
        ] {
            let mut profile = grpc.clone();
            let Some(slot) = profile.pointer_mut(field) else {
                unreachable!("test field absent");
            };
            *slot = invalid;
            assert!(vless_candidate(&profile).is_none(), "{field}");
        }
        let mut ws = grpc.clone();
        ws["transport"] = json!({"type": "ws", "path": "/edge"});
        assert!(vless_candidate(&ws).is_none());
        ws["transport"]["headers"] = json!({"Host": "web.example"});
        assert!(vless_candidate(&ws).is_some());
        let mut chained = grpc.clone();
        chained["detour"] = json!("upstream");
        for mut profile in [chained, ws.clone()] {
            profile["direct_ipv6"] = json!(["2001:db8::1", "extra"]);
            assert!(
                vless_candidate(&profile).is_some_and(|candidate| candidate.direct_ipv6.is_none())
            );
        }
        for mut profile in [grpc, ws] {
            profile["tls"]["insecure"] = json!(true);
            assert!(vless_candidate(&profile).is_none());
            profile["tls"]["insecure"] = json!(false);
            profile["detour"] = json!("");
            assert!(vless_candidate(&profile).is_none());
        }
    }
}
