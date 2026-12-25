//! Extract report keys from the final subscription profiles.
use std::collections::HashSet;
use std::net::Ipv4Addr;

use serde_json::Value;
use url::Url;

use crate::handlers::vpnrouter_reports::sha256_hex;

pub(crate) fn from_uris(uris: &[String]) -> Vec<(String, String)> {
    report_keys(uris.iter().filter_map(|uri| uri_candidate(uri)))
}

pub(crate) fn from_profiles(profiles: &[Value]) -> Vec<(String, String)> {
    report_keys(profiles.iter().filter_map(profile_candidate))
}

fn report_keys<'a>(candidates: impl Iterator<Item = (Ipv4Addr, &'a str)>) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    candidates
        .filter(|&candidate| seen.insert(candidate))
        .take(super::MAX_ISSUED)
        .map(|(ip, protocol)| (sha256_hex(ip.to_string().as_bytes()), protocol.to_owned()))
        .collect()
}

fn uri_candidate(raw: &str) -> Option<(Ipv4Addr, &'static str)> {
    let (scheme, _) = raw.split_once("://")?;
    if !matches!(scheme, "vless" | "hysteria2" | "tuic")
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return None;
    }
    let uri = Url::parse(raw).ok()?;
    let ip = public_ipv4(uri.host_str()?)?;
    if uri.username().is_empty() || uri.port()? == 0 || !matches!(uri.path(), "" | "/") {
        return None;
    }

    let (mut transport, mut security, mut encryption) = (None, None, None);
    for (key, value) in uri.query_pairs() {
        let slot = if key.eq_ignore_ascii_case("detour") || key.eq_ignore_ascii_case("dialer-proxy")
        {
            return None;
        } else if key.eq_ignore_ascii_case("type") {
            &mut transport
        } else if key.eq_ignore_ascii_case("security") {
            &mut security
        } else if key.eq_ignore_ascii_case("encryption") {
            &mut encryption
        } else {
            continue;
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }

    let protocol = match scheme {
        "vless"
            if uri.password().is_none() && matches!(encryption.as_deref(), None | Some("none")) =>
        {
            let reality = match security.as_deref()? {
                "reality" => true,
                "tls" => false,
                _ => return None,
            };
            vless_protocol(transport.as_deref().unwrap_or("tcp"), reality)?
        }
        "hysteria2" | "tuic"
            if transport.is_none() && security.is_none() && encryption.is_none() =>
        {
            match (scheme, uri.password()) {
                ("hysteria2", None) => "hysteria2",
                ("tuic", Some(password)) if !password.is_empty() => "tuic",
                _ => return None,
            }
        }
        _ => return None,
    };
    Some((ip, protocol))
}

fn profile_candidate(profile: &Value) -> Option<(Ipv4Addr, &str)> {
    let fields = profile.as_object()?;
    if fields.contains_key("detour") || fields.contains_key("dialer-proxy") {
        return None;
    }
    let field = |key: &str| fields.get(key)?.as_str().filter(|value| !value.is_empty());
    let ip = public_ipv4(field("server")?)?;
    let (port, sing_box) = match (fields.get("server_port"), fields.get("port")) {
        (Some(port), None) => (port, true),
        (None, Some(port)) => (port, false),
        _ => return None,
    };
    if !(1..=65_535).contains(&port.as_u64()?) {
        return None;
    }

    let kind = field("type")?;
    let protocol = match kind {
        "vless" => {
            field("uuid")?;
            profile_vless_protocol(profile, sing_box)?
        }
        "hysteria2" | "tuic" => {
            field("password")?;
            if kind == "tuic" {
                field("uuid")?;
            }
            if fields.contains_key("transport")
                || fields.contains_key("network")
                || fields.contains_key("reality-opts")
                || profile.pointer("/tls/reality").is_some()
                || (sing_box && !sing_box_tls(profile))
                || (!sing_box && fields.contains_key("tls"))
            {
                return None;
            }
            kind
        }
        _ => return None,
    };
    Some((ip, protocol))
}

fn profile_vless_protocol(profile: &Value, sing_box: bool) -> Option<&'static str> {
    let (transport, reality) = if sing_box {
        if !sing_box_tls(profile)
            || profile.get("reality-opts").is_some()
            || profile.get("network").is_some()
        {
            return None;
        }
        let reality = match profile.pointer("/tls/reality") {
            Some(reality) if reality.get("enabled")?.as_bool()? => true,
            Some(_) => return None,
            None => false,
        };
        let transport = match profile.get("transport") {
            Some(transport) => transport.get("type")?.as_str()?,
            None => "tcp",
        };
        (transport, reality)
    } else {
        if !profile.get("tls")?.as_bool()?
            || profile.get("transport").is_some()
            || profile
                .get("skip-cert-verify")
                .is_some_and(|value| value.as_bool() != Some(false))
        {
            return None;
        }
        let reality = match profile.get("reality-opts") {
            Some(opts) if opts.is_object() => true,
            Some(_) => return None,
            None => false,
        };
        let network = profile.get("network")?.as_str()?;
        // The Mihomo renderer only emits TCP REALITY, gRPC and WebSocket VLESS.
        if network == "xhttp" {
            return None;
        }
        (network, reality)
    };
    vless_protocol(transport, reality)
}

fn sing_box_tls(profile: &Value) -> bool {
    profile.pointer("/tls/enabled").and_then(Value::as_bool) == Some(true)
        && profile
            .pointer("/tls/insecure")
            .is_none_or(|value| value.as_bool() == Some(false))
}

fn vless_protocol(transport: &str, reality: bool) -> Option<&'static str> {
    match (transport, reality) {
        ("tcp", true) => Some("vless"),
        ("grpc", false) => Some("grpc"),
        ("ws", false) => Some("ws"),
        ("xhttp", true) => Some("xhttp"),
        _ => None,
    }
}

fn public_ipv4(host: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = host.parse().ok()?;
    // Match ConnectionReportTarget.IsPublicIPv4 on the client.
    match ip.octets() {
        [0 | 10 | 127 | 224..=255, ..]
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        | [192, 0, 0 | 2, _]
        | [192, 88, 99, _]
        | [192, 168, ..]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _] => None,
        _ => Some(ip),
    }
}
