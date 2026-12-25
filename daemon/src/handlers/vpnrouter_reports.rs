//! Shared input and IP handling for both voluntary VPNRouter receivers.
//! Counters, rate limits, and consent remain independent.
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, StatusCode, header};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

const MAX_NETWORK_LABEL_CHARS: usize = 160;
pub(super) const MAX_BODY_BYTES: usize = 512;

pub(super) fn request_peer(request: &Request) -> Result<Option<IpAddr>, StatusCode> {
    let headers = request.headers();
    if request.uri().query().is_some()
        || headers.contains_key("x-vpnctl-identity")
        || headers.contains_key(header::COOKIE)
        || headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(header::PROXY_AUTHORIZATION)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !has_json_content_type(headers) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .map(|peer| crate::real_ip::resolve_peer_real_ip(headers, peer).to_canonical());
    Ok(peer_ip)
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';');
    let Some(media) = parts.next() else {
        return false;
    };
    if !media.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    let mut charset_seen = false;
    for param in parts {
        let Some((name, raw_value)) = param.trim().split_once('=') else {
            return false;
        };
        if !name.trim().eq_ignore_ascii_case("charset") || charset_seen {
            return false;
        }
        charset_seen = true;
        let raw_value = raw_value.trim();
        let charset =
            if raw_value.len() >= 2 && raw_value.starts_with('"') && raw_value.ends_with('"') {
                &raw_value[1..raw_value.len() - 1]
            } else if raw_value.contains('"') {
                return false;
            } else {
                raw_value
            };
        if !charset.eq_ignore_ascii_case("utf-8") {
            return false;
        }
    }
    true
}

pub(super) fn address_matches(server: &vpnctl_core::Server, node: &str) -> bool {
    server
        .address
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|address| sha256_hex(address.to_string().as_bytes()) == node)
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) fn eligible_network_peer(
    peer: IpAddr,
    fleet_ips: Option<&HashSet<IpAddr>>,
) -> Option<IpAddr> {
    let ip = peer.to_canonical();
    if ip.is_unspecified()
        || ip.is_loopback()
        || fleet_ips?.iter().any(|addr| addr.to_canonical() == ip)
        || vpnctl_inventory::sqlite::OUR_EGRESS_CONTROL_IPS.contains(&ip.to_string().as_str())
    {
        return None;
    }
    Some(ip)
}

pub(super) fn truncate_label(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(MAX_NETWORK_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}
