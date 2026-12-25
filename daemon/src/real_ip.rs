use std::net::IpAddr;
use std::sync::OnceLock;

use axum::http::HeaderMap;
use ipnet::IpNet;

static TRUSTED_PROXIES: OnceLock<Vec<IpNet>> = OnceLock::new();

fn parse_trusted_proxies(raw: &str) -> anyhow::Result<Vec<IpNet>> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    raw.split(',')
        .map(|entry| {
            let entry = entry.trim();
            entry
                .parse::<IpAddr>()
                .map(IpNet::from)
                .or_else(|_| entry.parse::<IpNet>())
                .map_err(|_| {
                    anyhow::anyhow!(
                        "vpnctld refuses to start: invalid VPNCTLD_TRUSTED_PROXIES entry {entry:?}; expected an IP address or CIDR range"
                    )
                })
        })
        .collect()
}

pub(crate) fn init_trusted_proxies() -> anyhow::Result<()> {
    let raw = match std::env::var("VPNCTLD_TRUSTED_PROXIES") {
        Ok(raw) => raw,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("vpnctld refuses to start: VPNCTLD_TRUSTED_PROXIES is not valid Unicode");
        }
    };
    let proxies = parse_trusted_proxies(&raw)?;
    let _ = TRUSTED_PROXIES.set(proxies);
    Ok(())
}

fn trusted_proxies() -> &'static [IpNet] {
    TRUSTED_PROXIES.get().map_or(&[], Vec::as_slice)
}

pub(crate) fn is_trusted_proxy(peer: IpAddr) -> bool {
    trusted_proxies().iter().any(|net| net.contains(&peer))
}

pub fn resolve_real_ip(headers: &HeaderMap, peer: IpAddr) -> IpAddr {
    resolve_peer_real_ip(headers, peer)
}

pub fn resolve_real_ip_with(headers: &HeaderMap, peer: IpAddr, trusted: &[IpAddr]) -> IpAddr {
    resolve_peer_real_ip_with(headers, peer, trusted)
}

pub fn resolve_peer_real_ip(headers: &HeaderMap, peer: IpAddr) -> IpAddr {
    resolve_peer_real_ip_with_proxies(headers, peer, trusted_proxies())
}

fn resolve_peer_real_ip_with_proxies(
    headers: &HeaderMap,
    peer: IpAddr,
    proxies: &[IpNet],
) -> IpAddr {
    resolve_peer_real_ip_inner(headers, peer, proxies.iter().any(|net| net.contains(&peer)))
}

pub fn resolve_peer_real_ip_with(headers: &HeaderMap, peer: IpAddr, trusted: &[IpAddr]) -> IpAddr {
    resolve_peer_real_ip_inner(headers, peer, trusted.contains(&peer))
}

fn resolve_peer_real_ip_inner(headers: &HeaderMap, peer: IpAddr, trusted: bool) -> IpAddr {
    if !trusted {
        return peer;
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

pub fn resolve_trusted_header(
    headers: &HeaderMap,
    peer: IpAddr,
    header_name: &str,
) -> Option<String> {
    resolve_trusted_header_inner(headers, header_name, is_trusted_proxy(peer))
}

pub fn resolve_trusted_header_with(
    headers: &HeaderMap,
    peer: IpAddr,
    header_name: &str,
    trusted: &[IpAddr],
) -> Option<String> {
    resolve_trusted_header_inner(headers, header_name, trusted.contains(&peer))
}

fn resolve_trusted_header_inner(
    headers: &HeaderMap,
    header_name: &str,
    trusted: bool,
) -> Option<String> {
    if !trusted {
        return None;
    }
    let raw = headers.get(header_name)?.to_str().ok()?;
    if raw.is_empty() || raw.len() > 120 {
        return None;
    }
    if raw
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b',' | b'.' | b'-' | b'_' | b':')))
    {
        return None;
    }
    Some(raw.to_string())
}

pub fn collect_tls_fingerprints(
    headers: &HeaderMap,
    peer: IpAddr,
) -> (Option<String>, Option<String>) {
    (
        resolve_trusted_header(headers, peer, "x-ssl-ja3"),
        resolve_trusted_header(headers, peer, "x-ssl-ja4"),
    )
}

pub fn collect_tls_fingerprints_with(
    headers: &HeaderMap,
    peer: IpAddr,
    trusted: &[IpAddr],
) -> (Option<String>, Option<String>) {
    (
        resolve_trusted_header_with(headers, peer, "x-ssl-ja3", trusted),
        resolve_trusted_header_with(headers, peer, "x-ssl-ja4", trusted),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};
    use std::net::Ipv4Addr;

    const DEFAULT_TRUSTED_PROXY_LAN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 207));

    fn header(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", HeaderValue::from_str(value).unwrap());
        h
    }

    fn peer(o: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, o))
    }

    #[test]
    fn trusted_proxies_reject_every_invalid_entry() {
        for bad in [
            "not-an-ip",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/-1",
            "10.0.0.0/8/24",
            "localhost",
            "",
        ] {
            let err = parse_trusted_proxies(&format!("127.0.0.1,{bad},::1"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("VPNCTLD_TRUSTED_PROXIES"));
            assert!(err.contains(&format!("{bad:?}")), "{err}");
        }
        assert!(parse_trusted_proxies("127.0.0.1,").is_err());
        assert!(parse_trusted_proxies(",::1").is_err());
    }

    #[test]
    fn untrusted_peer_returns_peer_ignoring_header() {
        let h = header("1.2.3.4");
        let untrusted = peer(100);
        let got = resolve_real_ip(&h, untrusted);
        assert_eq!(got, untrusted);
    }

    #[test]
    fn peer_real_ip_uses_x_real_ip_and_resists_xff_spoof() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.93, 203.0.113.9"),
        );
        h.insert("x-real-ip", HeaderValue::from_static("203.0.113.9"));
        let trusted = DEFAULT_TRUSTED_PROXY_LAN;
        assert_eq!(
            resolve_real_ip_with(&h, trusted, &[trusted]).to_string(),
            "203.0.113.9"
        );
        assert_eq!(
            resolve_peer_real_ip_with(&h, trusted, &[trusted]).to_string(),
            "203.0.113.9"
        );
    }
}
