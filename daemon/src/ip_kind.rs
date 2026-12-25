#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpKind {
    Loopback,
    LanRfc1918,
    LinkLocal,
    Ula,
    Unspecified,
    Public,
}

impl IpKind {
    pub fn is_lan_or_loopback(self) -> bool {
        self != IpKind::Public
    }

    pub fn label(self) -> &'static str {
        match self {
            IpKind::Loopback => "loopback",
            IpKind::LanRfc1918 => "lan-rfc1918",
            IpKind::LinkLocal => "link-local",
            IpKind::Ula => "ula",
            IpKind::Unspecified => "unspecified",
            IpKind::Public => "public",
        }
    }
}

pub fn classify_ip(ip: &str) -> IpKind {
    match ip.parse::<std::net::IpAddr>() {
        Ok(addr) if addr.is_loopback() => IpKind::Loopback,
        Ok(addr) if addr.is_unspecified() => IpKind::Unspecified,
        Ok(std::net::IpAddr::V4(addr)) if addr.is_private() => IpKind::LanRfc1918,
        Ok(std::net::IpAddr::V4(addr)) if addr.is_link_local() => IpKind::LinkLocal,
        Ok(std::net::IpAddr::V6(addr)) if addr.is_unicast_link_local() => IpKind::LinkLocal,
        Ok(std::net::IpAddr::V6(addr)) if addr.segments()[0] & 0xfe00 == 0xfc00 => IpKind::Ula,
        _ => IpKind::Public,
    }
}
