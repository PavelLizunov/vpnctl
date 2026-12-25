use crate::{AmneziaWg, Caddy, SingBox, TurnRelayKernel, Xray};
use vpnctl_core::Registry;
use vpnctl_protocols::{
    AnyTls, Hysteria2, Naive, Shadowsocks2022, Trojan, TuicV5, TurnRelay, VlessGrpc, VlessReality,
    VlessWs, VlessXhttp, WireGuard,
};

/// Build the canonical kernel and protocol registry shared by CLI and daemon.
pub fn build_registry() -> vpnctl_core::Result<Registry> {
    let mut reg = Registry::new();

    reg.register_kernel(Box::new(SingBox::new()))?;
    reg.register_kernel(Box::new(AmneziaWg::new()))?;
    reg.register_kernel(Box::new(Caddy::new()))?;
    reg.register_kernel(Box::new(Xray::new()))?;
    reg.register_kernel(Box::new(crate::DnsttKernel))?;
    reg.register_kernel(Box::new(TurnRelayKernel))?;
    reg.register_kernel(Box::new(crate::TurnRelayRelayKernel))?;

    reg.register_protocol(Box::new(VlessReality::new()))?;
    reg.register_protocol(Box::new(TuicV5::new()))?;
    reg.register_protocol(Box::new(Hysteria2::new()))?;
    reg.register_protocol(Box::new(Shadowsocks2022::new()))?;
    reg.register_protocol(Box::new(WireGuard::new()))?;
    reg.register_protocol(Box::new(vpnctl_protocols::AmneziaWg2::new()))?;
    reg.register_protocol(Box::new(vpnctl_protocols::AmneziaWg3::new()))?;
    reg.register_protocol(Box::new(AnyTls::new()))?;
    reg.register_protocol(Box::new(Trojan::new()))?;
    reg.register_protocol(Box::new(Naive::new()))?;
    reg.register_protocol(Box::new(VlessWs::new()))?;
    reg.register_protocol(Box::new(VlessXhttp::new()))?;
    reg.register_protocol(Box::new(VlessGrpc::new()))?;
    reg.register_protocol(Box::new(vpnctl_protocols::Dnstt))?;
    reg.register_protocol(Box::new(vpnctl_protocols::Vmess))?;
    reg.register_protocol(Box::new(TurnRelay))?;
    reg.register_protocol(Box::new(vpnctl_protocols::TurnRelayRelay))?;

    reg.register_protocol(Box::new(vpnctl_protocols::TrustTunnel))?;
    reg.register_protocol(Box::new(vpnctl_protocols::Mieru))?;

    Ok(reg)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::build_registry;

    #[test]
    fn build_registry_matches_canonical_set() {
        let registry = build_registry().unwrap();
        let protocols: Vec<String> = registry.protocol_ids().into_iter().map(|id| id.0).collect();
        let kernels: Vec<String> = registry.kernel_ids().into_iter().map(|id| id.0).collect();
        assert_eq!(
            protocols,
            [
                "vless+reality",
                "tuic-v5",
                "hysteria2",
                "wireguard",
                "amneziawg3",
                "naive",
                "vless-ws",
                "vless+xhttp",
                "vless+grpc",
                "dnstt",
                "vmess",
                "turnrelay",
                "turnrelay-relay",
                "trusttunnel",
                "mieru",
            ]
            .map(String::from)
            .to_vec(),
            "protocol registry membership and output order must stay stable"
        );
        assert_eq!(
            kernels,
            [
                "sing-box",
                "amneziawg",
                "caddy",
                "xray",
                "dnstt",
                "turnrelay",
                "turnrelay-relay",
            ]
            .map(String::from)
            .to_vec(),
            "kernel registry membership and output order must stay stable"
        );
    }
}
