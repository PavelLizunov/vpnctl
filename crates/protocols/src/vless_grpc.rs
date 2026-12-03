use std::collections::{HashMap, HashSet};

use crate::encoding::VLESS_FRAGMENT as FRAGMENT;
use crate::tls::validate_tls_identity;
use percent_encoding::utf8_percent_encode;
use serde_json::{Value, json};
use vpnctl_core::url_host::host_for_url;
use vpnctl_core::{
    CoreError, DpiRisk, Protocol, ProtocolId, RenderCtx, Result, ServerSecretSpec, User,
};

pub const VLESS_GRPC_PORT: u16 = 8445;
pub const VLESS_GRPC_SERVICE_NAME: &str = "vpnctl";

const ALPN: &str = "h2";

#[derive(Debug, Default)]
pub struct VlessGrpc;

impl VlessGrpc {
    pub fn new() -> Self {
        Self
    }
}

struct Endpoint<'a> {
    domain: &'a str,
    port: u16,
    service_name: &'a str,
}

impl Protocol for VlessGrpc {
    fn id(&self) -> ProtocolId {
        ProtocolId("vless+grpc".into())
    }

    fn listen_ports(&self) -> &'static [(&'static str, u16)] {
        &[("tcp", VLESS_GRPC_PORT)]
    }

    fn requires_inbound_users(&self) -> bool {
        true
    }

    fn effective_listen_ports(
        &self,
        secrets: &HashMap<String, String>,
    ) -> Vec<(&'static str, u16)> {
        listen_port(secrets)
            .map(|port| vec![("tcp", port)])
            .unwrap_or_default()
    }

    fn server_secret_specs(&self) -> Vec<ServerSecretSpec> {
        vec![
            ServerSecretSpec::Required {
                key: "vlessgrpc.domain",
            },
            ServerSecretSpec::Required {
                key: "vlessgrpc.certificate",
            },
            ServerSecretSpec::Required {
                key: "vlessgrpc.key",
            },
        ]
    }

    fn validate_server(&self, ctx: &RenderCtx<'_>) -> Result<()> {
        let endpoint = endpoint(ctx)?;
        if endpoint.port == ctx.server.ssh_port {
            return Err(CoreError::Render(
                "VLESS gRPC port conflicts with SSH".into(),
            ));
        }
        tls_material(ctx, endpoint.domain).map(|_| ())
    }

    fn dpi_risk(&self) -> DpiRisk {
        DpiRisk::Strong
    }

    fn server_inbound(&self, ctx: &RenderCtx<'_>, users: &[User]) -> Result<Value> {
        let endpoint = endpoint(ctx)?;
        let (certificate, key) = tls_material(ctx, endpoint.domain)?;
        let mut uuids = HashSet::new();
        let users: Vec<_> = users
            .iter()
            .filter(|user| {
                validate_user(user).is_ok() && uuids.insert(user.uuid.to_ascii_lowercase())
            })
            .map(|user| json!({ "name": user.id.0, "uuid": user.uuid }))
            .collect();
        Ok(json!({
            "type": "vless",
            "tag": "vless-grpc-in",
            "listen": "::",
            "listen_port": endpoint.port,
            "users": users,
            "tls": {
                "enabled": true,
                "alpn": [ALPN],
                "certificate": certificate.lines().collect::<Vec<_>>(),
                "key": key.lines().collect::<Vec<_>>(),
            },
            "transport": { "type": "grpc", "service_name": endpoint.service_name },
        }))
    }

    fn client_config(&self, ctx: &RenderCtx<'_>, user: &User) -> Result<Value> {
        validate_user(user)?;
        let endpoint = endpoint(ctx)?;
        Ok(json!({
            "type": "vless",
            "tag": "vless-grpc-out",
            "server": endpoint.domain,
            "server_port": endpoint.port,
            "uuid": user.uuid,
            "tls": {
                "enabled": true,
                "server_name": endpoint.domain,
                "alpn": [ALPN],
            },
            "transport": { "type": "grpc", "service_name": endpoint.service_name },
        }))
    }

    fn share_link(&self, ctx: &RenderCtx<'_>, user: &User) -> Result<String> {
        validate_user(user)?;
        let endpoint = endpoint(ctx)?;
        let name = utf8_percent_encode(&user.id.0, FRAGMENT);
        Ok(format!(
            "vless://{uuid}@{addr}:{port}?encryption=none&security=tls&sni={sni}&type=grpc&serviceName={service}&alpn={alpn}#{name}",
            uuid = user.uuid,
            addr = host_for_url(endpoint.domain),
            port = endpoint.port,
            sni = endpoint.domain,
            alpn = ALPN,
            service = endpoint.service_name,
            name = name,
        ))
    }
}

fn endpoint<'a>(ctx: &'a RenderCtx<'_>) -> Result<Endpoint<'a>> {
    let domain = ctx.require("vlessgrpc.domain")?;
    if domain.len() > 253
        || !domain.contains('.')
        || domain.parse::<std::net::IpAddr>().is_ok()
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(CoreError::Render(
            "vlessgrpc.domain must be a DNS hostname".into(),
        ));
    }
    Ok(Endpoint {
        domain,
        port: listen_port(ctx.secrets)?,
        service_name: service_name(ctx)?,
    })
}

fn listen_port(secrets: &HashMap<String, String>) -> Result<u16> {
    match secrets.get("vlessgrpc.listen_port") {
        None => Ok(VLESS_GRPC_PORT),
        Some(value) => value
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| CoreError::Render("vlessgrpc.listen_port must be in 1..=65535".into())),
    }
}

fn service_name<'a>(ctx: &'a RenderCtx<'_>) -> Result<&'a str> {
    let service_name = ctx.or_default("vlessgrpc.service_name", VLESS_GRPC_SERVICE_NAME);
    if service_name.is_empty()
        || service_name.len() > 64
        || !service_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(CoreError::Render(
            "vlessgrpc.service_name must be a 1..=64 character [A-Za-z0-9_.-] gRPC service name"
                .into(),
        ));
    }
    Ok(service_name)
}

fn tls_material<'a>(ctx: &'a RenderCtx<'_>, domain: &str) -> Result<(&'a str, &'a str)> {
    let certificate = ctx.require("vlessgrpc.certificate")?.trim();
    let key = ctx.require("vlessgrpc.key")?.trim();
    validate_tls_identity("VLESS gRPC", domain, certificate, key)?;
    Ok((certificate, key))
}

fn validate_user(user: &User) -> Result<()> {
    if user.disabled {
        return Err(CoreError::Render(
            "disabled users cannot receive VLESS gRPC configurations".into(),
        ));
    }
    if !vpnctl_crypto::is_valid_uuid(&user.uuid) {
        return Err(CoreError::Render(
            "VLESS gRPC user has an invalid UUID".into(),
        ));
    }
    Ok(())
}
