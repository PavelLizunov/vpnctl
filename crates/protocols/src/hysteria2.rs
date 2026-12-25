use serde_json::json;
use vpnctl_core::{CoreError, Protocol, ProtocolId, RenderCtx, Result, User};

/// Guest listener and default client-facing UDP port.
pub const HYSTERIA2_PORT: u16 = 8444;

/// Parse the client-facing UDP port for a provider forwarding to Hysteria2.
/// A missing override preserves the guest listener and the legacy client port.
pub fn hysteria2_public_port(raw: &str) -> Result<u16> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(HYSTERIA2_PORT);
    }
    value
        .parse::<u16>()
        .ok()
        .filter(|&port| port != 0 && value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| CoreError::Render("Hysteria2 public port must be in 1–65535".into()))
}

#[derive(Debug, Default)]
pub struct Hysteria2;

impl Hysteria2 {
    pub fn new() -> Self {
        Self
    }
}

impl Protocol for Hysteria2 {
    fn id(&self) -> ProtocolId {
        ProtocolId("hysteria2".to_string())
    }

    fn listen_ports(&self) -> &'static [(&'static str, u16)] {
        &[("udp", HYSTERIA2_PORT)]
    }

    fn dpi_risk(&self) -> vpnctl_core::DpiRisk {
        vpnctl_core::DpiRisk::Weak
    }

    fn server_secret_specs(&self) -> Vec<vpnctl_core::ServerSecretSpec> {
        vec![vpnctl_core::ServerSecretSpec::Password {
            key: "hysteria2.obfs.password",
            entropy_bytes: 24,
        }]
    }

    fn server_inbound(&self, ctx: &RenderCtx<'_>, users: &[User]) -> Result<serde_json::Value> {
        let cert_path = ctx.or_default("tuic.cert_path", "/etc/sing-box/cert.pem");
        let key_path = ctx.or_default("tuic.key_path", "/etc/sing-box/key.pem");

        let users_json: Vec<_> = users
            .iter()
            .filter_map(|u| {
                u.tuic_password
                    .as_ref()
                    .map(|pw| json!({ "name": u.id.0, "password": pw }))
            })
            .collect();

        let mut inbound = json!({
            "type": "hysteria2",
            "tag": "hy2-in",
            "listen": "::",
            "listen_port": HYSTERIA2_PORT,
            "users": users_json,
            "tls": {
                "enabled": true,
                "alpn": ["h3"],
                "certificate_path": cert_path,
                "key_path": key_path,
            }
        });

        if let Some(server_url) = ctx
            .secrets
            .get("hysteria2.realm.server_url")
            .filter(|s| !s.trim().is_empty())
        {
            let realm_id = ctx
                .secrets
                .get("hysteria2.realm.realm_id")
                .map(String::as_str)
                .unwrap_or(&ctx.server.id.0);
            let token = ctx
                .secrets
                .get("hysteria2.realm.token")
                .map(String::as_str)
                .unwrap_or("");
            let stun_servers: Vec<&str> = ctx
                .secrets
                .get("hysteria2.realm.stun_servers")
                .map(|s| {
                    s.split(',')
                        .map(str::trim)
                        .filter(|piece| !piece.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(map) = inbound.as_object_mut() {
                map.insert(
                    "realm".to_string(),
                    json!({
                        "server_url": server_url,
                        "realm_id": realm_id,
                        "token": token,
                        "stun_servers": stun_servers,
                    }),
                );
            }
        }

        if let Some(obfs_pw) = obfs_password(ctx)
            && let Some(map) = inbound.as_object_mut()
        {
            map.insert(
                "obfs".to_string(),
                json!({ "type": "salamander", "password": obfs_pw }),
            );
        }

        Ok(inbound)
    }

    fn client_config(&self, ctx: &RenderCtx<'_>, user: &User) -> Result<serde_json::Value> {
        let pw = user.tuic_password.as_deref().ok_or_else(|| {
            CoreError::Render(format!(
                "user '{}' has no tuic_password — cannot mint a Hysteria2 client config",
                user.id.0
            ))
        })?;
        let public_port = hysteria2_public_port(ctx.or_default("hysteria2.public_port", ""))?;
        let mut out = json!({
            "type": "hysteria2",
            "tag": "hy2-out",
            "server": ctx.server.address,
            "server_port": public_port,
            "password": pw,
            "tls": crate::tls::quic_client_tls(ctx)
        });
        if let Some(obfs_pw) = obfs_password(ctx)
            && let Some(map) = out.as_object_mut()
        {
            map.insert(
                "obfs".to_string(),
                json!({ "type": "salamander", "password": obfs_pw }),
            );
        }
        Ok(out)
    }

    fn share_link(&self, _ctx: &RenderCtx<'_>, _user: &User) -> Result<String> {
        Err(CoreError::ShareLinkUnavailable(
            "use the pinned Hysteria2 sing-box or Mihomo subscription".into(),
        ))
    }
}

fn obfs_password<'a>(ctx: &'a RenderCtx<'a>) -> Option<&'a str> {
    ctx.secrets
        .get("hysteria2.obfs.password")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
}
