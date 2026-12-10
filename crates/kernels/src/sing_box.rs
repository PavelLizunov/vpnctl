mod arch;
mod bandwidth;
pub use bandwidth::{USER_BANDWIDTH_KEY, USER_BANDWIDTH_MAX_MBPS, USER_BANDWIDTH_OVERRIDES_KEY};
mod guards;
mod scripts;
#[cfg(test)]
mod tests;

use crate::firewall::firewall_open_script;
pub(crate) use arch::resolve_sing_box_artifact_path;
pub use guards::{live_config_user_uuids, validate_config_excludes_ports};
pub use scripts::{
    SING_BOX_AMD64_SHA256, SING_BOX_ARM64_SHA256, SING_BOX_ARMV7_SHA256, SING_BOX_MIN_VERSION,
    SING_BOX_VPNCTL_VERSION,
};

use std::collections::HashSet;
use std::net::IpAddr;

use async_trait::async_trait;
use guards::user_uuid_diff;
use scripts::{
    CREATE_REMOTE_ARTIFACT_STAGE, DEFAULT_STATS_HELPER_ARTIFACT, cleanup_remote_artifacts_script,
    install_managed_artifacts_script, remote_artifact_stage, sing_box_apply_script,
    sing_box_setup_script,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use vpnctl_core::{
    CoreError, Kernel, KernelId, KernelStatus, KernelVersionPolicy, KernelVersionRequirement,
    Protocol, ProtocolId, RenderCtx, Result, SshTransport, User,
};

#[derive(Debug, Default)]
pub struct SingBox;

impl SingBox {
    pub fn new() -> Self {
        Self
    }

    /// Check whether an otherwise empty deployment must remove a native inbound.
    pub async fn has_live_trusttunnel_or_mieru(ssh: &dyn SshTransport) -> Result<bool> {
        let config = ssh.exec(LIVE_CONFIG_PROBE).await.map_err(|_| {
            CoreError::Transport(
                "could not read the live sing-box config to verify disabled listeners".into(),
            )
        })?;
        guards::contains_trusttunnel_or_mieru(config.as_bytes())
    }
}

const LIVE_CONFIG_PROBE: &str = "if [ -e /etc/sing-box/config.json ] || [ -L /etc/sing-box/config.json ]; then cat /etc/sing-box/config.json; else printf '{}'; fi";

#[async_trait]
impl Kernel for SingBox {
    fn id(&self) -> KernelId {
        KernelId("sing-box".to_string())
    }

    fn service_units(&self) -> &'static [&'static str] {
        &["sing-box.service"]
    }

    fn supported_protocols(&self) -> Vec<ProtocolId> {
        vec![
            ProtocolId("vless+reality".to_string()),
            ProtocolId("tuic-v5".to_string()),
            ProtocolId("hysteria2".to_string()),
            ProtocolId("shadowsocks-2022".to_string()),
            ProtocolId("anytls".to_string()),
            ProtocolId("trojan".to_string()),
            ProtocolId("amneziawg2".to_string()),
            ProtocolId("amneziawg3".to_string()),
            ProtocolId("vmess".to_string()),
            ProtocolId("vless+grpc".to_string()),
            ProtocolId("trusttunnel".into()),
            ProtocolId("mieru".into()),
        ]
    }

    fn version_requirement(&self) -> Option<KernelVersionRequirement> {
        Some(KernelVersionRequirement {
            policy: KernelVersionPolicy::Floor,
            value: SING_BOX_MIN_VERSION,
        })
    }

    async fn ensure_installed(&self, ssh: &dyn SshTransport) -> Result<()> {
        let arch = ssh.exec("uname -m").await?.trim().to_string();
        let helper_override = std::env::var_os("VPNCTL_STATS_HELPER_ARTIFACT");
        // The bundled stats helper is linux/amd64; other nodes need an
        // operator-supplied helper built for their architecture.
        if helper_override.is_none() && !matches!(arch.as_str(), "x86_64" | "amd64") {
            return Err(CoreError::Transport(format!(
                "managed sing-box deploy requires an amd64 node: the stats helper is linux/amd64, node architecture is {arch:?} (set VPNCTL_STATS_HELPER_ARTIFACT to a helper built for it)"
            )));
        }
        let sing_box_path = resolve_sing_box_artifact_path(&arch);
        let helper_path = helper_override
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_STATS_HELPER_ARTIFACT));
        let (sing_box, stats_helper, sb_digest, sh_digest) =
            tokio::task::spawn_blocking(move || {
                let sb = std::fs::read(&sing_box_path)?;
                let sh = std::fs::read(&helper_path)?;
                let sb_digest = format!("{:x}", Sha256::digest(&sb));
                let sh_digest = format!("{:x}", Sha256::digest(&sh));
                Ok::<_, std::io::Error>((sb, sh, sb_digest, sh_digest))
            })
            .await
            .map_err(|e| CoreError::Transport(format!("spawn_blocking failed: {e}")))?
            .map_err(CoreError::Io)?;

        ssh.exec(&sing_box_setup_script(ssh.target_port())).await?;

        let check_cmd = "sha256sum /usr/bin/sing-box /usr/local/libexec/vpnctl/singbox-stats-helper 2>/dev/null; systemctl is-active --quiet sing-box 2>/dev/null && echo 'active' || true";
        if let Ok(output) = ssh.exec(check_cmd).await
            && is_artifact_up_to_date(&output, &sb_digest, &sh_digest)
        {
            return Ok(());
        }

        stage_and_install_managed_artifacts(ssh, &sing_box, &stats_helper, &sb_digest, &sh_digest)
            .await
    }

    fn render_config(
        &self,
        ctx: &RenderCtx<'_>,
        users: &[User],
        protocols: &[&dyn Protocol],
    ) -> Result<Vec<u8>> {
        let mut inbounds = Vec::with_capacity(protocols.len());
        let mut endpoints = Vec::new();
        for p in protocols {
            let filtered_users;
            let inbound_users = if p.requires_inbound_users() && !users.is_empty() {
                let denials = ctx.protocol_denials.as_ref().ok_or_else(|| {
                    CoreError::Render(
                        "per-protocol grants are required to render this inbound".into(),
                    )
                })?;
                if let Some(denied) = denials.get(&p.id()) {
                    filtered_users = users
                        .iter()
                        .filter(|user| !denied.contains(&user.id))
                        .cloned()
                        .collect::<Vec<_>>();
                    filtered_users.as_slice()
                } else {
                    users
                }
            } else {
                users
            };
            let fragment = p.server_inbound(ctx, inbound_users)?;
            let kind = fragment.get("type").and_then(serde_json::Value::as_str);
            // These native inbounds require at least one valid user to start.
            if p.requires_inbound_users() && fragment["users"].as_array().is_some_and(Vec::is_empty)
            {
                continue;
            }
            if kind == Some("wireguard") {
                endpoints.push(fragment);
            } else {
                inbounds.push(fragment);
            }
        }
        let stats_users: Vec<&str> = users.iter().map(|user| user.id.0.as_str()).collect();
        let stats_inbounds: Vec<String> = inbounds
            .iter()
            .map(|inbound| {
                inbound
                    .get("tag")
                    .and_then(serde_json::Value::as_str)
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| CoreError::Render("sing-box inbound is missing its tag".into()))
            })
            .collect::<Result<_>>()?;
        let mut cfg = json!({
            "log": { "level": "info", "output": "/var/log/sing-box.log", "timestamp": true },
            "dns": user_traffic_dns_config(),
            "inbounds": inbounds,
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" }
            ],
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090"
                },
                "v2ray_api": {
                    "listen": "127.0.0.1:10085",
                    "stats": {
                        "enabled": true,
                        "inbounds": stats_inbounds,
                        "users": stats_users
                    }
                }
            }
        });
        if !stats_inbounds.is_empty() || !endpoints.is_empty() {
            let proxy_tags: Vec<&str> = stats_inbounds.iter().map(String::as_str).collect();
            let endpoint_tags: Vec<&str> = endpoints
                .iter()
                .map(|endpoint| {
                    endpoint
                        .get("tag")
                        .and_then(serde_json::Value::as_str)
                        .filter(|tag| !tag.is_empty())
                        .ok_or_else(|| {
                            CoreError::Render("sing-box endpoint is missing its tag".into())
                        })
                })
                .collect::<Result<_>>()?;
            let address = ctx.server.address.parse().ok();
            if address.is_none() && !endpoints.is_empty() {
                return Err(CoreError::Render(
                    "AWG server isolation requires a literal server IP; set the server address in the admin UI before deploying".into(),
                ));
            }
            cfg["route"] = user_traffic_route(&proxy_tags, &endpoint_tags, address);
        } else {
            cfg["route"] = user_traffic_route(&[], &[], None);
        }
        if let Some(bandwidth) = bandwidth::render_user_bandwidth(ctx.secrets, &endpoints, users)? {
            cfg["route"]["vpnctl_user_bandwidth"] = bandwidth;
        }
        if !endpoints.is_empty() {
            cfg["endpoints"] = json!(endpoints);
        }
        serde_json::to_vec_pretty(&cfg).map_err(CoreError::from)
    }

    async fn apply_config(&self, ssh: &dyn SshTransport, config: &[u8]) -> Result<()> {
        self.apply_config_with_known_users(ssh, config, &HashSet::new())
            .await
    }

    async fn apply_config_with_known_users(
        &self,
        ssh: &dyn SshTransport,
        config: &[u8],
        known_user_uuids: &HashSet<String>,
    ) -> Result<()> {
        if let Ok(old_bytes) = ssh.read_file("/etc/sing-box/config.json").await {
            match user_uuid_diff(&old_bytes, config) {
                Ok(removed) => {
                    let unknown = removed
                        .into_iter()
                        .filter(|uuid| !known_user_uuids.contains(uuid))
                        .count();
                    let allow = std::env::var("VPNCTLD_ALLOW_USER_REMOVAL")
                        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                        .unwrap_or(false);
                    if unknown != 0 && !allow {
                        return Err(CoreError::Render(format!(
                            "sing-box apply_config: refusing to deploy a config that would \
                             REMOVE {unknown} user UUID(s) unknown to the vpnctl inventory. \
                             Review the unmatched users on the server's Grants tab before redeploying."
                        )));
                    }
                }
                Err(e) => {
                    eprintln!(
                        "WARN vpnctl::kernels::sing_box: pre-apply diff guard could not \
                         parse old /etc/sing-box/config.json ({e}); skipping guard \
                         (deploy proceeds)"
                    );
                }
            }
        }

        if let Some(probe) = bandwidth::user_bandwidth_support_probe(config)
            && !ssh
                .exec(probe)
                .await
                .is_ok_and(|output| output.trim() == "vpnctl-user-bandwidth-supported")
        {
            return Err(CoreError::Render(
                "Could not confirm per-user speed support in the installed sing-box kernel. Update the managed kernel from the admin UI and redeploy.".into(),
            ));
        }
        crate::apply_staged_config(
            ssh,
            "/etc/sing-box/config.json.new",
            config,
            sing_box_apply_script(),
        )
        .await
    }

    async fn open_firewall(
        &self,
        ssh: &dyn SshTransport,
        ctx: &RenderCtx<'_>,
        protocols: &[&dyn Protocol],
    ) -> Result<()> {
        let ports: Vec<(&str, u16)> = protocols
            .iter()
            .flat_map(|p| p.effective_listen_ports(ctx.secrets))
            .collect();
        if let Some(script) = firewall_open_script(&ports) {
            ssh.exec(&script).await?;
        }
        Ok(())
    }

    async fn restart(&self, ssh: &dyn SshTransport) -> Result<()> {
        ssh.exec("systemctl restart sing-box").await?;
        Ok(())
    }

    async fn deployed_server_secrets(
        &self,
        ssh: &dyn SshTransport,
        ctx: &RenderCtx<'_>,
    ) -> Result<Vec<(String, String)>> {
        let path = ctx.or_default("tuic.cert_path", "/etc/sing-box/cert.pem");
        let output = ssh.exec(&certificate_observation_command(path)).await?;
        let (fingerprint, public_key_pin) =
            parse_certificate_observation(&output).ok_or_else(|| {
                CoreError::Transport("invalid node TLS certificate SHA-256 observations".into())
            })?;
        Ok(vec![
            ("tls.cert_sha256".into(), fingerprint),
            ("observed.tls.cert_public_key_sha256".into(), public_key_pin),
        ])
    }

    async fn status(&self, ssh: &dyn SshTransport) -> Result<KernelStatus> {
        let active = ssh
            .exec("systemctl is-active sing-box 2>/dev/null || true")
            .await?
            .trim()
            .eq("active");
        let version = ssh
            .exec("/usr/bin/sing-box version 2>/dev/null | awk '/version/{print $3; exit}'")
            .await
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        Ok(KernelStatus {
            active,
            version,
            uptime_seconds: None,
        })
    }
}

pub(super) async fn stage_and_install_managed_artifacts(
    ssh: &dyn SshTransport,
    sing_box: &[u8],
    stats_helper: &[u8],
    sb_digest: &str,
    sh_digest: &str,
) -> Result<()> {
    let stage_output = ssh.exec(CREATE_REMOTE_ARTIFACT_STAGE).await?;
    let stage = remote_artifact_stage(&stage_output)?;
    let result = async {
        ssh.upload(&format!("{stage}/sing-box"), sing_box).await?;
        ssh.upload(&format!("{stage}/singbox-stats-helper"), stats_helper)
            .await?;
        ssh.exec(&install_managed_artifacts_script(
            stage, sb_digest, sh_digest,
        ))
        .await?;
        Ok(())
    }
    .await;
    if result.is_err() {
        let _ = ssh.exec(&cleanup_remote_artifacts_script(stage)).await;
    }
    result
}

pub(super) fn user_traffic_dns_config() -> serde_json::Value {
    json!({
        "servers": [{ "tag": "dns-cf", "type": "udp", "server": "1.1.1.1" }],
        "final": "dns-cf",
        "strategy": "prefer_ipv4"
    })
}

pub(super) fn user_traffic_route(
    proxy_tags: &[&str],
    endpoint_tags: &[&str],
    address: Option<IpAddr>,
) -> serde_json::Value {
    if proxy_tags.is_empty() && endpoint_tags.is_empty() {
        return json!({ "default_domain_resolver": "dns-cf" });
    }
    let user_tags: Vec<&str> = proxy_tags.iter().chain(endpoint_tags).copied().collect();
    let mut rules = Vec::new();
    if !proxy_tags.is_empty() {
        // Resolve before IP matching; direct uses these same resolved addresses.
        rules.push(json!({ "inbound": proxy_tags, "action": "resolve" }));
    }
    rules.push(json!({ "inbound": user_tags, "ip_is_private": true, "action": "reject" }));
    let mut denied: Vec<String> = crate::USER_TRAFFIC_DENIED_CIDRS
        .iter()
        .map(|cidr| (*cidr).to_owned())
        .collect();
    if let Some(address) = address {
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        denied.push(format!("{address}/{prefix}"));
    }
    rules.push(json!({ "inbound": user_tags, "ip_cidr": denied, "action": "reject" }));
    json!({ "rules": rules, "final": "direct", "default_domain_resolver": "dns-cf" })
}

fn certificate_observation_command(path: &str) -> String {
    use vpnctl_core::shell::single_quote;

    // Read the same leaf for both digests, even if the certificate file rotates.
    let script = r#"cert=$(openssl x509 -in "$1" -outform PEM)
printf '%s\n' "$cert" | openssl x509 -noout -fingerprint -sha256
printf '%s\n' "$cert" | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r"#;
    format!(
        "bash -o pipefail -ec {} vpnctl-observe-tls {}",
        single_quote(script),
        single_quote(path),
    )
}

fn parse_certificate_observation(output: &str) -> Option<(String, String)> {
    let mut lines = output.lines();
    let fingerprint = parse_cert_sha256(lines.next()?)?;
    let digest = lines.next()?.strip_suffix(" *stdin")?;
    if lines.next().is_some()
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some((fingerprint, digest.to_ascii_lowercase()))
}

fn parse_cert_sha256(output: &str) -> Option<String> {
    let line = output.strip_suffix('\n').unwrap_or(output);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let digest = line
        .strip_prefix("sha256 Fingerprint=")
        .or_else(|| line.strip_prefix("SHA256 Fingerprint="))?;
    if digest.len() != 95
        || !digest
            .split(':')
            .all(|octet| octet.len() == 2 && octet.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(digest.replace(':', "").to_ascii_lowercase())
}

pub(crate) fn is_artifact_up_to_date(
    node_check_output: &str,
    sb_digest: &str,
    sh_digest: &str,
) -> bool {
    let lines: Vec<&str> = node_check_output.trim().lines().map(str::trim).collect();
    if lines.len() >= 3 && lines[2] == "active" {
        let node_sb_sha = lines[0].split_whitespace().next().unwrap_or("");
        let node_sh_sha = lines[1].split_whitespace().next().unwrap_or("");
        return !sb_digest.is_empty()
            && !sh_digest.is_empty()
            && node_sb_sha == sb_digest
            && node_sh_sha == sh_digest;
    }
    false
}
