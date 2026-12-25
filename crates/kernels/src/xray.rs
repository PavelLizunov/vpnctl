use crate::firewall::firewall_open_script;
use async_trait::async_trait;
use serde_json::json;
use vpnctl_core::{
    CoreError, Kernel, KernelId, KernelStatus, KernelVersionPolicy, KernelVersionRequirement,
    Protocol, ProtocolId, RenderCtx, Result, SshTransport, User,
};

#[derive(Debug, Default)]
pub struct Xray;

impl Xray {
    pub fn new() -> Self {
        Self
    }
}

const XRAY_VERSION: &str = "v26.3.27";

const XRAY_SHA256_LINUX_64: &str =
    "23cd9af937744d97776ee35ecad4972cf4b2109d1e0fe6be9930467608f7c8ae";
const XRAY_SHA256_LINUX_ARM64: &str =
    "4d30283ae614e3057f730f67cd088a42be6fdf91f8639d82cb69e48cde80413c";

const XRAY_BIN: &str = "/usr/local/bin/xray";
const XRAY_CONFIG_DIR: &str = "/usr/local/etc/xray";
const XRAY_CONFIG_PATH: &str = "/usr/local/etc/xray/config.json";
const XRAY_RESTART_IF_ACTIVE: &str =
    "if systemctl is-active --quiet xray; then systemctl restart xray; fi";

const XRAY_CONFIG_STAGING_PATH: &str = "/usr/local/etc/xray/config.staging.json";

static XRAY_SETUP_SCRIPT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"
            set -eu
            export DEBIAN_FRONTEND=noninteractive
            NEED=0
            if ! command -v xray >/dev/null 2>&1; then
                NEED=1
            else
                CUR=$(xray version 2>/dev/null | head -1 | awk '{{print $2}}')
                [ "$CUR" = "{bare_version}" ] || NEED=1
            fi
            if [ "$NEED" = 1 ]; then
                apt-get update -qq
                apt-get install -y --no-install-recommends curl unzip ca-certificates
                ARCH=$(uname -m)
                case "$ARCH" in
                    x86_64)
                        XASSET="Xray-linux-64.zip"
                        XSHA256="{sha256_64}"
                        ;;
                    aarch64)
                        XASSET="Xray-linux-arm64-v8a.zip"
                        XSHA256="{sha256_arm64}"
                        ;;
                    *) echo "unsupported arch '$ARCH' for Xray-core" >&2; exit 1 ;;
                esac
                TMPDIR=$(mktemp -d)
                curl -fsSL -o "$TMPDIR/xray.zip" \
                    "https://github.com/XTLS/Xray-core/releases/download/{version}/${{XASSET}}"
                # Verify the archive digest BEFORE extracting/installing.
                # The pinned SHA-256 comes from the official .dgst sidecar
                # asset (see XRAY_SHA256_* constants). A mismatch aborts
                # the deploy — a compromised CDN or MITM can't substitute
                # a tampered binary.
                echo "$XSHA256  $TMPDIR/xray.zip" | sha256sum -c - >/dev/null
                unzip -o -q "$TMPDIR/xray.zip" -d "$TMPDIR"
                STAGED_BIN=$(mktemp {bin}.new.XXXXXX)
                trap 'rm -f "$STAGED_BIN"; rm -rf "$TMPDIR"' EXIT
                trap 'exit 1' HUP INT TERM
                install -o root -g root -m 0755 "$TMPDIR/xray" "$STAGED_BIN"
                mv -f "$STAGED_BIN" {bin}
                trap - EXIT HUP INT TERM
                rm -rf "$TMPDIR"
            fi

            id -u xray >/dev/null 2>&1 \
                || useradd --system --no-create-home --shell /usr/sbin/nologin xray
            install -d -m 0750 -o root -g xray {config_dir}

            cat > /etc/systemd/system/xray.service <<'UNIT'
[Unit]
Description=Xray-core (vpnctl-managed VLESS+Reality+xhttp)
Documentation=https://github.com/XTLS/Xray-core
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=xray
Group=xray
ExecStart={bin} run -c {config_path}
Restart=on-failure
RestartSec=5

NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectClock=true
ProtectControlGroups=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @obsolete @raw-io @reboot @swap @debug @cpu-emulation @mount
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
            systemctl daemon-reload
            systemctl enable xray >/dev/null 2>&1 || true
            if [ "$NEED" = 1 ]; then
                {restart_if_active}
            fi

            command -v xray
            test -x {bin}
        "#,
        version = XRAY_VERSION,
        bare_version = XRAY_VERSION.trim_start_matches('v'),
        sha256_64 = XRAY_SHA256_LINUX_64,
        sha256_arm64 = XRAY_SHA256_LINUX_ARM64,
        restart_if_active = XRAY_RESTART_IF_ACTIVE,
        bin = XRAY_BIN,
        config_dir = XRAY_CONFIG_DIR,
        config_path = XRAY_CONFIG_PATH,
    )
});

fn xray_apply_script() -> String {
    format!(
        r#"
            set -eu
            trap 'rm -f {staging_path}' EXIT
            trap 'exit 1' HUP INT TERM
            xray run -test -c {staging_path} 1>&2
            HAD_PREV=0
            if [ -f {config_path} ]; then
                cp -a {config_path} {config_path}.bak.new
                mv {config_path}.bak.new {config_path}.bak
                HAD_PREV=1
            fi
            mv {staging_path} {config_path}
            chown root:xray {config_path}
            chmod 0640 {config_path}
            # A failed reload/restart goes straight to the rollback below: under
            # set -eu it would otherwise exit first, and an old process that is
            # still active must not pass for the new config.
            restart_rc=0
            systemctl reload-or-restart xray || restart_rc=$?

            if [ "$restart_rc" -eq 0 ]; then
                for i in 1 2 3 4 5 6 7 8; do
                    state=$(systemctl is-active xray || true)
                    if [ "$state" = "active" ]; then
                        rm -f {config_path}.bak
                        exit 0
                    fi
                    sleep 1
                done
            fi

            echo "xray did not become active. Last 20 log lines:" >&2
            journalctl -u xray --no-pager -n 20 >&2 || true
            if [ "$HAD_PREV" = 1 ] && [ -f {config_path}.bak ]; then
                echo "rolling back to previous xray config" >&2
                mv {config_path}.bak {config_path} || true
                chown root:xray {config_path} || true
                chmod 0640 {config_path} || true
                systemctl reload-or-restart xray || true
            fi
            exit 1
        "#,
        staging_path = XRAY_CONFIG_STAGING_PATH,
        config_path = XRAY_CONFIG_PATH,
    )
}

#[async_trait]
impl Kernel for Xray {
    fn id(&self) -> KernelId {
        KernelId("xray".to_string())
    }

    fn service_units(&self) -> &'static [&'static str] {
        &["xray.service"]
    }

    fn supported_protocols(&self) -> Vec<ProtocolId> {
        vec![ProtocolId("vless+xhttp".to_string())]
    }

    fn version_requirement(&self) -> Option<KernelVersionRequirement> {
        Some(KernelVersionRequirement {
            policy: KernelVersionPolicy::Pin,
            value: XRAY_VERSION,
        })
    }

    async fn ensure_installed(&self, ssh: &dyn SshTransport) -> Result<()> {
        ssh.exec(XRAY_SETUP_SCRIPT.as_str()).await?;
        Ok(())
    }

    fn render_config(
        &self,
        ctx: &RenderCtx<'_>,
        users: &[User],
        protocols: &[&dyn Protocol],
    ) -> Result<Vec<u8>> {
        let proto = protocols
            .iter()
            .find(|p| p.id() == ProtocolId("vless+xhttp".to_string()))
            .ok_or_else(|| {
                CoreError::Render(
                    "xray kernel requires the vless+xhttp protocol in `protocols`".into(),
                )
            })?;
        let inbound = proto.server_inbound(ctx, users)?;
        let mut denied_ips: Vec<String> = crate::USER_TRAFFIC_DENIED_CIDRS
            .iter()
            .map(|cidr| (*cidr).to_owned())
            .collect();
        if let Ok(address) = ctx.server.address.parse::<std::net::IpAddr>() {
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            denied_ips.push(format!("{address}/{prefix}"));
        }

        // Resolve once, then re-enter routing with the actual IP to prevent DNS rebinding.
        let cfg = json!({
            "log": { "loglevel": "warning" },
            "dns": { "servers": ["localhost"] },
            "inbounds": [inbound],
            "outbounds": [
                {
                    "protocol": "loopback", "tag": "resolve",
                    "targetStrategy": "ForceIPv4v6",
                    "settings": { "inboundTag": "vpnctl-resolved" }
                },
                { "protocol": "freedom", "tag": "direct" },
                { "protocol": "blackhole", "tag": "block" }
            ],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [
                    {
                        "type": "field", "outboundTag": "block",
                        "ip": denied_ips
                    },
                    {
                        "type": "field", "inboundTag": ["vpnctl-resolved"],
                        "outboundTag": "direct"
                    }
                ]
            }
        });
        serde_json::to_vec_pretty(&cfg).map_err(CoreError::from)
    }

    async fn apply_config(&self, ssh: &dyn SshTransport, config: &[u8]) -> Result<()> {
        crate::apply_staged_config(ssh, XRAY_CONFIG_STAGING_PATH, config, &xray_apply_script())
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
        ssh.exec("systemctl restart xray").await?;
        Ok(())
    }

    async fn status(&self, ssh: &dyn SshTransport) -> Result<KernelStatus> {
        let active = ssh
            .exec("systemctl is-active xray 2>/dev/null || true")
            .await?
            .trim()
            .eq("active");
        let version = ssh
            .exec("xray version 2>/dev/null | awk 'NR==1 {print $2}'")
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn apply_script_restart_failure_reaches_rollback() {
        let s = xray_apply_script();
        let restart = s
            .find("systemctl reload-or-restart xray")
            .expect("restart step");
        let line = s[restart..].lines().next().unwrap_or_default();
        assert!(
            line.trim_end().ends_with("|| restart_rc=$?"),
            "under set -eu a failed restart must not skip the .bak rollback: {line}"
        );
    }

    #[test]
    fn setup_script_verifies_sha256_before_unzip() {
        let s = XRAY_SETUP_SCRIPT.as_str();
        assert!(
            s.contains(XRAY_SHA256_LINUX_64),
            "x86_64 SHA-256 must be pinned in the script: {s}"
        );
        assert!(
            s.contains(XRAY_SHA256_LINUX_ARM64),
            "arm64 SHA-256 must be pinned in the script: {s}"
        );
        assert!(
            s.contains("sha256sum -c -"),
            "must verify the archive digest via sha256sum -c: {s}"
        );
        let verify = s
            .find("sha256sum -c -")
            .expect("sha256sum verification missing");
        let unzip = s.find("unzip -o -q").expect("unzip step missing");
        assert!(
            verify < unzip,
            "SHA-256 verification must happen BEFORE unzip/install: {s}"
        );
        for digest in [XRAY_SHA256_LINUX_64, XRAY_SHA256_LINUX_ARM64] {
            assert_eq!(digest.len(), 64, "SHA-256 must be 64 hex chars");
            assert!(
                digest.chars().all(|c| c.is_ascii_hexdigit()),
                "SHA-256 must be all hex: {digest}"
            );
        }
    }
}
