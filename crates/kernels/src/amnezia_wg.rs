use async_trait::async_trait;
use serde::Deserialize;
use vpnctl_core::{
    CoreError, Kernel, KernelId, KernelStatus, KernelVersionPolicy, KernelVersionRequirement,
    Protocol, ProtocolId, RenderCtx, Result, SshTransport, User,
};

#[derive(Debug, Default)]
pub struct AmneziaWg;

impl AmneziaWg {
    pub fn new() -> Self {
        Self
    }
}

const AMNEZIAWG_MIN_VERSION: &str = "1.0.20210913";

static AMNEZIAWG_SETUP_SCRIPT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"
            set -eu
            export DEBIAN_FRONTEND=noninteractive
            NEED=0
            if ! command -v awg-quick >/dev/null 2>&1; then
                NEED=1
            else
                CUR=$(dpkg-query -W -f='${{Version}}' amneziawg-tools 2>/dev/null || true)
                # Upgrade when the installed version is BELOW the floor.
                dpkg --compare-versions "$CUR" ge "{min}" || NEED=1
            fi
            if [ "$NEED" = 1 ]; then
                apt-get update -qq
                # Lesson #2: linux-headers-amd64 is the meta — it
                # tracks the LATEST shipped kernel, not the running one.
                # Lesson #3: dirmngr is the missing piece for gpg
                # --recv-keys to work.
                apt-get install -y --no-install-recommends \
                    curl gpg dirmngr ca-certificates iptables \
                    linux-headers-amd64
                install -d -m 0755 /usr/share/keyrings
                # Lesson #1: manual keyring (apt-key is deprecated and
                # add-apt-repository is broken on Debian 12).
                gpg --keyserver hkp://keyserver.ubuntu.com:80 \
                    --recv-keys 75C9DD72C799870E310542E24166F2C257290828
                gpg --export 75C9DD72C799870E310542E24166F2C257290828 \
                    > /usr/share/keyrings/amnezia.gpg
                echo "deb [signed-by=/usr/share/keyrings/amnezia.gpg] https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu focal main" \
                    > /etc/apt/sources.list.d/amnezia.list
                apt-get update -qq
                apt-get install -y amneziawg amneziawg-tools
            fi
            install -d -m 0700 /etc/amnezia/amneziawg
            systemctl daemon-reload >/dev/null
            command -v awg-quick
            command -v awg
            test -d /etc/amnezia/amneziawg
            # Lesson #2: detect kernel mismatch BEFORE someone tries
            # `awg-quick up` and gets a cryptic modprobe failure. The
            # message tells the operator exactly what to do.
            running_kernel=$(uname -r)
            if [ ! -d "/lib/modules/${{running_kernel}}/updates/dkms" ] \
                && ! lsmod | grep -q amneziawg; then
                echo "WARNING: amneziawg DKMS module built for newer kernel" >&2
                echo "than running ${{running_kernel}}. Reboot required." >&2
                echo "After reboot: \`modprobe amneziawg && lsmod | grep amneziawg\`" >&2
                exit 2
            fi
        "#,
        min = AMNEZIAWG_MIN_VERSION,
    )
});

#[derive(Debug, Deserialize)]
struct WireGuardEnvelope {
    listen_port: u16,
    private_key: String,
    address_cidr: String,
    peers: Vec<EnvelopePeer>,
}

#[derive(Debug, Deserialize)]
struct EnvelopePeer {
    name: String,
    public_key: String,
    allowed_ips: String,
}

const EGRESS_IFACE_PLACEHOLDER: &str = "__EGRESS_IFACE__";

fn ipv4_network_cidr(address_cidr: &str) -> Result<String> {
    let (ip_str, prefix_str) = address_cidr.split_once('/').ok_or_else(|| {
        CoreError::Render(format!(
            "amneziawg address_cidr missing prefix: {address_cidr}"
        ))
    })?;
    let ip: std::net::Ipv4Addr = ip_str.parse().map_err(|e| {
        CoreError::Render(format!(
            "amneziawg address_cidr invalid IPv4 '{ip_str}': {e}"
        ))
    })?;
    let prefix: u32 = prefix_str.parse().map_err(|e| {
        CoreError::Render(format!(
            "amneziawg address_cidr invalid prefix '{prefix_str}': {e}"
        ))
    })?;
    if prefix > 32 {
        return Err(CoreError::Render(format!(
            "amneziawg address_cidr prefix out of range: {prefix}"
        )));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = std::net::Ipv4Addr::from(u32::from(ip) & mask);
    Ok(format!("{network}/{prefix}"))
}

fn awg_firewall_hooks(subnet: &str) -> String {
    let input_deny = "firewall_rule iptables -I INPUT -i %i -j DROP; \
         if command -v ip6tables >/dev/null 2>&1; then \
         firewall_rule ip6tables -I INPUT -i %i -j DROP; fi";
    let deny = format!(
        "for cidr in {}; do \
         case \"$cidr\" in \
         *:*) command -v ip6tables >/dev/null 2>&1 || continue; firewall=ip6tables ;; \
         *) firewall=iptables ;; esac; \
         firewall_rule \"$firewall\" -I FORWARD -i %i -d \"$cidr\" -j DROP; done",
        crate::USER_TRAFFIC_DENIED_CIDRS.join(" "),
    );
    let nat = format!(
        "firewall_rule iptables -A POSTROUTING -t nat -s {subnet} -o {EGRESS_IFACE_PLACEHOLDER} -j MASQUERADE"
    );
    let forward = "firewall_rule iptables -A FORWARD -i %i -j ACCEPT";
    // Block all node-local services on tunnel ingress (including the node's
    // public IP; outer UDP handshakes arrive on the physical interface, not %i),
    // insert FORWARD denies ahead of ACCEPT, and scope NAT to the AWG subnet.
    format!(
        "PostUp = set -e; firewall_rule() {{ firewall_cmd=$1; action=$2; shift 2; \
         \"$firewall_cmd\" -w -C \"$@\" 2>/dev/null || \"$firewall_cmd\" -w \"$action\" \"$@\"; }}; \
         {input_deny}; {deny}; {nat}; {forward}\n\
         PostDown = failed=0; firewall_rule() {{ firewall_cmd=$1; shift 2; \
         if \"$firewall_cmd\" -w -C \"$@\" 2>/dev/null; then \
         \"$firewall_cmd\" -w -D \"$@\" || failed=1; fi; }}; \
         {forward}; {nat}; {deny}; {input_deny}; test \"$failed\" = 0\n"
    )
}

fn awg_apply_script() -> String {
    format!(
        r#"
            set -eu
            umask 077
            _awgval=
            HAD_PREV=0
            HOOKS_CHANGED=0
            ROLLBACK_ON_EXIT=0
            rollback_awg() {{
                awg_unit=awg-quick@awg0
                if [ "$HAD_PREV" = 1 ] && [ -f /etc/amnezia/amneziawg/awg0.conf.bak ]; then
                    echo "rolling back to previous awg0 config" >&2
                    if [ "$HOOKS_CHANGED" = 1 ]; then systemctl stop awg-quick@awg0 || true; fi
                    mv /etc/amnezia/amneziawg/awg0.conf.bak /etc/amnezia/amneziawg/awg0.conf || true
                    chown root:root /etc/amnezia/amneziawg/awg0.conf || true
                    chmod 0600 /etc/amnezia/amneziawg/awg0.conf || true
                    systemctl reload-or-restart "$awg_unit" || true
                else
                    echo "no previous config — removing failed deploy" >&2
                    systemctl stop awg-quick@awg0 || true
                    systemctl disable awg-quick@awg0 || true
                    rm -f /etc/amnezia/amneziawg/awg0.conf
                fi
            }}
            cleanup() {{
                if [ "$ROLLBACK_ON_EXIT" = 1 ]; then
                    ROLLBACK_ON_EXIT=0
                    set +e
                    rollback_awg
                fi
                rm -f /etc/amnezia/amneziawg/awg0.conf.new
                if [ -n "$_awgval" ]; then rm -rf "$_awgval"; fi
            }}
            trap cleanup EXIT
            trap 'exit 1' HUP INT TERM

            # ── Detect the default egress interface (safe fixed
            #    pipeline — no untrusted shell text). Falls back to
            #    eth0 when no default route exists yet (fresh LXC).
            EGRESS=$(ip -o -4 route show to default 2>/dev/null | awk '{{print $5; exit}}')
            EGRESS=${{EGRESS:-eth0}}

            # ── Validate the detected name before interpolating into
            #    sed/iptables. Conservative Linux iface charset only.
            case "$EGRESS" in
                *[!a-zA-Z0-9._-]*)
                    echo "egress interface name failed validation: $EGRESS" >&2
                    exit 1
                    ;;
            esac

            # ── Replace the render-time placeholder with the real
            #    interface so PostUp/PostDown NAT rules target the
            #    correct egress.
            sed -i "s/{placeholder}/$EGRESS/g" /etc/amnezia/amneziawg/awg0.conf.new

            # ── Persist + activate IPv4 forwarding (idempotent).
            sysctl -w net.ipv4.ip_forward=1 >/dev/null
            install -d -m 0755 /etc/sysctl.d
            echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-vpnctl-forward.conf

            # ── Validate via awg-quick strip (must see a path ending
            #    in <iface>.conf, not .conf.new).
            _awgval=$(mktemp -d)
            cp /etc/amnezia/amneziawg/awg0.conf.new "$_awgval/awg0.conf"
            awg-quick strip "$_awgval/awg0.conf" > /dev/null
            rm -rf "$_awgval"

            # ── Snapshot the live config for rollback (only if it
            #    exists — first deploy has none; -a preserves perms).
            if [ -f /etc/amnezia/amneziawg/awg0.conf ]; then
                cp -a /etc/amnezia/amneziawg/awg0.conf /etc/amnezia/amneziawg/awg0.conf.bak.new
                mv /etc/amnezia/amneziawg/awg0.conf.bak.new /etc/amnezia/amneziawg/awg0.conf.bak
                HAD_PREV=1
                firewall_hooks() {{ sed -n '/^PostUp[[:space:]]*=/p; /^PostDown[[:space:]]*=/p' "$1"; }}
                if [ "$(firewall_hooks /etc/amnezia/amneziawg/awg0.conf)" != \
                     "$(firewall_hooks /etc/amnezia/amneziawg/awg0.conf.new)" ]; then
                    HOOKS_CHANGED=1
                fi
            fi

            chown root:root /etc/amnezia/amneziawg/awg0.conf.new
            chmod 0600 /etc/amnezia/amneziawg/awg0.conf.new
            # Arm rollback before the first live mutation so any failure or signal
            # restores the previous active tunnel.
            ROLLBACK_ON_EXIT=1
            # A reload only syncs peers. Stop with the old config so awg-quick
            # runs its old PostDown before the new config's PostUp takes effect.
            if [ "$HOOKS_CHANGED" = 1 ] && systemctl is-active --quiet awg-quick@awg0; then
                systemctl stop awg-quick@awg0
            fi
            mv /etc/amnezia/amneziawg/awg0.conf.new /etc/amnezia/amneziawg/awg0.conf

            systemctl enable awg-quick@awg0 >/dev/null 2>&1 || true
            # A failed reload/restart goes straight to the rollback below: under
            # set -eu it would otherwise exit first, and an old interface that is
            # still active must not pass for the new config.
            restart_rc=0
            systemctl reload-or-restart awg-quick@awg0 || restart_rc=$?

            # Wait up to 8 seconds for the service to settle. systemd's
            # auto-restart back-off kicks in every 10s, so 8s is past
            # the first attempt — not "active" by then = crash loop.
            if [ "$restart_rc" -eq 0 ]; then
                for i in 1 2 3 4 5 6 7 8; do
                    state=$(systemctl is-active awg-quick@awg0 || true)
                    if [ "$state" = "active" ]; then
                        ROLLBACK_ON_EXIT=0
                        rm -f /etc/amnezia/amneziawg/awg0.conf.bak
                        exit 0
                    fi
                    sleep 1
                done
            fi

            # Failed to come up. Dump diagnostics, then EXIT trap rolls back.
            echo "awg-quick@awg0 did not become active. Last 20 log lines:" >&2
            journalctl -u awg-quick@awg0 --no-pager -n 20 >&2 || true
            exit 1
        "#,
        placeholder = EGRESS_IFACE_PLACEHOLDER,
    )
}

#[async_trait]
impl Kernel for AmneziaWg {
    fn id(&self) -> KernelId {
        KernelId("amneziawg".to_string())
    }

    fn service_units(&self) -> &'static [&'static str] {
        &["awg-quick@awg0.service"]
    }

    fn supported_protocols(&self) -> Vec<ProtocolId> {
        vec![ProtocolId("wireguard".to_string())]
    }

    fn version_requirement(&self) -> Option<KernelVersionRequirement> {
        Some(KernelVersionRequirement {
            policy: KernelVersionPolicy::Floor,
            value: AMNEZIAWG_MIN_VERSION,
        })
    }

    async fn ensure_installed(&self, ssh: &dyn SshTransport) -> Result<()> {
        ssh.exec(AMNEZIAWG_SETUP_SCRIPT.as_str()).await?;
        Ok(())
    }

    fn render_config(
        &self,
        ctx: &RenderCtx<'_>,
        users: &[User],
        protocols: &[&dyn Protocol],
    ) -> Result<Vec<u8>> {
        let wg_proto = protocols
            .iter()
            .find(|p| p.id() == ProtocolId("wireguard".to_string()))
            .ok_or_else(|| {
                CoreError::Render(
                    "amneziawg kernel requires the wireguard protocol in `protocols`".into(),
                )
            })?;

        let envelope_json = wg_proto.server_inbound(ctx, users)?;
        let env: WireGuardEnvelope = serde_json::from_value(envelope_json)
            .map_err(|e| CoreError::Render(format!("wireguard envelope parse: {e}")))?;

        let mut out = String::with_capacity(1024);
        out.push_str("# Rendered by vpnctl. Do not hand-edit \u{2014} your changes will be\n");
        out.push_str("# overwritten on next `vpnctl deploy`.\n");
        out.push_str("[Interface]\n");
        out.push_str(&format!("PrivateKey = {}\n", env.private_key));
        out.push_str(&format!("ListenPort = {}\n", env.listen_port));
        out.push_str(&format!("Address = {}\n", env.address_cidr));

        for (ini_key, value) in vpnctl_core::amneziawg::effective_params(ctx.secrets) {
            out.push_str(&format!("{ini_key} = {value}\n"));
        }

        let subnet = ipv4_network_cidr(&env.address_cidr)?;
        out.push_str(&awg_firewall_hooks(&subnet));

        for peer in &env.peers {
            out.push('\n');
            out.push_str("[Peer]\n");
            out.push_str(&format!("# user: {}\n", peer.name));
            out.push_str(&format!("PublicKey = {}\n", peer.public_key));
            out.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips));
        }

        Ok(out.into_bytes())
    }

    async fn apply_config(&self, ssh: &dyn SshTransport, config: &[u8]) -> Result<()> {
        crate::apply_staged_config(
            ssh,
            "/etc/amnezia/amneziawg/awg0.conf.new",
            config,
            &awg_apply_script(),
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
        if let Some(script) = crate::firewall::firewall_open_script(&ports) {
            ssh.exec(&script).await?;
        }
        Ok(())
    }

    async fn restart(&self, ssh: &dyn SshTransport) -> Result<()> {
        ssh.exec("systemctl restart awg-quick@awg0").await?;
        Ok(())
    }

    async fn status(&self, ssh: &dyn SshTransport) -> Result<KernelStatus> {
        let active = ssh
            .exec("systemctl is-active awg-quick@awg0 2>/dev/null || true")
            .await?
            .trim()
            .eq("active");
        let version = ssh
            .exec("dpkg-query -W -f='${Version}' amneziawg-tools 2>/dev/null")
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
#[path = "amnezia_wg_tests.rs"]
mod tests;
