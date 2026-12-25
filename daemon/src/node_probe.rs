use async_trait::async_trait;
use std::collections::BTreeSet;
use vpnctl_core::SshTransport;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probe {
    pub sing_box_active: Option<bool>,
    pub fail2ban_active: Option<bool>,
    pub disk_used_mib: Option<u64>,
    pub disk_total_mib: Option<u64>,
    pub mem_available_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub load_1min_x100: Option<u32>,
    pub listening: BTreeSet<(String, u16)>,
    pub sing_box_log_bytes: Option<u64>,

    pub probe_source_ip: Option<String>,

    pub fail2ban_banned_ips: Option<Vec<String>>,

    pub fail2ban_self_banned: Option<bool>,

    pub kernel_versions: std::collections::BTreeMap<String, String>,
    pub kernel_active: std::collections::BTreeMap<String, bool>,

    pub nic_iface: Option<String>,
    pub nic_rx_bytes: Option<u64>,
    pub nic_tx_bytes: Option<u64>,

    pub sing_box_nrestarts: Option<u64>,
}

impl Probe {
    pub fn disk_pct(&self) -> Option<u8> {
        let used = self.disk_used_mib?;
        let total = self.disk_total_mib?;
        if total == 0 {
            return None;
        }
        let pct = (used.saturating_mul(100) / total).min(100);
        u8::try_from(pct).ok()
    }

    pub fn mem_used_pct(&self) -> Option<u8> {
        let avail = self.mem_available_mib?;
        let total = self.mem_total_mib?;
        if total == 0 {
            return None;
        }
        let used_pct = 100u64.saturating_sub(avail.saturating_mul(100) / total);
        u8::try_from(used_pct.min(100)).ok()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ProbeError {
    #[error("ssh transport: {0}")]
    Transport(String),
    #[error("probe parse: no recognizable lines")]
    NothingParsed,
    #[error("probe script never reached PROBE_OK sentinel — body failed entirely")]
    ScriptDidNotComplete,
}

pub const PROBE_SCRIPT: &str = r#"
set -e
# systemd services we care about
for s in sing-box xray caddy fail2ban; do
    state=$(systemctl is-active "$s" 2>/dev/null || true)
    echo "SVC $s ${state:-unknown}"
done
# sing-box monotonic restart counter. `is-active` only sees the state AT
# each probe, so a sing-box that OOMs and is auto-restarted BETWEEN two
# ten-minute probes shows `active` at both samples and the down detector
# never fires. NRestarts (systemd ≥ v235) is monotonic since the last
# host reboot / `systemctl reset-failed`; the daemon diffs consecutive
# readings and alerts on an increase. Empty value (no systemd / no
# NRestarts support) is swallowed → parser leaves the field NULL.
echo "NRESTARTS $(systemctl show -p NRestarts --value sing-box 2>/dev/null || true)"
# root filesystem usage in MiB (avoid -h since human suffix varies)
df -BM / 2>/dev/null | awk 'NR==2 {gsub(/M/,"",$3); gsub(/M/,"",$2); print "DISK /  " $3 "  " $2}' || true
# meminfo — MemTotal + MemAvailable in MiB (1 MiB = 1024 kB)
awk '/^MemTotal:/ {t=int($2/1024)} /^MemAvailable:/ {a=int($2/1024)} END {print "MEM  " a " " t}' /proc/meminfo 2>/dev/null || true
# loadavg
awk '{print "LOAD " $1}' /proc/loadavg 2>/dev/null || true
# listening sockets — ss is in iproute2, ships with every modern Debian
ss -tunl 2>/dev/null | awk 'NR>1 {
    proto=$1; sub(/.*:/, "", $5); print "PORT " proto " " $5
}' | sort -u || true
# sing-box log file size (bytes); 0 if missing
sb_log=/var/log/sing-box.log
if [ -f "$sb_log" ]; then
    echo "LOG_SB $(stat -c %s "$sb_log" 2>/dev/null || echo 0)"
fi
# Phase G chunk 2 — banned-self detector inputs.
# SSH_CLIENT format: "<client_ip> <client_port> <server_port>". sshd
# sets this from the kernel-known source IP of the connection, which
# clients cannot forge. Extract first space-separated field.
if [ -n "${SSH_CLIENT:-}" ]; then
    echo "SSH_CLIENT_IP ${SSH_CLIENT%% *}"
fi
# fail2ban banned IPs. Output of `fail2ban-client status sshd`:
#     ...
#     `- Banned IP list:	1.2.3.4 5.6.7.8
# Emit ONE BAN line per IP so the parser doesn't need to split.
# LC_ALL=C pins English output across non-C-locale hosts. Silent on
# missing fail2ban-client / sshd jail (exit non-zero swallowed).
if command -v fail2ban-client >/dev/null 2>&1; then
    LC_ALL=C fail2ban-client status sshd 2>/dev/null | awk -F: '
        /Banned IP list/ {
            sub(/^[[:space:]]+/, "", $2)
            n = split($2, ips, /[[:space:]]+/)
            for (i = 1; i <= n; i++) if (ips[i] != "") print "BAN " ips[i]
        }'
fi
# Kernel software versions. Busybox-safe, no outbound HTTP — the
# version strings come from the binaries already installed on the node.
# One "VER <name> <version>" line per kernel the probe could read. Used
# by the admin UI's drift-detail card to compare on-node vs fleet-target.
sb_ver=$(sing-box version 2>/dev/null | awk '/version/{print $NF; exit}')
[ -n "$sb_ver" ] && echo "VER sing-box $sb_ver"
command -v xray >/dev/null 2>&1 && xr_ver=$(xray version 2>/dev/null | awk 'NR==1{print $2; exit}') && [ -n "$xr_ver" ] && echo "VER xray $xr_ver"
command -v caddy >/dev/null 2>&1 && echo "VER caddy $(caddy version 2>/dev/null | awk '{print $1; exit}')"
# Public-interface byte counters — server-wide traffic ground truth.
# Catches ALL protocols (incl. non-sing-box: naive/Caddy)
# so the total reconciles with the hoster's billing. Pick the
# default-route interface (the one carrying internet egress/ingress);
# emit its RAW cumulative rx/tx — the daemon diffs readings over time.
nic=$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')
if [ -n "$nic" ] && [ -d "/sys/class/net/$nic/statistics" ]; then
    rx=$(cat "/sys/class/net/$nic/statistics/rx_bytes" 2>/dev/null || echo "")
    tx=$(cat "/sys/class/net/$nic/statistics/tx_bytes" 2>/dev/null || echo "")
    [ -n "$rx" ] && [ -n "$tx" ] && echo "NIC $nic $rx $tx"
fi
# Completion sentinel. Every `|| true` above can silently swallow
# errors; without this line a totally-broken probe (no /proc, missing
# `ss`, busybox stripped) returns empty stdout and the parser can't
# tell "node OK, just quiet" from "node fundamentally broken".
# Parser requires this line; absence ⇒ `ScriptDidNotComplete`.
echo "PROBE_OK"
"#;

#[allow(clippy::double_must_use)]
#[async_trait]
pub trait ProbeClient: Send + Sync {
    async fn snapshot(&self) -> Result<Probe, ProbeError>;
}

#[derive(Debug)]
pub struct SshProbeClient<'a> {
    ssh: &'a dyn SshTransport,
}

impl<'a> SshProbeClient<'a> {
    pub fn new(ssh: &'a dyn SshTransport) -> Self {
        Self { ssh }
    }
}

#[async_trait]
impl ProbeClient for SshProbeClient<'_> {
    async fn snapshot(&self) -> Result<Probe, ProbeError> {
        let raw = self
            .ssh
            .exec(PROBE_SCRIPT)
            .await
            .map_err(|e| ProbeError::Transport(e.to_string()))?;
        parse_probe_output(&raw)
    }
}

pub fn parse_probe_output(raw: &str) -> Result<Probe, ProbeError> {
    let mut probe = Probe::default();
    let mut any_parsed = false;
    let mut saw_sentinel = false;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "PROBE_OK" {
            saw_sentinel = true;
            continue;
        }
        let mut parts = line.split_whitespace();
        let tag = match parts.next() {
            Some(t) => t,
            None => continue,
        };
        match tag {
            "SVC" => {
                let name = parts.next();
                let state = parts.next();
                let active = match state {
                    Some("active") => Some(true),
                    Some(_) => Some(false),
                    None => continue,
                };
                match name {
                    Some("sing-box") => {
                        probe.sing_box_active = active;
                        if let Some(act) = active {
                            probe.kernel_active.insert("sing-box".to_string(), act);
                        }
                        any_parsed = true;
                    }
                    Some("fail2ban") => {
                        probe.fail2ban_active = active;
                        any_parsed = true;
                    }
                    Some(other) => {
                        if let Some(act) = active {
                            probe.kernel_active.insert(other.to_string(), act);
                        }
                        any_parsed = true;
                    }
                    None => continue,
                }
            }
            "DISK" => {
                let _mount = parts.next();
                if let (Some(u), Some(t)) = (parts.next(), parts.next())
                    && let (Ok(uu), Ok(tt)) = (u.parse::<u64>(), t.parse::<u64>())
                {
                    probe.disk_used_mib = Some(uu);
                    probe.disk_total_mib = Some(tt);
                    any_parsed = true;
                }
            }
            "MEM" => {
                if let (Some(a), Some(t)) = (parts.next(), parts.next())
                    && let (Ok(aa), Ok(tt)) = (a.parse::<u64>(), t.parse::<u64>())
                {
                    probe.mem_available_mib = Some(aa);
                    probe.mem_total_mib = Some(tt);
                    any_parsed = true;
                }
            }
            "LOAD" => {
                if let Some(l) = parts.next()
                    && let Ok(f) = l.parse::<f64>()
                {
                    let scaled = (f * 100.0).round();
                    if (0.0..=u32::MAX as f64).contains(&scaled) {
                        probe.load_1min_x100 = Some(scaled as u32);
                        any_parsed = true;
                    }
                }
            }
            "PORT" => {
                if let (Some(p), Some(n)) = (parts.next(), parts.next())
                    && let Ok(port) = n.parse::<u16>()
                {
                    let proto = p.to_ascii_lowercase();
                    if proto == "tcp" || proto == "udp" {
                        probe.listening.insert((proto, port));
                        any_parsed = true;
                    }
                }
            }
            "LOG_SB" => {
                if let Some(b) = parts.next()
                    && let Ok(bytes) = b.parse::<u64>()
                {
                    probe.sing_box_log_bytes = Some(bytes);
                    any_parsed = true;
                }
            }
            "SSH_CLIENT_IP" => {
                if let Some(ip) = parts.next()
                    && !ip.is_empty()
                    && !ip.contains('/')
                    && parts.next().is_none()
                {
                    probe.probe_source_ip = Some(ip.to_string());
                    any_parsed = true;
                }
            }
            "BAN" => {
                if let Some(ip) = parts.next()
                    && !ip.is_empty()
                {
                    probe
                        .fail2ban_banned_ips
                        .get_or_insert_with(Vec::new)
                        .push(ip.to_string());
                    any_parsed = true;
                }
            }
            "VER" => {
                if let (Some(name), Some(ver)) = (parts.next(), parts.next())
                    && parts.next().is_none()
                    && !name.is_empty()
                    && !ver.is_empty()
                    && ver.len() <= 32
                {
                    probe
                        .kernel_versions
                        .insert(name.to_string(), ver.to_string());
                    any_parsed = true;
                }
            }
            "NIC" => {
                if let (Some(ifc), Some(rx), Some(tx)) = (parts.next(), parts.next(), parts.next())
                    && parts.next().is_none()
                    && !ifc.is_empty()
                    && let (Ok(r), Ok(t)) = (rx.parse::<u64>(), tx.parse::<u64>())
                {
                    probe.nic_iface = Some(ifc.to_string());
                    probe.nic_rx_bytes = Some(r);
                    probe.nic_tx_bytes = Some(t);
                    any_parsed = true;
                }
            }
            "NRESTARTS" => {
                if let Some(n) = parts.next()
                    && let Ok(count) = n.parse::<u64>()
                {
                    probe.sing_box_nrestarts = Some(count);
                    any_parsed = true;
                }
            }
            _ => continue,
        }
    }
    if !saw_sentinel {
        return Err(ProbeError::ScriptDidNotComplete);
    }
    if let (Some(my_ip), Some(bans)) = (
        probe.probe_source_ip.as_ref(),
        probe.fail2ban_banned_ips.as_ref(),
    ) {
        probe.fail2ban_self_banned = Some(bans.iter().any(|b| b == my_ip));
    }
    if any_parsed {
        Ok(probe)
    } else {
        Err(ProbeError::NothingParsed)
    }
}
