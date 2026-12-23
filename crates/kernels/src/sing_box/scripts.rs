use vpnctl_core::shell::single_quote;
use vpnctl_core::{CoreError, Result};

pub const SING_BOX_MIN_VERSION: &str = "1.14.0";
pub const SING_BOX_VPNCTL_VERSION: &str = "1.14.10-vpnctl.2";
pub const SING_BOX_AMD64_SHA256: &str =
    "c4af41501f155d889cc4cd229bdad2d452a8fce504254448c495f0e553534e12";
pub const SING_BOX_ARM64_SHA256: &str =
    "f5d65dbbfa96b2e92bfb692894bbdd0af9ff4dae20fc80a069e56bbf3a6b60c7";
pub const SING_BOX_ARMV7_SHA256: &str =
    "369875974420238fe3b0934b01dd6ecec1e6377798423cc870b854783608fa9c";

pub(super) const DEFAULT_SING_BOX_ARTIFACT: &str = "/opt/vpnctl/node-artifacts/sing-box";
pub(super) const DEFAULT_STATS_HELPER_ARTIFACT: &str =
    "/opt/vpnctl/node-artifacts/singbox-stats-helper";
pub(super) const CREATE_REMOTE_ARTIFACT_STAGE: &str =
    "umask 077\nmktemp -d /var/tmp/vpnctl-singbox-stage.XXXXXX";

// Both SSH scripts run in independent shells. Never infer the platform
// from missing APT tools on a damaged Debian node.
const NODE_PLATFORM_DETECTION_SCRIPT: &str = r#"PLATFORM=debian
if [ -r /etc/os-release ]; then
    OS_ID=$(awk -F= '$1 == "ID" { gsub(/"/, "", $2); print $2; exit }' /etc/os-release)
    OS_VERSION_ID=$(awk -F= '$1 == "VERSION_ID" { gsub(/"/, "", $2); print $2; exit }' /etc/os-release)
    if [ "$OS_ID" = centos ] && [ "$OS_VERSION_ID" = 9 ]; then
        PLATFORM=centos9
    fi
fi
"#;

const CENTOS9_PREFLIGHT_SCRIPT: &str = r#"        # This is not a package installer. The operator supplies a systemd
        # unit and an unpackaged build, managed from here by artifact digest.
        systemctl cat sing-box >/dev/null
        getent passwd sing-box >/dev/null
        getent group sing-box >/dev/null
        rpm -q openssl logrotate fail2ban-server fail2ban-systemd python3-systemd >/dev/null || {
            echo "prepare the CentOS sing-box dependencies before deployment" >&2
            exit 1
        }
        if [ -L /var/lib/sing-box ] || [ ! -d /var/lib/sing-box ] ||
           [ -L /usr/bin/sing-box ] || [ ! -f /usr/bin/sing-box ] ||
           [ ! -x /usr/bin/sing-box ] || [ "$(stat -c '%u:%a' /usr/bin/sing-box)" != 0:755 ]; then
            echo "expected a prepared work directory and root-owned 0755 sing-box" >&2
            exit 1
        fi
        # A failed query alone does not demonstrate that RPM has no claim on the file.
        if owner=$(LC_ALL=C rpm -qf /usr/bin/sing-box 2>&1) ||
           [ "$owner" != "file /usr/bin/sing-box is not owned by any package" ]; then
            echo "cannot confirm that sing-box is outside RPM ownership" >&2
            exit 1
        fi
        version=$(/usr/bin/sing-box version)
        current=$(printf '%s\n' "$version" | awk '/^sing-box version /{print $3; exit}')
        if ! printf '%s\n' "$current" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-vpnctl\.[0-9]+)?$' ||
           ! printf '%s\n%s\n' "$floor" "$current" | LC_ALL=C sort -VC ||
           ! printf '%s\n' "$version" | grep -Eq '(^|[ ,])with_v2ray_api([ ,]|$)'; then
            echo "expected sing-box >= $floor with V2Ray API support" >&2
            exit 1
        fi
"#;

pub(super) fn remote_artifact_stage(output: &str) -> Result<&str> {
    let path = output.trim();
    if path
        .strip_prefix("/var/tmp/vpnctl-singbox-stage.")
        .is_some_and(|suffix| {
            suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    {
        return Ok(path);
    }
    Err(CoreError::Transport(
        "could not identify the remote sing-box artifact staging directory".into(),
    ))
}

pub(super) fn cleanup_remote_artifacts_script(directory: &str) -> String {
    format!("rm -rf -- {}", single_quote(directory))
}

pub(super) fn install_managed_artifacts_script(
    directory: &str,
    sb_digest: &str,
    sh_digest: &str,
) -> String {
    format!(
        "set -eu\nUPLOAD_STAGE={}\nSB_DIGEST={}\nSH_DIGEST={}\n{NODE_PLATFORM_DETECTION_SCRIPT}{INSTALL_MANAGED_ARTIFACTS_SCRIPT_BODY}",
        single_quote(directory),
        single_quote(sb_digest),
        single_quote(sh_digest),
    )
}

pub(super) const INSTALL_MANAGED_ARTIFACTS_SCRIPT_BODY: &str = r#"STAGE_DIR=/usr/local/libexec/vpnctl
EXEC_STAGE=
LIVE_HELPER="$STAGE_DIR/singbox-stats-helper"
PREV_SB=/usr/bin/sing-box.vpnctl-prev
PREV_HELPER="$STAGE_DIR/singbox-stats-helper.prev"

# Hardened nodes may mount temporary storage noexec. Copy to an executable filesystem
# before invoking either artifact, and clean every staging path on early exit.
cleanup_stages() {
    if [ -n "$EXEC_STAGE" ]; then
        rm -rf -- "$EXEC_STAGE" "$UPLOAD_STAGE"
    else
        rm -rf -- "$UPLOAD_STAGE"
    fi
}
cleanup_on_signal() {
    trap - EXIT HUP INT TERM
    cleanup_stages
    exit 1
}
trap cleanup_stages EXIT
trap cleanup_on_signal HUP INT TERM
exec 9>/run/lock/vpnctl-singbox-install.lock
flock -w 300 9
test ! -L "$STAGE_DIR"
install -d -o root -g root -m 0755 "$STAGE_DIR"
EXEC_STAGE=$(mktemp -d "$STAGE_DIR/.artifact-stage.XXXXXX")
MANAGED_SB="$EXEC_STAGE/sing-box"
STATS_HELPER="$EXEC_STAGE/singbox-stats-helper"
install -m 0600 "$UPLOAD_STAGE/sing-box" "$MANAGED_SB"
install -m 0600 "$UPLOAD_STAGE/singbox-stats-helper" "$STATS_HELPER"
if ! printf '%s  %s\n' "$SB_DIGEST" "$MANAGED_SB" "$SH_DIGEST" "$STATS_HELPER" | sha256sum -c --status -; then
    echo "sing-box artifact SHA-256 verification failed" >&2
    exit 1
fi
chmod 0755 "$MANAGED_SB"

"$MANAGED_SB" version | grep -q 'with_v2ray_api'
"$MANAGED_SB" check -D /var/lib/sing-box -C /etc/sing-box
if [ ! -e /usr/bin/sing-box.vpnctl-stock ]; then
    cp -a /usr/bin/sing-box /usr/bin/sing-box.vpnctl-stock.new
    mv -f /usr/bin/sing-box.vpnctl-stock.new /usr/bin/sing-box.vpnctl-stock
fi
cp -a /usr/bin/sing-box "$PREV_SB.new"
mv -f "$PREV_SB.new" "$PREV_SB"
had_helper=0
if [ -e "$LIVE_HELPER" ]; then
    cp -a "$LIVE_HELPER" "$PREV_HELPER.new"
    mv -f "$PREV_HELPER.new" "$PREV_HELPER"
    had_helper=1
else
    rm -f "$PREV_HELPER" "$PREV_HELPER.new"
fi
restart_vlessws=0
if systemctl is-active --quiet caddy-vlessws 2>/dev/null; then
    restart_vlessws=1
fi
success=0
rollback() {
    status=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$success" -eq 0 ]; then
        restored=1
        install -m 0755 "$PREV_SB" /usr/bin/sing-box.rollback-new && \
            mv -f /usr/bin/sing-box.rollback-new /usr/bin/sing-box || restored=0
        if [ "$had_helper" -eq 1 ]; then
            install -m 0755 "$PREV_HELPER" "$LIVE_HELPER.rollback-new" && \
                mv -f "$LIVE_HELPER.rollback-new" "$LIVE_HELPER" || restored=0
        else
            rm -f "$LIVE_HELPER" || restored=0
        fi
        rm -f /usr/bin/sing-box.rollback-new "$LIVE_HELPER.rollback-new"
        if [ "$restored" -eq 1 ]; then
            systemctl restart sing-box >/dev/null 2>&1 || true
            if [ "$restart_vlessws" -eq 1 ]; then
                systemctl restart caddy-vlessws >/dev/null 2>&1 || true
            fi
        fi
    fi
    cleanup_stages
    if [ "$success" -eq 0 ] && [ "$status" -eq 0 ]; then
        status=1
    fi
    exit "$status"
}
trap rollback EXIT HUP INT TERM

install -m 0755 "$STATS_HELPER" "$LIVE_HELPER.new"
mv -f "$LIVE_HELPER.new" "$LIVE_HELPER"
changed=0
if ! cmp -s "$MANAGED_SB" /usr/bin/sing-box; then
    install -m 0755 "$MANAGED_SB" /usr/bin/sing-box.vpnctl-new
    mv -f /usr/bin/sing-box.vpnctl-new /usr/bin/sing-box
    changed=1
fi
if [ "$changed" -eq 1 ]; then
    systemctl restart sing-box
    if [ "$restart_vlessws" -eq 1 ]; then
        systemctl restart caddy-vlessws
        systemctl is-active --quiet caddy-vlessws
    fi
elif ! systemctl is-active --quiet sing-box; then
    systemctl start sing-box
fi
systemctl is-active --quiet sing-box
if [ "$PLATFORM" != centos9 ]; then
    apt-mark hold sing-box >/dev/null
fi
success=1
cleanup_stages
trap - EXIT HUP INT TERM
"#;

pub(super) fn sing_box_setup_script(ssh_port: Option<u16>) -> String {
    format!(
        "VPNCTL_SSH_PORT={}\n{}",
        ssh_port.map(|port| port.to_string()).unwrap_or_default(),
        SING_BOX_SETUP_SCRIPT.as_str(),
    )
}

pub(super) static SING_BOX_SETUP_SCRIPT: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        let head = format!(
            r#"
    set -eu
    export DEBIAN_FRONTEND=noninteractive
    if [ -L /etc/sing-box ]; then
        echo "refusing symlink at /etc/sing-box" >&2
        exit 1
    fi
{platform}
    NEED=0
    REINSTALL=0
    if [ "$PLATFORM" = centos9 ]; then
        floor="{min}"
{preflight}    else
        # Managed artifact installation holds this package. A normal user grant
        # must not trigger APT again just because the selection is now "hold".
        SB_STATUS=$(dpkg-query -W -f='${{Status}}' sing-box 2>/dev/null || true)
        if [ "$SB_STATUS" != "install ok installed" ] && [ "$SB_STATUS" != "hold ok installed" ]; then
            NEED=1
        elif [ ! -x /usr/bin/sing-box ]; then
            NEED=1
            REINSTALL=1
        else
            CUR=$(/usr/bin/sing-box version 2>/dev/null | awk '/version/{{print $3; exit}}')
            # Upgrade when the installed version is BELOW the declared floor.
            dpkg --compare-versions "$CUR" ge "{min}" || NEED=1
        fi
        if [ "$NEED" = 1 ]; then
            apt-mark unhold sing-box >/dev/null 2>&1 || true
            apt-get update -qq
            apt-get install -y --no-install-recommends \
                curl gpg ca-certificates
            install -d -m 0755 /usr/share/keyrings
            KEYRING_TMP="/usr/share/keyrings/sagernet.gpg.tmp.$$"
            trap 'rm -f "$KEYRING_TMP"' EXIT
            curl -fsSL https://sing-box.app/gpg.key \
                | gpg --dearmor --yes -o "$KEYRING_TMP"
            test -s "$KEYRING_TMP"
            gpg --no-default-keyring --keyring "$KEYRING_TMP" --list-keys >/dev/null 2>&1
            chmod 0644 "$KEYRING_TMP"
            mv "$KEYRING_TMP" /usr/share/keyrings/sagernet.gpg
            trap - EXIT
            echo "deb [signed-by=/usr/share/keyrings/sagernet.gpg] https://deb.sagernet.org/ * *" \
                > /etc/apt/sources.list.d/sagernet.list
            apt-get update -qq
            if [ "$REINSTALL" = 1 ]; then
                apt-get install -y --reinstall sing-box
            else
                apt-get install -y sing-box
            fi
            # Post-install floor verification on canonical /usr/bin/sing-box.
            CUR=$(/usr/bin/sing-box version 2>/dev/null | awk '/version/{{print $3; exit}}')
            dpkg --compare-versions "$CUR" ge "{min}" || {{
                echo "sing-box still <{min} after install (have '$CUR') — floor unreachable from this repo" >&2
                exit 1
            }}
        fi
    fi
"#,
            platform = NODE_PLATFORM_DETECTION_SCRIPT,
            preflight = CENTOS9_PREFLIGHT_SCRIPT,
            min = SING_BOX_MIN_VERSION,
        );
        format!("{head}{SING_BOX_TLS_PROVISION_SCRIPT}{SING_BOX_SETUP_SCRIPT_TAIL}")
    },
);

pub(super) const SING_BOX_TLS_PROVISION_SCRIPT: &str = r#"    # The service only needs to read its configuration and TLS files.
    install -d -o root -g sing-box -m 0750 /etc/sing-box
    (
        # Serialize TLS provisioning by locking the directory itself.
        exec 9</etc/sing-box
        flock -w 300 9
        for tls_path in /etc/sing-box/cert.pem /etc/sing-box/key.pem; do
            if [ -L "$tls_path" ] || { [ -e "$tls_path" ] && [ ! -f "$tls_path" ]; }; then
                echo "refusing non-regular TLS file at $tls_path" >&2
                exit 1
            fi
            if [ -e "$tls_path" ] && [ "$(stat -c %h "$tls_path")" != 1 ]; then
                echo "refusing multiply-linked TLS file at $tls_path" >&2
                exit 1
            fi
        done

        # TLS-bearing inbounds share this pair. Clients pin its public key.
        umask 077
        tls_stage=$(mktemp -d /etc/sing-box/.tls-stage.XXXXXX)
        trap 'rm -rf -- "$tls_stage"' EXIT
        trap 'exit 1' HUP INT TERM
        if [ ! -f /etc/sing-box/cert.pem ] || [ ! -f /etc/sing-box/key.pem ]; then
            if [ "$PLATFORM" != centos9 ]; then
                apt-get install -y --no-install-recommends openssl
            fi
            openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
                -keyout "$tls_stage/key.pem" -out "$tls_stage/cert.pem" \
                -subj '/CN=localhost'
            chown root:sing-box "$tls_stage/cert.pem" "$tls_stage/key.pem"
            chmod 0640 "$tls_stage/key.pem"
            chmod 0644 "$tls_stage/cert.pem"
            # Clear any orphan before publishing so an interrupted update is
            # still incomplete on retry, rather than pairing old and new files.
            rm -f -- /etc/sing-box/cert.pem /etc/sing-box/key.pem
            mv -fT -- "$tls_stage/key.pem" /etc/sing-box/key.pem
            mv -fT -- "$tls_stage/cert.pem" /etc/sing-box/cert.pem
        else
            # Copy existing valid TLS bytes into fresh root-owned inodes so no
            # pre-existing hard link in the formerly service-writable directory
            # can have its ownership or permissions mutated.
            install -o root -g sing-box -m 0640 /etc/sing-box/key.pem "$tls_stage/key.pem"
            install -o root -g sing-box -m 0644 /etc/sing-box/cert.pem "$tls_stage/cert.pem"
            mv -fT -- "$tls_stage/key.pem" /etc/sing-box/key.pem
            mv -fT -- "$tls_stage/cert.pem" /etc/sing-box/cert.pem
        fi
    )
"#;

pub(super) const SING_BOX_SETUP_SCRIPT_TAIL: &str = r#"    # Pre-create log file with sing-box ownership ONLY IF ABSENT.
    # Otherwise the service crash-loops with "open /var/log/sing-box.log:
    # permission denied" — observed live on the staging deploy.
    # CRITICAL: must be conditional. `install /dev/null <log>` replaces the
    # file's inode; re-running it on an EXISTING log orphans sing-box's open
    # fd (the live log goes 0-byte until the service restarts), silently
    # breaking the log-scrape per-user attribution. ensure_installed runs on
    # every deploy AND every `update-kernels` (which does NOT restart
    # sing-box), so an unconditional re-create = fleet-wide attribution loss.
    [ -f /var/log/sing-box.log ] || install -o sing-box -g sing-box -m 0640 /dev/null /var/log/sing-box.log
    systemctl enable sing-box >/dev/null
    # logrotate fragment for sing-box's main log file. `daily` check
    # with size-based trigger at 100 MB. `copytruncate` alone
    # (truncate-in-place) so sing-box's open file descriptor stays
    # valid (no SIGHUP needed); `create` removed because it triggers
    # the rename path that orphans sing-box's open fd (no SIGHUP
    # reopen) — the two models must not coexist. Keep 14 rotations
    # = ~14 days at most under idle load.
    # Run as root explicitly. Ubuntu permits group `syslog` to write
    # /var/log (0775), so logrotate refuses the directory unless a
    # `su` directive is present. `su sing-box sing-box` is still wrong:
    # that user cannot create the rotated copy in root-owned /var/log.
    if [ "$PLATFORM" != centos9 ]; then
        apt-get install -y --no-install-recommends logrotate
    fi
    # Remove stale backup files that logrotate's `include /etc/logrotate.d`
    # would parse as duplicate configs (dpkg conffile backups, editor
    # turds). Our own fragment is written via `cat >` (overwrite, no
    # backup), so these can only come from external tooling.
    rm -f /etc/logrotate.d/sing-box.bak /etc/logrotate.d/sing-box.bak.* \
          /etc/logrotate.d/sing-box~ \
          /etc/logrotate.d/sing-box.dpkg-old /etc/logrotate.d/sing-box.dpkg-new \
          /etc/logrotate.d/sing-box.dpkg-dist
    cat > /etc/logrotate.d/sing-box <<'LR'
/var/log/sing-box.log {
    daily
    rotate 14
    size 100M
    missingok
    notifempty
    compress
    compressoptions -1
    copytruncate
    su root root
}
LR
    # Verify the GLOBAL include graph parses — validating only the
    # single fragment would miss duplicates hidden behind the include.
    # stderr is NOT suppressed so a parse failure surfaces in the log.
    logrotate -d /etc/logrotate.conf >/dev/null
    # Apply the repaired fragment immediately. This is a no-op below
    # 100 MiB; an oversized log is copy-truncated without restarting
    # sing-box, then the system timer keeps handling future rotations.
    logrotate /etc/logrotate.d/sing-box
    # fail2ban — SSH brute-force protection. The add-server wizard UI
    # promises it and the Phase-G health monitor alerts on
    # `server.fail2ban.down`, but NO deploy path actually installed it.
    # Provisioned HERE so BOTH the CLI and the
    # web/SSE deploy harden every node idempotently. (Scope: every node
    # runs the sing-box kernel today; a kernel-independent bootstrap home
    # for host-hardening is the longer-term fix for amneziawg/caddy-only
    # nodes — same orthogonality note as the cert provisioning above.)
    #
    # Gate on BOTH fail2ban and python3-systemd: a node where fail2ban is
    # missing/half-installed or python3-systemd is missing (e.g. installed with
    # --no-install-recommends or prior to Debian 12 journald requirements) must
    # run apt-get to install/repair before fail2ban restarts with backend=systemd.
    # Package detection requires exact status 'install ok installed' for both.
    if [ "$PLATFORM" != centos9 ]; then
        if [ "$(dpkg-query -W -f='${Status}' fail2ban 2>/dev/null || true)" != "install ok installed" ] \
            || [ "$(dpkg-query -W -f='${Status}' python3-systemd 2>/dev/null || true)" != "install ok installed" ]; then
            # `apt-get update` here too: the sing-box block above only runs it
            # when sing-box is ABSENT, so on a re-deploy (sing-box present,
            # fail2ban or python3-systemd absent) the cache could be stale → 'Unable to locate'.
            apt-get update -qq
            apt-get install -y --no-install-recommends fail2ban python3-systemd
        fi
    fi
    # Include the connected inventory port: sshd -T does not see a daemon's
    # command-line -p override. Keep every configured port as well.
    SSHD_BIN=$(command -v sshd || echo /usr/sbin/sshd)
    F2B_SSH_PORTS=$("$SSHD_BIN" -T 2>/dev/null | awk '$1=="port"{print $2}')
    [ -n "$F2B_SSH_PORTS" ] || F2B_SSH_PORTS=$(grep -oiE '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}')
    F2B_SSH_PORT=$(printf '%s\n' "${VPNCTL_SSH_PORT:-}" "$F2B_SSH_PORTS" | awk '
        /^[0-9]+$/ && $0 > 0 && $0 <= 65535 && !seen[$0]++ {
            printf "%s%s", sep, $0; sep=",";
        }')
    F2B_SSH_PORT=${F2B_SSH_PORT:-22}
    # backend=systemd is REQUIRED on Debian 12+ (journald only — there's
    # no /var/log/auth.log for the default `auto` backend to tail).
    # Unquoted heredoc so ${F2B_SSH_PORT} expands.
    cat > /etc/fail2ban/jail.local <<F2B
[DEFAULT]
bantime  = 86400
findtime = 600
maxretry = 5
ignoreip = 127.0.0.1/8 ::1
backend  = systemd

[sshd]
enabled  = true
port     = ${F2B_SSH_PORT}
maxretry = 3
F2B
    systemctl enable fail2ban >/dev/null 2>&1 || true
    # `|| true` so a synchronous start failure still reaches the
    # journalctl diagnostic + fail-closed assertion below.
    systemctl restart fail2ban || true
    # Don't report success on a crash-loop (staging-deploy lesson #3).
    for i in 1 2 3 4 5; do
        state=$(systemctl is-active fail2ban || true)
        [ "$state" = "active" ] && break
        sleep 1
    done
    [ "$(systemctl is-active fail2ban)" = "active" ] \
        || { journalctl -u fail2ban -n 20 >&2; exit 1; }
    test -x /usr/bin/sing-box  # final assertion — fails the exec on regression
    command -v logrotate
    command -v fail2ban-client
"#;

pub(super) fn sing_box_apply_script() -> &'static str {
    r#"
            set -eu
            trap 'rm -f /etc/sing-box/config.json.new' EXIT
            trap 'exit 1' HUP INT TERM
            /usr/bin/sing-box check -c /etc/sing-box/config.json.new
            # Snapshot the current live config so a runtime-failed restart
            # can roll back. Only if a live config exists (first deploy has
            # none); -a preserves owner/mode.
            HAD_PREV=0
            if [ -f /etc/sing-box/config.json ]; then
                cp -a /etc/sing-box/config.json /etc/sing-box/config.json.bak.new
                mv /etc/sing-box/config.json.bak.new /etc/sing-box/config.json.bak
                HAD_PREV=1
            fi
            mv /etc/sing-box/config.json.new /etc/sing-box/config.json
            chown sing-box:sing-box /etc/sing-box/config.json
            chmod 0640 /etc/sing-box/config.json
            # A failed reload/restart goes straight to the rollback below: under
            # set -eu it would otherwise exit first, and an old process that is
            # still active must not pass for the new config.
            restart_rc=0
            systemctl reload-or-restart sing-box || restart_rc=$?

            # Wait up to 8 seconds for the service and loopback Stats API.
            # An active service without Stats means the managed binary/helper
            # pair is incompatible and must not be accepted.
            stats_failed=0
            if [ "$restart_rc" -eq 0 ]; then
                for i in 1 2 3 4 5 6 7 8; do
                    state=$(systemctl is-active sing-box || true)
                    if [ "$state" = "active" ]; then
                        if /usr/local/libexec/vpnctl/singbox-stats-helper --timeout 2s >/dev/null 2>&1; then
                            rm -f /etc/sing-box/config.json.bak
                            exit 0
                        fi
                        stats_failed=1
                    fi
                    sleep 1
                done
            fi

            # Failed to come up. Dump diagnostics, then ROLL BACK to the
            # snapshot so the node returns to its last-good config instead of
            # crash-looping on the new one. Each restore step is `|| true`-
            # guarded so a failing step still reaches `exit 1`.
            echo "sing-box did not become active. Last 20 log lines:" >&2
            journalctl -u sing-box --no-pager -n 20 >&2 || true
            if [ "$HAD_PREV" = 1 ] && [ -f /etc/sing-box/config.json.bak ]; then
                echo "rolling back to previous sing-box config" >&2
                mv /etc/sing-box/config.json.bak /etc/sing-box/config.json || true
                chown sing-box:sing-box /etc/sing-box/config.json || true
                chmod 0640 /etc/sing-box/config.json || true
                systemctl reload-or-restart sing-box || true
            fi
            if [ "$stats_failed" -eq 1 ] && [ -x /usr/bin/sing-box.vpnctl-prev ]; then
                set +e
                restored=1
                install -m 0755 /usr/bin/sing-box.vpnctl-prev \
                    /usr/bin/sing-box.rollback-new && \
                    mv -f /usr/bin/sing-box.rollback-new /usr/bin/sing-box || restored=0
                if [ -x /usr/local/libexec/vpnctl/singbox-stats-helper.prev ]; then
                    install -m 0755 \
                        /usr/local/libexec/vpnctl/singbox-stats-helper.prev \
                        /usr/local/libexec/vpnctl/singbox-stats-helper.rollback-new && \
                        mv -f /usr/local/libexec/vpnctl/singbox-stats-helper.rollback-new \
                            /usr/local/libexec/vpnctl/singbox-stats-helper || restored=0
                else
                    rm -f /usr/local/libexec/vpnctl/singbox-stats-helper || restored=0
                fi
                rm -f /usr/bin/sing-box.rollback-new \
                    /usr/local/libexec/vpnctl/singbox-stats-helper.rollback-new
                if [ "$restored" -eq 1 ]; then
                    systemctl restart sing-box || true
                fi
            fi
            exit 1
        "#
}
