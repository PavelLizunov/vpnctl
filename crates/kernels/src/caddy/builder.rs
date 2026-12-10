use super::render::{VLESSWS_SINGBOX_CONFIG, VLESSWS_UNIT};

pub(crate) const GO_VERSION: &str = "go1.26.4";

pub(crate) const GO_TARBALL_SHA256: &str =
    "1153d3d50e0ac764b447adfe05c2bcf08e889d42a02e0fe0259bd47f6733ad7f";

pub(crate) const CADDY_VERSION: &str = "v2.11.4";

pub(crate) const FORWARDPROXY_PIN: &str = "d62c80d3dd2c";

pub(crate) const CADDY_RESTART_IF_ACTIVE: &str =
    "if systemctl is-active --quiet caddy; then systemctl restart caddy; fi";

pub(crate) fn caddy_restart_command() -> String {
    format!(
        "if [ -f {sb_config} ] || systemctl is-active --quiet {vlessws_unit} 2>/dev/null || systemctl is-enabled --quiet {vlessws_unit} 2>/dev/null; then systemctl restart {vlessws_unit}; fi && systemctl restart caddy",
        sb_config = VLESSWS_SINGBOX_CONFIG,
        vlessws_unit = VLESSWS_UNIT,
    )
}

pub(crate) fn caddy_vlessws_status_command() -> String {
    format!(
        "if [ -f {sb_config} ] || systemctl is-active --quiet {vlessws_unit} 2>/dev/null || systemctl is-enabled --quiet {vlessws_unit} 2>/dev/null; then systemctl is-active --quiet {vlessws_unit} 2>/dev/null && echo active || echo inactive; else echo absent; fi",
        sb_config = VLESSWS_SINGBOX_CONFIG,
        vlessws_unit = VLESSWS_UNIT,
    )
}

pub(crate) const MASQUERADE_INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>edge cache</title>
<style>
  :root{color-scheme:light dark}
  body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;
       display:flex;min-height:100vh;align-items:center;justify-content:center;background:#0f1115;color:#e6e8ec}
  .card{max-width:440px;padding:2.5rem;text-align:center}
  h1{font-size:1.4rem;font-weight:600;margin:0 0 .5rem}
  p{color:#9aa0a6;line-height:1.5;margin:.4rem 0}
  .dot{display:inline-block;width:.55rem;height:.55rem;border-radius:50%;background:#3fb950;margin-right:.4rem}
  code{color:#7d8590;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1><span class="dot"></span>edge node operational</h1>
    <p>This endpoint serves static assets from the edge cache.</p>
    <p><code>cache: HIT &middot; region: eu-central</code></p>
  </div>
</body>
</html>
"#;

pub(crate) fn caddy_cache_path() -> std::path::PathBuf {
    std::env::var_os("VPNCTL_CADDY_CACHE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(default_caddy_cache_path)
}

pub(crate) fn default_caddy_cache_path() -> std::path::PathBuf {
    std::path::PathBuf::from(format!(
        "/var/lib/vpnctl/cache/caddy-{CADDY_VERSION}-{FORWARDPROXY_PIN}-amd64"
    ))
}

pub(crate) fn caddy_present_command() -> String {
    format!(
        r#"command -v /usr/local/bin/caddy >/dev/null 2>&1 \
         && [ "$(/usr/local/bin/caddy version 2>/dev/null | awk '{{print $1; exit}}')" = '{CADDY_VERSION}' ] \
         && /usr/local/bin/caddy list-modules 2>/dev/null | grep -q forward_proxy \
         && echo present || echo absent"#
    )
}

pub(crate) fn caddy_present(probe_stdout: &str) -> bool {
    probe_stdout.trim() == "present"
}

pub(crate) fn caddy_needs_reinstall(cache_sha: &str, node_sha_stdout: &str) -> bool {
    node_sha_stdout.trim() != cache_sha
}

pub(crate) fn caddy_build_script() -> String {
    format!(
        r#"
        set -eu
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y --no-install-recommends git curl ca-certificates

        # Temporary build swap on low-RAM boxes (Go build peaks well above
        # 960 MB). Removed again after the build.
        ADDED_SWAP=0
        if ! swapon --show 2>/dev/null | grep -q /caddy-build-swap; then
            total_mb=$(free -m | awk '/Mem/{{print $2}}')
            if [ "$total_mb" -lt 1300 ]; then
                fallocate -l 1G /caddy-build-swap 2>/dev/null \
                    || dd if=/dev/zero of=/caddy-build-swap bs=1M count=1024 status=none
                chmod 600 /caddy-build-swap
                mkswap /caddy-build-swap >/dev/null
                swapon /caddy-build-swap
                ADDED_SWAP=1
            fi
        fi

        curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/{go_version}.linux-amd64.tar.gz"
        # Verify the tarball digest BEFORE extraction. The pinned
        # SHA-256 comes from the official go.dev/dl .sha256 sidecar
        # (see GO_TARBALL_SHA256).
        echo "{go_sha256}  /tmp/go.tgz" | sha256sum -c - >/dev/null
        rm -rf /usr/local/go
        tar -C /usr/local -xzf /tmp/go.tgz
        rm -f /tmp/go.tgz
        export PATH="$PATH:/usr/local/go/bin:/root/go/bin"
        export GOFLAGS=-p=1 GOMAXPROCS=1 CGO_ENABLED=0

        go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
        /root/go/bin/xcaddy build {caddy_version} \
            --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@{fp_pin} \
            --output /usr/local/bin/caddy

        /usr/local/bin/caddy list-modules | grep -q forward_proxy

        if [ "$ADDED_SWAP" = 1 ]; then
            swapoff /caddy-build-swap 2>/dev/null || true
            rm -f /caddy-build-swap
        fi
        "#,
        go_version = GO_VERSION,
        go_sha256 = GO_TARBALL_SHA256,
        caddy_version = CADDY_VERSION,
        fp_pin = FORWARDPROXY_PIN,
    )
}

pub(crate) fn caddy_runtime_provision_script() -> String {
    format!(
        r#"
        set -eu
        id caddy >/dev/null 2>&1 \
            || useradd --system --home /var/lib/caddy --shell /usr/sbin/nologin caddy
        install -d -o caddy -g caddy -m 0755 /var/lib/caddy
        install -d -m 0755 /etc/caddy

        # Masquerade site (constant — provisioned here).
        test ! -L /var/www/naive-site
        install -d -o root -g root -m 0755 /var/www/naive-site
        (
            index_stage=$(mktemp /var/www/naive-site/.index.html.XXXXXX)
            trap 'rm -f -- "$index_stage"' EXIT
            trap 'exit 1' HUP INT TERM
            cat > "$index_stage" <<'NAIVE_SITE_EOF'
{site}NAIVE_SITE_EOF
            chown root:root "$index_stage"
            chmod 0644 "$index_stage"
            mv -fT -- "$index_stage" /var/www/naive-site/index.html
            find /var/www/naive-site -mindepth 1 -maxdepth 1 ! -name index.html -exec rm -rf -- {{}} +
        )

        # systemd unit. Type=notify + CAP_NET_BIND_SERVICE so the non-root
        # caddy user can bind 80/443.
        cat > /etc/systemd/system/caddy.service <<'CADDY_UNIT_EOF'
[Unit]
Description=Caddy (naive forward proxy)
Documentation=https://caddyserver.com/docs/
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
Environment=XDG_DATA_HOME=/var/lib/caddy
Environment=XDG_CONFIG_HOME=/var/lib/caddy
ExecStart=/usr/local/bin/caddy run --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStartSec=120
TimeoutStopSec=5s
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=full
ProtectHome=true

[Install]
WantedBy=multi-user.target
CADDY_UNIT_EOF

        # vless-ws loopback sing-box backend unit (caddy's reverse_proxy
        # upstream). Provisioned unconditionally — harmless on a naive node
        # (never started; only apply_config's vless-ws path starts it, once
        # its config exists). References the box's existing /usr/bin/sing-box.
        cat > /etc/systemd/system/{vlessws_unit}.service <<'VLESSWS_UNIT_EOF'
[Unit]
Description=sing-box VLESS+ws backend for vless-ws (loopback 127.0.0.1:11443) — vpnctl-managed
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/sing-box run -c {vlessws_config}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
VLESSWS_UNIT_EOF
        systemctl daemon-reload

        command -v /usr/local/bin/caddy
        "#,
        site = MASQUERADE_INDEX_HTML,
        vlessws_unit = VLESSWS_UNIT,
        vlessws_config = VLESSWS_SINGBOX_CONFIG,
    )
}
