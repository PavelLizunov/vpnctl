use super::builder::*;
use super::render::*;
use super::*;
use std::collections::HashMap;
use vpnctl_core::{Server, ServerId, UserId};
use vpnctl_protocols::Naive;

fn dummy_server() -> Server {
    Server {
        id: ServerId("naive-node-1".into()),
        address: "203.0.113.9".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("caddy".into())],
        enabled_protocols: vec![ProtocolId("naive".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(name: &str, pw: Option<&str>) -> User {
    User {
        id: UserId(name.into()),
        uuid: format!("uuid-{name}"),
        tuic_password: pw.map(str::to_string),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[test]
fn build_script_verifies_go_tarball_sha256_before_extraction() {
    let s = caddy_build_script();
    assert!(
        s.contains(GO_TARBALL_SHA256),
        "Go tarball SHA-256 must be pinned in the build script: {s}"
    );
    assert!(
        s.contains("sha256sum -c -"),
        "must verify the tarball digest via sha256sum -c: {s}"
    );
    let verify = s
        .find("sha256sum -c -")
        .expect("sha256sum verification missing");
    let extract = s
        .find("tar -C /usr/local -xzf")
        .expect("tar extraction missing");
    assert!(
        verify < extract,
        "SHA-256 verification must happen BEFORE tar extraction: {s}"
    );
    assert_eq!(GO_TARBALL_SHA256.len(), 64);
    assert!(GO_TARBALL_SHA256.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn render_rejects_domain_with_injection() {
    let s = dummy_server();
    let mut sec = HashMap::new();
    sec.insert("naive.domain".into(), "evil.com {\n}\nattacker".into());
    let ctx = RenderCtx::new(&s, &sec);
    let naive = Naive::new();
    let err = Caddy::new()
        .render_config(&ctx, &[user("a", Some("p"))], &[&naive as &dyn Protocol])
        .unwrap_err();
    match err {
        CoreError::Render(m) => assert!(m.contains("illegal")),
        other => panic!("expected Render, got {other:?}"),
    }
}

fn sim_env(script: &str, initial_files: &[(&str, &str)], custom_mocks: &str, post_checks: &str) {
    let mut file_setup = String::new();
    for (name, content) in initial_files {
        if *name == ".vlessws-bundle.new" {
            file_setup.push_str(
                "cat > \"$TMP_DIR/etc/caddy/.vlessws-bundle.new\" <<BUNDLE_EOF\n\
====FILE: $TMP_DIR/etc/caddy/Caddyfile====\n\
NEW_CADDYFILE\n\
====FILE: $TMP_DIR/etc/caddy/vlessws-singbox.json====\n\
NEW_SINGBOX\n\
====FILE: $TMP_DIR/etc/caddy/.vlessws-deploy.env====\n\
VLESSWS_FRONT_PORT=8443\n\
BUNDLE_EOF\n",
            );
        } else {
            file_setup.push_str(&format!(
                "cat > \"$TMP_DIR/etc/caddy/{name}\" <<'F_EOF'\n{content}\nF_EOF\n"
            ));
        }
    }

    let test_script = format!(
        r#"
        set -eu
        TMP_DIR=$(mktemp -d)
        trap 'rm -rf "$TMP_DIR"' EXIT
        mkdir -p "$TMP_DIR/etc/caddy"
        CMD_LOG="$TMP_DIR/systemctl.log"
        touch "$CMD_LOG"

        {file_setup}

        caddy() {{ :; }}
        chown() {{ :; }}
        chmod() {{ :; }}
        journalctl() {{ :; }}
        ufw() {{ :; }}
        python3() {{ :; }}
        sleep() {{ :; }}
        systemctl() {{
            action="$1"; shift
            echo "$action $*" >> "$CMD_LOG"
            case "$action" in
                is-enabled) return 0 ;;
                is-active) echo "active"; return 0 ;;
                *) return 0 ;;
            esac
        }}

        {custom_mocks}

        EVAL_SCRIPT=$(cat <<'EOF'
{script}
EOF
)
        EVAL_SCRIPT=$(echo "$EVAL_SCRIPT" | sed "s|/etc/caddy|$TMP_DIR/etc/caddy|g" | sed "s|/usr/local/bin/caddy|caddy|g" | sed "s|/usr/bin/python3|python3|g")

        set +e
        OUTPUT=$(eval "$EVAL_SCRIPT" 2>&1)
        STATUS=$?
        set -e

        {post_checks}
        "#
    );

    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(&test_script)
        .output()
        .expect("failed to execute sh simulation");

    assert!(
        out.status.success(),
        "Simulation failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn vlessws_apply_caddy_failure_invokes_recover_e2e() {
    let script = vlessws_apply_script();
    sim_env(
        &script,
        &[("Caddyfile", "OLD_CADDY"), (".vlessws-bundle.new", "")],
        r#"
        systemctl() {
            action="$1"; shift
            echo "$action $*" >> "$CMD_LOG"
            if [ "$action" = "reload-or-restart" ] && [ "${1:-}" = "caddy" ]; then
                return 1
            fi
            case "$action" in
                is-enabled) return 0 ;;
                is-active) echo "active"; return 0 ;;
                *) return 0 ;;
            esac
        }
        "#,
        r#"
        [ "$STATUS" -eq 1 ] || exit 1
        echo "$OUTPUT" | grep -q "caddy did not become active" || exit 1
        [ "$(cat "$TMP_DIR/etc/caddy/Caddyfile")" = "OLD_CADDY" ] || exit 1
        "#,
    );
}

#[test]
fn vlessws_apply_success_path_e2e() {
    let script = vlessws_apply_script();
    sim_env(
        &script,
        &[("Caddyfile", "OLD_CADDY"), (".vlessws-bundle.new", "")],
        "",
        r#"
        [ "$STATUS" -eq 0 ] || exit 1
        [ "$(cat "$TMP_DIR/etc/caddy/Caddyfile")" = "NEW_CADDYFILE" ] || exit 1
        [ "$(cat "$TMP_DIR/etc/caddy/vlessws-singbox.json")" = "NEW_SINGBOX" ] || exit 1
        [ -f "$TMP_DIR/etc/caddy/.vlessws-deploy.env" ] || exit 1
        [ ! -f "$TMP_DIR/etc/caddy/.vlessws-bundle.new" ] || exit 1
        [ ! -f "$TMP_DIR/etc/caddy/Caddyfile.bak" ] || exit 1
        [ ! -f "$TMP_DIR/etc/caddy/vlessws-singbox.json.bak" ] || exit 1
        [ ! -f "$TMP_DIR/etc/caddy/.vlessws-deploy.env.bak" ] || exit 1
        "#,
    );
}

#[test]
fn caddy_apply_keeps_staging_and_live_secrets_private_e2e() {
    sim_env(
        &vlessws_apply_script(),
        &[
            (".vlessws-bundle.new", ""),
            ("Caddyfile.new", "STALE_CADDY"),
            ("vlessws-singbox.json.new", "STALE_BACKEND"),
        ],
        r#"
        chmod() { command chmod "$@"; }
        caddy() {
            [ "$(stat -c %a "$TMP_DIR/etc/caddy/Caddyfile.new")" = 600 ] || return 1
            [ "$(stat -c %a "$TMP_DIR/etc/caddy/vlessws-singbox.json.new")" = 600 ] || return 1
        }
        "#,
        r#"
        [ "$STATUS" -eq 0 ] || exit 1
        [ "$(stat -c %a "$TMP_DIR/etc/caddy/Caddyfile")" = 640 ] || exit 1
        [ "$(stat -c %a "$TMP_DIR/etc/caddy/vlessws-singbox.json")" = 600 ] || exit 1
        "#,
    );
    sim_env(
        &naive_apply_script(),
        &[("Caddyfile.new", "NAIVE_CADDY")],
        "chmod() { command chmod \"$@\"; }",
        r#"
        [ "$STATUS" -eq 0 ] || exit 1
        [ "$(stat -c %a "$TMP_DIR/etc/caddy/Caddyfile")" = 640 ] || exit 1
        "#,
    );
}
