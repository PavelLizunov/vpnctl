#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::guards::*;
use super::scripts::*;
use super::*;
use crate::firewall::firewall_open_script;
use serde_json::Value;
use std::collections::HashMap;
use vpnctl_core::{Server, ServerId, UserId};

fn dummy_ctx<'a>(server: &'a Server, secrets: &'a HashMap<String, String>) -> RenderCtx<'a> {
    RenderCtx::new(server, secrets)
}

fn dummy_server() -> Server {
    Server {
        id: ServerId("srv".into()),
        address: "10.0.0.1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

#[test]
fn certificate_sha256_parser_accepts_only_openssl_sha256_octets() {
    let digest = ["Ab"; 32].join(":");
    for label in ["sha256", "SHA256"] {
        for ending in ["", "\n", "\r\n"] {
            assert_eq!(
                parse_cert_sha256(&format!("{label} Fingerprint={digest}{ending}")),
                Some("ab".repeat(32))
            );
        }
    }
    for invalid in [
        String::new(),
        format!("SHA1 Fingerprint={digest}"),
        format!("sha256 Fingerprint={}", ["AB"; 31].join(":")),
        format!("sha256 Fingerprint={}", ["AB"; 33].join(":")),
        format!("sha256 Fingerprint={}", "ab".repeat(32)),
        format!("sha256 Fingerprint={}", digest.replace(':', "-")),
        format!("sha256 Fingerprint={}", digest.replacen("Ab", "GG", 1)),
        format!("sha256 Fingerprint={digest} \n"),
        format!("sha256 Fingerprint={digest}\nextra output\n"),
        format!("sha256 Fingerprint={digest}\n\n"),
    ] {
        assert_eq!(parse_cert_sha256(&invalid), None, "{invalid:?}");
    }
}

#[tokio::test]
async fn deployed_certificate_pin_reads_default_and_quoted_override_paths() {
    let server = dummy_server();
    let ssh = vpnctl_ssh::MockTransport::new();
    for path in ["/etc/sing-box/cert.pem", "/etc/custom/cert's file.pem"] {
        let secrets = HashMap::from([("tuic.cert_path".into(), path.into())]);
        let command = certificate_observation_command(path);
        assert!(command.ends_with(&vpnctl_core::shell::single_quote(path)));
        ssh.expect(
            &command,
            &format!(
                "sha256 Fingerprint={}\n{} *stdin\n",
                ["AB"; 32].join(":"),
                "CD".repeat(32)
            ),
        );
        let observed = SingBox::new()
            .deployed_server_secrets(&ssh, &dummy_ctx(&server, &secrets))
            .await
            .unwrap();
        assert_eq!(
            observed,
            vec![
                ("tls.cert_sha256".into(), "ab".repeat(32)),
                (
                    "observed.tls.cert_public_key_sha256".into(),
                    "cd".repeat(32)
                ),
            ]
        );
        assert_eq!(ssh.executed_commands().unwrap().last(), Some(&command));
    }
    let secrets = HashMap::new();
    assert_eq!(
        SingBox::new()
            .deployed_server_secrets(&ssh, &dummy_ctx(&server, &secrets))
            .await
            .unwrap(),
        vec![
            ("tls.cert_sha256".into(), "ab".repeat(32)),
            (
                "observed.tls.cert_public_key_sha256".into(),
                "cd".repeat(32)
            ),
        ]
    );
}

#[tokio::test]
async fn deployed_certificate_pin_rejects_missing_or_invalid_output() {
    let server = dummy_server();
    let secrets = HashMap::new();
    let ssh = vpnctl_ssh::MockTransport::new();
    let kernel = SingBox::new();
    let ctx = dummy_ctx(&server, &secrets);
    assert!(kernel.deployed_server_secrets(&ssh, &ctx).await.is_err());
    let cert_line = format!("sha256 Fingerprint={}\n", ["AB"; 32].join(":"));
    for invalid in [
        "sha256 Fingerprint=not-a-fingerprint\n".into(),
        cert_line.clone(),
        format!("{cert_line}{} *stdin\n", "xx".repeat(32)),
        format!("{cert_line}{} *stdin\n", "ab".repeat(31)),
        format!("{cert_line}{} *stdin\nextra output\n", "ab".repeat(32)),
    ] {
        ssh.expect(
            &certificate_observation_command("/etc/sing-box/cert.pem"),
            &invalid,
        );
        assert!(kernel.deployed_server_secrets(&ssh, &ctx).await.is_err());
    }
}

#[test]
fn render_config_includes_clash_api_on_loopback() {
    let s = dummy_server();
    let secrets = HashMap::new();
    let ctx = dummy_ctx(&s, &secrets);
    let bytes = SingBox::new().render_config(&ctx, &[], &[]).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v["experimental"]["clash_api"]["external_controller"],
        Value::String("127.0.0.1:9090".into()),
        "clash_api must bind to 127.0.0.1:9090 (loopback only — no external exposure)"
    );
}

#[test]
fn render_config_counts_every_user_on_loopback_v2ray_api() {
    let s = dummy_server();
    let secrets = HashMap::new();
    let ctx = dummy_ctx(&s, &secrets);
    let users = [User {
        id: UserId("alice".into()),
        uuid: "00000000-0000-0000-0000-000000000001".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }];
    let bytes = SingBox::new().render_config(&ctx, &users, &[]).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let api = &v["experimental"]["v2ray_api"];
    assert_eq!(api["listen"], "127.0.0.1:10085");
    assert_eq!(api["stats"]["enabled"], true);
    assert_eq!(api["stats"]["users"], serde_json::json!(["alice"]));
}

#[test]
fn managed_install_requires_v2ray_api_and_blocks_apt_clobber() {
    let stage = "/var/tmp/vpnctl-singbox-stage.Ab123x";
    let script = install_managed_artifacts_script(stage, "sb-fixture-digest", "sh-fixture-digest");
    let cleanup = cleanup_remote_artifacts_script(stage);
    assert!(script.contains("with_v2ray_api"));
    assert!(script.contains("apt-mark hold sing-box"));
    assert!(script.contains("sing-box.vpnctl-stock"));
    assert!(script.contains("sing-box.vpnctl-prev"));
    assert!(script.contains("singbox-stats-helper.prev"));
    assert!(script.contains("trap rollback EXIT HUP INT TERM"));
    assert!(script.contains("trap cleanup_on_signal HUP INT TERM"));
    assert!(script.contains("trap - EXIT HUP INT TERM"));
    assert!(
        script.contains("set +e"),
        "rollback must attempt both restores"
    );
    assert!(script.contains("sing-box.rollback-new"));
    assert!(script.contains("$LIVE_HELPER.rollback-new"));
    assert!(script.contains("systemctl is-active --quiet sing-box"));
    assert!(script.contains("install -m 0600 \"$UPLOAD_STAGE/sing-box\" \"$MANAGED_SB\""));
    assert!(script.contains("trap cleanup_stages EXIT"));
    assert!(script.contains("exec 9>/run/lock/vpnctl-singbox-install.lock"));
    assert!(
        script.find("flock -w 300 9") < script.find("cp -a /usr/bin/sing-box"),
        "the node-local lock must cover every shared backup and live path"
    );
    assert!(script.contains(&format!("UPLOAD_STAGE='{stage}'")));
    assert_eq!(cleanup, format!("rm -rf -- '{stage}'"));
    assert!(
        script.find("install -m 0600 \"$UPLOAD_STAGE/sing-box\" \"$MANAGED_SB\"")
            < script.find("\"$MANAGED_SB\" version"),
        "the uploaded binary must move onto executable storage before execution"
    );
    assert!(
        script.contains("cmp -s"),
        "unchanged binaries must be a no-op"
    );
}

#[test]
fn sing_box_vpnctl_release_artifacts_and_sha256_constants_are_pinned() {
    use super::scripts::{
        SING_BOX_AMD64_SHA256, SING_BOX_ARM64_SHA256, SING_BOX_ARMV7_SHA256,
        SING_BOX_VPNCTL_VERSION,
    };
    assert_eq!(SING_BOX_VPNCTL_VERSION, "1.14.10-vpnctl.2");
    let acquisition_script = include_str!("../../../../tools/singbox-attr-patch/build.sh");
    assert!(acquisition_script.contains(&format!("VERSION=\"{SING_BOX_VPNCTL_VERSION}\"")));
    assert!(acquisition_script.contains("export GOTOOLCHAIN=go1.26.12"));
    assert!(acquisition_script.contains(",http2legacy,"));
    let acquisition_readme = include_str!("../../../../tools/singbox-attr-patch/README.md");
    for digest in [
        SING_BOX_AMD64_SHA256,
        SING_BOX_ARM64_SHA256,
        SING_BOX_ARMV7_SHA256,
    ] {
        assert!(
            acquisition_script.contains(digest),
            "release acquisition and kernel pins must agree: {digest}"
        );
        assert!(
            acquisition_readme.contains(digest),
            "documented release digests must agree: {digest}"
        );
    }
    assert_eq!(
        SING_BOX_AMD64_SHA256,
        "c4af41501f155d889cc4cd229bdad2d452a8fce504254448c495f0e553534e12"
    );
    assert_eq!(
        SING_BOX_ARM64_SHA256,
        "f5d65dbbfa96b2e92bfb692894bbdd0af9ff4dae20fc80a069e56bbf3a6b60c7"
    );
    assert_eq!(
        SING_BOX_ARMV7_SHA256,
        "369875974420238fe3b0934b01dd6ecec1e6377798423cc870b854783608fa9c"
    );
}

#[test]
fn resolve_sing_box_artifact_path_resolves_expected_arch_defaults_and_overrides() {
    use super::arch::resolve_sing_box_artifact_path;
    use std::path::PathBuf;

    assert_eq!(
        resolve_sing_box_artifact_path("x86_64"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box")
    );
    assert_eq!(
        resolve_sing_box_artifact_path("amd64"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box")
    );

    assert_eq!(
        resolve_sing_box_artifact_path("aarch64"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box-arm64")
    );
    assert_eq!(
        resolve_sing_box_artifact_path("arm64"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box-arm64")
    );

    assert_eq!(
        resolve_sing_box_artifact_path("armv7l"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box-armv7")
    );
    assert_eq!(
        resolve_sing_box_artifact_path("armv7"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box-armv7")
    );
    assert_eq!(
        resolve_sing_box_artifact_path("armhf"),
        PathBuf::from("/opt/vpnctl/node-artifacts/sing-box-armv7")
    );
}

#[test]
fn managed_upload_rejects_unexpected_staging_paths() {
    let path = "/var/tmp/vpnctl-singbox-stage.Ab123x";
    assert_eq!(remote_artifact_stage(&format!("{path}\n")).unwrap(), path);
    for invalid in [
        "",
        "/var/tmp",
        "/var/tmp/vpnctl-singbox-stage.abcdef/child",
        "/var/tmp/vpnctl-singbox-stage.abcd../",
        "/var/tmp/vpnctl-singbox-stage.abcd;x",
        "/var/tmp/vpnctl-singbox-stage.Abc123\n/somewhere-else",
    ] {
        assert!(remote_artifact_stage(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn setup_script_provisions_shared_tls_cert() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(s.contains("/etc/sing-box/cert.pem"), "cert path missing");
    assert!(s.contains("/etc/sing-box/key.pem"), "key path missing");
    assert!(
        s.contains("openssl req -x509"),
        "self-signed cert generation missing"
    );
    assert!(
        s.contains("-subj '/CN=localhost'"),
        "new self-signed certs must use neutral /CN=localhost subject"
    );
    assert!(
        !s.contains("-subj '/CN=sing-box'"),
        "must not fingerprint newly generated self-signed certs as /CN=sing-box"
    );
    assert!(
        s.contains("[ ! -f /etc/sing-box/cert.pem ]"),
        "cert generation must be guarded on absence (idempotent)"
    );
    assert!(
        s.contains("chmod 0640 \"$tls_stage/key.pem\"")
            && s.contains("-m 0640 /etc/sing-box/key.pem"),
        "only root and the sing-box group may read the private key"
    );
}

fn provision_test_tls(directory: &std::path::Path) -> std::process::Output {
    use std::os::unix::fs::PermissionsExt;

    let stubs = tempfile::tempdir().unwrap();
    let apt_stub = stubs.path().join("apt-get");
    std::fs::write(&apt_stub, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&apt_stub, std::fs::Permissions::from_mode(0o755)).unwrap();

    let (head, _) = SING_BOX_SETUP_SCRIPT.split_once("    NEED=0").unwrap();
    let snippet = format!("{head}{SING_BOX_TLS_PROVISION_SCRIPT}")
        .replace("/etc/sing-box", directory.to_str().unwrap())
        .replace("-o root -g sing-box ", "");
    let mocks = r#"
        chown() {
            if [ "$1" = -h ]; then shift; fi
            [ "$1" = root:sing-box ]
        }
        openssl() {
            while [ "$#" -gt 0 ]; do
                case "$1" in
                    -keyout) key=$2; shift ;;
                    -out) cert=$2; shift ;;
                esac
                shift
            done
            [ "$(stat -c %a "$(dirname "$key")")" = 700 ]
            printf 'fixture key\n' > "$key"
            printf 'fixture cert\n' > "$cert"
        }
    "#;
    let path = format!(
        "{}:{}",
        stubs.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    std::process::Command::new("sh")
        .args(["-c", &format!("{mocks}\n{snippet}")])
        .env("PATH", path)
        .output()
        .unwrap()
}

#[test]
fn setup_tls_publishes_private_key_and_migrates_existing_pair_without_rotation() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sing-box");
    let cert = config.join("cert.pem");
    let key = config.join("key.pem");
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    for existing_pair in [false, true] {
        let (cert_bytes, key_bytes) = if existing_pair {
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o777)).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o666)).unwrap();
            std::fs::write(&cert, "old cert\n").unwrap();
            std::fs::write(&key, "old key\n").unwrap();
            ("old cert\n", "old key\n")
        } else {
            ("fixture cert\n", "fixture key\n")
        };
        let output = provision_test_tls(&config);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(std::fs::read_to_string(&cert).unwrap(), cert_bytes);
        assert_eq!(std::fs::read_to_string(&key).unwrap(), key_bytes);
        assert_eq!(mode(&config), 0o750);
        assert_eq!(mode(&key), 0o640);
        assert_eq!(mode(&cert), 0o644);
        assert_eq!(std::fs::read_dir(&config).unwrap().count(), 2);
    }
}

#[test]
fn setup_tls_refuses_links_for_config_directory_and_each_tls_file() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    let config = dir.path().join("sing-box");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, &config).unwrap();
    assert!(!provision_test_tls(&config).status.success());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    std::fs::remove_file(&config).unwrap();
    std::fs::create_dir(&config).unwrap();

    // Dangling links are refused as well as links with existing targets.
    for filename in ["cert.pem", "key.pem"] {
        let link = config.join(filename);
        symlink(outside.join(filename), &link).unwrap();
        let output = provision_test_tls(&config);
        assert!(!output.status.success(), "{output:?}");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        std::fs::remove_file(link).unwrap();
    }
}

#[test]
fn setup_script_installs_and_configures_fail2ban() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(
        s.contains("--no-install-recommends fail2ban python3-systemd"),
        "fail2ban and python3-systemd package install missing"
    );
    assert!(
        s.contains("python3-systemd"),
        "python3-systemd package install missing"
    );
    assert!(
        s.contains("/etc/fail2ban/jail.local"),
        "jail.local provisioning missing"
    );
    assert!(
        s.contains("backend  = systemd"),
        "fail2ban must use the systemd backend on Debian 12+"
    );
    assert!(s.contains("[sshd]"), "sshd jail missing");
    assert!(s.contains("enabled  = true"), "sshd jail must be enabled");
    assert!(
        s.contains("port     = ${F2B_SSH_PORT}"),
        "jail must bind the detected sshd port"
    );
    assert!(
        s.contains("systemctl is-active fail2ban") && s.contains("exit 1"),
        "must fail the deploy on a fail2ban crash-loop"
    );
    assert!(
        s.contains("command -v fail2ban-client"),
        "final assertion must verify fail2ban-client present"
    );
}

#[test]
fn setup_script_fail2ban_covers_connected_and_all_configured_ssh_ports() {
    for (connected, configured, expected) in [
        (Some(443), "port 22\nport 2222", "443,22,2222"),
        (Some(2222), "port 22", "2222,22"),
        (Some(22), "port 22\nport 2222\nport 22", "22,2222"),
        (Some(2222), "", "2222"),
        (None, "port 2200\nport 2222", "2200,2222"),
        (None, "", "22"),
    ] {
        let script = sing_box_setup_script(connected);
        let assignment = script.lines().next().unwrap();
        let detection = script
            .split_once("    SSHD_BIN=")
            .unwrap()
            .1
            .split_once("    # backend=systemd")
            .unwrap()
            .0;
        let output = std::process::Command::new("sh")
            .args([
                "-c",
                &format!(
                    "set -eu\nsshd() {{ printf '%s\\n' '{configured}'; }}\n\
                     grep() {{ return 1; }}\n{assignment}\nSSHD_BIN={detection}\n\
                     printf '%s' \"$F2B_SSH_PORT\""
                ),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
        assert!(script.contains("port     = ${F2B_SSH_PORT}"));
    }
}

#[test]
fn setup_script_package_detection_uses_exact_dpkg_query_status() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(
        s.contains(r#"dpkg-query -W -f='${Status}' fail2ban"#),
        "fail2ban gate must check fail2ban status via dpkg-query: {s}"
    );
    assert!(
        s.contains(r#"dpkg-query -W -f='${Status}' python3-systemd"#),
        "fail2ban gate must check python3-systemd status via dpkg-query: {s}"
    );
    assert!(
        s.contains("\"install ok installed\""),
        "gate must require exact 'install ok installed' status: {s}"
    );
    assert!(
        !s.contains("command -v fail2ban-client >/dev/null 2>&1 ||"),
        "bare command -v fail2ban-client gate must be gone: {s}"
    );
    assert!(
        !s.contains("dpkg -s python3-systemd"),
        "bare dpkg -s python3-systemd check must be gone: {s}"
    );
    assert!(
            s.contains(r#"[ "$(dpkg-query -W -f='${Status}' fail2ban 2>/dev/null || true)" != "install ok installed" ]"#)
                && s.contains(r#"[ "$(dpkg-query -W -f='${Status}' python3-systemd 2>/dev/null || true)" != "install ok installed" ]"#),
            "gate must check both fail2ban and python3-systemd status against 'install ok installed': {s}"
        );

    let gate_block = s
        .lines()
        .skip_while(|line| !line.contains("dpkg-query -W -f='${Status}' fail2ban"))
        .take(2)
        .collect::<Vec<_>>()
        .join("\n");

    let run_gate = |f2b_status: &str, py3_status: &str| -> String {
        let test_script = format!(
            r#"
                dpkg-query() {{
                    pkg="$3"
                    if [ "$pkg" = "fail2ban" ]; then
                        if [ -n "{f2b_status}" ]; then echo -n "{f2b_status}"; return 0; else return 1; fi
                    elif [ "$pkg" = "python3-systemd" ]; then
                        if [ -n "{py3_status}" ]; then echo -n "{py3_status}"; return 0; else return 1; fi
                    fi
                    return 1
                }}
                {gate_block}
                    echo "TRIGGERED"
                else
                    echo "SKIPPED"
                fi
                "#
        );
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(&test_script)
            .output()
            .expect("failed to execute bash for gate evaluation test");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(
        run_gate("install ok installed", "install ok installed"),
        "SKIPPED",
        "both installed ok must skip apt"
    );
    assert_eq!(
        run_gate("install ok installed", ""),
        "TRIGGERED",
        "partial-installed state (fail2ban installed, python3-systemd missing) must trigger install"
    );
    assert_eq!(
        run_gate("", ""),
        "TRIGGERED",
        "fresh state (both missing) must trigger install"
    );
    assert_eq!(
        run_gate("", "install ok installed"),
        "TRIGGERED",
        "fail2ban missing state must trigger install"
    );
    assert_eq!(
        run_gate("install ok half-installed", "install ok installed"),
        "TRIGGERED",
        "half-installed fail2ban must trigger install"
    );
    assert_eq!(
        run_gate("deinstall ok config-files", "install ok installed"),
        "TRIGGERED",
        "config-files fail2ban must trigger install"
    );
    assert_eq!(
        run_gate("install ok installed", "install ok half-configured"),
        "TRIGGERED",
        "half-configured python3-systemd must trigger install"
    );
}

#[test]
fn planted_reversal_package_detection_gate() {
    let conjunctive_gate = r#"
            if [ "$(dpkg-query -W -f='${Status}' fail2ban 2>/dev/null || true)" != "install ok installed" ] \
                && [ "$(dpkg-query -W -f='${Status}' python3-systemd 2>/dev/null || true)" != "install ok installed" ]; then
        "#;
    let test_script = format!(
        r#"
            dpkg-query() {{
                pkg="$3"
                if [ "$pkg" = "fail2ban" ]; then echo -n "install ok installed"; return 0; fi
                if [ "$pkg" = "python3-systemd" ]; then return 1; fi
                return 1
            }}
            {conjunctive_gate}
                echo "TRIGGERED"
            else
                echo "SKIPPED"
            fi
            "#
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&test_script)
        .output()
        .unwrap();
    let result = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(
        result, "SKIPPED",
        "planted conjunction must produce SKIPPED on partial install (reversal proof)"
    );

    let equality_gate = r#"
            if [ "$(dpkg-query -W -f='${Status}' fail2ban 2>/dev/null || true)" = "install ok installed" ] \
                || [ "$(dpkg-query -W -f='${Status}' python3-systemd 2>/dev/null || true)" = "install ok installed" ]; then
        "#;
    let test_script = format!(
        r#"
            dpkg-query() {{
                echo -n "install ok installed"; return 0;
            }}
            {equality_gate}
                echo "TRIGGERED"
            else
                echo "SKIPPED"
            fi
            "#
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(&test_script)
        .output()
        .unwrap();
    let result = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(
        result, "TRIGGERED",
        "planted equality must produce TRIGGERED on fully installed node (reversal proof)"
    );
}

#[test]
fn setup_script_provisions_gpg_keyring_atomically_with_validation_and_cleanup() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();

    assert!(
        s.contains("install -d -m 0755 /usr/share/keyrings"),
        "keyrings dir creation missing: {s}"
    );

    assert!(
        s.contains(r#"KEYRING_TMP="/usr/share/keyrings/sagernet.gpg.tmp"#),
        "temp file must be under /usr/share/keyrings: {s}"
    );

    assert!(
        s.contains(r#"trap 'rm -f "$KEYRING_TMP"' EXIT"#),
        "cleanup trap for KEYRING_TMP missing: {s}"
    );

    assert!(
        s.contains(r#"curl -fsSL https://sing-box.app/gpg.key"#)
            && s.contains(r#"gpg --dearmor --yes -o "$KEYRING_TMP""#),
        "gpg dearmor must write to KEYRING_TMP: {s}"
    );
    assert!(
        !s.contains("gpg --dearmor --yes -o /usr/share/keyrings/sagernet.gpg"),
        "must not directly dearmor into live keyring: {s}"
    );

    assert!(
        s.contains(r#"test -s "$KEYRING_TMP""#),
        "must validate KEYRING_TMP is non-empty: {s}"
    );

    assert!(
        s.contains(
            r#"gpg --no-default-keyring --keyring "$KEYRING_TMP" --list-keys >/dev/null 2>&1"#
        ),
        "must validate KEYRING_TMP parses as a valid keyring: {s}"
    );

    assert!(
        s.contains(r#"chmod 0644 "$KEYRING_TMP""#),
        "must chmod 0644 KEYRING_TMP: {s}"
    );

    assert!(
        s.contains(r#"mv "$KEYRING_TMP" /usr/share/keyrings/sagernet.gpg"#),
        "must atomically move KEYRING_TMP over live keyring: {s}"
    );

    assert!(
        s.contains("trap - EXIT"),
        "must disarm trap after successful atomic move: {s}"
    );

    let trap_pos = s
        .find(r#"trap 'rm -f "$KEYRING_TMP"' EXIT"#)
        .expect("trap pos");
    let curl_pos = s
        .find("curl -fsSL https://sing-box.app/gpg.key")
        .expect("curl pos");
    let test_s_pos = s.find(r#"test -s "$KEYRING_TMP""#).expect("test -s pos");
    let gpg_val_pos = s
        .find(r#"gpg --no-default-keyring --keyring "$KEYRING_TMP" --list-keys"#)
        .expect("gpg val pos");
    let chmod_pos = s.find(r#"chmod 0644 "$KEYRING_TMP""#).expect("chmod pos");
    let mv_pos = s
        .find(r#"mv "$KEYRING_TMP" /usr/share/keyrings/sagernet.gpg"#)
        .expect("mv pos");
    let untrap_pos = s.find("trap - EXIT").expect("untrap pos");

    assert!(trap_pos < curl_pos, "trap must be set BEFORE download");
    assert!(
        curl_pos < test_s_pos,
        "download must come before non-empty test"
    );
    assert!(
        test_s_pos < gpg_val_pos,
        "non-empty test must come before gpg parse test"
    );
    assert!(
        gpg_val_pos < chmod_pos,
        "gpg parse validation must come before chmod"
    );
    assert!(chmod_pos < mv_pos, "chmod must come before atomic mv");
    assert!(mv_pos < untrap_pos, "atomic mv must come before untrap");
}

#[test]
fn planted_reversal_gpg_keyring_transactional_failure_modes() {
    let temp_dir = std::env::temp_dir().join(format!("vpnctl-test-keyring-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let live_keyring = temp_dir.join("sagernet.gpg");
    std::fs::write(&live_keyring, b"original-valid-keyring").unwrap();
    let gnupg_home = temp_dir.join("gnupg");
    std::fs::create_dir_all(&gnupg_home).unwrap();
    std::fs::set_permissions(
        &gnupg_home,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();

    let script_empty = format!(
        r#"
            set -eu
            KEYRING_TMP="{temp_dir}/sagernet.gpg.tmp.$$"
            trap 'rm -f "$KEYRING_TMP"' EXIT
            touch "$KEYRING_TMP" # simulate empty download
            test -s "$KEYRING_TMP"
            gpg --no-default-keyring --keyring "$KEYRING_TMP" --list-keys >/dev/null 2>&1
            chmod 0644 "$KEYRING_TMP"
            mv "$KEYRING_TMP" "{live}"
            trap - EXIT
            "#,
        temp_dir = temp_dir.display(),
        live = live_keyring.display()
    );

    let out = std::process::Command::new("sh")
        .env("GNUPGHOME", &gnupg_home)
        .arg("-c")
        .arg(&script_empty)
        .output()
        .unwrap();

    assert!(!out.status.success(), "empty file must fail execution");
    assert_eq!(
        std::fs::read(&live_keyring).unwrap(),
        b"original-valid-keyring",
        "live keyring must remain untouched on empty download failure"
    );

    let leftover_tmp = std::fs::read_dir(&temp_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains(".tmp"));
    assert!(
        !leftover_tmp,
        "cleanup trap must remove temporary file on failure"
    );

    let script_corrupt = format!(
        r#"
            set -eu
            KEYRING_TMP="{temp_dir}/sagernet.gpg.tmp.$$"
            trap 'rm -f "$KEYRING_TMP"' EXIT
            echo "corrupt non-keyring data" > "$KEYRING_TMP"
            test -s "$KEYRING_TMP"
            gpg --no-default-keyring --keyring "$KEYRING_TMP" --list-keys >/dev/null 2>&1
            chmod 0644 "$KEYRING_TMP"
            mv "$KEYRING_TMP" "{live}"
            trap - EXIT
            "#,
        temp_dir = temp_dir.display(),
        live = live_keyring.display()
    );

    let out = std::process::Command::new("sh")
        .env("GNUPGHOME", &gnupg_home)
        .arg("-c")
        .arg(&script_corrupt)
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "corrupt keyring parse must fail execution"
    );
    assert_eq!(
        std::fs::read(&live_keyring).unwrap(),
        b"original-valid-keyring",
        "live keyring must remain untouched on corrupt keyring parse failure"
    );

    let leftover_tmp = std::fs::read_dir(&temp_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains(".tmp"));
    assert!(
        !leftover_tmp,
        "cleanup trap must remove temporary file on failure"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn firewall_open_script_opens_each_port_idempotently_guarded() {
    let script = firewall_open_script(&[("tcp", 443), ("udp", 8443), ("udp", 8444), ("udp", 8444)])
        .expect("non-empty ports yield a script");
    assert!(
        script.contains("command -v ufw"),
        "must guard on ufw presence: {script}"
    );
    assert!(script.ends_with("vpnctl_ufw allow tcp:443 udp:8443 udp:8444\n"));
    assert!(script.contains("LC_ALL=C /usr/bin/python3"));
}

#[test]
fn firewall_open_script_empty_ports_is_none() {
    assert!(
        firewall_open_script(&[]).is_none(),
        "no declared ports => no firewall step"
    );
}

#[test]
fn setup_script_retains_install_log_and_logrotate_steps() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(
        s.contains("apt-get install -y sing-box"),
        "sing-box install"
    );
    assert!(
        s.contains("install -o sing-box -g sing-box -m 0640 /dev/null /var/log/sing-box.log"),
        "log-file pre-create"
    );
    assert!(
            s.contains("[ -f /var/log/sing-box.log ] || install -o sing-box -g sing-box -m 0640 /dev/null /var/log/sing-box.log"),
            "log-file pre-create MUST be conditional (only-if-absent) — an unconditional `install /dev/null` re-create orphans sing-box's open log fd on every ensure_installed/update-kernels, breaking attribution"
        );
    assert!(
        s.contains("/etc/logrotate.d/sing-box"),
        "logrotate fragment"
    );
    assert!(s.contains("set -eu"), "fail-fast shell flags");
}

#[test]
fn sing_box_setup_script_gates_install_on_min_version() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(
        s.contains(r#"SB_STATUS=$(dpkg-query -W -f='${Status}' sing-box 2>/dev/null || true)"#)
            && s.contains(r#"[ "$SB_STATUS" != "install ok installed" ] && [ "$SB_STATUS" != "hold ok installed" ]"#),
        "only fully installed packages, including the managed hold, qualify for the binary check"
    );
    assert!(
        s.contains("[ ! -x /usr/bin/sing-box ]"),
        "gate must check for /usr/bin/sing-box executable: {s}"
    );
    assert!(
        s.contains(
            "CUR=$(/usr/bin/sing-box version 2>/dev/null | awk '/version/{print $3; exit}')"
        ),
        "version read must explicitly target /usr/bin/sing-box: {s}"
    );
    assert!(
        s.contains("dpkg --compare-versions"),
        "install must be gated on a dpkg version comparison, not bare presence: {s}"
    );
    assert!(
        s.contains(SING_BOX_MIN_VERSION),
        "the SING_BOX_MIN_VERSION floor ({SING_BOX_MIN_VERSION}) must appear in the rendered script: {s}"
    );
    assert!(
        s.contains(&format!("ge \"{SING_BOX_MIN_VERSION}\"")),
        "the floor must be the `ge` operand of the version compare: {s}"
    );
    assert!(
        !s.contains("if ! command -v sing-box"),
        "the bare-presence-only install gate must be gone: {s}"
    );
    assert!(
        s.contains(r#"if [ "$NEED" = 1 ]; then"#),
        "apt install must be reached via the version-aware NEED gate: {s}"
    );
    assert!(
        s.contains("REINSTALL=1") && s.contains("apt-get install -y --reinstall sing-box"),
        "missing canonical binary must force package reinstall: {s}"
    );
    assert!(
        s.contains("https://sing-box.app/gpg.key")
            && s.contains(r#"gpg --dearmor --yes -o "$KEYRING_TMP""#)
            && s.contains("deb.sagernet.org")
            && s.contains("apt-get install -y sing-box"),
        "SagerNet repo setup + apt install must be retained inside the gate: {s}"
    );
    assert!(
        s.contains("test -x /usr/bin/sing-box  # final assertion"),
        "the final `test -x /usr/bin/sing-box` assertion must remain: {s}"
    );
}

#[test]
fn sing_box_setup_script_gate_evaluation() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(s.contains("dpkg-query -W -f='${Status}' sing-box"));

    let gate_block = s
        .lines()
        .skip_while(|line| !line.contains("dpkg-query -W -f='${Status}' sing-box"))
        .take_while(|line| !line.trim().starts_with("if [ \"$NEED\" = 1 ]"))
        .collect::<Vec<_>>()
        .join("\n");

    let run_gate = |pkg_status: &str, usr_bin_exists: bool, usr_bin_ver: &str| -> String {
        let temp_dir =
            std::env::temp_dir().join(format!("vpnctl-test-gate-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let mock_bin = temp_dir.join("sing-box");
        if usr_bin_exists {
            let script = format!(
                "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version {usr_bin_ver}\"; exit 0; fi\nexit 0\n"
            );
            std::fs::write(&mock_bin, script).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&mock_bin, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
        } else {
            let _ = std::fs::remove_file(&mock_bin);
        }

        let mut gate_code = gate_block.clone();
        gate_code = gate_code.replace("/usr/bin/sing-box", &mock_bin.to_string_lossy());

        let test_script = format!(
            r#"
                dpkg() {{
                    if [ "$1" = "--compare-versions" ]; then
                        v1="$2"
                        op="$3"
                        v2="$4"
                        if [ "$v1" = "$v2" ]; then return 0; fi
                        awk -v v1="$v1" -v v2="$v2" 'BEGIN {{
                            n1 = split(v1, a1, /[.-]/);
                            n2 = split(v2, a2, /[.-]/);
                            n = (n1 > n2 ? n1 : n2);
                            for (i = 1; i <= n; i++) {{
                                d1 = (i <= n1 ? a1[i] + 0 : 0);
                                d2 = (i <= n2 ? a2[i] + 0 : 0);
                                if (d1 > d2) exit 0;
                                if (d1 < d2) exit 1;
                            }}
                            exit 0;
                        }}'
                        return $?
                    fi
                    return 1
                }}
                dpkg-query() {{
                    for arg in "$@"; do
                        if [ "$arg" = "sing-box" ]; then
                            if [ -n "{pkg_status}" ]; then echo -n "{pkg_status}"; return 0; else return 1; fi
                        fi
                    done
                    return 1
                }}
                NEED=0
                {gate_code}
                if [ "$NEED" = 1 ]; then
                    echo "TRIGGERED"
                else
                    echo "SKIPPED"
                fi
                "#,
            pkg_status = pkg_status,
            gate_code = gate_code,
        );

        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(&test_script)
            .output()
            .expect("failed to execute gate evaluation");
        let _ = std::fs::remove_dir_all(&temp_dir);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    assert_eq!(
        run_gate("install ok installed", true, SING_BOX_MIN_VERSION),
        "SKIPPED",
        "installed package at min version must skip apt"
    );
    assert_eq!(
        run_gate("install ok installed", true, "1.15.0"),
        "SKIPPED",
        "installed package above min version must skip apt"
    );

    assert_eq!(
        run_gate("hold ok installed", true, SING_BOX_VPNCTL_VERSION),
        "SKIPPED",
        "redeploy of our managed build must not run apt"
    );
    for (status, exists, version) in [
        ("hold ok installed", true, "1.13.7"),
        ("hold ok installed", false, ""),
        ("hold ok half-installed", true, "1.15.0"),
        ("hold reinstreq installed", true, "1.15.0"),
    ] {
        assert_eq!(run_gate(status, exists, version), "TRIGGERED");
    }

    assert_eq!(
        run_gate("", true, "1.15.0"),
        "TRIGGERED",
        "unregistered package state must trigger apt even if executable exists"
    );

    assert_eq!(
        run_gate("install ok installed", false, ""),
        "TRIGGERED",
        "missing /usr/bin/sing-box must trigger apt"
    );

    assert_eq!(
        run_gate("install ok installed", true, "1.13.7"),
        "TRIGGERED",
        "installed package below floor version must trigger apt upgrade"
    );

    assert_eq!(
        run_gate("install ok half-installed", true, "1.15.0"),
        "TRIGGERED",
        "half-installed package state must trigger apt"
    );
    assert_eq!(
        run_gate("deinstall ok config-files", true, "1.15.0"),
        "TRIGGERED",
        "config-files package state must trigger apt"
    );
}

#[test]
fn sing_box_setup_script_verifies_floor_after_install() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    assert!(
        s.matches("dpkg --compare-versions").count() >= 2,
        "must re-compare the installed version against the floor AFTER apt install: {s}"
    );
    assert!(
        s.matches(&format!("ge \"{SING_BOX_MIN_VERSION}\"")).count() >= 2,
        "the post-install re-check must compare against the same floor: {s}"
    );
    let apt_at = s
        .find("apt-get install -y sing-box")
        .expect("apt install of sing-box must be present");
    let tail = &s[apt_at..];
    assert!(
        tail.contains("dpkg --compare-versions"),
        "the floor re-check must come AFTER the apt install: {s}"
    );
    assert!(
        tail.contains("exit 1"),
        "a failed post-install floor check must abort the deploy with exit 1: {s}"
    );
    assert!(
        tail.contains("/usr/bin/sing-box version"),
        "the re-check must specifically test /usr/bin/sing-box: {s}"
    );
    assert!(
        s.contains("floor unreachable from this repo"),
        "the abort diagnostic must explain the floor-unreachable cause: {s}"
    );
}

#[test]
fn logrotate_fragment_uses_copytruncate_without_create() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    let start = s
        .find("/var/log/sing-box.log {")
        .expect("logrotate heredoc opening brace not found");
    let fragment = &s[start..];
    let end = fragment
        .find('}')
        .expect("logrotate heredoc closing brace not found");
    let fragment = &fragment[..end];
    assert!(
        fragment.contains("copytruncate"),
        "logrotate fragment must use copytruncate: {fragment}"
    );
    assert!(
        fragment.contains("compressoptions -1") && !fragment.contains("delaycompress"),
        "an immediate rotation must reclaim space without expensive default compression: {fragment}"
    );
    assert!(
        !fragment.contains("create "),
        "logrotate fragment must NOT carry a `create` directive (orphans sing-box's fd): {fragment}"
    );
}

#[test]
fn logrotate_fragment_uses_root_su_and_visible_errors() {
    let s = SING_BOX_SETUP_SCRIPT.as_str();
    let start = s
        .find("/var/log/sing-box.log {")
        .expect("logrotate heredoc opening brace not found");
    let fragment = &s[start..];
    let end = fragment
        .find('}')
        .expect("logrotate heredoc closing brace not found");
    let fragment = &fragment[..end];
    assert!(
        fragment.contains("su root root") && !fragment.contains("su sing-box"),
        "logrotate must satisfy group-writable /var/log without dropping privileges: {fragment}"
    );
    assert!(
        s.contains("logrotate -d /etc/logrotate.conf >/dev/null\n"),
        "must validate the global logrotate.conf include graph: {s}"
    );
    assert!(
        s.contains("logrotate /etc/logrotate.d/sing-box\n"),
        "deploy must immediately rotate an already-oversized log: {s}"
    );
    assert!(
        !s.contains("logrotate -d /etc/logrotate.conf >/dev/null 2>&1"),
        "validation must NOT suppress stderr: {s}"
    );
    assert!(
        s.contains("rm -f /etc/logrotate.d/sing-box.bak"),
        "must clean stale .bak backups from the parsed logrotate dir: {s}"
    );
    assert!(
        s.contains("sing-box.bak.*"),
        "must clean dateext-style sing-box.bak.<date> duplicates: {s}"
    );
    assert!(
        s.contains("sing-box.dpkg-old"),
        "must clean dpkg conffile backups: {s}"
    );
}

#[test]
fn render_config_keeps_existing_top_level_keys() {
    let s = dummy_server();
    let secrets = HashMap::new();
    let ctx = dummy_ctx(&s, &secrets);
    let bytes = SingBox::new().render_config(&ctx, &[], &[]).unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(v["log"].is_object(), "log block missing");
    assert!(v["dns"].is_object(), "explicit upstream dns block missing");
    assert_eq!(v["dns"]["final"], "dns-cf");
    assert_eq!(v["dns"]["strategy"], "prefer_ipv4");
    assert_eq!(v["route"]["default_domain_resolver"], "dns-cf");
    assert!(v["inbounds"].is_array(), "inbounds array missing");
    let out = v["outbounds"].as_array().unwrap();
    assert_eq!(out.len(), 2, "outbounds should be [direct, block]");
    assert_eq!(out[0]["type"], "direct");
    assert_eq!(out[1]["type"], "block");
}

fn make_config(uuids: &[&str]) -> Vec<u8> {
    let users: Vec<Value> = uuids
        .iter()
        .map(|u| {
            serde_json::json!({
                "name": "u",
                "uuid": u,
                "flow": "xtls-rprx-vision",
            })
        })
        .collect();
    let cfg = serde_json::json!({
        "inbounds": [
            { "type": "vless", "users": users }
        ]
    });
    serde_json::to_vec(&cfg).unwrap()
}

#[test]
fn extract_user_uuids_finds_every_uuid_across_inbounds() {
    let cfg = serde_json::json!({
        "inbounds": [
            { "type": "vless", "users": [
                {"uuid": "aaa", "name": "a"},
                {"uuid": "bbb", "name": "b"},
            ]},
            { "type": "tuic", "users": [{"uuid": "ccc", "password": "x"}] },
            { "type": "trojan", "users": [{"password": "no-uuid-here"}] },
        ]
    });
    let bytes = serde_json::to_vec(&cfg).unwrap();
    let got = extract_user_uuids(&bytes).unwrap();
    let expected: std::collections::HashSet<String> = ["aaa", "bbb", "ccc"]
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn extract_user_uuids_returns_empty_on_no_inbounds() {
    let bytes = b"{}".to_vec();
    let got = extract_user_uuids(&bytes).unwrap();
    assert!(got.is_empty());
}

#[test]
fn extract_user_uuids_returns_err_on_invalid_json() {
    let bytes = b"not json".to_vec();
    assert!(extract_user_uuids(&bytes).is_err());
}

#[test]
fn live_config_user_uuids_returns_sorted_set() {
    let cfg = serde_json::json!({
        "inbounds": [
            { "type": "vless", "users": [
                {"uuid": "ccc"},
                {"uuid": "aaa"},
                {"uuid": "bbb"},
            ]},
        ]
    });
    let bytes = serde_json::to_vec(&cfg).unwrap();
    let got = live_config_user_uuids(&bytes);
    let order: Vec<&String> = got.iter().collect();
    assert_eq!(order, vec!["aaa", "bbb", "ccc"]);
}

#[test]
fn existing_native_inbounds_require_config_reconciliation_and_protect_user_uuids() {
    let uuid = "01234567-2222-4333-8444-555555555555";
    for protocol in ["trusttunnel", "mieru"] {
        let config = json!({"inbounds": [
            {"type": protocol, "users": [{"username": "tester", "password": uuid}]}
        ]});
        let bytes = serde_json::to_vec(&config).unwrap();
        assert!(contains_trusttunnel_or_mieru(&bytes).unwrap());
        assert_eq!(live_config_user_uuids(&bytes), [uuid.to_string()].into());
    }
    assert!(!contains_trusttunnel_or_mieru(br#"{"inbounds":[{"type":"vmess"}]}"#).unwrap());
}

#[tokio::test]
async fn empty_deploy_reconciliation_fails_for_unreadable_or_invalid_live_config() {
    let ssh = vpnctl_ssh::MockTransport::new();
    // No usable stdout means the live config could not be inspected.
    assert!(SingBox::has_live_trusttunnel_or_mieru(&ssh).await.is_err());
    ssh.expect(LIVE_CONFIG_PROBE, r#"{"inbounds":null}"#);
    assert!(SingBox::has_live_trusttunnel_or_mieru(&ssh).await.is_err());
    ssh.expect(LIVE_CONFIG_PROBE, "{}");
    assert!(!SingBox::has_live_trusttunnel_or_mieru(&ssh).await.unwrap());
    ssh.expect(LIVE_CONFIG_PROBE, r#"{"inbounds":[{"type":"mieru"}]}"#);
    assert!(SingBox::has_live_trusttunnel_or_mieru(&ssh).await.unwrap());
}

#[test]
fn live_config_user_uuids_empty_on_unparseable_bytes() {
    assert!(live_config_user_uuids(b"not json").is_empty());
    assert!(live_config_user_uuids(b"{}").is_empty());
}

#[test]
fn user_uuid_diff_cases() {
    let cases = [
        (
            make_config(&["a", "b"]),
            make_config(&["a", "b", "c"]),
            None,
        ),
        (
            make_config(&["a", "b", "c"]),
            make_config(&["a", "c"]),
            Some("b"),
        ),
        (
            make_config(&[
                "f1c70219-0d27-4d9a-a145-0ffa00000e02",
                "f1c70219-0d27-4d9a-a145-0ffa00000e01",
            ]),
            make_config(&["f1c70219-0d27-4d9a-a145-0ffa00000e02"]),
            Some("f1c70219-0d27-4d9a-a145-0ffa00000e01"),
        ),
        (
            b"{\"inbounds\":[]}".to_vec(),
            make_config(&["a", "b"]),
            None,
        ),
    ];
    for (old, new, removed) in cases {
        let lost = user_uuid_diff(&old, &new).unwrap();
        match removed {
            None => assert!(lost.is_empty(), "lost: {lost:?}"),
            Some(uuid) => {
                assert_eq!(lost.len(), 1, "lost: {lost:?}");
                assert!(lost.contains(uuid), "lost: {lost:?}");
            }
        }
    }
}

fn cfg_with_inbound_ports(ports: &[u16]) -> Vec<u8> {
    let inbounds: Vec<serde_json::Value> = ports
        .iter()
        .map(|p| serde_json::json!({"type": "vless", "listen_port": p}))
        .collect();
    serde_json::to_vec(&serde_json::json!({"inbounds": inbounds})).unwrap()
}

#[test]
fn reserved_ports_validation_matrix() {
    let cases = [
        (
            "empty reserved list is noop",
            cfg_with_inbound_ports(&[443, 8443]),
            vec![],
            None,
        ),
        (
            "disjoint reserved ports pass",
            cfg_with_inbound_ports(&[8443, 2083]),
            vec![443],
            None,
        ),
        (
            "intersection blocks",
            cfg_with_inbound_ports(&[443, 8443]),
            vec![443],
            Some("443"),
        ),
        (
            "multiple collisions listed",
            cfg_with_inbound_ports(&[443, 2053, 2096, 8443]),
            vec![443, 2053, 2096],
            Some("[443, 2053, 2096]"),
        ),
        (
            "malformed config fails closed",
            b"not-json".to_vec(),
            vec![443],
            Some("parse"),
        ),
        (
            "no inbounds array is safe",
            serde_json::to_vec(&serde_json::json!({"outbounds": []})).unwrap(),
            vec![443],
            None,
        ),
        (
            "listen_port missing is safe",
            serde_json::to_vec(&serde_json::json!({
                "inbounds": [{"type": "vless"}, {"type": "tuic", "listen_port": 8443}]
            }))
            .unwrap(),
            vec![443],
            None,
        ),
        (
            "listen_port non-u16 skipped",
            serde_json::to_vec(&serde_json::json!({
                "inbounds": [{"listen_port": 999_999}, {"listen_port": 443}]
            }))
            .unwrap(),
            vec![443],
            Some("443"),
        ),
    ];
    for (name, cfg, reserved, expected_error) in cases {
        match expected_error {
            None => assert!(
                validate_config_excludes_ports(&cfg, &reserved).is_ok(),
                "{name}"
            ),
            Some(needle) => {
                let err = validate_config_excludes_ports(&cfg, &reserved).expect_err(name);
                let msg = err.to_string();
                assert!(msg.contains(needle), "{name}: {msg}");
            }
        }
    }
}

#[test]
fn apply_script_snapshots_live_config_before_swap() {
    let s = sing_box_apply_script();
    let cp = s
        .find("cp -a /etc/sing-box/config.json /etc/sing-box/config.json.bak")
        .expect("snapshot cp -a to .bak missing");
    let mv = s
        .find("mv /etc/sing-box/config.json.new /etc/sing-box/config.json")
        .expect("atomic swap mv missing");
    assert!(cp < mv, "snapshot must come BEFORE the atomic swap");
    assert!(
        s.contains("if [ -f /etc/sing-box/config.json ]; then"),
        "snapshot must be guarded on the live config existing: {s}"
    );
}

#[test]
fn apply_script_restores_bak_on_is_active_failure() {
    let s = sing_box_apply_script();
    let journal = s
        .find("journalctl -u sing-box")
        .expect("diagnostics dump missing");
    let restore = s
        .find("mv /etc/sing-box/config.json.bak /etc/sing-box/config.json")
        .expect("restore mv from .bak missing");
    let exit1 = s.rfind("exit 1").expect("failure exit missing");
    assert!(
        journal < restore && restore < exit1,
        "restore must run on the failure branch, after diagnostics, before exit 1"
    );
    let restart_after_restore = s[restore..exit1].contains("systemctl reload-or-restart sing-box");
    assert!(
        restart_after_restore,
        "restore branch must reload-or-restart back to the good config"
    );
    assert!(
        s[restore..exit1].contains("sing-box.vpnctl-prev")
            && s[restore..exit1].contains("singbox-stats-helper.prev")
            && s[restore..exit1].contains("sing-box.rollback-new")
            && s[restore..exit1].contains("singbox-stats-helper.rollback-new"),
        "a Stats health failure must atomically restore the previous managed pair"
    );
    assert!(
        s[restore..exit1].contains("|| true"),
        "restore steps must be `|| true`-guarded so the branch always reaches exit 1"
    );
}

#[test]
fn apply_script_cleans_up_bak_on_success() {
    let s = sing_box_apply_script();
    assert!(
        s.contains("rm -f /etc/sing-box/config.json.bak"),
        "success path must clean up the .bak snapshot: {s}"
    );
    assert!(
        s.contains("singbox-stats-helper --timeout 2s"),
        "success requires the loopback Stats API, not only systemd active"
    );
}

#[tokio::test]
async fn open_firewall_uses_effective_listen_ports() {
    #[derive(Debug, Default)]
    struct Recording {
        scripts: std::sync::Mutex<Vec<String>>,
    }
    #[async_trait::async_trait]
    impl vpnctl_core::SshTransport for Recording {
        async fn exec(&self, cmd: &str) -> vpnctl_core::Result<String> {
            self.scripts.lock().unwrap().push(cmd.to_string());
            Ok(String::new())
        }
        async fn exec_unprivileged(&self, cmd: &str) -> vpnctl_core::Result<String> {
            self.exec(cmd).await
        }
        async fn upload(&self, _path: &str, _content: &[u8]) -> vpnctl_core::Result<()> {
            Ok(())
        }
        async fn read_file(&self, _path: &str) -> vpnctl_core::Result<Vec<u8>> {
            Ok(Vec::new())
        }
    }

    let s = dummy_server();
    let mut secrets = HashMap::new();
    secrets.insert("vless.listen_port".to_string(), "8443".to_string());
    let ctx = dummy_ctx(&s, &secrets);
    let ssh = Recording::default();
    let reality = vpnctl_protocols::VlessReality::new();
    let protocols: Vec<&dyn vpnctl_core::Protocol> = vec![&reality];

    SingBox::new()
        .open_firewall(&ssh, &ctx, &protocols)
        .await
        .unwrap();

    let scripts = ssh.scripts.lock().unwrap();
    assert_eq!(scripts.len(), 1, "exactly one ufw script expected");
    let script = &scripts[0];
    assert!(
        script.ends_with("vpnctl_ufw allow tcp:8443\n"),
        "override port must be opened: {script}"
    );
    assert!(
        !script.contains(" tcp:443"),
        "static default must NOT be opened once overridden: {script}"
    );
}

#[test]
fn is_artifact_up_to_date_detects_matching_and_mismatching_node_state() {
    use super::is_artifact_up_to_date;

    let sb = "72a65339089f9f41a05d746f03c2ee0105878a91a373295a0fae2af07cd2b7d4";
    let sh = "adfcc59728309f6e5bda548d402b3284fe97bdd9216b04933d1b97b4a2531ddc";

    let valid_output = format!(
        "{sb}  /usr/bin/sing-box\n{sh}  /usr/local/libexec/vpnctl/singbox-stats-helper\nactive\n"
    );
    assert!(
        is_artifact_up_to_date(&valid_output, sb, sh),
        "must be up to date when both checksums match and service is active"
    );

    let mismatched_sb = format!(
        "different_sha  /usr/bin/sing-box\n{sh}  /usr/local/libexec/vpnctl/singbox-stats-helper\nactive\n"
    );
    assert!(
        !is_artifact_up_to_date(&mismatched_sb, sb, sh),
        "must not be up to date when sing-box binary sha differs"
    );

    let mismatched_sh = format!(
        "{sb}  /usr/bin/sing-box\ndifferent_sh  /usr/local/libexec/vpnctl/singbox-stats-helper\nactive\n"
    );
    assert!(
        !is_artifact_up_to_date(&mismatched_sh, sb, sh),
        "must not be up to date when stats-helper sha differs"
    );

    let inactive_service = format!(
        "{sb}  /usr/bin/sing-box\n{sh}  /usr/local/libexec/vpnctl/singbox-stats-helper\ninactive\n"
    );
    assert!(
        !is_artifact_up_to_date(&inactive_service, sb, sh),
        "must not be up to date when service is inactive"
    );

    assert!(
        !is_artifact_up_to_date("", sb, sh),
        "empty output must fail safely"
    );
    assert!(
        !is_artifact_up_to_date("error: command not found", sb, sh),
        "error output must fail safely"
    );
}

fn users_config(uuids: &[&str]) -> Vec<u8> {
    let users: Vec<Value> = uuids
        .iter()
        .map(|uuid| serde_json::json!({ "uuid": uuid, "name": uuid }))
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "inbounds": [{ "type": "vless", "tag": "vless-in", "users": users }]
    }))
    .unwrap()
}

#[tokio::test]
async fn apply_allows_removing_uuid_known_to_inventory() {
    let ssh = vpnctl_ssh::MockTransport::new();
    ssh.upload(
        "/etc/sing-box/config.json",
        &users_config(&["keep", "disabled"]),
    )
    .await
    .unwrap();
    let new = users_config(&["keep"]);
    let known: HashSet<String> = ["keep", "disabled"].into_iter().map(String::from).collect();

    SingBox::new()
        .apply_config_with_known_users(&ssh, &new, &known)
        .await
        .expect("disabling an inventory user must deploy");
    assert_eq!(ssh.uploaded("/etc/sing-box/config.json.new"), Some(new));
}

#[tokio::test]
async fn apply_refuses_removing_uuid_unknown_to_inventory() {
    let ssh = vpnctl_ssh::MockTransport::new();
    ssh.upload(
        "/etc/sing-box/config.json",
        &users_config(&["keep", "disabled", "foreign"]),
    )
    .await
    .unwrap();
    let new = users_config(&["keep"]);
    let known: HashSet<String> = ["keep", "disabled"].into_iter().map(String::from).collect();

    let err = SingBox::new()
        .apply_config_with_known_users(&ssh, &new, &known)
        .await
        .expect_err("a UUID never known to inventory must stay protected");
    let msg = err.to_string();
    assert!(msg.contains("REMOVE 1 user UUID"), "{msg}");
    assert!(!msg.contains("foreign"), "{msg}");
    assert!(!msg.contains("\"disabled\""), "{msg}");
    assert_eq!(ssh.uploaded("/etc/sing-box/config.json.new"), None);
}

#[tokio::test]
async fn plain_apply_keeps_strict_guard() {
    let ssh = vpnctl_ssh::MockTransport::new();
    ssh.upload("/etc/sing-box/config.json", &users_config(&["a", "b"]))
        .await
        .unwrap();

    let err = SingBox::new()
        .apply_config(&ssh, &users_config(&["a"]))
        .await
        .expect_err("apply_config without inventory knowledge must refuse removals");
    assert!(err.to_string().contains("REMOVE 1 user UUID"));
}

#[test]
fn apply_script_restart_failure_reaches_rollback() {
    let s = sing_box_apply_script();
    let restart = s
        .find("systemctl reload-or-restart sing-box")
        .expect("restart step");
    let line = s[restart..].lines().next().unwrap_or_default();
    assert!(
        line.trim_end().ends_with("|| restart_rc=$?"),
        "under set -eu a failed restart must not skip the .bak rollback: {line}"
    );
}

fn managed_install_fixture(root: &std::path::Path, binary: &str, helper: &str) -> String {
    let stage = root.join("upload-stage");
    std::fs::create_dir(&stage).unwrap();
    std::fs::write(stage.join("sing-box"), binary).unwrap();
    std::fs::write(stage.join("singbox-stats-helper"), helper).unwrap();
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    std::fs::create_dir_all(root.join("run/lock")).unwrap();
    install_managed_artifacts_script(
        stage.to_str().unwrap(),
        &format!("{:x}", Sha256::digest(binary.as_bytes())),
        &format!("{:x}", Sha256::digest(helper.as_bytes())),
    )
    .replace(
        "/usr/local/libexec",
        &format!("{}/usr/local/libexec", root.display()),
    )
    .replace(
        "/usr/bin/sing-box",
        &format!("{}/usr/bin/sing-box", root.display()),
    )
    .replace("/run/lock", &format!("{}/run/lock", root.display()))
    .replace("-o root -g root ", "")
}

#[test]
fn managed_install_verifies_both_digests_before_executing_or_replacing_artifacts() {
    for corrupt in ["sing-box", "singbox-stats-helper"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let binary = "#!/bin/sh\ntouch \"$TEST_ROOT/executed\"\necho with_v2ray_api\n";
        let script = managed_install_fixture(root, binary, "fixture helper");
        let stage = root.join("upload-stage");
        std::fs::write(stage.join(corrupt), format!("{binary}\n# changed")).unwrap();
        let live = root.join("usr/bin/sing-box");
        std::fs::write(&live, b"OLD").unwrap();
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .env("TEST_ROOT", root)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("SHA-256 verification failed"));
        assert!(!root.join("executed").exists());
        assert!(!stage.exists());
        assert_eq!(std::fs::read(&live).unwrap(), b"OLD");
        assert_eq!(
            std::fs::read_dir(root.join("usr/local/libexec/vpnctl"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn managed_install_cleans_both_staging_directories_on_signals() {
    for signal in ["HUP", "INT", "TERM"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let script = managed_install_fixture(root, "fixture binary", "fixture helper");
        let script =
            format!("chmod() {{ command chmod \"$@\"; kill -s {signal} \"$$\"; }}\n{script}");
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{signal}: {output:?}");
        assert!(!root.join("upload-stage").exists());
        assert_eq!(
            std::fs::read_dir(root.join("usr/local/libexec/vpnctl"))
                .unwrap()
                .count(),
            0
        );
    }
}

#[test]
fn managed_install_restarts_active_vlessws_and_rolls_back_on_failure() {
    use std::os::unix::fs::PermissionsExt;

    for (active, fail_restart) in [(false, false), (true, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let live = root.join("usr/bin/sing-box");
        let old = "#!/bin/sh\necho old-with_v2ray_api\n";
        let new = "#!/bin/sh\necho new-with_v2ray_api\n";
        let script = managed_install_fixture(root, new, "fixture helper");
        std::fs::write(&live, old).unwrap();
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o755)).unwrap();
        let log = root.join("systemctl.log");
        let failed = root.join("restart-failed");
        let mocks = format!(
            r#"
            systemctl() {{
                echo "$*" >> '{log}'
                if [ "$1" = is-active ] && [ "$3" = caddy-vlessws ]; then
                    return {active_status}
                fi
                if [ "$1" = restart ] && [ "$2" = caddy-vlessws ] \
                    && [ '{fail_restart}' = true ] && [ ! -f '{failed}' ]; then
                    touch '{failed}'
                    return 1
                fi
                return 0
            }}
            apt-mark() {{ :; }}
            "#,
            log = log.display(),
            failed = failed.display(),
            active_status = if active { 0 } else { 3 },
        );
        let output = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!("{mocks}\n{script}"))
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            !fail_restart,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&live).unwrap(),
            if fail_restart { old } else { new }
        );
        assert!(!root.join("upload-stage").exists());
        assert!(
            std::fs::read_dir(root.join("usr/local/libexec/vpnctl"))
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".artifact-stage."))
        );
        let commands = std::fs::read_to_string(log).unwrap();
        let restarts = commands
            .lines()
            .filter(|line| *line == "restart caddy-vlessws")
            .count();
        assert_eq!(restarts, if fail_restart { 2 } else { usize::from(active) });
    }
}

#[tokio::test]
async fn ensure_installed_refuses_non_amd64_before_mutating_node() {
    #[derive(Debug)]
    struct ArchOnlyTransport(&'static str);

    #[async_trait::async_trait]
    impl SshTransport for ArchOnlyTransport {
        async fn exec(&self, cmd: &str) -> Result<String> {
            assert_eq!(cmd, "uname -m");
            Ok(self.0.into())
        }
        async fn exec_unprivileged(&self, _: &str) -> Result<String> {
            panic!("must not execute node mutations");
        }
        async fn upload(&self, _: &str, _: &[u8]) -> Result<()> {
            panic!("must not upload amd64 artifacts");
        }
        async fn read_file(&self, _: &str) -> Result<Vec<u8>> {
            panic!("must not read node files");
        }
    }

    for arch in ["aarch64", "armv7l", "riscv64", ""] {
        let err = SingBox::new()
            .ensure_installed(&ArchOnlyTransport(arch))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("stats helper is linux/amd64"),
            "{err}"
        );
    }
}

#[test]
fn apply_script_validation_failure_removes_private_staging() {
    let script = sing_box_apply_script();
    crate::staging_tests::assert_validation_failure_removes_staging(
        script,
        "/etc/sing-box/config.json.new",
        "/etc/sing-box/config.json",
        "/usr/bin/sing-box",
    );
    assert!(script.contains("chown sing-box:sing-box /etc/sing-box/config.json"));
    assert!(script.contains("chmod 0640 /etc/sing-box/config.json"));
}

#[test]
fn managed_install_starts_and_verifies_inactive_service_with_unchanged_binary() {
    use std::os::unix::fs::PermissionsExt;

    for (initially_active, start_status, verify_status) in
        [(true, 0, 0), (false, 0, 0), (false, 1, 0), (false, 0, 1)]
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let live = root.join("usr/bin/sing-box");
        let binary = "#!/bin/sh\necho with_v2ray_api\n";
        let script = managed_install_fixture(root, binary, "fixture helper");
        std::fs::write(&live, binary).unwrap();
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o755)).unwrap();
        let log = root.join("systemctl.log");
        let mocks = format!(
            r#"
            started=0
            systemctl() {{
                echo "$*" >> '{log}'
                case "$*" in
                    'is-active --quiet caddy-vlessws') return 3 ;;
                    'is-active --quiet sing-box')
                        if [ "$started" = 1 ]; then return {verify_status}; fi
                        return {initial_status} ;;
                    'start sing-box') started=1; return {start_status} ;;
                    'restart sing-box') return 0 ;;
                    *) return 99 ;;
                esac
            }}
            apt-mark() {{ :; }}
            "#,
            log = log.display(),
            initial_status = if initially_active { 0 } else { 3 },
        );
        let output = std::process::Command::new("bash")
            .args(["-c", &format!("{mocks}\n{script}")])
            .output()
            .unwrap();
        let success = start_status == 0 && verify_status == 0;
        assert_eq!(output.status.success(), success, "{output:?}");
        assert_eq!(std::fs::read_to_string(&live).unwrap(), binary);
        let commands = std::fs::read_to_string(log).unwrap();
        assert_eq!(
            commands.lines().any(|line| line == "start sing-box"),
            !initially_active
        );
        assert_eq!(
            commands.lines().any(|line| line == "restart sing-box"),
            !success
        );
        if !initially_active && start_status == 0 {
            let start = commands.find("start sing-box").unwrap();
            assert!(commands[start..].contains("is-active --quiet sing-box"));
        }
    }
}

#[test]
fn per_user_speed_renders_bits_and_exact_amnezia_peer_addresses() {
    let users = [User {
        id: UserId("sample-user".into()),
        uuid: String::new(),
        tuic_password: None,
        wireguard_pubkey: Some("fixture-public-key".into()),
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }];
    let endpoints = [json!({
        "tag": "awg3-in",
        "peers": [{
            "public_key": "fixture-public-key",
            "allowed_ips": ["10.73.0.2/32", "fd73:73::2/128"],
        }],
    })];

    let secrets = HashMap::from([(USER_BANDWIDTH_KEY.into(), "40".into())]);
    let config = bandwidth::render_user_bandwidth(&secrets, &endpoints, &users)
        .unwrap()
        .unwrap();
    assert_eq!(
        config,
        json!({
            "bits_per_second": 40_000_000,
            "wireguard_peers": {"awg3-in": {"10.73.0.2": "sample-user", "fd73:73::2": "sample-user"}},
        })
    );
    assert!(bandwidth::render_user_bandwidth(&secrets, &endpoints, &[]).is_err());

    let mut tiered = secrets.clone();
    tiered.insert(
        USER_BANDWIDTH_OVERRIDES_KEY.into(),
        r#"{"sample-user":80,"ungranted":160}"#.into(),
    );
    let config = bandwidth::render_user_bandwidth(&tiered, &endpoints, &users)
        .unwrap()
        .unwrap();
    assert_eq!(
        config["user_bits_per_second"],
        json!({"sample-user": 80_000_000})
    );
    assert_eq!(config["bits_per_second"], 40_000_000);

    let invalid = HashMap::from([(USER_BANDWIDTH_KEY.into(), "4001".into())]);
    assert!(bandwidth::render_user_bandwidth(&invalid, &[], &[]).is_err());
    let unlimited = HashMap::from([(USER_BANDWIDTH_KEY.into(), "0".into())]);
    assert!(
        bandwidth::render_user_bandwidth(&unlimited, &[], &[])
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn per_user_speed_requires_a_compatible_node_before_staging() {
    let ssh = vpnctl_ssh::MockTransport::new();
    let kernel = SingBox::new();
    let server = dummy_server();
    let secrets = HashMap::from([(USER_BANDWIDTH_KEY.into(), "40".into())]);
    let config = kernel
        .render_config(&dummy_ctx(&server, &secrets), &[], &[])
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&config).unwrap()["route"]["vpnctl_user_bandwidth"]["bits_per_second"],
        40_000_000
    );
    let err = kernel.apply_config(&ssh, &config).await.unwrap_err();
    assert!(err.to_string().contains("Update the managed kernel"));
    assert_eq!(ssh.uploaded("/etc/sing-box/config.json.new"), None);

    ssh.expect(
        bandwidth::VERIFY_USER_BANDWIDTH_SUPPORT,
        "vpnctl-user-bandwidth-supported\n",
    );
    ssh.expect(sing_box_apply_script(), "");
    kernel.apply_config(&ssh, &config).await.unwrap();
    assert_eq!(ssh.uploaded("/etc/sing-box/config.json.new"), Some(config));
}

#[tokio::test]
async fn tier_speed_refuses_a_kernel_that_only_supports_the_uniform_limit() {
    let ssh = vpnctl_ssh::MockTransport::new();
    let config = br#"{"route":{"vpnctl_user_bandwidth":{"bits_per_second":40000000,"user_bits_per_second":{"fixture":80000000}}}}"#;
    ssh.expect(
        bandwidth::VERIFY_USER_BANDWIDTH_SUPPORT,
        "vpnctl-user-bandwidth-supported\n",
    );
    let kernel = SingBox::new();
    assert!(kernel.apply_config(&ssh, config).await.is_err());
    assert_eq!(ssh.uploaded("/etc/sing-box/config.json.new"), None);

    ssh.expect(
        bandwidth::VERIFY_USER_BANDWIDTH_OVERRIDES_SUPPORT,
        "vpnctl-user-bandwidth-supported\n",
    );
    ssh.expect(sing_box_apply_script(), "");
    kernel.apply_config(&ssh, config).await.unwrap();
    assert_eq!(
        ssh.uploaded("/etc/sing-box/config.json.new"),
        Some(config.to_vec())
    );
}

#[cfg(unix)]
#[test]
fn tier_probe_requires_enforcement_not_just_config_acceptance() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("fixture-sing-box");
    std::fs::write(
        &binary,
        r#"#!/bin/sh
config=$(cat)
case "$VPNCTL_TEST_KERNEL_MODE" in
    legacy-ignores) exit 0 ;;
    legacy-strict) exit 1 ;;
esac
case "$config" in
    *'"fixture":1}'*)
        if [ "$VPNCTL_TEST_KERNEL_MODE" = current ]; then
            printf '%s\n' 'vpnctl_user_bandwidth.user_bits_per_second must be at least 8' >&2
        else
            printf '%s\n' 'unrelated validation error' >&2
        fi
        exit 1 ;;
    *) exit 0 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let script = bandwidth::VERIFY_USER_BANDWIDTH_OVERRIDES_SUPPORT
        .replace("/usr/bin/sing-box", "\"$VPNCTL_TEST_SING_BOX\"");
    for (mode, supported) in [
        ("legacy-ignores", false),
        ("legacy-strict", false),
        ("wrong-error", false),
        ("current", true),
    ] {
        let result = std::process::Command::new("sh")
            .args(["-c", &script])
            .env("VPNCTL_TEST_SING_BOX", &binary)
            .env("VPNCTL_TEST_KERNEL_MODE", mode)
            .output()
            .unwrap();
        assert_eq!(result.status.success(), supported, "{mode}");
        assert_eq!(
            result.stdout,
            if supported {
                b"vpnctl-user-bandwidth-supported\n".as_slice()
            } else {
                b""
            },
            "{mode}"
        );
    }
}

#[test]
fn centos9_preflight_requires_prepared_unmanaged_sing_box() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let binary = root.join("sing-box");
    let work = root.join("work");
    std::fs::create_dir(&work).unwrap();
    std::fs::write(
        &binary,
        r#"#!/bin/sh
[ "$1" = version ] || exit 1
echo "sing-box version $VERSION"
[ "$FAIL" != api ] || exit 0
echo "Tags: with_grpc,with_v2ray_api,with_quic"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let release = root.join("os-release");
    std::fs::write(&release, "ID=\"centos\"\nVERSION_ID=\"9\"\n").unwrap();
    // Exercise the real setup branch up to the shared TLS provisioning.
    let setup = SING_BOX_SETUP_SCRIPT
        .split_once(SING_BOX_TLS_PROVISION_SCRIPT)
        .unwrap()
        .0
        .replace("/etc/os-release", release.to_str().unwrap())
        .replace("/usr/bin/sing-box", binary.to_str().unwrap())
        .replace("/var/lib/sing-box", work.to_str().unwrap())
        .replace("/etc/sing-box", root.join("config").to_str().unwrap());
    let mocks = r#"
        systemctl() { [ "$*" = "cat sing-box" ] && [ "$FAIL" != unit ]; }
        getent() { [ "$2" = sing-box ] && [ "$FAIL" != "$1" ]; }
        stat() { if [ "$FAIL" = permissions ]; then echo 0:777; else echo 0:755; fi; }
        rpm() {
            if [ "$1" = -q ]; then
                [ "$*" = "-q openssl logrotate fail2ban-server fail2ban-systemd python3-systemd" ] && [ "$FAIL" != packages ]
                return
            fi
            [ "$FAIL" != owned ] || return 0
            [ "$FAIL" != error ] || return 2
            echo "file $2 is not owned by any package"
            return 1
        }
        dpkg-query() { exit 1; }
        apt-get() { exit 1; }
        apt-mark() { exit 1; }
    "#;
    let run = |fail: &str, version: &str| {
        std::process::Command::new("bash")
            .args(["-c", &format!("{mocks}\n{setup}")])
            .env("FAIL", fail)
            .env("VERSION", version)
            .output()
            .unwrap()
    };
    for version in [SING_BOX_MIN_VERSION, SING_BOX_VPNCTL_VERSION] {
        let out = run("", version);
        assert!(out.status.success(), "{out:?}");
    }
    for failure in [
        "unit",
        "passwd",
        "group",
        "packages",
        "permissions",
        "owned",
        "error",
        "api",
    ] {
        assert!(
            !run(failure, SING_BOX_VPNCTL_VERSION).status.success(),
            "{failure}"
        );
    }
    for version in ["1.13.9-vpnctl.1", "1.14.0-beta.3", "2.bad"] {
        assert!(!run("", version).status.success(), "{version}");
    }
    std::fs::remove_dir(&work).unwrap();
    assert!(!run("", SING_BOX_VPNCTL_VERSION).status.success());
    std::fs::create_dir(&work).unwrap();
    let original = root.join("original");
    std::fs::rename(&binary, &original).unwrap();
    std::os::unix::fs::symlink(&original, &binary).unwrap();
    assert!(!run("", SING_BOX_VPNCTL_VERSION).status.success());
}

#[test]
fn managed_install_holds_package_only_outside_centos9() {
    use std::os::unix::fs::PermissionsExt;

    for (name, os_release, expect_hold) in [
        ("ubuntu", "ID=ubuntu\nVERSION_ID=\"22.04\"\n", true),
        ("centos9", "ID=\"centos\"\nVERSION_ID=\"9\"\n", false),
        ("unquoted", "ID=centos\nVERSION_ID=9\n", false),
        ("centos10", "ID=centos\nVERSION_ID=10\n", true),
        ("other", "ID=rhel\nVERSION_ID=9\n", true),
        ("unknown", "", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let live = root.join("usr/bin/sing-box");
        let old = "#!/bin/sh\necho old-with_v2ray_api\n";
        let new = "#!/bin/sh\necho new-with_v2ray_api\n";
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let os_release_path = root.join("etc/os-release");
        std::fs::write(&os_release_path, os_release).unwrap();
        let script = managed_install_fixture(root, new, "fixture helper")
            .replace("/etc/os-release", os_release_path.to_str().unwrap());
        std::fs::write(&live, old).unwrap();
        std::fs::set_permissions(&live, std::fs::Permissions::from_mode(0o755)).unwrap();
        let apt_log = root.join("apt.log");
        let mocks = format!(
            r#"
            systemctl() {{
                case "$*" in
                    'is-active --quiet caddy-vlessws') return 3 ;;
                    'is-active --quiet sing-box') return 0 ;;
                    'restart sing-box') return 0 ;;
                    'start sing-box') return 0 ;;
                    *) return 1 ;;
                esac
            }}
            apt-mark() {{ printf '%s\n' "$*" >> '{}'; return 0; }}
            "#,
            apt_log.display(),
        );
        let output = std::process::Command::new("bash")
            .args(["-c", &format!("{mocks}\n{script}")])
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        let calls = std::fs::read_to_string(&apt_log).unwrap_or_default();
        assert_eq!(
            calls.trim() == "hold sing-box",
            expect_hold,
            "{name}: {calls:?}"
        );
        assert_eq!(std::fs::read_to_string(&live).unwrap(), new);
    }
}

#[test]
fn centos9_shell_fragments_are_valid_posix_shell() {
    let scripts = [
        ("setup", sing_box_setup_script(Some(22))),
        (
            "artifacts",
            install_managed_artifacts_script(
                "/var/tmp/vpnctl-singbox-stage.Ab123x",
                "sb-fixture-digest",
                "sh-fixture-digest",
            ),
        ),
        ("tls", SING_BOX_TLS_PROVISION_SCRIPT.to_string()),
        ("tail", SING_BOX_SETUP_SCRIPT_TAIL.to_string()),
    ];
    for (name, script) in scripts {
        let output = std::process::Command::new("sh")
            .args(["-n", "-c", &script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
