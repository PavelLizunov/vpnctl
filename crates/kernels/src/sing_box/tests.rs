#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::guards::*;
use super::scripts::*;
use super::*;
use serde_json::Value;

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

fn cfg_with_inbound_ports(ports: &[u16]) -> Vec<u8> {
    let inbounds: Vec<serde_json::Value> = ports
        .iter()
        .map(|p| serde_json::json!({"type": "vless", "listen_port": p}))
        .collect();
    serde_json::to_vec(&serde_json::json!({"inbounds": inbounds})).unwrap()
}

#[test]
fn reserved_ports_intersection_blocks() {
    let cfg = cfg_with_inbound_ports(&[443, 8443]);
    let err = validate_config_excludes_ports(&cfg, &[443])
        .expect_err("reserved-port collision must error");
    let msg = err.to_string();
    assert!(msg.contains("443"), "error must mention port 443: {msg}");
}

#[test]
fn reserved_ports_malformed_config_fails_closed() {
    let err = validate_config_excludes_ports(b"not-json", &[443])
        .expect_err("malformed config with non-empty reserved list must fail closed");
    let msg = err.to_string();
    assert!(msg.contains("parse"), "msg = {msg}");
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
