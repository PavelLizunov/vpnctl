#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn scripts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../scripts")
}

fn bash_available() -> bool {
    Command::new("bash")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn bash_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

#[test]
fn deploy_script_functional_all_artifacts_land() {
    if !bash_available() {
        eprintln!("skip: no bash on PATH (functional deploy.sh check)");
        return;
    }
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();

    let sources = [
        (root.join("vpnctld.src"), b"DAEMON_FROM_REV_X".as_slice()),
        (root.join("vpnctl.src"), b"CLI_FROM_REV_X".as_slice()),
        (root.join("sing-box.src"), b"SING_BOX_FROM_REV_X".as_slice()),
        (
            root.join("stats-helper.src"),
            b"HELPER_FROM_REV_X".as_slice(),
        ),
    ];
    for (path, content) in &sources {
        std::fs::write(path, content).unwrap();
    }
    let destinations = [
        root.join("opt").join("vpnctld"),
        root.join("bin").join("vpnctl"),
        root.join("artifacts").join("sing-box"),
        root.join("artifacts").join("singbox-stats-helper"),
    ];

    let script = scripts_dir().join("deploy.sh");
    let status = Command::new("bash")
        .arg(bash_path(&script))
        .args(sources.iter().map(|(path, _)| bash_path(path)))
        .env("VPNCTL_DAEMON_DST", bash_path(&destinations[0]))
        .env("VPNCTL_CLI_DST", bash_path(&destinations[1]))
        .env("VPNCTL_SING_BOX_ARTIFACT", bash_path(&destinations[2]))
        .env("VPNCTL_STATS_HELPER_ARTIFACT", bash_path(&destinations[3]))
        .env("VPNCTL_INSTALL_OWNER", "")
        .env("VPNCTL_SKIP_ASSETS", "1")
        .status()
        .expect("spawn bash deploy.sh");
    assert!(
        status.success(),
        "deploy.sh must exit 0 on four valid artifacts"
    );

    for ((_, expected), destination) in sources.iter().zip(&destinations) {
        assert_eq!(std::fs::read(destination).unwrap(), *expected);
    }
    for parent in destinations.iter().filter_map(|path| path.parent()) {
        let leftovers: Vec<_> = std::fs::read_dir(parent)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "temp litter left in {parent:?}");
    }
}

#[test]
fn deploy_script_rolls_back_every_injected_swap_failure() {
    if !bash_available() {
        eprintln!("skip: no bash on PATH (functional deploy.sh check)");
        return;
    }
    let script = scripts_dir().join("deploy.sh");
    for fail_after in 1..=4 {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path();
        let sources: Vec<_> = (0..4).map(|i| root.join(format!("new-{i}"))).collect();
        let destinations: Vec<_> = (0..4).map(|i| root.join(format!("live-{i}"))).collect();
        for source in &sources {
            std::fs::write(source, b"NEW").unwrap();
        }
        for destination in &destinations {
            std::fs::write(destination, b"OLD").unwrap();
        }
        let status = Command::new("bash")
            .arg(bash_path(&script))
            .args(sources.iter().map(|path| bash_path(path)))
            .env("VPNCTL_DAEMON_DST", bash_path(&destinations[0]))
            .env("VPNCTL_CLI_DST", bash_path(&destinations[1]))
            .env("VPNCTL_SING_BOX_ARTIFACT", bash_path(&destinations[2]))
            .env("VPNCTL_STATS_HELPER_ARTIFACT", bash_path(&destinations[3]))
            .env("VPNCTL_FAIL_AFTER_SWAP", fail_after.to_string())
            .env("VPNCTL_INSTALL_OWNER", "")
            .env("VPNCTL_SKIP_ASSETS", "1")
            .status()
            .unwrap();
        assert!(!status.success(), "failure {fail_after} must abort");
        for destination in &destinations {
            assert_eq!(std::fs::read(destination).unwrap(), b"OLD");
        }
    }
}
