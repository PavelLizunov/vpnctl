#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::subprocess::{SubprocessSshTransport, monitor_fingerprints};
use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tokio::time::{sleep, timeout};
use vpnctl_core::SshTransport;

async fn wait_for<T>(mut probe: impl FnMut() -> Option<T>) -> T {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(value) = probe() {
                return value;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for the fake SSH process")
}

async fn drop_after_start(future: impl Future, pid_file: PathBuf) -> u32 {
    tokio::select! {
        _ = future => None,
        pid = wait_for(|| fs::read_to_string(&pid_file).ok()?.trim().parse().ok()) => Some(pid),
    }
    .expect("fake SSH process exited before cancellation")
}

async fn assert_reaped(pid: u32) {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    wait_for(|| (!proc_dir.exists()).then_some(())).await;
}

fn fake_command(root: &Path, name: &str, script: &str) {
    let path = root.join(name);
    let header = "#!/bin/sh\nset -eu\ndir=${0%/*}\n";
    fs::write(&path, [header, script].concat()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn install_fixture(root: &Path) {
    symlink("/bin/kill", root.join("kill")).unwrap();
    fake_command(
        root,
        "monitor-ssh",
        r#"
test "$1" = -F && test "$3" = -- && test "$4" = vpnctl-pinned-target || exit 1
/bin/grep -q 'StrictHostKeyChecking yes' "$2" || exit 1
printf x >> "$dir/monitor-runs"
case "$5" in
    probe_success) printf 'pinned monitor\n' ;;
    probe_cancel) printf '%s\n' "$$" > "$dir/monitor.pid"; exec /bin/sleep 20 ;;
    *) exit 255 ;;
esac
"#,
    );
    fake_command(
        root,
        "ssh",
        r#"
: > "$dir/ssh-ran"
case "$*" in
    *StrictHostKeyChecking=no*|*StrictHostKeyChecking=off*|*ControlMaster=auto*|*ControlMaster=yes*)
        exit 255 ;;
esac
case "$*" in
    *probe_success*)
        printf x >> "$dir/connections"
        printf 'synthetic output\n'
        exit 0 ;;
    *probe_plain*) name=plain ;;
    *probe_cached*) name=cached ;;
    *probe_stdin*) name=stdin ;;
    *probe_cancel*) name=cancel ;;
    *probe_group*)
        /bin/sleep 20 &
        printf '%s %s\n' "$$" "$!" > "$dir/group.pids"
        exit 0 ;;
    *) exit 255 ;;
esac
printf '%s\n' "$$" > "$dir/$name.pid"
if [ "$name" = cancel ]; then
    exec /bin/sleep 20
fi
n=0
while [ ! -f "$dir/release" ]; do
    n=$((n + 1))
    [ "$n" -lt 400 ] || exit 255
    /bin/sleep 0.05
done
: > "$dir/$name.done"
"#,
    );
    fake_command(
        root,
        "ssh-keyscan",
        r#"
case " $* " in *" -p 2222 "*) ;; *) exit 2 ;; esac
case " $* " in *" fixture.invalid "*) ;; *) exit 2 ;; esac
IFS= read -r mode < "$dir/mode"
printf x >> "$dir/scans"
case "$mode" in
    empty) exit 0 ;;
    cancel-scan)
        printf '%s\n' "$$" > "$dir/cancel-scan.pid"
        exec /bin/sleep 20 ;;
esac
printf '[fixture.invalid]:2222 ssh-ed25519 AAAA\n[fixture.invalid]:2222 ssh-rsa BBBB\n'
if [ "$mode" = fail-scan ]; then exit 1; fi
"#,
    );
    fake_command(
        root,
        "ssh-keygen",
        r#"
case " $* " in *" -lf - "*) ;; *) exit 2 ;; esac
IFS= read -r mode < "$dir/mode"
IFS= read -r first
IFS= read -r second
case "$first $second" in *AAAA*BBBB*) ;; *) exit 2 ;; esac
case "$mode" in
    missing) printf '256 MD5:00:11 fixture.invalid (ED25519)\n'; exit 0 ;;
    cancel-keygen)
        printf '%s\n' "$$" > "$dir/cancel-keygen.pid"
        exec /bin/sleep 20 ;;
esac
printf '256 SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA fixture.invalid (ED25519)\n'
printf '3072 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA fixture.invalid (RSA)\n'
if [ "$mode" = fail-keygen ]; then exit 1; fi
"#,
    );
}

async fn check_fingerprints(root: &Path) {
    let scan = || monitor_fingerprints("fixture.invalid", 2222);
    let set_mode = |mode: &str| fs::write(root.join("mode"), format!("{mode}\n")).unwrap();
    set_mode("success");
    for _ in 0..2 {
        assert_eq!(
            scan().await.unwrap(),
            [
                "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA",
                "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ]
        );
    }
    assert_eq!(fs::read(root.join("scans")).unwrap(), b"xx");
    for mode in ["empty", "missing", "fail-scan", "fail-keygen"] {
        set_mode(mode);
        assert!(scan().await.is_err(), "{mode} must fail");
    }
    for mode in ["cancel-scan", "cancel-keygen"] {
        set_mode(mode);
        let pid = drop_after_start(scan(), root.join(format!("{mode}.pid"))).await;
        assert_reaped(pid).await;
    }
    assert!(!root.join("ssh-ran").exists());
}

#[tokio::test]
async fn only_cancellable_monitoring_kills_and_reaps_a_dropped_read() {
    const FIXTURE: &str = "VPNCTL_TEST_CANCELLABLE_MONITORING_DIR";
    let Some(root) = std::env::var_os(FIXTURE) else {
        for case in [
            "default",
            "monitor-ssh",
            "/fake/../test-ssh",
            "/bad path/ssh",
            "configured",
        ] {
            let dir = tempfile::tempdir().unwrap();
            install_fixture(dir.path());
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.arg("--exact")
                .arg(std::thread::current().name().unwrap())
                .arg("--nocapture")
                .env_clear()
                .env(FIXTURE, dir.path())
                .env("HOME", dir.path())
                .env("PATH", dir.path())
                .env("VPNCTL_TEST_CLIENT_CASE", case);
            match case {
                "default" => {}
                "configured" => {
                    cmd.env("VPNCTLD_MONITOR_SSH", dir.path().join("monitor-ssh"));
                }
                path => {
                    cmd.env("VPNCTLD_MONITOR_SSH", path);
                }
            }
            let child = cmd.output().unwrap();
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stderr)
            );
            assert!(dir.path().join("verified").is_file());
        }
        return;
    };

    let root = PathBuf::from(root);
    assert_eq!(std::env::var_os("PATH").as_deref(), Some(root.as_os_str()));
    let case = std::env::var("VPNCTL_TEST_CLIENT_CASE").unwrap();
    if case == "configured" {
        check_fingerprints(&root).await;
    }
    let key = root.join("synthetic-key");
    fs::write(&key, b"synthetic test fixture").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let transport = || SubprocessSshTransport::new("fixture.invalid", "tester", key.clone());
    let plain = transport();
    let cached = transport().with_monitoring_cache();
    let monitor = transport().with_cancellable_monitoring();

    fs::write(root.join("mode"), b"success\n").unwrap();
    let pinned = transport().port(2222).trusted_fingerprint(Some(
        "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA".into(),
    ));
    let read = pinned.clone().with_cancellable_monitoring();
    if case != "configured" {
        let result = read.exec_unprivileged("probe_success").await;
        if case == "default" {
            assert_eq!(result.unwrap(), "synthetic output\n");
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("invalid VPNCTLD_MONITOR_SSH"),
                "{case}"
            );
            assert!(!root.join("ssh-ran").exists());
        }
        assert!(!root.join("monitor-runs").exists());
        fs::write(root.join("verified"), b"").unwrap();
        return;
    }
    assert_eq!(
        read.exec_unprivileged("probe_success").await.unwrap(),
        "pinned monitor\n"
    );
    assert!(read.exec_unprivileged("probe_fail").await.is_err());
    let pid = drop_after_start(
        read.exec_unprivileged("probe_cancel"),
        root.join("monitor.pid"),
    )
    .await;
    assert_reaped(pid).await;
    assert!(
        !root.join("ssh-ran").exists(),
        "never replay a failed monitor"
    );
    assert_eq!(
        pinned.exec_unprivileged("probe_success").await.unwrap(),
        "synthetic output\n"
    );
    assert_eq!(
        read.exec_with_stdin("probe_success", Vec::new())
            .await
            .unwrap(),
        b"synthetic output\n"
    );
    assert_eq!(fs::read(root.join("monitor-runs")).unwrap(), b"xxx");
    assert_eq!(fs::read(root.join("connections")).unwrap(), b"xx");
    fs::remove_file(root.join("connections")).unwrap();

    for _ in 0..2 {
        assert_eq!(
            monitor.exec("echo probe_success").await.unwrap(),
            "synthetic output\n"
        );
    }
    assert_eq!(fs::read(root.join("connections")).unwrap(), b"xx");

    for (name, ssh) in [("plain", &plain), ("cached", &cached), ("cancel", &monitor)] {
        let cmd = format!("echo probe_{name}");
        let pid = drop_after_start(ssh.exec(&cmd), root.join(format!("{name}.pid"))).await;
        if name == "cancel" {
            assert_reaped(pid).await;
        }
    }

    // The leader has exited, but an inherited pipe is still held open.
    let (leader, helper) = tokio::select! {
        _ = monitor.exec("probe_group") => None,
        pair = wait_for(|| {
            let pair = fs::read_to_string(root.join("group.pids")).ok()?;
            let (leader, helper) = pair.trim().split_once(' ')?;
            let state = fs::read_to_string(format!("/proc/{leader}/stat")).ok()?;
            state.contains(") Z ").then_some((leader.parse::<u32>().ok()?, helper.parse::<u32>().ok()?))
        }) => Some(pair),
    }.expect("the helper must keep the probe open");
    assert_reaped(leader).await;
    // The kernel hands the orphan to init, which may reap it later.
    wait_for(
        || match fs::read_to_string(format!("/proc/{helper}/stat")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(()),
            Ok(stat) if stat.contains(") Z ") => Some(()),
            _ => None,
        },
    )
    .await;

    drop_after_start(
        monitor.exec_with_stdin("probe_stdin", Vec::new()),
        root.join("stdin.pid"),
    )
    .await;
    fs::write(root.join("release"), b"").unwrap();
    for name in ["plain", "cached", "stdin"] {
        let done = root.join(format!("{name}.done"));
        wait_for(|| done.is_file().then_some(())).await;
    }

    fs::remove_file(root.join("ssh")).unwrap();
    assert!(monitor.exec("echo probe_missing_binary").await.is_err());
    fs::write(root.join("verified"), b"").unwrap();
}
