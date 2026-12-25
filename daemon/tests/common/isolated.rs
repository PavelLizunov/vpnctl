//! A libtest process that matches zero tests also exits successfully.
use std::process::Command;

pub(crate) fn admin(child: &str, user: &str, password: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().expect("test executable"));
    cmd.env(child, "1")
        .env("VPNCTLD_ADMIN_USER", user)
        .env("VPNCTLD_ADMIN_PASSWORD", password);
    cmd
}

pub(crate) fn run(test: &str, command: &mut Command) {
    let output = command
        .args(["--exact", test, "--color=never", "--format=pretty"])
        .output()
        .expect("run isolated test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let passed = format!("test {test} ... ok");
    assert!(
        output.status.success()
            && stdout.lines().any(|line| line == passed)
            && stdout
                .lines()
                .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;")),
        "isolated test {test} did not run successfully ({})",
        output.status
    );
}
