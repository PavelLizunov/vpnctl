use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use tempfile::TempDir;

pub(super) const TEST_USER: &str = "vpnctltest";

pub(super) fn fresh_keypair(dir: &TempDir, name: &str) -> (PathBuf, String) {
    let path = dir.path().join(name);
    let status = Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "vpnctl-ssh-test",
            "-f",
        ])
        .arg(&path)
        .status()
        .expect("ssh-keygen invocation");
    assert!(status.success(), "ssh-keygen failed: {status:?}");
    let public = std::fs::read_to_string(path.with_extension("pub")).expect("read pubkey");
    (path, public.trim().to_owned())
}

pub(super) struct Sshd {
    pub(super) port: u16,
    controller: Child,
}

impl Sshd {
    pub(super) fn start(user: &str, key: &str, password: Option<&str>, sudo: bool) -> Self {
        let controller = Command::new("bash")
            .args(["-c", include_str!("sshd.sh"), "vpnctl-sshd", user])
            .env("PUBLIC_KEY", key)
            .env("USER_PASSWORD", password.unwrap_or_default())
            .env("SUDO_ACCESS", if sudo { "true" } else { "false" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start isolated sshd controller");
        let mut server = Self {
            port: 0,
            controller,
        };
        let output = server.controller.stdout.take().expect("controller stdout");
        let mut port = String::new();
        BufReader::new(output)
            .read_line(&mut port)
            .expect("read sshd port");
        server.port = port.trim().parse().expect("isolated sshd failed to start");
        assert_ne!(server.port, 0);
        server
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        // Child::wait closes the stdin pipe first, triggering container removal.
        let status = self.controller.wait();
        if !std::thread::panicking() {
            assert!(
                status.expect("wait for sshd cleanup").success(),
                "sshd cleanup failed"
            );
        }
    }
}
