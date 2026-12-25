#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use vpnctl_core::{CoreError, Result, SshTransport};

#[derive(Debug)]
struct LocalUpload {
    fail_upload: bool,
}

#[async_trait::async_trait]
impl SshTransport for LocalUpload {
    async fn exec(&self, cmd: &str) -> Result<String> {
        // Exercise real file modes without requiring root ownership in tests.
        let cmd = cmd
            .replace("-o root -g root ", "")
            .replace("chown root ", "true ");
        let output = std::process::Command::new("bash")
            .args(["-c", &cmd])
            .output()?;
        if !output.status.success() {
            return Err(CoreError::Transport("fixture apply failure".into()));
        }
        Ok(String::new())
    }

    async fn exec_unprivileged(&self, cmd: &str) -> Result<String> {
        self.exec(cmd).await
    }

    async fn upload(&self, path: &str, content: &[u8]) -> Result<()> {
        let parent = std::path::Path::new(path).parent().unwrap();
        assert_eq!(std::fs::metadata(parent)?.permissions().mode() & 0o022, 0);
        assert!(!std::fs::symlink_metadata(path)?.file_type().is_symlink());
        assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
        std::fs::write(path, content)?;
        assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
        if self.fail_upload {
            return Err(CoreError::Transport("fixture upload failure".into()));
        }
        Ok(())
    }

    async fn read_file(&self, _: &str) -> Result<Vec<u8>> {
        Err(CoreError::Transport("fixture has no live config".into()))
    }
}

#[tokio::test]
async fn staging_is_private_during_upload_and_removed_on_upload_or_apply_failure() {
    for (fail_upload, script) in [(false, "true"), (true, "true"), (false, "false")] {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("config.new");
        // A stale world-readable staging file must also be replaced securely.
        std::fs::write(&staged, "stale").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o644)).unwrap();
        let ssh = LocalUpload { fail_upload };
        let result =
            super::apply_staged_config(&ssh, staged.to_str().unwrap(), b"fixture-secret", script)
                .await;
        if fail_upload || script == "false" {
            assert!(result.is_err());
            assert!(!staged.exists());
        } else {
            result.unwrap();
            assert_eq!(std::fs::read(&staged).unwrap(), b"fixture-secret");
        }
    }
}

#[tokio::test]
async fn staging_rejects_symlinked_directory_before_touching_target() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    let config_dir = dir.path().join("config");
    std::os::unix::fs::symlink(&target, &config_dir).unwrap();
    let victim = target.join("config.new");
    std::fs::write(&victim, "PRESERVE").unwrap();
    let ssh = LocalUpload { fail_upload: false };
    assert!(
        super::apply_staged_config(
            &ssh,
            config_dir.join("config.new").to_str().unwrap(),
            b"NEW",
            "true",
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(victim).unwrap(), b"PRESERVE");
}
