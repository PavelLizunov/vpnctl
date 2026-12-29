#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{SocketAddr, TcpListener};
    use std::path::Path;
    use std::process::Command;

    fn startup_command(root: &Path, addr: SocketAddr) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vpnctld"));
        command
            .current_dir(root)
            .arg("--db")
            .arg(root.join("inv.db"))
            .arg("--addr")
            .arg(addr.to_string())
            .env_remove("VPNCTLD_TRUSTED_PROXIES")
            .env_remove("VPNCTLD_ADMIN_USER")
            .env_remove("VPNCTLD_ADMIN_PASSWORD")
            .env("VPNCTLD_DEPLOY_KEY", root.join("deploy"))
            .env("VPNCTLD_BACKUP_DIR", root.join("backups"));
        command
    }

    #[test]
    fn invalid_backup_mode_never_falls_back_to_plaintext_snapshots() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        for value in [
            OsStr::new(""),
            OsStr::new("config-only"),
            OsStr::from_bytes(&[0xff]),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let result = startup_command(dir.path(), listener.local_addr().unwrap())
                .env("VPNCTLD_BACKUP_MODE", value)
                .output()
                .unwrap();
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("VPNCTLD_BACKUP_MODE"));
            assert!(!dir.path().join("inv.db").exists());
            assert!(!dir.path().join("backups").exists());
        }
    }

    #[test]
    fn startup_rejects_invalid_trusted_proxy_before_opening_inventory() {
        let dir = tempfile::tempdir().unwrap();
        // An occupied address guarantees exit even if startup validation regresses.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let output = startup_command(dir.path(), listener.local_addr().unwrap())
            .env("VPNCTLD_TRUSTED_PROXIES", "127.0.0.1,10.0.0.0/33")
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(error.contains("VPNCTLD_TRUSTED_PROXIES"), "{error}");
        assert!(error.contains("10.0.0.0/33"), "{error}");
        assert!(!dir.path().join("inv.db").exists());
        assert!(!dir.path().join("deploy").exists());
    }

    #[test]
    fn startup_rejects_each_missing_required_admin_asset() {
        for missing in ["admin.js", "admin.css", "icons.svg", "favicon.svg"] {
            let dir = tempfile::tempdir().unwrap();
            let assets = dir.path().join("assets");
            std::fs::create_dir(&assets).unwrap();
            for name in ["admin.js", "admin.css", "icons.svg", "favicon.svg"] {
                if name != missing {
                    std::fs::write(assets.join(name), "test asset").unwrap();
                }
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let output = startup_command(dir.path(), listener.local_addr().unwrap())
                .output()
                .unwrap();
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success());
            assert!(error.contains("required admin asset"), "{error}");
            assert!(error.contains(missing), "{error}");
            assert!(!dir.path().join("inv.db").exists());
            assert!(!dir.path().join("deploy").exists());
        }
    }

    #[cfg(feature = "geoip")]
    #[tokio::test]
    async fn slow_geoip_allows_panel_but_never_reports_a_premature_result() -> anyhow::Result<()> {
        use std::time::Duration;
        use tokio::time::{sleep, timeout};

        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let fifo = root.join("GeoLite2-City.mmdb");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU)?;
        // Keeping a writer open makes the database read wait for EOF.
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)?;
        let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let mut command = startup_command(root, addr);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root)
            .env("XDG_DATA_HOME", root)
            .env("VPNCTLD_DEPLOY_KEY", root.join("deploy"))
            .env("VPNCTLD_BACKUP_DIR", root.join("backups"))
            .env("VPNCTLD_GEOIP_DIR", root)
            .env("TOKIO_WORKER_THREADS", "1")
            .stdout(std::process::Stdio::null());
        let mut child = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()?;
        let client = reqwest::Client::builder().no_proxy().build()?;
        let url = format!("http://{addr}/admin/");
        let panel = || client.get(&url).send();
        let limit = Duration::from_secs(10);
        timeout(limit, async {
            loop {
                if let Some(exit) = child.try_wait()? {
                    anyhow::bail!("unexpected daemon exit {exit}");
                }
                if let Ok(response) = panel().await {
                    assert_eq!(response.status(), 200);
                    return Ok(());
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;

        let settings = client
            .get(format!("{url}settings/system"))
            .header("accept-language", "en")
            .send();
        tokio::pin!(settings);
        assert!(
            timeout(Duration::from_millis(150), &mut settings)
                .await
                .is_err()
        );
        assert_eq!(timeout(limit, panel()).await??.status(), 200);
        drop(writer);
        let response = timeout(limit, settings).await??;
        assert_eq!(response.status(), 200);
        assert!(
            response
                .text()
                .await?
                .contains("did not load a database at startup")
        );
        child.kill().await?;
        Ok(())
    }
}
