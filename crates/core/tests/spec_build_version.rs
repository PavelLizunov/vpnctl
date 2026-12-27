#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;
use vpnctl_core::{build_version, version::init_build_version};

#[test]
fn build_version_is_frozen_on_first_use() {
    const READ_FIRST: &str = "VPNCTL_SPEC_BUILD_VERSION_READ_FIRST";
    const UNKNOWN: &str = concat!(env!("CARGO_PKG_VERSION"), "+unknown");
    const STAMPED: &str = concat!(env!("CARGO_PKG_VERSION"), "+abcdef1");

    if std::env::var_os(READ_FIRST).is_some() {
        assert_eq!(build_version(), UNKNOWN);
        assert!(init_build_version(Some("7654321")).is_err());
        assert_eq!(build_version(), UNKNOWN);
        println!("READ_FIRST_OK");
        return;
    }

    assert_eq!(init_build_version(Some("  ABCDEF1234  ")), Ok(()));
    assert_eq!(build_version(), STAMPED);
    assert!(init_build_version(Some("7654321")).is_err());
    assert_eq!(build_version(), STAMPED);

    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "build_version_is_frozen_on_first_use",
            "--nocapture",
        ])
        .env(READ_FIRST, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("READ_FIRST_OK"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&child.stderr),
    );
}
