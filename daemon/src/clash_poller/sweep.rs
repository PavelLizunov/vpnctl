//! Multiplex only read-only measurements within the current node claim.
//! An uncertain SSH outcome or damaged envelope is never retried.

use std::time::Duration;

use serde::Deserialize;
use vpnctl_core::{SshTransport, shell::single_quote};

use super::mobile;
use crate::{clash_api, singbox_stats};

const COLLECT: &str = include_str!("sweep.py");

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Reading {
    Ok { raw: String, wait_ms: u32 },
    Failed,
    Separate,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Readings {
    pub(super) clash: Reading,
    pub(super) stats: Reading,
    pub(super) mobile: Option<Reading>,
}

fn command(with_mobile: bool) -> String {
    script(
        clash_api::POLL_CONNECTIONS_CMD,
        singbox_stats::QUERY_STATS_CMD,
        with_mobile.then_some(mobile::STATUS_COMMAND),
    )
}

fn script(clash: &str, stats: &str, mobile: Option<&str>) -> String {
    let clash = single_quote(clash);
    let stats = single_quote(stats);
    let mobile = mobile.map(single_quote).unwrap_or_default();
    format!(
        "if [ ! -x /usr/bin/python3 ]; then echo unsupported; exit 0; fi\n\
         /usr/bin/python3 -I -S - {clash} {stats} {mobile} <<'VPNCTL_SWEEP_V1'\n{COLLECT}\nVPNCTL_SWEEP_V1"
    )
}

pub(super) async fn collect(
    ssh: &impl SshTransport,
    with_mobile: bool,
    budget: Duration,
) -> Readings {
    let separate = || Readings {
        clash: Reading::Separate,
        stats: Reading::Separate,
        mobile: with_mobile.then_some(Reading::Separate),
    };
    if budget < Duration::from_secs(30) {
        return separate();
    }
    match ssh.exec(&command(with_mobile)).await {
        Ok(raw) if raw.trim() == "unsupported" => return separate(),
        Ok(raw) => {
            if raw.trim_start().starts_with('{')
                && let Ok(readings) = serde_json::from_str::<Readings>(&raw)
                && readings.mobile.is_some() == with_mobile
            {
                return readings;
            }
            tracing::warn!(
                target = "vpnctld::poller",
                "invalid node telemetry envelope"
            );
        }
        Err(_) => {
            tracing::warn!(target = "vpnctld::poller", "SSH telemetry sweep failed");
        }
    }
    Readings {
        clash: Reading::Failed,
        stats: Reading::Failed,
        mobile: with_mobile.then_some(Reading::Failed),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::clash_poller::{read_clash, read_stats};
    use vpnctl_ssh::MockTransport;

    const NORMAL: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn one_sweep_retains_the_other_measurement_when_a_source_fails() {
        let ssh = MockTransport::new();
        for (clash, stats, live_ok) in [
            (r#"printf '%s' '{"connections":[]}'"#, "exit 1", true),
            (
                r"printf '\377'",
                r#"printf 'vpnctl-generation:\n%s\n' '{"server_upload_total":8,"server_download_total":9,"uptime_seconds":5,"users":{}}'"#,
                false,
            ),
        ] {
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &script(clash, stats, Some("exit 7"))])
                .output()
                .unwrap();
            assert!(output.status.success());
            ssh.expect(&command(true), &String::from_utf8(output.stdout).unwrap());
            let readings = collect(&ssh, true, NORMAL).await;
            assert!(matches!(readings.mobile, Some(Reading::Failed)));
            let live = read_clash(&clash_api::SshClashClient::new(&ssh), readings.clash).await;
            let bytes = read_stats(&singbox_stats::SshStatsClient::new(&ssh), readings.stats).await;
            if live_ok {
                assert!(live.unwrap().0.connections.is_empty());
                assert!(bytes.is_err());
            } else {
                assert!(live.is_err());
                assert_eq!(bytes.unwrap().0.server_upload_total, 8);
            }
        }
        assert_eq!(
            ssh.executed_commands().unwrap(),
            [command(true), command(true)]
        );
    }

    #[tokio::test]
    async fn no_blind_retry_on_broken_or_unexpected_envelope() {
        let ssh = MockTransport::new();
        assert!(!command(false).contains(mobile::STATUS_COMMAND));
        let short = collect(&ssh, false, Duration::from_secs(5)).await;
        assert!(matches!(short.clash, Reading::Separate));
        assert!(ssh.executed_commands().unwrap().is_empty());
        for reply in [
            "",
            r#"["separate","separate",null]"#,
            r#"{"clash":{"ok":{"raw":"a","wait_ms":1}},"stats":"failed","mobile":"separate"}"#,
        ] {
            ssh.expect(&command(false), reply);
            let result = collect(&ssh, false, NORMAL).await;
            assert!(matches!(result.clash, Reading::Failed));
            assert!(matches!(result.stats, Reading::Failed));
            assert!(result.mobile.is_none());
        }
        ssh.expect(&command(false), "unsupported\n");
        let result = collect(&ssh, false, NORMAL).await;
        assert!(matches!(result.clash, Reading::Separate));
        assert!(matches!(result.stats, Reading::Separate));
        assert!(result.mobile.is_none());
        assert_eq!(ssh.executed_commands().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn stalled_readers_are_stopped_without_refreshing_the_fast_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = script(
            r#"printf '%s' '{"connections":[]}'"#,
            "echo $$ > slow; exec sleep 60",
            Some("echo $$ > closed; exec 1>&-; exec sleep 60"),
        )
        .replace("DEADLINE = 8", "DEADLINE = 1");
        let output = std::process::Command::new("/bin/sh")
            .current_dir(dir.path())
            .args(["-c", &cmd])
            .output()
            .unwrap();
        assert!(output.status.success());
        for name in ["slow", "closed"] {
            let pid = std::fs::read_to_string(dir.path().join(name)).unwrap();
            assert!(!std::path::Path::new("/proc").join(pid.trim()).exists());
        }
        let readings: Readings = serde_json::from_slice(&output.stdout).unwrap();
        assert!(matches!(readings.stats, Reading::Failed));
        assert!(matches!(readings.mobile, Some(Reading::Failed)));
        let now = chrono::Utc::now();
        let ssh = MockTransport::new();
        let (_, at) = read_clash(&clash_api::SshClashClient::new(&ssh), readings.clash)
            .await
            .unwrap();
        assert!(now.signed_duration_since(at).num_milliseconds() >= 300);
        assert!(ssh.executed_commands().unwrap().is_empty());
    }

    #[tokio::test]
    async fn only_oversized_sources_use_their_individual_allowance() {
        let cmd = script(
            "head -c 1025 /dev/zero",
            "head -c 200 /dev/zero",
            Some("printf ok"),
        )
        .replace("LIMIT = 12 * 1024 * 1024", "LIMIT = 1024");
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &cmd])
            .output()
            .unwrap();
        assert!(output.status.success());
        let ssh = MockTransport::new();
        ssh.expect(&command(true), &String::from_utf8(output.stdout).unwrap());
        ssh.expect(clash_api::POLL_CONNECTIONS_CMD, r#"{"connections":[]}"#);
        let readings = collect(&ssh, true, NORMAL).await;
        assert!(matches!(readings.stats, Reading::Separate));
        assert!(matches!(readings.mobile, Some(Reading::Ok { raw, .. }) if raw == "ok"));
        let (snapshot, _) = read_clash(&clash_api::SshClashClient::new(&ssh), readings.clash)
            .await
            .unwrap();
        assert!(snapshot.connections.is_empty());
        assert_eq!(
            ssh.executed_commands().unwrap(),
            [command(true), clash_api::POLL_CONNECTIONS_CMD.to_string()]
        );
    }
}
