use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{MissedTickBehavior, interval, timeout};
use vpnctl_core::{Protocol, Registry, RenderCtx, Server};
use vpnctl_inventory::{AssuranceStage, AssuranceState, ProtocolAssuranceSample, SqliteInventory};

const DEFAULT_INTERVAL_SECS: u64 = 10 * 60;
const TCP_TIMEOUT: Duration = Duration::from_secs(3);
const RUNNER_TIMEOUT: Duration = Duration::from_secs(30);
const DNSTT_CHECK_TIMEOUT: Duration = Duration::from_secs(42);
const DNSTT_CHECK_CLIENT_KIND: &str = "dnstt-on-demand";
const NODE_HEALTH_MAX_AGE: chrono::Duration = chrono::Duration::minutes(20);
const CLIENT_KIND: &str = "vpnctl-builtin";
const ALERT_FAILURE_TICKS: u32 = 3;
const RUNNER_HANDSHAKE_ATTEMPTS: u32 = 3;
const RUNNER_RETRY_BACKOFF: Duration = Duration::from_secs(2);

#[derive(Debug, Serialize)]
struct RunnerRequest<'a> {
    server: &'a str,
    protocol: &'a str,
    ports: &'a [(&'a str, u16)],
}

#[derive(Debug, Deserialize)]
struct RunnerResult {
    stage: AssuranceStage,
    state: AssuranceState,
    latency_ms: Option<u64>,
    failure_code: Option<String>,
    #[serde(default = "runner_client_kind")]
    client_kind: String,
}

fn runner_client_kind() -> String {
    "external-runner".into()
}

enum RunnerAttempt {
    NotConfigured,
    Result(RunnerResult),
    Failed(&'static str),
}

fn assurance_interval_secs() -> u64 {
    crate::config::parse_positive_secs(
        "VPNCTLD_PROTOCOL_ASSURANCE_INTERVAL_SECS",
        DEFAULT_INTERVAL_SECS,
    )
}

pub(crate) fn status_max_age() -> Duration {
    Duration::from_secs(
        assurance_interval_secs()
            .saturating_mul(2)
            .saturating_add(30),
    )
}

pub fn spawn_protocol_assurance_poller(
    inv: SqliteInventory,
    registry: Arc<Registry>,
    dnstt_on_demand: bool,
) -> tokio::task::JoinHandle<()> {
    let seconds = assurance_interval_secs();
    tokio::spawn(async move {
        let mut tick = interval(Duration::from_secs(seconds));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let servers = match inv.list_scheduled_fleet_servers().await {
                Ok(servers) => servers,
                Err(error) => {
                    tracing::warn!(target = "vpnctld::assurance", %error, "list_servers failed");
                    continue;
                }
            };
            let probed: HashSet<(String, String)> = servers
                .iter()
                .flat_map(|server| {
                    server
                        .enabled_protocols
                        .iter()
                        .map(|protocol| (server.id.0.clone(), assurance_alert_kind(&protocol.0)))
                })
                .collect();
            let mut jobs = tokio::task::JoinSet::new();
            let permits = Arc::new(tokio::sync::Semaphore::new(4));
            for server in servers {
                if crate::wizard_bootstrap::DeployGuard::is_active(&server.id.0) {
                    continue;
                }
                let inv = inv.clone();
                let registry = Arc::clone(&registry);
                let permits = Arc::clone(&permits);
                jobs.spawn(async move {
                    let Ok(_permit) = permits.acquire_owned().await else {
                        return;
                    };
                    for protocol_id in &server.enabled_protocols {
                        if !matches!(inv.maintenance_paused(&server.id).await, Ok(false)) {
                            return;
                        }
                        if !scheduled_protocol(&protocol_id.0, dnstt_on_demand) {
                            continue;
                        }
                        let Some(protocol) = registry.protocol(protocol_id) else {
                            continue;
                        };
                        match sample_protocol(&inv, &server, protocol).await {
                            Ok(sample) => {
                                if let Err(error) = persist_and_alert(&inv, &sample).await {
                                    tracing::warn!(target = "vpnctld::assurance", server = %server.id.0, protocol = %protocol_id.0, %error, "persist/alert failed");
                                }
                            }
                            Err(error) => tracing::warn!(target = "vpnctld::assurance", server = %server.id.0, protocol = %protocol_id.0, %error, "protocol sample failed"),
                        }
                    }
                });
            }
            while let Some(result) = jobs.join_next().await {
                if let Err(error) = result {
                    tracing::warn!(target = "vpnctld::assurance", %error, "server assurance task failed");
                }
            }
            if let Err(error) = resolve_unprobed_alerts(&inv, &probed).await {
                tracing::warn!(target = "vpnctld::assurance", %error, "stale assurance alert sweep failed");
            }
        }
    })
}

async fn sample_protocol(
    inv: &SqliteInventory,
    server: &Server,
    protocol: &dyn Protocol,
) -> anyhow::Result<ProtocolAssuranceSample> {
    let secrets = inv.list_server_secrets(&server.id).await?;
    let pid = protocol.id();
    let requires_users = protocol.requires_inbound_users();
    let users = if requires_users {
        inv.users_for_server_protocol(&server.id, &pid).await?
    } else {
        inv.users_for_server(&server.id).await?
    };
    let ctx = RenderCtx::with_peers(server, &secrets, &users)
        .with_wg_octets(inv.wg_octets_for_server(&server.id).await?);
    let client_render_ok = users
        .iter()
        .filter(|user| !user.disabled)
        .any(|user| protocol.client_config(&ctx, user).is_ok());
    match protocol.server_inbound(&ctx, &users) {
        Err(_) => {
            return Ok(sample(
                server,
                protocol,
                CLIENT_KIND,
                AssuranceStage::Render,
                AssuranceState::Blocked,
                None,
                Some("render_failed"),
            ));
        }
        Ok(inbound) if requires_users && inbound["users"].as_array().is_some_and(Vec::is_empty) => {
            return Ok(sample(
                server,
                protocol,
                CLIENT_KIND,
                AssuranceStage::Listener,
                AssuranceState::Unknown,
                None,
                Some("no_eligible_users"),
            ));
        }
        Ok(_) => {}
    }
    let ports = protocol.effective_listen_ports(&secrets);
    let expected: HashSet<String> = ports
        .iter()
        .map(|(transport, port)| format!("{}/{port}", transport.to_ascii_lowercase()))
        .collect();
    let Some(health) = inv.latest_node_health(&server.id).await? else {
        return Ok(sample(
            server,
            protocol,
            CLIENT_KIND,
            AssuranceStage::Listener,
            AssuranceState::Unknown,
            None,
            Some("probe_data_unavailable"),
        ));
    };
    if !node_health_is_fresh(health.ts, Utc::now()) {
        return Ok(sample(
            server,
            protocol,
            CLIENT_KIND,
            AssuranceStage::Listener,
            AssuranceState::Unknown,
            None,
            Some("probe_data_stale"),
        ));
    }
    let Some(live_json) = health.listening_ports_json else {
        return Ok(sample(
            server,
            protocol,
            CLIENT_KIND,
            AssuranceStage::Listener,
            AssuranceState::Unknown,
            None,
            Some("probe_data_unavailable"),
        ));
    };
    let live: HashSet<String> = serde_json::from_str(&live_json).unwrap_or_default();
    if !expected.is_empty() && !expected.is_subset(&live) {
        return Ok(sample(
            server,
            protocol,
            CLIENT_KIND,
            AssuranceStage::Listener,
            AssuranceState::Blocked,
            None,
            Some("listener_missing"),
        ));
    }

    let mut template_missing = false;
    let runner_attempt = if !protocol_uses_external_runner(&protocol.id().0) {
        RunnerAttempt::NotConfigured
    } else {
        let mut attempt = run_external_runner(server, protocol, &ports).await?;
        for _ in 1..RUNNER_HANDSHAKE_ATTEMPTS {
            if !matches!(&attempt, RunnerAttempt::Result(result) if is_retryable_handshake_failure(result))
            {
                break;
            }
            tokio::time::sleep(RUNNER_RETRY_BACKOFF).await;
            attempt = run_external_runner(server, protocol, &ports).await?;
        }
        match attempt {
            RunnerAttempt::Result(result) if lacks_probe_template(&result) => {
                template_missing = true;
                RunnerAttempt::NotConfigured
            }
            other => other,
        }
    };
    let unverified_code = |code: &'static str| {
        if template_missing {
            "probe_template_missing"
        } else {
            code
        }
    };
    match runner_attempt {
        RunnerAttempt::Result(result) => return Ok(runner_sample(server, protocol, &result)),
        RunnerAttempt::Failed(code) => {
            return Ok(sample(
                server,
                protocol,
                "external-runner",
                AssuranceStage::Handshake,
                AssuranceState::Unknown,
                None,
                Some(code),
            ));
        }
        RunnerAttempt::NotConfigured => {}
    }

    let tcp_ports: Vec<u16> = ports
        .iter()
        .filter_map(|(transport, port)| transport.eq_ignore_ascii_case("tcp").then_some(*port))
        .collect();
    if tcp_ports.is_empty() {
        return Ok(sample(
            server,
            protocol,
            CLIENT_KIND,
            AssuranceStage::ExternalPath,
            AssuranceState::Unknown,
            None,
            Some(unverified_code("udp_path_unverified")),
        ));
    }
    let started = Instant::now();
    for port in tcp_ports {
        let targets: Vec<SocketAddr> =
            match timeout(TCP_TIMEOUT, lookup_host((server.address.as_str(), port))).await {
                Ok(Ok(targets)) => targets.collect(),
                _ => {
                    return Ok(sample(
                        server,
                        protocol,
                        CLIENT_KIND,
                        AssuranceStage::ExternalPath,
                        AssuranceState::Blocked,
                        None,
                        Some("dns_lookup_failed"),
                    ));
                }
            };
        let mut connected = false;
        for target in targets {
            if timeout(TCP_TIMEOUT, TcpStream::connect(target))
                .await
                .is_ok_and(|result| result.is_ok())
            {
                connected = true;
                break;
            }
        }
        if !connected {
            return Ok(sample(
                server,
                protocol,
                CLIENT_KIND,
                AssuranceStage::ExternalPath,
                AssuranceState::Blocked,
                None,
                Some("tcp_connect_failed"),
            ));
        }
    }
    Ok(sample(
        server,
        protocol,
        CLIENT_KIND,
        AssuranceStage::ExternalPath,
        AssuranceState::Unknown,
        Some(started.elapsed().as_millis() as u64),
        Some(unverified_code(if client_render_ok {
            "tcp_path_only"
        } else {
            "no_probe_identity"
        })),
    ))
}

fn scheduled_protocol(id: &str, dnstt_on_demand: bool) -> bool {
    id != "dnstt" || !dnstt_on_demand
}

fn runner_sample(
    server: &Server,
    protocol: &dyn Protocol,
    result: &RunnerResult,
) -> ProtocolAssuranceSample {
    let failure_code = result.failure_code.as_deref().map(|value| {
        if !value.is_empty()
            && value.len() <= 64
            && value
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            value
        } else {
            "runner_invalid_failure_code"
        }
    });
    sample(
        server,
        protocol,
        &result.client_kind,
        result.stage,
        result.state,
        result.latency_ms,
        failure_code,
    )
}

pub(crate) async fn sample_dnstt_on_demand(
    server: &Server,
    protocol: &dyn Protocol,
    runner: &Path,
) -> anyhow::Result<ProtocolAssuranceSample> {
    let request = RunnerRequest {
        server: &server.address,
        protocol: "dnstt",
        ports: protocol.listen_ports(),
    };
    let attempt = invoke_runner(runner, request, DNSTT_CHECK_TIMEOUT).await?;
    Ok(dnstt_runner_sample(server, protocol, attempt))
}

fn dnstt_runner_sample(
    server: &Server,
    protocol: &dyn Protocol,
    attempt: RunnerAttempt,
) -> ProtocolAssuranceSample {
    let reason = match attempt {
        RunnerAttempt::Result(mut result)
            if matches!(
                (result.stage, result.state),
                (AssuranceStage::Transfer, AssuranceState::Verified)
                    | (
                        AssuranceStage::Transfer | AssuranceStage::Handshake,
                        AssuranceState::Blocked | AssuranceState::Degraded
                    )
                    | (AssuranceStage::ClientImport, AssuranceState::Unknown)
            ) =>
        {
            result.client_kind = DNSTT_CHECK_CLIENT_KIND.into();
            return runner_sample(server, protocol, &result);
        }
        RunnerAttempt::Result(_) => "runner_invalid_result",
        RunnerAttempt::Failed(code) => code,
        RunnerAttempt::NotConfigured => "runner_unavailable",
    };
    sample(
        server,
        protocol,
        DNSTT_CHECK_CLIENT_KIND,
        AssuranceStage::ClientImport,
        AssuranceState::Unknown,
        None,
        Some(reason),
    )
}

#[cfg(test)]
pub(crate) fn sample_dnstt_fixture(
    server: &Server,
    protocol: &dyn Protocol,
) -> anyhow::Result<ProtocolAssuranceSample> {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir()?;
    let runner = dir.path().join("runner");
    let adapter = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../scripts/dnstt-assurance-on-demand.py");
    let adapter = serde_json::to_string(&adapter)?;
    std::fs::write(
        &runner,
        format!(
            r#"#!/usr/bin/env python3
import json
import runpy
import sys
request = json.load(sys.stdin)
assert request["protocol"] == "dnstt"
interpret = runpy.run_path({adapter})["interpret"]
print(json.dumps(interpret(0, b'{{"result":"verified","protocol":"dnstt","stage":"transfer","https_requests":1,"elapsed_ms":1234}}')))
"#,
        ),
    )?;
    std::fs::set_permissions(&runner, std::fs::Permissions::from_mode(0o700))?;
    let request = serde_json::to_vec(&RunnerRequest {
        server: &server.address,
        protocol: "dnstt",
        ports: protocol.listen_ports(),
    })?;
    let result = run_runner_process_with_timeout(&runner, &request, Duration::from_secs(5))?
        .ok_or_else(|| anyhow::anyhow!("DNSTT fixture produced no result"))?;
    Ok(dnstt_runner_sample(
        server,
        protocol,
        RunnerAttempt::Result(result),
    ))
}

pub(crate) fn node_health_is_fresh(ts: chrono::DateTime<Utc>, now: chrono::DateTime<Utc>) -> bool {
    let age = now.signed_duration_since(ts);
    age >= chrono::Duration::zero() && age <= NODE_HEALTH_MAX_AGE
}

fn sample(
    server: &Server,
    protocol: &dyn Protocol,
    client_kind: &str,
    stage: AssuranceStage,
    state: AssuranceState,
    latency_ms: Option<u64>,
    failure_code: Option<&str>,
) -> ProtocolAssuranceSample {
    ProtocolAssuranceSample {
        ts: Utc::now(),
        server_id: server.id.clone(),
        protocol_id: protocol.id(),
        client_kind: sanitize_client_kind(client_kind),
        stage,
        state,
        latency_ms,
        failure_code: failure_code.map(|value| value.chars().take(128).collect()),
    }
}

async fn run_external_runner(
    server: &Server,
    protocol: &dyn Protocol,
    ports: &[(&str, u16)],
) -> anyhow::Result<RunnerAttempt> {
    let Ok(runner) = std::env::var("VPNCTLD_PROTOCOL_ASSURANCE_RUNNER") else {
        return Ok(RunnerAttempt::NotConfigured);
    };
    let request = RunnerRequest {
        server: &server.address,
        protocol: &protocol.id().0,
        ports,
    };
    invoke_runner(Path::new(runner.trim()), request, RUNNER_TIMEOUT).await
}

pub(crate) fn configured_dnstt_check_runner() -> Option<PathBuf> {
    let value = std::env::var_os("VPNCTLD_DNSTT_CHECK_RUNNER").filter(|value| !value.is_empty())?;
    match trusted_runner(Path::new(&value)) {
        Ok(path) => Some(path),
        Err(code) => {
            tracing::warn!(target: "vpnctld::assurance", code, "DNSTT on-demand runner is unavailable");
            None
        }
    }
}

pub(crate) fn trusted_runner(runner: &Path) -> Result<PathBuf, &'static str> {
    if !runner.is_absolute() {
        tracing::warn!(
            target = "vpnctld::assurance",
            "runner path must be absolute"
        );
        return Err("runner_invalid_path");
    }
    if std::fs::symlink_metadata(runner).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        tracing::warn!(
            target = "vpnctld::assurance",
            "runner path must not be a symlink"
        );
        return Err("runner_unsafe_path");
    }
    let runner = match std::fs::canonicalize(runner) {
        Ok(path) => path,
        Err(error) => {
            tracing::warn!(target = "vpnctld::assurance", %error, "runner canonicalization failed");
            return Err("runner_unavailable");
        }
    };
    let metadata = match std::fs::metadata(&runner) {
        Ok(metadata) => metadata,
        Err(error) => {
            tracing::warn!(target = "vpnctld::assurance", %error, "runner metadata unavailable");
            return Err("runner_unavailable");
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 == 0
        {
            tracing::warn!(
                target = "vpnctld::assurance",
                "runner must be root-owned, executable and not group/world writable"
            );
            return Err("runner_unsafe_permissions");
        }
        for parent in runner
            .ancestors()
            .skip(1)
            .take_while(|path| !path.as_os_str().is_empty())
        {
            if let Ok(parent_meta) = std::fs::metadata(parent)
                && (parent_meta.uid() != 0 || parent_meta.mode() & 0o022 != 0)
            {
                tracing::warn!(
                    target = "vpnctld::assurance",
                    "runner parent directory is not trusted"
                );
                return Err("runner_unsafe_path");
            }
        }
    }
    Ok(runner)
}

async fn invoke_runner(
    runner: &Path,
    request: RunnerRequest<'_>,
    runner_timeout: Duration,
) -> anyhow::Result<RunnerAttempt> {
    let runner = match trusted_runner(runner) {
        Ok(runner) => runner,
        Err(code) => return Ok(RunnerAttempt::Failed(code)),
    };
    let request = serde_json::to_vec(&request)?;
    if request.len() > 64 * 1024 {
        tracing::warn!(
            target = "vpnctld::assurance",
            "runner request exceeds 64 KiB"
        );
        return Ok(RunnerAttempt::Failed("runner_request_too_large"));
    }
    match tokio::task::spawn_blocking(move || {
        run_runner_process_with_timeout(&runner, &request, runner_timeout)
    })
    .await
    {
        Ok(Ok(Some(result))) => Ok(RunnerAttempt::Result(result)),
        Ok(Ok(None)) => Ok(RunnerAttempt::Failed("runner_invalid_result")),
        Ok(Err(error)) => {
            tracing::warn!(target = "vpnctld::assurance", %error, "external assurance runner failed");
            Ok(RunnerAttempt::Failed("runner_failed"))
        }
        Err(error) => {
            tracing::warn!(target = "vpnctld::assurance", %error, "external assurance runner task failed");
            Ok(RunnerAttempt::Failed("runner_task_failed"))
        }
    }
}

fn run_runner_process_with_timeout(
    runner: &std::path::Path,
    request: &[u8],
    runner_timeout: Duration,
) -> anyhow::Result<Option<RunnerResult>> {
    run_bounded_process(runner, request, runner_timeout, 4096)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(Into::into))
        .transpose()
}

pub(crate) fn run_bounded_process(
    runner: &Path,
    request: &[u8],
    runner_timeout: Duration,
    max_output: usize,
) -> anyhow::Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + runner_timeout;
    // The daemon owns cleanup even when SIGKILL prevents the runner's finally block.
    let work = tempfile::Builder::new()
        .prefix("vpnctl-assurance-owner-")
        .tempdir()?;
    let mut child = {
        let mut last_error = None;
        let mut child = None;
        for _ in 0..3 {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            match Command::new(runner)
                .env("TMPDIR", work.path())
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(spawned) => {
                    child = Some(spawned);
                    break;
                }
                Err(error) if error.raw_os_error() == Some(26) => {
                    last_error = Some(error);
                    std::thread::sleep(
                        Duration::from_millis(10)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
        match (child, last_error) {
            (Some(child), _) => child,
            (None, Some(error)) => return Err(error.into()),
            (None, None) => anyhow::bail!("runner spawn produced no result"),
        }
    };
    let group = Pid::from_raw(child.id() as i32);
    let request = request.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(&request);
        })
    });
    let stdout = child.stdout.take();
    let reader = stdout.map(|mut stdout| {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let read = stdout.read(&mut buf).unwrap_or(0);
                if read == 0 {
                    break;
                }
                if kept.len() <= max_output {
                    let remaining = (max_output + 1).saturating_sub(kept.len());
                    kept.extend_from_slice(&buf[..read.min(remaining)]);
                }
            }
            kept
        })
    });
    let status = wait_for_runner_exit(&mut child, deadline);
    // A runner can exit while its descendants still own the pipes.
    let killed = killpg(group, Signal::SIGKILL);
    if !matches!(&status, Ok(Some(_))) {
        let _ = child.kill();
        // Reap without extending the poller's deadline after a timeout/error.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    if let Some(writer) = writer {
        let _ = join_runner_thread_before(writer, deadline);
    }
    let output = reader.and_then(|reader| join_runner_thread_before(reader, deadline));
    if let Err(error) = killed
        && error != nix::errno::Errno::ESRCH
    {
        return Err(error.into());
    }
    let Some(status) = status? else {
        return Ok(None);
    };
    let Some(output) = output else {
        return Ok(None);
    };
    if !status.success() || output.len() > max_output {
        return Ok(None);
    }
    Ok(Some(output))
}

fn wait_for_runner_exit(
    child: &mut std::process::Child,
    deadline: Instant,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(
            Duration::from_millis(25).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn join_runner_thread_before<T>(
    thread: std::thread::JoinHandle<T>,
    deadline: Instant,
) -> Option<T> {
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(
            Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    thread.join().ok()
}

fn is_retryable_handshake_failure(result: &RunnerResult) -> bool {
    result.stage == AssuranceStage::Handshake
        && matches!(
            result.state,
            AssuranceState::Blocked | AssuranceState::Degraded
        )
}

fn lacks_probe_template(result: &RunnerResult) -> bool {
    result.failure_code.as_deref() == Some("probe_config_missing")
}

fn protocol_uses_external_runner(protocol: &str) -> bool {
    protocol != "wireguard"
}

fn sanitize_client_kind(value: &str) -> String {
    let value: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if value.is_empty() {
        "external-runner".into()
    } else {
        value
    }
}

const ASSURANCE_ALERT_PREFIX: &str = "protocol.assurance.failed.";

fn assurance_alert_kind(protocol: &str) -> String {
    format!("{ASSURANCE_ALERT_PREFIX}{protocol}")
}

async fn persist_and_alert(
    inv: &SqliteInventory,
    sample: &ProtocolAssuranceSample,
) -> anyhow::Result<()> {
    let kind = assurance_alert_kind(&sample.protocol_id.0);
    let has_open = inv
        .has_unacked_alert(&kind, Some(&sample.server_id))
        .await
        .unwrap_or(false);
    inv.record_protocol_assurance_sample(sample).await?;
    let failed = matches!(
        sample.state,
        AssuranceState::Blocked | AssuranceState::Degraded
    );
    if failed {
        let consecutive = inv
            .consecutive_protocol_assurance_failures(
                &sample.server_id,
                &sample.protocol_id,
                ALERT_FAILURE_TICKS,
            )
            .await?;
        if consecutive < ALERT_FAILURE_TICKS {
            return Ok(());
        }
        let payload = serde_json::json!({
            "protocol": sample.protocol_id.0,
            "client_kind": sample.client_kind,
            "stage": sample.stage.as_str(),
            "state": sample.state.as_str(),
            "failure_code": sample.failure_code,
        });
        let summary = format!(
            "protocol {} assurance failed at {}",
            sample.protocol_id.0,
            sample.stage.as_str()
        );
        if let Some(id) = inv
            .insert_alert_if_no_unacked(
                &kind,
                Some(&sample.server_id),
                "warning",
                &summary,
                Some(&payload.to_string()),
            )
            .await?
        {
            crate::node_probe_poller::audit_alert_fire(inv, &sample.server_id, id, &kind, &summary)
                .await;

            crate::node_probe_poller::push_alert(
                inv,
                &kind,
                "warning",
                crate::node_probe_poller::AlertSubject::Server(&sample.server_id),
                &payload,
                Some(id),
            )
            .await;
        }
    } else if has_open && recovers_open_alert(sample) {
        let payload = serde_json::json!({
            "protocol": sample.protocol_id.0,
            "client_kind": sample.client_kind,
            "stage": sample.stage.as_str(),
            "state": sample.state.as_str(),
            "latency_ms": sample.latency_ms,
        });

        crate::node_probe_poller::recover_alert(
            inv,
            &kind,
            &kind,
            &payload,
            &sample.server_id,
            None,
        )
        .await;
        crate::node_probe_poller::auto_ack(
            inv,
            &sample.server_id,
            &kind,
            "protocol assurance recovered",
        )
        .await;
    }
    Ok(())
}

fn recovers_open_alert(sample: &ProtocolAssuranceSample) -> bool {
    sample.state == AssuranceState::Verified
}

async fn resolve_unprobed_alerts(
    inv: &SqliteInventory,
    probed: &HashSet<(String, String)>,
) -> anyhow::Result<()> {
    for alert in inv.recent_alerts(10_000, false).await? {
        let Some(server_id) = &alert.server_id else {
            continue;
        };
        if !alert.kind.starts_with(ASSURANCE_ALERT_PREFIX)
            || probed.contains(&(server_id.0.clone(), alert.kind.clone()))
            || inv.maintenance_paused(server_id).await?
        {
            continue;
        }
        crate::node_probe_poller::auto_ack(
            inv,
            server_id,
            &alert.kind,
            "protocol no longer probed on this server",
        )
        .await;
    }
    Ok(())
}

pub async fn purge_old(
    inv: &SqliteInventory,
    days: u32,
) -> Result<u64, vpnctl_inventory::SqliteInventoryError> {
    inv.purge_protocol_assurance_older_than(days).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("runner.sh");
        std::fs::write(&path, format!("#!/bin/bash\n{body}\n")).unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&path, permissions).unwrap();
        (dir, path)
    }

    #[test]
    fn enabling_on_demand_assurance_skips_only_scheduled_dnstt() {
        assert!(scheduled_protocol("dnstt", false));
        assert!(!scheduled_protocol("dnstt", true));
        assert!(scheduled_protocol("hysteria2", true));
        assert!(scheduled_protocol("vless+reality", true));
    }

    #[test]
    fn node_health_freshness_rejects_future_samples_after_clock_step() {
        let sampled_at = Utc::now();
        assert!(node_health_is_fresh(sampled_at, sampled_at));
        assert!(node_health_is_fresh(
            sampled_at,
            sampled_at + NODE_HEALTH_MAX_AGE
        ));
        assert!(!node_health_is_fresh(
            sampled_at,
            sampled_at - chrono::Duration::milliseconds(1)
        ));
        assert!(!node_health_is_fresh(
            sampled_at,
            sampled_at + NODE_HEALTH_MAX_AGE + chrono::Duration::milliseconds(1)
        ));
    }

    #[test]
    fn unknown_results_never_recover_alerts() {
        let builtin = |code: &str| ProtocolAssuranceSample {
            ts: Utc::now(),
            server_id: vpnctl_core::ServerId("s".into()),
            protocol_id: vpnctl_core::ProtocolId("vless+reality".into()),
            client_kind: CLIENT_KIND.into(),
            stage: AssuranceStage::ExternalPath,
            state: AssuranceState::Unknown,
            latency_ms: None,
            failure_code: Some(code.into()),
        };
        for code in [
            "tcp_path_only",
            "udp_path_unverified",
            "no_probe_identity",
            "probe_template_missing",
            "probe_data_stale",
            "runner_failed",
        ] {
            assert!(!recovers_open_alert(&builtin(code)), "{code}");
        }
    }

    #[test]
    fn wireguard_runner_is_deliberately_not_configured() {
        assert!(!protocol_uses_external_runner("wireguard"));
        assert!(protocol_uses_external_runner("hysteria2"));
    }

    #[tokio::test]
    async fn unknown_path_checks_preserve_failure_until_verified() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let srv = server("unknown-recovery");
        inv.add_server(&srv).await.unwrap();
        let mut sample = ProtocolAssuranceSample {
            ts: Utc::now(),
            server_id: srv.id.clone(),
            protocol_id: vpnctl_core::ProtocolId("vless+reality".into()),
            client_kind: "xray".into(),
            stage: AssuranceStage::Handshake,
            state: AssuranceState::Blocked,
            latency_ms: None,
            failure_code: Some("handshake_timeout".into()),
        };
        for tick in 0..ALERT_FAILURE_TICKS {
            sample.ts =
                Utc::now() - chrono::Duration::seconds(i64::from(ALERT_FAILURE_TICKS - tick));
            persist_and_alert(&inv, &sample).await.unwrap();
        }
        let kind = assurance_alert_kind(&sample.protocol_id.0);
        assert!(inv.has_unacked_alert(&kind, Some(&srv.id)).await.unwrap());

        sample.client_kind = CLIENT_KIND.into();
        sample.stage = AssuranceStage::ExternalPath;
        sample.state = AssuranceState::Unknown;
        for code in ["tcp_path_only", "udp_path_unverified", "no_probe_identity"] {
            sample.ts = Utc::now();
            sample.failure_code = Some(code.into());
            persist_and_alert(&inv, &sample).await.unwrap();
            assert!(
                inv.has_unacked_alert(&kind, Some(&srv.id)).await.unwrap(),
                "{code}"
            );
        }

        sample.ts = Utc::now();
        sample.client_kind = "xray".into();
        sample.stage = AssuranceStage::Transfer;
        sample.state = AssuranceState::Verified;
        sample.failure_code = None;
        persist_and_alert(&inv, &sample).await.unwrap();
        assert!(!inv.has_unacked_alert(&kind, Some(&srv.id)).await.unwrap());
        assert_eq!(
            inv.recent_audit(20)
                .await
                .unwrap()
                .iter()
                .filter(|a| a.action == "alert.auto_ack")
                .count(),
            1
        );
    }

    #[test]
    fn alert_kind_is_canonical_per_protocol() {
        assert_eq!(
            assurance_alert_kind("hysteria2"),
            "protocol.assurance.failed.hysteria2"
        );
    }

    #[test]
    fn client_kind_is_bounded_and_sanitized() {
        assert_eq!(sanitize_client_kind("xray client!?"), "xrayclient");
        assert_eq!(sanitize_client_kind("!?"), "external-runner");
    }

    #[test]
    fn runner_parses_bounded_sanitized_result() {
        let (_dir, runner) = script(
            "cat >/dev/null; printf '%s' '{\"stage\":\"transfer\",\"state\":\"verified\",\"latency_ms\":12,\"failure_code\":null,\"client_kind\":\"xray\"}'",
        );
        let result = run_runner_process_with_timeout(&runner, b"{}", Duration::from_secs(1))
            .unwrap()
            .unwrap();
        assert_eq!(result.stage, AssuranceStage::Transfer);
        assert_eq!(result.state, AssuranceState::Verified);
        assert_eq!(result.client_kind, "xray");
    }

    #[test]
    fn runner_timeout_is_unknown_not_verified() {
        let (_dir, runner) = script("sleep 2");
        let result =
            run_runner_process_with_timeout(&runner, b"{}", Duration::from_millis(50)).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn runner_timeout_removes_credentials_owned_by_daemon() {
        let (dir, runner) = script("");
        let record = dir.path().join("workdir");
        std::fs::write(
            &runner,
            format!(
                "#!/bin/bash\nmkdir \"$TMPDIR/credentials\"\nprintf 'test credential' > \"$TMPDIR/credentials/config.json\"\nprintf '%s' \"$TMPDIR\" > '{}'\nkill -STOP $$\n",
                record.display(),
            ),
        )
        .unwrap();
        let result =
            run_runner_process_with_timeout(&runner, b"{}", Duration::from_secs(1)).unwrap();
        assert!(result.is_none());
        let work = std::fs::read_to_string(record).unwrap();
        assert!(!std::path::Path::new(&work).exists());
    }

    #[test]
    fn runner_exit_and_timeout_kill_background_stdout_holders() {
        for timed_out in [false, true] {
            let (dir, runner) = script("");
            let pid_file = dir.path().join("child.pid");
            std::fs::write(
                &runner,
                format!(
                    "#!/bin/bash\nsleep 10 &\nprintf '%s' \"$!\" > '{}'\ncat >/dev/null\nprintf '%s' '{{\"stage\":\"transfer\",\"state\":\"verified\"}}'\n{}\n",
                    pid_file.display(),
                    if timed_out { "wait" } else { "exit 0" },
                ),
            )
            .unwrap();
            let (done, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result =
                    run_runner_process_with_timeout(&runner, b"{}", Duration::from_millis(250));
                let _ = done.send(result);
            });
            let result = result
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap();
            assert_eq!(result.is_none(), timed_out);

            let pid = std::fs::read_to_string(&pid_file).unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            loop {
                let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"));
                if stat.is_err()
                    || stat.is_ok_and(|stat| {
                        stat.rsplit_once(") ")
                            .is_some_and(|(_, fields)| fields.starts_with('Z'))
                    })
                {
                    break;
                }
                assert!(Instant::now() < deadline, "runner descendant survived");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    #[test]
    fn runner_thread_join_obeys_deadline_without_pipe_eof() {
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn(move || wait.recv());
        let started = Instant::now();
        let result = join_runner_thread_before(reader, started + Duration::from_millis(25));
        release.send(()).unwrap();
        assert!(result.is_none());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn oversized_runner_output_is_rejected() {
        let (_dir, runner) = script("cat >/dev/null; head -c 5000 /dev/zero");
        let result =
            run_runner_process_with_timeout(&runner, b"{}", Duration::from_secs(1)).unwrap();
        assert!(result.is_none());
    }

    fn runner_result(
        stage: AssuranceStage,
        state: AssuranceState,
        code: Option<&str>,
    ) -> RunnerResult {
        RunnerResult {
            stage,
            state,
            latency_ms: None,
            failure_code: code.map(str::to_string),
            client_kind: "xray".into(),
        }
    }

    #[test]
    fn only_failed_handshakes_are_retried() {
        assert!(is_retryable_handshake_failure(&runner_result(
            AssuranceStage::Handshake,
            AssuranceState::Blocked,
            Some("handshake_timeout"),
        )));
        assert!(!is_retryable_handshake_failure(&runner_result(
            AssuranceStage::Transfer,
            AssuranceState::Verified,
            None,
        )));
        assert!(!is_retryable_handshake_failure(&runner_result(
            AssuranceStage::Transfer,
            AssuranceState::Blocked,
            Some("transfer_failed"),
        )));
        assert!(!is_retryable_handshake_failure(&runner_result(
            AssuranceStage::ClientImport,
            AssuranceState::Blocked,
            Some("probe_config_missing"),
        )));
    }

    #[test]
    fn missing_probe_template_is_not_a_protocol_failure() {
        assert!(lacks_probe_template(&runner_result(
            AssuranceStage::ClientImport,
            AssuranceState::Blocked,
            Some("probe_config_missing"),
        )));
        assert!(!lacks_probe_template(&runner_result(
            AssuranceStage::ClientImport,
            AssuranceState::Blocked,
            Some("probe_config_unsafe"),
        )));
    }

    fn server(id: &str) -> Server {
        Server {
            id: vpnctl_core::ServerId(id.into()),
            address: "127.0.0.1".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    #[tokio::test]
    async fn alerts_for_unprobed_protocols_are_resolved() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let srv = server("srv-a");
        inv.add_server(&srv).await.unwrap();
        let kept = assurance_alert_kind("vless+reality");
        let stale = assurance_alert_kind("anytls");
        for kind in [&kept, &stale] {
            inv.insert_alert_if_no_unacked(kind, Some(&srv.id), "warning", "failed", None)
                .await
                .unwrap()
                .unwrap();
        }
        inv.insert_alert_if_no_unacked("server.unreachable", Some(&srv.id), "warning", "x", None)
            .await
            .unwrap()
            .unwrap();
        let probed = HashSet::from([(srv.id.0.clone(), kept.clone())]);

        resolve_unprobed_alerts(&inv, &probed).await.unwrap();

        let open: Vec<String> = inv
            .recent_alerts(10, false)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.kind)
            .collect();
        assert!(
            open.contains(&kept),
            "probed protocol alert stays open: {open:?}"
        );
        assert!(
            open.contains(&"server.unreachable".to_string()),
            "non-assurance alerts untouched"
        );
        assert!(
            !open.contains(&stale),
            "unprobed protocol alert is resolved: {open:?}"
        );
    }
}
