use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use tempfile::TempDir;
use vpnctl_core::{CoreError, PinnedJumpRoute, Result, SshTransport};

use crate::host_keys::{HostKeyCache, HostKeyCacheKey, SharedHostKeyCache};

mod ha_bridge;

pub use ha_bridge::handle_ha_execute_request;

const DEFAULT_KNOWN_HOSTS: &str = "/var/lib/vpnctl/.ssh/known_hosts";

const DEFAULT_SSH_TIMEOUT_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DispatchOutcome {
    Completed(u8),
    Rejected,
    Uncertain,
}

#[derive(Debug)]
struct ExecutionFailure {
    error: CoreError,
    outcome: DispatchOutcome,
}

impl ExecutionFailure {
    fn rejected(error: CoreError) -> Self {
        Self {
            error,
            outcome: DispatchOutcome::Rejected,
        }
    }

    fn uncertain(error: CoreError) -> Self {
        Self {
            error,
            outcome: DispatchOutcome::Uncertain,
        }
    }

    fn observed_failure(error: CoreError, status: Option<std::process::ExitStatus>) -> Self {
        let outcome = status
            .and_then(|status| status.code())
            .filter(|code| (1..=254).contains(code))
            .map(|code| DispatchOutcome::Completed(code as u8))
            .unwrap_or(DispatchOutcome::Uncertain);
        Self { error, outcome }
    }
}

type ExecutionResult = std::result::Result<Vec<u8>, ExecutionFailure>;

fn default_ssh_timeout() -> Duration {
    let secs = std::env::var("VPNCTLD_SSH_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| (10..=3600).contains(s))
        .unwrap_or(DEFAULT_SSH_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

#[derive(Clone, Debug)]
pub struct SubprocessSshTransport {
    host: String,
    user: String,
    port: u16,
    jump: Option<PinnedJumpRoute>,
    target_fingerprint: Option<String>,
    key_path: PathBuf,
    known_hosts: PathBuf,
    timeout: Duration,
    host_keys: SharedHostKeyCache,
}

impl SubprocessSshTransport {
    pub fn new(host: impl Into<String>, user: impl Into<String>, key_path: PathBuf) -> Self {
        let known_hosts = if std::env::var_os("VPNCTLD_HA_EXECUTOR_SOCKET").is_some() {
            std::env::var_os("VPNCTLD_HA_KNOWN_HOSTS")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_KNOWN_HOSTS))
        } else {
            PathBuf::from(DEFAULT_KNOWN_HOSTS)
        };
        Self {
            host: host.into(),
            user: user.into(),
            port: 22,
            jump: None,
            target_fingerprint: None,
            key_path,
            known_hosts,
            timeout: default_ssh_timeout(),
            host_keys: Arc::new(HostKeyCache::default()),
        }
    }

    /// Share verified public host keys across periodic monitoring operations.
    /// Every SSH connection still authenticates and checks its pinned key.
    pub fn with_monitoring_cache(mut self) -> Self {
        static KEYS: LazyLock<SharedHostKeyCache> = LazyLock::new(Default::default);
        self.host_keys = Arc::clone(&KEYS);
        self
    }

    pub fn port(mut self, p: u16) -> Self {
        self.port = p;
        self
    }

    pub fn with_jump(mut self, jump: Option<PinnedJumpRoute>) -> Self {
        self.jump = jump;
        self
    }

    pub fn trusted_fingerprint(mut self, fingerprint: Option<String>) -> Self {
        self.target_fingerprint = fingerprint;
        self
    }

    pub fn known_hosts(mut self, path: PathBuf) -> Self {
        self.known_hosts = path;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn privileged_command(&self, command: &str) -> String {
        if self.user == "root" {
            command.to_string()
        } else {
            format!(
                "sudo -n sh -c {}",
                vpnctl_core::shell::single_quote(command)
            )
        }
    }

    fn build_direct_ssh_args(&self, remote_cmd: &str) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "-i".into(),
            self.key_path.to_string_lossy().into_owned(),
            "-p".into(),
            self.port.to_string(),
            "-o".into(),
            "BatchMode=yes".into(),
        ];
        args.extend(ssh_safety_opts(&self.known_hosts, false));
        args.push("--".into());
        args.push(format!("{}@{}", self.user, self.host));
        args.push(remote_cmd.to_string());
        args
    }

    pub async fn exec_with_stdin(&self, remote_cmd: &str, stdin_bytes: Vec<u8>) -> Result<Vec<u8>> {
        self.run(remote_cmd.to_string(), Some(stdin_bytes)).await
    }

    pub async fn exec_unprivileged(&self, remote_cmd: &str) -> Result<String> {
        let bytes = self.run(remote_cmd.to_string(), None).await?;
        String::from_utf8(bytes).map_err(|e| {
            CoreError::Transport(format!(
                "ssh {}@{}:{} non-UTF-8 stdout: {e}",
                self.user, self.host, self.port
            ))
        })
    }

    pub async fn exec_password(&self, password: &str, remote_cmd: &str) -> Result<String> {
        if let Some(socket) = std::env::var_os("VPNCTLD_HA_EXECUTOR_SOCKET") {
            let bytes =
                ha_bridge::execute(self, Path::new(&socket), remote_cmd, None, Some(password))
                    .await?;
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        let bytes = self.exec_password_local_bytes(password, remote_cmd).await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn exec_password_local_bytes(&self, password: &str, remote_cmd: &str) -> Result<Vec<u8>> {
        self.exec_password_local_outcome(password, remote_cmd)
            .await
            .map_err(|failure| failure.error)
    }

    async fn exec_password_local_outcome(
        &self,
        password: &str,
        remote_cmd: &str,
    ) -> ExecutionResult {
        if self.jump.is_some() {
            return Err(ExecutionFailure::rejected(CoreError::Transport(
                "password authentication through a jump host is not supported".into(),
            )));
        }
        let transport = self.clone();
        let password = password.to_string();
        let remote_cmd = remote_cmd.to_string();
        tokio::task::spawn_blocking(move || {
            // Keep the private known_hosts alive until sshpass and ssh have exited.
            let prepared = if transport.target_fingerprint.is_some() {
                Some(prepare_pinned_direct(&transport).map_err(ExecutionFailure::rejected)?)
            } else {
                None
            };
            let mut cmd = Command::new("sshpass");
            cmd.env("SSHPASS", &password).args([
                "-e",
                "ssh",
                "-o",
                "BatchMode=no",
                "-o",
                "PreferredAuthentications=password",
                "-o",
                "PubkeyAuthentication=no",
            ]);
            if let Some(prepared) = &prepared {
                cmd.args(prepared.final_args(&remote_cmd));
            } else {
                cmd.args(ssh_safety_opts(&transport.known_hosts, false))
                    .args(["-p", &transport.port.to_string(), "--"])
                    .arg(format!("{}@{}", transport.user, transport.host))
                    .arg(&remote_cmd);
            }
            let label = format!("{}@{}:{}", transport.user, transport.host, transport.port);
            run_child_with_timeout_outcome(cmd, None, transport.timeout, &label)
        })
        .await
        .map_err(|e| {
            ExecutionFailure::uncertain(CoreError::Transport(format!(
                "spawn_blocking JoinError: {e}"
            )))
        })?
    }

    async fn run(&self, remote_cmd: String, stdin_bytes: Option<Vec<u8>>) -> Result<Vec<u8>> {
        if let Some(socket) = std::env::var_os("VPNCTLD_HA_EXECUTOR_SOCKET") {
            return ha_bridge::execute(self, Path::new(&socket), &remote_cmd, stdin_bytes, None)
                .await;
        }
        self.run_local(remote_cmd, stdin_bytes).await
    }

    async fn run_local(&self, remote_cmd: String, stdin_bytes: Option<Vec<u8>>) -> Result<Vec<u8>> {
        self.run_local_outcome(remote_cmd, stdin_bytes)
            .await
            .map_err(|failure| failure.error)
    }

    async fn run_local_outcome(
        &self,
        remote_cmd: String,
        stdin_bytes: Option<Vec<u8>>,
    ) -> ExecutionResult {
        let transport = self.clone();
        let label = format!("{}@{}:{}", self.user, self.host, self.port);
        let handle = tokio::task::spawn_blocking(move || {
            if transport.jump.is_some() {
                let prepared =
                    prepare_pinned_jump(&transport).map_err(ExecutionFailure::rejected)?;
                let mut cmd = Command::new("ssh");
                cmd.args(prepared.final_args(&remote_cmd));
                run_child_with_timeout_outcome(cmd, stdin_bytes, transport.timeout, &label)
            } else if transport.target_fingerprint.is_some() {
                let prepared =
                    prepare_pinned_direct(&transport).map_err(ExecutionFailure::rejected)?;
                let mut cmd = Command::new("ssh");
                cmd.args(prepared.final_args(&remote_cmd));
                run_child_with_timeout_outcome(cmd, stdin_bytes, transport.timeout, &label)
            } else {
                let mut cmd = Command::new("ssh");
                cmd.args(transport.build_direct_ssh_args(&remote_cmd));
                run_child_with_timeout_outcome(cmd, stdin_bytes, transport.timeout, &label)
            }
        });
        handle.await.map_err(|e| {
            ExecutionFailure::uncertain(CoreError::Transport(format!(
                "spawn_blocking JoinError: {e}"
            )))
        })?
    }
}

const JUMP_ALIAS: &str = "vpnctl-pinned-jump";
const TARGET_ALIAS: &str = "vpnctl-pinned-target";

#[derive(Debug)]
struct PreparedJump {
    _dir: TempDir,
    config: PathBuf,
}

impl PreparedJump {
    fn final_args(&self, remote_cmd: &str) -> Vec<String> {
        vec![
            "-F".into(),
            self.config.to_string_lossy().into_owned(),
            "--".into(),
            TARGET_ALIAS.into(),
            remote_cmd.into(),
        ]
    }
}

/// One unauthenticated host-key probe. Extracted so the pinned paths can be
/// exercised against local fixtures, and so the probe a pinned path performs is
/// an explicit, countable step instead of an implicit side effect of every
/// command.
trait HostKeyProbe {
    /// Probe `host:port` from the controller.
    fn scan(&self, host: &str, port: u16) -> Result<Vec<u8>>;

    /// Probe the jump-reachable target through the already rendered jump
    /// configuration.
    fn scan_through_jump(
        &self,
        config: &Path,
        host: &str,
        port: u16,
        timeout: Duration,
        label: &str,
    ) -> Result<Vec<u8>>;
}

struct SystemHostKeyProbe;

impl HostKeyProbe for SystemHostKeyProbe {
    fn scan(&self, host: &str, port: u16) -> Result<Vec<u8>> {
        run_keyscan(host, port)
    }

    fn scan_through_jump(
        &self,
        config: &Path,
        host: &str,
        port: u16,
        timeout: Duration,
        label: &str,
    ) -> Result<Vec<u8>> {
        let target_port = port.to_string();
        let remote_scan = format!(
            "ssh-keyscan {}",
            vpnctl_host_fingerprint::build_keyscan_args(&target_port, host).join(" ")
        );
        let args = vec![
            "-F".to_string(),
            config.to_string_lossy().into_owned(),
            "--".to_string(),
            JUMP_ALIAS.to_string(),
            remote_scan,
        ];
        let mut stage = Command::new("ssh");
        stage.args(args);
        run_child_with_timeout(stage, None, timeout, label)
    }
}

/// Raw host key for one pin: reused when the same identity was already matched
/// in the selected cache, otherwise read once and retained.
///
/// A cached entry only replaces the unauthenticated probe that selects the raw
/// key behind the pin. OpenSSH still has to be presented that exact key, so a
/// node that changed its host key still fails the connection. A probe whose
/// keys do not contain the pin is never cached and fails closed.
fn pinned_raw_key(
    cache: &HostKeyCache,
    key: &HostKeyCacheKey,
    expected: &str,
    mismatch: impl FnOnce() -> CoreError,
    probe: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<String> {
    cache.get_or_probe(key, || {
        let scan = probe()?;
        let fingerprints = run_keyscan_fingerprints(&scan)?;
        select_matching_raw_key(&String::from_utf8_lossy(&scan), &fingerprints, expected)?
            .ok_or_else(mismatch)
    })
}

fn prepare_pinned_direct(transport: &SubprocessSshTransport) -> Result<PreparedJump> {
    prepare_pinned_direct_with(transport, &SystemHostKeyProbe)
}

fn prepare_pinned_direct_with(
    transport: &SubprocessSshTransport,
    probe: &impl HostKeyProbe,
) -> Result<PreparedJump> {
    let expected = transport
        .target_fingerprint
        .as_deref()
        .ok_or_else(|| CoreError::Transport("direct target fingerprint is missing".into()))?;
    let expected = vpnctl_host_fingerprint::canonicalize_sha256(expected)
        .ok_or_else(|| CoreError::Transport("direct target fingerprint is malformed".into()))?;
    validate_endpoint(
        "target host",
        &transport.host,
        "target user",
        &transport.user,
        transport.port,
    )?;
    let identity_path = identity_path_for_config(&transport.key_path)?;
    let key = pinned_raw_key(
        &transport.host_keys,
        &HostKeyCacheKey::direct(&transport.host, transport.port, &expected),
        &expected,
        || {
            CoreError::Transport(format!(
                "target host {}:{} did not present its inventory-pinned host key",
                transport.host, transport.port
            ))
        },
        || probe.scan(&transport.host, transport.port),
    )?;
    let dir = tempfile::Builder::new()
        .prefix("vpnctl-pinned-ssh-")
        .tempdir()
        .map_err(|e| {
            CoreError::Transport(format!("creating private SSH staging directory: {e}"))
        })?;
    let known_hosts = dir.path().join("known_hosts");
    let config = dir.path().join("ssh_config");
    std::fs::write(&known_hosts, known_hosts_entry(TARGET_ALIAS, &key)?)
        .map_err(|e| CoreError::Transport(format!("writing direct known_hosts: {e}")))?;
    let body = format!(
        "Host {TARGET_ALIAS}\n    HostName {}\n    User {}\n    Port {}\n    IdentityFile {}\n    IdentitiesOnly yes\n    BatchMode yes\n    StrictHostKeyChecking yes\n    UserKnownHostsFile {}\n    GlobalKnownHostsFile /dev/null\n    UpdateHostKeys no\n    HostKeyAlias {TARGET_ALIAS}\n",
        transport.host,
        transport.user,
        transport.port,
        config_quote(&identity_path.to_string_lossy()),
        known_hosts.display(),
    );
    std::fs::write(&config, body)
        .map_err(|e| CoreError::Transport(format!("writing direct ssh_config: {e}")))?;
    Ok(PreparedJump { _dir: dir, config })
}

fn validate_endpoint(
    host_label: &str,
    host: &str,
    user_label: &str,
    user: &str,
    port: u16,
) -> Result<()> {
    if host.is_empty()
        || !host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'%' | b'[' | b']')
        })
    {
        return Err(CoreError::Transport(format!("invalid {host_label}")));
    }
    if user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(CoreError::Transport(format!("invalid {user_label}")));
    }
    if port == 0 {
        return Err(CoreError::Transport("SSH port must be non-zero".into()));
    }
    Ok(())
}

fn identity_path_for_config(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| CoreError::Transport(format!("resolving current directory: {e}")))?
            .join(path)
    };
    let raw = absolute
        .to_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CoreError::Transport("identity path is empty or non-UTF-8".into()))?;
    if raw.chars().any(char::is_control) || raw.contains('%') {
        return Err(CoreError::Transport(
            "identity path must contain no control characters or '%' tokens".into(),
        ));
    }
    Ok(absolute)
}

fn prepare_pinned_jump(transport: &SubprocessSshTransport) -> Result<PreparedJump> {
    prepare_pinned_jump_with(transport, &SystemHostKeyProbe)
}

fn prepare_pinned_jump_with(
    transport: &SubprocessSshTransport,
    probe: &impl HostKeyProbe,
) -> Result<PreparedJump> {
    let route = transport
        .jump
        .as_ref()
        .ok_or_else(|| CoreError::Transport("pinned jump route is missing".into()))?;
    validate_pinned_jump(transport, route)?;
    let mut normalized = transport.clone();
    normalized.key_path = identity_path_for_config(&transport.key_path)?;

    let jump_key = pinned_raw_key(
        &transport.host_keys,
        &HostKeyCacheKey::direct(&route.host, route.port, &route.jump_fingerprint),
        &route.jump_fingerprint,
        || {
            CoreError::Transport(format!(
                "jump host {}:{} did not present its pinned host key",
                route.host, route.port
            ))
        },
        || probe.scan(&route.host, route.port),
    )?;

    let dir = tempfile::Builder::new()
        .prefix("vpnctl-pinned-ssh-")
        .tempdir()
        .map_err(|e| {
            CoreError::Transport(format!("creating private SSH staging directory: {e}"))
        })?;
    let known_hosts = dir.path().join("known_hosts");
    let config = dir.path().join("ssh_config");

    let target_key = pinned_raw_key(
        &transport.host_keys,
        &HostKeyCacheKey::through_jump(
            &transport.host,
            transport.port,
            &route.target_fingerprint,
            &route.host,
            route.port,
            &route.jump_fingerprint,
        ),
        &route.target_fingerprint,
        || {
            CoreError::Transport(format!(
                "target host {}:{} did not present its pinned host key",
                transport.host, transport.port
            ))
        },
        || {
            // The staged route only exists to reach the target once; a reused
            // target key skips both the file work and the extra SSH session.
            std::fs::write(&known_hosts, known_hosts_entry(JUMP_ALIAS, &jump_key)?)
                .map_err(|e| CoreError::Transport(format!("writing staged known_hosts: {e}")))?;
            std::fs::write(
                &config,
                render_ssh_config(&normalized, route, &known_hosts, false),
            )
            .map_err(|e| CoreError::Transport(format!("writing staged ssh_config: {e}")))?;
            probe.scan_through_jump(
                &config,
                &transport.host,
                transport.port,
                transport.timeout,
                &format!("pinned jump scan via {}:{}", route.host, route.port),
            )
        },
    )?;

    let entries = format!(
        "{}{}",
        known_hosts_entry(JUMP_ALIAS, &jump_key)?,
        known_hosts_entry(TARGET_ALIAS, &target_key)?
    );
    std::fs::write(&known_hosts, entries)
        .map_err(|e| CoreError::Transport(format!("writing final known_hosts: {e}")))?;
    std::fs::write(
        &config,
        render_ssh_config(&normalized, route, &known_hosts, true),
    )
    .map_err(|e| CoreError::Transport(format!("writing final ssh_config: {e}")))?;

    Ok(PreparedJump { _dir: dir, config })
}

fn validate_pinned_jump(transport: &SubprocessSshTransport, route: &PinnedJumpRoute) -> Result<()> {
    for (label, value) in [
        ("target host", transport.host.as_str()),
        ("jump host", route.host.as_str()),
    ] {
        if value.is_empty()
            || !value.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'-' | b'_' | b':' | b'%' | b'[' | b']')
            })
        {
            return Err(CoreError::Transport(format!("invalid {label}")));
        }
    }
    for (label, value) in [
        ("target user", transport.user.as_str()),
        ("jump user", route.user.as_str()),
    ] {
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(CoreError::Transport(format!("invalid {label}")));
        }
    }
    if transport.port == 0 || route.port == 0 {
        return Err(CoreError::Transport("SSH ports must be non-zero".into()));
    }
    for (label, fingerprint) in [
        ("jump", route.jump_fingerprint.as_str()),
        ("target", route.target_fingerprint.as_str()),
    ] {
        if vpnctl_host_fingerprint::canonicalize_sha256(fingerprint).as_deref() != Some(fingerprint)
        {
            return Err(CoreError::Transport(format!(
                "{label} fingerprint is not canonical SHA256"
            )));
        }
    }
    identity_path_for_config(&transport.key_path)?;
    Ok(())
}

fn run_keyscan(host: &str, port: u16) -> Result<Vec<u8>> {
    let port = port.to_string();
    let mut cmd = Command::new("ssh-keyscan");
    cmd.args(vpnctl_host_fingerprint::build_keyscan_args(&port, host));
    let output = run_child_with_timeout(cmd, None, Duration::from_secs(12), "pinned host keyscan")?;
    if output.is_empty() {
        return Err(CoreError::Transport(
            "ssh-keyscan for pinned host returned no keys".into(),
        ));
    }
    Ok(output)
}

fn run_keyscan_fingerprints(scan: &[u8]) -> Result<Vec<String>> {
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(["-lf", "-"]);
    let output = run_child_with_timeout(
        cmd,
        Some(scan.to_vec()),
        Duration::from_secs(12),
        "pinned host fingerprint",
    )?;
    Ok(vpnctl_host_fingerprint::extract_all_sha256_tokens(
        &String::from_utf8_lossy(&output),
    ))
}

fn select_matching_raw_key(
    scan: &str,
    fingerprints: &[String],
    expected: &str,
) -> Result<Option<String>> {
    let lines: Vec<&str> = scan
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if lines.len() != fingerprints.len() {
        return Err(CoreError::Transport(
            "ssh-keyscan keys did not align with ssh-keygen fingerprints".into(),
        ));
    }
    Ok(lines
        .into_iter()
        .zip(fingerprints)
        .find(|(_, fingerprint)| vpnctl_host_fingerprint::fingerprints_match(expected, fingerprint))
        .map(|(line, _)| line.to_string()))
}

fn known_hosts_entry(alias: &str, raw_key: &str) -> Result<String> {
    let (_, key) = raw_key.split_once(char::is_whitespace).ok_or_else(|| {
        CoreError::Transport("ssh-keyscan returned a malformed host key line".into())
    })?;
    Ok(format!("{alias} {}\n", key.trim_start()))
}

fn render_ssh_config(
    transport: &SubprocessSshTransport,
    route: &PinnedJumpRoute,
    known_hosts: &Path,
    include_target: bool,
) -> String {
    let identity = config_quote(&transport.key_path.to_string_lossy());
    let known_hosts = config_quote(&known_hosts.to_string_lossy());
    let common = format!(
        "  IdentityFile {identity}\n  IdentitiesOnly yes\n  BatchMode yes\n  StrictHostKeyChecking yes\n  UserKnownHostsFile {known_hosts}\n  GlobalKnownHostsFile /dev/null\n  UpdateHostKeys no\n  ConnectTimeout 10\n  ServerAliveInterval 15\n  ServerAliveCountMax 2\n"
    );
    let mut config = format!(
        "Host {JUMP_ALIAS}\n  HostName {}\n  User {}\n  Port {}\n  HostKeyAlias {JUMP_ALIAS}\n{common}",
        route.host, route.user, route.port
    );
    if include_target {
        config.push_str(&format!(
            "Host {TARGET_ALIAS}\n  HostName {}\n  User {}\n  Port {}\n  HostKeyAlias {TARGET_ALIAS}\n  ProxyJump {JUMP_ALIAS}\n{common}",
            transport.host, transport.user, transport.port
        ));
    }
    config
}

fn config_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn run_child_with_timeout(
    cmd: Command,
    stdin_bytes: Option<Vec<u8>>,
    timeout: Duration,
    label: &str,
) -> Result<Vec<u8>> {
    run_child_with_timeout_outcome(cmd, stdin_bytes, timeout, label)
        .map_err(|failure| failure.error)
}

fn run_child_with_timeout_outcome(
    mut cmd: Command,
    stdin_bytes: Option<Vec<u8>>,
    timeout: Duration,
    label: &str,
) -> ExecutionResult {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::process::CommandExt;

    let deadline = Instant::now() + timeout;

    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|e| {
        ExecutionFailure::rejected(CoreError::Transport(format!("spawning ssh {label}: {e}")))
    })?;

    let pid = child.id();
    let kill_and_reap = |child: &mut std::process::Child| {
        #[cfg(unix)]
        let _ = Command::new("kill")
            .args(["-s", "KILL", "--", &format!("-{pid}")])
            .status();
        let _ = child.kill();
        let _ = child.wait();
    };

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let output_exceeded = Arc::new(AtomicBool::new(false));
    let out_exceeded = Arc::clone(&output_exceeded);
    let out_reader =
        std::thread::spawn(move || read_capped(out_pipe, crate::MAX_STDOUT_BYTES, &out_exceeded));
    let err_exceeded = Arc::clone(&output_exceeded);
    let err_reader =
        std::thread::spawn(move || read_capped(err_pipe, crate::MAX_STDERR_BYTES, &err_exceeded));

    let mut in_writer = if let (Some(bytes), Some(mut sin)) = (stdin_bytes, child.stdin.take()) {
        Some(std::thread::spawn(move || {
            let res = sin.write_all(&bytes);
            drop(sin);
            res
        }))
    } else {
        None
    };

    let status = loop {
        if output_exceeded.load(Ordering::Relaxed) {
            kill_and_reap(&mut child);
            let _ = out_reader.join();
            let _ = err_reader.join();
            if let Some(w) = in_writer {
                let _ = w.join();
            }
            return Err(ExecutionFailure::uncertain(output_limit_error(label)));
        }
        if Instant::now() >= deadline {
            kill_and_reap(&mut child);
            let _ = out_reader.join();
            let _ = err_reader.join();
            if let Some(w) = in_writer {
                let _ = w.join();
            }
            return Err(ExecutionFailure::uncertain(CoreError::Transport(format!(
                "ssh {label} timed out after {timeout:?} (remote command killed)"
            ))));
        }

        match child.try_wait() {
            Ok(Some(status))
                if out_reader.is_finished()
                    && err_reader.is_finished()
                    && in_writer.as_ref().is_none_or(|writer| writer.is_finished()) =>
            {
                break status;
            }
            Ok(observed_status) => {
                if let Some(ref w) = in_writer
                    && w.is_finished()
                    && let Some(w) = in_writer.take()
                {
                    match w.join() {
                        Ok(Err(e)) => {
                            kill_and_reap(&mut child);
                            let _ = out_reader.join();
                            let _ = err_reader.join();
                            return Err(ExecutionFailure::observed_failure(
                                CoreError::Transport(format!("ssh stdin write {label}: {e}")),
                                observed_status,
                            ));
                        }
                        Err(_) => {
                            kill_and_reap(&mut child);
                            let _ = out_reader.join();
                            let _ = err_reader.join();
                            return Err(ExecutionFailure::observed_failure(
                                CoreError::Transport(format!(
                                    "ssh stdin write {label}: writer thread panicked"
                                )),
                                observed_status,
                            ));
                        }
                        Ok(Ok(())) => {}
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                kill_and_reap(&mut child);
                let _ = out_reader.join();
                let _ = err_reader.join();
                if let Some(w) = in_writer {
                    let _ = w.join();
                }
                return Err(ExecutionFailure::uncertain(CoreError::Transport(format!(
                    "ssh wait {label}: {e}"
                ))));
            }
        }
    };

    let stdout = out_reader.join().unwrap_or_default();
    let stderr = err_reader.join().unwrap_or_default();

    if output_exceeded.load(Ordering::Relaxed) {
        kill_and_reap(&mut child);
        if let Some(w) = in_writer {
            let _ = w.join();
        }
        return Err(ExecutionFailure::uncertain(output_limit_error(label)));
    }

    if let Some(w) = in_writer {
        match w.join() {
            Ok(Err(e)) => {
                if !status.success() {
                    let stderr = String::from_utf8_lossy(&stderr);
                    return Err(ExecutionFailure::observed_failure(
                        CoreError::Transport(format!(
                            "ssh {label} exit={:?} stderr={}",
                            status.code(),
                            stderr.trim()
                        )),
                        Some(status),
                    ));
                }
                return Err(ExecutionFailure::uncertain(CoreError::Transport(format!(
                    "ssh stdin write {label}: {e}"
                ))));
            }
            Err(_) => {
                return Err(ExecutionFailure::observed_failure(
                    CoreError::Transport(format!(
                        "ssh stdin write {label}: writer thread panicked"
                    )),
                    Some(status),
                ));
            }
            Ok(Ok(())) => {}
        }
    }

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr);
        return Err(ExecutionFailure::observed_failure(
            CoreError::Transport(format!(
                "ssh {label} exit={:?} stderr={}",
                status.code(),
                stderr.trim()
            )),
            Some(status),
        ));
    }
    Ok(stdout)
}

fn read_capped(pipe: Option<impl std::io::Read>, limit: usize, exceeded: &AtomicBool) -> Vec<u8> {
    use std::io::Read;

    let mut buf = Vec::new();
    if let Some(pipe) = pipe {
        let _ = pipe.take((limit + 1) as u64).read_to_end(&mut buf);
        if buf.len() > limit {
            exceeded.store(true, Ordering::Relaxed);
            buf.truncate(limit);
        }
    }
    buf
}

fn output_limit_error(label: &str) -> CoreError {
    CoreError::Transport(format!(
        "ssh {label} output limit exceeded (stdout: {} bytes, stderr: {} bytes; remote command killed)",
        crate::MAX_STDOUT_BYTES,
        crate::MAX_STDERR_BYTES,
    ))
}

#[async_trait]
impl SshTransport for SubprocessSshTransport {
    fn target_port(&self) -> Option<u16> {
        Some(self.port)
    }

    async fn exec(&self, cmd: &str) -> Result<String> {
        let bytes = self.run(self.privileged_command(cmd), None).await?;
        String::from_utf8(bytes).map_err(|e| {
            CoreError::Transport(format!(
                "ssh {}@{}:{} non-UTF-8 stdout: {e}",
                self.user, self.host, self.port
            ))
        })
    }

    async fn exec_unprivileged(&self, cmd: &str) -> Result<String> {
        SubprocessSshTransport::exec_unprivileged(self, cmd).await
    }

    async fn upload(&self, path: &str, content: &[u8]) -> Result<()> {
        if path.contains('\'') {
            return Err(CoreError::Transport(format!(
                "upload: path with single quote not supported: {path:?}"
            )));
        }
        let b64 = B64_STANDARD.encode(content);
        let remote_cmd = self.privileged_command(&format!("set -eu; base64 -d > '{path}'"));
        self.run(remote_cmd, Some(b64.into_bytes())).await?;
        Ok(())
    }

    async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        if path.contains('\'') {
            return Err(CoreError::Transport(format!(
                "read_file: path with single quote not supported: {path:?}"
            )));
        }
        let remote_cmd = self.privileged_command(&format!("base64 < '{path}'"));
        let bytes = self.run(remote_cmd, None).await?;
        let b64 = String::from_utf8(bytes).map_err(|e| {
            CoreError::Transport(format!(
                "read_file {}@{}:{path} non-UTF-8: {e}",
                self.user, self.host
            ))
        })?;
        B64_STANDARD
            .decode(b64.trim().replace('\n', ""))
            .map_err(|e| {
                CoreError::Transport(format!(
                    "read_file {}@{}:{path} base64 decode failed: {e}",
                    self.user, self.host
                ))
            })
    }
}

pub fn ssh_safety_opts(known_hosts: &std::path::Path, require_pinned: bool) -> Vec<String> {
    vec![
        "-o".into(),
        if require_pinned {
            "StrictHostKeyChecking=yes".into()
        } else {
            "StrictHostKeyChecking=accept-new".into()
        },
        "-o".into(),
        format!("UserKnownHostsFile={}", known_hosts.display()),
        "-o".into(),
        "ConnectTimeout=10".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=2".into(),
    ]
}

pub async fn ensure_deploy_key(path: &Path) -> std::io::Result<()> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || ensure_deploy_key_sync(&owned))
        .await
        .map_err(|e| std::io::Error::other(format!("spawn_blocking JoinError: {e}")))?
}

fn ensure_deploy_key_sync(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        return validate_deploy_key_sync(path);
    }
    if std::env::var_os("VPNCTLD_HA_EXECUTOR_SOCKET").is_some() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "HA deploy key {} is missing; refusing to generate a new identity",
                path.display()
            ),
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(parent)?.permissions();
            perms.set_mode(0o700);
            std::fs::set_permissions(parent, perms)?;
        }
    }
    let status = Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-q",
            "-N",
            "",
            "-C",
            "vpnctld-deploy",
            "-f",
            &path.to_string_lossy(),
        ])
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "ssh-keygen for {} failed: exit={:?}",
            path.display(),
            status.code()
        )));
    }
    validate_deploy_key_sync(path)
}

fn validate_deploy_key_sync(path: &Path) -> std::io::Result<()> {
    let output = Command::new("ssh-keygen")
        .args(["-y", "-P", "", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "cannot derive deploy public key from {}: ssh-keygen exit={:?}",
            path.display(),
            output.status.code()
        )));
    }
    let derived = String::from_utf8(output.stdout)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.utf8_error()))?;
    let pub_path = public_key_path(path);
    match std::fs::read_to_string(&pub_path) {
        Ok(public) => {
            if public.trim().lines().count() != 1
                || !public
                    .split_whitespace()
                    .take(2)
                    .eq(derived.split_whitespace().take(2))
            {
                return Err(std::io::Error::other(format!(
                    "deploy public key {} does not match private key {}",
                    pub_path.display(),
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pub_path)?;
            file.write_all(derived.as_bytes())?;
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

pub fn public_key_path(private_path: &Path) -> PathBuf {
    let mut pub_path = private_path.as_os_str().to_os_string();
    pub_path.push(".pub");
    PathBuf::from(pub_path)
}

pub fn read_public_key(private_path: &Path) -> std::io::Result<String> {
    let pub_path = public_key_path(private_path);
    let raw = std::fs::read_to_string(&pub_path)?;
    Ok(raw.trim_end().to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn subprocess_rejects_excess_output_and_kills_child() {
        for (stream, limit) in [
            ("stdout", crate::MAX_STDOUT_BYTES),
            ("stderr", crate::MAX_STDERR_BYTES),
        ] {
            let dir = TempDir::new().unwrap();
            let pid_path = dir.path().join("pid");
            let redirect = if stream == "stderr" { " >&2" } else { "" };
            let mut cmd = Command::new("bash");
            cmd.args([
                "-c",
                &format!(
                    "printf '%s' \"$$\" > \"$1\"; head -c {} /dev/zero{redirect}; sleep 30",
                    limit + 1
                ),
                "output-limit-test",
            ])
            .arg(&pid_path);
            let error = run_child_with_timeout(cmd, None, Duration::from_secs(10), "test")
                .unwrap_err()
                .to_string();
            assert!(error.contains("output limit exceeded"), "{stream}: {error}");
            assert!(error.len() < 256);
            let pid = std::fs::read_to_string(pid_path).unwrap();
            assert!(
                !Command::new("kill")
                    .args(["-0", &pid])
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }

    #[test]
    fn spawn_failure_is_rejected_but_timeout_and_signal_are_uncertain() {
        let dir = TempDir::new().unwrap();
        let failure = run_child_with_timeout_outcome(
            Command::new(dir.path().join("missing")),
            None,
            Duration::from_secs(1),
            "fixture",
        )
        .unwrap_err();
        assert_eq!(failure.outcome, DispatchOutcome::Rejected);
        for (script, timeout) in [
            ("exec /bin/sleep 1", Duration::from_millis(20)),
            ("kill -TERM $$", Duration::from_secs(5)),
        ] {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script]);
            let failure =
                run_child_with_timeout_outcome(cmd, None, timeout, "fixture").unwrap_err();
            assert_eq!(failure.outcome, DispatchOutcome::Uncertain);
        }
    }

    #[tokio::test]
    async fn ensure_deploy_key_rejects_mismatched_public_half_without_overwriting_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("deploy");
        let other = dir.path().join("other");
        ensure_deploy_key(&path).await.unwrap();
        ensure_deploy_key(&other).await.unwrap();
        let private = std::fs::read(&path).unwrap();
        let wrong_public = read_public_key(&other).unwrap();
        std::fs::write(public_key_path(&path), &wrong_public).unwrap();

        let err = ensure_deploy_key(&path).await.unwrap_err().to_string();

        assert!(err.contains("does not match private key"));
        assert_eq!(std::fs::read(&path).unwrap(), private);
        assert_eq!(read_public_key(&path).unwrap(), wrong_public);
    }

    const FP_A: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const FP_B: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn make_transport() -> SubprocessSshTransport {
        SubprocessSshTransport::new("203.0.113.7", "root", PathBuf::from("/tmp/test-key"))
            .port(2222)
    }

    fn route() -> PinnedJumpRoute {
        PinnedJumpRoute {
            host: "198.51.100.4".into(),
            user: "bastion".into(),
            port: 2200,
            jump_fingerprint: FP_A.into(),
            target_fingerprint: FP_B.into(),
        }
    }

    #[test]
    fn pinned_route_validation_rejects_unsafe_or_unpinned_fields() {
        let transport = make_transport();
        assert!(validate_pinned_jump(&transport, &route()).is_ok());

        let mut invalid = route();
        invalid.host = "bad;host".into();
        assert!(validate_pinned_jump(&transport, &invalid).is_err());

        let mut invalid = route();
        invalid.target_fingerprint = "SHA256:short".into();
        assert!(validate_pinned_jump(&transport, &invalid).is_err());

        let mut invalid = route();
        invalid.port = 0;
        assert!(validate_pinned_jump(&transport, &invalid).is_err());
    }

    #[test]
    fn generated_config_pins_both_aliases_and_proxyjump() {
        let transport = make_transport();
        let config = render_ssh_config(
            &transport,
            &route(),
            Path::new("/tmp/private/known_hosts"),
            true,
        );
        for required in [
            "Host vpnctl-pinned-jump",
            "HostKeyAlias vpnctl-pinned-jump",
            "Host vpnctl-pinned-target",
            "HostKeyAlias vpnctl-pinned-target",
            "ProxyJump vpnctl-pinned-jump",
            "StrictHostKeyChecking yes",
            "GlobalKnownHostsFile /dev/null",
            "UpdateHostKeys no",
            "UserKnownHostsFile \"/tmp/private/known_hosts\"",
        ] {
            assert!(config.contains(required), "missing {required:?}: {config}");
        }
        assert!(!config.contains("accept-new"));
    }

    fn fixture_host_key(dir: &Path, name: &str) -> (String, String) {
        let private = dir.join(name);
        let generated = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&private)
            .status()
            .expect("ssh-keygen fixture");
        assert!(generated.success(), "ssh-keygen fixture failed");
        let public = std::fs::read_to_string(public_key_path(&private)).expect("public key");
        let key = public
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let listing = Command::new("ssh-keygen")
            .args(["-l", "-E", "sha256", "-f"])
            .arg(public_key_path(&private))
            .output()
            .expect("ssh-keygen fingerprint");
        assert!(listing.status.success(), "ssh-keygen fingerprint failed");
        let fingerprint = vpnctl_host_fingerprint::extract_sha256_token(&String::from_utf8_lossy(
            &listing.stdout,
        ))
        .expect("SHA256 fingerprint token");
        (fingerprint, key)
    }

    fn scan_line(host: &str, port: u16, key: &str) -> String {
        format!("[{host}]:{port} {key}\n")
    }

    /// Offline stand-in for `ssh-keyscan`: real key material and real
    /// `ssh-keygen` fingerprinting, no network.
    #[derive(Default)]
    struct FixtureProbe {
        direct: std::sync::Mutex<HashMap<(String, u16), Vec<u8>>>,
        through_jump: std::sync::Mutex<HashMap<(String, u16), Vec<u8>>>,
        direct_calls: AtomicUsize,
        jump_calls: AtomicUsize,
    }

    impl FixtureProbe {
        fn serve(&self, host: &str, port: u16, scan: &str) {
            self.direct
                .lock()
                .expect("direct fixture lock")
                .insert((host.to_string(), port), scan.as_bytes().to_vec());
        }

        fn direct_calls(&self) -> usize {
            self.direct_calls.load(Ordering::SeqCst)
        }

        fn jump_calls(&self) -> usize {
            self.jump_calls.load(Ordering::SeqCst)
        }
    }

    impl HostKeyProbe for FixtureProbe {
        fn scan(&self, host: &str, port: u16) -> Result<Vec<u8>> {
            self.direct_calls.fetch_add(1, Ordering::SeqCst);
            self.direct
                .lock()
                .expect("direct fixture lock")
                .get(&(host.to_string(), port))
                .cloned()
                .ok_or_else(|| {
                    CoreError::Transport(format!("fixture has no scan for {host}:{port}"))
                })
        }

        fn scan_through_jump(
            &self,
            _config: &Path,
            host: &str,
            port: u16,
            _timeout: Duration,
            _label: &str,
        ) -> Result<Vec<u8>> {
            self.jump_calls.fetch_add(1, Ordering::SeqCst);
            self.through_jump
                .lock()
                .expect("jump fixture lock")
                .get(&(host.to_string(), port))
                .cloned()
                .ok_or_else(|| {
                    CoreError::Transport(format!("fixture has no jump scan for {host}:{port}"))
                })
        }
    }

    fn pinned_transport(host: &str, port: u16, fingerprint: &str) -> SubprocessSshTransport {
        SubprocessSshTransport::new(host, "root", PathBuf::from("/tmp/test-key"))
            .port(port)
            .trusted_fingerprint(Some(fingerprint.into()))
    }

    #[test]
    fn foreign_host_key_is_rejected_and_never_cached() {
        let dir = TempDir::new().unwrap();
        let (pinned, _pinned_key) = fixture_host_key(dir.path(), "pinned");
        let (_foreign, foreign_key) = fixture_host_key(dir.path(), "foreign");
        let probe = FixtureProbe::default();
        probe.serve("host.al", 22, &scan_line("host.al", 22, &foreign_key));
        let transport = pinned_transport("host.al", 22, &pinned);

        for _ in 0..2 {
            let error = prepare_pinned_direct_with(&transport, &probe).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("did not present its inventory-pinned host key"),
                "{error}"
            );
        }
        assert_eq!(probe.direct_calls(), 2, "a mismatch is never cached");
        assert_eq!(transport.host_keys.len(), 0);
    }
}
