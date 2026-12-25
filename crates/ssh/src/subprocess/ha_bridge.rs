use std::io::Read;
use std::path::Path;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use vpnctl_core::{CoreError, PinnedJumpRoute, Result};

use super::{DispatchOutcome, SubprocessSshTransport};

const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_TIMEOUT_MS: u64 = 3_600_000;
static KNOWN_HOSTS_UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    host: String,
    user: String,
    port: u16,
    jump: Option<PinnedJumpRoute>,
    target_fingerprint: Option<String>,
    timeout_ms: u64,
    known_hosts_b64: Option<String>,
    operation: Operation,
    remote_cmd: String,
    stdin_b64: Option<String>,
    password: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Exec,
    ExecPassword,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    ok: bool,
    stdout_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    known_hosts_b64: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Completed,
    Rejected,
    Uncertain,
}

impl Response {
    fn validate_outcome(&self) -> Result<()> {
        let valid = match (&self.outcome, self.exit_code) {
            (None, None) => true,
            (Some(Outcome::Completed), Some(code @ 0..=254)) => self.ok == (code == 0),
            (Some(Outcome::Rejected | Outcome::Uncertain), None) => !self.ok,
            _ => false,
        };
        if !valid {
            return Err(transport_error("invalid response outcome evidence"));
        }
        Ok(())
    }

    fn failure(outcome: DispatchOutcome) -> Self {
        let (outcome, exit_code, error) = match outcome {
            DispatchOutcome::Completed(code) => (
                Outcome::Completed,
                Some(code),
                format!("remote command failed (exit code {code})"),
            ),
            DispatchOutcome::Rejected => (
                Outcome::Rejected,
                None,
                "request rejected before remote dispatch".into(),
            ),
            DispatchOutcome::Uncertain => (
                Outcome::Uncertain,
                None,
                "remote outcome uncertain; never retry".into(),
            ),
        };
        Self {
            ok: false,
            stdout_b64: String::new(),
            outcome: Some(outcome),
            exit_code,
            error: Some(error),
            known_hosts_b64: None,
        }
    }
}

fn transport_error(message: impl Into<String>) -> CoreError {
    CoreError::Transport(format!("HA executor: {}", message.into()))
}

fn encode_frame(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| transport_error(format!("encoding JSON frame: {e}")))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(transport_error("JSON frame exceeds 64 MiB"));
    }
    Ok(bytes)
}

fn decode_bytes(value: &str, field: &str) -> Result<Vec<u8>> {
    B64_STANDARD
        .decode(value)
        .map_err(|_| transport_error(format!("invalid base64 in {field}")))
}

fn read_known_hosts(path: &Path) -> Result<Option<Vec<u8>>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(transport_error(format!("reading known_hosts: {e}"))),
    };
    let mut bytes = Vec::new();
    file.take((MAX_FRAME_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| transport_error(format!("reading known_hosts: {e}")))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(transport_error("known_hosts exceeds 64 MiB"));
    }
    Ok(Some(bytes))
}

fn write_known_hosts(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| transport_error(format!("staging known_hosts update: {e}")))?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|e| transport_error(format!("writing known_hosts update: {e}")))?;
    staged
        .persist(path)
        .map_err(|e| transport_error(format!("installing known_hosts update: {e}")))?;
    Ok(())
}

fn apply_known_hosts_update(path: &Path, original: Option<&[u8]>, updated: &[u8]) -> Result<()> {
    let _guard = KNOWN_HOSTS_UPDATE
        .lock()
        .map_err(|_| transport_error("known_hosts update lock is poisoned"))?;
    let current = read_known_hosts(path)?;
    if current.as_deref() == original {
        return write_known_hosts(path, updated);
    }
    let appended = updated
        .strip_prefix(original.unwrap_or_default())
        .ok_or_else(|| transport_error("conflicting concurrent known_hosts rewrite"))?;
    let mut merged = current.unwrap_or_default();
    if !merged.is_empty() && !merged.ends_with(b"\n") && !appended.is_empty() {
        merged.push(b'\n');
    }
    merged.extend_from_slice(appended);
    if merged.len() > MAX_FRAME_BYTES {
        return Err(transport_error("merged known_hosts exceeds 64 MiB"));
    }
    write_known_hosts(path, &merged)
}

pub(super) async fn execute(
    transport: &SubprocessSshTransport,
    socket: &Path,
    remote_cmd: &str,
    stdin: Option<Vec<u8>>,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    let timeout_ms = u64::try_from(transport.timeout.as_millis())
        .ok()
        .filter(|value| (1..=MAX_TIMEOUT_MS).contains(value))
        .ok_or_else(|| transport_error("timeout_ms must be in 1..=3600000"))?;
    let known_hosts = read_known_hosts(&transport.known_hosts)?;
    let request = Request {
        host: transport.host.clone(),
        user: transport.user.clone(),
        port: transport.port,
        jump: transport.jump.clone(),
        target_fingerprint: transport.target_fingerprint.clone(),
        timeout_ms,
        known_hosts_b64: known_hosts.as_ref().map(|bytes| B64_STANDARD.encode(bytes)),
        operation: if password.is_some() {
            Operation::ExecPassword
        } else {
            Operation::Exec
        },
        remote_cmd: remote_cmd.to_string(),
        stdin_b64: stdin.map(|bytes| B64_STANDARD.encode(bytes)),
        password: password.map(str::to_string),
    };
    let frame = encode_frame(&request)?;
    // Pinned jump setup can execute a scan and then the command, each bounded
    // by the transport timeout, plus two locally bounded key scans.
    let deadline = Duration::from_millis(timeout_ms * 2 + 90_000);
    let response = tokio::time::timeout(deadline, exchange(socket, &frame))
        .await
        .map_err(|_| transport_error("socket deadline exceeded; outcome unknown, never retry"))??;
    let response: Response = serde_json::from_slice(&response)
        .map_err(|e| transport_error(format!("invalid response JSON: {e}")))?;
    response.validate_outcome()?;
    if !response.ok {
        return Err(transport_error(response.error.unwrap_or_else(|| {
            "request failed without an error description".into()
        })));
    }
    if response.error.is_some() {
        return Err(transport_error("success response contains an error"));
    }
    let stdout = decode_bytes(&response.stdout_b64, "stdout_b64")?;
    if let Some(updated) = response.known_hosts_b64 {
        apply_known_hosts_update(
            &transport.known_hosts,
            known_hosts.as_deref(),
            &decode_bytes(&updated, "known_hosts_b64")?,
        )?;
    }
    Ok(stdout)
}

async fn exchange(socket: &Path, request: &[u8]) -> Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket)
        .await
        .map_err(|e| transport_error(format!("connecting private socket: {e}")))?;
    stream
        .write_all(request)
        .await
        .map_err(|e| transport_error(format!("sending request; outcome unknown: {e}")))?;
    stream
        .write_all(b"\n")
        .await
        .map_err(|e| transport_error(format!("sending request delimiter; outcome unknown: {e}")))?;
    stream
        .shutdown()
        .await
        .map_err(|e| transport_error(format!("closing request; outcome unknown: {e}")))?;
    read_frame(&mut stream).await
}

async fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut frame = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = stream
            .read(&mut buffer)
            .await
            .map_err(|e| transport_error(format!("receiving response; outcome unknown: {e}")))?;
        if count == 0 {
            return Err(transport_error(
                "socket closed before response delimiter; outcome unknown",
            ));
        }
        let end = buffer[..count].iter().position(|byte| *byte == b'\n');
        let length = end.unwrap_or(count);
        if frame.len() + length > MAX_FRAME_BYTES {
            return Err(transport_error("response exceeds 64 MiB; outcome unknown"));
        }
        frame.extend_from_slice(&buffer[..length]);
        if let Some(end) = end {
            if end + 1 != count {
                return Err(transport_error("unexpected data after response delimiter"));
            }
            return Ok(frame);
        }
    }
}

/// Execute one bounded HA transport request on the independent witness.
///
/// Input is a single JSON request, at most 64 MiB, using flat transport fields
/// (`host`, `user`, `port`, optional `jump` and `target_fingerprint`, `timeout_ms`,
/// optional `known_hosts_b64`) and an `exec` or `exec_password` operation with
/// `remote_cmd`, optional `stdin_b64` and optional `password`. Timeout is
/// 1..=3_600_000 milliseconds. Password operations require a password and reject
/// stdin; ordinary operations reject passwords. Unknown top-level fields are rejected.
///
/// The deploy key comes exclusively from `VPNCTLD_DEPLOY_KEY`. Invocation while
/// `VPNCTLD_HA_EXECUTOR_SOCKET` is present is rejected before any dispatch. The
/// helper stages known_hosts privately and uses the ordinary pinned/TOFU SSH
/// paths exactly once. It never retries. Output is JSON with `ok`, `stdout_b64`,
/// structured `outcome`, a completed `exit_code`, optional `error`, and successful
/// changed `known_hosts_b64`. Proven pre-dispatch failures are rejected; observed
/// exits 0..254 are completed. All other possibly dispatched failures are uncertain.
pub async fn handle_ha_execute_request(bytes: &[u8]) -> Result<Vec<u8>> {
    let response = execute_request(bytes)
        .await
        .unwrap_or_else(|_| Response::failure(DispatchOutcome::Rejected));
    encode_frame(&response)
}

async fn execute_request(bytes: &[u8]) -> Result<Response> {
    if std::env::var_os("VPNCTLD_HA_EXECUTOR_SOCKET").is_some() {
        return Err(transport_error(
            "helper invocation in broker mode is forbidden",
        ));
    }
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(transport_error("request exceeds 64 MiB"));
    }
    let request: Request = serde_json::from_slice(bytes)
        .map_err(|e| transport_error(format!("invalid request JSON: {e}")))?;
    if !(1..=MAX_TIMEOUT_MS).contains(&request.timeout_ms) {
        return Err(transport_error("timeout_ms must be in 1..=3600000"));
    }
    if request.user.starts_with('-') {
        return Err(transport_error("target user cannot begin with a dash"));
    }
    super::validate_endpoint(
        "target host",
        &request.host,
        "target user",
        &request.user,
        request.port,
    )?;
    match request.operation {
        Operation::Exec if request.password.is_some() => {
            return Err(transport_error("exec cannot contain a password"));
        }
        Operation::ExecPassword if request.password.is_none() || request.stdin_b64.is_some() => {
            return Err(transport_error(
                "exec_password requires a password and forbids stdin",
            ));
        }
        _ => {}
    }
    let deploy_key = std::env::var_os("VPNCTLD_DEPLOY_KEY")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| transport_error("VPNCTLD_DEPLOY_KEY is required on the witness"))?;
    let known_hosts = request
        .known_hosts_b64
        .as_deref()
        .map(|value| decode_bytes(value, "known_hosts_b64"))
        .transpose()?
        .unwrap_or_default();
    let stdin = request
        .stdin_b64
        .as_deref()
        .map(|value| decode_bytes(value, "stdin_b64"))
        .transpose()?;
    use std::os::unix::fs::PermissionsExt;

    let staging = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix("vpnctl-ha-execute-")
        .tempdir()
        .map_err(|e| transport_error(format!("creating private staging: {e}")))?;
    let known_hosts_path = staging.path().join("known_hosts");
    write_known_hosts(&known_hosts_path, &known_hosts)?;
    let transport = SubprocessSshTransport::new(request.host, request.user, deploy_key.into())
        .port(request.port)
        .with_jump(request.jump)
        .trusted_fingerprint(request.target_fingerprint)
        .known_hosts(known_hosts_path.clone())
        .timeout(Duration::from_millis(request.timeout_ms));
    let output = match request.operation {
        Operation::Exec => transport.run_local_outcome(request.remote_cmd, stdin).await,
        Operation::ExecPassword => {
            transport
                .exec_password_local_outcome(
                    request.password.as_deref().unwrap_or_default(),
                    &request.remote_cmd,
                )
                .await
        }
    };
    let response = match output {
        Ok(stdout) => {
            let updated = match read_known_hosts(&known_hosts_path) {
                Ok(updated) => updated.unwrap_or_default(),
                Err(_) => return Ok(Response::failure(DispatchOutcome::Uncertain)),
            };
            Response {
                ok: true,
                stdout_b64: B64_STANDARD.encode(stdout),
                outcome: Some(Outcome::Completed),
                exit_code: Some(0),
                error: None,
                known_hosts_b64: (updated != known_hosts).then(|| B64_STANDARD.encode(updated)),
            }
        }
        Err(failure) => Response::failure(failure.outcome),
    };
    Ok(response)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    fn transport(dir: &Path) -> SubprocessSshTransport {
        SubprocessSshTransport::new("203.0.113.19", "operator", dir.join("unselected-key"))
            .port(2202)
            .known_hosts(dir.join("known_hosts"))
            .timeout(Duration::from_millis(5))
    }

    #[tokio::test]
    async fn failed_password_request_never_applies_known_hosts_or_retries() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("executor.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let broker = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let request: Request =
                serde_json::from_slice(&read_frame(&mut peer).await.unwrap()).unwrap();
            assert!(matches!(request.operation, Operation::ExecPassword));
            assert_eq!(request.password.as_deref(), Some("placeholder-password"));
            assert!(request.stdin_b64.is_none());
            let response = Response {
                ok: false,
                stdout_b64: String::new(),
                outcome: None,
                exit_code: None,
                error: Some("dispatch outcome unknown: job-placeholder".into()),
                known_hosts_b64: Some(B64_STANDARD.encode(b"must not be installed")),
            };
            peer.write_all(&encode_frame(&response).unwrap())
                .await
                .unwrap();
            peer.write_all(b"\n").await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
        });
        let transport = transport(dir.path());
        let error = execute(
            &transport,
            &socket,
            "id",
            None,
            Some("placeholder-password"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("job-placeholder"));
        assert!(!transport.known_hosts.exists());
        broker.await.unwrap();
    }

    #[tokio::test]
    async fn missing_socket_is_an_error_without_direct_transport_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let error = execute(
            &transport(dir.path()),
            &dir.path().join("absent.sock"),
            "id",
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("connecting private socket"));
    }

    #[tokio::test]
    async fn unterminated_response_is_uncertain_instead_of_success() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        server
            .write_all(br#"{"ok":true,"stdout_b64":""}"#)
            .await
            .unwrap();
        server.shutdown().await.unwrap();
        let error = read_frame(&mut client).await.unwrap_err();
        assert!(error.to_string().contains("outcome unknown"));
    }
}
