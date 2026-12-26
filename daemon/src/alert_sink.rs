use std::process::Stdio;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use vpnctl_core::shell::single_quote;

use crate::ssh_subprocess::SubprocessSshTransport;

#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait AlertSink: Send + Sync {
    async fn send_text(
        &self,
        kind: &str,
        severity: &str,
        text: &str,
        silent: bool,
    ) -> Result<Option<String>, AlertSinkError>;

    async fn edit_text(&self, message_id: &str, text: &str) -> Result<(), AlertSinkError>;

    fn name(&self) -> &'static str;
}

#[derive(Debug, thiserror::Error)]
pub enum AlertSinkError {
    #[error("alert-sink: spawning {tool} failed: {source}")]
    Spawn {
        tool: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("alert-sink: {tool} exited {code:?}: {stderr}")]
    NonZeroExit {
        tool: &'static str,
        code: Option<i32>,
        stderr: String,
    },

    #[error("alert-sink: misconfigured (invalid bot token or chat_id)")]
    Misconfigured,
}

pub fn classify_ssh_failure(stderr: &str) -> String {
    let local_stop =
        stderr.ends_with("The local SSH process stopped. The remote command may still be running.");
    if stderr.contains("Permission denied (publickey") {
        "deploy SSH key not authorised on the proxy server. \
         Open the server detail page → «Deploy SSH key — push to this server» \
         section → click «push deploy key» (uses VPNCTLD_REFERENCE_SSH_KEY \
         if set, or asks for root password)."
    } else if stderr.contains("Connection refused") {
        "SSH connection refused — the server's sshd isn't listening on the \
         configured port. Check the server's `ssh_port` on /admin/servers/<id> \
         matches what's actually open."
    } else if stderr.ends_with("The local SSH helper stopped.") {
        "The local SSH helper stopped during host key verification."
    } else if local_stop && stderr.contains("output limit exceeded") {
        "SSH output limit exceeded. The local SSH process stopped. \
         A remote command may still be running."
    } else if local_stop && stderr.contains("timed out after") {
        "SSH timed out. The local SSH process stopped. \
         A remote command may still be running."
    } else if stderr.contains("Connection timed out") || stderr.contains("Connection timeout") {
        "SSH connection or command timed out — check whether the proxy server \
         is reachable and can connect to Telegram."
    } else if stderr.contains("Host key verification failed") {
        "SSH host-key mismatch — the server's host key changed since the daemon \
         first connected. Verify the new fingerprint via console then update on \
         /admin/servers/<id> (Trusted host fingerprint section)."
    } else {
        "SSH transport failed (deploy key authorised on the proxy server? \
         server reachable on its SSH port?)"
    }
    .into()
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

#[async_trait::async_trait]
impl AlertSink for NullSink {
    async fn send_text(
        &self,
        _kind: &str,
        _severity: &str,
        _text: &str,
        _silent: bool,
    ) -> Result<Option<String>, AlertSinkError> {
        Ok(None)
    }

    async fn edit_text(&self, _message_id: &str, _text: &str) -> Result<(), AlertSinkError> {
        Ok(())
    }

    fn name(&self) -> &'static str {
        "null"
    }
}

pub struct TelegramSink {
    token: String,
    chat_id: String,
    proxy: Option<String>,
    via_ssh: Option<SubprocessSshTransport>,
}

impl std::fmt::Debug for TelegramSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramSink")
            .field("http_proxy_configured", &self.proxy.is_some())
            .field("via_ssh", &self.via_ssh.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) fn valid_telegram_bot_token(token: &str) -> bool {
    let Some((bot_id, auth)) = token.split_once(':') else {
        return false;
    };
    token.len() >= 20
        && !bot_id.is_empty()
        && bot_id.bytes().all(|c| c.is_ascii_digit())
        && !auth.is_empty()
        && auth
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

pub(crate) fn valid_telegram_chat_id(chat_id: &str) -> bool {
    let numeric = chat_id.strip_prefix('-').unwrap_or(chat_id);
    (!numeric.is_empty() && numeric.bytes().all(|c| c.is_ascii_digit()))
        || chat_id.strip_prefix('@').is_some_and(|channel| {
            !channel.is_empty()
                && channel
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

impl TelegramSink {
    pub fn new(
        token: String,
        chat_id: String,
        proxy: Option<String>,
    ) -> Result<Self, AlertSinkError> {
        if !valid_telegram_bot_token(&token) || !valid_telegram_chat_id(&chat_id) {
            return Err(AlertSinkError::Misconfigured);
        }
        Ok(Self {
            token,
            chat_id,
            proxy: proxy.filter(|s| !s.is_empty()),
            via_ssh: None,
        })
    }

    pub fn with_via_ssh(mut self, ssh: SubprocessSshTransport) -> Self {
        self.via_ssh = Some(ssh);
        self
    }

    pub fn from_env(token: String, chat_id: String) -> Result<Self, AlertSinkError> {
        let proxy = std::env::var("VPNCTLD_HTTPS_PROXY").ok();
        Self::new(token, chat_id, proxy)
    }

    fn curl_config(&self, method: &str, body_json: &str, proxy: Option<&str>) -> Vec<u8> {
        let url = curl_config_value(&format!(
            "https://api.telegram.org/bot{}/{method}",
            self.token
        ));
        let body = curl_config_value(body_json);
        let mut config = format!(
            "silent\n\
             connect-timeout = 10\n\
             max-time = 20\n\
             max-filesize = {MAX_RESPONSE_BYTES}\n\
             request = POST\n\
             header = \"Content-Type: application/json\"\n\
             write-out = \"\\n%{{http_code}}\"\n\
             url = \"{url}\"\n\
             data-raw = \"{body}\"\n"
        );
        if let Some(proxy) = proxy {
            config.push_str(&format!("proxy = \"{}\"\n", curl_config_value(proxy)));
        }
        config.into_bytes()
    }

    pub fn build_remote_curl_invocation(&self, method: &str, body_json: &str) -> (String, Vec<u8>) {
        // Keep the response bounded even with curl versions that enforce
        // --max-filesize only when Content-Length is known.
        let limit = MAX_SSH_OUTPUT_BYTES + 1;
        let cmd =
            format!("{{ curl -q -K - 2>/dev/null; printf '\\n%03d' \"$?\"; }} | head -c {limit}");
        (
            format!("sh -c {}", single_quote(&cmd)),
            self.curl_config(method, body_json, None),
        )
    }

    pub fn build_curl_local_invocation(
        &self,
        method: &str,
        body_json: &str,
    ) -> (Vec<String>, Vec<u8>) {
        let args = ["-q", "-K", "-"].map(String::from).to_vec();
        (
            args,
            self.curl_config(method, body_json, self.proxy.as_deref()),
        )
    }

    async fn call(
        &self,
        method: &str,
        body_json: &str,
    ) -> Result<TelegramResponse, AlertSinkError> {
        if let Some(ssh) = &self.via_ssh {
            let (remote_cmd, stdin) = self.build_remote_curl_invocation(method, body_json);
            let output = ssh.exec_with_stdin(&remote_cmd, stdin).await.map_err(|e| {
                AlertSinkError::NonZeroExit {
                    tool: "ssh-then-curl",
                    code: None,
                    stderr: classify_ssh_failure(&e.to_string()),
                }
            })?;
            if output.len() > MAX_SSH_OUTPUT_BYTES {
                return Err(response_too_large());
            }
            let (response, curl_exit) = split_status(&output).ok_or_else(|| {
                delivery_error(
                    "ssh-then-curl",
                    None,
                    "missing or invalid remote curl status",
                )
            })?;
            if curl_exit != 0 {
                return Err(curl_failure("ssh-then-curl", Some(curl_exit)));
            }
            parse_telegram_response(response)
        } else {
            let (args, stdin) = self.build_curl_local_invocation(method, body_json);
            let response = run_local_curl(&args, stdin).await?;
            parse_telegram_response(&response)
        }
    }
}

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const RESPONSE_LIMIT_MESSAGE: &str = "response exceeds the 64 KiB byte limit";
// Each status is a newline and three ASCII digits.
const STATUS_BYTES: usize = 4;
const MAX_CURL_OUTPUT_BYTES: usize = MAX_RESPONSE_BYTES + STATUS_BYTES;
const MAX_SSH_OUTPUT_BYTES: usize = MAX_CURL_OUTPUT_BYTES + STATUS_BYTES;

fn curl_config_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn delivery_error(
    tool: &'static str,
    code: Option<i32>,
    message: impl Into<String>,
) -> AlertSinkError {
    AlertSinkError::NonZeroExit {
        tool,
        code,
        stderr: message.into(),
    }
}

fn response_too_large() -> AlertSinkError {
    delivery_error("telegram-api", None, RESPONSE_LIMIT_MESSAGE)
}

fn curl_failure(tool: &'static str, code: Option<i32>) -> AlertSinkError {
    let reason = match code {
        Some(5 | 6) => "could not resolve proxy or destination",
        Some(7) => "could not connect",
        Some(28) => "request timed out",
        Some(35 | 60) => "TLS connection or certificate verification failed",
        Some(63) => RESPONSE_LIMIT_MESSAGE,
        _ => "request failed",
    };
    delivery_error(tool, code, reason)
}

fn curl_io_error(source: std::io::Error) -> AlertSinkError {
    AlertSinkError::Spawn {
        tool: "curl",
        source,
    }
}

async fn run_local_curl(args: &[String], stdin: Vec<u8>) -> Result<Vec<u8>, AlertSinkError> {
    let mut child = Command::new("curl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(curl_io_error)?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| curl_io_error(std::io::Error::other("curl stdin pipe missing")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| curl_io_error(std::io::Error::other("curl stdout pipe missing")))?
        .take((MAX_CURL_OUTPUT_BYTES + 1) as u64);
    let mut output = Vec::new();
    let (written, read) = tokio::join!(
        async move { input.write_all(&stdin).await },
        stdout.read_to_end(&mut output),
    );
    read.map_err(curl_io_error)?;
    if output.len() > MAX_CURL_OUTPUT_BYTES {
        return Err(response_too_large());
    }
    let status = child.wait().await.map_err(curl_io_error)?;
    if !status.success() {
        return Err(curl_failure("curl", status.code()));
    }
    written.map_err(curl_io_error)?;
    Ok(output)
}

fn split_status(output: &[u8]) -> Option<(&[u8], i32)> {
    let (body, suffix) = output.split_at_checked(output.len().checked_sub(STATUS_BYTES)?)?;
    let status = suffix.strip_prefix(b"\n")?;
    if !status.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code = std::str::from_utf8(status).ok()?.parse().ok()?;
    Some((body, code))
}

struct TelegramResponse {
    status: i32,
    result: Value,
}

impl TelegramResponse {
    fn message_id(&self) -> Option<i64> {
        self.result.get("message_id")?.as_i64().filter(|id| *id > 0)
    }

    fn invalid_result(&self, message: &'static str) -> AlertSinkError {
        delivery_error("telegram-api", Some(self.status), message)
    }
}

fn parse_telegram_response(output: &[u8]) -> Result<TelegramResponse, AlertSinkError> {
    if output.len() > MAX_CURL_OUTPUT_BYTES {
        return Err(response_too_large());
    }
    let (body, status) = split_status(output)
        .filter(|(_, status)| (100..=599).contains(status))
        .ok_or_else(|| delivery_error("telegram-api", None, "missing or invalid HTTP status"))?;
    let mut parsed = serde_json::from_slice::<Value>(body).unwrap_or_default();
    let ok = parsed.get("ok").and_then(Value::as_bool);
    if ok == Some(false) {
        let reason = match parsed.get("error_code").and_then(Value::as_i64) {
            Some(code) if (100..=599).contains(&code) => {
                format!("Telegram rejected the request (API code {code})")
            }
            _ => "Telegram rejected the request".into(),
        };
        return Err(delivery_error("telegram-api", Some(status), reason));
    }
    if !(200..300).contains(&status) {
        return Err(delivery_error(
            "telegram-api",
            Some(status),
            "HTTP request failed",
        ));
    }
    if ok != Some(true) {
        return Err(delivery_error(
            "telegram-api",
            Some(status),
            "invalid Telegram response",
        ));
    }
    Ok(TelegramResponse {
        status,
        result: parsed
            .get_mut("result")
            .map(std::mem::take)
            .unwrap_or_default(),
    })
}

#[async_trait::async_trait]
impl AlertSink for TelegramSink {
    async fn send_text(
        &self,
        _kind: &str,
        _severity: &str,
        text: &str,
        silent: bool,
    ) -> Result<Option<String>, AlertSinkError> {
        let body = serde_json::json!({
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
            "disable_notification": silent,
        })
        .to_string();
        let response = self.call("sendMessage", &body).await?;
        let id = response
            .message_id()
            .ok_or_else(|| response.invalid_result("sendMessage returned no usable message_id"))?;
        Ok(Some(id.to_string()))
    }

    async fn edit_text(&self, message_id: &str, text: &str) -> Result<(), AlertSinkError> {
        let mid = message_id
            .parse::<i64>()
            .ok()
            .filter(|id| *id > 0)
            .ok_or_else(|| delivery_error("telegram-api", None, "invalid message_id for edit"))?;
        let body = serde_json::json!({
            "chat_id": self.chat_id,
            "message_id": mid,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
        })
        .to_string();
        let response = self.call("editMessageText", &body).await?;
        if response.result.as_bool() == Some(true) || response.message_id() == Some(mid) {
            return Ok(());
        }
        Err(response.invalid_result("editMessageText returned an invalid result"))
    }

    fn name(&self) -> &'static str {
        if self.via_ssh.is_some() {
            "telegram-via-ssh"
        } else {
            "telegram"
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn null_sink_is_noop_and_returns_ok() {
        let s = NullSink;
        s.send_text("k", "info", "hi", false).await.unwrap();
        assert_eq!(s.name(), "null");
    }

    #[test]
    fn telegram_sink_rejects_empty_token() {
        assert!(matches!(
            TelegramSink::new(String::new(), "123".into(), None),
            Err(AlertSinkError::Misconfigured)
        ));
    }

    #[test]
    fn telegram_sink_rejects_empty_chat_id() {
        assert!(matches!(
            TelegramSink::new("1234567890:ABCDEFghijklmn".into(), String::new(), None),
            Err(AlertSinkError::Misconfigured)
        ));
    }

    #[test]
    fn telegram_sink_constructs_with_both_halves() {
        let s = TelegramSink::new("1234567890:ABCDEFghijklmn".into(), "987".into(), None).unwrap();
        assert_eq!(s.name(), "telegram");
    }

    #[test]
    fn telegram_sink_rejects_malformed_credentials() {
        for token in [
            "123456:AAAAAAAAAAAAAAAAAAAA\"\nnext\noutput = \"/tmp/key\"",
            "123456:AAAAAAAAAA\"AAAAAAAAAA",
            "123456:AAAAAAAAAA\rAAAAAAAAAA",
            "123456:AAAAAAAAAA\nAAAAAAAAAA",
            "123456:AAAAAAAAAA\\AAAAAAAAAA",
            "123456:AAAAAAAAAA/AAAAAAAAAA",
            "123456:AAAAAAAAAA:AAAAAAAAAA",
            "abcdef:AAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(matches!(
                TelegramSink::new(token.into(), "987".into(), None),
                Err(AlertSinkError::Misconfigured)
            ));
        }
        for chat_id in [
            "987\"\noutput = \"/tmp/key\"",
            "98\r7",
            "98\n7",
            "-",
            "@",
            "CHAT",
        ] {
            assert!(matches!(
                TelegramSink::new("123456:AAAAAAAAAAAAAAAAAAAA".into(), chat_id.into(), None),
                Err(AlertSinkError::Misconfigured)
            ));
        }
        for chat_id in ["987", "-100123", "@test_channel"] {
            assert!(
                TelegramSink::new("123456:Abc_012-DEFghijklmnop".into(), chat_id.into(), None)
                    .is_ok()
            );
        }
    }

    const FAKE_TOKEN: &str = "543210:TestFixtureOnlyToken";
    const FAKE_CHAT: &str = "@test_private_channel";
    const FAKE_PROXY: &str = "http://fixture-user:fixture-password@proxy.invalid:3128";
    const FAKE_MESSAGE: &str = "private test message 💡";

    fn curl_config_entry(config: &str, name: &str) -> Option<String> {
        let prefix = format!("{name} = ");
        config.lines().find_map(|line| {
            line.strip_prefix(&prefix)
                .map(|quoted| serde_json::from_str(quoted).unwrap())
        })
    }

    fn proxied_sink() -> TelegramSink {
        TelegramSink::new(FAKE_TOKEN.into(), FAKE_CHAT.into(), Some(FAKE_PROXY.into())).unwrap()
    }

    #[test]
    fn curl_config_escapes_method_body_and_proxy_without_adding_directives() {
        let proxy = "http://proxy.invalid\"\r\nnext\nurl = \"fixture.invalid\"\\";
        let sink =
            TelegramSink::new(FAKE_TOKEN.into(), FAKE_CHAT.into(), Some(proxy.into())).unwrap();
        let method = "sendMessage\"\r\nnext\noutput = \"/tmp/fixture\"\\";
        let body = "fixture \"\r\nnext\noutput = \"/tmp/fixture\"\\";
        let (_, local) = sink.build_curl_local_invocation(method, body);
        let (_, remote) = sink.build_remote_curl_invocation(method, body);
        let local = String::from_utf8(local).unwrap();
        let remote = String::from_utf8(remote).unwrap();
        for config in [&local, &remote] {
            assert!(
                !config
                    .lines()
                    .any(|line| line.starts_with("next") || line.starts_with("output"))
            );
            assert_eq!(
                curl_config_entry(config, "url").unwrap(),
                format!("https://api.telegram.org/bot{FAKE_TOKEN}/{method}"),
            );
            assert_eq!(curl_config_entry(config, "data-raw").as_deref(), Some(body));
        }
        assert_eq!(curl_config_entry(&local, "proxy").as_deref(), Some(proxy));
        assert_eq!(curl_config_entry(&remote, "proxy"), None);
    }

    #[test]
    fn curl_invocations_keep_request_and_credentials_in_stdin() {
        let sink = proxied_sink();
        let body = serde_json::json!({
            "chat_id": FAKE_CHAT,
            "message_id": 42,
            "text": format!("{FAKE_MESSAGE} \"quote\" 'apostrophe' \\escape\nsecond line"),
        })
        .to_string();
        let (args, local) = sink.build_curl_local_invocation("editMessageText", &body);
        let (cmd, remote) = sink.build_remote_curl_invocation("editMessageText", &body);
        assert_eq!(args, ["-q", "-K", "-"]);
        assert!(cmd.contains("curl -q -K -"));
        for secret in [FAKE_TOKEN, FAKE_CHAT, FAKE_PROXY, FAKE_MESSAGE] {
            assert!(!args.iter().any(|arg| arg.contains(secret)));
            assert!(!cmd.contains(secret));
        }
        let local = String::from_utf8(local).unwrap();
        let remote = String::from_utf8(remote).unwrap();
        let url = format!("https://api.telegram.org/bot{FAKE_TOKEN}/editMessageText");
        for config in [&local, &remote] {
            assert_eq!(
                curl_config_entry(config, "url").as_deref(),
                Some(url.as_str())
            );
            assert_eq!(
                curl_config_entry(config, "data-raw").as_deref(),
                Some(body.as_str())
            );
            assert_eq!(
                curl_config_entry(config, "header").as_deref(),
                Some("Content-Type: application/json"),
            );
            // The fake curl supplies this suffix even if the real directive is missing.
            assert_eq!(
                config
                    .lines()
                    .filter(|line| line.starts_with("write-out"))
                    .collect::<Vec<_>>(),
                [r#"write-out = "\n%{http_code}""#],
            );
            assert!(config.lines().any(|line| line == "request = POST"));
        }
        assert_eq!(
            curl_config_entry(&local, "proxy").as_deref(),
            Some(FAKE_PROXY)
        );
        assert_eq!(curl_config_entry(&remote, "proxy"), None);
    }

    #[tokio::test]
    async fn edit_text_rejects_invalid_message_id_without_echoing_it() {
        for invalid in [FAKE_MESSAGE, "0", "-1", "9223372036854775808"] {
            let err = proxied_sink()
                .edit_text(invalid, FAKE_MESSAGE)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("invalid message_id"));
            assert!(!format!("{err:?}").contains(FAKE_MESSAGE));
        }
    }

    #[test]
    fn telegram_sink_rejects_short_token() {
        assert!(matches!(
            TelegramSink::new("123:abc".into(), "987".into(), None),
            Err(AlertSinkError::Misconfigured)
        ));
    }

    #[test]
    fn local_invocation_omits_unconfigured_or_empty_proxy() {
        for proxy in [None, Some(String::new())] {
            let sink = TelegramSink::new(FAKE_TOKEN.into(), FAKE_CHAT.into(), proxy).unwrap();
            let (_, config) = sink.build_curl_local_invocation("sendMessage", "{}");
            assert_eq!(
                curl_config_entry(std::str::from_utf8(&config).unwrap(), "proxy"),
                None
            );
        }
    }

    #[test]
    fn debug_hides_token_chat_and_proxy() {
        let debug = format!("{:?}", proxied_sink());
        assert!(debug.contains("http_proxy_configured: true"));
        for secret in [
            FAKE_TOKEN,
            FAKE_CHAT,
            FAKE_PROXY,
            "fixture-password",
            "proxy.invalid",
        ] {
            assert!(!debug.contains(secret));
        }
    }

    #[test]
    fn classify_ssh_failure_recognises_permission_denied() {
        let raw = "ssh transport error: ssh root@1.2.3.4:22 exit=Some(255) \
                   stderr=root@1.2.3.4: Permission denied (publickey,password).";
        let msg = classify_ssh_failure(raw);
        assert!(
            msg.contains("deploy SSH key not authorised"),
            "must classify permission-denied: {msg}"
        );
        assert!(
            msg.contains("push deploy key"),
            "must point operator at the «push deploy key» button: {msg}"
        );
        assert!(
            !msg.contains("echo '<paste>'") && !msg.contains(">> ~/.ssh/authorized_keys"),
            "MUST NOT include manual `echo … >> authorized_keys` instructions: {msg}"
        );
        assert!(!msg.contains("1.2.3.4"), "must omit raw stderr");
    }

    #[test]
    fn classify_ssh_failure_recognises_connection_refused() {
        let msg = classify_ssh_failure("Connection refused");
        assert!(msg.contains("sshd isn't listening"));
        assert!(msg.contains("ssh_port"));
    }

    #[test]
    fn classify_ssh_failure_recognises_timeout() {
        let msg = classify_ssh_failure("ssh: connect to host 1.2.3.4: Connection timed out");
        assert!(msg.contains("timed out"));
        assert!(!msg.contains("1.2.3.4"));
    }

    #[test]
    fn classify_ssh_failure_distinguishes_local_limits_without_exposing_the_endpoint() {
        for stderr in [
            "ssh pinned host keyscan timed out after 12s. The local SSH helper stopped.",
            "remote operation timed out after 3s",
            "remote output limit exceeded",
        ] {
            let msg = classify_ssh_failure(stderr);
            assert!(!msg.contains("remote command may still be running"));
            assert!(!msg.contains("local SSH process stopped"));
        }
        for (cause, expected) in [
            ("timed out after 300s", "timed out"),
            (
                "output limit exceeded (stdout: 10 bytes, stderr: 5 bytes)",
                "output limit exceeded",
            ),
        ] {
            let msg = classify_ssh_failure(&format!(
                "ssh root@192.0.2.1:22 {cause}. The local SSH process stopped. The remote command may still be running."
            ));
            assert!(msg.contains(expected));
            assert!(msg.contains("local SSH process stopped"));
            assert!(msg.contains("remote command may still be running"));
            assert!(!msg.contains("192.0.2.1"));
        }
    }

    #[test]
    fn classify_ssh_failure_recognises_host_key_mismatch() {
        let msg = classify_ssh_failure(
            "@@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@@\n\
             Host key verification failed.",
        );
        assert!(msg.contains("host-key mismatch"));
        assert!(msg.contains("Trusted host fingerprint"));
    }

    #[test]
    fn classify_ssh_failure_falls_through_to_generic_for_unknown() {
        let msg = classify_ssh_failure("some completely novel weirdness");
        assert!(msg.contains("SSH transport failed"));
        assert!(!msg.contains("some completely novel weirdness"));
    }

    fn fake_response(body: &[u8], status: &[u8]) -> Vec<u8> {
        [body, b"\n", status].concat()
    }

    #[test]
    fn response_limit_counts_complete_utf8_bytes() {
        let message = r#"{"ok":true,"result":{"message_id":42,"text":"💡"}}"#;
        let mut body = message.as_bytes().to_vec();
        body.resize(MAX_RESPONSE_BYTES, b' ');
        let exact = fake_response(&body, b"200");
        assert_eq!(
            parse_telegram_response(&exact)
                .ok()
                .and_then(|reply| reply.message_id()),
            Some(42),
        );

        let multibyte = "💡".repeat(MAX_RESPONSE_BYTES / "💡".len());
        let body = serde_json::json!({
            "ok": true,
            "result": {"message_id": 42, "text": multibyte},
        });
        let oversized = fake_response(&serde_json::to_vec(&body).unwrap(), b"200");
        assert!(matches!(
            parse_telegram_response(&oversized),
            Err(AlertSinkError::NonZeroExit { stderr, .. }) if stderr.contains("byte limit")
        ));

        let invalid_utf8 = b"{\"ok\":true,\"result\":{\"message_id\":42,\"text\":\"\xff\"}}";
        assert!(parse_telegram_response(&fake_response(invalid_utf8, b"200")).is_err());
        assert!(parse_telegram_response(message.as_bytes()).is_err());
    }

    #[tokio::test]
    async fn telegram_delivery_checks_local_and_ssh_replies() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};

        const FIXTURE: &str = "VPNCTL_ALERT_SINK_TEST_FIXTURE";
        const COMPLETED: &str = "transport-checks-complete";
        let Some(fixture) = std::env::var_os(FIXTURE).map(PathBuf::from) else {
            let dir = tempfile::tempdir().unwrap();
            let curl = dir.path().join("curl");
            let ssh = dir.path().join("ssh");
            fs::write(
                &curl,
                r#"#!/bin/sh
[ "$#" -eq 3 ] && [ "$1" = -q ] && [ "$2" = -K ] && [ "$3" = - ] || exit 90
/bin/cat >/dev/null
/bin/cat "$VPNCTL_ALERT_SINK_TEST_FIXTURE/response"
/bin/cat "$VPNCTL_ALERT_SINK_TEST_FIXTURE/stderr" >&2
exit "$(/bin/cat "$VPNCTL_ALERT_SINK_TEST_FIXTURE/exit")"
"#,
            )
            .unwrap();
            fs::write(
                &ssh,
                r#"#!/bin/sh
if [ -f "$VPNCTL_ALERT_SINK_TEST_FIXTURE/fail-ssh" ]; then
    /bin/cat >/dev/null
    /bin/cat "$VPNCTL_ALERT_SINK_TEST_FIXTURE/stderr" >&2
    exit 255
fi
for command do :; done
exec /bin/sh -c "$command"
"#,
            )
            .unwrap();
            for path in [&curl, &ssh] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "alert_sink::tests::telegram_delivery_checks_local_and_ssh_replies",
                ])
                .env(FIXTURE, dir.path())
                .env_remove("VPNCTLD_HA_EXECUTOR_SOCKET")
                .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
                .status()
                .unwrap();
            assert!(status.success());
            // The test harness also exits successfully when --exact matches zero tests.
            assert!(
                dir.path().join(COMPLETED).is_file(),
                "child did not complete the local and SSH transport checks"
            );
            return;
        };

        fn write_reply(fixture: &Path, body: &[u8], http_status: &[u8], curl_exit: u8) {
            fs::write(fixture.join("response"), fake_response(body, http_status)).unwrap();
            fs::write(fixture.join("exit"), curl_exit.to_string()).unwrap();
        }

        fn assert_safe_error(error: &AlertSinkError, category: &str, code: Option<i32>) {
            assert!(
                matches!(error, AlertSinkError::NonZeroExit { code: actual, .. } if *actual == code)
            );
            assert!(error.to_string().contains(category), "{error}");
            for secret in [FAKE_TOKEN, FAKE_CHAT, FAKE_PROXY, FAKE_MESSAGE] {
                assert!(!error.to_string().contains(secret));
                assert!(!format!("{error:?}").contains(secret));
            }
        }

        let upstream_secrets = format!("{FAKE_TOKEN} {FAKE_CHAT} {FAKE_PROXY} {FAKE_MESSAGE}");
        fs::write(fixture.join("stderr"), &upstream_secrets).unwrap();
        let direct = proxied_sink();
        let relayed = proxied_sink().with_via_ssh(SubprocessSshTransport::new(
            "relay.invalid",
            "root",
            PathBuf::from("/dev/null"),
        ));
        for sink in [&direct, &relayed] {
            let success = br#"{"ok":true,"result":{"message_id":42}}"#;
            write_reply(&fixture, success, b"200", 0);
            assert_eq!(
                sink.send_text("fixture", "info", FAKE_MESSAGE, false)
                    .await
                    .unwrap()
                    .as_deref(),
                Some("42"),
            );
            sink.edit_text("42", FAKE_MESSAGE).await.unwrap();
            write_reply(&fixture, br#"{"ok":true,"result":true}"#, b"200", 0);
            sink.edit_text("42", FAKE_MESSAGE).await.unwrap();

            for body in [
                br#"{"ok":true}"#.as_slice(),
                br#"{"ok":true,"result":true}"#,
                br#"{"ok":true,"result":{"message_id":0}}"#,
                br#"{"ok":true,"result":{"message_id":-1}}"#,
                br#"{"ok":true,"result":{"message_id":1.5}}"#,
                br#"{"ok":true,"result":{"message_id":"42"}}"#,
                br#"{"ok":true,"result":{"message_id":9223372036854775808}}"#,
            ] {
                write_reply(&fixture, body, b"200", 0);
                let error = sink
                    .send_text("fixture", "info", FAKE_MESSAGE, false)
                    .await
                    .unwrap_err();
                assert_safe_error(&error, "no usable message_id", Some(200));
            }

            for body in [
                br#"{"ok":true}"#.as_slice(),
                br#"{"ok":true,"result":false}"#,
                br#"{"ok":true,"result":{"message_id":43}}"#,
            ] {
                write_reply(&fixture, body, b"200", 0);
                let error = sink.edit_text("42", FAKE_MESSAGE).await.unwrap_err();
                assert_safe_error(&error, "invalid result", Some(200));
            }

            let rejected = serde_json::json!({
                "ok": false,
                "error_code": 429,
                "description": upstream_secrets,
            });
            write_reply(&fixture, &serde_json::to_vec(&rejected).unwrap(), b"503", 0);
            let error = sink
                .send_text("fixture", "info", FAKE_MESSAGE, false)
                .await
                .unwrap_err();
            assert_safe_error(&error, "API code 429", Some(503));

            write_reply(&fixture, success, b"502", 0);
            let error = sink
                .send_text("fixture", "info", FAKE_MESSAGE, false)
                .await
                .unwrap_err();
            assert_safe_error(&error, "HTTP request failed", Some(502));

            write_reply(&fixture, upstream_secrets.as_bytes(), b"200", 0);
            let error = sink
                .send_text("fixture", "info", FAKE_MESSAGE, false)
                .await
                .unwrap_err();
            assert_safe_error(&error, "invalid Telegram response", Some(200));

            write_reply(&fixture, upstream_secrets.as_bytes(), b"000", 7);
            let error = sink
                .send_text("fixture", "info", FAKE_MESSAGE, false)
                .await
                .unwrap_err();
            assert_safe_error(&error, "could not connect", Some(7));

            let mut oversized = success.to_vec();
            oversized.resize(MAX_RESPONSE_BYTES + 1, b' ');
            write_reply(&fixture, &oversized, b"200", 0);
            let error = sink
                .send_text("fixture", "info", FAKE_MESSAGE, false)
                .await
                .unwrap_err();
            assert_safe_error(&error, "byte limit", None);
        }

        fs::write(fixture.join("fail-ssh"), []).unwrap();
        fs::write(
            fixture.join("stderr"),
            format!("Permission denied (publickey). {upstream_secrets}"),
        )
        .unwrap();
        let error = relayed
            .send_text("fixture", "info", FAKE_MESSAGE, false)
            .await
            .unwrap_err();
        assert_safe_error(&error, "push deploy key", None);
        fs::write(fixture.join(COMPLETED), []).unwrap();
    }

    #[test]
    fn name_reflects_via_ssh_mode() {
        let direct =
            TelegramSink::new("1234567890:FAKETOKEN".into(), "@test_channel".into(), None).unwrap();
        assert_eq!(direct.name(), "telegram");
        let ssh = SubprocessSshTransport::new(
            String::from("203.0.113.7"),
            String::from("root"),
            std::path::PathBuf::from("/dev/null"),
        );
        let proxied = direct.with_via_ssh(ssh);
        assert_eq!(proxied.name(), "telegram-via-ssh");
    }
}
