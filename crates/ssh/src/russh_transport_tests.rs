#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use russh::keys::ssh_key::PublicKey;

const SAMPLE_PUBKEY_A: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL7MjcaRD4KtDbHYhu6KPY44nClRcIHQ1EQ9HRrEcORy test@vpnctl";
const SAMPLE_PUBKEY_B: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA other@vpnctl";

fn host_key(pk: &PublicKey) -> russh::keys::PublicKeyOrCertificate {
    russh::keys::PublicKeyOrCertificate::PublicKey {
        key: pk.clone(),
        hash_alg: None,
    }
}

#[tokio::test]
async fn verify_handler_rejects_mismatched_key_fingerprint() {
    let pk_a = PublicKey::from_openssh(SAMPLE_PUBKEY_A).expect("parse pubkey a");
    let pk_b = PublicKey::from_openssh(SAMPLE_PUBKEY_B).expect("parse pubkey b");
    let canonical_fp_b = pk_b.fingerprint(HashAlg::Sha256).to_string();
    let observed = Arc::new(AsyncMutex::new(None));
    let mut handler = VerifyHandler {
        trusted_fingerprint: Some(canonical_fp_b),
        observed_fingerprint: Arc::clone(&observed),
    };

    let res = handler.check_server_key(&host_key(&pk_a)).await;
    assert!(matches!(res, Err(russh::Error::UnknownKey)));
}

fn make_test_key(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let priv_path = dir.path().join("id_ed25519");
    let status = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-q", "-f"])
        .arg(&priv_path)
        .status()
        .expect("ssh-keygen invocation");
    assert!(status.success());
    priv_path
}

#[tokio::test]
async fn connect_timeout_on_tcp_tarpit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        if let Ok((_sock, _)) = listener.accept().await {
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let key_path = make_test_key(&tmp);

    let start = std::time::Instant::now();
    let res = RusshTransportBuilder::new("127.0.0.1", "testuser", key_path)
        .port(port)
        .timeout(Duration::from_millis(100))
        .connect()
        .await;

    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
    match res {
        Err(CoreError::Transport(msg)) => {
            assert!(
                msg.contains("timed out"),
                "expected timeout error, got {msg}"
            );
        }
        other => panic!("expected CoreError::Transport(timed out), got {other:?}"),
    }
}

use russh::server::Server;

#[derive(Clone)]
struct StalledChannelServer {
    stall_channel_open: bool,
}

impl russh::server::Server for StalledChannelServer {
    type Handler = StalledChannelHandler;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self::Handler {
        StalledChannelHandler {
            stall_channel_open: self.stall_channel_open,
        }
    }
}

struct StalledChannelHandler {
    stall_channel_open: bool,
}

impl russh::server::Handler for StalledChannelHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _publickey: russh::server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.stall_channel_open {
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> std::result::Result<(), Self::Error> {
        session.channel_success(channel)?;
        let stderr = String::from_utf8_lossy(data).contains("stderr");
        let limit = if stderr {
            crate::MAX_STDERR_BYTES
        } else {
            crate::MAX_STDOUT_BYTES
        };
        let handle = session.handle();
        tokio::spawn(async move {
            let mut remaining = limit + 1;
            while remaining > 0 {
                let chunk = vec![b'x'; remaining.min(16 * 1024)];
                remaining -= chunk.len();
                let result = if stderr {
                    handle.extended_data(channel, 1, chunk).await
                } else {
                    handle.data(channel, chunk).await
                };
                if result.is_err() {
                    return;
                }
            }
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }
}

async fn spawn_stalled_channel_server(
    server_key_path: &std::path::Path,
    stall_channel_open: bool,
) -> u16 {
    let server_key = load_secret_key(server_key_path, None).expect("load server key");
    let mut config = russh::server::Config::default();
    config.keys.push(server_key);
    let config = Arc::new(config);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut server = StalledChannelServer { stall_channel_open };

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            let handler = server.new_client(stream.peer_addr().ok());
            tokio::spawn(async move {
                let _ = russh::server::run_stream(config, stream, handler).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    port
}

#[tokio::test]
async fn remote_output_is_capped_in_all_russh_read_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let key_path = make_test_key(&tmp);
    let port = spawn_stalled_channel_server(&key_path, false).await;
    let transport = RusshTransportBuilder::new("127.0.0.1", "root", &key_path)
        .port(port)
        .timeout(Duration::from_secs(30))
        .connect()
        .await
        .unwrap();

    for stream in ["stdout", "stderr"] {
        let error = transport.exec(stream).await.unwrap_err().to_string();
        assert!(error.contains("output limit exceeded"), "{error}");
        assert!(error.contains(stream), "{error}");
        assert!(error.len() < 256);
        let error = transport
            .exec_unprivileged(stream)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("output limit exceeded"), "{error}");
        let error = transport.read_file(stream).await.unwrap_err().to_string();
        assert!(error.contains("output limit exceeded"), "{error}");
    }
    let error = transport
        .upload("stderr", b"test")
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("output limit exceeded"), "{error}");
}

async fn make_test_transport(user: &str) -> RusshTransport {
    let tmp = tempfile::tempdir().unwrap();
    let server_key_path = tmp.path().join("server_key");
    let status = std::process::Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-q", "-f"])
        .arg(&server_key_path)
        .status()
        .expect("ssh-keygen server key");
    assert!(status.success());

    let client_key_path = make_test_key(&tmp);
    let port = spawn_stalled_channel_server(&server_key_path, false).await;

    let transport = RusshTransportBuilder::new("127.0.0.1", user, client_key_path)
        .port(port)
        .timeout(Duration::from_secs(5))
        .connect()
        .await
        .expect("connect succeeds");
    assert_eq!(transport.target_port(), Some(port));
    transport
}

#[tokio::test]
async fn non_root_commands_use_passwordless_sudo_with_shell_quoting() {
    let t = make_test_transport("debian").await;
    assert_eq!(t.user(), "debian");
    assert_eq!(t.privileged_command("id -u"), "sudo -n sh -c 'id -u'");
    assert_eq!(
        t.privileged_command("printf '%s' \"$HOME\""),
        "sudo -n sh -c 'printf '\\''%s'\\'' \"$HOME\"'"
    );
}
