#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};
    use sha2::Digest;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use tempfile::TempDir;

    const BINARY_STDIN: &[u8] = b"\0input\xff\n";

    struct Fixture {
        root: TempDir,
        key: PathBuf,
        known_host: String,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("temporary test directory");
            let key = root.path().join("executor_key");
            let generated = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&key)
                .output()
                .expect("generate an isolated test key");
            assert!(generated.status.success(), "ssh-keygen failed");
            let public_key =
                fs::read_to_string(key.with_extension("pub")).expect("test public key");
            let mut public_fields = public_key.split_whitespace();
            let kind = public_fields.next().expect("public key kind");
            let material = public_fields.next().expect("public key material");
            let known_host = format!("127.0.0.1 {kind} {material}\n");

            let ssh = root.path().join("ssh");
            fs::write(
                &ssh,
                r#"#!/usr/bin/python3
import json, os, pathlib, stat, sys
root = pathlib.Path(os.environ['SPEC_HA_FIXTURE_ROOT'])
with (root / 'calls').open('ab') as calls:
    calls.write(b'called\n')
args = sys.argv[1:]
known_hosts = next((arg.split('=', 1)[1] for arg in args
                    if arg.startswith('UserKnownHostsFile=')), None)
metadata = {'args': args, 'known_hosts': known_hosts}
if known_hosts is not None:
    metadata['directory_mode'] = stat.S_IMODE(os.stat(os.path.dirname(known_hosts)).st_mode)
    pathlib.Path(known_hosts).write_bytes(os.environ['SPEC_HA_KNOWN_HOST'].encode())
(root / 'ssh_metadata.json').write_text(json.dumps(metadata))
(root / 'stdin').write_bytes(sys.stdin.buffer.read())
sys.stdout.buffer.write(b'\x00\xffha\x80\n')
sys.stdout.buffer.flush()
if os.environ.get('SPEC_HA_SSH_FAIL') == 'yes':
    sys.stderr.write('isolated transport failure\n')
    sys.exit(17)
"#,
            )
            .expect("fake ssh executable");
            fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700))
                .expect("executable fixture permissions");
            let sshpass = root.path().join("sshpass");
            fs::write(
            &sshpass,
            "#!/usr/bin/python3\nimport os, sys\nassert sys.argv[1] == '-e'\nos.execvp(sys.argv[2], sys.argv[2:])\n",
        )
        .expect("password transport wrapper fixture");
            fs::set_permissions(&sshpass, fs::Permissions::from_mode(0o700))
                .expect("password wrapper executable permissions");
            Self {
                root,
                key,
                known_host,
            }
        }

        fn command(&self, executable: impl AsRef<Path>) -> Command {
            let mut command = Command::new(executable.as_ref());
            let path = std::env::join_paths(std::iter::once(self.root.path().to_owned()).chain(
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
            ))
            .expect("fixture PATH");
            command
                .current_dir(self.root.path())
                .env("PATH", path)
                .env("VPNCTLD_DEPLOY_KEY", &self.key)
                .env("SPEC_HA_FIXTURE_ROOT", self.root.path())
                .env("SPEC_HA_KNOWN_HOST", &self.known_host)
                .env_remove("VPNCTLD_HA_EXECUTOR_SOCKET")
                .env_remove("SPEC_HA_SSH_FAIL");
            command
        }

        fn run_handler(&self, request: &[u8], settings: &[(&str, Option<&str>)]) -> Value {
            let request_path = self.root.path().join("request.json");
            let result_path = self.root.path().join("result.json");
            fs::write(&request_path, request).expect("child request");
            let mut child =
                self.command(std::env::current_exe().expect("integration test executable"));
            child
                .args(["--exact", "tests::ha_transport_child", "--nocapture"])
                .env("SPEC_HA_REQUEST", request_path)
                .env("SPEC_HA_RESULT", &result_path);
            for (name, value) in settings {
                if let Some(value) = value {
                    child.env(name, value);
                } else {
                    child.env_remove(name);
                }
            }
            let output = child.output().expect("isolated handler process");
            assert!(
                output.status.success(),
                "handler child failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            serde_json::from_slice(&fs::read(result_path).expect("handler result"))
                .expect("result envelope")
        }

        fn calls(&self) -> usize {
            fs::read(self.root.path().join("calls"))
                .unwrap_or_default()
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count()
        }
    }

    fn valid_request() -> Value {
        json!({
            "host": "127.0.0.1",
            "user": "root",
            "port": 22,
            "timeout_ms": 10_000,
            "operation": "exec",
            "remote_cmd": "printf isolated-spec-test",
            "jump": null,
            "target_fingerprint": null,
            "known_hosts_b64": null,
            "stdin_b64": STANDARD.encode(BINARY_STDIN),
            "password": null
        })
    }

    fn response(envelope: &Value) -> Value {
        let encoded = envelope["returned"]
            .as_str()
            .unwrap_or_else(|| panic!("handler rejected request: {envelope}"));
        serde_json::from_slice(&STANDARD.decode(encoded).expect("returned bytes"))
            .expect("JSON transport response")
    }

    // Child-only environment settings keep the parent test process race-free and
    // avoid unsafe Rust 2024 environment mutation.
    #[tokio::test]
    async fn ha_transport_child() {
        let Some(request_path) = std::env::var_os("SPEC_HA_REQUEST") else {
            return;
        };
        let request = fs::read(request_path).expect("child request bytes");
        let result = vpnctl_ssh::subprocess::handle_ha_execute_request(&request).await;
        let envelope = match result {
            Ok(bytes) => json!({"returned": STANDARD.encode(bytes)}),
            Err(error) => json!({"rejected": error.to_string()}),
        };
        fs::write(
            std::env::var_os("SPEC_HA_RESULT").expect("child result path"),
            serde_json::to_vec(&envelope).expect("result serialization"),
        )
        .expect("write child result");
    }

    #[test]
    fn dispatch_failure_returns_empty_stdout_and_is_never_replayed() {
        let fixture = Fixture::new();
        let result = response(&fixture.run_handler(
            &serde_json::to_vec(&valid_request()).expect("request JSON"),
            &[("SPEC_HA_SSH_FAIL", Some("yes"))],
        ));
        assert_eq!(result["ok"], false);
        assert_eq!(result["stdout_b64"], "");
        assert!(result["error"].is_string());
        assert_eq!(
            fixture.calls(),
            1,
            "uncertain execution must not be replayed"
        );
    }

    #[test]
    fn embedded_migrations_are_complete_and_strictly_ordered_without_a_database() {
        let migrations = vpnctl_inventory::embedded_migration_checksums();
        assert!(
            !migrations.is_empty(),
            "schema must contain embedded migrations"
        );
        assert!(migrations.windows(2).all(|pair| pair[0].0 < pair[1].0));
        for (version, checksum) in migrations {
            assert!(version > 0, "migration version must be positive");
            assert_eq!(
                checksum.len(),
                48,
                "complete SQLx SHA384 checksum required for migration {version}"
            );
        }
    }
}
