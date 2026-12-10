//! `vpnctl bootstrap` — provision a brand-new node so the rest of vpnctl
//! can talk to it via SSH-key only.
//!
//! Steps:
//!
//! 1. Connect via SSH with a trusted host fingerprint or explicit first-use
//!    acceptance. Try the public key first, then use the root password as fallback.
//! 2. Append our public key (default `~/.ssh/id_ed25519.pub`) to the
//!    target user's `~/.ssh/authorized_keys` if it isn't already there.
//! 3. Capture the host's SHA256 fingerprint observed during connect.
//! 4. Verify a new key-only connection pinned to that fingerprint.
//! 5. Persist the server to inventory with the fingerprint baked in
//!    (so subsequent `vpnctl deploy` enforces strict host-key check).
//! 6. Write an audit_log entry.
//!
//! After bootstrap, `vpnctl deploy <id>` works without any password —
//! pure key auth + fingerprint-pinned host verification.
//!
//! Hardening (disable password sshd auth, install fail2ban / UFW / BBR)
//! is deliberately a separate command — see `vpnctl harden` (v0.4 plan).
//! Splitting the steps lets you bootstrap, observe, and only then close
//! the door behind you.

use crate::ui;
use serde_json::json;
use std::path::PathBuf;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, SshTransport};
use vpnctl_inventory::SqliteInventory;
use vpnctl_ssh::RusshTransportBuilder;

#[derive(clap::Args, Debug)]
pub(crate) struct BootstrapArgs {
    /// Stable inventory id, e.g. "stg-debian12".
    pub id: String,
    /// IP or hostname of the new node.
    #[arg(long)]
    pub address: String,
    /// Root password — used **once** to install our SSH key. Subsequent
    /// connects use the key. Pass via env to keep it out of shell history:
    /// `--root-password "$VPNCTL_ROOT_PW"`.
    /// Opaque value: allow a leading `-` instead of mis-parsing it as a flag.
    #[arg(long, env = "VPNCTL_ROOT_PW", allow_hyphen_values = true)]
    pub root_password: String,
    /// SHA256 host key fingerprint from the hoster's console.
    #[arg(long, value_name = "SHA256:...")]
    pub trusted_fingerprint: Option<String>,
    /// Explicitly trust the first host key presented by the server.
    #[arg(long)]
    pub accept_new_host_key: bool,
    #[arg(long, default_value_t = 22)]
    pub ssh_port: u16,
    #[arg(long, default_value = "root")]
    pub ssh_user: String,
    /// Public key to push (default: ~/.ssh/id_ed25519.pub).
    #[arg(long)]
    pub pubkey: Option<PathBuf>,
    /// Private key path the deploy will subsequently use.
    /// Default: ~/.ssh/id_ed25519.
    #[arg(long)]
    pub key: Option<PathBuf>,
    #[arg(long, default_value = "sing-box")]
    pub kernel: String,
    #[arg(long, default_value = "generic")]
    pub hoster: String,
    #[arg(long, value_delimiter = ',', default_value = "vless+reality")]
    pub protocols: Vec<String>,
    #[arg(long, default_value_t = 1.0)]
    pub usage_coefficient: f64,
}

impl BootstrapArgs {
    fn host_key_pin(&self) -> anyhow::Result<Option<String>> {
        match self.trusted_fingerprint.as_deref() {
            Some(pin) => vpnctl_host_fingerprint::canonicalize_sha256(pin)
                .map(Some)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "--trusted-fingerprint must be a valid SHA256 host key fingerprint"
                    )
                }),
            None if self.accept_new_host_key => Ok(None),
            None => anyhow::bail!(
                "Check the SSH host key fingerprint in your hoster's console and pass \
                 --trusted-fingerprint <SHA256:...>. To explicitly trust the first key, \
                 pass --accept-new-host-key."
            ),
        }
    }
}

pub(crate) async fn run(args: BootstrapArgs, db_flag: Option<PathBuf>) -> anyhow::Result<()> {
    let host_key_pin = args.host_key_pin()?;
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;

    let sid = ServerId(args.id.clone());
    if inv.get_server(&sid).await?.is_some() {
        return Err(anyhow::anyhow!(
            "server '{}' already in inventory — bootstrap is one-shot. \
             Use `vpnctl server remove {} --yes` first if you really want to redo it.",
            args.id,
            args.id
        ));
    }
    if let Some(existing) = inv.server_id_for_address(&args.address).await? {
        return Err(anyhow::anyhow!(
            "address '{}' is already registered to server '{existing}' — one node = one server record; edit '{existing}' instead of bootstrapping a duplicate",
            args.address
        ));
    }

    let registry = crate::registry::build()?;
    let mut server = Server {
        id: ServerId(args.id.clone()),
        address: args.address.clone(),
        ssh_port: args.ssh_port,
        ssh_user: args.ssh_user.clone(),
        kernels: vec![KernelId(args.kernel.clone())],
        enabled_protocols: args.protocols.iter().cloned().map(ProtocolId).collect(),
        trusted_host_fingerprint: None,
        hoster: args.hoster.clone(),
        jump_via: None,
        usage_coefficient: args.usage_coefficient,
    };
    crate::registry::validate_new_server(&registry, &server)?;

    let pub_path = match args.pubkey {
        Some(p) => p,
        None => {
            let key_path = match args.key.clone() {
                Some(p) => p,
                None => crate::cmd::deploy::default_key_path()?,
            };
            crate::key_path::public_key_path(&key_path)
        }
    };
    let pubkey_text = std::fs::read_to_string(&pub_path)
        .map_err(|e| anyhow::anyhow!("read pubkey {}: {e}", pub_path.display()))?;
    let key_lines: Vec<&str> = pubkey_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let pubkey_one_line = match key_lines.as_slice() {
        [] => {
            return Err(anyhow::anyhow!(
                "pubkey file {} contains no key",
                pub_path.display()
            ));
        }
        [single] => (*single).to_string(),
        many => {
            return Err(anyhow::anyhow!(
                "pubkey file {} has {} keys; bootstrap only handles one (split it)",
                pub_path.display(),
                many.len()
            ));
        }
    };

    let priv_key_path = crate::cmd::deploy::resolve_key_path(args.key)?;

    println!(
        "→ connecting (password fallback) {}@{}:{}",
        args.ssh_user, args.address, args.ssh_port
    );
    let mut transport =
        RusshTransportBuilder::new(args.address.clone(), args.ssh_user.clone(), &priv_key_path)
            .port(args.ssh_port);
    if let Some(pin) = host_key_pin {
        transport = transport.trusted_fingerprint(pin);
    }
    let ssh = transport.password(args.root_password).connect().await?;

    println!(
        "→ installing pubkey into ~{}/.ssh/authorized_keys",
        args.ssh_user
    );
    let install_cmd = authorized_key_push_cmd(&pubkey_one_line);
    let out = ssh.exec_unprivileged(&install_cmd).await?;
    let last_line = out.lines().last().map(str::trim).unwrap_or("");
    if last_line != "OK" {
        return Err(anyhow::anyhow!(
            "key install did not finish with OK; remote ended with: {last_line:?}"
        ));
    }

    let observed_fp = ssh
        .observed_host_fingerprint()
        .await
        .ok_or_else(|| anyhow::anyhow!("no host fingerprint observed (russh internal)"))?;
    println!("  host fingerprint: {observed_fp}");

    println!("→ verifying deploy-key authentication");
    let key_ssh = RusshTransportBuilder::new(&args.address, &args.ssh_user, priv_key_path)
        .port(args.ssh_port)
        .trusted_fingerprint(&observed_fp)
        .connect()
        .await
        .map_err(|e| anyhow::anyhow!("deploy-key verification failed: {e}"))?;
    key_ssh.exec_unprivileged("true").await?;

    server.trusted_host_fingerprint = Some(observed_fp.clone());
    inv.register_server_with_secrets(
        &server,
        "cli",
        &[
            ("vless.sni", vpnctl_protocols::NEW_SERVER_REALITY_SNI),
            ("vless.fp", vpnctl_protocols::NEW_SERVER_REALITY_FP),
        ],
    )
    .await?;

    inv.audit(
        "cli",
        "server.bootstrap",
        Some(&args.id),
        Some(&json!({
            "address": args.address,
            "ssh_user": args.ssh_user,
            "ssh_port": args.ssh_port,
            "kernel": args.kernel,
            "hoster": args.hoster,
            "protocols": args.protocols,
            "host_fingerprint": observed_fp,
        })),
    )
    .await?;

    println!(
        "✔ bootstrap complete — '{id}' is in inventory; run `vpnctl deploy {id}` next.",
        id = args.id
    );
    Ok(())
}

use vpnctl_core::shell::single_quote as shell_single_quote;

// Mirror the wizard's idempotent append, including files without a final LF.
fn authorized_key_push_cmd(pubkey: &str) -> String {
    format!(
        "set -eu; \
         mkdir -p ~/.ssh && chmod 700 ~/.ssh; \
         touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys; \
         if ! grep -qxF {key_quoted} ~/.ssh/authorized_keys; then \
         if [ -s ~/.ssh/authorized_keys ] && [ -n \"$(tail -c 1 ~/.ssh/authorized_keys)\" ]; then \
         echo >> ~/.ssh/authorized_keys; fi; \
         printf '%s\\n' {key_quoted} >> ~/.ssh/authorized_keys; fi; \
         echo OK",
        key_quoted = shell_single_quote(pubkey),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::authorized_key_push_cmd;
    use clap::Parser;

    #[test]
    fn bootstrap_requires_a_valid_pin_or_explicit_first_use_acceptance() {
        let parse = |extra: &[&str]| {
            let cli = crate::Cli::try_parse_from(
                [
                    "vpnctl",
                    "bootstrap",
                    "fixture",
                    "--address",
                    "192.0.2.1",
                    "--root-password",
                    "fixture-password",
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            )
            .unwrap();
            match cli.cmd {
                crate::Cmd::Bootstrap(args) => args.host_key_pin(),
                _ => unreachable!("parsed bootstrap command"),
            }
        };
        let missing = parse(&[]).unwrap_err().to_string();
        assert!(missing.contains("hoster's console") && missing.contains("--trusted-fingerprint"));
        assert_eq!(parse(&["--accept-new-host-key"]).unwrap(), None);

        let pin = format!("SHA256:_{}=", "A".repeat(42));
        let canonical = format!("SHA256:/{}", "A".repeat(42));
        assert_eq!(
            parse(&["--trusted-fingerprint", &pin]).unwrap(),
            Some(canonical)
        );
        assert!(parse(&["--trusted-fingerprint", "invalid", "--accept-new-host-key"]).is_err());
    }

    #[test]
    fn key_push_preserves_unterminated_keys_and_is_idempotent() {
        for original in ["", "ssh-ed25519 AAAAexisting", "ssh-ed25519 AAAAexisting\n"] {
            let dir = tempfile::tempdir().unwrap();
            let ssh = dir.path().join(".ssh");
            std::fs::create_dir(&ssh).unwrap();
            let path = ssh.join("authorized_keys");
            std::fs::write(&path, original).unwrap();
            let key = "ssh-ed25519 AAAAdeploy operator's key";
            for _ in 0..2 {
                let out = std::process::Command::new("bash")
                    .args(["-c", &authorized_key_push_cmd(key)])
                    .env("HOME", dir.path())
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{out:?}");
                assert_eq!(out.stdout, b"OK\n");
            }
            let prefix = if original.is_empty() {
                ""
            } else {
                "ssh-ed25519 AAAAexisting\n"
            };
            assert_eq!(
                std::fs::read_to_string(path).unwrap(),
                format!("{prefix}{key}\n")
            );
        }
    }
}
