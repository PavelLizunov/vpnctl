use std::{path::PathBuf, sync::Arc};

use futures_core::Stream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::guard::DeployGuard;
use super::types::{BootstrapEvent, BootstrapPlan};
use super::util::{accepted_host_fingerprint, ssh_password_run};
use crate::http_util::path_segment_encode;
use crate::ssh_subprocess::SubprocessSshTransport;
use vpnctl_core::{KernelId, ProtocolId, Registry, RenderCtx, Server, ServerId, SshTransport};
use vpnctl_inventory::{SqliteInventory, bootstrap_server_secrets};

pub(super) const VERIFY_KEY_FAIL_HINT: &str = "The deploy key push didn't take — \
     restart the wizard or re-run deploy from the server page.";
const KEY_LOGIN_HINT: &str = "Check the IP, SSH user and port. If neither key is authorized, copy the deploy public key from Settings → Deploy SSH key and add it for this user via your hosting provider's console.";

enum BootstrapLogin {
    Password,
    DeployKey,
    ReferenceKey(PathBuf),
}

impl BootstrapLogin {
    async fn run(
        &self,
        plan: &BootstrapPlan,
        fingerprint: Option<&str>,
        command: &str,
    ) -> Result<String, String> {
        let key_path = match self {
            Self::Password => {
                return ssh_password_run(
                    &plan.address,
                    plan.ssh_port,
                    &plan.ssh_user,
                    &plan.root_password,
                    &plan.known_hosts_path,
                    fingerprint,
                    command,
                )
                .await;
            }
            Self::DeployKey => &plan.deploy_key_path,
            Self::ReferenceKey(path) => path,
        };
        SubprocessSshTransport::new(&plan.address, &plan.ssh_user, key_path.clone())
            .port(plan.ssh_port)
            .known_hosts(plan.known_hosts_path.clone())
            .trusted_fingerprint(fingerprint.map(str::to_string))
            .exec_unprivileged(command)
            .await
            .map_err(|e| e.to_string())
    }
}

fn reference_key_after_rejection(plan: &BootstrapPlan, error: &str) -> Option<PathBuf> {
    if std::env::var_os("VPNCTLD_HA_EXECUTOR_SOCKET").is_some()
        || !error.contains("exit=Some(255)")
        || !error.contains("Permission denied (")
    {
        return None;
    }
    std::env::var_os("VPNCTLD_REFERENCE_SSH_KEY")
        .map(PathBuf::from)
        .filter(|path| path != &plan.deploy_key_path && path.is_file())
}

pub fn run_bootstrap(
    plan: BootstrapPlan,
    inv: SqliteInventory,
    registry: Arc<Registry>,
) -> impl Stream<Item = BootstrapEvent> + Send + 'static {
    run_bootstrap_with_roster(
        plan,
        inv,
        registry,
        Arc::from(crate::boosty_bandwidth::ROSTER_URL),
        None,
    )
}

pub(crate) fn run_bootstrap_with_roster(
    plan: BootstrapPlan,
    inv: SqliteInventory,
    registry: Arc<Registry>,
    roster_url: Arc<str>,
    identity: Option<crate::wizard::WizardIdentity>,
) -> impl Stream<Item = BootstrapEvent> + Send + 'static {
    let (tx, rx) = mpsc::channel::<BootstrapEvent>(64);
    tokio::spawn(async move {
        bootstrap_pipeline(plan, inv, registry, &roster_url, identity, tx).await;
    });
    ReceiverStream::new(rx)
}

async fn bootstrap_pipeline(
    plan: BootstrapPlan,
    inv: SqliteInventory,
    registry: Arc<Registry>,
    roster_url: &str,
    identity: Option<crate::wizard::WizardIdentity>,
    tx: mpsc::Sender<BootstrapEvent>,
) {
    macro_rules! send_step {
        ($phase:expr, $($arg:tt)*) => {{
            let msg = format!($($arg)*);
            let _ = tx.send(BootstrapEvent::Step { phase: $phase, message: msg }).await;
        }};
    }
    macro_rules! fail {
        ($phase:expr, $($arg:tt)*) => {{
            let msg = format!($($arg)*);
            let _ = tx.send(BootstrapEvent::Error { phase: $phase, message: msg }).await;
            return;
        }};
    }

    let callsign_claim = if let Some(item) = &identity {
        match inv
            .claim_server_callsign(&ServerId(plan.server_id.clone()), &item.callsign)
            .await
        {
            Ok(claim) => Some(claim),
            Err(error) => fail!(
                "setup",
                "Cannot claim callsign before SSH: {error}. Reopen the wizard to choose a free name."
            ),
        }
    } else {
        None
    };
    send_step!(
        "setup",
        "loading vpnctld deploy pubkey from {}",
        plan.deploy_key_path.display()
    );
    let deploy_pubkey = match crate::ssh_subprocess::read_public_key(&plan.deploy_key_path) {
        Ok(s) => s,
        Err(e) => fail!(
            "setup",
            "can't read {}: {e}. Re-check daemon's deploy key (see /admin/settings).",
            crate::ssh_subprocess::public_key_path(&plan.deploy_key_path).display()
        ),
    };

    let (login, deploy_key_rejection) = if plan.root_password.is_empty() {
        send_step!(
            "probe",
            "ssh {}@{}:{} with the daemon's deploy key…",
            plan.ssh_user,
            plan.address,
            plan.ssh_port
        );
        match BootstrapLogin::DeployKey.run(&plan, None, "true").await {
            Ok(_) => (BootstrapLogin::DeployKey, None),
            Err(deploy_error) => {
                let Some(reference) = reference_key_after_rejection(&plan, &deploy_error) else {
                    fail!("probe", "{deploy_error}. {KEY_LOGIN_HINT}");
                };
                (BootstrapLogin::ReferenceKey(reference), Some(deploy_error))
            }
        }
    } else {
        send_step!(
            "probe",
            "ssh {}@{}:{} with supplied password…",
            plan.ssh_user,
            plan.address,
            plan.ssh_port
        );
        let login = BootstrapLogin::Password;
        match login.run(&plan, None, "true").await {
            Ok(_) => (login, None),
            Err(e) if e.starts_with("vpnctld cannot run sshpass") => fail!("probe", "{e}."),
            Err(e) => fail!("probe", "{e}. Re-check IP, port, SSH user and password."),
        }
    };
    send_step!(
        "fingerprint",
        "reading the host key accepted during the first SSH connection…"
    );
    let addr = plan.address.clone();
    let port = plan.ssh_port;
    let known_hosts = plan.known_hosts_path.clone();
    let fingerprint = match tokio::task::spawn_blocking(move || {
        accepted_host_fingerprint(&addr, port, &known_hosts)
    })
    .await
    {
        Ok(Ok(fp)) => fp,
        Ok(Err(e)) => fail!("fingerprint", "{e}"),
        Err(join_err) => fail!("fingerprint", "host-key lookup task failed: {join_err}"),
    };
    send_step!("fingerprint", "pinned {}", fingerprint);

    if let Some(deploy_error) = deploy_key_rejection {
        send_step!("probe", "trying the configured reference SSH key…");
        if let Err(error) = login.run(&plan, Some(&fingerprint), "true").await {
            fail!(
                "probe",
                "Deploy key: {deploy_error}. Reference key: {error}. {KEY_LOGIN_HINT}"
            );
        }
    }
    send_step!("probe", "ok — {} login confirmed.", plan.ssh_user);

    if plan.ssh_user != "root" {
        send_step!("probe", "checking passwordless sudo for {}…", plan.ssh_user);
        match login
            .run(&plan, Some(&fingerprint), "sudo -n sh -c true")
            .await
        {
            Ok(_) => send_step!("probe", "ok — passwordless sudo confirmed."),
            Err(e) => fail!(
                "probe",
                "{e}. User '{}' needs passwordless sudo to manage the server.",
                plan.ssh_user
            ),
        }
    }

    if matches!(login, BootstrapLogin::DeployKey) {
        send_step!(
            "push-key",
            "deploy key already authorized; no key installed."
        );
    } else {
        send_step!(
            "push-key",
            "appending deploy pubkey to ~/.ssh/authorized_keys (idempotent)…"
        );
        let push_cmd = super::authorized_key_push_cmd(&deploy_pubkey);
        match login.run(&plan, Some(&fingerprint), &push_cmd).await {
            Ok(_) => send_step!("push-key", "ok — pubkey present in authorized_keys."),
            Err(e) => fail!("push-key", "{e}"),
        }
        if matches!(login, BootstrapLogin::ReferenceKey(_)) {
            send_step!("push-key", "the existing reference key was left unchanged.");
        }
    }

    send_step!(
        "verify-key",
        "re-connecting with pubkey auth (BatchMode=yes)…"
    );
    let ssh = SubprocessSshTransport::new(
        plan.address.clone(),
        plan.ssh_user.clone(),
        plan.deploy_key_path.clone(),
    )
    .port(plan.ssh_port)
    .known_hosts(plan.known_hosts_path.clone())
    .trusted_fingerprint(Some(fingerprint.clone()));
    if let Err(e) = ssh.exec("true").await {
        fail!(
            "verify-key",
            "pubkey auth failed: {e}. {VERIFY_KEY_FAIL_HINT}"
        );
    }
    send_step!("verify-key", "ok — pubkey auth confirmed.");

    match inv.server_id_for_address(&plan.address).await {
        Ok(Some(existing)) => fail!(
            "register",
            "address {} is already registered to server '{existing}' — one node = one server record; redeploy '{existing}' from its server page instead of bootstrapping a duplicate",
            plan.address
        ),
        Ok(None) => {}
        Err(e) => fail!("register", "server_id_for_address: {e}"),
    }
    send_step!(
        "register",
        "minting Server row in inv.db (id='{}')…",
        plan.server_id
    );
    let kernel_id = KernelId("sing-box".into());
    let supported = registry
        .kernel(&kernel_id)
        .map(|k| k.supported_protocols())
        .unwrap_or_default();
    let default_protocols = default_server_protocols(plan.ssh_port, supported.clone(), &registry);
    for pid in supported.iter().filter(|pid| pid.0 == "vless+reality") {
        if !default_protocols.contains(pid)
            && registry.protocol(pid).is_some_and(|p| {
                p.effective_listen_ports(&std::collections::HashMap::new())
                    .contains(&("tcp", plan.ssh_port))
            })
        {
            send_step!(
                "register",
                "note: {} was skipped because its default TCP port {} is used by SSH.",
                pid.0,
                plan.ssh_port
            );
        }
    }
    let server = Server {
        id: ServerId(plan.server_id.clone()),
        address: plan.address.clone(),
        ssh_port: plan.ssh_port,
        ssh_user: plan.ssh_user.clone(),
        kernels: vec![kernel_id.clone()],
        enabled_protocols: default_protocols.clone(),
        trusted_host_fingerprint: Some(fingerprint.clone()),
        hoster: identity
            .as_ref()
            .map_or("generic", |item| item.hoster.as_str())
            .into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    match crate::boosty_bandwidth::register_new_server(
        &inv,
        &server,
        roster_url,
        callsign_claim.as_ref(),
    )
    .await
    {
        Ok(true) => send_step!(
            "register",
            "Base speed saved. Apply Boosty rates in Protocols after the dashboard has a fresh roster."
        ),
        Ok(false) => {}
        Err(e) => fail!("register", "cannot register server: {e}"),
    }
    drop(callsign_claim);
    if let Err(e) = inv
        .update_trusted_fingerprint(&server.id, &fingerprint)
        .await
    {
        fail!("register", "update_trusted_fingerprint: {e}");
    }
    if let Err(e) = inv
        .audit(
            "admin",
            "server.wizard",
            Some(&plan.server_id),
            Some(&serde_json::json!({
                "address": plan.address,
                "ssh_user": plan.ssh_user,
                "ssh_port": plan.ssh_port,
                "kernels": ["sing-box"],
                "protocols": default_protocols.iter().map(|p| &p.0).collect::<Vec<_>>(),
                "fingerprint": fingerprint,
            })),
        )
        .await
    {
        tracing::warn!(
            target = "vpnctld::wizard",
            server = %plan.server_id,
            error = %e,
            "wizard audit write failed (non-fatal)"
        );
    }
    send_step!("register", "ok — server registered.");
    let _deploy_guard = match DeployGuard::try_acquire(&server.id.0) {
        Some(guard) => guard,
        None => fail!("register", "another deploy started for this server; retry"),
    };

    send_step!("secrets", "minting secrets for enabled protocols…");
    match bootstrap_server_secrets(&inv, &server, &registry).await {
        Ok((_, minted)) => {
            for label in minted {
                send_step!("secrets", "ok — {label} minted.");
            }
        }
        Err(e) => fail!("secrets", "{e}"),
    };

    if let Err(e) = inv.wg_octets_for_server(&server.id).await {
        fail!("install", "WireGuard address assignment failed: {e}");
    }
    let deploy_revision = match inv.deploy_input_revision(&server.id).await {
        Ok(revision) => revision,
        Err(e) => fail!("install", "cannot snapshot deploy inputs: {e}"),
    };
    let server = match inv.get_server(&server.id).await {
        Ok(Some(server)) => server,
        Ok(None) => fail!("install", "server was removed during bootstrap"),
        Err(e) => fail!("install", "cannot refresh server: {e}"),
    };
    let secrets = match inv.list_server_secrets(&server.id).await {
        Ok(secrets) => secrets,
        Err(e) => fail!("install", "cannot refresh server secrets: {e}"),
    };
    let users = match inv.users_for_server(&server.id).await {
        Ok(u) => u,
        Err(e) => fail!("install", "users_for_server: {e}"),
    };
    let wg_octets = match inv.wg_octets_for_server(&server.id).await {
        Ok(octets) => octets,
        Err(e) => fail!("install", "WireGuard address assignment failed: {e}"),
    };
    let known_user_uuids = match inv.known_user_uuids().await {
        Ok(k) => k,
        Err(e) => fail!("install", "known_user_uuids: {e}"),
    };
    let denials = match inv.enabled_protocol_denials(&server.id).await {
        Ok(denials) => denials,
        Err(e) => fail!("install", "protocol access lookup failed: {e}"),
    };
    if inv
        .deploy_input_revision(&server.id)
        .await
        .map_or(true, |current| current != deploy_revision)
    {
        fail!("install", "inventory changed while preparing deploy; retry");
    }
    if let Err(e) = inv.assert_no_uuid_collisions(&server.id).await {
        fail!("install", "{e}");
    }
    let ctx = RenderCtx::with_peers(&server, &secrets, &users)
        .with_wg_octets(wg_octets)
        .with_protocol_denials(denials);
    let retired = match inv.retired_server_kernels(&server.id).await {
        Ok(r) => r,
        Err(e) => fail!("install", "retired kernel lookup failed: {e}"),
    };
    if let Err(e) =
        vpnctl_kernels::reconcile_disabled_kernels(&registry, &server, &retired, &ssh).await
    {
        fail!("install", "kernel shutdown failed: {e}");
    }
    for kid in &server.kernels {
        let Some(kernel) = registry.kernel(kid) else {
            send_step!(
                "install",
                "skip {} — kernel not registered in this build.",
                kid.0
            );
            continue;
        };
        send_step!(
            "install",
            "{}: apt-get install + start (this is the slow step — up to 60s)…",
            kid.0
        );
        if let Err(e) = kernel.ensure_installed(&ssh).await {
            fail!("install", "{}: ensure_installed: {e}", kid.0);
        }
        send_step!("install", "{}: ok — installed.", kid.0);

        let supported = kernel.supported_protocols();
        let protocols: Vec<&dyn vpnctl_core::Protocol> = server
            .enabled_protocols
            .iter()
            .filter(|p| supported.contains(p))
            .filter_map(|p| registry.protocol(p))
            .collect();
        if protocols.is_empty() {
            send_step!(
                "apply",
                "{}: no protocols for this kernel — skipping config render.",
                kid.0
            );
            continue;
        }
        send_step!(
            "apply",
            "{}: rendering config for {} protocol(s)…",
            kid.0,
            protocols.len()
        );
        let filtered_users;
        let deploy_users = if kernel.id().0 == "dnstt" {
            filtered_users = match inv
                .users_for_server_protocol(&server.id, &vpnctl_core::ProtocolId("dnstt".into()))
                .await
            {
                Ok(users) => users,
                Err(e) => fail!("install", "DNSTT grant lookup failed: {e}"),
            };
            filtered_users.as_slice()
        } else {
            users.as_slice()
        };
        let config = match kernel.render_config(&ctx, deploy_users, &protocols) {
            Ok(c) => c,
            Err(e) => fail!("apply", "{}: render_config: {e}", kid.0),
        };
        if kid.0 == "sing-box" {
            match inv.get_reserved_ports(&server.id).await {
                Ok(reserved) => {
                    if let Err(e) =
                        vpnctl_kernels::validate_config_excludes_ports(&config, &reserved)
                    {
                        fail!("apply", "{}: reserved-ports guard refused: {e}", kid.0);
                    }
                }
                Err(e) => {
                    fail!("apply", "{}: reserved-ports lookup failed: {e}", kid.0);
                }
            }
        }
        send_step!(
            "apply",
            "{}: pushing {} bytes + systemctl restart…",
            kid.0,
            config.len()
        );
        if let Err(e) = kernel
            .apply_config_with_known_users(&ssh, &config, &known_user_uuids)
            .await
        {
            fail!("apply", "{}: apply_config: {e}", kid.0);
        }
        send_step!("apply", "{}: ok — service running with new config.", kid.0);
        if let Err(e) = kernel.open_firewall(&ssh, &ctx, &protocols).await {
            fail!("apply", "{}: open_firewall failed: {e}", kid.0);
        }
        if let Err(e) = vpnctl_inventory::bootstrap::refresh_deployed_server_secrets(
            &inv, kernel, &ssh, &ctx, "admin",
        )
        .await
        {
            fail!("apply", "{}: {e}", kid.0);
        }
    }

    let firewall_warning =
        match super::reconcile_firewall_if_current(&inv, &deploy_revision, &ssh, &registry, &ctx)
            .await
        {
            Ok(warning) => warning,
            Err(e) => fail!("apply", "firewall cleanup failed: {e}"),
        };
    if let Some(warning) = &firewall_warning {
        send_step!("apply", "⚠ {warning}");
    }

    let payload = serde_json::json!({
        "kernels": server.kernels.iter().map(|k| &k.0).collect::<Vec<_>>(),
        "protocols": server.enabled_protocols.iter().map(|p| &p.0).collect::<Vec<_>>(),
        "firewall_warning": firewall_warning,
        "via": "wizard-bootstrap",
    });
    match inv
        .audit_deploy_if_revision("admin", &server.id, &deploy_revision, &payload)
        .await
    {
        Ok(true) => {}
        Err(e) => {
            tracing::warn!(
                target = "vpnctld::wizard",
                server = %plan.server_id,
                error = %e,
                "audit write failed for server.deploy (wizard-bootstrap) — node already live"
            );
        }
        Ok(false) => {
            send_step!(
                "apply",
                "note: inventory changed while bootstrapping — the applied config predates it; \
                 deploy this server again."
            );
        }
    }

    let redirect = format!("/admin/servers/{}", path_segment_encode(&plan.server_id));
    let _ = tx
        .send(BootstrapEvent::Ok {
            server_id: plan.server_id,
            redirect,
        })
        .await;
}

pub(crate) fn default_server_protocols(
    ssh_port: u16,
    supported: Vec<ProtocolId>,
    registry: &Registry,
) -> Vec<ProtocolId> {
    let secrets = std::collections::HashMap::new();
    supported
        .into_iter()
        .filter(|pid| pid.0 == "vless+reality")
        .filter(|pid| {
            registry.protocol(pid).is_none_or(|p| {
                !p.effective_listen_ports(&secrets)
                    .contains(&("tcp", ssh_port))
            })
        })
        .collect()
}
