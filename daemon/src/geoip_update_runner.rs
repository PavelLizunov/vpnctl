use std::process::{Command, Stdio};
use std::sync::OnceLock;

use serde::Serialize;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;

fn concurrent_fire_gate() -> &'static Semaphore {
    static GATE: OnceLock<Semaphore> = OnceLock::new();
    GATE.get_or_init(|| Semaphore::new(1))
}

pub const DEFAULT_VPNCTL_BIN: &str = "/usr/local/bin/vpnctl";

pub fn resolve_vpnctl_bin() -> String {
    std::env::var("VPNCTLD_VPNCTL_BIN").unwrap_or_else(|_| DEFAULT_VPNCTL_BIN.to_string())
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum UpdateEvent {
    Step {
        stream: &'static str,
        message: String,
    },
    Ok {
        message: String,
    },
    Error {
        message: String,
    },
}

impl UpdateEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            UpdateEvent::Step { .. } => "step",
            UpdateEvent::Ok { .. } => "ok",
            UpdateEvent::Error { .. } => "error",
        }
    }
}

pub fn run_update(vpnctl_bin: String) -> ReceiverStream<UpdateEvent> {
    let (tx, rx) = mpsc::channel(64);
    match concurrent_fire_gate().try_acquire() {
        Ok(permit) => {
            tokio::task::spawn_blocking(move || {
                run_blocking(vpnctl_bin, tx);
                drop(permit);
            });
        }
        Err(_) => {
            let _ = tx.try_send(UpdateEvent::Error {
                message: "vpnctl admin: another geoip-update is already running on this daemon; \
                          wait for it to finish, then retry"
                    .into(),
            });
        }
    }
    ReceiverStream::new(rx)
}

#[allow(clippy::needless_pass_by_value)]
fn run_blocking(vpnctl_bin: String, tx: mpsc::Sender<UpdateEvent>) {
    let mut child = match Command::new(&vpnctl_bin)
        .arg("geoip-update")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.blocking_send(UpdateEvent::Error {
                message: format!("vpnctl admin: failed to spawn {vpnctl_bin}: {e}"),
            });
            return;
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let tx_out = tx.clone();
    let h_out = std::thread::spawn(move || pump_lines(stdout, "stdout", tx_out));
    let tx_err = tx.clone();
    let h_err = std::thread::spawn(move || pump_lines(stderr, "stderr", tx_err));

    let status = child.wait();
    let _ = h_out.join();
    let _ = h_err.join();

    let terminal = match status {
        Ok(s) if s.success() => UpdateEvent::Ok {
            message: "geoip-update completed; new DBs will load on next vpnctld restart".into(),
        },
        Ok(s) => UpdateEvent::Error {
            message: format!("vpnctl admin: geoip-update exited with {s}"),
        },
        Err(e) => UpdateEvent::Error {
            message: format!("vpnctl admin: wait failed: {e}"),
        },
    };
    let _ = tx.blocking_send(terminal);
}

#[allow(clippy::needless_pass_by_value)]
fn pump_lines<R: std::io::Read>(
    pipe: Option<R>,
    stream_name: &'static str,
    tx: mpsc::Sender<UpdateEvent>,
) {
    use std::io::{BufRead, BufReader};
    let Some(pipe) = pipe else {
        return;
    };
    for line in BufReader::new(pipe).lines().map_while(Result::ok) {
        if tx
            .blocking_send(UpdateEvent::Step {
                stream: stream_name,
                message: line,
            })
            .is_err()
        {
            break;
        }
    }
}
