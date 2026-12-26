use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use futures_core::Stream;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_stream::{StreamExt, wrappers::ReceiverStream};
use vpnctl_core::{Registry, Server};
use vpnctl_inventory::SqliteInventory;

use super::{BootstrapEvent, run_redeploy_when_idle, run_update_kernels};

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Deploy,
    UpdateKernels,
}

pub(super) fn concurrency_limit() -> usize {
    std::env::var("VPNCTL_FLEET_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, Semaphore::MAX_PERMITS)
}

pub(super) fn run(
    servers: Vec<Server>,
    inv: SqliteInventory,
    registry: Arc<Registry>,
    key: PathBuf,
    operation: Operation,
) -> ReceiverStream<BootstrapEvent> {
    let (tx, rx) = mpsc::channel(128);
    tokio::spawn(async move {
        let total = servers.len();
        let limit = concurrency_limit();
        let mut pending = servers.into_iter();
        let mut tasks = JoinSet::new();
        let mut failed = Vec::new();
        loop {
            while tasks.len() < limit
                && let Some(server) = pending.next()
            {
                let sid = server.id.0.clone();
                let inv = inv.clone();
                let registry = Arc::clone(&registry);
                let key = key.clone();
                let tx = tx.clone();
                tasks.spawn(async move {
                    let message = match operation {
                        Operation::Deploy => format!("── deploying {sid} ──"),
                        Operation::UpdateKernels => format!("── updating kernels on {sid} ──"),
                    };
                    let _ = tx
                        .send(BootstrapEvent::Step {
                            phase: "server",
                            message,
                        })
                        .await;
                    let stream: Pin<Box<dyn Stream<Item = BootstrapEvent> + Send>> = match operation
                    {
                        Operation::Deploy => {
                            Box::pin(run_redeploy_when_idle(server, inv, registry, key))
                        }
                        Operation::UpdateKernels => {
                            Box::pin(run_update_kernels(server, inv, registry, key))
                        }
                    };
                    let completed = forward(&tx, &sid, operation, stream).await;
                    (sid, completed)
                });
            }
            match tasks.join_next().await {
                Some(Ok((_, true))) => {}
                Some(Ok((sid, false))) => failed.push(sid),
                Some(Err(_)) => failed.push("interrupted task".to_owned()),
                None => break,
            }
        }
        failed.sort();
        let ok = total - failed.len();
        let summary = match (operation, failed.is_empty()) {
            (Operation::Deploy, true) => format!("done — deployed all {total} server(s)."),
            (Operation::Deploy, false) => format!(
                "done — {ok}/{total} deployed; failed: {}",
                failed.join(", ")
            ),
            (Operation::UpdateKernels, true) => {
                format!("done — updated kernels on {total}/{total} servers.")
            }
            (Operation::UpdateKernels, false) => format!(
                "done — updated kernels on {ok}/{total} servers; failed: {}",
                failed.join(", ")
            ),
        };
        let _ = tx
            .send(BootstrapEvent::Step {
                phase: "done",
                message: summary.clone(),
            })
            .await;
        let _ = tx.send(deploy_all_terminal(&failed, summary)).await;
    });
    ReceiverStream::new(rx)
}

pub(super) async fn forward(
    tx: &mpsc::Sender<BootstrapEvent>,
    sid: &str,
    operation: Operation,
    mut events: impl Stream<Item = BootstrapEvent> + Unpin,
) -> bool {
    let (phase, success) = match operation {
        Operation::Deploy => ("apply", "deployed"),
        Operation::UpdateKernels => ("done", "kernels updated"),
    };
    let (completed, message) = loop {
        match events.next().await {
            Some(BootstrapEvent::Step { phase, message }) => {
                let _ = tx
                    .send(BootstrapEvent::Step {
                        phase,
                        message: format!("{sid}: {message}"),
                    })
                    .await;
            }
            Some(BootstrapEvent::Ok { .. }) => break (true, format!("✓ {sid} {success}")),
            Some(BootstrapEvent::Error { message, .. }) => {
                break (false, format!("✗ {sid}: {message}"));
            }
            None => break (false, format!("✗ {sid}: result not received")),
        }
    };
    let _ = tx.send(BootstrapEvent::Step { phase, message }).await;
    completed
}

pub(super) fn deploy_all_terminal(failed: &[String], summary: String) -> BootstrapEvent {
    if failed.is_empty() {
        BootstrapEvent::Ok {
            server_id: "all".into(),
            redirect: "/admin/servers".into(),
        }
    } else {
        BootstrapEvent::Error {
            phase: "done",
            message: summary,
        }
    }
}
