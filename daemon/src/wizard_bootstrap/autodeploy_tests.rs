use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Barrier;

async fn outcome(mut completion: Completion) -> Outcome {
    loop {
        if let Some(value) = *completion.borrow_and_update() {
            return value;
        }
        completion.changed().await.unwrap();
    }
}

#[tokio::test]
async fn mutations_during_apply_coalesce_and_servers_are_independent() {
    let coordinator = Arc::new(Coordinator::default());
    let (first, worker) = coordinator.request("a".into());
    assert_eq!(
        coordinator.status("a").unwrap().phase,
        AutodeployPhase::Queued
    );
    let entered = Arc::new(Barrier::new(2));
    let released = Arc::new(Barrier::new(2));
    let calls = Arc::new(AtomicUsize::new(0));
    let task = tokio::spawn(worker.unwrap().run(
        {
            let entered = Arc::clone(&entered);
            let released = Arc::clone(&released);
            let calls = Arc::clone(&calls);
            move || {
                let entered = Arc::clone(&entered);
                let released = Arc::clone(&released);
                let pass = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if pass == 0 {
                        entered.wait().await;
                        released.wait().await;
                    }
                    Ok(())
                }
            }
        },
        || std::future::ready(()),
    ));
    entered.wait().await;
    assert_eq!(
        coordinator.status("a").unwrap().phase,
        AutodeployPhase::Running
    );
    let (second, duplicate) = coordinator.request("a".into());
    assert!(duplicate.is_none());
    let (third, duplicate) = coordinator.request("a".into());
    assert!(duplicate.is_none());
    let (other, other_worker) = coordinator.request("b".into());
    other_worker
        .unwrap()
        .run(|| std::future::ready(Ok(())), || std::future::ready(()))
        .await;
    assert_eq!(outcome(other).await, Ok(()));
    released.wait().await;
    task.await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    for receiver in [first, second, third] {
        assert_eq!(outcome(receiver).await, Ok(()));
    }
    assert_eq!(coordinator.status("a"), None);
}
