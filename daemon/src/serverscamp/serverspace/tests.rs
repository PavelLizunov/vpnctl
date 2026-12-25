#![allow(clippy::unwrap_used)]

use super::*;

fn job() -> Job {
    let mut job = super::super::tests::queued_job();
    job.source.hoster = "Serverspace".into();
    job.source_vps = "sv-original".into();
    job.plan = "am2".into();
    job.image = "Debian-12-X64".into();
    job.serverspace_profile = Some(Profile {
        location_id: job.plan.clone(),
        image_id: job.image.clone(),
        cpu: 1,
        ram_mb: 1024,
        boot_mb: 20480,
        bandwidth_mbps: 50,
    });
    job.serverspace_monthly = Some("2.5001".into());
    job.ssh_key = Some(SshKeyId::Serverspace { serverspace: 42 });
    job
}

#[test]
fn delete_task_requires_identity_and_explicit_single_retry() {
    let mut job = job();
    let mut task = Task {
        id: "t-delete".into(),
        server_id: Some("sv-original".into()),
        location_id: Some("am2".into()),
        kind: "DeleteServer".into(),
        state: TaskState::Failed,
    };
    let kinds = ["ServerDelete", "DeleteServer"];
    check_task(&task, "t-delete", kinds, "am2", Some(&job.source_vps)).unwrap();
    assert!(
        check_task(
            &task,
            "t-delete",
            kinds,
            "wrong-location",
            Some(&job.source_vps)
        )
        .is_err()
    );
    assert!(check_task(&task, "wrong-task", kinds, "am2", Some(&job.source_vps)).is_err());
    assert!(check_task(&task, "t-delete", kinds, "am2", Some("sv-candidate")).is_err());

    task.kind = "ServerCreate".into();
    assert!(check_task(&task, "t-delete", kinds, "am2", Some(&job.source_vps)).is_err());
    job.retire_action_id = Some("t-delete".into());
    assert!(!delete_retry_allowed(&job, Some(&TaskState::Failed)));
    job.retire_retry = RetireRetry::Requested;
    assert!(!delete_retry_allowed(&job, Some(&TaskState::InProgress)));
    assert!(!delete_retry_allowed(&job, Some(&TaskState::Canceled)));
    assert!(!delete_retry_allowed(&job, None));
    assert!(delete_retry_allowed(&job, Some(&TaskState::Failed)));
    job.retire_failed_actions.push("t-before-retry".into());
    let job: Job = serde_json::from_str(&serde_json::to_string(&job).unwrap()).unwrap();
    assert!(!delete_retry_allowed(&job, Some(&TaskState::Failed)));
}
