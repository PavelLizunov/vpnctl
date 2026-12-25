#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use vpnctld::ha::coordinator::{
        Action, Coordinator, FenceProof, HaConfig, Lease, PreviousLeader, ReplicaProof, Role,
    };

    const NOW: u64 = 1_000;
    const EXPIRES: u64 = 2_000;
    const STOP_BUDGET: u64 = 100;

    fn config() -> HaConfig {
        HaConfig {
            node_id: "controller-a".into(),
            stop_budget_ms: STOP_BUDGET,
            max_replica_age_ms: 500,
            schema_version: 7,
            build: "spec-build".into(),
        }
    }

    fn grant(holder: &str, epoch: u64, expires_at_ms: u64) -> Lease {
        Lease {
            holder: holder.into(),
            epoch,
            expires_at_ms,
            previous: Some(PreviousLeader {
                node_id: "controller-b".into(),
                epoch: 6,
            }),
        }
    }

    fn local_grant() -> Lease {
        grant("controller-a", 7, EXPIRES)
    }

    fn replica(verified_at_ms: u64) -> ReplicaProof {
        ReplicaProof {
            verified_at_ms,
            inventory_revision: 42,
            required_revision: 42,
            schema_version: 7,
            build: "spec-build".into(),
            integrity_verified: true,
            identities_verified: true,
        }
    }

    fn fence() -> FenceProof {
        FenceProof {
            previous_node_id: "controller-b".into(),
            previous_epoch: 6,
            successor_epoch: 7,
            external_actions_fenced: true,
        }
    }

    fn candidate() -> Coordinator {
        let mut coordinator = Coordinator::new(config()).unwrap();
        assert!(matches!(
            coordinator.observe(Some(local_grant()), NOW),
            Action::None
        ));
        assert!(matches!(coordinator.role(), Role::Candidate));
        assert!(!coordinator.may_serve(NOW));
        coordinator
    }

    fn leader() -> Coordinator {
        let mut coordinator = candidate();
        coordinator
            .activate(&replica(NOW), Some(&fence()), NOW)
            .unwrap();
        assert!(matches!(coordinator.role(), Role::Leader));
        assert!(coordinator.may_serve(NOW));
        coordinator
    }

    #[test]
    fn activation_rejects_build_schema_integrity_and_identity_mismatches() {
        let mut wrong_build = replica(NOW);
        wrong_build.build = "other-build".into();
        let mut wrong_schema = replica(NOW);
        wrong_schema.schema_version += 1;
        let mut unverified_integrity = replica(NOW);
        unverified_integrity.integrity_verified = false;
        let mut unverified_identities = replica(NOW);
        unverified_identities.identities_verified = false;

        for proof in [
            wrong_build,
            wrong_schema,
            unverified_integrity,
            unverified_identities,
        ] {
            let mut coordinator = candidate();
            assert!(coordinator.activate(&proof, Some(&fence()), NOW).is_err());
            assert!(!coordinator.may_serve(NOW));
            assert!(!matches!(coordinator.role(), Role::Leader));
        }
    }

    #[test]
    fn predecessor_requires_complete_matching_external_fencing_evidence() {
        let mut coordinator = candidate();
        assert!(coordinator.activate(&replica(NOW), None, NOW).is_err());
        assert!(!coordinator.may_serve(NOW));

        let mut wrong_node = fence();
        wrong_node.previous_node_id = "controller-c".into();
        let mut wrong_previous_epoch = fence();
        wrong_previous_epoch.previous_epoch -= 1;
        let mut wrong_successor_epoch = fence();
        wrong_successor_epoch.successor_epoch += 1;
        let mut actions_not_fenced = fence();
        actions_not_fenced.external_actions_fenced = false;

        for evidence in [
            wrong_node,
            wrong_previous_epoch,
            wrong_successor_epoch,
            actions_not_fenced,
        ] {
            let mut coordinator = candidate();
            assert!(
                coordinator
                    .activate(&replica(NOW), Some(&evidence), NOW)
                    .is_err()
            );
            assert!(!coordinator.may_serve(NOW));
        }
    }

    #[test]
    fn invalid_or_missing_authority_stops_an_active_worker_immediately() {
        let mut zero_epoch = local_grant();
        zero_epoch.epoch = 0;
        let mut empty_holder = local_grant();
        empty_holder.holder.clear();
        let expired = grant("controller-a", 7, NOW + 1);
        let remote = grant("controller-c", 8, EXPIRES);

        for observation in [
            None,
            Some(zero_epoch),
            Some(empty_holder),
            Some(expired),
            Some(remote),
        ] {
            let mut coordinator = leader();
            assert!(matches!(
                coordinator.observe(observation, NOW + 1),
                Action::StopWorker
            ));
            assert!(matches!(coordinator.role(), Role::Draining));
            assert!(!coordinator.may_serve(NOW + 1));
            assert!(matches!(coordinator.tick(NOW + 2), Action::StopWorker));
        }
    }

    #[test]
    fn partition_recovery_cannot_revive_the_fenced_epoch() {
        let mut coordinator = leader();
        assert!(matches!(
            coordinator.observe(None, NOW + 1),
            Action::StopWorker
        ));
        coordinator.worker_stopped(NOW + 2);
        assert!(matches!(coordinator.role(), Role::Isolated));
        assert!(matches!(
            coordinator.observe(Some(grant("controller-a", 7, 3_000)), NOW + 3),
            Action::None
        ));
        assert!(!matches!(
            coordinator.role(),
            Role::Candidate | Role::Leader
        ));
        assert!(
            coordinator
                .activate(&replica(NOW + 3), Some(&fence()), NOW + 3)
                .is_err()
        );
        assert!(!coordinator.may_serve(NOW + 3));
    }
}
