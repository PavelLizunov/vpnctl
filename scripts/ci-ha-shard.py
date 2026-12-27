#!/usr/bin/env python3
"""Distribute the real cluster tests across separate systemd hosts."""

from pathlib import Path
import sys
import unittest


def _cases(suite):
    for case in suite:
        if isinstance(case, unittest.TestSuite):
            yield from _cases(case)
        else:
            yield case


# Scheduling hints from measured cluster runs. Discovery remains authoritative.
# Keep the long stalled-replication case on its own host.
_STALLED = "test_stalled_replication_does_not_block_renewal_or_quorum_loss_stop"
_GROUPS = (
    (
        "test_crash_sigstop_handover_and_byte_compatible_forwarding",
        "test_observer_quorum_controls_public_ingress_failover",
        "test_stale_and_mismatched_generation_block_automatic_promotion",
    ),
    (
        "test_failed_candidate_preserves_unreachable_predecessor_evidence",
        "test_killed_unreachable_manager_promotes_after_independent_arm",
    ),
    (_STALLED,),
    (
        "test_observer_takeover_when_gateway_dies_behind_https_ingress",
        "test_uncertain_remote_operation_survives_witness_restart_and_blocks_promotion",
    ),
    (
        "test_quorum_loss_and_suspended_old_supervisor_fail_closed",
        "test_slow_pinned_follower_download_survives_multiple_publications",
    ),
)


def _shard(suite, index):
    hints = {name: i for i, group in enumerate(_GROUPS) for name in group}
    groups = [[] for _ in _GROUPS]
    pending = []
    tests = sorted(_cases(suite), key=lambda case: case.id())
    if len({case.id() for case in tests}) != len(tests):
        raise ValueError("duplicate HA case")
    for case in tests:
        hint = hints.get(case.id().rsplit(".", 1)[-1])
        (pending if hint is None else groups[hint]).append(case)
    # A new or renamed case must run even before its timing is known.
    reserved = groups[hints[_STALLED]]
    available = [group for group in groups if group is not reserved or not reserved]
    for case in pending:
        min(available, key=len).append(case)
    if not 0 <= index < len(groups) or not all(groups):
        raise ValueError("expected five nonempty HA shards")
    return unittest.TestSuite(groups[index])


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = loader.discover(str(Path(__file__).resolve().parent / "ha"), "test_isolated_cluster.py")
    if loader.errors:
        raise SystemExit("\n".join(loader.errors))
    result = unittest.TextTestRunner(verbosity=2).run(_shard(suite, int(sys.argv[1])))
    sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
