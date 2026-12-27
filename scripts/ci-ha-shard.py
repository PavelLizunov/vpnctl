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


def _shard(suite, index):
    # Discover before splitting so new tests run without a second allowlist.
    tests = sorted(_cases(suite), key=lambda case: case.id())
    count = 3
    if not 0 <= index < count or len(tests) < count:
        raise ValueError("expected three nonempty HA shards")
    # Contiguous groups keep the slow manager, quorum and stalled replication
    # scenarios on different machines. Round both boundaries down to partition
    # every suite, even when the number of tests is not divisible by three.
    start = len(tests) * index // count
    end = len(tests) * (index + 1) // count
    return unittest.TestSuite(tests[start:end])


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = loader.discover(str(Path(__file__).resolve().parent / "ha"), "test_isolated_cluster.py")
    if loader.errors:
        raise SystemExit("\n".join(loader.errors))
    result = unittest.TextTestRunner(verbosity=2).run(_shard(suite, int(sys.argv[1])))
    sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
