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
    if index not in (0, 1) or len(tests) < 2:
        raise ValueError("expected two nonempty HA shards")
    return unittest.TestSuite(tests[index::2])


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = loader.discover(str(Path(__file__).resolve().parent / "ha"), "test_isolated_cluster.py")
    if loader.errors:
        raise SystemExit("\n".join(loader.errors))
    result = unittest.TextTestRunner(verbosity=2).run(_shard(suite, int(sys.argv[1])))
    sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
