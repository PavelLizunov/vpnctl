#!/usr/bin/env python3
"""Verify the aggregated `just ci` gate on the exact candidate commit.

Modes:
  --record-sha  Verify `git rev-parse HEAD` matches `VPNCTL_CI_SOURCE_SHA` and
                append `sha=<head>` to `GITHUB_OUTPUT`.
  --rust-only   Apply the same checks to just the Rust test groups
                for the required "cargo test" branch check.
  (default)     Parse `NEEDS_JSON` (`toJSON(needs)`), verify the local checkout
                and every required upstream job succeeded on the exact
                `VPNCTL_CI_SOURCE_SHA`, rejecting skipped/cancelled/failed jobs,
                missing or mismatched SHAs, and incomplete Rust test coverage.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping, Sequence

RUST_JOBS = ("test", "test-daemon", "test-admin", "test-other")

REQUIRED_JOBS: tuple[str, ...] = (
    "check",
    "fmt",
    "clippy",
    *RUST_JOBS,
    "deny",
    "controller-ha",
    "controller-ha-recovery",
    "controller-ha-replication",
    "controller-ha-takeover",
    "controller-ha-quorum",
    "corp-portal-ui",
    "gitleaks",
    "e2e",
    "managed-node-artifacts",
)

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def is_valid_sha40(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA40_RE.fullmatch(value))


def git_head_sha(cwd: Path | None = None) -> str:
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"failed to resolve git HEAD: {detail}")
    return proc.stdout.strip()


def record_checked_sha(
    *,
    expected_sha: str,
    head_sha: str,
    github_output: Path,
) -> tuple[bool, str]:
    if not is_valid_sha40(expected_sha):
        return False, f"invalid expected VPNCTL_CI_SOURCE_SHA: {expected_sha!r}"
    if not is_valid_sha40(head_sha):
        return False, f"invalid git HEAD SHA: {head_sha!r}"
    if head_sha != expected_sha:
        return False, (
            f"checked out SHA mismatch: got {head_sha!r}, expected {expected_sha!r}"
        )
    with github_output.open("a", encoding="utf-8") as fh:
        fh.write(f"sha={head_sha}\n")
    return True, f"checked_sha={head_sha}"


def _verify_rust_targets(needs: Mapping) -> int:
    """All hosts must see the same programs and run each one exactly once."""
    inventory = None
    completed: set[str] = set()
    for job in RUST_JOBS:
        data = needs[job]["outputs"].get("rust_targets")
        if not isinstance(data, str) or not data:
            raise ValueError(f"{job}: missing Rust target report")
        seen: set[str] = set()
        ran: set[str] = set()
        for line in data.splitlines():
            match = re.fullmatch(r"(ran|other) ([\w.-]+-[0-9a-f]+)", line)
            if not match or match[2] in seen:
                raise ValueError(f"{job}: invalid or duplicate Rust target")
            seen.add(match[2])
            if match[1] == "ran":
                ran.add(match[2])
        if not ran:
            raise ValueError(f"{job}: no Rust targets executed")
        if inventory is not None and seen != inventory:
            raise ValueError(f"{job}: Rust target inventory mismatch")
        inventory = seen
        if ran & completed:
            raise ValueError(f"{job}: Rust target executed by multiple jobs")
        completed.update(ran)
    if completed != inventory:
        raise ValueError("some Rust targets were never executed")
    return len(completed)


def evaluate_gate(
    *,
    expected_sha: str,
    head_sha: str,
    needs_payload: Any,
    rust_only: bool = False,
) -> tuple[bool, list[str], list[str]]:
    errors: list[str] = []
    report: list[str] = []

    if not is_valid_sha40(expected_sha):
        errors.append(f"invalid expected VPNCTL_CI_SOURCE_SHA: {expected_sha!r}")
    if not is_valid_sha40(head_sha):
        errors.append(f"invalid aggregator git HEAD SHA: {head_sha!r}")
    elif is_valid_sha40(expected_sha) and head_sha != expected_sha:
        errors.append(
            f"aggregator checkout SHA mismatch: got {head_sha!r}, expected {expected_sha!r}"
        )

    if not isinstance(needs_payload, Mapping):
        errors.append("NEEDS_JSON must decode to a JSON object")
        return False, report, errors

    required_jobs = RUST_JOBS if rust_only else REQUIRED_JOBS
    ordered_jobs = list(required_jobs) + sorted(
        k for k in needs_payload if k not in required_jobs
    )

    for job_id in ordered_jobs:
        entry = needs_payload.get(job_id)
        if not isinstance(entry, Mapping):
            msg = f"{job_id}: missing or malformed job entry in needs"
            errors.append(msg)
            report.append(f"[FAIL] {msg}")
            continue

        result = entry.get("result")
        outputs = entry.get("outputs")
        if outputs is None:
            outputs = {}
        checked_sha = outputs.get("checked_sha") if isinstance(outputs, Mapping) else None

        job_issues: list[str] = []
        if result != "success":
            job_issues.append(f"result={result!r} (expected 'success')")
        if not isinstance(outputs, Mapping):
            job_issues.append("outputs is not a JSON object")
        elif not is_valid_sha40(checked_sha):
            job_issues.append(f"checked_sha={checked_sha!r} (missing or invalid SHA)")
        elif is_valid_sha40(expected_sha) and checked_sha != expected_sha:
            job_issues.append(
                f"checked_sha={checked_sha!r} (expected {expected_sha!r})"
            )

        if job_issues:
            detail = "; ".join(job_issues)
            errors.append(f"{job_id}: {detail}")
            report.append(f"[FAIL] {job_id}: {detail}")
        else:
            report.append(f"[OK]   {job_id}: result=success checked_sha={checked_sha}")

    if not errors:
        try:
            count = _verify_rust_targets(needs_payload)
            report.append(f"[OK]   {count} Rust test programs executed exactly once")
        except ValueError as exc:
            errors.append(str(exc))

    return len(errors) == 0, report, errors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rust-only", action="store_true", help="Verify all Rust test groups.")
    mode.add_argument(
        "--record-sha",
        action="store_true",
        help="Verify checkout HEAD against VPNCTL_CI_SOURCE_SHA and write GITHUB_OUTPUT.",
    )
    parser.add_argument(
        "--expected-sha",
        default=os.environ.get("VPNCTL_CI_SOURCE_SHA", ""),
        help="Expected 40-hex candidate commit SHA (defaults to VPNCTL_CI_SOURCE_SHA).",
    )
    parser.add_argument(
        "--head-sha",
        default=None,
        help="Override git rev-parse HEAD (primarily for tests).",
    )
    parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Path to GITHUB_OUTPUT file (used with --record-sha).",
    )
    parser.add_argument(
        "--needs-json",
        default=os.environ.get("NEEDS_JSON", ""),
        help="JSON payload from `${{ toJSON(needs) }}`.",
    )
    args = parser.parse_args(argv)
    label = "cargo test" if args.rust_only else "just ci"

    try:
        head_sha = args.head_sha if args.head_sha is not None else git_head_sha()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        if not args.record_sha:
            print(f"{label} exit_code=1")
        return 1

    if args.record_sha:
        if not args.github_output:
            print("error: GITHUB_OUTPUT is not set", file=sys.stderr)
            return 1
        ok, msg = record_checked_sha(
            expected_sha=args.expected_sha.strip(),
            head_sha=head_sha.strip(),
            github_output=Path(args.github_output),
        )
        stream = sys.stdout if ok else sys.stderr
        print(msg, file=stream)
        return 0 if ok else 1

    try:
        needs_payload = json.loads(args.needs_json)
    except json.JSONDecodeError as exc:
        print(f"error: invalid NEEDS_JSON: {exc}", file=sys.stderr)
        print(f"{label} exit_code=1")
        return 1

    ok, report, errors = evaluate_gate(
        expected_sha=args.expected_sha.strip(),
        head_sha=head_sha.strip(),
        needs_payload=needs_payload,
        rust_only=args.rust_only,
    )
    print(f"candidate_sha={args.expected_sha.strip()}")
    for line in report:
        print(line)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        print(f"{label} exit_code=1")
        return 1

    print(f"{label} exit_code=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
