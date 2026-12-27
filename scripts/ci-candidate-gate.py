#!/usr/bin/env python3
"""Authorize downloads using exact CI run, attempt, and checkout evidence."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time


# GitHub can report overall success with a skipped job. Require the actual
# blocking checks, including the aggregate that verifies every checkout SHA.
REQUIRED_CHECKS = frozenset({
    "cargo check",
    "cargo fmt --check",
    "cargo clippy -D warnings",
    "cargo test",
    "cargo test (inventory)",
    "cargo test (daemon)",
    "cargo test (admin)",
    "cargo test (other)",
    "cargo deny",
    "Controller HA fault tests",
    "Controller HA recovery fault tests",
    "Controller HA replication fault tests",
    "Controller HA takeover fault tests",
    "Controller HA quorum fault tests",
    "Corp portal browser verification",
    "gitleaks",
    "e2e (testcontainers — Docker required)",
    "managed sing-box accounting artifacts",
    "just ci",
    "static musl release",
})


def api_items(path: str, key: str | None) -> list[dict]:
    result = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", path],
        check=True, capture_output=True, text=True, timeout=30,
    )
    pages = json.loads(result.stdout)
    return pages if key is None else [item for page in pages for item in page[key]]


def matching_run(runs: list[dict], repo: str, sha: str, pr: str, ref: str) -> dict:
    def matches(run):
        if (run["path"] != ".github/workflows/ci.yml"
                or run["head_sha"] != sha
                or (run.get("head_repository") or {}).get("full_name") != repo):
            return False
        if run["event"] == "push":
            return not pr and run["head_branch"] == "main"
        if run["event"] != "pull_request":
            return False
        # Manual runs on a feature branch may use its own same-repository PR.
        # Main and tag dispatches need evidence from the accepted main commit.
        if not pr and (ref == "refs/heads/main" or ref != "refs/heads/" + run["head_branch"]):
            return False
        return any(
            link["base"]["ref"] == "main" and (not pr or str(link["number"]) == pr)
            for link in run["pull_requests"]
        )

    latest = max(filter(matches, runs), key=lambda run: run["run_number"], default=None)
    if latest is None:
        raise RuntimeError("No matching CI run for this source. Run CI before retrying.")
    return latest


def _latest_jobs(run: dict, jobs: list[dict], required: frozenset[str]) -> dict[str, dict]:
    # An attempt that re-runs only failed jobs inherits earlier successes.
    # Never let an older green attempt mask a newer failure or cancellation.
    latest = {}
    for job in jobs:
        name = job["name"]
        if name not in required:
            continue
        if (job["run_id"] != run["id"] or job["head_sha"] != run["head_sha"]
                or not 1 <= job["run_attempt"] <= run["run_attempt"]):
            raise RuntimeError("CI job evidence does not match this run and revision")
        if name not in latest or job["run_attempt"] > latest[name]["run_attempt"]:
            latest[name] = job
        elif job["run_attempt"] == latest[name]["run_attempt"]:
            raise RuntimeError(f"Ambiguous CI job evidence for {name}")
    return latest


def verify_jobs(run: dict, jobs: list[dict]) -> None:
    latest = _latest_jobs(run, jobs, REQUIRED_CHECKS)
    for name in sorted(REQUIRED_CHECKS):
        job = latest.get(name)
        if not job or job["status"] != "completed" or job["conclusion"] != "success":
            raise RuntimeError(f"Missing or unsuccessful CI check: {name}")


def _delivery_only_retry(path: str, run: dict, jobs: list[dict]) -> bool:
    # An all-green page from a previous attempt is not proof that this
    # attempt skipped testing. Require the active release job in both views.
    attempt = run["run_attempt"]
    active = [j for j in jobs if j["name"] in REQUIRED_CHECKS and j["run_attempt"] == attempt]
    if len(active) != 1 or active[0]["name"] != "static musl release":
        return False
    retry = api_items(f"{path}/attempts/{attempt}/jobs?per_page=100", "jobs")
    current = [j for j in retry if j["name"] in REQUIRED_CHECKS]
    return (len(current) == 1 and current[0]["id"] == active[0]["id"]
            and current[0]["name"] == "static musl release"
            and current[0]["run_id"] == run["id"] and current[0]["head_sha"] == run["head_sha"]
            and current[0]["run_attempt"] == attempt and current[0]["status"] == "in_progress")


def _require_delivery(repo: str, sha: str, run_id: int, attempt: int) -> None:
    """Wait on this run's aggregate, never on the workflow containing us."""
    if not re.fullmatch("[0-9a-f]{40}", sha) or min(run_id, attempt) < 1:
        raise RuntimeError("Invalid CI identity")
    path = f"repos/{repo}/actions/runs/{run_id}"
    required = REQUIRED_CHECKS - {"static musl release"}

    def check_run():
        run, = api_items(path, None)
        expected = {"id": run_id, "head_sha": sha, "run_attempt": attempt,
                    "path": ".github/workflows/ci.yml", "conclusion": None}
        for field, value in expected.items():
            if run[field] != value:
                raise RuntimeError(f"Wrong CI run for delivery: mismatched {field}")
        if run["event"] not in ("push", "pull_request"):
            raise RuntimeError("Wrong CI run for delivery: unexpected event")
        if run["status"] not in ("queued", "pending", "in_progress"):
            raise RuntimeError(f"Wrong CI run for delivery: status {run['status']!r}")
        return run

    run = check_run()
    short_polls = 24
    while True:
        jobs = api_items(f"{path}/jobs?filter=all&per_page=100", "jobs")
        latest = _latest_jobs(run, jobs, REQUIRED_CHECKS)
        release = latest.pop("static musl release", None)
        # GitHub creates dependent jobs lazily. During a partial rerun an
        # earlier aggregate can still be visible while its inputs are rerun.
        for name, job in latest.items():
            if (job["run_attempt"] == attempt and job["status"] == "completed"
                    and job["conclusion"] != "success"):
                raise RuntimeError(f"Unsuccessful CI check: {name}")
        if (latest.keys() == required
                and all(job["status"] == "completed" and job["conclusion"] == "success"
                        for job in latest.values())
                and (latest["just ci"]["run_attempt"] == attempt
                     or _delivery_only_retry(path, run, jobs))):
            # The overall run may be queued while GitHub schedules a
            # dependent job. Always verify the builder itself is still live.
            if (not release or release["run_attempt"] != attempt or release["status"] != "in_progress"
                    or release["conclusion"] is not None):
                raise RuntimeError("No active release job for this CI attempt")
            check_run()
            print(f"Verified CI gates for run {run_id} attempt {attempt} on {sha}")
            return
        # Poll more often near the end, with a bounded request budget
        # even if GitHub queues a final check for several minutes.
        pending = sum(latest.get(name, {}).get("conclusion") != "success"
                      for name in required - {"just ci", "cargo test"})
        if short_polls and pending <= 3:
            short_polls -= 1
            time.sleep(4 if pending else 1)
        else:
            time.sleep(15)


def require_ci(repo: str, sha: str, pr: str, ref: str) -> None:
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise RuntimeError("Invalid candidate SHA")
    if (pr and not re.fullmatch("[1-9][0-9]*", pr)) or (not pr and ref.startswith("refs/pull/")):
        raise RuntimeError("Invalid candidate PR number")
    actions = f"repos/{repo}/actions"
    runs = f"{actions}/workflows/ci.yml/runs?head_sha={sha}&per_page=100"
    # Packaging runs concurrently with CI. The workflow step bounds this wait.
    while True:
        run = matching_run(api_items(runs, "workflow_runs"), repo, sha, pr, ref)
        if run["status"] == "completed":
            break
        print(f"Waiting for CI run {run['id']} on {sha}", flush=True)
        time.sleep(30)
    if run["conclusion"] != "success":
        raise RuntimeError(f"CI run {run['id']} did not succeed")
    jobs = f"{actions}/runs/{run['id']}/jobs?filter=all&per_page=100"
    verify_jobs(run, api_items(jobs, "jobs"))
    # A re-run can start while we read the job pages.
    current = matching_run(api_items(runs, "workflow_runs"), repo, sha, pr, ref)
    if any(current[field] != run[field] for field in ("id", "run_attempt", "status", "conclusion")):
        raise RuntimeError("CI changed while checking the candidate. Retry after CI completes.")
    print(f"Verified CI run {run['id']} attempt {run['run_attempt']} on {sha}")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--delivery"]:
            _require_delivery(os.environ["GITHUB_REPOSITORY"], os.environ["VPNCTL_CI_SOURCE_SHA"],
                              int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"]))
        elif len(sys.argv) == 1:
            require_ci(os.environ["GITHUB_REPOSITORY"], os.environ["VPNCTL_BUILD_SHA"],
                       os.environ.get("PR_NUMBER", ""), os.environ["GITHUB_REF"])
        else:
            raise RuntimeError("Unknown CI gate mode")
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Artifact publication blocked: {exc}") from None
