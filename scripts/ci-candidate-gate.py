#!/usr/bin/env python3
"""Release a candidate only after the matching ci.yml run has passed."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time


# GitHub can report overall success with a skipped job. Require the actual
# blocking checks, including the aggregate that verifies every checkout SHA.
REQUIRED_CHECKS = frozenset({
    "cargo check",
    "cargo fmt --check",
    "cargo clippy -D warnings",
    "cargo test",
    "cargo deny",
    "Controller HA fault tests",
    "Corp portal browser verification",
    "gitleaks",
    "e2e (testcontainers — Docker required)",
    "managed sing-box accounting artifacts",
    "just ci",
    "static musl release",
})


def api_items(path: str, key: str) -> list[dict]:
    result = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", path],
        check=True, capture_output=True, text=True, timeout=30,
    )
    return [item for page in json.loads(result.stdout) for item in page[key]]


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


def verify_jobs(run: dict, jobs: list[dict]) -> None:
    # An attempt that re-runs only failed jobs inherits earlier successes.
    # Never let an older green attempt mask a newer failure or cancellation.
    latest = {}
    for job in jobs:
        name = job["name"]
        if name not in REQUIRED_CHECKS:
            continue
        if (job["run_id"] != run["id"] or job["head_sha"] != run["head_sha"]
                or not 1 <= job["run_attempt"] <= run["run_attempt"]):
            raise RuntimeError("CI job evidence does not match this run and revision")
        if name not in latest or job["run_attempt"] > latest[name]["run_attempt"]:
            latest[name] = job
        elif job["run_attempt"] == latest[name]["run_attempt"]:
            raise RuntimeError(f"Ambiguous CI job evidence for {name}")
    for name in sorted(REQUIRED_CHECKS):
        job = latest.get(name)
        if not job or job["status"] != "completed" or job["conclusion"] != "success":
            raise RuntimeError(f"Missing or unsuccessful CI check: {name}")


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
        require_ci(os.environ["GITHUB_REPOSITORY"], os.environ["VPNCTL_BUILD_SHA"],
                   os.environ.get("PR_NUMBER", ""), os.environ["GITHUB_REF"])
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"Candidate publication blocked: {exc}") from None
