#!/usr/bin/env python3
"""Run `cargo-mutants` on `vpnctl-protocols` using a real unified diff file.

`cargo mutants --in-diff` expects a path to a diff file, not a git ref name.
This wrapper resolves the merge-base (or push base), writes a temporary unified
diff file, validates it via `cargo mutants --in-diff <file> --list`, skips
cleanly when zero protocol mutants fall in the diff, and otherwise runs
`cargo mutants` without swallowing failures.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
ZERO_SHA = "0" * 40
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
PROTOCOLS_CRATE = "vpnctl-protocols"
PROTOCOLS_SRC_DIR = "crates/protocols/src"


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    text: bool = True,
) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=text,
        check=False,
    )


def _git_stdout(args: Sequence[str], *, cwd: Path) -> str:
    proc = _run_git(args, cwd=cwd, text=True)
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout.strip()


def _validate_ref_arg(ref: str, *, label: str) -> str:
    ref = ref.strip()
    if not ref:
        raise RuntimeError(f"{label} must not be empty")
    if ref.startswith("-") or any(ch in ref for ch in ("\x00", "\n", "\r")):
        raise RuntimeError(f"invalid {label}: {ref!r}")
    return ref


def resolve_base_commit(
    *,
    cwd: Path,
    ci_mode: bool,
    explicit_base: str | None,
    env: Mapping[str, str],
) -> tuple[str, str]:
    """Return `(base_sha, description)` for diff generation."""
    if explicit_base is not None:
        base_ref = _validate_ref_arg(explicit_base, label="--base")
        resolved = _git_stdout(["rev-parse", "--verify", f"{base_ref}^{{commit}}"], cwd=cwd)
        base_sha = _git_stdout(["merge-base", resolved, "HEAD"], cwd=cwd)
        return base_sha, f"merge-base({base_ref}, HEAD)"

    if ci_mode:
        event_name = env.get("GITHUB_EVENT_NAME", "").strip()
        base_ref = env.get("GITHUB_BASE_REF", "").strip()
        if event_name == "pull_request" or base_ref:
            base_ref = _validate_ref_arg(base_ref, label="GITHUB_BASE_REF")
            check_ref = _run_git(["check-ref-format", "--branch", base_ref], cwd=cwd)
            if check_ref.returncode != 0:
                raise RuntimeError(f"invalid GITHUB_BASE_REF branch name: {base_ref!r}")
            remote_ref = f"refs/remotes/origin/{base_ref}"
            fetch_proc = _run_git(
                ["fetch", "--no-tags", "origin", f"+refs/heads/{base_ref}:{remote_ref}"],
                cwd=cwd,
            )
            if fetch_proc.returncode != 0:
                verify_proc = _run_git(["rev-parse", "--verify", "--quiet", remote_ref], cwd=cwd)
                if verify_proc.returncode != 0:
                    detail = fetch_proc.stderr.strip() or f"exit {fetch_proc.returncode}"
                    raise RuntimeError(f"failed to fetch origin/{base_ref}: {detail}")
                print(
                    f"warning: git fetch origin/{base_ref} failed; using pre-fetched {remote_ref}",
                    file=sys.stderr,
                )
            base_sha = _git_stdout(["merge-base", remote_ref, "HEAD"], cwd=cwd)
            return base_sha, f"merge-base(origin/{base_ref}, HEAD)"

        push_before = env.get("PUSH_BEFORE", "").strip()
        if SHA40_RE.fullmatch(push_before) and push_before != ZERO_SHA:
            exists = _run_git(["cat-file", "-e", f"{push_before}^{{commit}}"], cwd=cwd)
            if exists.returncode == 0:
                return push_before, "github.event.before"

        head_sha = _git_stdout(["rev-parse", "HEAD"], cwd=cwd)
        origin_main = _run_git(
            ["rev-parse", "--verify", "--quiet", "refs/remotes/origin/main^{commit}"],
            cwd=cwd,
        )
        if origin_main.returncode == 0:
            mb_proc = _run_git(
                ["merge-base", origin_main.stdout.strip(), "HEAD"],
                cwd=cwd,
            )
            if mb_proc.returncode == 0:
                mb_sha = mb_proc.stdout.strip()
                if SHA40_RE.fullmatch(mb_sha) and mb_sha != head_sha:
                    return mb_sha, "merge-base(origin/main, HEAD)"

        parent = _run_git(["rev-parse", "--verify", "--quiet", "HEAD~1"], cwd=cwd)
        if parent.returncode == 0 and SHA40_RE.fullmatch(parent.stdout.strip()):
            print(
                f"warning: PUSH_BEFORE ({push_before or 'unset'}) unavailable; falling back to HEAD~1",
                file=sys.stderr,
            )
            return parent.stdout.strip(), "HEAD~1"

        return EMPTY_TREE_SHA, "empty-tree"

    default_ref = "origin/main"
    resolved = _git_stdout(["rev-parse", "--verify", f"{default_ref}^{{commit}}"], cwd=cwd)
    base_sha = _git_stdout(["merge-base", resolved, "HEAD"], cwd=cwd)
    return base_sha, f"merge-base({default_ref}, HEAD)"


def generate_diff_bytes(
    *,
    cwd: Path,
    base_sha: str,
    working_tree: bool,
) -> tuple[bytes, list[str]]:
    diff_args = ["diff", "--no-ext-diff", "--no-color", base_sha]
    names_args = ["diff", "--name-only", "--no-ext-diff", base_sha]
    if not working_tree:
        diff_args.append("HEAD")
        names_args.append("HEAD")
    names_args.extend(["--", PROTOCOLS_SRC_DIR])

    diff_proc = _run_git(diff_args, cwd=cwd, text=False)
    if diff_proc.returncode != 0:
        detail = diff_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff failed: {detail or diff_proc.returncode}")

    names_proc = _run_git(names_args, cwd=cwd, text=True)
    if names_proc.returncode != 0:
        detail = names_proc.stderr.strip()
        raise RuntimeError(f"git diff --name-only failed: {detail or names_proc.returncode}")

    changed_proto_files = [
        line.strip() for line in names_proc.stdout.splitlines() if line.strip()
    ]
    return diff_proc.stdout, changed_proto_files


def _summarize_outcome_records(records: Sequence[Any]) -> str | None:
    counts = {"caught": 0, "missed": 0, "timeout": 0, "unviable": 0}
    total = 0
    summary_map = {
        "CaughtMutant": "caught",
        "MissedMutant": "missed",
        "Timeout": "timeout",
        "Unviable": "unviable",
    }
    for item in records:
        if not isinstance(item, Mapping):
            continue
        if item.get("scenario") == "Baseline":
            continue
        summary_val = item.get("summary")
        if summary_val in summary_map:
            counts[summary_map[summary_val]] += 1
            total += 1
        elif isinstance(item.get("scenario"), Mapping) and "Mutant" in item["scenario"]:
            total += 1
    if total == 0:
        return None
    return (
        f"mutants: summary total_mutants={total} caught={counts['caught']} "
        f"missed={counts['missed']} timeout={counts['timeout']} unviable={counts['unviable']}"
    )


def summarize_outcomes(output_dir: Path) -> str | None:
    candidates = [
        output_dir / "mutants.out" / "outcomes.json",
        output_dir / "outcomes.json",
    ]
    outcomes_path = next((p for p in candidates if p.is_file()), None)
    if outcomes_path is None:
        return None
    try:
        data = json.loads(outcomes_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return f"mutants: failed to parse {outcomes_path}: {exc}"

    if isinstance(data, list):
        return _summarize_outcome_records(data)
    if not isinstance(data, Mapping):
        return None

    parts: list[str] = []
    for key in ("total_mutants", "caught", "missed", "timeout", "unviable"):
        if key in data:
            parts.append(f"{key}={data[key]}")
    if parts:
        return "mutants: summary " + " ".join(parts)
    if isinstance(data.get("outcomes"), list):
        return _summarize_outcome_records(data["outcomes"])
    return None


def run_mutants_workflow(
    *,
    cwd: Path,
    ci_mode: bool,
    explicit_base: str | None,
    working_tree: bool,
    timeout_multiplier: str | None,
    no_shuffle: bool,
    output_dir: Path | None,
    cargo_bin: str,
    env: Mapping[str, str],
) -> int:
    if ci_mode:
        expected_sha = env.get("VPNCTL_CI_SOURCE_SHA", "").strip()
        if not SHA40_RE.fullmatch(expected_sha):
            print(
                f"error: missing or invalid expected VPNCTL_CI_SOURCE_SHA: {expected_sha!r}",
                file=sys.stderr,
            )
            return 1
        head_sha = _git_stdout(["rev-parse", "HEAD"], cwd=cwd)
        if head_sha != expected_sha:
            print(
                f"error: checked out SHA mismatch: got {head_sha!r}, expected {expected_sha!r}",
                file=sys.stderr,
            )
            return 1

    base_sha, base_desc = resolve_base_commit(
        cwd=cwd,
        ci_mode=ci_mode,
        explicit_base=explicit_base,
        env=env,
    )
    diff_bytes, changed_proto_files = generate_diff_bytes(
        cwd=cwd,
        base_sha=base_sha,
        working_tree=working_tree,
    )
    diff_size = len(diff_bytes)
    print(
        f"mutants: base={base_sha} ({base_desc}) diff_bytes={diff_size} "
        f"protocol_src_files={len(changed_proto_files)}"
    )

    if diff_size == 0:
        print(
            f"mutants: empty diff (0 bytes, base={base_sha}); skipping mutation run"
        )
        return 0

    temp_root = env.get("RUNNER_TEMP") or None
    with tempfile.TemporaryDirectory(prefix="vpnctl-mutants-", dir=temp_root) as tmp:
        tmp_path = Path(tmp)
        diff_file = tmp_path / "protocols.diff"
        diff_file.write_bytes(diff_bytes)

        list_cmd = [
            cargo_bin,
            "mutants",
            "-p",
            PROTOCOLS_CRATE,
            "--in-diff",
            str(diff_file),
            "--list",
        ]
        sub_env = dict(env)
        list_proc = subprocess.run(
            list_cmd,
            cwd=cwd,
            env=sub_env,
            stdout=subprocess.PIPE,
            stderr=None,
            text=True,
            check=False,
        )
        if list_proc.returncode != 0:
            print(
                f"error: `{' '.join(list_cmd)}` failed with exit code {list_proc.returncode}",
                file=sys.stderr,
            )
            return list_proc.returncode

        candidates = [line for line in list_proc.stdout.splitlines() if line.strip()]
        if not candidates:
            print(
                f"mutants: 0 candidate mutants in {PROTOCOLS_CRATE} "
                f"(diff={diff_size} bytes, base={base_sha}); skipping mutation run"
            )
            return 0

        effective_output = output_dir if output_dir is not None else (tmp_path / "out")
        effective_output.mkdir(parents=True, exist_ok=True)
        print(
            f"mutants: running {len(candidates)} candidate mutant(s) in {PROTOCOLS_CRATE} "
            f"(diff={diff_size} bytes, base={base_sha})"
        )
        run_cmd = [
            cargo_bin,
            "mutants",
            "-p",
            PROTOCOLS_CRATE,
            "--in-diff",
            str(diff_file),
            "--output",
            str(effective_output),
        ]
        if timeout_multiplier is not None:
            try:
                parsed_multiplier = float(timeout_multiplier)
            except ValueError as exc:
                raise RuntimeError(
                    f"invalid --timeout-multiplier {timeout_multiplier!r}: must be a positive number"
                ) from exc
            if parsed_multiplier <= 0:
                raise RuntimeError(
                    f"invalid --timeout-multiplier {timeout_multiplier!r}: must be > 0"
                )
            run_cmd.extend(["--timeout-multiplier", str(timeout_multiplier)])
        if no_shuffle:
            run_cmd.append("--no-shuffle")

        run_proc = subprocess.run(run_cmd, cwd=cwd, env=sub_env, check=False)
        summary = summarize_outcomes(effective_output)
        if summary:
            print(summary)
        print(f"mutants: exit_code={run_proc.returncode}")
        return run_proc.returncode


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ci",
        action="store_true",
        help="Resolve base commit from GitHub Actions environment (PR merge-base or push before).",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Explicit git base ref (for local runs, e.g. origin/main).",
    )
    parser.add_argument(
        "--working-tree",
        action="store_true",
        help="Diff base against working tree instead of HEAD (for local uncommitted edits).",
    )
    parser.add_argument(
        "--timeout-multiplier",
        default=None,
        help="Forward `--timeout-multiplier` to `cargo mutants`.",
    )
    parser.add_argument(
        "--no-shuffle",
        action="store_true",
        help="Forward `--no-shuffle` to `cargo mutants`.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Directory where `cargo mutants` writes `mutants.out/` (defaults to temp dir).",
    )
    parser.add_argument(
        "--cargo-bin",
        default="cargo",
        help="Cargo executable name or path (primarily for tests).",
    )
    args = parser.parse_args(argv)

    try:
        return run_mutants_workflow(
            cwd=Path.cwd(),
            ci_mode=args.ci,
            explicit_base=args.base,
            working_tree=args.working_tree,
            timeout_multiplier=args.timeout_multiplier,
            no_shuffle=args.no_shuffle,
            output_dir=Path(args.output) if args.output else None,
            cargo_bin=args.cargo_bin,
            env=os.environ,
        )
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
