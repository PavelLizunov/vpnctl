#!/usr/bin/env python3
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from itertools import product
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
GATE_SCRIPT = ROOT / "scripts" / "ci-just-ci-gate.py"
MUTANTS_SCRIPT = ROOT / "scripts" / "mutants-protocols.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load_module("ci_just_ci_gate", GATE_SCRIPT)
candidate = _load_module("ci_candidate_gate", ROOT / "scripts" / "ci-candidate-gate.py")
mutants = _load_module("mutants_protocols", MUTANTS_SCRIPT)

SHA_A = "a" * 40
SHA_B = "b" * 40


def _all_green_needs(sha: str = SHA_A) -> dict[str, dict[str, object]]:
    needs = {
        job_id: {"result": "success", "outputs": {"checked_sha": sha}}
        for job_id in gate.REQUIRED_JOBS
    }
    targets = {"cli-aa": "test", "vpnctld-bb": "test-daemon", "admin-ee": "test-admin",
               "future-cc": "test-other", "vpnctld-dd": "test-other"}
    for job in gate.RUST_JOBS:
        needs[job]["outputs"]["rust_targets"] = "\n".join(
            f"{'ran' if job == owner else 'other'} {name}" for name, owner in targets.items()
        )
    return needs


def _git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_stub_cargo(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _extract_job_block(workflow_text: str, job_id: str) -> str:
    pattern = re.compile(
        rf"^  {re.escape(job_id)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(workflow_text)
    if not match:
        raise AssertionError(f"job {job_id!r} not found in ci.yml")
    return match.group(0)


class JustCiGateTest(unittest.TestCase):
    def test_accepts_all_required_jobs_succeeding_on_exact_sha(self):
        out = StringIO()
        err = StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = gate.main([
                "--expected-sha", SHA_A,
                "--head-sha", SHA_A,
                "--needs-json", json.dumps(_all_green_needs(SHA_A)),
            ])
        self.assertEqual(code, 0)
        self.assertEqual(err.getvalue(), "")
        self.assertIn("just ci exit_code=0", out.getvalue())
        for job_id in gate.REQUIRED_JOBS:
            self.assertIn(f"[OK]   {job_id}:", out.getvalue())

    def test_required_cargo_test_check_rejects_a_missing_or_failed_group(self):
        needs = {k: v for k, v in _all_green_needs().items() if k in gate.RUST_JOBS}
        cases = (None, "missing", "failure", "skipped", "foreign", "incomplete")
        for group, bad in product(gate.RUST_JOBS, cases):
            with self.subTest(group=group, bad=bad), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                payload = json.loads(json.dumps(needs))
                if bad == "missing":
                    del payload[group]
                elif bad == "foreign":
                    payload[group]["outputs"]["checked_sha"] = SHA_B
                elif bad == "incomplete":
                    del payload[group]["outputs"]["rust_targets"]
                elif bad:
                    payload[group]["result"] = bad
                code = gate.main([
                    "--rust-only", "--expected-sha", SHA_A, "--head-sha", SHA_A,
                    "--needs-json", json.dumps(payload),
                ])
                self.assertEqual(code, 0 if bad is None else 1)

    def test_incomplete_or_duplicate_rust_execution_blocks_delivery(self):
        original = _all_green_needs()["test-other"]["outputs"]["rust_targets"]
        for report, reason in (
            (None, "missing Rust target"),
            (original.replace("ran ", "other "), "no Rust targets"),
            (original.replace("ran future", "other future"), "never executed"),
            (original.replace("other cli", "ran cli"), "multiple jobs"),
            (original.replace("cli-aa", "cli-ab"), "inventory mismatch"),
            (original + "\nran future-cc", "duplicate Rust target"),
        ):
            with self.subTest(reason=reason):
                needs = _all_green_needs()
                needs["test-other"]["outputs"]["rust_targets"] = report
                ok, _, errors = gate.evaluate_gate(
                    expected_sha=SHA_A, head_sha=SHA_A, needs_payload=needs,
                )
                self.assertFalse(ok)
                self.assertIn(reason, errors[0])

    def test_cargo_runner_preserves_arguments_and_rejects_a_failed_program(self):
        runner = ROOT / "scripts/ci-rust-shard.sh"
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "targets"
            program = _make_stub_cargo(Path(tmp) / "future-cc", """
import os, sys
assert "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER" not in os.environ
assert sys.argv[1] == "one argument"
sys.exit(int(sys.argv[2]))
""")
            env = dict(os.environ, CARGO_PKG_NAME="new-package", VPNCTL_RUST_LOG=str(log),
                       CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=str(runner))
            for job in gate.RUST_JOBS:
                subprocess.run([runner, program, "one argument", "0"], check=True,
                               env=dict(env, GITHUB_JOB=job), capture_output=True)
            result = subprocess.run([runner, program, "one argument", "17"],
                                    env=dict(env, GITHUB_JOB="test-other"), capture_output=True)
            self.assertEqual(result.returncode, 17)
            self.assertEqual(log.read_text().splitlines(),
                             ["ran future-cc" if job == "test-other" else "other future-cc"
                              for job in gate.RUST_JOBS])

    def test_only_the_owner_links_and_other_cargo_commands_keep_linking(self):
        wrapper = ROOT / "scripts/ci-test-rustc.sh"
        runner = ROOT / "scripts/ci-rust-shard.sh"
        with tempfile.TemporaryDirectory() as tmp:
            rustc = _make_stub_cargo(Path(tmp) / "rustc", "import json, sys; print(json.dumps(sys.argv[1:]))")
            args = ["--test", "--emit=dep-info,link", "test path.rs"]
            for pkg, crate, owner in (("vpnctl-inventory", "storage", "test"),
                                      ("vpnctl-inventory", "monitoring", "test-admin"),
                                      ("vpnctld", "admin_smoke", "test-admin"),
                                      ("vpnctld", "vpnctld", "test-daemon"),
                                      ("vpnctld", "spec_vpnrouter_source_diagnosis", "test"),
                                      ("vpnctld", "future", "test-other")):
                for job in (*gate.RUST_JOBS, "e2e"):
                    env = dict(os.environ, GITHUB_JOB=job, CARGO_PKG_NAME=pkg, CARGO_CRATE_NAME=crate,
                               VPNCTL_RUST_LOG=str(Path(tmp) / "log"),
                               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=str(runner) if job != "e2e" else "")
                    flags = json.loads(subprocess.check_output([wrapper, rustc, *args], env=env))
                    if job in (owner, "e2e"):
                        self.assertEqual(flags, [*args, "-C", "link-arg=-fuse-ld=mold"])
                    else:
                        self.assertEqual(flags, ["--test", "--emit=dep-info,metadata", "test path.rs"])

    def test_cargo_plan_requires_success_and_ignores_test_output_as_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "plan"
            binary = _make_stub_cargo(Path(tmp) / "linked-aa", "")
            artifacts = [dict(reason="compiler-artifact", profile={"test": True}, executable=str(path))
                         for path in (binary, Path(tmp) / "remote-bb")]
            output = json.dumps(artifacts[0]) + "\n"
            for success in (None, False, True):
                lines = [*artifacts]
                if success is not None:
                    lines.append(dict(reason="build-finished", success=success))
                stream = "".join(json.dumps(item) + "\n" for item in lines)
                proc = subprocess.run([sys.executable, ROOT / "scripts/ci-rust-inventory.py", manifest],
                                      input=stream + output, capture_output=True, text=True)
                self.assertEqual(proc.returncode == 0, success is True)
                self.assertEqual(manifest.exists(), success is True)
            self.assertEqual(manifest.read_text(), "linked-aa\nremote-bb\n")
            self.assertTrue(proc.stdout.endswith(output))

    def test_rejects_skipped_cancelled_failed_and_empty_results(self):
        for bad_result in ("skipped", "cancelled", "failure", "", None):
            with self.subTest(bad_result=bad_result):
                payload = _all_green_needs(SHA_A)
                payload["controller-ha"]["result"] = bad_result
                out = StringIO()
                err = StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    code = gate.main([
                        "--expected-sha", SHA_A,
                        "--head-sha", SHA_A,
                        "--needs-json", json.dumps(payload),
                    ])
                self.assertEqual(code, 1)
                self.assertIn("just ci exit_code=1", out.getvalue())
                self.assertIn("controller-ha", err.getvalue())

    def test_rejects_missing_required_job(self):
        payload = _all_green_needs(SHA_A)
        del payload["deny"]
        ok, _, errors = gate.evaluate_gate(
            expected_sha=SHA_A,
            head_sha=SHA_A,
            needs_payload=payload,
        )
        self.assertFalse(ok)
        self.assertTrue(any("deny" in e for e in errors))

    def test_rejects_mismatched_missing_or_malformed_job_sha(self):
        for bad_sha in (SHA_B, "", None, "not-a-sha"):
            with self.subTest(bad_sha=bad_sha):
                payload = _all_green_needs(SHA_A)
                payload["test"]["outputs"] = {"checked_sha": bad_sha}
                ok, _, errors = gate.evaluate_gate(
                    expected_sha=SHA_A,
                    head_sha=SHA_A,
                    needs_payload=payload,
                )
                self.assertFalse(ok)
                self.assertTrue(any("test:" in e for e in errors))

    def test_rejects_aggregator_head_sha_mismatch_and_invalid_json(self):
        ok, _, errors = gate.evaluate_gate(
            expected_sha=SHA_A,
            head_sha=SHA_B,
            needs_payload=_all_green_needs(SHA_A),
        )
        self.assertFalse(ok)
        self.assertTrue(any("aggregator checkout SHA mismatch" in e for e in errors))

        out = StringIO()
        err = StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = gate.main([
                "--expected-sha", SHA_A,
                "--head-sha", SHA_A,
                "--needs-json", "{broken",
            ])
        self.assertEqual(code, 1)
        self.assertIn("just ci exit_code=1", out.getvalue())

    def test_rejects_extra_unsuccessful_job_in_needs(self):
        payload = _all_green_needs(SHA_A)
        payload["extra-gate"] = {"result": "skipped", "outputs": {}}
        ok, _, errors = gate.evaluate_gate(
            expected_sha=SHA_A,
            head_sha=SHA_A,
            needs_payload=payload,
        )
        self.assertFalse(ok)
        self.assertTrue(any("extra-gate" in e for e in errors))

    def test_record_sha_writes_output_only_on_exact_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            gh_out = Path(tmp) / "github_output"
            out = StringIO()
            err = StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = gate.main([
                    "--record-sha",
                    "--expected-sha", SHA_A,
                    "--head-sha", SHA_A,
                    "--github-output", str(gh_out),
                ])
            self.assertEqual(code, 0)
            self.assertEqual(gh_out.read_text(encoding="utf-8"), f"sha={SHA_A}\n")

            gh_out_fail = Path(tmp) / "github_output_fail"
            out = StringIO()
            err = StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = gate.main([
                    "--record-sha",
                    "--expected-sha", SHA_A,
                    "--head-sha", SHA_B,
                    "--github-output", str(gh_out_fail),
                ])
            self.assertEqual(code, 1)
            self.assertFalse(gh_out_fail.exists())
            self.assertIn("mismatch", err.getvalue())


class MutantsProtocolsTest(unittest.TestCase):
    def _init_repo_with_origin(self, root: Path) -> tuple[Path, Path, str, str]:
        bare = root / "origin.git"
        work = root / "work"
        bare.mkdir()
        work.mkdir()
        _git(bare, "init", "--bare")
        _git(work, "init", "-b", "main")
        (work / "crates" / "protocols" / "src").mkdir(parents=True)
        (work / "crates" / "protocols" / "src" / "lib.rs").write_text(
            "pub fn answer() -> u32 { 42 }\n",
            encoding="utf-8",
        )
        (work / "README.md").write_text("initial\n", encoding="utf-8")
        _git(work, "add", ".")
        _git(work, "commit", "-m", "base")
        _git(work, "remote", "add", "origin", str(bare))
        _git(work, "push", "-u", "origin", "main")
        base_sha = _git(work, "rev-parse", "HEAD")

        _git(work, "checkout", "-b", "feat/test")
        (work / "crates" / "protocols" / "src" / "lib.rs").write_text(
            "pub fn answer() -> u32 { 43 }\n",
            encoding="utf-8",
        )
        _git(work, "add", ".")
        _git(work, "commit", "-m", "touch protocol")
        head_sha = _git(work, "rev-parse", "HEAD")
        return work, bare, base_sha, head_sha

    def test_pr_mode_generates_diff_file_and_runs_mutants_with_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, _, base_sha, head_sha = self._init_repo_with_origin(root)
            record = root / "cargo_calls.json"
            stub = _make_stub_cargo(
                root / "fake-cargo",
                f"""
import json, pathlib, sys
args = sys.argv[1:]
diff_idx = args.index("--in-diff") + 1
diff_path = pathlib.Path(args[diff_idx])
assert diff_path.is_file(), f"missing diff file: {{diff_path}}"
diff_text = diff_path.read_text(encoding="utf-8")
log_path = pathlib.Path({str(record)!r})
calls = json.loads(log_path.read_text()) if log_path.exists() else []
calls.append({{"args": args, "diff_len": len(diff_text), "has_hunk": "+pub fn answer() -> u32 {{ 43 }}" in diff_text}})
log_path.write_text(json.dumps(calls))
if "--list" in args:
    print("crates/protocols/src/lib.rs:1:26: replace 43 with 0")
    sys.exit(0)
out_idx = args.index("--output") + 1
out_dir = pathlib.Path(args[out_idx]) / "mutants.out"
out_dir.mkdir(parents=True, exist_ok=True)
(out_dir / "outcomes.json").write_text(json.dumps({{
    "total_mutants": 1, "caught": 1, "missed": 0, "timeout": 0, "unviable": 0
}}))
sys.exit(0)
""",
            )
            # Delete remote ref to prove the script fetches origin/main itself.
            _git(work, "update-ref", "-d", "refs/remotes/origin/main")
            out = StringIO()
            err = StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = mutants.run_mutants_workflow(
                    cwd=work,
                    ci_mode=True,
                    explicit_base=None,
                    working_tree=False,
                    timeout_multiplier="3",
                    no_shuffle=True,
                    output_dir=None,
                    cargo_bin=str(stub),
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_BASE_REF": "main",
                        "VPNCTL_CI_SOURCE_SHA": head_sha,
                    },
                )
            self.assertEqual(code, 0, err.getvalue())
            calls = json.loads(record.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 2)
            self.assertTrue(calls[0]["has_hunk"])
            self.assertIn("--list", calls[0]["args"])
            self.assertIn("--timeout-multiplier", calls[1]["args"])
            self.assertIn("3", calls[1]["args"])
            self.assertIn("--no-shuffle", calls[1]["args"])
            self.assertIn(f"base={base_sha}", out.getvalue())
            self.assertIn("caught=1 missed=0", out.getvalue())
            # Temp diff file must be cleaned up after the run.
            diff_arg = calls[0]["args"][calls[0]["args"].index("--in-diff") + 1]
            self.assertFalse(Path(diff_arg).exists())

    def test_propagates_missed_mutant_exit_code_without_swallowing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, _, _, head_sha = self._init_repo_with_origin(root)
            stub = _make_stub_cargo(
                root / "fake-cargo",
                """
import sys
if "--list" in sys.argv:
    print("crates/protocols/src/lib.rs:1:26: replace 43 with 0")
    sys.exit(0)
sys.exit(2)
""",
            )
            out = StringIO()
            with redirect_stdout(out):
                code = mutants.run_mutants_workflow(
                    cwd=work,
                    ci_mode=True,
                    explicit_base=None,
                    working_tree=False,
                    timeout_multiplier="3",
                    no_shuffle=True,
                    output_dir=None,
                    cargo_bin=str(stub),
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "GITHUB_EVENT_NAME": "pull_request",
                        "GITHUB_BASE_REF": "main",
                        "VPNCTL_CI_SOURCE_SHA": head_sha,
                    },
                )
            self.assertEqual(code, 2)
            self.assertIn("mutants: exit_code=2", out.getvalue())

    def test_skips_cleanly_when_zero_mutants_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, _, _, _ = self._init_repo_with_origin(root)
            calls_log = root / "calls.txt"
            stub = _make_stub_cargo(
                root / "fake-cargo",
                f"""
import pathlib, sys
with open({str(calls_log)!r}, "a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
sys.exit(0)
""",
            )
            out = StringIO()
            with redirect_stdout(out):
                code = mutants.run_mutants_workflow(
                    cwd=work,
                    ci_mode=False,
                    explicit_base="origin/main",
                    working_tree=False,
                    timeout_multiplier=None,
                    no_shuffle=False,
                    output_dir=None,
                    cargo_bin=str(stub),
                    env={"PATH": os.environ.get("PATH", "")},
                )
            self.assertEqual(code, 0)
            self.assertIn("0 candidate mutants", out.getvalue())
            lines = calls_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertIn("--list", lines[0])

    def test_push_mode_uses_before_and_falls_back_on_zero_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, _, base_sha, _ = self._init_repo_with_origin(root)
            # Second commit on the feature branch so multi-commit push fallback
            # prefers merge-base(origin/main, HEAD) over HEAD~1.
            (work / "README.md").write_text("second commit\n", encoding="utf-8")
            _git(work, "add", "README.md")
            _git(work, "commit", "-m", "second")

            resolved, desc = mutants.resolve_base_commit(
                cwd=work,
                ci_mode=True,
                explicit_base=None,
                env={"GITHUB_EVENT_NAME": "push", "PUSH_BEFORE": base_sha},
            )
            self.assertEqual(resolved, base_sha)
            self.assertEqual(desc, "github.event.before")

            resolved_zero, desc_zero = mutants.resolve_base_commit(
                cwd=work,
                ci_mode=True,
                explicit_base=None,
                env={"GITHUB_EVENT_NAME": "push", "PUSH_BEFORE": "0" * 40},
            )
            self.assertEqual(resolved_zero, base_sha)
            self.assertEqual(desc_zero, "merge-base(origin/main, HEAD)")

            # When origin/main is absent, fall back to HEAD~1 with a warning.
            _git(work, "update-ref", "-d", "refs/remotes/origin/main")
            parent_sha = _git(work, "rev-parse", "HEAD~1")
            err = StringIO()
            with redirect_stderr(err):
                resolved_parent, desc_parent = mutants.resolve_base_commit(
                    cwd=work,
                    ci_mode=True,
                    explicit_base=None,
                    env={"GITHUB_EVENT_NAME": "push", "PUSH_BEFORE": "0" * 40},
                )
            self.assertEqual(resolved_parent, parent_sha)
            self.assertEqual(desc_parent, "HEAD~1")
            self.assertIn("falling back to HEAD~1", err.getvalue())

    def test_summarize_outcomes_handles_top_level_list_and_object_schemas(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "run1"
            (out_dir / "mutants.out").mkdir(parents=True)
            (out_dir / "mutants.out" / "outcomes.json").write_text(
                json.dumps([
                    {"scenario": "Baseline", "summary": "Success"},
                    {"scenario": {"Mutant": {}}, "summary": "CaughtMutant"},
                    {"scenario": {"Mutant": {}}, "summary": "MissedMutant"},
                    {"scenario": {"Mutant": {}}, "summary": "Timeout"},
                    {"scenario": {"Mutant": {}}, "summary": "Unviable"},
                ]),
                encoding="utf-8",
            )
            self.assertEqual(
                mutants.summarize_outcomes(out_dir),
                "mutants: summary total_mutants=4 caught=1 missed=1 timeout=1 unviable=1",
            )

            out_dir_obj = Path(tmp) / "run2"
            (out_dir_obj / "mutants.out").mkdir(parents=True)
            (out_dir_obj / "mutants.out" / "outcomes.json").write_text(
                json.dumps({
                    "outcomes": [
                        {"scenario": "Baseline", "summary": "Success"},
                        {"scenario": {"Mutant": {}}, "summary": "CaughtMutant"},
                    ]
                }),
                encoding="utf-8",
            )
            self.assertEqual(
                mutants.summarize_outcomes(out_dir_obj),
                "mutants: summary total_mutants=1 caught=1 missed=0 timeout=0 unviable=0",
            )

    def test_working_tree_mode_includes_uncommitted_edits_and_rejects_option_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, _, base_sha, _ = self._init_repo_with_origin(root)
            (work / "crates" / "protocols" / "src" / "lib.rs").write_text(
                "pub fn answer() -> u32 { 99 }\n",
                encoding="utf-8",
            )
            diff_bytes, files = mutants.generate_diff_bytes(
                cwd=work,
                base_sha=base_sha,
                working_tree=True,
            )
            self.assertIn(b"+pub fn answer() -> u32 { 99 }", diff_bytes)
            self.assertEqual(files, ["crates/protocols/src/lib.rs"])

            with self.assertRaises(RuntimeError):
                mutants.resolve_base_commit(
                    cwd=work,
                    ci_mode=False,
                    explicit_base="--all",
                    env={},
                )

    def test_ci_mode_rejects_missing_or_mismatched_head_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work, _, _, _ = self._init_repo_with_origin(root)
            for expected, needle in (("", "missing or invalid"), (SHA_A, "SHA mismatch")):
                with self.subTest(expected=expected):
                    err = StringIO()
                    with redirect_stderr(err):
                        code = mutants.run_mutants_workflow(
                            cwd=work,
                            ci_mode=True,
                            explicit_base=None,
                            working_tree=False,
                            timeout_multiplier=None,
                            no_shuffle=False,
                            output_dir=None,
                            cargo_bin="cargo",
                            env={
                                "GITHUB_EVENT_NAME": "pull_request",
                                "GITHUB_BASE_REF": "main",
                                "VPNCTL_CI_SOURCE_SHA": expected,
                            },
                        )
                    self.assertEqual(code, 1)
                    self.assertIn(needle, err.getvalue())


class CandidateCiTest(unittest.TestCase):
    def setUp(self):
        self.repo = "test/vpnctl"
        self.ref = "refs/pull/42/merge"
        self.run_info = {
            "id": 100, "run_number": 5, "run_attempt": 1,
            "path": ".github/workflows/ci.yml",
            "event": "pull_request", "head_branch": "feature",
            "head_sha": SHA_A, "head_repository": {"full_name": self.repo},
            "pull_requests": [{"number": 42, "base": {"ref": "main"}}],
            "status": "completed", "conclusion": "success",
        }
        self.jobs = [
            {"run_id": 100, "run_attempt": 1, "head_sha": SHA_A, "name": name,
             "status": "completed", "conclusion": "success"}
            for name in sorted(candidate.REQUIRED_CHECKS)
        ]

        self.checks = [j for j in self.jobs if j["name"] != "static musl release"]
        self.builder = dict(self.jobs[0], name="static musl release", id=303,
                            status="in_progress", conclusion=None)

    def _delivery_api(self, run, *pages, attempt_jobs=()):
        replies = iter(pages)

        def response(path, key):
            if key is None:
                return [run]
            if "/attempts/" in path:
                return attempt_jobs
            page = next(replies, None)
            self.assertIsNotNone(page, "unexpected wait for more CI results")
            return page

        return patch.object(candidate, "api_items", side_effect=response)

    def test_parallel_delivery_waits_for_this_aggregate_and_ignores_itself(self):
        run = dict(self.run_info, status="in_progress", conclusion=None)
        checks = self.checks + [self.builder]
        waiting = [j for j in checks if j["name"] != "just ci"]
        with self._delivery_api(run, waiting, checks) as api, \
                patch.object(candidate.time, "sleep") as wait, redirect_stdout(StringIO()):
            candidate._require_delivery(self.repo, SHA_A, 100, 1)
        wait.assert_called_once()
        self.assertEqual(api.call_args_list[0].args[0], "repos/test/vpnctl/actions/runs/100")
        self.assertIn("/runs/100/jobs?filter=all", api.call_args_list[1].args[0])

    def test_queued_aggregate_must_finish_before_the_active_release_can_upload(self):
        run = dict(self.run_info, status="queued", conclusion=None)
        jobs = self.checks + [self.builder]
        waiting = [dict(j, status="queued", conclusion=None)
                   if j["name"] == "just ci" else j for j in jobs]
        with self._delivery_api(run, waiting, jobs), \
                patch.object(candidate.time, "sleep") as wait, redirect_stdout(StringIO()):
            candidate._require_delivery(self.repo, SHA_A, 100, 1)
        wait.assert_called_once()
        for change in (None, {"status": "completed"}, {"head_sha": SHA_B}, {"run_id": 101},
                       {"run_attempt": 2}, {"conclusion": "failure"}):
            stale = self.checks + ([] if change is None else [dict(self.builder, **change)])
            with self.subTest(change=change), patch.object(candidate, "api_items", side_effect=[
                [run], stale, [dict(run, status="in_progress")],
            ]), self.assertRaises(RuntimeError):
                candidate._require_delivery(self.repo, SHA_A, 100, 1)

    def test_parallel_delivery_rejects_failed_foreign_or_restarted_evidence(self):
        run = dict(self.run_info, status="in_progress", conclusion=None)
        for change in ({"conclusion": "failure"}, {"conclusion": "skipped"},
                       {"conclusion": "cancelled"}, {"head_sha": SHA_B}, {"run_id": 101}):
            broken = [dict(j, **change) if j["name"] == "cargo test" else j for j in self.checks]
            broken.append(self.builder)
            with self.subTest(change=change), patch.object(candidate, "api_items", side_effect=[
                [run], broken, [run],
            ]), self.assertRaises(RuntimeError):
                candidate._require_delivery(self.repo, SHA_A, 100, 1)
        for change in ({"id": 101}, {"head_sha": SHA_B}, {"run_attempt": 2}, {"status": "completed"}):
            with self.subTest(change=change), patch.object(candidate, "api_items", side_effect=[
                [run], self.checks + [self.builder], [dict(run, **change)],
            ]), self.assertRaisesRegex(RuntimeError, "Wrong CI run"):
                candidate._require_delivery(self.repo, SHA_A, 100, 1)

    def test_partial_retry_needs_aggregate_at_least_as_new_as_retried_tests(self):
        run = dict(self.run_info, status="in_progress", run_attempt=2, conclusion=None)
        changed = self.jobs + [dict(self.builder, run_attempt=2)]
        changed += [dict(job, run_attempt=2) for job in self.checks if job["name"] == "cargo test"]
        complete = changed + [dict(job, run_attempt=2) for job in self.jobs if job["name"] == "just ci"]
        with self._delivery_api(run, changed, complete), \
                patch.object(candidate.time, "sleep") as wait, redirect_stdout(StringIO()):
            candidate._require_delivery(self.repo, SHA_A, 100, 2)
        wait.assert_called_once()

    def test_old_green_list_cannot_authorize_a_new_attempt(self):
        run = dict(self.run_info, status="in_progress", run_attempt=2, conclusion=None)
        failure = next(dict(j, run_attempt=2, conclusion="failure") for j in self.jobs
                       if j["name"] == "cargo test")
        with self._delivery_api(run, self.jobs, self.jobs + [failure]), \
                patch.object(candidate.time, "sleep") as wait, redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError, "Unsuccessful CI check: cargo test"):
                candidate._require_delivery(self.repo, SHA_A, 100, 2)
        wait.assert_called_once()

    def test_retry_of_only_the_delivery_requires_explicit_attempt_evidence(self):
        run = dict(self.run_info, status="in_progress", run_attempt=2, conclusion=None)
        this = dict(self.builder, run_attempt=2)
        jobs = self.jobs + [this]
        failure = next(dict(j, run_attempt=2, conclusion="failure") for j in self.jobs
                       if j["name"] == "cargo test")
        with self._delivery_api(run, jobs, jobs + [failure], attempt_jobs=[this, failure]), \
                patch.object(candidate.time, "sleep"), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError, "Unsuccessful CI check: cargo test"):
                candidate._require_delivery(self.repo, SHA_A, 100, 2)
        advisory = dict(this, id=304, name="cargo-mutants (protocols, soft-fail)")
        for others in ([], [advisory]):
            with self._delivery_api(run, jobs + others, attempt_jobs=[this] + others) as api, \
                    patch.object(candidate.time, "sleep"), redirect_stdout(StringIO()):
                candidate._require_delivery(self.repo, SHA_A, 100, 2)
            self.assertIn("/runs/100/attempts/2/jobs", api.call_args_list[2].args[0])

    def test_pr_waits_for_exact_run_and_rechecks_before_upload(self):
        pending = dict(self.run_info, status="in_progress", conclusion=None)
        with patch.object(candidate, "api_items", side_effect=[
            [pending], [self.run_info], self.jobs, [self.run_info],
        ]) as api, patch.object(candidate.time, "sleep") as wait, redirect_stdout(StringIO()):
            candidate.require_ci(self.repo, SHA_A, "42", self.ref)
        wait.assert_called_once()
        self.assertIn(f"/workflows/ci.yml/runs?head_sha={SHA_A}", api.call_args_list[0].args[0])
        self.assertIn("/actions/runs/100/jobs?filter=all", api.call_args_list[2].args[0])

    def test_wrong_source_event_fork_workflow_or_pr_cannot_authorize(self):
        for change in (
            {"head_sha": SHA_B}, {"head_repository": {"full_name": "fork/vpnctl"}},
            {"head_repository": None}, {"event": "push", "head_branch": "main"},
            {"event": "pull_request_target"}, {"path": ".github/workflows/other.yml"},
            {"pull_requests": [{"number": 1, "base": {"ref": "main"}}]},
            {"pull_requests": [{"number": 42, "base": {"ref": "other"}}]},
        ):
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "No matching CI"):
                candidate.matching_run([dict(self.run_info, **change)], self.repo, SHA_A, "42", self.ref)

    def test_main_or_tag_dispatch_needs_a_main_push_not_pr_evidence(self):
        push = dict(self.run_info, event="push", head_branch="main", pull_requests=[])
        for ref in ("refs/heads/main", "refs/tags/v1"):
            self.assertEqual(candidate.matching_run([push], self.repo, SHA_A, "", ref), push)
            with self.assertRaises(RuntimeError):
                candidate.matching_run([self.run_info], self.repo, SHA_A, "", ref)
        self.assertEqual(
            candidate.matching_run([self.run_info], self.repo, SHA_A, "", "refs/heads/feature"),
            self.run_info,
        )
        with self.assertRaises(RuntimeError):
            candidate.matching_run([self.run_info], self.repo, SHA_A, "", "refs/heads/other")

    def test_newer_failed_or_restarted_run_invalidates_old_green(self):
        failed = dict(self.run_info, id=101, run_number=6, conclusion="failure")
        restarted = dict(self.run_info, run_attempt=2, status="in_progress", conclusion=None)
        for replies, reason in (
            ([[failed, self.run_info], self.jobs, [failed, self.run_info]], "did not succeed"),
            ([[self.run_info], self.jobs, [restarted]], "CI changed"),
            ([[self.run_info], self.jobs, [failed, self.run_info]], "CI changed"),
        ):
            with self.subTest(reason=reason), patch.object(candidate, "api_items", side_effect=replies):
                with self.assertRaisesRegex(RuntimeError, reason):
                    candidate.require_ci(self.repo, SHA_A, "42", self.ref)

    def test_skipped_missing_failed_or_foreign_jobs_block_even_a_green_run(self):
        for job in self.jobs:
            others = [item for item in self.jobs if item != job]
            for change in (None, {"conclusion": "skipped"}, {"conclusion": "failure"},
                           {"conclusion": "cancelled"}, {"status": "in_progress"},
                           {"head_sha": SHA_B}, {"run_id": 101}, {"run_attempt": 2}):
                broken = others if change is None else others + [dict(job, **change)]
                with self.subTest(job=job["name"], change=change), self.assertRaises(RuntimeError):
                    candidate.verify_jobs(self.run_info, broken)

    def test_partial_rerun_inherits_only_unsuperseded_successes(self):
        run = dict(self.run_info, run_attempt=2)
        first, *rest = self.jobs
        retry = dict(first, run_attempt=2)
        candidate.verify_jobs(run, [retry, dict(first, conclusion="failure"), *rest])
        with self.assertRaises(RuntimeError):
            candidate.verify_jobs(run, [*self.jobs, dict(retry, conclusion="cancelled")])
        with self.assertRaises(RuntimeError):
            candidate.verify_jobs(run, [*self.jobs, first])


class CiWorkflowContractTest(unittest.TestCase):
    def test_release_waits_for_both_prerequisites_and_rejects_lost_status(self):
        prepare = ROOT / "scripts/ci-prepare-musl.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = root / "tools/singbox-stats-helper/build.sh"
            helper.parent.mkdir(parents=True)
            _make_stub_cargo(helper, "import pathlib, sys; pathlib.Path(sys.argv[1]).touch(mode=0o755)")
            for name in ("musl-gcc", "cmake", "qemu-x86_64", "go", "sudo"):
                _make_stub_cargo(root / name, """
import os, pathlib, sys
tool = pathlib.Path(sys.argv[0]).name
pathlib.Path(os.environ["RUNNER_TEMP"], tool + ".done").touch()
sys.exit(17 if os.environ["FAIL"] == tool else 0)
""")
            for fault in ("", "sudo", "go"):
                with self.subTest(fault=fault):
                    env = dict(os.environ, RUNNER_TEMP=tmp, GITHUB_ENV=str(root / "env"),
                               PATH=tmp + os.pathsep + os.environ["PATH"], FAIL=fault)
                    subprocess.run([prepare, "start"], cwd=tmp, env=env, check=True, timeout=10)
                    directory = (root / "env").read_text().splitlines()[-1].removeprefix("MUSL_PREP=")
                    env["MUSL_PREP"] = directory
                    def finish():
                        return subprocess.run([prepare, "finish"], cwd=tmp, env=env,
                                              capture_output=True, timeout=10).returncode
                    self.assertEqual(finish() == 0, not fault)
                    for name in ("sudo.done", "go.done"):
                        (root / name).unlink()
                    (Path(directory) / "status").unlink()
                    self.assertNotEqual(finish(), 0)

    def test_delivery_and_candidate_depend_on_all_blocking_checks(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        workflow = (ROOT / ".github" / "workflows" / "build-candidate.yml").read_text()
        hard = set(gate.REQUIRED_JOBS) | {"rust-suite", "just-ci", "static-musl"}
        job_ids = set(re.findall(r"^  ([\w-]+):$", ci.split("\njobs:\n", 1)[1], re.MULTILINE))
        self.assertEqual(job_ids - {"mutants", "layout-check-smoke", "candidate"}, hard)
        self.assertEqual({
            re.search(r"^    name: (.+)$", _extract_job_block(ci, job), re.MULTILINE)[1]
            for job in hard
        }, candidate.REQUIRED_CHECKS)
        release = _extract_job_block(ci, "static-musl")
        self.assertNotIn("needs:", release)
        gate_step = release.index("python3 -I scripts/ci-candidate-gate.py --delivery")
        self.assertLess(gate_step, release.index("uses: actions/upload-artifact@"))
        self.assertIn("timeout-minutes: 45", release[:gate_step])
        self.assertNotIn("continue-on-error:", release)
        self.assertNotIn("if: always()", release)
        self.assertIn("python3 scripts/ci-just-ci-gate.py --record-sha", release)
        self.assertEqual(release.count("uses: actions/upload-artifact@"), 2)
        self.assertEqual(ci.count("uses: actions/upload-artifact@"), 3)  # plus Corp screenshots
        for part in ("daemon", "node"):
            self.assertIn("name: vpnctl-" + part + "-${{ env.VPNCTL_CI_SOURCE_SHA }}", release)
            self.assertLess(release.index("stage exact-source " + part), gate_step)
        caller = _extract_job_block(ci, "candidate")
        self.assertIn("needs: [just-ci, static-musl, gitleaks]", caller)
        self.assertIn("uses: ./.github/workflows/build-candidate.yml", caller)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", caller)
        for part in ("daemon", "node"):
            self.assertIn(part + ": ${{ needs.static-musl.outputs." + part + " }}", caller)
            self.assertIn(part + ": ${{ steps." + part + ".outputs.artifact-id }}", release)
        self.assertIn("artifact-ids: ${{ inputs.daemon }},${{ inputs.node }}", workflow)
        self.assertIn("digest-mismatch: error", workflow)
        self.assertLess(workflow.index("sha256sum --strict -c SHA256SUMS"), workflow.index("Package binaries"))
        self.assertLess(release.index("python3 -I scripts/ci-verify-binaries.py"), gate_step)
        self.assertIn("python3 -I scripts/ci-verify-binaries.py", workflow)
        archive = _extract_job_block(workflow, "candidate")
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", archive)
        self.assertIn("  workflow_dispatch:", workflow)
        self.assertIn("  workflow_call:", workflow)
        self.assertIn("if: github.event_name == 'workflow_dispatch'\n        run: cargo build --locked", archive)
        self.assertNotIn("continue-on-error:", archive)
        self.assertLess(archive.index("python3 -I scripts/ci-candidate-gate.py"), archive.index("uses: actions/upload-artifact@"))
        self.assertEqual(archive.count("uses: actions/upload-artifact@"), 1)

    def test_workflows_pin_rust_and_actions_and_only_cancel_superseded_prs(self):
        channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        self.assertRegex(channel, r"^\d+\.\d+\.\d+$")
        for filename, group in (("ci.yml", "ci"), ("build-candidate.yml", "candidate")):
            with self.subTest(workflow=filename):
                workflow = (ROOT / ".github" / "workflows" / filename).read_text()
                self.assertIn(f"  RUST_TOOLCHAIN: '{channel}'", workflow)
                self.assertIn("\npermissions:\n  contents: read\n\n", workflow)
                self.assertNotRegex(workflow, r"(?m): (?:write|write-all)\s*$")
                self.assertIn(
                    f"group: {group}-" + "${{ github.event_name }}-${{ github.event.pull_request.number || github.run_id }}",
                    workflow,
                )
                self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", workflow)
                actions = re.findall(r"^\s*(?:- )?uses: (\S+)", workflow, re.MULTILINE)
                self.assertTrue(actions)
                for ref in actions:
                    if not ref.startswith("./"):
                        self.assertRegex(ref, r"^[\w.-]+/[\w./-]+@[a-f0-9]{40}$")
                self.assertEqual(workflow.count("actions/checkout@"), workflow.count("persist-credentials: false"))
                self.assertGreater(workflow.count("dtolnay/rust-toolchain@"), 0)
                self.assertEqual(
                    workflow.count("dtolnay/rust-toolchain@"),
                    workflow.count("toolchain: ${{ env.RUST_TOOLCHAIN }}"),
                )

    def test_ci_yml_just_ci_aggregates_required_jobs_with_sha_checks(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

        rust = _extract_job_block(text, "rust-suite")
        self.assertIn("    name: cargo test\n", rust)
        self.assertIn("needs: [" + ", ".join(gate.RUST_JOBS) + "]", rust)
        self.assertIn("if: ${{ always() }}", rust)
        self.assertIn("NEEDS_JSON: ${{ toJSON(needs) }}", rust)
        self.assertIn("run: python3 scripts/ci-just-ci-gate.py --rust-only", rust)
        self.assertNotIn("continue-on-error", rust)

        just_ci = _extract_job_block(text, "just-ci")
        self.assertIn("name: just ci", just_ci)
        self.assertIn(
            "needs: [" + ", ".join(gate.REQUIRED_JOBS) + "]",
            just_ci,
        )
        self.assertIn("if: ${{ always() }}", just_ci)
        self.assertIn("NEEDS_JSON: ${{ toJSON(needs) }}", just_ci)
        self.assertIn("python3 scripts/ci-just-ci-gate.py", just_ci)
        self.assertNotIn("dtolnay/rust-toolchain", just_ci)
        self.assertIsNone(re.search(r"^\s+just ci\s*$", just_ci, re.MULTILINE))

        for job_id in gate.REQUIRED_JOBS:
            with self.subTest(job_id=job_id):
                block = _extract_job_block(text, job_id)
                self.assertIn(
                    "checked_sha: ${{ steps.record-sha.outputs.sha }}",
                    block,
                )
                self.assertNotIn("continue-on-error: true", block)
                if job_id in gate.RUST_JOBS:
                    self.assertIn("rust_targets: ${{ steps.workspace.outputs.targets }}", block)
                    if job_id != "test":
                        self.assertIn("steps: *rust-test-steps", block)
                        block = _extract_job_block(text, "test")
                    self.assertIn("steps: &rust-test-steps", block)
                    self.assertIn("cargo test --workspace --all-targets --message-format=json-render-diagnostics |", block)
                    self.assertIn('python3 -u scripts/ci-rust-inventory.py "$evidence/compiled"', block)
                    self.assertIn('codes=("${PIPESTATUS[@]}")', block)
                    self.assertIn('if (( code != 0 )); then exit "$code"; fi', block)
                    self.assertIn("diff -u \"$evidence/compiled\" \"$evidence/discovered\"", block)
                if job_id.startswith("controller-ha-"):
                    self.assertIn("steps: *ha-steps", block)
                    block = _extract_job_block(text, "controller-ha")
                    self.assertIn("steps: &ha-steps", block)
                self.assertIn("id: record-sha", block)
                self.assertIn(
                    "python3 scripts/ci-just-ci-gate.py --record-sha",
                    block,
                )

    def test_real_cluster_shards_cover_all_faults_exactly_once(self):
        shard = _load_module("ci_ha_shard", ROOT / "scripts" / "ci-ha-shard.py")
        loader = unittest.TestLoader()
        suite = loader.discover(str(ROOT / "scripts/ha"), "test_isolated_cluster.py")
        self.assertFalse(loader.errors)
        ids = [case.id() for case in shard._cases(suite)]
        jobs = ("controller-ha", "controller-ha-recovery", "controller-ha-replication",
                "controller-ha-takeover", "controller-ha-quorum")
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        seen = []
        for index, job in enumerate(jobs):
            self.assertIn(job, gate.REQUIRED_JOBS)
            self.assertIn(f"HA_SHARD: '{index}'", _extract_job_block(text, job))
            part = [case.id() for case in shard._shard(suite, index)]
            self.assertTrue(part)
            seen.extend(part)
        self.assertCountEqual(ids, seen)
        self.assertEqual(len(seen), len(set(seen)))
        adapters = "python3 -m unittest discover -s scripts/ha -p 'test_*.py'"
        self.assertEqual(text.count(adapters), 1)
        fmt = _extract_job_block(text, "fmt")
        condition = "if: ${{ !cancelled() && steps.record-sha.outcome == 'success' }}"
        self.assertIn(f"{condition}\n        run: {adapters}", fmt)
        self.assertLess(fmt.index("id: record-sha"), fmt.index(adapters))
        self.assertIn("Real worker sleep fence", _extract_job_block(text, "controller-ha"))
        # Future tests are discovered even without a scheduling hint.
        extra = unittest.FunctionTestCase(lambda: None)
        suite.addTest(extra)
        expanded = [case.id() for i in range(len(jobs)) for case in shard._shard(suite, i)]
        self.assertCountEqual(ids + [extra.id()], expanded)
        self.assertEqual([case.id().split(".")[-1] for case in shard._shard(suite, 2)], [shard._STALLED])
        suite.addTest(extra)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            shard._shard(suite, 0)

    def test_ci_yml_mutants_and_justfile_pass_diff_file_without_masking_errors(self):
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        mutants_block = _extract_job_block(ci_text, "mutants")
        self.assertIn("continue-on-error: true", mutants_block)
        self.assertIn("PUSH_BEFORE: ${{ github.event.before }}", mutants_block)
        self.assertIn(
            "python3 scripts/mutants-protocols.py --ci --timeout-multiplier 3 --no-shuffle",
            mutants_block,
        )
        self.assertNotIn("--in-diff origin/main", mutants_block)
        self.assertNotIn("|| true", mutants_block)

        just_text = (ROOT / "justfile").read_text(encoding="utf-8")
        self.assertIn(
            "ci: gc project-map-check bundle-css-check fmt-check ha-test clippy test deny",
            just_text,
        )
        self.assertIn(
            "mutants-protocols $BASE='origin/main':\n"
            "    python3 scripts/mutants-protocols.py --base \"$BASE\" --working-tree",
            just_text,
        )
        self.assertNotIn("--in-diff origin/main", just_text)


if __name__ == "__main__":
    unittest.main()
