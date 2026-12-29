"""Exercise the worker command on real disposable Git checkouts, without Rust."""
import fcntl
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("build-ahead").resolve()


class BuildAhead(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.repo = root / "code"
        self.repo.mkdir()
        tools = self.repo / "scripts"
        tools.mkdir()
        self.cmd = str(tools / SCRIPT.name)
        shutil.copy(SCRIPT, self.cmd)
        shutil.copy(SCRIPT.with_name("ci-test-rustc.sh"), tools)
        self.log = root / "log"
        self.env = {"PATH": str(root) + ":/usr/bin:/bin", "HOME": str(root),
                    "LOG": str(self.log), "CTRL": str(root / "control")}
        (self.repo / ".gitignore").write_text("/target/\n")
        (self.repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n')
        (tools / "ci-verify-binaries.py").write_text(
            'import os, sys\nwith open(os.environ["LOG"], "a") as log:\n'
            '    print(os.environ["VPNCTL_BUILD_SHA"], os.environ["BUILD_TARGET"], file=log)\n'
            'sys.exit(3 if os.environ.get("FAULT") == "wrong-sha" else 0)\n')
        for name, cmd in (("rustc", 'echo "rustc ${RUST_VERSION:-1.101.0} (fixture)"'),
                          ("readelf", 'echo "${HEADERS:-LOAD}"')):
            binary = root / name
            binary.write_text("#!/bin/bash\n" + cmd + "\n")
            binary.chmod(0o755)
        for tool in ("cargo", "just"):
            mock = root / tool
            mock.write_text("""#!/bin/bash
if [[ $1 == --version ]]; then echo "cargo ${CARGO_VERSION:-1.101.0} (fixture)"; exit; fi
[[ -z $RUSTC_WRAPPER && $RUSTC_WORKSPACE_WRAPPER != inherited ]] || exit 38
lock=$(git rev-parse --git-path build-ahead.lock)
[[ ! -e /proc/self/fd/9 && /proc/$PPID/fd/9 -ef "$lock" ]] || exit 37
echo "$VPNCTL_BUILD_SHA ${0##*/} $*" >> "$LOG"
if [[ -n $WRAPPER_LOG ]]; then
    [[ -x $RUSTC_WORKSPACE_WRAPPER && $RUSTC_WORKSPACE_WRAPPER -ef scripts/ci-test-rustc.sh ]] || exit 39
    echo "$RUSTC_WORKSPACE_WRAPPER" >> "$WRAPPER_LOG"
fi
if [[ $FAULT == fail ]]; then exit 19; fi
if [[ $FAULT == ssh-fail && $* == *subprocess_ssh_e2e* ]]; then exit 43; fi
if [[ $1 == ci || " $* " == *" --ignored "* ]]; then
    if [[ $FAULT == runner && $CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER != /usr/bin/env ]]; then
        exit 0
    fi
    if [[ $FAULT == empty ]]; then
        echo "test result: ok. 0 passed; 0 failed; 0 ignored"
    elif [[ $FAULT != silent ]]; then
        echo "test result: ok. 1 passed; 0 failed; 0 ignored"
    fi
fi
if [[ $1 == build-release ]]; then
    out=target/x86_64-unknown-linux-musl/release
    mkdir -p "$out"
    touch "$out/vpnctl" "$out/vpnctld"
    chmod +x "$out/vpnctl" "$out/vpnctld"
fi
if [[ $FAULT == switch ]]; then
    git checkout -q -b temporary && git checkout -q -
fi
if [[ $FAULT == pause ]]; then
    echo ready > "${NOTICE:-/dev/stdout}"
    read -r _ < "$CTRL"
fi
if [[ $FAULT == stubborn ]]; then
    (trap "" TERM INT HUP; echo ready > "$NOTICE"; read -r _ < "$CTRL") &
    wait
fi
""")
            mock.chmod(0o755)
        self.git("init", "-q")
        self.git("add", "scripts", "rust-toolchain.toml", ".gitignore")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "base")
        self.sha = self.git("rev-parse", "HEAD")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, env=self.env, text=True).strip()

    def invoke(self, mode, sha=None, **env):
        return subprocess.run([self.cmd, mode, sha or self.sha], cwd=self.repo,
                              env=self.env | env, text=True, capture_output=True, timeout=10)

    def test_prepare_and_fresh_verification(self):
        self.assertEqual(self.invoke("prepare-tests", RUSTC_WRAPPER="sccache",
                                     RUSTC_WORKSPACE_WRAPPER="inherited").returncode, 0)
        self.assertEqual(self.invoke("check").returncode, 0)
        self.assertEqual(self.log.read_text().splitlines(), [
            self.sha + " cargo check --locked --workspace --all-targets",
            self.sha + " cargo test --locked --workspace --all-targets --no-run",
            self.sha + " just check", self.sha + " just ci",
        ])

    def test_separate_suites_keep_the_wrapper_and_the_complete_selections(self):
        root = self.repo.parent
        log = root / "wrappers"
        for name in ("sccache", "mold"):
            tool = root / name
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)
        for mode in ("check", "check-ssh", "check-catalog", "check-corp"):
            result = self.invoke(mode, WRAPPER_LOG=str(log))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(self.sha, result.stdout)
        wrappers = log.read_text().splitlines()
        self.assertEqual(len(wrappers), 7)
        self.assertEqual(len(set(wrappers)), 1)
        self.assertFalse(os.path.lexists(wrappers[0]))
        self.assertEqual(self.log.read_text().splitlines()[2:], [
            self.sha + " cargo test --workspace --test " + selection for selection in (
                "e2e_sshd -- --ignored --nocapture",
                "subprocess_ssh_e2e -- --ignored --nocapture",
                "spec_password_auth -- --ignored --nocapture",
                "spec_vpnrouter_source_diagnosis -- --ignored",
                "spec_corp_probe_runtime managed_ -- --ignored",
            )
        ])

    def test_failed_ssh_suite_stops_before_announcing_success(self):
        result = self.invoke("check-ssh", FAULT="ssh-fail")
        self.assertEqual(result.returncode, 43)
        self.assertEqual(len(self.log.read_text().splitlines()), 2)
        self.assertEqual(result.stdout.count("test result: ok. 1 passed"), 1)
        self.assertNotIn("Local check-ssh commands passed", result.stdout)

    def test_ssh_checkout_switch_stops_before_the_next_suite(self):
        result = self.invoke("check-ssh", FAULT="switch")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(self.log.read_text().splitlines()), 1)
        self.assertEqual(result.stdout.count("test result: ok. 1 passed"), 1)
        self.assertNotIn("Local check-ssh commands passed", result.stdout)

    def test_hidden_tracked_edits_are_rejected(self):
        path = self.repo / "rust-toolchain.toml"
        original = path.read_bytes()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", "--" + flag, path.name)
                try:
                    path.write_bytes(original + b"# hidden\n")
                    self.assertEqual(self.git("status", "--porcelain"), "")
                    result = self.invoke("check")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(self.log.exists())
                finally:
                    path.write_bytes(original)
                    self.git("update-index", "--no-" + flag, path.name)

    def test_no_success_when_runner_is_silent_or_selection_empty(self):
        for mode in ("check", "check-ssh", "check-corp", "check-catalog"):
            for fault in ("silent", "empty"):
                with self.subTest(mode=mode, fault=fault):
                    result = self.invoke(mode, FAULT=fault)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("commands passed", result.stdout)
                    self.assertNotIn("just ci passed", result.stdout)

    def test_native_test_runner_takes_precedence_over_a_personal_runner(self):
        result = self.invoke("check-ssh", FAULT="runner")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("test result: ok. 1 passed"), 3)

    def test_compiler_inputs_change_the_wrapper_identity_and_cleanup_is_scoped(self):
        root = self.repo.parent
        log = root / "wrappers"
        tools = [root / name for name in ("sccache", "mold", "ld.mold", "cc")]
        for tool in tools:
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)

        def link(fail=False):
            log.write_text("")
            result = self.invoke("check", WRAPPER_LOG=str(log), FAULT="fail" if fail else "")
            self.assertEqual(result.returncode, 19 if fail else 0, result.stderr)
            (path,) = set(log.read_text().splitlines())
            self.assertFalse(os.path.lexists(path))
            return Path(path)

        first = link()
        self.assertEqual(link(fail=True), first)
        for tool in tools:
            original = tool.read_bytes()
            tool.write_bytes(original + b"# new version\n")
            self.assertNotEqual(link(), first)
            tool.write_bytes(original)
        self.assertEqual(link(), first)
        script = self.repo / "scripts/ci-test-rustc.sh"
        first.symlink_to(script)
        self.assertEqual(link(), first)
        first.write_text("unrelated")
        self.assertNotEqual(self.invoke("check").returncode, 0)
        self.assertEqual(first.read_text(), "unrelated")
        first.unlink()
        script.write_text(script.read_text() + "\n# updated flags\n")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qam", "wrapper")
        self.sha = self.git("rev-parse", "HEAD")
        self.assertNotEqual(link(), first)

    def test_musl_libraries_only_then_link_final_binaries(self):
        self.assertEqual(self.invoke("prepare-musl").returncode, 0)
        (self.repo / "changed").touch()
        self.git("add", "changed")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "candidate")
        new = self.git("rev-parse", "HEAD")
        self.assertEqual(self.invoke("build-musl", new).returncode, 0)
        first, last, verified = self.log.read_text().splitlines()
        self.assertIn("--workspace --lib", first)
        self.assertIn("--config profile.release.package.vpnctld.opt-level=0", first)
        self.assertEqual(last, new + " just build-release")
        self.assertEqual(verified, new + " x86_64-unknown-linux-musl")
        self.assertEqual(self.invoke("prepare-musl", new).returncode, 0)
        self.assertTrue(self.log.read_text().splitlines()[-1].endswith("--workspace --lib"))

    def test_binary_verification_is_mandatory(self):
        for env in ({"HEADERS": "INTERP"}, {"FAULT": "wrong-sha"}):
            result = self.invoke("build-musl", **env)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("passed", result.stdout)

    def test_even_empty_encoded_flags_must_not_override_the_cpu_baseline(self):
        self.assertEqual(self.invoke("prepare-musl", CARGO_ENCODED_RUSTFLAGS="").returncode, 2)
        self.assertFalse(self.log.exists())

    def test_cdpath_cannot_redirect_a_relative_command(self):
        other = self.repo.parent / "other"
        self.git("worktree", "add", "-q", "--detach", str(other), self.sha)
        (other / "pending").touch()
        result = subprocess.run(["scripts/build-ahead", "check", self.sha], cwd=self.repo,
                                env=self.env | {"CDPATH": str(other)}, text=True,
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((other / "target").exists())

    def test_git_replacement_must_not_claim_the_original_revision(self):
        (self.repo / "replacement").touch()
        self.git("add", "replacement")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "--amend", "-qm", "replacement")
        new = self.git("rev-parse", "HEAD")
        self.git("update-ref", "--no-deref", "HEAD", self.sha)
        self.git("replace", self.sha, new)
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.assertNotEqual(self.invoke("check").returncode, 0)
        self.assertFalse(self.log.exists())

    def test_wrong_revision_dirty_or_shared_target_stops_before_cargo(self):
        self.assertNotEqual(self.invoke("check", "a" * 40).returncode, 0)
        self.assertEqual(self.invoke("check", GIT_DIR=str(self.repo / ".git")).returncode, 2)
        self.assertEqual(self.invoke("check", GIT_INDEX_FILE=str(self.repo / ".git/index")).returncode, 2)
        self.assertEqual(self.invoke("check", GIT_CONFIG=str(self.repo / ".git/config")).returncode, 2)
        self.assertNotEqual(self.invoke("check", CARGO_TARGET_DIR="/shared").returncode, 0)
        self.assertNotEqual(self.invoke("check", RUST_VERSION="1.98.0").returncode, 0)
        self.assertNotEqual(self.invoke("check", CARGO_VERSION="1.98.0").returncode, 0)
        self.assertNotEqual(self.invoke("check", RUSTC="/some/other/rustc").returncode, 0)
        self.assertNotEqual(self.invoke("prepare-musl", CARGO_ENCODED_RUSTFLAGS="-O").returncode, 0)
        target = self.repo / "target"
        target.symlink_to(self.repo.parent, target_is_directory=True)
        self.assertNotEqual(self.invoke("check").returncode, 0)
        target.unlink()
        (self.repo / "pending").touch()
        self.assertNotEqual(self.invoke("prepare-tests").returncode, 0)
        self.assertFalse(self.log.exists())

    def test_failure_and_fast_switch_do_not_pass(self):
        for fault in ("fail", "switch"):
            with self.subTest(fault=fault):
                result = self.invoke("check", FAULT=fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("passed", result.stdout)

    def test_concurrent_use_of_one_checkout_is_rejected(self):
        os.mkfifo(self.env["CTRL"])
        with subprocess.Popen([self.cmd, "prepare-musl", self.sha], cwd=self.repo,
                              env=self.env | {"FAULT": "pause"}, text=True,
                              stdout=subprocess.PIPE) as active:
            self.assertEqual(active.stdout.readline(), "ready\n")
            try:
                self.assertEqual(self.invoke("check").returncode, 75)
            finally:
                Path(self.env["CTRL"]).write_text("done\n")
            self.assertEqual(active.wait(timeout=5), 0)
        self.assertEqual(self.invoke("check").returncode, 0)

    def cancel_while_building(self, abrupt, fault="pause", mode="prepare-tests"):
        ctrl = self.env["CTRL"]
        os.mkfifo(ctrl)
        # Check readiness independently of the filter under test.
        notice = ctrl + "-ready"
        os.mkfifo(notice)
        ready = os.open(notice, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, ready)
        with subprocess.Popen([self.cmd, mode, self.sha], cwd=self.repo,
                              env=self.env | {"FAULT": fault, "NOTICE": notice}, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as active:
            # The compiler and timeout both hold the output pipe. EOF
            # confirms their exit even if the controller ran no traps.
            try:
                self.assertTrue(select.select([ready], [], [], 5)[0])
                self.assertEqual(os.read(ready, 16), b"ready\n")
                if mode == "check-ssh":
                    self.assertTrue(select.select([active.stdout], [], [], 2)[0])
                    self.assertIn("test result: ok. 1 passed", active.stdout.readline())
                if abrupt:
                    active.kill()
                else:
                    active.terminate()
                self.assertNotEqual(active.wait(timeout=5), 0)
                if abrupt and fault == "stubborn":
                    lock = self.repo / ".git/build-ahead.lock"
                    with lock.open("r") as file:
                        try:
                            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            pass  # The worker is still cancelling.
                        else:
                            # Lock already free means the worker must be gone.
                            self.assertTrue(select.select([active.stdout], [], [], 0.1)[0])
                output, _ = active.communicate(timeout=5)
                self.assertNotIn("commands passed", output)
                if mode == "check-ssh":
                    self.assertEqual(len(self.log.read_text().splitlines()), 1)
                else:
                    self.assertEqual(output, "")
            finally:
                # Unblock a surviving fixture on regression, without a PID.
                with os.fdopen(os.open(ctrl, os.O_RDWR | os.O_NONBLOCK), "w") as pipe:
                    pipe.write("done\n")
        self.assertEqual(self.invoke("check").returncode, 0)

    def test_cancel_stops_compiler_and_allows_a_fresh_invocation(self):
        self.cancel_while_building(abrupt=False)

    def test_abrupt_controller_death_still_releases_the_worker(self):
        self.cancel_while_building(abrupt=True)

    def test_cancel_stops_a_descendant_ignoring_term_after_its_parent_exits(self):
        self.cancel_while_building(abrupt=False, fault="stubborn")

    def test_abrupt_death_stops_a_descendant_ignoring_term(self):
        self.cancel_while_building(abrupt=True, fault="stubborn")

    def test_cancel_during_filtered_ssh_output(self):
        self.cancel_while_building(abrupt=False, fault="stubborn", mode="check-ssh")

    def test_separate_checkouts_do_not_block_each_other(self):
        other = self.repo.parent / "other"
        self.git("worktree", "add", "-q", "--detach", str(other), self.sha)
        os.mkfifo(self.env["CTRL"])
        with subprocess.Popen([self.cmd, "prepare-musl", self.sha], cwd=self.repo,
                              env=self.env | {"FAULT": "pause"}, text=True,
                              stdout=subprocess.PIPE) as active:
            self.assertEqual(active.stdout.readline(), "ready\n")
            try:
                subprocess.run([other / "scripts/build-ahead", "check", self.sha],
                               env=self.env, check=True, capture_output=True, timeout=5)
            finally:
                Path(self.env["CTRL"]).write_text("done\n")
            self.assertEqual(active.wait(timeout=5), 0)


if __name__ == "__main__":
    unittest.main()
