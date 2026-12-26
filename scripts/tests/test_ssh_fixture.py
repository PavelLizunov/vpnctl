"""Check Docker isolation and teardown even on runners without Docker."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "crates/ssh/tests/support/sshd.sh"


class SshFixtureTest(unittest.TestCase):
    def fixture(self, binding, *, key="fixture", password="", sudo="false", ready=True):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "trace"
            log.touch()
            docker = Path(tmp) / "docker"
            docker.write_text('''#!/bin/sh
echo "$@" >> "$TRACE"
case "$1" in
  run) echo isolated ;;
  port) printf '%s\\n' "$BINDING" ;;
  rm) exit 0 ;;
  *) exit 1 ;;
esac
''')
            scan = Path(tmp) / "ssh-keyscan"
            scan.write_text('#!/bin/sh\necho "scan $*" >> "$TRACE"\nexit "$SCAN_EXIT"\n')
            docker.chmod(0o700)
            scan.chmod(0o700)
            result = subprocess.run(
                ["/bin/bash", FIXTURE, "root"], input="", text=True, capture_output=True, timeout=5,
                env={"PATH": tmp, "BINDING": binding, "TRACE": str(log),
                     "PUBLIC_KEY": key, "USER_PASSWORD": password, "SUDO_ACCESS": sudo,
                     "SCAN_EXIT": "0" if ready else "1"},
            )
            return result, log.read_text()

    def test_root_uses_a_single_loopback_binding_and_cleans_up_on_eof(self):
        result, trace = self.fixture("127.0.0.1:44111")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "44111\n")
        self.assertIn("--publish 127.0.0.1::2222/tcp", trace)
        self.assertIn("--read-only --security-opt no-new-privileges", trace)
        self.assertIn("AuthenticationMethods=publickey", trace)
        self.assertIn("PasswordAuthentication=no", trace)
        self.assertNotIn("--privileged", trace)
        self.assertTrue(trace.endswith("rm -fv isolated\n"))

    def test_external_or_ambiguous_binding_cannot_be_probed_or_returned(self):
        for binding in ("0.0.0.0:33", "[::]:33", "127.0.0.1:33\n0.0.0.0:33", ""):
            with self.subTest(binding=binding):
                result, trace = self.fixture(binding)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("scan ", trace)
                self.assertTrue(trace.endswith("rm -fv isolated\n"))

    def test_refuses_an_unsafe_root_request_before_starting_docker(self):
        for change in ({"key": ""}, {"password": "fixture"}, {"sudo": "true"}):
            with self.subTest(change=change):
                result, trace = self.fixture("127.0.0.1:44111", **change)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(trace, "")

    def test_unready_container_is_removed_without_handing_out_a_port(self):
        result, trace = self.fixture("127.0.0.1:44111", ready=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertTrue(trace.endswith("rm -fv isolated\n"))

    def test_docker_job_runs_the_full_documented_suites(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        instructions = (ROOT / "AGENTS.md").read_text()
        for package, suite in (("vpnctl-ssh", "e2e_sshd"), ("vpnctld", "subprocess_ssh_e2e"),
                               ("vpnctl-ssh", "spec_password_auth")):
            command = f"cargo test -p {package} --test {suite} -- --ignored --nocapture"
            self.assertIn(f"run: {command}\n", ci)
            self.assertIn(f"\n{command}\n", instructions)
