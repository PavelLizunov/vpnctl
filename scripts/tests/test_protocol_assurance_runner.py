#!/usr/bin/env python3
import hashlib
import importlib.util
import json
import os
import pwd
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

RUNNER = Path(__file__).parents[1] / "protocol-assurance-runner.py"
INSTALLER = RUNNER.with_name("install-protocol-assurance-config.py")
SPEC = importlib.util.spec_from_file_location("assurance_runner", RUNNER)
RUNNER_MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER_MODULE)


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.configs = self.root / "configs"
        self.configs.mkdir(mode=0o700)
        self.engine = self.root / "fake-engine"
        self.engine.write_text(
            "#!/usr/bin/env python3\n"
            "import json,socket,sys,time\n"
            "config=json.load(open(sys.argv[-1]))\n"
            "s=socket.socket();s.bind(('127.0.0.1',int(config['port'])));s.listen();time.sleep(5)\n"
        )
        self.engine.chmod(0o755)
        self.curl = self.root / "curl"
        self.curl.write_text(
            "#!/bin/bash\n"
            "args=\" $* \"\n"
            "case \"$args\" in *' --socks5-hostname '*) ;; *) exit 90;; esac\n"
            "case \"$args\" in *' --noproxy '*) exit 91;; esac\n"
            "[ -z \"${HTTP_PROXY:-}${HTTPS_PROXY:-}${ALL_PROXY:-}${NO_PROXY:-}\" ] || exit 92\n"
            "printf \"${FAKE_HTTP_CODE:-204}\"\nexit \"${FAKE_CURL_EXIT:-0}\"\n"
        )
        self.curl.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def run_runner(self, request, template=None, mode=0o600, extra_env=None):
        server = request["server"]
        protocol = request["protocol"]
        name = __import__("hashlib").sha256(server.encode()).hexdigest() + "." + protocol + ".json"
        if template is not None:
            path = self.configs / name
            path.write_text(json.dumps(template))
            path.chmod(mode)
        env = os.environ.copy()
        env.update(
            VPNCTL_ASSURANCE_CONFIG_DIR=str(self.configs),
            VPNCTL_ASSURANCE_SING_BOX=str(self.engine),
            VPNCTL_ASSURANCE_XRAY=str(self.engine),
        )
        extra_env = extra_env or {}
        env.update(extra_env)
        if "FAKE_HTTP_CODE" in extra_env or "FAKE_CURL_EXIT" in extra_env:
            self.curl.write_text(
                "#!/bin/bash\n"
                "args=\" $* \"\n"
                "case \"$args\" in *' --socks5-hostname '*) ;; *) exit 90;; esac\n"
                "case \"$args\" in *' --noproxy '*) exit 91;; esac\n"
                "[ -z \"${HTTP_PROXY:-}${HTTPS_PROXY:-}${ALL_PROXY:-}${NO_PROXY:-}\" ] || exit 92\n"
                f"printf {extra_env.get('FAKE_HTTP_CODE', '204')}\nexit {extra_env.get('FAKE_CURL_EXIT', '0')}\n"
            )
            self.curl.chmod(0o755)
        copy = self.root / "runner"
        copy.write_text(RUNNER.read_text().replace('"/usr/bin/curl"', repr(str(self.curl))))
        copy.chmod(0o755)
        result = subprocess.run(
            [str(copy)],
            input=json.dumps(request),
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
        )
        return json.loads(result.stdout)

    def test_missing_config_is_blocked(self):
        result = self.run_runner({"server": "192.0.2.1", "protocol": "hysteria2", "ports": [["udp", 8444]]})
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["failure_code"], "probe_config_missing")

    def test_unsafe_config_permissions_are_blocked(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": [["udp", 8444]]},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
            0o644,
        )
        self.assertEqual(result["state"], "blocked")
        self.assertEqual(result["stage"], "client_import")
        self.assertEqual(result["failure_code"], "probe_config_unsafe")

    def test_successful_transfer_returns_verified(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": [["udp", 8444]]},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
        )
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["stage"], "transfer")
        self.assertEqual(result["client_kind"], "sing-box")

    def test_non_204_is_transfer_failed(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": [["udp", 8444]]},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
            extra_env={"FAKE_HTTP_CODE": "503"},
        )
        self.assertEqual(result["stage"], "transfer")
        self.assertEqual(result["failure_code"], "transfer_failed")

    def test_curl_failure_is_handshake_timeout(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": [["udp", 8444]]},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
            extra_env={"FAKE_CURL_EXIT": "7"},
        )
        self.assertEqual(result["stage"], "handshake")
        self.assertEqual(result["failure_code"], "handshake_timeout")

    def test_xray_engine_is_supported(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "vless+xhttp", "ports": [["tcp", 9443]]},
            {"engine": "xray", "config": {"port": "__PORT__"}},
        )
        self.assertEqual(result["state"], "verified")
        self.assertEqual(result["client_kind"], "xray")

    def test_unsafe_config_directory_is_blocked(self):
        self.configs.chmod(0o755)
        result = self.run_runner({"server": "192.0.2.1", "protocol": "hysteria2", "ports": []})
        self.assertEqual(result["failure_code"], "probe_config_unsafe")

    def test_ambient_proxy_variables_are_not_forwarded(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": []},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
            extra_env={"ALL_PROXY": "http://127.0.0.1:9", "NO_PROXY": "*"},
        )
        self.assertEqual(result["state"], "verified")

    def test_invalid_engine_is_blocked(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": []},
            {"engine": "other", "config": {"port": "__PORT__"}},
        )
        self.assertEqual(result["failure_code"], "probe_engine_invalid")

    def test_engine_crash_is_blocked(self):
        self.engine.write_text("#!/bin/bash\nexit 1\n")
        self.engine.chmod(0o755)
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": []},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
        )
        self.assertEqual(result["failure_code"], "client_start_failed")

    def test_engine_without_listener_times_out(self):
        self.engine.write_text("#!/bin/bash\nexec sleep 5\n")
        self.engine.chmod(0o755)
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": []},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
        )
        self.assertEqual(result["failure_code"], "client_start_timeout")

    def test_writable_engine_is_blocked(self):
        self.engine.chmod(0o777)
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": []},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
        )
        self.assertEqual(result["failure_code"], "probe_engine_unsafe")

    def test_owner_mismatch_is_rejected_by_trust_checks(self):
        template = self.configs / "template"
        template.write_text("{}")
        template.chmod(0o600)
        with mock.patch.object(RUNNER_MODULE.os, "geteuid", return_value=os.geteuid() + 1):
            with redirect_stdout(StringIO()), self.assertRaises(SystemExit):
                RUNNER_MODULE.trusted_file(template)

    def test_missing_engine_is_blocked(self):
        result = self.run_runner(
            {"server": "192.0.2.1", "protocol": "hysteria2", "ports": []},
            {"engine": "sing-box", "config": {"port": "__PORT__"}},
            extra_env={"VPNCTL_ASSURANCE_SING_BOX": str(self.root / "missing")},
        )
        self.assertEqual(result["failure_code"], "probe_engine_missing")

    def test_outer_timeout_kills_engine_in_runner_group(self):
        try:
            with socket.socket():
                pass
        except PermissionError:
            self.skipTest("sandbox prohibits sockets required by the real runner")
        record = self.root / "engine.json"
        self.engine.write_text(
            "#!/usr/bin/env python3\n"
            "import json,os,signal,socket,sys,time\n"
            "config_path=sys.argv[-1]\n"
            "config=json.load(open(config_path))\n"
            "s=socket.socket();s.bind(('127.0.0.1',config['port']));s.listen()\n"
            "with open(config['record'],'w') as f:\n"
            " json.dump({'pid':os.getpid(),'group':os.getpgrp(),'config':config_path},f)\n"
            "os.kill(os.getppid(),signal.SIGSTOP)\n"
            "time.sleep(60)\n"
        )
        request = {"server": "192.0.2.1", "protocol": "hysteria2"}
        name = __import__("hashlib").sha256(request["server"].encode()).hexdigest() + ".hysteria2.json"
        template = self.configs / name
        template.write_text(json.dumps({"engine": "sing-box", "config": {"port": "__PORT__", "record": str(record)}}))
        template.chmod(0o600)
        env = dict(os.environ, VPNCTL_ASSURANCE_CONFIG_DIR=str(self.configs),
                   VPNCTL_ASSURANCE_SING_BOX=str(self.engine), TMPDIR=str(self.root))
        runner = subprocess.Popen([sys.executable, str(RUNNER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env, start_new_session=True)
        engine = None
        try:
            runner.stdin.write(json.dumps(request).encode())
            runner.stdin.close()
            runner.stdin = None
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                status = Path(f"/proc/{runner.pid}/stat").read_text().rsplit(") ", 1)[1]
                if record.exists() and status.startswith("T"):
                    break
                time.sleep(0.01)
            engine = json.loads(record.read_text())
            self.assertTrue(Path(engine["config"]).exists())
            os.killpg(runner.pid, signal.SIGKILL)
            runner.communicate(timeout=5)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    state = Path(f"/proc/{engine['pid']}/stat").read_text().rsplit(") ", 1)[1]
                except (FileNotFoundError, ProcessLookupError):
                    break  # the process vanished between checks
                if state.startswith("Z"):
                    break
                time.sleep(0.01)
            else:
                self.fail("engine survived the outer runner timeout")
            self.assertEqual(engine["group"], runner.pid)
        finally:
            if runner.poll() is None:
                os.killpg(runner.pid, signal.SIGKILL)
                runner.communicate(timeout=5)
            if engine is not None:
                try:
                    os.kill(engine["pid"], signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_stop_process_reaps_engine_in_inherited_group(self):
        process = subprocess.Popen(["bash", "-c", "exec sleep 60"])
        try:
            self.assertEqual(os.getpgid(process.pid), os.getpgrp())
            RUNNER_MODULE.stop_process(process)
            self.assertEqual(process.poll(), -signal.SIGTERM)
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)

    def test_stop_process_escalates_after_termination_timeout(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired("engine", 2), None]
        RUNNER_MODULE.stop_process(process)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()


class ClientRouteRunnerTest(unittest.TestCase):
    profile = (
        "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:9443"
        "?security=reality&sni=example.test&pbk=fixture-key&type=tcp"
    )
    control = {"control_ok": True, "route_ipv4": "198.51.100.10", "all_timed_out": False}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.configs = self.root / "configs"
        self.record = self.root / "requests"
        self.helper = self.root / "helper"
        self.helper.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys, time\n"
            "assert len(sys.argv) == 1\n"
            "request = json.load(sys.stdin)\n"
            "with open(os.environ['FIXTURE_RECORD'], 'a') as record:\n"
            "    record.write(json.dumps(request) + '\\n')\n"
            "response, code, delay = json.loads(os.environ['FIXTURE_RESPONSES'])[request['action']]\n"
            "print(request, file=sys.stderr)\n"
            "if type(response) is str:\n"
            "    print(response, flush=True)\n"
            "else:\n"
            "    print(json.dumps(response), flush=True)\n"
            "time.sleep(delay)\n"
            "sys.exit(code)\n"
        )
        self.helper.chmod(0o755)
        self.request = {"server": "192.0.2.1", "protocol": "vless+reality", "ports": [["tcp", 9443]]}
        self.template = {"engine": "client-route", "config": {
            "profile": self.profile, "ssh_port": 2222, "route_ipv4": "198.51.100.10",
        }}
        self.env = dict(os.environ, VPNCTL_ASSURANCE_CONFIG_DIR=str(self.configs),
                        VPNCTL_ASSURANCE_USER=pwd.getpwuid(os.geteuid()).pw_name,
                        FIXTURE_RECORD=str(self.record), VPNCTLD_SERVERSCAMP_HELPER=str(self.helper))

    def install(self):
        return subprocess.run(
            [sys.executable, str(INSTALLER), self.request["server"], self.request["protocol"]],
            input=json.dumps(self.template), capture_output=True, text=True, env=self.env, timeout=5,
        )

    def run_route(self, outage=None, verify=None, trusted_fixture=True, budget=5):
        self.record.unlink(missing_ok=True)
        server, protocol = self.request["server"], self.request["protocol"]
        self.configs.mkdir(mode=0o700, exist_ok=True)
        path = self.configs / (hashlib.sha256(server.encode()).hexdigest() + f".{protocol}.json")
        path.write_text(json.dumps(self.template))
        path.chmod(0o600)
        env = dict(self.env, FIXTURE_RESPONSES=json.dumps({
            "outage": outage if outage is not None else (self.control, 0, 0),
            "verify": verify if verify is not None else ({"ok": True}, 0, 0),
        }))
        if trusted_fixture:
            # Exercise the real runner and helper pipes with an unprivileged fixture.
            command = [sys.executable, "-c", """
import runpy, sys
runner, helper, budget = sys.argv[1:]
main = runpy.run_path(runner)['main']
main.__globals__.update(trusted_route_helper=lambda: helper, CLIENT_ROUTE_TIMEOUT=float(budget))
main()
""", str(RUNNER), str(self.helper), str(budget)]
        else:
            command = [sys.executable, str(RUNNER)]
        completed = subprocess.run(command, input=json.dumps(self.request), capture_output=True,
                                   text=True, env=env, timeout=7, check=True)
        self.assertEqual(completed.stderr, "")
        self.assertEqual(len(completed.stdout.splitlines()), 1)
        self.assertNotIn(self.profile, completed.stdout)
        return json.loads(completed.stdout)

    def requests(self):
        return [json.loads(line) for line in self.record.read_text().splitlines()] if self.record.exists() else []

    def test_installer_writes_private_client_route_template(self):
        completed = self.install()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        installed = self.configs / completed.stdout.strip()
        self.assertEqual(json.loads(installed.read_bytes()), self.template)
        self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o600)
        self.request["protocol"] = "vless+xhttp"
        self.assertEqual(self.install().returncode, 1)

    def test_sends_one_verified_transfer_after_matching_route_control(self):
        result = self.run_route(verify=({"ok": True, "ignored": self.profile}, 0, 0))
        self.assertEqual(result, {
            "stage": "transfer", "state": "verified", "latency_ms": result["latency_ms"],
            "failure_code": None, "client_kind": "client-route",
        })
        self.assertIsInstance(result["latency_ms"], int)
        self.assertEqual(self.requests(), [
            {"action": "outage", "ip": "192.0.2.1", "ssh_port": 2222, "vpn_ports": [9443]},
            {"action": "verify", "ip": "192.0.2.1", "profiles": [self.profile], "published": False},
        ])

    def test_wrong_route_and_incomplete_control_leave_route_unknown(self):
        responses = (
            dict(self.control, route_ipv4="198.51.100.11"),
            dict(self.control, control_ok=False),
            dict(self.control, control_ok=1),
            {"control_ok": True, "route_ipv4": "198.51.100.10"},
            self.profile,
            {"ignored": "x" * RUNNER_MODULE.HELPER_OUTPUT_LIMIT, **self.control},
        )
        for index, response in enumerate(responses):
            with self.subTest(response_index=index):
                result = self.run_route(outage=(response, 0, 0))
                self.assertEqual((result["stage"], result["state"], result["failure_code"]),
                                 ("external_path", "unknown", "client_route_unknown"))
                self.assertEqual([r["action"] for r in self.requests()], ["outage"])

    def test_verify_requires_successful_exit_and_boolean_acknowledgement(self):
        for response, code in (({"ok": False}, 0), ({"ok": 1}, 0), ({"ok": True}, 1),
                               ('{"ok":false,"ok":true}', 0), (self.profile, 0)):
            with self.subTest(response=response, status=code):
                result = self.run_route(verify=(response, code, 0))
                self.assertEqual((result["stage"], result["state"], result["failure_code"]),
                                 ("transfer", "blocked", "transfer_failed"))
                self.assertEqual([r["action"] for r in self.requests()], ["outage", "verify"])

    def test_target_timeout_on_the_approved_route_blocks_external_path(self):
        result = self.run_route(outage=(dict(self.control, all_timed_out=True), 0, 0))
        self.assertEqual((result["stage"], result["state"], result["failure_code"]),
                         ("external_path", "blocked", "client_route_timeout"))
        self.assertEqual([r["action"] for r in self.requests()], ["outage"])

    def test_helper_error_leaves_route_unknown(self):
        result = self.run_route(outage=(self.control, 1, 0))
        self.assertEqual(result["failure_code"], "client_route_unknown")
        self.assertEqual([r["action"] for r in self.requests()], ["outage"])

    def test_profile_and_saved_route_must_match_request_contract(self):
        for original, replacement in ((":9443", ":443"), ("192.0.2.1", "192.0.2.2"),
                                      ("type=tcp", "type=xhttp"), ("security=reality", "security=tls"),
                                      ("vless://", "vmess://")):
            with self.subTest(profile_field=original):
                self.template["config"]["profile"] = self.profile.replace(original, replacement)
                self.assertEqual(self.run_route()["failure_code"], "probe_config_invalid")
                self.assertEqual(self.requests(), [])
        self.template["config"]["profile"] = self.profile
        for change in ({"route_ipv4": "::1"}, {"ssh_port": True}):
            with self.subTest(config=change):
                with mock.patch.dict(self.template["config"], change):
                    self.assertEqual(self.run_route()["failure_code"], "probe_config_invalid")
                    self.assertEqual(self.requests(), [])
        for change in ({"server": "::1"}, {"ports": [["udp", 9443]]}):
            with self.subTest(request=change):
                with mock.patch.dict(self.request, change):
                    self.assertEqual(self.run_route()["failure_code"], "probe_config_invalid")
                    self.assertEqual(self.requests(), [])
        self.request["protocol"] = "vless+xhttp"
        self.assertEqual(self.run_route()["failure_code"], "probe_engine_invalid")
        self.assertEqual(self.requests(), [])

    def test_untrusted_helper_is_never_executed(self):
        self.helper.chmod(0o777)
        result = self.run_route(trusted_fixture=False)
        self.assertEqual(result["state"], "unknown")
        self.assertEqual(self.requests(), [])

    def test_helper_requires_root_owned_file_and_trusted_parent(self):
        helper = Path("/fixture/helper")
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        trusted = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
        for info, parent, accepted in (
            (trusted, directory, True),
            (SimpleNamespace(st_uid=1000, st_mode=trusted.st_mode), directory, False),
            (trusted, SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o775), False),
        ):
            with (mock.patch.dict(os.environ, VPNCTLD_SERVERSCAMP_HELPER=str(helper)),
                  mock.patch.object(Path, "is_symlink", return_value=False),
                  mock.patch.object(Path, "resolve", return_value=helper),
                  mock.patch.object(Path, "stat", autospec=True,
                                    side_effect=lambda path: info if path == helper else parent),
                  mock.patch.object(os, "access", return_value=True)):
                self.assertEqual(RUNNER_MODULE.trusted_route_helper(), helper if accepted else None)

    def test_helper_calls_share_the_same_deadline(self):
        with (mock.patch.object(RUNNER_MODULE, "trusted_route_helper", return_value=self.helper),
              mock.patch.object(RUNNER_MODULE, "route_helper_request",
                                side_effect=[self.control, {"ok": True}]) as run,
              redirect_stdout(StringIO())):
            RUNNER_MODULE.run_client_route("192.0.2.1", "vless+reality", [["tcp", 9443]], self.template["config"])
        outage, verify = [call.args[2] for call in run.call_args_list]
        self.assertEqual(outage, verify)
        self.assertLess(RUNNER_MODULE.CLIENT_ROUTE_TIMEOUT, 30)

    def test_control_with_unfinished_helper_times_out(self):
        result = self.run_route(outage=(self.control, 0, 30), budget=1)
        self.assertEqual(result["state"], "unknown")
        self.assertEqual([r["action"] for r in self.requests()], ["outage"])

    def test_control_that_uses_the_budget_does_not_report_a_transfer_failure(self):
        output = StringIO()
        with (mock.patch.object(RUNNER_MODULE, "trusted_route_helper", return_value=self.helper),
              mock.patch.object(RUNNER_MODULE, "route_helper_request", return_value=self.control) as run,
              mock.patch.object(RUNNER_MODULE.time, "monotonic", side_effect=[0, 28]),
              redirect_stdout(output)):
            RUNNER_MODULE.run_client_route("192.0.2.1", "vless+reality", [["tcp", 9443]], self.template["config"])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(json.loads(output.getvalue())["failure_code"], "client_route_deadline")


if __name__ == "__main__":
    unittest.main()
