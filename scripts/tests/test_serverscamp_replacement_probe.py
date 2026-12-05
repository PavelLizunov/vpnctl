import importlib.util
import pathlib
import socket
import unittest
from unittest.mock import patch


PATH = pathlib.Path(__file__).resolve().parents[1] / "serverscamp-replacement-probe.py"
SPEC = importlib.util.spec_from_file_location("serverscamp_probe", PATH)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

PROFILE = "vless://11111111-1111-4111-8111-111111111111@vpn.example:8443"


class ReplacementProbeTest(unittest.TestCase):
    def test_websocket_routes_to_candidate_without_changing_tls_identity(self):
        config = probe.xray_profile(
            PROFILE + "?type=ws&security=tls&sni=vpn.example&host=vpn.example&path=%2Ftest",
            "203.0.113.11", 5454,
        )
        outbound = config["outbounds"][0]
        self.assertEqual(outbound["settings"]["vnext"][0]["address"], "203.0.113.11")
        self.assertEqual(outbound["streamSettings"]["tlsSettings"]["serverName"], "vpn.example")
        self.assertEqual(outbound["streamSettings"]["wsSettings"]["host"], "vpn.example")
        self.assertNotIn("allowInsecure", outbound["streamSettings"]["tlsSettings"])
        self.assertEqual(config["inbounds"][0]["listen"], "127.0.0.1")

    def test_reality_keeps_the_transport_and_sni_for_all_probes(self):
        for transport in ("tcp", "xhttp"):
            with self.subTest(transport=transport):
                config = probe.xray_profile(
                    PROFILE + f"?type={transport}&security=reality&sni=front.example&pbk=fixture",
                    "203.0.113.11", 5454,
                )
                settings = config["outbounds"][0]["streamSettings"]
                self.assertEqual(settings["network"], transport)
                self.assertEqual(settings["realitySettings"]["serverName"], "front.example")

    def test_dns_resume_does_not_patch_the_record_twice(self):
        suite = self.make_probe()
        old = {"id": "a" * 32, "content": "203.0.113.10"}
        new = {"id": old["id"], "content": "203.0.113.11", "name": "vpn.example"}
        request = {"domain": "vpn.example", "old_ip": old["content"], "ip": new["content"]}
        results = [(socket.AF_INET, 0, 0, "", (new["content"], 0))]
        with patch.object(suite, "record", side_effect=[old, new, new, new]), \
             patch.object(suite, "cloudflare", return_value=new) as modify, \
             patch.object(probe.socket, "getaddrinfo", return_value=results):
            suite.publish_dns(request)
            suite.publish_dns(request)
        modify.assert_called_once_with("PATCH", "/" + old["id"], {"content": new["content"]})

    def test_dns_operation_refuses_to_overwrite_an_unexpected_current_address(self):
        suite = self.make_probe()
        request = {"domain": "vpn.example", "old_ip": "203.0.113.10", "ip": "203.0.113.11"}
        with patch.object(suite, "record", return_value={"content": "203.0.113.90"}), \
             patch.object(suite, "cloudflare") as modify, self.assertRaises(ValueError):
            suite.publish_dns(request)
        modify.assert_not_called()

    def test_lost_dns_write_response_reconciles_existing_candidate_address(self):
        suite = self.make_probe()
        previous = {"id": "a" * 32, "content": "203.0.113.10"}
        target = {"id": previous["id"], "content": "203.0.113.11"}
        records = [previous, target, target, target]
        request = {"domain": "vpn.example", "old_ip": previous["content"], "ip": target["content"]}
        answers = [(socket.AF_INET, 0, 0, "", (target["content"], 0))]
        with patch.object(suite, "record", side_effect=records), \
             patch.object(suite, "cloudflare", side_effect=TimeoutError) as modify, \
             patch.object(probe.socket, "getaddrinfo", return_value=answers):
            with self.assertRaises(TimeoutError):
                suite.publish_dns(request)
            self.assertEqual(suite.dns_address(request), {"ip": target["content"]})
            suite.publish_dns(request)
        modify.assert_called_once_with("PATCH", "/" + previous["id"], {"content": target["content"]})

    def test_one_slot_removes_old_dns_and_recreates_it_only_for_candidate(self):
        suite = self.make_probe()
        domain = "vpn.example"
        record = {"id": "a" * 32, "ip": "203.0.113.10", "ttl": 120,
                  "comment": "fixture", "tags": ["service:vpn"]}
        old = {"id": record["id"], "content": record["ip"]}
        new = {"id": "b" * 32, "content": "203.0.113.11"}
        with patch.object(suite, "record", side_effect=[old, None, None, None, None, None, new, new, new]), \
             patch.object(suite, "cloudflare") as modify, \
             patch.object(suite, "wait_dns") as wait:
            suite.suspend_dns({"domain": domain, "record": record})
            suite.suspend_dns({"domain": domain, "record": record})
            request = {"domain": domain, "old_ip": None, "ip": new["content"], "suspended_record": record}
            suite.publish_dns(request)
            suite.publish_dns(request)
        self.assertEqual([call.args for call in modify.call_args_list], [
            ("DELETE", "/" + old["id"]),
            ("POST", "", {"name": domain, "type": "A", "content": new["content"],
                          "proxied": False, "ttl": 120, "comment": "fixture", "tags": ["service:vpn"]}),
        ])
        self.assertEqual([call.args[1] for call in wait.call_args_list],
                         [set(), set(), {new["content"]}, {new["content"]}])

    def test_withdrawal_of_candidate_record_is_verified_and_safe_to_resume(self):
        suite = self.make_probe()
        candidate = {"id": "b" * 32, "content": "203.0.113.11"}
        request = {"domain": "vpn.example", "ip": candidate["content"]}
        with patch.object(suite, "record", side_effect=[candidate, None, None, None, None]), \
             patch.object(suite, "cloudflare") as modify, \
             patch.object(suite, "wait_dns") as wait:
            suite.withdraw_candidate_dns(request)
            suite.withdraw_candidate_dns(request)
        modify.assert_called_once_with("DELETE", "/" + candidate["id"])
        self.assertEqual([call.args for call in wait.call_args_list],
                         [("vpn.example", set()), ("vpn.example", set())])

    def test_published_websocket_probe_dials_the_public_dns_name(self):
        config = probe.xray_profile(
            PROFILE + "?type=ws&security=tls&sni=vpn.example&host=vpn.example",
            "203.0.113.11", 5454, published=True,
        )
        outbound = config["outbounds"][0]
        self.assertEqual(outbound["settings"]["vnext"][0]["address"], "vpn.example")

    def test_mismatched_control_egress_fails_preflight(self):
        suite = self.make_probe()
        with patch.object(suite, "egress", return_value="198.51.100.11"), self.assertRaises(ValueError):
            suite.control()

    def test_outage_requires_a_positive_control_before_testing_ports(self):
        suite = self.make_probe()
        suite.config["outage_probe"] = True
        request = {"ip": "203.0.113.10", "ssh_port": 22, "vpn_ports": [443, 8443]}
        with patch.object(suite, "control", side_effect=ValueError), \
             patch.object(probe.socket, "create_connection") as connect, self.assertRaises(ValueError):
            suite.outage(request)
        connect.assert_not_called()

    def test_outage_distinguishes_all_timeouts_from_a_tcp_refusal(self):
        suite = self.make_probe()
        suite.config["outage_probe"] = True
        request = {"ip": "203.0.113.10", "ssh_port": 22, "vpn_ports": [443, 8443, 9443, 10443]}
        with patch.object(suite, "control"), \
             patch.object(probe.socket, "create_connection", side_effect=TimeoutError) as connect:
            self.assertEqual(suite.outage(request), {
                "control_ok": True, "route_ipv4": "198.51.100.10", "all_timed_out": True,
            })
        self.assertEqual({call.args[0][1] for call in connect.call_args_list}, {22, 443, 8443, 9443, 10443})

        def mixed(address, timeout):
            if address[1] == 10443:
                raise ConnectionRefusedError
            raise TimeoutError

        with patch.object(suite, "control"), \
             patch.object(probe.socket, "create_connection", side_effect=mixed):
            self.assertEqual(suite.outage(request), {
                "control_ok": True, "route_ipv4": "198.51.100.10", "all_timed_out": False,
            })

    def test_outage_is_denied_on_an_unconfigured_control_runner(self):
        suite = self.make_probe()
        with patch.object(suite, "control") as control, self.assertRaises(ValueError):
            suite.outage({"ip": "203.0.113.10", "ssh_port": 22, "vpn_ports": [443]})
        control.assert_not_called()

    @staticmethod
    def make_probe():
        return probe.Probe({"client_ipv4": "198.51.100.10", "egress_url": "https://egress.example/"})


if __name__ == "__main__":
    unittest.main()
