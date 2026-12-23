import unittest

from matching import plan


class EuropePlannerTests(unittest.TestCase):
    def assert_european_backups_first(self, exits, preferred):
        tail = exits[1:]
        european = [name for name in tail if name in preferred]
        other = [name for name in tail if name not in preferred]
        self.assertEqual(tail, european + other)

    def test_prefers_european_primary_and_orders_european_backups_first(self):
        current = {"e1": {"alice": "us1"}}
        healthy = {"e1": {"us1", "eu1", "us2", "eu2"}}
        busy = {"e1": set()}
        preferred = {"eu1", "eu2"}

        result = plan(current, healthy, busy, {}, preferred=preferred)

        exits = result["e1"]["alice"]
        self.assertEqual(set(exits), healthy["e1"])
        self.assertEqual(len(exits), len(healthy["e1"]))
        self.assertIn(exits[0], preferred)
        self.assert_european_backups_first(exits, preferred)

    def test_maximizes_available_entries_with_unique_exits_including_reserves(self):
        entries = ("e1", "e2", "e3")
        current = {entry: {"alice": None} for entry in entries}
        healthy = {
            "e1": {"eu1"},
            "e2": {"eu1", "eu2"},
            "e3": {"eu2", "eu3"},
        }
        busy = {entry: set() for entry in entries}
        preferred = {"eu1", "eu2", "eu3"}

        result = plan(current, healthy, busy, {}, preferred=preferred)

        all_exits = []
        for entry in entries:
            self.assertIn(entry, result)
            exits = result[entry]["alice"]
            self.assertTrue(exits, f"{entry} should be available")
            all_exits.extend(exits)

        self.assertEqual(len(all_exits), len(set(all_exits)))
        self.assertEqual(set(all_exits), preferred)

    def test_different_accounts_may_share_an_exit(self):
        current = {"e1": {"alice": None, "bob": None}}
        healthy = {"e1": {"eu1"}}
        busy = {"e1": set()}

        result = plan(current, healthy, busy, {}, preferred={"eu1"})

        self.assertEqual(result["e1"]["alice"], ["eu1"])
        self.assertEqual(result["e1"]["bob"], ["eu1"])

    def test_preserves_working_busy_primary_and_replaces_dead_busy_primary(self):
        current = {"e1": {"alice": "us1", "bob": "dead"}}
        healthy = {"e1": {"us1", "us2", "eu1", "eu2"}}
        busy = {"e1": {"alice", "bob"}}
        preferred = {"eu1", "eu2"}

        result = plan(current, healthy, busy, {}, preferred=preferred)

        alice = result["e1"]["alice"]
        bob = result["e1"]["bob"]

        self.assertEqual(alice[0], "us1")
        self.assertEqual(set(alice), healthy["e1"])
        self.assert_european_backups_first(alice, preferred)

        self.assertIn(bob[0], preferred)
        self.assertEqual(set(bob), healthy["e1"])
        self.assert_european_backups_first(bob, preferred)

    def test_preserve_does_not_keep_previous_us_primary_over_available_european(self):
        current = {"e1": {"alice": "us1"}}
        healthy = {"e1": {"us1", "eu1"}}
        busy = {"e1": set()}
        previous = {"e1": {"alice": ["us1", "eu1"]}}
        preferred = {"eu1"}

        result = plan(
            current,
            healthy,
            busy,
            previous,
            preserve=True,
            preferred=preferred,
        )

        exits = result["e1"]["alice"]
        self.assertEqual(exits[0], "eu1")
        self.assertEqual(set(exits), {"us1", "eu1"})

    def test_distributes_scarce_european_reserves_between_entries(self):
        current = {
            "e1": {"alice": "us1"},
            "e2": {"alice": "us2"},
        }
        healthy = {
            "e1": {"us1", "us3", "eu1", "eu2"},
            "e2": {"us2", "us4", "eu1", "eu2"},
        }
        busy = {
            "e1": {"alice"},
            "e2": {"alice"},
        }
        preferred = {"eu1", "eu2"}

        result = plan(current, healthy, busy, {}, preferred=preferred)

        self.assertEqual(result["e1"]["alice"][0], "us1")
        self.assertEqual(result["e2"]["alice"][0], "us2")

        assigned_european = []
        for entry in ("e1", "e2"):
            reserves = result[entry]["alice"][1:]
            european = [name for name in reserves if name in preferred]
            self.assertTrue(european, f"{entry} should receive a European reserve")
            self.assert_european_backups_first(result[entry]["alice"], preferred)
            assigned_european.extend(european)

        self.assertEqual(len(assigned_european), len(set(assigned_european)))
        self.assertEqual(set(assigned_european), preferred)

    def test_falls_back_to_non_european_exits_when_no_europe_is_healthy(self):
        current = {"e1": {"alice": "us1"}}
        healthy = {"e1": {"us1", "us2"}}
        busy = {"e1": set()}

        result = plan(
            current,
            healthy,
            busy,
            {},
            preferred={"eu1", "eu2"},
        )

        self.assertIn("e1", result)
        exits = result["e1"]["alice"]
        self.assertEqual(set(exits), {"us1", "us2"})
        self.assertEqual(len(exits), 2)
        self.assertIn(exits[0], {"us1", "us2"})

    def test_returns_empty_list_when_entry_is_unavailable(self):
        result = plan(
            {"e1": {"alice": None}},
            {"e1": set()},
            {"e1": set()},
            {},
        )

        self.assertEqual(result, {"e1": {"alice": []}})


if __name__ == "__main__":
    unittest.main()
