import copy
import random
import unittest

from matching import plan


def brute_max_primary(entry_names, healthy_for_account):
    """Independent oracle for the maximum number of primary assignments."""
    best = 0
    used = set()

    def walk(index, count):
        nonlocal best
        if index == len(entry_names):
            if count > best:
                best = count
            return
        entry = entry_names[index]
        walk(index + 1, count)
        for exit_name in healthy_for_account[entry]:
            if exit_name in used:
                continue
            used.add(exit_name)
            walk(index + 1, count + 1)
            used.remove(exit_name)

    walk(0, 0)
    return best


class PlanContractTests(unittest.TestCase):
    def assert_valid(self, result, entries, accounts, healthy):
        if isinstance(accounts, dict):
            accounts_by_entry = {
                entry: set(accounts[entry]) for entry in entries
            }
        else:
            accounts_by_entry = {
                entry: set(accounts) for entry in entries
            }
        self.assertEqual(set(result), set(entries))
        for entry in entries:
            self.assertEqual(set(result[entry]), accounts_by_entry[entry])
            for account in accounts_by_entry[entry]:
                values = result[entry][account]
                self.assertIsInstance(values, list)
                self.assertEqual(len(values), len(set(values)))
                self.assertTrue(set(values) <= healthy[entry])
        union_accounts = set().union(*accounts_by_entry.values())
        for account in union_accounts:
            all_values = []
            for entry in entries:
                if account in accounts_by_entry[entry]:
                    all_values.extend(result[entry][account])
            self.assertEqual(len(all_values), len(set(all_values)))

    def test_fifty_two_profiles_balance_and_no_duplicates(self):
        entries = ["a", "b", "c"]
        accounts = [f"p{i:02d}" for i in range(52)]
        exits = {"x", "y", "z"}
        current = {e: {a: None for a in accounts} for e in entries}
        healthy = {e: set(exits) for e in entries}
        busy = {e: set() for e in entries}

        result = plan(current, healthy, busy, {})
        self.assert_valid(result, entries, accounts, healthy)

        for entry in entries:
            counts = {x: 0 for x in exits}
            for account in accounts:
                values = result[entry][account]
                self.assertEqual(len(values), 1)
                counts[values[0]] += 1
            self.assertTrue(all(17 <= count <= 18 for count in counts.values()),
                            (entry, counts))
            self.assertEqual(sum(counts.values()), 52)
        for account in accounts:
            primaries = [result[e][account][0] for e in entries]
            self.assertEqual(len(set(primaries)), 3)

    def test_deterministic_under_dictionary_and_set_reordering(self):
        entries = ["e2", "e1", "e3"]
        accounts = ["u3", "u1", "u2"]
        healthy = {
            "e1": {"x", "y"},
            "e2": {"y", "z"},
            "e3": {"x", "z"},
        }
        current = {
            "e1": {"u1": "x", "u2": None, "u3": "y"},
            "e2": {"u1": "y", "u2": "z", "u3": "y"},
            "e3": {"u1": None, "u2": "z", "u3": "x"},
        }
        busy = {"e1": {"u2"}, "e2": set(), "e3": {"u1", "u3"}}
        previous = {
            "e1": {"u1": ["x", "y"]},
            "e3": {"u2": ["z", "x"]},
        }

        baseline = plan(current, healthy, busy, previous)
        self.assert_valid(baseline, entries, accounts, healthy)
        self.assertEqual(list(baseline), sorted(entries))
        for entry in entries:
            self.assertEqual(list(baseline[entry]), sorted(accounts))

        rng = random.Random(7)
        for _ in range(20):
            shuffled_entries = list(entries)
            rng.shuffle(shuffled_entries)
            shuffled_accounts = list(accounts)
            rng.shuffle(shuffled_accounts)
            cur2 = {
                e: {a: current[e][a] for a in shuffled_accounts}
                for e in shuffled_entries
            }
            healthy2 = {
                e: set(rng.sample(list(healthy[e]), len(healthy[e])))
                for e in shuffled_entries
            }
            busy2 = {
                e: set(rng.sample(list(busy[e]), len(busy[e])))
                for e in shuffled_entries
            }
            prev2 = {
                e: {
                    a: previous[e][a]
                    for a in shuffled_accounts
                    if a in previous[e]
                }
                for e in shuffled_entries
                if e in previous
            }
            self.assertEqual(plan(cur2, healthy2, busy2, prev2), baseline)

    def test_no_greedy_primary_matching_failure(self):
        entries = ["A", "B", "C"]
        accounts = ["p"]
        healthy = {
            "A": {"primary-a", "alternative"},
            "B": {"primary-a"},
            "C": {"primary-a"},
        }
        current = {e: {"p": None} for e in entries}
        busy = {e: set() for e in entries}
        result = plan(current, healthy, busy, {})
        self.assert_valid(result, entries, accounts, healthy)
        primaries = [result[e]["p"][0] for e in entries if result[e]["p"]]
        self.assertEqual(len(primaries), 2)
        self.assertEqual(result["A"]["p"][0], "alternative")
        self.assertEqual(sorted(primaries), ["alternative", "primary-a"])

    def test_deficit_respects_exact_matching(self):
        entries = ["A", "B", "C"]
        accounts = ["p1", "p2"]
        healthy = {
            "A": {"x", "y"},
            "B": {"x"},
            "C": {"x", "y"},
        }
        current = {e: {a: None for a in accounts} for e in entries}
        busy = {e: set() for e in entries}
        result = plan(current, healthy, busy, {})
        self.assert_valid(result, entries, accounts, healthy)
        for account in accounts:
            matched = sum(1 for e in entries if result[e][account])
            self.assertEqual(matched, brute_max_primary(entries, healthy))

    def test_partial_intersection_uses_all_three_entries(self):
        entries = ["A", "B", "C"]
        accounts = ["p"]
        healthy = {
            "A": {"x", "y"},
            "B": {"y", "z"},
            "C": {"y"},
        }
        current = {e: {"p": None} for e in entries}
        result = plan(current, healthy, {e: set() for e in entries}, {})
        self.assert_valid(result, entries, accounts, healthy)
        self.assertEqual([result[e]["p"][0] for e in ("A", "B", "C")],
                         ["x", "z", "y"])

    def test_active_collision_is_resolved_without_duplicate(self):
        entries = ["A", "B", "C"]
        accounts = ["p"]
        healthy = {e: {"x", "y", "z"} for e in entries}
        current = {
            "A": {"p": "x"},
            "B": {"p": "x"},
            "C": {"p": "y"},
        }
        result = plan(current, healthy, {e: set() for e in entries}, {})
        self.assert_valid(result, entries, accounts, healthy)
        primaries = [result[e]["p"][0] for e in entries]
        self.assertEqual(len(set(primaries)), 3)
        preserved = sum(
            1 for e in entries if result[e]["p"][0] == current[e]["p"]
        )
        self.assertEqual(preserved, 2)

    def test_repeat_is_stable(self):
        entries = ["A", "B", "C"]
        accounts = [f"u{i}" for i in range(8)]
        healthy = {e: {"x", "y", "z", "w"} for e in entries}
        current = {e: {a: None for a in accounts} for e in entries}
        busy = {"A": {"u1", "u3"}, "B": {"u2"}, "C": set()}
        first = plan(current, healthy, busy, {})
        current2 = {
            e: {
                a: (first[e][a][0] if first[e][a] else None)
                for a in accounts
            }
            for e in entries
        }
        second = plan(current2, healthy, busy, first)
        self.assertEqual(second, first)
        # Repeated planning with the previous result alone is also stable.
        third = plan(current2, healthy, busy, first)
        self.assertEqual(third, first)

    def test_failure_keeps_other_active_and_return_restores(self):
        entries = ["A", "B", "C"]
        accounts = ["p"]
        all_exits = {"x", "y", "z"}
        initial_healthy = {e: set(all_exits) for e in entries}
        current = {
            "A": {"p": "x"},
            "B": {"p": "y"},
            "C": {"p": "z"},
        }
        before = plan(
            current, initial_healthy, {e: set() for e in entries}, {}
        )
        self.assertEqual(before["A"]["p"][0], "x")
        self.assertEqual(before["B"]["p"][0], "y")
        self.assertEqual(before["C"]["p"][0], "z")

        failed_healthy = {
            "A": {"x"},
            "B": set(),
            "C": {"z"},
        }
        failed_current = {
            "A": {"p": "x"},
            "B": {"p": None},
            "C": {"p": "z"},
        }
        during = plan(
            failed_current, failed_healthy, {e: set() for e in entries}, before
        )
        self.assertEqual(during["A"]["p"][0], "x")
        self.assertEqual(during["C"]["p"][0], "z")
        self.assertEqual(during["B"]["p"], [])
        self.assertEqual(during["A"]["p"].count("y"), 0)
        self.assertEqual(during["C"]["p"].count("y"), 0)

        # While B is failed, do not steal A's active exit when an alternative
        # is available for B.
        alternative_healthy = {
            "A": {"x"},
            "B": {"x", "w"},
            "C": {"z"},
        }
        alternative_current = {
            "A": {"p": "x"},
            "B": {"p": None},
            "C": {"p": "z"},
        }
        alt = plan(
            alternative_current,
            alternative_healthy,
            {e: set() for e in entries},
            before,
        )
        self.assertEqual(alt["A"]["p"][0], "x")
        self.assertEqual(alt["B"]["p"][0], "w")
        self.assertEqual(alt["C"]["p"][0], "z")

        restored_healthy = {
            "A": {"x"},
            "B": {"x", "w", "y"},
            "C": {"z"},
        }
        restored_current = {
            "A": {"p": "x"},
            "B": {"p": None},
            "C": {"p": "z"},
        }
        restored = plan(
            restored_current,
            restored_healthy,
            {e: set() for e in entries},
            before,
        )
        self.assertEqual(restored["A"]["p"][0], "x")
        self.assertEqual(restored["B"]["p"][0], "y")
        self.assertEqual(restored["C"]["p"][0], "z")

    def test_backups_cover_entries_and_keep_previous_preference(self):
        entries = ["A", "B", "C"]
        exits = ["x1", "x2", "x3", "x4", "x5"]
        healthy = {e: set(exits) for e in entries}
        current = {
            "A": {"p": "x1"},
            "B": {"p": "x2"},
            "C": {"p": "x3"},
        }
        previous = {
            "A": {"p": ["x1", "x4", "x5"]},
            "B": {"p": ["x2"]},
            "C": {"p": ["x3"]},
        }
        result = plan(current, healthy, {e: set() for e in entries}, previous)
        self.assert_valid(result, entries, ["p"], healthy)
        covered = sum(1 for e in entries if len(result[e]["p"]) > 1)
        self.assertEqual(covered, 2)
        # One of the two old A reserves is still kept; the other is moved
        # because covering a second entry is more important than stacking both.
        self.assertIn("x4", result["A"]["p"][1:])
        self.assertNotIn("x5", result["A"]["p"][1:])
        self.assertEqual(
            result["A"]["p"][1:] + result["B"]["p"][1:]
            + result["C"]["p"][1:],
            ["x4", "x5"],
        )

    def test_backups_redistribute_when_pool_changes(self):
        entries = ["A", "B"]
        accounts = ["p"]
        current = {
            "A": {"p": "a"},
            "B": {"p": "b"},
        }
        full_healthy = {"A": {"a", "b", "c"}, "B": {"a", "b", "c"}}
        first = plan(current, full_healthy, {e: set() for e in entries}, {})
        self.assertEqual(first["A"]["p"][0], "a")
        self.assertEqual(first["B"]["p"][0], "b")
        self.assert_valid(first, entries, accounts, full_healthy)

        # A's active exit is gone; B's active exit must stay, and A takes the
        # next free exit instead of taking B's active binding.
        shrunk_healthy = {"A": {"b", "c"}, "B": {"a", "b", "c"}}
        second = plan(current, shrunk_healthy, {e: set() for e in entries}, first)
        self.assertEqual(second["B"]["p"][0], "b")
        self.assertEqual(second["A"]["p"][0], "c")
        self.assertEqual(second["B"]["p"][1:], ["a"])
        self.assert_valid(second, entries, accounts, shrunk_healthy)

        # Shrink further: no stale backup exit may survive.
        tiny_healthy = {"A": {"c"}, "B": {"b", "c"}}
        third = plan(current, tiny_healthy, {e: set() for e in entries}, second)
        self.assertEqual(third["A"]["p"], ["c"])
        self.assertEqual(third["B"]["p"], ["b"])
        self.assert_valid(third, entries, accounts, tiny_healthy)

    def test_random_constraints_and_oracle(self):
        rng = random.Random(1234)
        for _ in range(35):
            count = rng.randint(1, 3)
            entries = [f"e{i}" for i in range(count)]
            accounts = [f"u{i}" for i in range(rng.randint(1, 5))]
            exit_pool = [f"x{i}" for i in range(rng.randint(1, 5))]
            healthy = {}
            current = {}
            busy = {}
            previous = {}
            for entry in entries:
                subset = [x for x in exit_pool if rng.random() < 0.65]
                healthy[entry] = set(subset)
                current[entry] = {}
                for account in accounts:
                    if rng.random() < 0.25:
                        current[entry][account] = None
                    else:
                        current[entry][account] = rng.choice(exit_pool)
                busy[entry] = {
                    a for a in accounts if rng.random() < 0.35
                }
                previous[entry] = {}
                for account in accounts:
                    if rng.random() < 0.4:
                        values = rng.sample(
                            exit_pool,
                            rng.randint(0, min(2, len(exit_pool))),
                        )
                        previous[entry][account] = values

            result = plan(current, healthy, busy, previous)
            self.assert_valid(result, entries, accounts, healthy)
            for account in accounts:
                for entry in entries:
                    matched = sum(
                        1 for e in entries if result[e][account]
                    )
                    expected = brute_max_primary(
                        entries,
                        {e: healthy[e] for e in entries},
                    )
                    self.assertEqual(matched, expected)

                # Re-running with applied primaries and previous output is stable.
                applied_current = {
                    e: {
                        a: (
                            result[e][a][0]
                            if result[e][a]
                            else None
                        )
                        for a in accounts
                    }
                    for e in entries
                }
                repeated = plan(applied_current, healthy, busy, result)
                self.assertEqual(repeated, result)

    def test_different_account_sets_use_union_without_adding_or_dropping(self):
        entries = ["E1", "E2", "E3"]
        accounts_by_entry = {
            "E1": {"a", "b", "c"},
            "E2": {"b", "c", "d"},
            "E3": {"a", "d", "e"},
        }
        healthy = {
            "E1": {"x", "y"},
            "E2": {"x", "y", "z"},
            "E3": {"z", "w"},
        }
        current = {
            entry: {account: None for account in accounts_by_entry[entry]}
            for entry in entries
        }
        busy = {
            "E1": {"a"},
            "E2": set(),
            "E3": {"e"},
        }
        result = plan(current, healthy, busy, {})
        self.assert_valid(result, entries, accounts_by_entry, healthy)
        self.assertEqual(
            set(result["E1"]), accounts_by_entry["E1"]
        )
        # Each account is matched on every entry where it exists and an exit
        # is available; per-account disjointness only spans those entries.
        for entry in entries:
            for account in accounts_by_entry[entry]:
                self.assertTrue(result[entry][account])
        self.assertIn(result["E1"]["a"][0], healthy["E1"])
        self.assertIn(result["E3"]["a"][0], healthy["E3"])
        self.assertNotEqual(result["E1"]["a"][0], result["E3"]["a"][0])
        # Accounts unique to one entry stay on that entry and are still planned.
        self.assertEqual(result["E3"]["e"][0], "w")
        # Union-absent accounts are never invented on other entries.
        self.assertNotIn("e", result["E1"])
        self.assertNotIn("d", result["E1"])
        self.assertNotIn("c", result["E3"])

        applied = {
            entry: {
                account: (
                    result[entry][account][0]
                    if result[entry][account]
                    else None
                )
                for account in accounts_by_entry[entry]
            }
            for entry in entries
        }
        repeated = plan(applied, healthy, busy, result)
        self.assertEqual(repeated, result)

    def test_active_binding_wins_over_free_duplicate(self):
        entries = ["A", "B"]
        accounts = ["p"]
        healthy = {"A": {"x", "y"}, "B": {"x", "y"}}
        current = {"A": {"p": "x"}, "B": {"p": "x"}}
        busy = {"A": {"p"}, "B": set()}
        result = plan(current, healthy, busy, {})
        self.assert_valid(result, entries, accounts, healthy)
        self.assertEqual(result["A"]["p"][0], "x")
        self.assertEqual(result["B"]["p"][0], "y")

    def test_returning_exit_gets_share_of_free_profiles(self):
        entries = ["E"]
        accounts = [f"u{i:02d}" for i in range(30)]
        busy_accounts = set(accounts[:10])
        healthy_before = {"E": {"x", "y"}}
        busy = {"E": set(busy_accounts)}
        current0 = {"E": {account: None for account in accounts}}
        first = plan(current0, healthy_before, busy, {})
        self.assert_valid(first, entries, accounts, healthy_before)
        # Simulate applying the first plan as current state.
        current1 = {
            "E": {
                account: first["E"][account][0]
                for account in accounts
            }
        }
        healthy_after = {"E": {"x", "y", "z"}}
        second = plan(current1, healthy_after, busy, first)
        self.assert_valid(second, entries, accounts, healthy_after)

        # Active profiles keep their exact bindings.
        for account in busy_accounts:
            self.assertEqual(second["E"][account][0], current1["E"][account])
        # The returned exit receives a fair share of the free profiles.
        z_holders = {
            account
            for account in accounts
            if second["E"][account][0] == "z"
        }
        self.assertTrue(z_holders <= set(accounts) - busy_accounts)
        self.assertTrue(5 <= len(z_holders) <= 8, len(z_holders))
        # And most free profiles are not needlessly shuffled.
        changed_free = {
            account
            for account in accounts
            if account not in busy_accounts
            and second["E"][account][0] != current1["E"][account]
        }
        self.assertLessEqual(len(changed_free), 12)

        # Repeating with the new state does not change anything.
        current2 = {
            "E": {
                account: second["E"][account][0]
                for account in accounts
            }
        }
        third = plan(current2, healthy_after, busy, second)
        self.assertEqual(third, second)

    def test_inputs_are_not_mutated(self):
        current = {"A": {"p": "x"}, "B": {"p": None}}
        healthy = {"A": {"x", "y"}, "B": {"x", "y"}}
        busy = {"A": {"p"}, "B": set()}
        previous = {"A": {"p": ["x", "y"]}}
        snapshot = copy.deepcopy((current, healthy, busy, previous))
        plan(current, healthy, busy, previous)
        self.assertEqual((current, healthy, busy, previous), snapshot)

    def test_invalid_input_is_rejected(self):
        base_current = {"A": {"p": None}}
        base_healthy = {"A": {"x"}}
        base_busy = {"A": set()}

        bad_cases = [
            (
                {"A": {}, "B": {}, "C": {}, "D": {}},
                {"A": set(), "B": set(), "C": set(), "D": set()},
                {"A": set(), "B": set(), "C": set(), "D": set()},
                {},
            ),
            (
                {"": {"p": None}},
                {"": {"x"}},
                {"": set()},
                {},
            ),
            (
                {"A": {"p": ""}},
                base_healthy,
                base_busy,
                {},
            ),
            (
                {"A": {"p": None}, "B": []},
                {"A": {"x"}, "B": {"x"}},
                {"A": set(), "B": set()},
                {},
            ),
            (
                base_current,
                {"A": ["x"]},
                base_busy,
                {},
            ),
            (
                base_current,
                {"B": {"x"}},
                base_busy,
                {},
            ),
            (
                base_current,
                base_healthy,
                {"A": {"unknown"}},
                {},
            ),
            (
                base_current,
                base_healthy,
                base_busy,
                {"A": {"p": "x"}},
            ),
            (
                base_current,
                base_healthy,
                base_busy,
                {"A": {"p": ["x", "x"]}},
            ),
            (
                base_current,
                base_healthy,
                base_busy,
                {"A": {"p": ["x", 1]}},
            ),
        ]
        for current, healthy, busy, previous in bad_cases:
            with self.subTest(current=current, healthy=healthy,
                              busy=busy, previous=previous):
                with self.assertRaises(ValueError):
                    plan(current, healthy, busy, previous)


if __name__ == "__main__":
    unittest.main()
