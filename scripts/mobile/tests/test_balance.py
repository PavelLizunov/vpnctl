import itertools
import random
import unittest

from balance import plan


BLOCK = "BLOCK"


def canonical(healthy):
    owner = {}
    valid = set()
    for server in sorted(healthy):
        raw = healthy[server]
        if isinstance(raw, str):
            raw = [raw]
        elif not isinstance(raw, (list, tuple, set, frozenset)):
            continue
        for tag in sorted({tag for tag in raw if isinstance(tag, str)}):
            valid.add(tag)
            if tag not in owner:
                owner[tag] = server
    return owner, valid


def server_counts(result, owner):
    counts = {}
    for tag in result.values():
        server = owner[tag]
        counts[server] = counts.get(server, 0) + 1
    return counts


def min_balanced_moves(old_counts, total):
    k = len(old_counts)
    q, extra = divmod(total, k)
    best = total
    for raised in itertools.combinations(range(k), extra):
        raised = set(raised)
        target = [q + 1 if i in raised else q for i in range(k)]
        kept = sum(min(old_counts[i], target[i]) for i in range(k))
        best = min(best, total - kept)
    return best


class PlanTests(unittest.TestCase):
    def test_empty_current_and_all_broken(self):
        self.assertEqual(plan({}, {"s1": ["a"]}, set(), "seed", BLOCK), {})
        current = {"u1": "a", "u2": "old", "u3": BLOCK}
        healthy = {"s1": [], "s2": []}
        result = plan(current, healthy, {"u1"}, "seed", BLOCK)
        self.assertEqual(result, {slot: BLOCK for slot in current})
        self.assertEqual(
            plan(current, {}, {"u1"}, "seed", BLOCK),
            {slot: BLOCK for slot in current},
        )

    def test_only_healthy_tags_and_server_balance(self):
        current = {"u%02d" % i: "dead" for i in range(10)}
        healthy = {
            "s2": ["d"],
            "s1": ["a", "b", "c"],
            "empty": [],
        }
        result = plan(current, healthy, set(), "balance-seed", BLOCK)
        owner, valid = canonical(healthy)
        self.assertEqual(set(result), set(current))
        self.assertTrue(set(result.values()) <= valid)
        counts = server_counts(result, owner)
        self.assertLessEqual(max(counts.values()) - min(counts.values()), 1)
        self.assertEqual(counts["s1"], 5)
        self.assertEqual(counts["s2"], 5)
        self.assertNotIn(BLOCK, result.values())

    def test_one_server_with_many_protocols_is_one_server(self):
        current = {"u%d" % i: "dead" for i in range(9)}
        healthy = {"many": ["p1", "p2", "p3"], "one": ["q"]}
        result = plan(current, healthy, set(), "protocols", BLOCK)
        owner, _ = canonical(healthy)
        counts = server_counts(result, owner)
        self.assertEqual(sorted(counts.values()), [4, 5])
        self.assertTrue(set(result.values()) <= {"p1", "p2", "p3", "q"})

    def test_busy_healthy_is_immutable_even_when_overloaded(self):
        current = {"u%d" % i: ("a" if i < 8 else "dead") for i in range(10)}
        busy = {"u%d" % i for i in range(8)}
        healthy = {"s1": ["a"], "s2": ["b"], "s3": ["c"]}
        result = plan(current, healthy, busy, "fixed", BLOCK)
        owner, _ = canonical(healthy)
        for i in range(8):
            self.assertEqual(result["u%d" % i], "a")
        counts = server_counts(result, owner)
        self.assertEqual(counts, {"s1": 8, "s2": 1, "s3": 1})

    def test_busy_without_route_goes_to_least_active_servers(self):
        current = {"u%d" % i: "dead" for i in range(10)}
        busy = {"u0", "u1", "u2", "u3"}
        healthy = {"s1": ["a"], "s2": ["b"], "s3": ["c"]}
        result = plan(current, healthy, busy, "urgent", BLOCK)
        owner, _ = canonical(healthy)
        busy_counts = {}
        for slot in busy:
            server = owner[result[slot]]
            busy_counts[server] = busy_counts.get(server, 0) + 1
        values = [busy_counts.get("s%d" % i, 0) for i in (1, 2, 3)]
        self.assertLessEqual(max(values) - min(values), 1)
        self.assertEqual(sorted(values), [1, 1, 2])

    def test_equal_share_prefers_less_active_server(self):
        current = {
            "u0": "a",
            "u1": "dead",
            "u2": "dead",
            "u3": "dead",
            "u4": "dead",
        }
        healthy = {"s1": ["a"], "s2": ["b"]}
        result = plan(current, healthy, {"u0"}, "active-tie", BLOCK)
        owner, _ = canonical(healthy)
        counts = server_counts(result, owner)
        self.assertEqual(counts, {"s1": 2, "s2": 3})

    def test_minimal_moves_beats_unneeded_active_tie_extra(self):
        current = {
            "b1": "a",
            "b2": "b",
            "f1": "a",
            "f2": "b",
        }
        busy = {"b1", "b2"}
        healthy = {"s1": ["a"], "s2": ["b"], "s3": ["c"]}
        result = plan(current, healthy, busy, "moves", BLOCK)
        self.assertEqual(result["b1"], "a")
        self.assertEqual(result["b2"], "b")
        moved = int(result["f1"] != current["f1"]) + int(
            result["f2"] != current["f2"]
        )
        self.assertEqual(moved, 1)
        owner, _ = canonical(healthy)
        counts = server_counts(result, owner)
        self.assertLessEqual(max(counts.values()) - min(counts.values()), 1)

    def test_unknown_busy_and_colliding_tags_are_safe(self):
        current = {"a": "x", "b": "dead", "c": "BLOCK"}
        healthy = {"s1": ["x", "y"], "s2": ["x"]}
        busy = {"ghost", "a", "b"}
        result = plan(current, healthy, busy, "collision", BLOCK)
        self.assertEqual(set(result), set(current))
        self.assertTrue(set(result.values()) <= {"x", "y"})
        self.assertEqual(result["a"], "x")
        self.assertEqual(
            plan(result, healthy, busy, "collision", BLOCK),
            result,
        )

    def test_seed_determinism_and_distinction(self):
        current = {"u%d" % i: "dead" for i in range(8)}
        healthy = {"s1": ["a1", "a2", "a3"], "s2": ["b1", "b2"]}
        first = plan(current, healthy, set(), "seed-7", BLOCK)
        again = plan(current, healthy, set(), "seed-7", BLOCK)
        self.assertEqual(first, again)
        variants = {
            tuple(sorted(plan(current, healthy, set(), "seed-%d" % i, BLOCK).items()))
            for i in range(8)
        }
        self.assertGreater(len(variants), 1)

    def test_order_invariance(self):
        current = {"u%d" % i: "old" for i in range(12)}
        healthy = {"s1": ["a", "b"], "s2": ["c", "d"], "s3": ["e"]}
        busy = {"u0", "u3", "u8"}
        expected = plan(current, healthy, busy, "order", BLOCK)

        reversed_current = dict(reversed(list(current.items())))
        reordered_healthy = {
            "s3": ["e"],
            "s1": list(reversed(healthy["s1"])),
            "s2": list(reversed(healthy["s2"])),
        }
        reordered_healthy["s1"].append("a")
        reordered_busy = ["u8", "u0", "u3"]
        actual = plan(
            reversed_current,
            reordered_healthy,
            reordered_busy,
            "order",
            BLOCK,
        )
        self.assertEqual(actual, expected)
        self.assertEqual(list(actual), list(expected))

    def test_drop_keeps_every_working_slot_and_return_is_minimal(self):
        healthy = {
            "s1": ["a"],
            "s2": ["b"],
            "s3": ["c"],
        }
        for n in (5, 10, 18, 29):
            initial = {"u%d" % i: "dead" for i in range(n)}
            base = plan(initial, healthy, set(), "base-%d" % n, BLOCK)
            owner, _ = canonical(healthy)
            for dropped in healthy:
                remaining = {
                    server: tags
                    for server, tags in healthy.items()
                    if server != dropped
                }
                remaining_tags = {tags[0] for tags in remaining.values()}
                dropped_result = plan(
                    base,
                    remaining,
                    set(),
                    "drop-%d-%s" % (n, dropped),
                    BLOCK,
                )
                for slot, tag in base.items():
                    if tag in remaining_tags:
                        self.assertEqual(
                            dropped_result[slot],
                            tag,
                            "working slot moved when %s dropped" % dropped,
                        )
                counts = server_counts(dropped_result, owner)
                self.assertLessEqual(
                    max(counts.values()) - min(counts.values()), 1
                )

                returned = plan(
                    dropped_result,
                    healthy,
                    set(),
                    "return-%d-%s" % (n, dropped),
                    BLOCK,
                )
                new_counts = server_counts(returned, owner)
                self.assertLessEqual(
                    max(new_counts.values()) - min(new_counts.values()), 1
                )
                moved = sum(
                    returned[slot] != dropped_result[slot]
                    for slot in dropped_result
                )
                old_counts = [counts.get("s%d" % i, 0) for i in (1, 2, 3)]
                self.assertEqual(
                    moved,
                    min_balanced_moves(old_counts, n),
                    "non-minimal movements on return for n=%d, drop=%s"
                    % (n, dropped),
                )

    def test_random_transitions_invariants_and_idempotence(self):
        rng = random.Random(20261223)
        for case in range(120):
            n = rng.randint(0, 45)
            k = rng.randint(1, 6)
            servers = ["srv%d" % i for i in range(k)]
            healthy = {}
            all_tags = []
            for server in servers:
                tags = [
                    "%s-p%d" % (server, j)
                    for j in range(rng.randint(0, 4))
                ]
                if rng.random() < 0.15:
                    tags = []
                healthy[server] = tags
                all_tags.extend(tags)
            if len(servers) > 1 and rng.random() < 0.25 and all_tags:
                target = rng.choice(servers)
                healthy[target].append(rng.choice(all_tags))
                if rng.random() < 0.5:
                    healthy[target].append(rng.choice(all_tags))

            slots = ["u%02d" % i for i in range(n)]
            all_valid = sorted({tag for tags in healthy.values() for tag in tags})
            current = {}
            for slot in slots:
                roll = rng.random()
                if all_valid and roll < 0.45:
                    current[slot] = rng.choice(all_valid)
                elif roll < 0.60:
                    current[slot] = BLOCK
                elif roll < 0.75:
                    current[slot] = "gone-%d" % rng.randint(0, 4)
                else:
                    current[slot] = rng.choice(all_tags or ["old"])
            busy = {slot for slot in slots if rng.random() < 0.30}
            if rng.random() < 0.10:
                busy.add("ghost-slot")
            seed = "case-%d-%d" % (case, rng.randint(0, 100000))

            result = plan(current, healthy, busy, seed, BLOCK)
            self.assertEqual(set(result), set(current))
            self.assertEqual(list(result), sorted(current))

            owner, valid = canonical(healthy)
            if not valid:
                self.assertTrue(all(tag == BLOCK for tag in result.values()))
            else:
                self.assertTrue(set(result.values()) <= valid)
            for slot in busy & set(current):
                if current[slot] in valid:
                    self.assertEqual(result[slot], current[slot])

            if valid:
                counts = server_counts(result, owner)
                busy_counts = {}
                for slot, tag in result.items():
                    if slot in busy:
                        server = owner[tag]
                        busy_counts[server] = busy_counts.get(server, 0) + 1
                for hi, hi_count in counts.items():
                    for lo, lo_count in counts.items():
                        if hi_count > lo_count + 1:
                            self.assertEqual(
                                busy_counts.get(hi, 0),
                                hi_count,
                                "unforced imbalance in case %d: %r"
                                % (case, counts),
                            )

            self.assertEqual(
                plan(result, healthy, busy, seed, BLOCK),
                result,
                "not idempotent in case %d" % case,
            )

            order_rng = random.Random(case)
            items = list(current.items())
            order_rng.shuffle(items)
            healthy_alt = {}
            healthy_keys = list(healthy)
            order_rng.shuffle(healthy_keys)
            for server in healthy_keys:
                tags = list(healthy[server])
                order_rng.shuffle(tags)
                healthy_alt[server] = tags
            busy_alt = list(busy)
            order_rng.shuffle(busy_alt)
            self.assertEqual(
                plan(dict(items), healthy_alt, busy_alt, seed, BLOCK),
                result,
                "order changed result in case %d" % case,
            )


if __name__ == "__main__":
    unittest.main()
