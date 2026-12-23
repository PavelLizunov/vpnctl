"""Deterministic shared-exit planner for up to three VPN entries.

The planner is intentionally self-contained and uses only the Python standard
library.  It returns, for every entry and account, a list of allowed exits:
the first element is the primary exit and the remaining elements are reserves.
"""

from __future__ import annotations


class _PlanError(ValueError):
    """Raised when planner input does not match the public contract."""


def _name(value, what):
    if not isinstance(value, str) or value == "":
        raise _PlanError(f"{what} must be a non-empty string")
    return value


def _normalize(current, healthy, busy, previous):
    if not isinstance(current, dict):
        raise _PlanError("current must be a dict")
    if len(current) > 3:
        raise _PlanError("at most three entries are supported")

    entries = []
    for entry in current:
        _name(entry, "entry")
        entries.append(entry)

    normalized_current = {}
    accounts = set()
    for entry in entries:
        row = current[entry]
        if not isinstance(row, dict):
            raise _PlanError("current[entry] must be a dict")
        new_row = {}
        for account, exit_name in row.items():
            _name(account, "account")
            if exit_name is not None:
                _name(exit_name, "current exit")
            new_row[account] = exit_name
        accounts.update(new_row)
        normalized_current[entry] = new_row

    if not isinstance(healthy, dict) or set(healthy) != set(entries):
        raise _PlanError("healthy must map exactly the entries to exit sets")
    normalized_healthy = {}
    for entry in entries:
        values = healthy[entry]
        if not isinstance(values, (set, frozenset)):
            raise _PlanError("healthy[entry] must be a set")
        new_values = set()
        for exit_name in values:
            new_values.add(_name(exit_name, "healthy exit"))
        normalized_healthy[entry] = new_values

    if not isinstance(busy, dict) or set(busy) != set(entries):
        raise _PlanError("busy must map exactly the entries to account sets")
    normalized_busy = {}
    for entry in entries:
        values = busy[entry]
        if not isinstance(values, (set, frozenset)):
            raise _PlanError("busy[entry] must be a set")
        new_values = set()
        for account in values:
            _name(account, "busy account")
            if account not in normalized_current[entry]:
                raise _PlanError("busy contains an unknown account for the entry")
            new_values.add(account)
        normalized_busy[entry] = new_values

    if not isinstance(previous, dict):
        raise _PlanError("previous must be a dict")
    normalized_previous = {entry: {} for entry in entries}
    for entry, row in previous.items():
        _name(entry, "previous entry")
        if not isinstance(row, dict):
            raise _PlanError("previous[entry] must be a dict")
        checked_row = {}
        for account, exits in row.items():
            _name(account, "previous account")
            if not isinstance(exits, list):
                raise _PlanError("previous[entry][account] must be a list")
            seen = set()
            checked = []
            for exit_name in exits:
                _name(exit_name, "previous exit")
                if exit_name in seen:
                    raise _PlanError("previous exit list contains a duplicate")
                seen.add(exit_name)
                checked.append(exit_name)
            checked_row[account] = checked
        # Previous state may contain entries/accounts that no longer exist.
        if entry in normalized_previous:
            normalized_previous[entry] = checked_row

    return (
        sorted(entries),
        sorted(accounts),
        normalized_current,
        normalized_healthy,
        normalized_busy,
        normalized_previous,
    )


def _assign_backups(matched_primary, all_healthy, previous_backups, offset=0):
    """Assign every leftover exit as a reserve, maximizing covered entries."""
    matched_entries = sorted(matched_primary)
    if not matched_entries:
        return {}, 0, 0

    offset %= len(matched_entries)
    matched_entries = matched_entries[offset:] + matched_entries[:offset]
    used = set(matched_primary.values())
    union_exits = set()
    for exits in all_healthy.values():
        union_exits.update(exits)
    leftover = sorted(union_exits - used)

    assignable = []
    for exit_name in leftover:
        eligible = [
            index
            for index, entry in enumerate(matched_entries)
            if exit_name in all_healthy[entry]
        ]
        if eligible:
            assignable.append((exit_name, eligible))

    # State: covered-entry mask -> (previous hits, chosen entry indexes).
    # Every eligible leftover exit is assigned to exactly one entry.
    states = {0: (0, ())}
    for exit_name, eligible in assignable:
        next_states = {}
        for mask, (hits, path) in states.items():
            for index in eligible:
                entry = matched_entries[index]
                new_hits = hits + (
                    1 if exit_name in previous_backups.get(entry, set()) else 0
                )
                new_mask = mask | (1 << index)
                new_path = path + (index,)
                old = next_states.get(new_mask)
                new_key = (new_hits, tuple(-value for value in new_path))
                if old is None:
                    next_states[new_mask] = (new_hits, new_path)
                else:
                    old_key = (old[0], tuple(-value for value in old[1]))
                    if new_key > old_key:
                        next_states[new_mask] = (new_hits, new_path)
        states = next_states

    _best_mask, best_value = max(
        states.items(),
        key=lambda item: (
            item[0].bit_count(),
            item[1][0],
            tuple(-value for value in item[1][1]),
        ),
    )
    best_hits, best_path = best_value

    assignment = {}
    for (exit_name, _), index in zip(assignable, best_path):
        assignment[exit_name] = matched_entries[index]

    backups = {entry: [] for entry in matched_entries}
    for exit_name in sorted(assignment):
        backups[assignment[exit_name]].append(exit_name)

    coverage = sum(1 for entry in matched_entries if backups[entry])
    return backups, coverage, best_hits


def _candidate_exits(entry, exits, current_exit, previous_primary, score_edge):
    ordered = sorted(
        exits,
        key=lambda exit_name: (
            tuple(-value for value in score_edge(entry, exit_name)),
            exit_name,
        ),
    )
    # With at most three entries, only a handful of best edges can matter for
    # the additive primary score.  Keep a generous set for small pools.
    if len(ordered) <= 12:
        return ordered
    kept = ordered[:8]
    kept_set = set(kept)
    for exit_name in (current_exit, previous_primary):
        if exit_name is not None and exit_name in exits and exit_name not in kept_set:
            kept.append(exit_name)
            kept_set.add(exit_name)
    return kept


def plan(current, healthy, busy, previous, *, preserve=False):
    """Return the deterministic assignment for every entry and account."""
    (
        entries,
        accounts,
        current,
        healthy,
        busy,
        previous,
    ) = _normalize(current, healthy, busy, previous)

    if not entries:
        return {}

    totals = {entry: {} for entry in entries}
    active_counts = {entry: {} for entry in entries}
    other_counts = {entry: {} for entry in entries}

    result = {entry: {} for entry in entries}

    def get_count(table, entry, exit_name):
        return table[entry].get(exit_name, 0)

    for offset, account in enumerate(accounts):
        account_entries = [
            entry for entry in entries if account in current[entry]
        ]
        account_healthy = {
            entry: healthy[entry] for entry in account_entries
        }
        current_exits = {
            entry: current[entry][account] for entry in account_entries
        }
        previous_primary = {}
        previous_backups = {}
        for entry in account_entries:
            row = previous[entry]
            values = row.get(account, [])
            previous_primary[entry] = values[0] if values else None
            previous_backups[entry] = set(values[1:])

        working_current = {}
        for entry in account_entries:
            value = current_exits[entry]
            working_current[entry] = (
                value if value is not None and value in healthy[entry] else None
            )

        def edge_score(entry, exit_name):
            is_busy = account in busy[entry]
            total_count = get_count(totals, entry, exit_name)
            active_count = get_count(active_counts, entry, exit_name)
            other_count = get_count(other_counts, entry, exit_name)
            return (
                1,
                1
                if is_busy and exit_name == working_current[entry]
                else 0,
                -(2 * active_count + 1) if is_busy else 0,
                -(2 * other_count + 1) if not is_busy else 0,
                -(2 * total_count + 1),
                1
                if not is_busy and exit_name == working_current[entry]
                else 0,
                1 if exit_name == previous_primary[entry] else 0,
            )

        candidates = {}
        for entry in account_entries:
            candidates[entry] = _candidate_exits(
                entry,
                healthy[entry],
                working_current[entry],
                previous_primary[entry],
                edge_score,
            )

        best_key = None
        best_matching = None
        best_backups = None

        def evaluate(matching):
            nonlocal best_key, best_matching, best_backups
            primary_key = [len(matching), 0, 0, 0, 0, 0, 0]
            for entry, exit_name in matching.items():
                is_busy = account in busy[entry]
                total_count = get_count(totals, entry, exit_name)
                active_count = get_count(active_counts, entry, exit_name)
                other_count = get_count(other_counts, entry, exit_name)
                if is_busy and exit_name == working_current[entry]:
                    primary_key[1] += 1
                if is_busy:
                    primary_key[2] -= 2 * active_count + 1
                else:
                    primary_key[3] -= 2 * other_count + 1
                primary_key[4] -= 2 * total_count + 1
                if not is_busy and exit_name == working_current[entry]:
                    primary_key[5] += 1
                if exit_name == previous_primary[entry]:
                    primary_key[6] += 1
            if preserve:
                primary_key = primary_key[:2] + primary_key[5:] + primary_key[2:5]
            primary_key = tuple(primary_key)
            if best_key is not None and primary_key < best_key[0]:
                return
            backups, coverage, previous_hits = _assign_backups(
                matching, account_healthy, previous_backups, offset
            )
            key = (primary_key, (coverage, previous_hits))
            if best_key is None or key > best_key:
                best_key = key
                best_matching = dict(matching)
                best_backups = backups

        def search(index, matching, used):
            if index == len(account_entries):
                evaluate(matching)
                return
            entry = account_entries[index]
            # An empty assignment for this entry is always possible.
            search(index + 1, matching, used)
            for exit_name in candidates[entry]:
                if exit_name in used:
                    continue
                matching[entry] = exit_name
                used.add(exit_name)
                search(index + 1, matching, used)
                used.remove(exit_name)
                del matching[entry]

        search(0, {}, set())
        if best_matching is None:
            best_matching = {}
            best_backups = {}

        for entry in account_entries:
            if entry in best_matching:
                primary = best_matching[entry]
                reserves = best_backups.get(entry, [])
                result[entry][account] = [primary] + list(reserves)
                total_table = totals[entry]
                total_table[primary] = total_table.get(primary, 0) + 1
                if account in busy[entry]:
                    table = active_counts[entry]
                else:
                    table = other_counts[entry]
                table[primary] = table.get(primary, 0) + 1
            else:
                result[entry][account] = []

    # Rebuild in deterministic order (entries and accounts are already sorted).
    ordered_result = {}
    for entry in entries:
        ordered_row = {}
        for account in sorted(current[entry]):
            ordered_row[account] = result[entry][account]
        ordered_result[entry] = ordered_row
    return ordered_result
