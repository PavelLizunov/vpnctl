"""Deterministic slot-to-route planner for the Mobile monitor."""

import hashlib


def _text(value):
    if isinstance(value, str):
        return value
    return "%s:%r" % (type(value).__name__, value)


def _hash(seed, *parts):
    digest = hashlib.sha256()
    for value in (seed,) + parts:
        raw = _text(value).encode("utf-8")
        digest.update(len(raw).to_bytes(4, "big"))
        digest.update(raw)
    return digest.hexdigest()


def _owned_servers(healthy):
    """Give every distinct healthy tag one deterministic server."""
    owner = {}
    tags_by_server = {}
    servers = sorted(healthy.keys(), key=_text)
    for server in servers:
        raw = healthy[server]
        if isinstance(raw, str):
            raw = [raw]
        elif not isinstance(raw, (list, tuple, set, frozenset)):
            continue
        tags = sorted({tag for tag in raw if isinstance(tag, str)})
        owned = []
        for tag in tags:
            if tag not in owner:
                owner[tag] = server
                owned.append(tag)
        if owned:
            tags_by_server[server] = owned
    ordered = sorted(tags_by_server.keys(), key=_text)
    return ordered, owner, tags_by_server


def plan(current, healthy, busy, seed, block):
    """Return the chosen route tag for every slot in current."""
    slots = sorted(current.keys(), key=_text)
    if not slots:
        return {}

    servers, owner, tags_by_server = _owned_servers(healthy)
    if not servers:
        return {slot: block for slot in slots}

    try:
        busy_set = set(busy) if busy is not None else set()
    except TypeError:
        busy_set = set()

    occupied = {server: 0 for server in servers}
    active = {server: 0 for server in servers}
    server_of = {}
    fixed_tag = {}

    # Working live sessions never move, even if their server is over quota.
    for slot in slots:
        if slot not in busy_set:
            continue
        tag = current[slot]
        if isinstance(tag, str) and tag in owner:
            server = owner[tag]
            fixed_tag[slot] = tag
            server_of[slot] = server
            occupied[server] += 1
            active[server] += 1

    # Busy slots without a working route go first, to the least active servers.
    urgent = [
        slot
        for slot in slots
        if slot in busy_set and slot not in fixed_tag
    ]
    urgent.sort(key=lambda slot: (_hash(seed, "urgent", slot), _text(slot)))
    for slot in urgent:
        server = min(
            servers,
            key=lambda srv: (
                active[srv],
                _hash(seed, "urgent-pick", slot, srv),
                _text(srv),
            ),
        )
        server_of[slot] = server
        occupied[server] += 1
        active[server] += 1

    flex = [slot for slot in slots if slot not in busy_set]
    incumbents = {server: 0 for server in servers}
    for slot in flex:
        tag = current[slot]
        if isinstance(tag, str) and tag in owner:
            incumbents[owner[tag]] += 1

    # Balance total slots, keeping incumbents where that changes the move count.
    target = dict(occupied)
    remaining = len(slots) - sum(target.values())
    for _ in range(remaining):
        def target_key(srv):
            needed = target[srv] - occupied[srv]
            keeps_one = 1 if incumbents[srv] > needed else 0
            return (
                target[srv],
                -keeps_one,
                active[srv],
                _hash(seed, "target", srv, target[srv]),
                _text(srv),
            )

        chosen = min(servers, key=target_key)
        target[chosen] += 1

    need = {server: target[server] - occupied[server] for server in servers}

    # Keep incumbent working slots up to each server's balanced capacity.
    flex.sort(key=lambda slot: (_hash(seed, "keep", slot), _text(slot)))
    leftover = []
    for slot in flex:
        tag = current[slot]
        server = owner.get(tag) if isinstance(tag, str) else None
        if server is not None and need[server] > 0:
            server_of[slot] = server
            need[server] -= 1
        else:
            leftover.append(slot)

    # Fill remaining places; equal shares prefer less active servers.
    for slot in leftover:
        server = min(
            (srv for srv in servers if need[srv] > 0),
            key=lambda srv: (
                active[srv],
                -need[srv],
                _hash(seed, "place", slot, srv),
                _text(srv),
            ),
        )
        server_of[slot] = server
        need[server] -= 1

    result = {}
    for slot in slots:
        if slot in fixed_tag:
            result[slot] = fixed_tag[slot]
            continue
        tag = current[slot]
        server = server_of[slot]
        if isinstance(tag, str) and owner.get(tag) == server:
            result[slot] = tag
        else:
            tags = tags_by_server[server]
            pick = int(_hash(seed, "tag", slot, server), 16) % len(tags)
            result[slot] = tags[pick]
    return result
