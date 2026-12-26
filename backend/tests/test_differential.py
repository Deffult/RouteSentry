"""A second, independently written simulator, compared with the real one.

`Network` propagates updates incrementally: one Adj-RIB-In per neighbour, a
pending queue, withdrawals. This file recomputes every AS's best route from
scratch, over and over, until the whole system stops changing - a different
algorithm for the same policy. If the two disagree on any (AS, prefix) pair, one
of them has a bug.

Only the parts both can express are compared: no OTC (the attribute's state
depends on the order updates travel, which is exactly what differs between the
two designs).
"""
from __future__ import annotations

import random

import pytest

from app.security import aspa_state, rov_state
from app.simulator import LOCAL_PREF, Network, inject, more_specific
from app.topology import build_topology

ATTACKS = ("none", "origin_hijack", "subprefix_hijack", "forged_origin_hijack", "route_leak")


def random_topology(rng: random.Random):
    """A random provider-customer tree plus a few peering links."""
    count = rng.randint(4, 7)
    asns = list(range(64512, 64512 + count))
    p2c = [(asns[rng.randrange(i)], asns[i]) for i in range(1, count)]
    linked = {frozenset(edge) for edge in p2c}
    peers = []
    for _ in range(rng.randint(0, 2)):
        a, b = rng.sample(asns, 2)
        if frozenset((a, b)) in linked:
            continue
        linked.add(frozenset((a, b)))
        peers.append((a, b))
    leaves = [a for a in asns if all(p != a for p, _ in p2c)] or asns
    origin = rng.choice(leaves)
    max_length = 25 if rng.random() < 0.4 else 24   # a loose ROA exercises invalid-length
    return build_topology(asns, p2c, peers, {"192.0.2.0/24": origin},
                          [("192.0.2.0/24", origin, max_length)])


def naive_best(topo, defenses, prefixes, attacker, anomaly):
    """Recompute the whole routing system until nothing changes.

    Returns {(asn, prefix): (path, learned)} where learned is the relation of the
    next hop to the AS, or "origin" for a locally originated route.
    """
    rel = topo.relationships()
    providers = topo.providers()
    watched = list(prefixes)
    attack_prefix = prefixes[0]
    if anomaly != "none" and attacker is not None and "subprefix" in anomaly:
        attack_prefix = more_specific(prefixes[0])
        watched = [*prefixes, attack_prefix]

    local: dict[tuple[int, str], tuple[int, ...]] = {}
    for prefix, origin in topo.origins.items():
        if prefix in prefixes:
            local[(origin, prefix)] = ()
    if anomaly != "none" and attacker is not None and anomaly != "route_leak":
        forged = (topo.origins[prefixes[0]],) if anomaly.startswith("forged") else ()
        local[(attacker, attack_prefix)] = forged
    leaker = attacker if anomaly == "route_leak" else None

    best: dict[tuple[int, str], tuple[tuple[int, ...], str]] = {}
    for _ in range(200):
        new: dict[tuple[int, str], tuple[tuple[int, ...], str]] = {}
        for asn in topo.asns:
            for prefix in watched:
                candidates: list[tuple[tuple[int, ...], str]] = []
                if (asn, prefix) in local:
                    candidates.append((local[(asn, prefix)], "origin"))
                for neighbour in rel[asn]:
                    route = best.get((neighbour, prefix))
                    if route is None:
                        continue
                    path, learned = route
                    to = rel[neighbour][asn]
                    if not (learned in ("origin", "customer") or to == "customer"
                            or neighbour == leaker):
                        continue
                    extended = (neighbour, *path)
                    if asn in extended:
                        continue
                    if asn in defenses.get("rov", ()) and rov_state(
                            prefix, extended[-1], topo.roas) == "invalid":
                        continue
                    if asn in defenses.get("aspa", ()) and aspa_state(
                            extended, rel[asn][neighbour] == "provider",
                            providers) == "invalid":
                        continue
                    candidates.append((extended, rel[asn][neighbour]))
                if candidates:
                    new[(asn, prefix)] = min(
                        candidates, key=lambda c: (-LOCAL_PREF[c[1]], len(c[0]), c[0]))
        if new == best:
            return best
        best = new
    raise AssertionError("the naive simulator did not settle")


@pytest.mark.parametrize("seed", range(30))
def test_the_two_simulators_agree(seed):
    rng = random.Random(seed)
    topo = random_topology(rng)
    prefixes = list(topo.origins)
    attacker = rng.choice([a for a in topo.asns if a not in topo.origins.values()])
    anomaly = rng.choice(ATTACKS)
    defenses = {k: frozenset(rng.sample(topo.asns, rng.randint(0, len(topo.asns))))
                for k in ("rov", "aspa") if rng.random() < 0.35}

    net = Network(topo, defenses, prefixes=prefixes)
    net.converge()
    if anomaly != "none":
        inject(net, anomaly, attacker, prefixes[0])
        net.converge()
    incremental = {(asn, prefix): (route.path, route.learned)
                   for asn, table in net.best.items() for prefix, route in table.items()}
    naive = naive_best(topo, defenses, prefixes, attacker, anomaly)
    assert incremental == naive, f"seed {seed}: {anomaly}, defenses {sorted(defenses)}"
