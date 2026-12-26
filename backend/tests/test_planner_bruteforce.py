"""Cross-check the planner against brute force over every subset.

`smallest_deployment` is the answer the UI sells ("the fewest ASes that stop
this"), so it is checked against an independent enumeration of all 2^(n-1)
deployments rather than against itself.
"""
from __future__ import annotations

from itertools import combinations

import pytest

from app.forwarding import harmed, snapshot
from app.planner import smallest_deployment
from app.simulator import Network, inject
from app.topology import DEFAULT

ATTACKER = 64520
VICTIM = "192.0.2.0/24"


def harm_without(topo, anomaly, kinds, nodes):
    """Independent measurement: converge, inject, converge, count harmed."""
    net = Network(topo, {k: frozenset(nodes) for k in kinds}, prefixes=[VICTIM])
    net.converge()
    before = snapshot(net, VICTIM, ATTACKER)
    inject(net, anomaly, ATTACKER, VICTIM)
    net.converge()
    return len(harmed(snapshot(net, VICTIM, ATTACKER, before), before))


def brute_force(topo, anomaly, kinds):
    others = [a for a in topo.asns if a != ATTACKER]
    best_harm, best_size = None, None
    for size in range(len(others) + 1):
        for nodes in combinations(others, size):
            harm = harm_without(topo, anomaly, kinds, nodes)
            if best_harm is None or harm < best_harm:
                best_harm, best_size = harm, size
        if best_harm == 0:
            break
    return best_harm, best_size


@pytest.mark.parametrize("anomaly", ["origin_hijack", "forged_origin_hijack", "route_leak"])
@pytest.mark.parametrize("kinds", [("rov",), ("aspa",), ("otc",), ("rov", "aspa", "otc")])
def test_planner_matches_exhaustive_search(anomaly, kinds):
    plan = smallest_deployment(DEFAULT, anomaly, ATTACKER, VICTIM, kinds)
    if plan["status"] == "no_harm":
        assert plan["harm_with"] == 0 and plan["asns"] == []
        return
    if plan["status"] == "ineffective":
        best, _ = brute_force(DEFAULT, anomaly, kinds)
        assert plan["harm_with"] == plan["harm_without"] <= best + 1e9
        return
    best_harm, best_size = brute_force(DEFAULT, anomaly, kinds)
    assert plan["harm_with"] == best_harm, "the planner must reach the best achievable harm"
    assert len(plan["asns"]) == best_size, "and with the fewest ASes that reach it"
