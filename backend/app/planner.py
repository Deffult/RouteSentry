# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Defense planner: where is the smallest deployment that contains an attack?"""
from __future__ import annotations

from itertools import combinations

from .forwarding import harmed, snapshot
from .simulator import (
    ATTACKS,
    DEFENSES,
    Network,
    inject,
    more_specific,
    validate_scenario,
)
from .topology import Topology

STRATEGIES = {"rov": ("rov",), "aspa": ("aspa",), "otc": ("otc",), "combined": DEFENSES}


def harm_for(topo: Topology, anomaly: str, attacker: int, victim_prefix: str,
             kinds=(), nodes=()) -> list[int]:
    """ASes harmed when every defense in `kinds` is deployed on every AS in `nodes`."""
    # Prefixes propagate independently here, and only those covering the victim
    # address influence its traffic, so the others can be skipped.
    net = Network(topo, {k: frozenset(nodes) for k in kinds}, prefixes=[victim_prefix])
    net.converge()
    before = snapshot(net, victim_prefix, attacker)
    inject(net, anomaly, attacker, victim_prefix)
    net.converge()
    return harmed(snapshot(net, victim_prefix, attacker, before), before)


def smallest_deployment(topo, anomaly, attacker, victim_prefix, kinds) -> dict:
    """Exact search: the fewest ASes that do at least as well as deploying everywhere.

    Ties are broken by the least remaining harm, then by lowest ASNs.
    """
    candidates = [a for a in topo.asns if a != attacker]
    unprotected = len(harm_for(topo, anomaly, attacker, victim_prefix))
    everywhere = len(harm_for(topo, anomaly, attacker, victim_prefix, kinds, candidates))
    result = {"defenses": list(kinds), "harm_without": unprotected, "harm_everywhere": everywhere}
    if unprotected == 0:
        return dict(result, status="no_harm", asns=[], harm_with=0)
    if everywhere >= unprotected:
        return dict(result, status="ineffective", asns=[], harm_with=unprotected)
    for size in range(1, len(candidates) + 1):
        options = []
        for nodes in combinations(candidates, size):
            left = len(harm_for(topo, anomaly, attacker, victim_prefix, kinds, nodes))
            if left <= everywhere:
                options.append((left, nodes))
                if left == 0:
                    break
        if options:
            left, nodes = min(options)
            return dict(result, status="stops" if left == 0 else "reduces",
                        asns=list(nodes), harm_with=left)
    raise RuntimeError("unreachable: full deployment is always a candidate")


def matrix(topo: Topology, attacker: int, victim_prefix: str) -> list[dict]:
    """Harm for every attack against every defense, deployed on all other ASes."""
    others = [a for a in topo.asns if a != attacker]
    rows = []
    for attack in ATTACKS:
        row = {"anomaly": attack,
               "none": len(harm_for(topo, attack, attacker, victim_prefix))}
        for name, kinds in STRATEGIES.items():
            row[name] = len(harm_for(topo, attack, attacker, victim_prefix, kinds, others))
        rows.append(row)
    return rows


def plan(topo: Topology, anomaly: str, attacker: int, victim_prefix: str) -> dict:
    validate_scenario(topo, anomaly, attacker, victim_prefix)
    if anomaly == "none":
        raise ValueError("choose an attack to plan defenses for")
    return {
        "anomaly": anomaly, "attacker": attacker, "victim_prefix": victim_prefix,
        "announced_prefix": None if anomaly == "route_leak" else
        (more_specific(victim_prefix) if "subprefix" in anomaly else victim_prefix),
        "population": len(topo.asns) - 2,
        "strategies": {name: smallest_deployment(topo, anomaly, attacker, victim_prefix, kinds)
                       for name, kinds in STRATEGIES.items()},
        "matrix": matrix(topo, attacker, victim_prefix),
    }
