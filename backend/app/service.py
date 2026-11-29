# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Runs one scenario end to end and returns a JSON-serialisable result."""
from __future__ import annotations

from .detector import detect
from .explainer import explain
from .forwarding import harmed, snapshot, target_address
from .simulator import DEFENSES, Network, event, inject, validate_scenario
from .topology import Topology


def _clean_defenses(topo: Topology, defenses: dict | None) -> dict[str, frozenset[int]]:
    defenses = defenses or {}
    unknown = set(defenses) - set(DEFENSES)
    if unknown:
        raise ValueError(f"unknown defense(s): {', '.join(sorted(unknown))}")
    out = {}
    for name in DEFENSES:
        chosen = frozenset(defenses.get(name, ()))
        if not chosen <= set(topo.asns):
            raise ValueError(f"defense {name} names an AS that is not in the topology")
        out[name] = chosen
    return out


def _notes(anomaly, attacker, net, changed, harm, rejected) -> list[str]:
    if anomaly == "none":
        return ["No attack injected. This is the converged baseline."]
    notes = []
    if net.deploy and any(attacker in nodes for nodes in net.deploy.values()):
        notes.append(f"Defenses on AS{attacker} are ignored: a hostile or broken AS cannot be relied on.")
    if not changed:
        if rejected:
            notes.append("The attack was filtered before any other AS accepted it.")
        elif anomaly == "route_leak":
            notes.append(f"AS{attacker} has no route it can usefully leak from this position.")
        else:
            notes.append("No other AS preferred the announcement over its existing route.")
    elif not harm:
        notes.append("Routes changed, but traffic to the selected victim address is unaffected.")
    return notes


def run_scenario(topo: Topology, anomaly: str, attacker: int, victim_prefix: str,
                 defenses: dict | None = None) -> dict:
    validate_scenario(topo, anomaly, attacker, victim_prefix)
    deploy = _clean_defenses(topo, defenses)
    net = Network(topo, deploy)
    stable = net.converge()

    baseline_origins = {p: set() for p in topo.origins}
    for table in net.best.values():
        for prefix, route in table.items():
            if route.path:
                baseline_origins[prefix].add(route.path[-1])
    for prefix, asn in topo.origins.items():
        baseline_origins[prefix].add(asn)
    baseline_best = {a: dict(t) for a, t in net.best.items()}
    baseline_rejected = set(net.rejected)

    bad = attacker if anomaly != "none" else None
    before = snapshot(net, victim_prefix, bad)
    frames = []
    events: list[dict] = []
    announced = inject(net, anomaly, attacker, victim_prefix)
    if anomaly != "none":
        frames.append({"tick": 0, "traffic": before, "asns_changed": [attacker]})
        if announced:
            events.append(event(0, attacker, announced, net.best[attacker][announced]))

    def record(tick, changes):
        events.extend(changes)
        frames.append({"tick": tick, "traffic": snapshot(net, victim_prefix, bad, before),
                       "asns_changed": sorted({c["asn"] for c in changes})})

    stable = net.converge(record) and stable
    after = snapshot(net, victim_prefix, bad, before)
    if not frames:
        frames.append({"tick": 0, "traffic": after, "asns_changed": []})
    else:
        frames[-1]["traffic"] = after

    # ASes that ended up on a different route that goes to, or through, the attacker.
    impacted = sorted(
        a for a, table in net.best.items() if a != bad and bad is not None and any(
            bad in r.path and baseline_best[a].get(p) != r for p, r in table.items()))
    rejected = [v for k, v in net.rejected.items() if k not in baseline_rejected]
    incidents = detect(events, topo, baseline_origins)
    for incident in incidents:
        incident["explanation"] = explain(incident)
    harm = harmed(after, before)
    changed = any(e["asn"] != attacker for e in events)
    return {
        "anomaly": anomaly, "attacker": attacker, "victim_prefix": victim_prefix,
        "victim_origin": topo.origins[victim_prefix], "announced_prefix": announced,
        "target_address": target_address(victim_prefix),
        "defenses": {k: sorted(v) for k, v in deploy.items()},
        "topology": topo.to_dict(), "converged": stable,
        "events": events, "frames": frames, "harmed_asns": harm, "impacted_asns": impacted,
        "population": len(after),
        "rejected": sorted(rejected, key=lambda r: (r["tick"] or 0, r["asn"], r["prefix"], r["path"])),
        "incidents": incidents,
        "notes": _notes(anomaly, attacker, net, changed, harm, rejected),
    }
