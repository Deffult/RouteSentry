"""The attack gallery: one live run per attack class, its evidence, and what stops it.

Everything is computed here from the engine - a run per attack, and the defense
matrix that says which single defense takes the harm to zero.
"""
from __future__ import annotations

from .explainer import explain
from .planner import matrix
from .service import run_scenario
from .simulator import ATTACKS

TITLES = {
    "origin_hijack": "Origin hijack",
    "subprefix_hijack": "Sub-prefix hijack",
    "forged_origin_hijack": "Forged-origin hijack",
    "forged_origin_subprefix": "Forged-origin sub-prefix",
    "route_leak": "Route leak",
}
WHY = {
    "origin_hijack": "Someone announces your prefix as their own. Anything that trusts the origin without checking it will follow.",
    "subprefix_hijack": "A more specific of your prefix. Longest-prefix match wins wherever it is accepted, so it takes traffic even where your own route is still present.",
    "forged_origin_hijack": "The attacker appends the real origin to a fabricated path, so the origin looks right and origin validation has nothing to reject.",
    "forged_origin_subprefix": "A forged path to the real origin, on a more specific. It needs both path validation and a tight ROA to stop.",
    "route_leak": "Nobody lies. A network re-exports routes it learned from a provider or peer, and traffic detours through it.",
}
DEFENSE = {"rov": "ROV", "aspa": "ASPA", "otc": "OTC", "combined": "All three"}


def attacks(attacker: int = 64520, victim: str = "192.0.2.0/24") -> dict:
    rows = matrix(_default(), attacker, victim)
    out = []
    for anomaly in ATTACKS:
        run = run_scenario(_default(), anomaly, attacker, victim)
        incidents = [dict(i, explanation=explain(i)) for i in run["incidents"]]
        row = next(r for r in rows if r["anomaly"] == anomaly)
        stops = [DEFENSE[k] for k in ("rov", "aspa", "otc", "combined") if row[k] == 0]
        out.append({
            "anomaly": anomaly, "title": TITLES[anomaly], "why": WHY[anomaly],
            "attacker": attacker, "victim_prefix": victim,
            "harmed": len(run["harmed_asns"]), "population": run["population"],
            "target_address": run["target_address"],
            "announced_prefix": run["announced_prefix"],
            "incidents": [{"kind": i["kind"], "suspect_asn": i["suspect_asn"],
                           "risk_score": i["risk_score"], "severity": i["severity"],
                           "confidence": i["confidence"], "prefixes": i["prefixes"],
                           "evidence": i["explanation"]["evidence"],
                           "summary": i["explanation"]["summary"],
                           "action": i["explanation"]["recommended_action"],
                           "score_breakdown": i["score_breakdown"]} for i in incidents],
            "defenses": {k: row[k] for k in ("none", "rov", "aspa", "otc", "combined")},
            "stopped_by": stops,
        })
    return {"attacker": attacker, "victim_prefix": victim, "attacks": out}


def _default():
    from .topology import DEFAULT
    return DEFAULT
