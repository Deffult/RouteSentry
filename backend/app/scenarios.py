"""Named scenarios: the demo story plus a few variations, each openable by URL.

A scenario is just a request the engine accepts, with a name and a reason to look
at it. `tests/test_scenarios.py` runs every one of them, so a scenario cannot rot
into something the simulator refuses.
"""
from __future__ import annotations

from .topology import DEFAULT

ALL = list(DEFAULT.asns)
_V4 = {"attacker": 64520, "victim_prefix": "192.0.2.0/24"}
_V6 = {"attacker": 64519, "victim_prefix": "2001:db8::/32"}


def _s(sid: str, title: str, why: str, anomaly: str, where: dict, defenses: dict | None = None):
    return {"id": sid, "title": title, "why": why,
            "request": {"anomaly": anomaly, **where, "defenses": defenses or {}}}


SCENARIOS = [
    _s("healthy", "A healthy network", "The converged baseline: every AS delivers, no alerts.",
       "none", _V4),
    _s("origin-hijack", "Origin hijack", "AS64520 claims someone else's prefix; three ASes follow it.",
       "origin_hijack", _V4),
    _s("one-filter", "One filter in the right place", "Origin validation on AS64516 alone stops it.",
       "origin_hijack", _V4, {"rov": [64516]}),
    _s("forged-origin", "The attacker adapts", "The path is forged so ROV on every AS does nothing.",
       "forged_origin_hijack", _V4, {"rov": ALL}),
    _s("aspa-closes", "Path validation closes the gap", "ASPA on one AS rejects the forged path.",
       "forged_origin_hijack", _V4, {"aspa": [64516]}),
    _s("route-leak", "A route leak", "Nobody lies about origin; traffic detours through the leaker.",
       "route_leak", _V4),
    _s("loose-roa", "A loose ROA backfires", "maxLength /36 makes a forged /33 valid everywhere.",
       "forged_origin_subprefix", _V6, {"rov": ALL}),
    _s("subprefix", "Sub-prefix hijack", "A more specific wins by longest match wherever it is accepted.",
       "subprefix_hijack", _V4),
    _s("all-defenses", "All three defenses everywhere", "What full deployment buys against each attack.",
       "forged_origin_subprefix", _V6, {"rov": ALL, "aspa": ALL, "otc": ALL}),
]


def get(sid: str) -> dict:
    for scenario in SCENARIOS:
        if scenario["id"] == sid:
            return scenario
    raise ValueError(f"unknown scenario {sid!r}")
