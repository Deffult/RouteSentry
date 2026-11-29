# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Guided demo: a short story that runs on the default topology.

`expect_harmed` is asserted by the tests, so the narration cannot silently drift
away from what the simulator actually does.
"""
from .topology import DEFAULT

_ALL = list(DEFAULT.asns)
_V4 = {"attacker": 64520, "victim_prefix": "192.0.2.0/24"}
_V6 = {"attacker": 64519, "victim_prefix": "2001:db8::/32"}

STEPS = [
    {"id": "baseline", "title": "A healthy network", "expect_harmed": 0,
     "story": "AS64517 owns 192.0.2.0/24. All eight other ASes deliver traffic to it, and there are no alerts.",
     "request": {"anomaly": "none", **_V4, "defenses": {}}},
    {"id": "hijack", "title": "Origin hijack", "expect_harmed": 3,
     "story": "AS64520 announces the same prefix. Three ASes now send their traffic to the attacker. RouteSentry explains why, using RPKI and the baseline.",
     "request": {"anomaly": "origin_hijack", **_V4, "defenses": {}}},
    {"id": "rov", "title": "One filter in the right place", "expect_harmed": 0,
     "story": "Origin validation (RFC 6811) on just AS64516 stops it. The Defense Planner finds that location by exhaustive search.",
     "request": {"anomaly": "origin_hijack", **_V4, "defenses": {"rov": [64516]}}},
    {"id": "forged", "title": "The attacker adapts", "expect_harmed": 3,
     "story": "AS64520 now forges the path so AS64517 still looks like the origin. Origin validation is on every AS and does not help. The unknown link gives it away.",
     "request": {"anomaly": "forged_origin_hijack", **_V4, "defenses": {"rov": _ALL}}},
    {"id": "aspa", "title": "Path validation closes the gap", "expect_harmed": 0,
     "story": "ASPA verification on AS64516 rejects the forged path (assuming every AS has published its providers).",
     "request": {"anomaly": "forged_origin_hijack", **_V4, "defenses": {"aspa": [64516]}}},
    {"id": "leak", "title": "A route leak", "expect_harmed": 3,
     "story": "No one lies about origin: AS64520 simply re-exports provider routes. Traffic still arrives, but now detours through it.",
     "request": {"anomaly": "route_leak", **_V4, "defenses": {}}},
    {"id": "maxlength", "title": "A loose ROA backfires", "expect_harmed": 7,
     "story": "The ROA for 2001:db8::/32 allows lengths up to /36. A forged-origin /33 is therefore RPKI-valid everywhere and captures every observer (RFC 9319).",
     "request": {"anomaly": "forged_origin_subprefix", **_V6, "defenses": {"rov": _ALL}}},
]
