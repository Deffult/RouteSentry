from collections import Counter

import pytest

from app.service import run_scenario
from app.topology import DEFAULT

from .conftest import all_scenarios


def evaluate():
    stats = {}
    for anomaly, attacker, prefix in all_scenarios():
        run = run_scenario(DEFAULT, anomaly, attacker, prefix)
        spread = any(e["asn"] != attacker and e["path"] and attacker in e["path"]
                     for e in run["events"])
        s = stats.setdefault(anomaly, Counter())
        if not spread:
            s["alerts_without_spread"] += bool(run["incidents"])
            continue
        s["spread"] += 1
        s["detected"] += bool(run["incidents"])
        s["attributed"] += any(i["suspect_asn"] == attacker and i["kind"] == anomaly
                               for i in run["incidents"])
    return stats


def test_measured_detection_on_default_topology():
    """These are the numbers quoted in README.md and docs/EVALUATION.md."""
    got = {k: (v["spread"], v["detected"], v["attributed"], v["alerts_without_spread"])
           for k, v in evaluate().items()}
    assert got == {
        "origin_hijack": (30, 30, 30, 0),
        "subprefix_hijack": (32, 32, 32, 0),
        "forged_origin_hijack": (23, 23, 23, 0),
        "forged_origin_subprefix": (32, 32, 27, 0),
        "route_leak": (15, 15, 15, 0),
    }


def test_no_alerts_on_baseline():
    for prefix in DEFAULT.origins:
        assert run_scenario(DEFAULT, "none", 64520, prefix)["incidents"] == []


@pytest.mark.parametrize("anomaly", ["origin_hijack", "subprefix_hijack",
                                     "forged_origin_hijack", "route_leak"])
def test_one_correlated_incident_with_transparent_score(anomaly):
    run = run_scenario(DEFAULT, anomaly, 64520, "192.0.2.0/24")
    [inc] = run["incidents"]
    assert (inc["kind"], inc["suspect_asn"]) == (anomaly, 64520)
    assert inc["risk_score"] == min(100, sum(inc["score_breakdown"].values()))
    assert len(inc["explanation"]["evidence"]) == len(inc["signals"])


def test_forged_origin_passes_rpki_but_is_caught_by_relationships():
    [inc] = run_scenario(DEFAULT, "forged_origin_hijack", 64520, "192.0.2.0/24")["incidents"]
    assert [s["signal"] for s in inc["signals"]] == ["unknown_adjacency"]
    assert inc["confidence"] == "medium"


def test_known_limitation_adjacent_forger_cannot_be_attributed():
    # AS64514 really is a neighbour of AS64517, so the forged link looks genuine.
    run = run_scenario(DEFAULT, "forged_origin_subprefix", 64514, "192.0.2.0/24")
    assert [(i["kind"], i["suspect_asn"]) for i in run["incidents"]] == \
           [("invalid_announcement", 64517)]


def test_ranking_puts_blast_radius_before_novelty():
    """A wide incident outranks a stranger-looking narrow one."""
    from app.detector import detect
    from app.topology import DEFAULT

    class World:
        asns = DEFAULT.asns
        roas = ()

        def relationships(self):
            return DEFAULT.relationships()

    baseline = {"192.0.2.0/24": {64517}, "198.51.100.0/24": {64518}}
    events = []
    for i in range(4):  # four prefixes claimed by one suspect, ordinary signals
        events.append({"tick": 1, "ts": 1, "asn": 64516, "prefix": f"192.0.{i}.0/24",
                       "path": [64516, 64520, 64517], "origin": 64517, "learned": "provider"})
    events.append({"tick": 1, "ts": 1, "asn": 64516, "prefix": "198.51.100.0/24",
                   "path": [64516, 64599, 64518], "origin": 64518, "learned": "provider"})
    found = detect(events, World(), baseline, population=8)
    assert found[0]["blast_radius"] >= found[-1]["blast_radius"]
    assert found[0]["prefixes"] == sorted(f"192.0.{i}.0/24" for i in range(4))
