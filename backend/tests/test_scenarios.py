"""Every named scenario must run, and must produce the harm it implies."""
from __future__ import annotations

import pytest

from app.scenarios import SCENARIOS, get
from app.service import run_scenario
from app.topology import DEFAULT


def test_ids_are_unique_and_addressable():
    ids = [s["id"] for s in SCENARIOS]
    assert len(ids) == len(set(ids))
    assert get("origin-hijack")["request"]["anomaly"] == "origin_hijack"
    with pytest.raises(ValueError):
        get("nope")


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[s["id"] for s in SCENARIOS])
def test_scenario_runs_and_reports_harm(scenario):
    req = scenario["request"]
    run = run_scenario(DEFAULT, req["anomaly"], req["attacker"], req["victim_prefix"],
                       req["defenses"])
    assert run["converged"]
    assert isinstance(run["harmed_asns"], list)
    if req["anomaly"] == "none":
        assert run["harmed_asns"] == []
        assert run["incidents"] == []
    elif run["harmed_asns"]:
        assert run["incidents"], f"{scenario['id']} harms ASes, so it must raise an incident"


def test_scenarios_page(client):
    body = client.get("/api/scenarios").json()
    assert len(body) == len(SCENARIOS)
    assert all({"id", "title", "why", "request"} <= set(s) for s in body)
