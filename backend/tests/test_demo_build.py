"""The static demo must show what the engine actually computes."""
from __future__ import annotations

import json
import re

from app.demo_build import build, render
from app.service import run_scenario
from app.topology import DEFAULT


def test_demo_steps_match_live_runs():
    data = build()
    assert len(data["steps"]) >= 7
    for step in data["steps"]:
        run = step["run"]
        live = run_scenario(DEFAULT, run["anomaly"], run["attacker"], run["victim_prefix"], run["defenses"])
        assert run["harmed_asns"] == live["harmed_asns"], step["id"]
        assert len(run["frames"]) == len(live["frames"]), step["id"]
        assert [i["risk_score"] for i in run["incidents"]] == [i["risk_score"] for i in live["incidents"]]


def test_demo_page_embeds_the_data_and_has_no_placeholders(tmp_path):
    out = render(tmp_path / "demo.html")
    html = out.read_text()
    assert "__DATA__" not in html
    payload = json.loads(re.search(r"const D = (\{.*?\});\n", html, re.S).group(1))
    assert payload["topology"]["asns"] == list(DEFAULT.asns)
    assert payload["matrix"], "the defense matrix must be embedded"
    assert html.count("<script") == 1 and "http://" not in html.split("<script")[0]
