"""Every page is a view of an engine function; these tests pin the views."""
from __future__ import annotations

import pytest

from app.pages import as_report, benchmark, prefix_report, timeline
from app.service import run_scenario
from app.topology import DEFAULT


def test_prefix_report_for_a_lab_prefix():
    report = prefix_report(DEFAULT, "192.0.2.0/24")
    assert report["in_lab"] is True
    assert report["origin"] == 64517
    assert report["rov_state"] == "valid"
    assert report["authorised_origins"] == [64517]
    assert report["would_accept_outsider"] == "invalid"


def test_prefix_report_for_a_more_specific_inside_a_loose_roa():
    report = prefix_report(DEFAULT, "2001:db8:1::/33")
    assert report["in_lab"] is False
    assert report["more_specific_of_lab_prefix"] is True
    assert report["covered_by"] == "2001:db8::/32"
    assert report["max_length"] == 36
    # The loose ROA is the lesson of demo step 7: a forged-origin sub-prefix
    # keeps the ROA's origin and therefore stays RPKI-valid.
    assert report["same_origin_state"] == "valid"
    assert "loose maxLength" in report["hijack_visibility"]


def test_prefix_report_rejects_non_documentation_space():
    with pytest.raises(ValueError):
        prefix_report(DEFAULT, "8.8.8.0/24")


def test_as_report_reads_relationships_and_reachability():
    transit = as_report(DEFAULT, 64512)
    assert transit["providers"] == []
    assert transit["customers"] == [64514, 64516]
    assert transit["role"] == "transit"
    assert transit["reaches"] == transit["prefixes_in_lab"]

    owner = as_report(DEFAULT, 64517)
    assert owner["providers"] == [64514]
    assert owner["originates"] == ["192.0.2.0/24"]
    assert owner["role"] == "stub"


def test_as_report_rejects_unknown_asn():
    with pytest.raises(ValueError):
        as_report(DEFAULT, 1)


def test_timeline_matches_the_run_it_describes():
    run = run_scenario(DEFAULT, "origin_hijack", 64520, "192.0.2.0/24")
    line = timeline(run)
    assert len(line["steps"]) == len(run["frames"])
    assert line["steps"][0]["tick"] == 0
    assert line["steps"][-1]["harmed"] == len(run["harmed_asns"])
    assert {i["suspect_asn"] for i in line["incidents"]} == {
        i["suspect_asn"] for i in run["incidents"]}


def test_benchmark_reports_both_rankings_from_the_bundled_results():
    data = benchmark()
    assert {row["id"] for row in data["rows"]} == {"youtube-2008", "verizon-leak-2019",
                                                   "vodafone-2021"}
    for row in data["rows"]:
        assert row["detected"] and row["attributed"]
        assert row["rank_by_blast"] is not None and row["rank_by_risk"] is not None
    leak = next(r for r in data["rows"] if r["id"] == "verizon-leak-2019")
    assert leak["rank_by_blast"] == 1
    assert leak["rank_by_risk"] > 1, "the ranking change must still be visible in the numbers"


def test_realdata_page_and_benchmark_page(client):
    data = client.get("/api/realdata").json()
    assert len(data["incidents"]) == 3
    assert data["sources"], "provenance must travel with the numbers"
    page = client.get("/api/benchmark").json()
    assert page["ranking_rule"].startswith("blast radius")
    assert len(page["rows"]) == 3


def test_prefix_and_as_pages(client):
    ok = client.get("/api/prefix", params={"prefix": "192.0.2.0/24"})
    assert ok.status_code == 200 and ok.json()["origin"] == 64517
    assert client.get("/api/prefix").status_code == 422
    assert client.get("/api/prefix", params={"prefix": "10.0.0.0/8"}).status_code == 422

    asn = client.get("/api/as/64512")
    assert asn.status_code == 200 and asn.json()["customers"] == [64514, 64516]
    assert client.get("/api/as/1").status_code == 422


def test_timeline_page(client):
    run = client.post("/api/simulations", json={"anomaly": "origin_hijack"}).json()
    page = client.get(f"/api/simulations/{run['id']}/timeline")
    assert page.status_code == 200
    body = page.json()
    assert len(body["steps"]) == len(run["frames"])
    assert body["steps"][-1]["harmed"] == len(run["harmed_asns"])
    assert client.get("/api/simulations/999999/timeline").status_code == 404


def test_replay_index_and_one_trace(client):
    index = client.get("/api/replay").json()
    assert len(index["index"]) >= 2
    first = index["index"][0]
    assert {"id", "title", "source", "window", "steps"} <= set(first)
    trace = client.get(f"/api/replay/{first['id']}").json()
    assert len(trace["steps"]) == first["steps"]
    assert trace["steps"], "a replay with no steps is not a replay"
    assert all("ts" in step and "origins" in step for step in trace["steps"])
    assert client.get("/api/replay/nope").status_code == 422


def test_replay_shows_the_documented_attacker(client):
    trace = client.get("/api/replay/youtube-2008").json()
    assert trace["attacker"] == 17557
    seen = {o["origin"] for step in trace["steps"] for o in step["origins"]}
    assert 17557 in seen, "the attacker must appear in its own replay"
    assert 36561 in seen, "and so must the legitimate origin"


def test_attack_gallery_runs_every_class(client):
    body = client.get("/api/attacks").json()
    assert len(body["attacks"]) == 5
    for row in body["attacks"]:
        assert row["incidents"], f"{row['anomaly']} must produce evidence to show"
        assert row["defenses"]["none"] >= 0
        assert isinstance(row["stopped_by"], list)
    leak = next(r for r in body["attacks"] if r["anomaly"] == "route_leak")
    assert "OTC" in leak["stopped_by"], "OTC is the defense that stops a leak"
    origin = next(r for r in body["attacks"] if r["anomaly"] == "origin_hijack")
    assert "ROV" in origin["stopped_by"]


def test_explainer_shows_every_signal_with_a_live_example(client):
    body = client.get("/api/explainer").json()
    names = [s["name"] for s in body["signals"]]
    assert names == ["rpki_invalid_origin", "rpki_invalid_length", "origin_change",
                     "new_more_specific", "unknown_adjacency", "valley_violation"]
    for s in body["signals"]:
        assert s["example"] and s["example"]["evidence"], f"{s['name']} needs a worked example"
    assert body["scoring"]["cap"] == 100
    assert body["blind_spot"]


def test_coverage_and_comparison_agree(client):
    cov = client.get("/api/coverage").json()
    comp = client.get("/api/defenses").json()
    for d in cov["defenses"]:
        total = sum(r["harmed"][d["key"]] for r in cov["rows"])
        assert total == comp["totals"][d["key"]]
    assert comp["totals"]["combined"] == 0
    assert all(r["harmed"]["combined"] == 0 for r in cov["rows"])


def test_provenance_names_a_source_for_every_claim(client):
    body = client.get("/api/provenance").json()
    assert len(body["claims"]) == 3
    for c in body["claims"]:
        assert c["source"] and c["external"].startswith("http")
    assert body["not_claims"]


def test_search_finds_the_known_incidents(client):
    hit = client.get("/api/search", params={"q": "vodafone"}).json()
    assert hit["count"] >= 1
    asn = client.get("/api/search", params={"q": "396531"}).json()
    assert any(h["type"] == "AS lookup" for h in asn["hits"])
    assert client.get("/api/search", params={"q": ""}).status_code == 422


def test_openapi_describes_every_route_it_serves(client):
    from starlette.routing import Route

    body = client.get("/openapi.json").json()
    assert body["openapi"].startswith("3.1")
    assert body["x-undocumented"] == [], f"undocumented routes: {body['x-undocumented']}"
    import re
    clean = lambda p: re.sub(r"\{(\w+):[a-z]+\}", r"{\1}", p)
    served = {(m, clean(r.path)) for r in client.app.routes if isinstance(r, Route)
              and r.path.startswith("/api") and r.path != "/api/{rest:path}"
              for m in r.methods - {"HEAD", "OPTIONS"}}
    described = {(m.upper(), p) for p, ops in body["paths"].items() for m in ops}
    assert served == described
    assert body["components"]["schemas"]["RunIn"]


def test_batch_answers_every_prefix_and_refuses_the_rest(client):
    body = client.post("/api/batch", json={
        "prefixes": ["192.0.2.0/24", "192.0.2.0/25", "10.0.0.0/8"]}).json()
    assert body["answered"] == 2 and len(body["errors"]) == 1
    assert body["summary"]["rov_states"]
    assert body["csv"].splitlines()[0].startswith("prefix,")
    pasted = client.post("/api/batch", json={"prefixes": "192.0.2.0/24, 192.0.2.128/25"}).json()
    assert pasted["answered"] == 2
    assert client.post("/api/batch", json={"prefixes": []}).status_code == 422
