# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

import pytest

from app import store as store_module
from app.demo import STEPS


def test_health_and_headers(client):
    r = client.get("/api/health")
    assert r.json()["status"] == "ok"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert "access-control-allow-origin" not in r.headers


@pytest.mark.parametrize("step", STEPS, ids=[s["id"] for s in STEPS])
def test_every_demo_step_does_what_it_says(client, step):
    r = client.post("/api/simulations", json=step["request"])
    assert r.status_code == 200, r.text
    assert len(r.json()["harmed_asns"]) == step["expect_harmed"]


def test_run_roundtrip_and_report(client):
    created = client.post("/api/simulations", json={"anomaly": "origin_hijack"}).json()
    assert client.get(f"/api/simulations/{created['id']}").json() == created
    report = client.get(f"/api/simulations/{created['id']}/report.md")
    assert "Origin hijack: AS64520" in report.text and "attachment" in report.headers["content-disposition"]


def test_plan(client):
    body = {"anomaly": "route_leak", "attacker": 64520, "victim_prefix": "192.0.2.0/24"}
    r = client.post("/api/plan", json=body)
    assert r.status_code == 200
    assert r.json()["strategies"]["aspa"] == {
        "defenses": ["aspa"], "harm_without": 3, "harm_everywhere": 0,
        "status": "stops", "asns": [64516], "harm_with": 0}


def test_custom_topology_through_the_api(client):
    topo = client.get("/api/topology").json()
    assert client.post("/api/topology/validate", json=topo).json() == topo
    r = client.post("/api/simulations", json={"anomaly": "route_leak", "topology": topo})
    assert r.status_code == 200
    topo["asns"][0] = 3356
    assert client.post("/api/topology/validate", json=topo).status_code == 422


@pytest.mark.parametrize("body", [
    {"anomaly": "bogus"}, {"attacker": 1}, {"attacker": "64520"}, {"surprise": 1},
    {"defenses": {"magic": []}}, {"defenses": {"rov": [1]}},
    {"anomaly": "origin_hijack", "attacker": 64520, "victim_prefix": "2001:db8::/32"},
])
def test_rejects_bad_requests(client, body):
    r = client.post("/api/simulations", json=body)
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)


def test_transport_errors(client):
    json_type = {"content-type": "application/json"}
    assert client.post("/api/simulations", content=b"{", headers=json_type).status_code == 400
    assert client.post("/api/simulations", content=b"[" * 20000, headers=json_type).status_code == 400
    assert client.post("/api/simulations", content=b" " * 40000, headers=json_type).status_code == 413
    assert client.post("/api/simulations", content=b"{}").status_code == 415
    assert client.get("/api/simulations/9999").status_code == 404
    assert client.get("/api/simulations/99999999999999999999").status_code == 404
    assert client.get("/api/nope").json()["detail"]


def test_store_keeps_only_recent_runs(client, monkeypatch):
    monkeypatch.setattr(store_module, "KEEP", 2)
    ids = [client.post("/api/simulations", json={"anomaly": "none"}).json()["id"] for _ in range(4)]
    assert [client.get(f"/api/simulations/{i}").status_code for i in ids] == [404, 404, 200, 200]
