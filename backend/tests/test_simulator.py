# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

import pytest

from app.forwarding import snapshot
from app.security import valley_violation
from app.service import run_scenario
from app.simulator import Network, inject, validate_scenario
from app.topology import DEFAULT, build_topology

from .conftest import all_scenarios

EVERY = frozenset(DEFAULT.asns)
DEPLOYMENTS = [{}, {"rov": EVERY}, {"aspa": EVERY}, {"otc": EVERY},
               {"aspa": frozenset({64514})}, {"otc": frozenset({64514, 64515})}]


def assert_consistent(net):
    """No ghost routes: every learned route is what the next hop uses right now."""
    for asn, table in net.best.items():
        for prefix, route in table.items():
            full = (asn, *route.path)
            assert len(set(full)) == len(full), "loop in AS path"
            if route.learned != "origin":
                nxt = net.best[route.path[0]].get(prefix)
                assert nxt is not None, (asn, prefix, route.path)
                assert (route.path[0], *nxt.path) == route.path, (asn, prefix, route.path)


def test_baseline_full_reachability_and_valley_free():
    net = Network(DEFAULT)
    assert net.converge()
    rel = DEFAULT.relationships()
    for asn, table in net.best.items():
        assert len(table) == len(DEFAULT.origins)
        for route in table.values():
            assert valley_violation((asn, *route.path), rel) is None
    for prefix in DEFAULT.origins:
        assert {t["status"] for t in snapshot(net, prefix, None).values()} == {"delivered"}


@pytest.mark.parametrize("deploy", DEPLOYMENTS)
def test_every_scenario_converges_without_ghost_routes(deploy):
    for anomaly, attacker, prefix in all_scenarios():
        net = Network(DEFAULT, deploy)
        assert net.converge()
        inject(net, anomaly, attacker, prefix)
        assert net.converge(), (anomaly, attacker, prefix)
        assert_consistent(net)


@pytest.mark.parametrize("deploy", DEPLOYMENTS[1:])
def test_defenses_never_break_legitimate_routing(deploy):
    plain, guarded = Network(DEFAULT), Network(DEFAULT, deploy)
    plain.converge()
    guarded.converge()
    assert {a: {p: r.path for p, r in t.items()} for a, t in plain.best.items()} == \
           {a: {p: r.path for p, r in t.items()} for a, t in guarded.best.items()}
    assert not guarded.rejected


def test_deterministic():
    assert run_scenario(DEFAULT, "route_leak", 64520, "192.0.2.0/24") == \
           run_scenario(DEFAULT, "route_leak", 64520, "192.0.2.0/24")


def test_origin_hijack_traffic():
    run = run_scenario(DEFAULT, "origin_hijack", 64520, "192.0.2.0/24")
    assert run["harmed_asns"] == [64513, 64516, 64519]
    final = run["frames"][-1]["traffic"]
    assert final["64516"] == {"status": "hijacked", "hops": [64516, 64520]}
    assert final["64514"]["status"] == "delivered"


def test_route_leak_is_interception_not_blackhole():
    run = run_scenario(DEFAULT, "route_leak", 64520, "192.0.2.0/24")
    final = run["frames"][-1]["traffic"]
    assert {final[str(a)]["status"] for a in run["harmed_asns"]} == {"intercepted"}
    assert final["64516"]["hops"] == [64516, 64520, 64514, 64517]


def test_replay_starts_from_converged_baseline():
    run = run_scenario(DEFAULT, "subprefix_hijack", 64520, "192.0.2.0/24")
    assert run["frames"][0]["tick"] == 0
    assert {t["status"] for t in run["frames"][0]["traffic"].values()} == {"delivered"}
    # only the newly announced prefix changes; nothing re-converges from scratch
    assert {e["prefix"] for e in run["events"]} == {"192.0.2.0/25"}


def test_otc_blocks_leak_at_the_providers():
    run = run_scenario(DEFAULT, "route_leak", 64520, "192.0.2.0/24", {"otc": [64514, 64516]})
    assert run["harmed_asns"] == []
    assert {r["reason"] for r in run["rejected"]} == {"otc-ingress"}


def test_hostile_as_ignores_its_own_filters():
    run = run_scenario(DEFAULT, "route_leak", 64520, "192.0.2.0/24", {"otc": [64520]})
    assert run["harmed_asns"] and any("ignored" in n for n in run["notes"])


def test_leak_with_nowhere_to_go_is_explained():
    run = run_scenario(DEFAULT, "route_leak", 64517, "198.51.100.0/24")
    assert run["harmed_asns"] == [] and run["incidents"] == [] and run["notes"]


@pytest.mark.parametrize("args,message", [
    (("bogus", 64520, "192.0.2.0/24"), "unknown anomaly"),
    (("origin_hijack", 1, "192.0.2.0/24"), "attacker"),
    (("origin_hijack", 64520, "10.0.0.0/8"), "victim_prefix"),
    (("origin_hijack", 64520, "2001:db8::/32"), "legitimately originates"),
])
def test_invalid_scenarios(args, message):
    with pytest.raises(ValueError, match=message):
        validate_scenario(DEFAULT, *args)


def test_custom_topology():
    topo = build_topology([64600, 64601, 64602], [(64600, 64601), (64600, 64602)], [],
                          {"203.0.113.0/24": 64601}, [])
    run = run_scenario(topo, "subprefix_hijack", 64602, "203.0.113.0/24")
    assert run["harmed_asns"] == [64600]
    assert run["incidents"][0]["kind"] == "subprefix_hijack"  # found without any ROA
