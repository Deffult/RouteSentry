# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

from itertools import combinations

import pytest

from app.planner import harm_for, matrix, plan
from app.service import run_scenario
from app.topology import DEFAULT

from .conftest import all_scenarios


def test_fast_path_matches_full_simulation():
    for anomaly, attacker, prefix in all_scenarios():
        for kinds, nodes in (((), ()), (("aspa",), (64514, 64516)),
                             (("rov", "otc"), (64512, 64515))):
            full = run_scenario(DEFAULT, anomaly, attacker, prefix, {k: nodes for k in kinds})
            assert full["harmed_asns"] == harm_for(DEFAULT, anomaly, attacker, prefix, kinds, nodes)


@pytest.mark.parametrize("anomaly", ["origin_hijack", "subprefix_hijack", "route_leak",
                                     "forged_origin_subprefix"])
def test_deployment_is_minimal(anomaly):
    result = plan(DEFAULT, anomaly, 64520, "192.0.2.0/24")
    others = [a for a in DEFAULT.asns if a != 64520]
    for s in result["strategies"].values():
        kinds = tuple(s["defenses"])
        if s["status"] not in ("stops", "reduces"):
            continue
        assert len(harm_for(DEFAULT, anomaly, 64520, "192.0.2.0/24", kinds, s["asns"])) \
            == s["harm_with"] <= s["harm_everywhere"]
        for size in range(len(s["asns"])):
            for smaller in combinations(others, size):
                left = harm_for(DEFAULT, anomaly, 64520, "192.0.2.0/24", kinds, smaller)
                assert len(left) > s["harm_everywhere"]


def test_defense_matrix_quoted_in_readme():
    rows = {r["anomaly"]: [r["none"], r["rov"], r["aspa"], r["otc"], r["combined"]]
            for r in matrix(DEFAULT, 64520, "192.0.2.0/24")}
    assert rows == {
        "origin_hijack": [3, 0, 3, 3, 0],
        "subprefix_hijack": [7, 0, 7, 7, 0],
        "forged_origin_hijack": [3, 3, 0, 3, 0],
        "forged_origin_subprefix": [7, 0, 0, 7, 0],
        "route_leak": [3, 3, 0, 0, 0],
    }


def test_loose_max_length_defeats_rov():
    rows = {r["anomaly"]: r for r in matrix(DEFAULT, 64519, "2001:db8::/32")}
    assert rows["forged_origin_subprefix"]["rov"] == 7
    assert rows["forged_origin_subprefix"]["aspa"] == 0


def test_no_plan_without_attack():
    with pytest.raises(ValueError):
        plan(DEFAULT, "none", 64520, "192.0.2.0/24")
