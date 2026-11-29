# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

import pytest

from app.topology import DEFAULT, build_topology


def raw(**changes):
    base = {"asns": [64512, 64513, 64514], "p2c": [(64512, 64513), (64513, 64514)], "peers": [],
            "origins": {"192.0.2.0/24": 64514}, "roas": [("192.0.2.0/24", 64514, 24)]}
    return {**base, **changes}


def test_valid():
    assert build_topology(**raw()).asns == (64512, 64513, 64514)
    assert len(DEFAULT.asns) == 9


@pytest.mark.parametrize("changes,message", [
    ({"asns": [13335, 64513, 64514]}, "unknown AS|private"),
    ({"asns": [64512]}, "2 to"),
    ({"asns": [64512, 64512, 64514]}, "duplicate"),
    ({"asns": list(range(64512, 64530))}, "2 to"),
    ({"p2c": [(64512, 64999)]}, "unknown"),
    ({"p2c": [(64512, 64512)]}, "itself"),
    ({"peers": [(64513, 64512)]}, "more than one"),
    ({"p2c": [(64512, 64513), (64513, 64514), (64514, 64512)]}, "cycle"),
    ({"origins": {"8.8.8.0/24": 64514}}, "documentation"),
    ({"origins": {"192.0.2.1/24": 64514}}, "invalid prefix"),
    ({"origins": {"192.0.2.0/24": 64514, "192.0.2.0/25": 64513}}, "overlap"),
    ({"origins": {"192.0.2.0/32": 64514}}, "too specific"),
    ({"origins": {}}, "originated"),
    ({"roas": [("192.0.2.0/24", 64514, 8)]}, "maxLength"),
    ({"roas": [("192.0.2.0/24", 15169, 24)]}, "private"),
])
def test_rejects(changes, message):
    with pytest.raises(ValueError, match=message):
        build_topology(**raw(**changes))
