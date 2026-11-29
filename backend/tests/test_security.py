# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

import pytest

from app.security import aspa_state, rov_state, valley_violation
from app.topology import DEFAULT, Roa

ROAS = (Roa("192.0.2.0/24", 64500, 24), Roa("192.0.2.0/24", 64501, 26),
        Roa("2001:db8::/32", 64502, 36), Roa("198.51.100.0/24", 0, 32))


@pytest.mark.parametrize("prefix,origin,expected", [
    ("192.0.2.0/24", 64500, "valid"),
    ("192.0.2.0/24", 64501, "valid"),          # any matching VRP is enough
    ("192.0.2.0/25", 64501, "valid"),
    ("192.0.2.0/25", 64500, "invalid"),        # longer than maxLength
    ("192.0.2.0/24", 64999, "invalid"),
    ("192.0.2.0/27", 64501, "invalid"),
    ("2001:db8::/33", 64502, "valid"),         # the loose-maxLength case
    ("2001:db8::/40", 64502, "invalid"),
    ("198.51.100.0/24", 0, "invalid"),         # AS0 ROA authorises nobody
    ("203.0.113.0/24", 64500, "not-found"),
])
def test_rov_rfc6811(prefix, origin, expected):
    assert rov_state(prefix, origin, ROAS) == expected


# 1 and 2 are providers at the top (peers of each other); 3<1, 4<2, 5<3
PROVIDERS = {1: frozenset(), 2: frozenset(), 3: frozenset({1}), 4: frozenset({2}),
             5: frozenset({3})}


@pytest.mark.parametrize("path,from_provider,expected", [
    ((5,), False, "valid"),
    ((3, 5), False, "valid"),                  # pure up-ramp
    ((1, 3, 5), False, "valid"),
    ((1, 1, 3, 3, 5), False, "valid"),         # prepending is collapsed
    ((4, 5), False, "invalid"),                # 4 is not a provider of 5
    ((2, 1, 3, 5), False, "invalid"),          # peer step inside an "upstream" path
    ((2, 1, 3, 5), True, "valid"),             # up, lateral peering at the apex, no down
    ((4, 2, 1, 3, 5), True, "valid"),          # up, apex, down
    ((3, 4, 2), True, "invalid"),              # two unrelated hops in a row
    ((), False, "invalid"),
])
def test_aspa(path, from_provider, expected):
    assert aspa_state(path, from_provider, PROVIDERS) == expected


def test_aspa_unknown_when_attestation_missing():
    partial = {k: v for k, v in PROVIDERS.items() if k != 5}
    assert aspa_state((3, 5), False, partial) == "unknown"


def test_valley():
    rel = DEFAULT.relationships()
    assert valley_violation((64512, 64514, 64517), rel) is None
    assert valley_violation((64516, 64520, 64514, 64517), rel) == (64520, 64516)
