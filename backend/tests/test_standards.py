"""Conformance checks taken from the standards, not from our own behaviour.

Expected values come from the documents: RFC 6811 (route origin validation),
RFC 6483 section 4 (AS0 ROAs) and RFC 9234 (BGP roles and Only-To-Customer).
Where a document gives rules rather than a table of vectors, the rule is written
out here as the expectation.
"""
from __future__ import annotations

import pytest

from app.security import rov_state
from app.simulator import Network
from app.topology import Roa, build_topology


def roa(prefix: str, origin: int, max_length: int) -> Roa:
    return Roa(prefix, origin, max_length)


# -- RFC 6811: route origin validation ---------------------------------------
@pytest.mark.parametrize("prefix,origin,roas,expected", [
    # Covered, origin and maxLength both match: Valid.
    ("192.0.2.0/24", 64500, [roa("192.0.2.0/24", 64500, 24)], "valid"),
    # Covered, origin differs: Invalid.
    ("192.0.2.0/24", 64501, [roa("192.0.2.0/24", 64500, 24)], "invalid"),
    # Covered, origin matches, length exceeds maxLength: Invalid.
    ("192.0.2.128/25", 64500, [roa("192.0.2.0/24", 64500, 24)], "invalid"),
    # Covered and allowed by maxLength: Valid (RFC 9319 warns about this).
    ("192.0.2.128/25", 64500, [roa("192.0.2.0/24", 64500, 25)], "valid"),
    # No covering ROA at all: NotFound.
    ("198.51.100.0/24", 64500, [roa("192.0.2.0/24", 64500, 24)], "not-found"),
    # One Valid ROA is enough, whatever else covers the prefix.
    ("192.0.2.0/24", 64500,
     [roa("192.0.2.0/24", 64501, 24), roa("192.0.0.0/16", 64502, 24),
      roa("192.0.2.0/24", 64500, 24)], "valid"),
    # IPv6 ROAs do not cover IPv4 routes.
    ("192.0.2.0/24", 64500, [roa("2001:db8::/32", 64500, 48)], "not-found"),
])
def test_rfc6811_origin_validation(prefix, origin, roas, expected):
    assert rov_state(prefix, origin, roas) == expected


def test_rfc6483_as0_roa_rejects_every_origin():
    """RFC 6483 section 4: an AS0 ROA says the prefix must not be originated."""
    assert rov_state("192.0.2.0/24", 64500, [roa("192.0.2.0/24", 0, 24)]) == "invalid"
    assert rov_state("192.0.2.0/24", 0, [roa("192.0.2.0/24", 0, 24)]) == "invalid"


# -- RFC 9234: Only-To-Customer ----------------------------------------------
def _lab():
    """64512 -> 64513 -> 64514, and 64513 peers with 64515."""
    return build_topology(
        asns=[64512, 64513, 64514, 64515],
        p2c=[(64512, 64513), (64513, 64514)],
        peers=[(64513, 64515)],
        origins={"192.0.2.0/24": 64514, "198.51.100.0/24": 64515,
                 "203.0.113.0/24": 64512},
        roas=[("192.0.2.0/24", 64514, 24), ("198.51.100.0/24", 64515, 24),
              ("203.0.113.0/24", 64512, 24)],
    )


def test_rfc9234_otc_marks_a_leak_and_the_receiver_refuses_it():
    """64513 re-exports its provider's prefix (203.0.113.0/24) to its peer."""
    topo = _lab()
    net = Network(topo, {"otc": frozenset({64512, 64513, 64515})})
    net.converge()
    net.start_leaking(64513)
    net.converge()
    refused = [r for r in net.rejected.values()
               if r["reason"] in ("otc-egress", "otc-ingress")
               and r["prefix"] == "203.0.113.0/24"]
    assert refused, "the leaked route must be refused on the OTC check"
    assert "203.0.113.0/24" not in net.best[64515], "and must not become a best route"


def test_rfc9234_without_otc_the_leak_spreads():
    topo = _lab()
    plain = Network(topo)
    plain.converge()
    assert "203.0.113.0/24" not in plain.best[64515]
    plain.start_leaking(64513)
    plain.converge()
    assert "203.0.113.0/24" in plain.best[64515], "without OTC the leaked route is accepted"


def test_rfc9234_customer_routes_travel_without_the_attribute():
    topo = _lab()
    net = Network(topo, {"otc": frozenset({64512, 64513, 64515})})
    assert net.converge()
    assert net.best[64512]["192.0.2.0/24"].otc is None
