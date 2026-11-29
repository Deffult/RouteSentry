# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Lab topology model and validation.

Only private ASNs (RFC 6996) and documentation prefixes (RFC 5737 / RFC 3849) are
accepted, so a scenario can never be confused with real Internet resources.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

MAX_ASNS = 12  # keeps the exact defense search (see planner.py) interactive
MAX_PREFIXES = 8
MAX_ROAS = 16

PRIVATE_ASN_RANGES = ((64512, 65534), (4_200_000_000, 4_294_967_294))
DOC_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


@dataclass(frozen=True)
class Roa:
    prefix: str
    origin: int
    max_length: int


@dataclass(frozen=True)
class Topology:
    asns: tuple[int, ...]
    p2c: tuple[tuple[int, int], ...]  # (provider, customer)
    peers: tuple[tuple[int, int], ...]
    origins: dict[str, int]  # prefix -> legitimate origin AS
    roas: tuple[Roa, ...]

    def relationships(self) -> dict[int, dict[int, str]]:
        """rel[a][b] = what b is to a ('customer', 'peer' or 'provider')."""
        rel: dict[int, dict[int, str]] = {a: {} for a in self.asns}
        for provider, customer in self.p2c:
            rel[provider][customer] = "customer"
            rel[customer][provider] = "provider"
        for a, b in self.peers:
            rel[a][b] = "peer"
            rel[b][a] = "peer"
        return rel

    def providers(self) -> dict[int, frozenset[int]]:
        """Customer -> provider set: the content of a complete ASPA registry."""
        return {a: frozenset(p for p, c in self.p2c if c == a) for a in self.asns}

    def to_dict(self) -> dict:
        return {"asns": list(self.asns), "p2c": [list(x) for x in self.p2c],
                "peers": [list(x) for x in self.peers], "origins": dict(self.origins),
                "roas": [{"prefix": r.prefix, "origin": r.origin, "max_length": r.max_length}
                         for r in self.roas]}


def _documentation_prefix(text: str) -> str:
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValueError(f"invalid prefix {text!r}: {exc}") from None
    if not any(net.version == d.version and net.subnet_of(d) for d in DOC_NETWORKS):
        raise ValueError(f"prefix {text} is outside the documentation ranges (RFC 5737 / RFC 3849)")
    return str(net)


def build_topology(asns, p2c, peers, origins, roas) -> Topology:
    """Validate raw input and return an immutable Topology. Raises ValueError."""
    if not 2 <= len(asns) <= MAX_ASNS:
        raise ValueError(f"a topology needs 2 to {MAX_ASNS} ASes")
    if len(set(asns)) != len(asns):
        raise ValueError("duplicate ASN")
    for a in asns:
        if not any(lo <= a <= hi for lo, hi in PRIVATE_ASN_RANGES):
            raise ValueError(f"AS{a} is not a private-use ASN (RFC 6996)")
    known = set(asns)
    linked: set[frozenset[int]] = set()
    for a, b in [*p2c, *peers]:
        if a not in known or b not in known:
            raise ValueError(f"link AS{a}-AS{b} references an unknown AS")
        if a == b:
            raise ValueError(f"AS{a} cannot link to itself")
        if frozenset((a, b)) in linked:
            raise ValueError(f"more than one relationship between AS{a} and AS{b}")
        linked.add(frozenset((a, b)))

    # The provider->customer graph must be acyclic (Gao-Rexford stability condition).
    pending = {a: 0 for a in asns}
    for _, c in p2c:
        pending[c] += 1
    queue = [a for a in asns if pending[a] == 0]
    seen = 0
    while queue:
        node = queue.pop()
        seen += 1
        for p, c in p2c:
            if p == node:
                pending[c] -= 1
                if pending[c] == 0:
                    queue.append(c)
    if seen != len(asns):
        raise ValueError("provider-customer links contain a cycle")

    if not 1 <= len(origins) <= MAX_PREFIXES:
        raise ValueError(f"a topology needs 1 to {MAX_PREFIXES} originated prefixes")
    clean_origins: dict[str, int] = {}
    for text, asn in origins.items():
        prefix = _documentation_prefix(text)
        if asn not in known:
            raise ValueError(f"prefix {prefix} is originated by unknown AS{asn}")
        net = ipaddress.ip_network(prefix)
        if net.prefixlen >= net.max_prefixlen - 1:
            raise ValueError(f"prefix {prefix} is too specific for the lab")
        for other in clean_origins:
            o = ipaddress.ip_network(other)
            if o.version == net.version and o.overlaps(net):
                raise ValueError(f"originated prefixes {other} and {prefix} overlap")
        clean_origins[prefix] = asn

    if len(roas) > MAX_ROAS:
        raise ValueError(f"at most {MAX_ROAS} ROAs")
    clean_roas = []
    for prefix_text, origin, max_length in roas:
        prefix = _documentation_prefix(prefix_text)
        net = ipaddress.ip_network(prefix)
        if not net.prefixlen <= max_length <= net.max_prefixlen:
            raise ValueError(f"ROA {prefix}: maxLength /{max_length} is out of range")
        if origin != 0 and not any(lo <= origin <= hi for lo, hi in PRIVATE_ASN_RANGES):
            raise ValueError(f"ROA {prefix}: AS{origin} is not a private-use ASN")
        clean_roas.append(Roa(prefix, origin, max_length))

    return Topology(tuple(sorted(asns)), tuple(sorted(map(tuple, p2c))),
                    tuple(sorted(map(tuple, peers))), clean_origins, tuple(clean_roas))


DEFAULT = build_topology(
    asns=list(range(64512, 64521)),
    p2c=[(64512, 64514), (64512, 64516), (64513, 64515), (64513, 64516),
         (64514, 64517), (64514, 64520), (64515, 64518), (64516, 64519), (64516, 64520)],
    peers=[(64512, 64513), (64514, 64515)],
    origins={"192.0.2.0/24": 64517, "198.51.100.0/24": 64518,
             "203.0.113.0/24": 64519, "2001:db8::/32": 64520},
    # The IPv6 maxLength is deliberately loose, to demonstrate the RFC 9319 risk.
    roas=[("192.0.2.0/24", 64517, 24), ("198.51.100.0/24", 64518, 24),
          ("203.0.113.0/24", 64519, 24), ("2001:db8::/32", 64520, 36)],
)
