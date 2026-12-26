"""Routing security checks: RPKI origin validation and ASPA path verification."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from itertools import pairwise

from .topology import Roa


def rov_state(prefix: str, origin: int, roas: Iterable[Roa]) -> str:
    """RFC 6811 route origin validation: 'valid', 'invalid' or 'not-found'."""
    net = ipaddress.ip_network(prefix)
    covered = False
    for roa in roas:
        roa_net = ipaddress.ip_network(roa.prefix)
        if roa_net.version != net.version or not net.subnet_of(roa_net):
            continue
        covered = True
        if roa.origin == origin and origin != 0 and net.prefixlen <= roa.max_length:
            return "valid"
    return "invalid" if covered else "not-found"


def _authorized(providers: Mapping[int, frozenset[int]], customer: int, provider: int) -> str:
    if customer not in providers:
        return "no-attestation"
    return "provider" if provider in providers[customer] else "not-provider"


def aspa_state(path: Sequence[int], from_provider: bool,
               providers: Mapping[int, frozenset[int]]) -> str:
    """ASPA AS_PATH verification (draft-ietf-sidrops-aspa-verification).

    `path` is ordered as received: path[0] is the sending neighbour, path[-1] the
    origin. Returns 'valid', 'invalid' or 'unknown'. AS_SETs and transparent route
    servers are not modelled. Prepending is collapsed first.
    """
    hops: list[int] = []
    for asn in reversed(path):  # origin first: hops[0] is AS(1) in the draft
        if not hops or hops[-1] != asn:
            hops.append(asn)
    n = len(hops)
    if n == 0:
        return "invalid"
    up = [_authorized(providers, hops[i], hops[i + 1]) for i in range(n - 1)]
    down = [_authorized(providers, hops[j], hops[j - 1]) for j in range(n - 1, 0, -1)]

    def ramp(checks: list[str], blocking: tuple[str, ...]) -> int:
        # Number of ASes on the ramp, counted from its own end of the path.
        return next((i + 1 for i, c in enumerate(checks) if c in blocking), n)

    strict = ("not-provider",)
    loose = ("not-provider", "no-attestation")
    max_up, min_up = ramp(up, strict), ramp(up, loose)
    if from_provider:
        max_down, min_down = ramp(down, strict), ramp(down, loose)
    else:  # received from a customer or peer: the whole path must be an up-ramp
        max_down = min_down = 0
    if max_up + max_down < n:
        return "invalid"
    if min_up + min_down < n:
        return "unknown"
    return "valid"


def _relation(rel, a: int, b: int):
    fast = getattr(rel, "relation", None)
    if fast is not None:
        return fast(a, b)
    return rel.get(a, {}).get(b)


def valley_violation(path: Sequence[int], rel):
    """Return the (leaker, next_as) edge where a path stops being valley-free, else None.

    `path` is ordered receiver .. origin. Hops with an unknown relationship are
    skipped; they are reported separately as unknown adjacencies.
    """
    descending = False
    forward = list(reversed(path))  # origin -> receiver
    for x, y in pairwise(forward):
        relation = _relation(rel, x, y)
        if relation is None:
            continue
        if relation in ("provider", "peer") and descending:
            return (x, y)
        if relation != "provider":
            descending = True
    return None
