"""Pre-incident routing table, built from a real RouteViews RIB dump.

`Baseline` is a plain prefix -> origins mapping (so it drops straight into the
detector), plus a fast longest-prefix `cover()` lookup. Scanning every known
prefix for every observation would make a real back-test quadratic; the length
walk below is O(prefix length) instead.
"""
from __future__ import annotations

import ipaddress
import json
import os

from .mrt import records


class Baseline(dict):
    """prefix -> set of origins, with longest-prefix-match lookup."""

    def __init__(self, origins: dict[str, set[int]], peers: set[int] | None = None):
        super().__init__({p: frozenset(v) for p, v in origins.items()})
        self.peers = peers or set()
        self._by_len: dict[int, dict[int, tuple[str, frozenset]]] = {}
        for prefix, values in self.items():
            net = ipaddress.ip_network(prefix)
            self._by_len.setdefault(net.prefixlen, {})[int(net.network_address)] = (prefix, values)

    def cover(self, net) -> str | None:
        """Most specific baseline prefix that contains `net`, or None."""
        addr = int(net.network_address)
        bits = net.max_prefixlen
        for plen in range(net.prefixlen, -1, -1):
            masked = addr & (((1 << bits) - 1) ^ ((1 << (bits - plen)) - 1))
            hit = self._by_len.get(plen, {}).get(masked)
            if hit is not None:
                return hit[0]
        return None

    def to_json(self) -> dict:
        return {"peers": sorted(self.peers),
                "origins": {p: sorted(v) for p, v in sorted(self.items())}}


def from_rib(paths: list[str]) -> Baseline:
    """Origins per prefix, as announced by every collector peer in the dumps."""
    origins: dict[str, set[int]] = {}
    peers: set[int] = set()
    for path in paths:
        for rec in records(path):
            if not rec.path:
                continue
            peers.add(rec.peer_as)
            seen = origins.get(rec.prefix)
            if seen is None:
                origins[rec.prefix] = {rec.path[-1]}
            else:
                seen.add(rec.path[-1])
    return Baseline(origins, peers)


def load(path: str) -> Baseline:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return Baseline({p: set(v) for p, v in data["origins"].items()}, set(data["peers"]))


def save(baseline: Baseline, path: str) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(baseline.to_json(), fh)
    os.replace(tmp, path)


def cached(paths: list[str], cache: str) -> Baseline:
    if os.path.exists(cache):
        return load(cache)
    baseline = from_rib(paths)
    save(baseline, cache)
    return baseline
