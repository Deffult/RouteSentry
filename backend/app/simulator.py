# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Deterministic AS-level BGP simulator (Gao-Rexford policies). No network I/O.

Each AS keeps one Adj-RIB-In entry per neighbour, so a later announcement replaces
the earlier one and withdrawals propagate. Updates are delivered one session at a
time in a fixed order; a "tick" is one propagation round.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass

from .security import aspa_state, rov_state
from .topology import Topology

LOCAL_PREF = {"origin": 400, "customer": 300, "peer": 200, "provider": 100}
ATTACKS = ("origin_hijack", "subprefix_hijack", "forged_origin_hijack",
           "forged_origin_subprefix", "route_leak")
DEFENSES = ("rov", "aspa", "otc")
MAX_TICKS = 64


@dataclass(frozen=True)
class Route:
    prefix: str
    path: tuple[int, ...]  # as received: path[0] = neighbour, path[-1] = claimed origin
    learned: str  # origin / customer / peer / provider
    otc: int | None = None  # RFC 9234 Only-To-Customer attribute

    def rank(self):
        return (-LOCAL_PREF[self.learned], len(self.path), self.path)


class Network:
    """Mutable routing state for one topology and one defense deployment."""

    def __init__(self, topo: Topology, defenses: dict[str, frozenset[int]] | None = None,
                 prefixes: list[str] | None = None):
        self.topo = topo
        self.rel = topo.relationships()
        self.providers = topo.providers()
        deploy = defenses or {}
        self.deploy = {d: frozenset(deploy.get(d, ())) for d in DEFENSES}
        self.leakers: set[int] = set()
        self.hostile: set[int] = set()  # their filters cannot be relied upon
        self.local: dict[int, dict[str, Route]] = {a: {} for a in topo.asns}
        self.rib_in: dict[int, dict[str, dict[int, Route]]] = {a: {} for a in topo.asns}
        self.best: dict[int, dict[str, Route]] = {a: {} for a in topo.asns}
        self.rejected: dict[tuple, dict] = {}
        self._pending: set[tuple[int, int, str]] = set()
        for prefix, asn in sorted(topo.origins.items()):
            if prefixes is None or prefix in prefixes:
                self.originate(asn, prefix)

    # -- injection -----------------------------------------------------------
    def originate(self, asn: int, prefix: str, path: tuple[int, ...] = ()) -> None:
        """Announce a prefix. A non-empty `path` is a forged AS_PATH suffix."""
        self.local[asn][prefix] = Route(prefix, path, "origin")
        self._select(asn, prefix)
        self._mark(asn, prefix)

    def start_leaking(self, asn: int) -> None:
        self.leakers.add(asn)
        for prefix in self.best[asn]:
            self._mark(asn, prefix)

    # -- propagation ---------------------------------------------------------
    def _mark(self, asn: int, prefix: str) -> None:
        for neighbour in self.rel[asn]:
            self._pending.add((asn, neighbour, prefix))

    def _uses(self, defense: str, asn: int) -> bool:
        return asn in self.deploy[defense] and asn not in self.hostile

    def _export(self, sender: int, receiver: int, prefix: str):
        route = self.best[sender].get(prefix)
        if route is None:
            return None
        to = self.rel[sender][receiver]
        if not (route.learned in ("origin", "customer") or to == "customer"
                or sender in self.leakers):
            return None
        path = (sender, *route.path)
        if receiver in path:  # sender-side loop check
            return None
        otc = route.otc
        if self._uses("otc", sender):
            if otc is not None and to in ("provider", "peer"):
                self._reject(sender, sender, prefix, path, "otc-egress")
                return None
            if otc is None and to in ("customer", "peer"):
                otc = sender
        return path, otc

    def _import(self, sender: int, receiver: int, prefix: str, advert, tick: int):
        if advert is None:
            return None
        path, otc = advert
        relation = self.rel[receiver][sender]
        if self._uses("rov", receiver) and rov_state(prefix, path[-1], self.topo.roas) == "invalid":
            self._reject(receiver, sender, prefix, path, "rov", tick)
            return None
        if self._uses("aspa", receiver) and aspa_state(
                path, relation == "provider", self.providers) == "invalid":
            self._reject(receiver, sender, prefix, path, "aspa", tick)
            return None
        if self._uses("otc", receiver):
            if otc is not None and (relation == "customer"
                                    or (relation == "peer" and otc != sender)):
                self._reject(receiver, sender, prefix, path, "otc-ingress", tick)
                return None
            if otc is None and relation in ("provider", "peer"):
                otc = sender
        return Route(prefix, path, relation, otc)

    def _reject(self, asn, neighbour, prefix, path, reason, tick=None) -> None:
        key = (asn, neighbour, prefix, path, reason)
        self.rejected.setdefault(key, {"asn": asn, "from": neighbour, "prefix": prefix,
                                       "path": list(path), "reason": reason, "tick": tick})

    def _select(self, asn: int, prefix: str) -> bool:
        candidates = list(self.rib_in[asn].get(prefix, {}).values())
        if prefix in self.local[asn]:
            candidates.append(self.local[asn][prefix])
        new = min(candidates, key=Route.rank) if candidates else None
        if new == self.best[asn].get(prefix):
            return False
        if new is None:
            del self.best[asn][prefix]
        else:
            self.best[asn][prefix] = new
        return True

    def converge(self, on_tick: Callable[[int, list[dict]], None] | None = None) -> bool:
        """Deliver updates until quiet. Returns False if MAX_TICKS is exceeded."""
        for tick in range(1, MAX_TICKS + 1):
            if not self._pending:
                return True
            batch, self._pending = sorted(self._pending), set()
            changes = []
            for sender, receiver, prefix in batch:
                route = self._import(sender, receiver, prefix,
                                     self._export(sender, receiver, prefix), tick)
                table = self.rib_in[receiver].setdefault(prefix, {})
                if route is None:
                    table.pop(sender, None)
                else:
                    table[sender] = route
                if self._select(receiver, prefix):
                    new = self.best[receiver].get(prefix)
                    changes.append(event(tick, receiver, prefix, new))
                    self._mark(receiver, prefix)
            if on_tick and changes:
                on_tick(tick, changes)
        return not self._pending


def event(tick: int, asn: int, prefix: str, route: Route | None) -> dict:
    """A best-route change as seen by a monitor at `asn` (path=None means withdrawn)."""
    if route is None:
        return {"tick": tick, "asn": asn, "prefix": prefix, "path": None, "origin": None,
                "learned": None}
    full = [asn, *route.path]
    return {"tick": tick, "asn": asn, "prefix": prefix, "path": full, "origin": full[-1],
            "learned": route.learned}


def more_specific(prefix: str) -> str:
    return str(next(ipaddress.ip_network(prefix).subnets(prefixlen_diff=1)))


def validate_scenario(topo: Topology, anomaly: str, attacker: int, victim_prefix: str) -> None:
    if anomaly != "none" and anomaly not in ATTACKS:
        raise ValueError(f"unknown anomaly {anomaly!r}")
    if victim_prefix not in topo.origins:
        raise ValueError("victim_prefix is not originated in this topology")
    if anomaly != "none":
        if attacker not in topo.asns:
            raise ValueError("attacker ASN is not in the topology")
        if attacker == topo.origins[victim_prefix]:
            raise ValueError(f"AS{attacker} legitimately originates {victim_prefix}; "
                             "choose a different attacker or victim prefix")


def inject(net: Network, anomaly: str, attacker: int, victim_prefix: str) -> str | None:
    """Apply an attack to a converged network. Returns the announced prefix, if any."""
    if anomaly == "none":
        return None
    net.hostile.add(attacker)
    if anomaly == "route_leak":
        net.start_leaking(attacker)
        return None
    prefix = more_specific(victim_prefix) if "subprefix" in anomaly else victim_prefix
    forged = (net.topo.origins[victim_prefix],) if anomaly.startswith("forged") else ()
    net.originate(attacker, prefix, forged)
    return prefix
