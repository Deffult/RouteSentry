# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Data-plane view: where does traffic for the victim address actually go?"""
from __future__ import annotations

import ipaddress

from .simulator import Network

STATUSES = ("delivered", "intercepted", "hijacked", "loop", "unreachable")


def target_address(victim_prefix: str) -> str:
    return str(ipaddress.ip_network(victim_prefix).network_address + 1)


def lookup(net: Network, asn: int, address):
    """Longest-prefix match over the AS's best routes."""
    matches = [(n.prefixlen, r) for p, r in net.best[asn].items()
               if (n := ipaddress.ip_network(p)).version == address.version and address in n]
    return max(matches, key=lambda m: m[0])[1] if matches else None


def trace(net: Network, source: int, victim: int, address) -> tuple[str, list[int]]:
    """Follow next hops. Status is 'delivered', 'hijacked', 'loop' or 'unreachable'."""
    hops = [source]
    while True:
        here = hops[-1]
        if here == victim:  # a connected route always beats anything learned by BGP
            return "delivered", hops
        route = lookup(net, here, address)
        if route is None:
            return "unreachable", hops
        if route.learned == "origin":
            return "hijacked", hops
        nxt = route.path[0]
        if nxt in hops:
            return "loop", [*hops, nxt]
        hops.append(nxt)


def snapshot(net: Network, victim_prefix: str, attacker: int | None,
             baseline: dict | None = None) -> dict[str, dict]:
    """Traffic outcome for every AS other than the victim and the attacker.

    'intercepted' means delivery succeeds but newly passes through the attacker.
    """
    victim = net.topo.origins[victim_prefix]
    address = ipaddress.ip_address(target_address(victim_prefix))
    out = {}
    for asn in net.topo.asns:
        if asn in (victim, attacker):
            continue
        status, hops = trace(net, asn, victim, address)
        if status == "delivered" and attacker in hops:
            before = baseline.get(str(asn), {}).get("hops", []) if baseline else []
            if attacker not in before:
                status = "intercepted"
        out[str(asn)] = {"status": status, "hops": hops}
    return out


def harmed(after: dict, before: dict) -> list[int]:
    """ASes whose traffic is worse off than before the attack."""
    return sorted(int(a) for a, t in after.items()
                  if t["status"] in ("hijacked", "intercepted", "loop")
                  or (t["status"] == "unreachable" and before[a]["status"] != "unreachable"))
