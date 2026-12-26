"""Rule-based detector with evidence correlation and a transparent risk score.

The detector never sees the scenario parameters (attacker, attack type). It only
gets best-route changes plus what a real operator could know: the pre-incident
routing table, the RPKI ROAs and the AS relationship data.
"""
from __future__ import annotations

import ipaddress
from itertools import pairwise

from .security import rov_state, valley_violation
from .topology import Topology

# signal -> independent evidence source it comes from
SOURCES = {"rpki_invalid_origin": "RPKI", "rpki_invalid_length": "RPKI",
           "origin_change": "baseline", "new_more_specific": "baseline",
           "unknown_adjacency": "relationships", "valley_violation": "relationships"}

BASE_SCORE = {"subprefix_hijack": 60, "forged_origin_subprefix": 60, "origin_hijack": 50,
              "forged_origin_hijack": 50, "route_leak": 45,
              "invalid_announcement": 25, "unexpected_more_specific": 20}
SEVERITY = ((80, "critical"), (60, "high"), (35, "medium"), (0, "low"))


def _relation(rel, a: int, b: int):
    """Relationship of b to a, from either a nested dict or an index object."""
    fast = getattr(rel, "relation", None)
    if fast is not None:
        return fast(a, b)
    return rel.get(a, {}).get(b)


def _known(rel, asn: int) -> bool:
    """Whether the relationship data says anything at all about this AS.

    A link that is missing between two ASes the dataset does not describe is
    missing coverage, not evidence. Only a link missing between two networks it
    does describe is worth reporting.
    """
    known = getattr(rel, "known", None)
    if known is not None:
        return known(asn)
    return asn in rel


def _baseline_cover(net, baseline):
    """The most specific pre-incident prefix covering `net`, if any.

    A real routing table has a few hundred thousand prefixes, so a baseline may
    supply its own `cover()`; the scan below is the exact fallback for a plain
    dict.
    """
    fast = getattr(baseline, "cover", None)
    if fast is not None:
        return fast(net)
    found = [b for b in baseline
             if (n := ipaddress.ip_network(b)).version == net.version and net.subnet_of(n)]
    return max(found, key=lambda b: ipaddress.ip_network(b).prefixlen) if found else None


def signals_for(event: dict, topo: Topology, rel, baseline: dict[str, set[int]]) -> list[tuple]:
    """Return (signal, suspect_asn, detail) tuples for one route observation."""
    prefix, path, origin = event["prefix"], event["path"], event["origin"]
    net = ipaddress.ip_network(prefix)
    out = []
    cover = _baseline_cover(net, baseline)
    if cover is not None:
        if cover != prefix:
            out.append(("new_more_specific", origin, {"covering_prefix": cover}))
        if origin not in baseline[cover]:
            out.append(("origin_change", origin, {"previous_origins": sorted(baseline[cover])}))
    if rov_state(prefix, origin, topo.roas) == "invalid":
        covering = [r for r in topo.roas
                    if (n := ipaddress.ip_network(r.prefix)).version == net.version
                    and net.subnet_of(n)]
        same_origin = [r for r in covering if r.origin == origin]
        if same_origin:
            out.append(("rpki_invalid_length", origin,
                        {"max_length": max(r.max_length for r in same_origin)}))
        else:
            out.append(("rpki_invalid_origin", origin,
                        {"authorized_origins": sorted({r.origin for r in covering})}))
    unknown = [(x, y) for x, y in pairwise(path)
               if _relation(rel, x, y) is None and _known(rel, x) and _known(rel, y)]
    if unknown:
        x, y = unknown[-1]  # the one closest to the origin
        out.append(("unknown_adjacency", x, {"link": [x, y]}))
    else:
        valley = valley_violation(path, rel)
        if valley:
            out.append(("valley_violation", valley[0], {"link": list(valley)}))
    return out


def classify(signals: set[str]) -> str:
    foreign = signals & {"origin_change", "rpki_invalid_origin"}
    specific = "new_more_specific" in signals
    if "unknown_adjacency" in signals:
        return "forged_origin_subprefix" if specific else "forged_origin_hijack"
    if foreign:
        return "subprefix_hijack" if specific else "origin_hijack"
    if "valley_violation" in signals:
        return "route_leak"
    if "rpki_invalid_length" in signals:
        return "invalid_announcement"
    return "unexpected_more_specific"


def detect(events, topo: Topology, baseline, population: int | None = None) -> list[dict]:
    """Correlate signals into one incident per (classification, suspect AS).

    `population` is how many observers the spread share is measured against; it
    defaults to the topology's AS count, and a real-data caller passes the number
    of collector peers instead.
    """
    rel = topo.relationships()
    observers_total = population if population is not None else len(topo.asns) - 1
    incidents: dict[tuple, dict] = {}
    for e in events:
        # Locally originated routes are not observations of a propagated announcement.
        if e["path"] is None or e["learned"] == "origin":
            continue
        found = signals_for(e, topo, rel, baseline)
        if not found:
            continue
        kind = classify({s for s, _, _ in found})
        preferred = {"route_leak": "valley_violation", "forged_origin_hijack": "unknown_adjacency",
                     "forged_origin_subprefix": "unknown_adjacency"}.get(kind)
        suspect = next((who for s, who, _ in found if s == preferred), found[0][1])
        inc = incidents.setdefault((kind, suspect), {
            "kind": kind, "suspect_asn": suspect, "prefixes": set(), "signals": {},
            "observers": set(), "first_tick": e["tick"], "sample_path": e["path"],
            "sample_prefix": e["prefix"], "first_ts": e.get("ts"), "last_ts": e.get("ts")})
        inc["prefixes"].add(e["prefix"])
        inc["observers"].add(e["asn"])
        if e.get("ts") is not None:
            inc["first_ts"] = min(inc["first_ts"] or e["ts"], e["ts"])
            inc["last_ts"] = max(inc["last_ts"] or e["ts"], e["ts"])
        for signal, _, detail in found:
            inc["signals"].setdefault(signal, dict(detail, prefix=e["prefix"], path=e["path"]))

    results = []
    for inc in incidents.values():
        sources = sorted({SOURCES[s] for s in inc["signals"]})
        spread = len(inc["observers"]) / max(1, observers_total)
        breakdown = {"attack_class": BASE_SCORE[inc["kind"]],
                     "corroboration": 5 * (len(sources) - 1),
                     "spread": round(30 * min(1.0, spread))}
        score = min(100, sum(breakdown.values()))
        inc.update(
            blast_radius=len(inc["prefixes"]),
            prefixes=sorted(inc["prefixes"]), observers=sorted(inc["observers"]),
            signals=[dict(d, signal=s, source=SOURCES[s]) for s, d in sorted(inc["signals"].items())],
            evidence_sources=sources, confidence="high" if len(sources) > 1 else "medium",
            risk_score=score, score_breakdown=breakdown,
            severity=next(label for floor, label in SEVERITY if score >= floor))
        results.append(inc)
    # Rank by how much of the Internet the incident claims, then by how unusual it
    # looks: a leak that moves 64,000 prefixes matters more than a strange-looking
    # announcement about four of them.
    return sorted(results, key=lambda i: (-i["blast_radius"], -i["risk_score"],
                                          i["kind"], i["suspect_asn"]))
