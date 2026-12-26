"""Read-only reports behind the product's pages.

Every number here comes from the topology model, the security checks or the
simulator; nothing is computed in the browser. The pages are views of these
functions, which is what keeps a page from ever showing a number the engine did
not produce.
"""
from __future__ import annotations

import ipaddress
import json

from .realdata import bundle
from .security import rov_state
from .simulator import Network
from .topology import DOC_NETWORKS, Topology


def _documentation(prefix: str) -> str:
    net = ipaddress.ip_network(prefix, strict=False)
    if not any(net.version == d.version and net.subnet_of(d) for d in DOC_NETWORKS):
        raise ValueError("prefix is outside the documentation ranges (RFC 5737 / RFC 3849)")
    return str(net)


def prefix_report(topo: Topology, prefix: str) -> dict:
    """Everything the lab knows about one prefix."""
    text = _documentation(prefix)
    net = ipaddress.ip_network(text)
    origin = topo.origins.get(text)
    covering = [p for p in topo.origins
                if (n := ipaddress.ip_network(p)).version == net.version and net.subnet_of(n)]
    inside = max(covering, key=lambda p: ipaddress.ip_network(p).prefixlen) if covering else None
    roas = [r for r in topo.roas
            if (n := ipaddress.ip_network(r.prefix)).version == net.version and net.subnet_of(n)]
    authorised = sorted({r.origin for r in roas})
    state = rov_state(text, origin, topo.roas) if origin is not None else "not-found"
    # Would this prefix be accepted if a different AS originated it?
    outsider = next((a for a in topo.asns if a not in authorised), None)
    owner = authorised[0] if authorised else None
    # What would happen if the owner forged a more-specific? That is the RFC 9319
    # risk, and it is the question a loose maxLength answers.
    sub = next(iter(net.subnets(prefixlen_diff=1)), None) if net.prefixlen < net.max_prefixlen else None
    same_origin = rov_state(str(sub), owner, topo.roas) if owner is not None and sub else None
    loose = same_origin == "valid"
    return {
        "prefix": text,
        "in_lab": origin is not None,
        "origin": origin,
        "origin_as_name": f"AS{origin}" if origin is not None else None,
        "covered_by": inside,
        "covered_by_origin": topo.origins.get(inside) if inside else None,
        "more_specific_of_lab_prefix": bool(inside and inside != text),
        "roas": [{"prefix": r.prefix, "origin": r.origin, "max_length": r.max_length} for r in roas],
        "authorised_origins": authorised,
        "rov_state": state,
        "max_length": max((r.max_length for r in roas), default=None),
        "would_accept_outsider": None if outsider is None else rov_state(text, outsider, topo.roas),
        "same_origin_state": same_origin,
        "hijack_visibility": (
            "a forged-origin sub-prefix here stays RPKI-valid (loose maxLength, RFC 9319)" if loose
            else "RPKI rejects a foreign origin for this prefix" if outsider is not None
            and rov_state(text, outsider, topo.roas) == "invalid"
            else "RPKI alone would not stop a hijack of this prefix"),
    }


def as_report(topo: Topology, asn: int) -> dict:
    """One AS's position in the lab: who it buys from, sells to, peers with."""
    if asn not in topo.asns:
        raise ValueError(f"AS{asn} is not in the lab topology")
    rel = topo.relationships()
    neighbours = rel[asn]
    providers = sorted(a for a, kind in neighbours.items() if kind == "provider")
    customers = sorted(a for a, kind in neighbours.items() if kind == "customer")
    peers = sorted(a for a, kind in neighbours.items() if kind == "peer")
    net = Network(topo)
    net.converge()
    reachable = sorted(p for p, route in net.best[asn].items() if route.path)
    originated = sorted(p for p, owner in topo.origins.items() if owner == asn)
    return {
        "asn": asn,
        "providers": providers,
        "customers": customers,
        "peers": peers,
        "degree": len(neighbours),
        "role": ("transit" if customers else "stub") if providers or customers else "peer-only",
        "originates": originated,
        "reaches": len(reachable),
        "prefixes_in_lab": len(topo.origins),
        "cannot_reach": sorted(set(topo.origins) - set(reachable)),
    }


def timeline(run: dict) -> dict:
    """A run's frames as a compact timeline for the timeline page."""
    frames = run.get("frames") or []
    steps = []
    for frame in frames:
        counts: dict[str, int] = {}
        for traffic in frame["traffic"].values():
            counts[traffic["status"]] = counts.get(traffic["status"], 0) + 1
        steps.append({"tick": frame["tick"], "changed_asns": frame["asns_changed"],
                      "counts": counts,
                      "harmed": sum(counts.get(s, 0) for s in ("hijacked", "intercepted", "loop"))})
    return {"run_id": run.get("id"), "anomaly": run["anomaly"], "attacker": run["attacker"],
            "victim_prefix": run["victim_prefix"], "steps": steps,
            "incidents": [{"kind": i["kind"], "suspect_asn": i["suspect_asn"],
                           "first_tick": i.get("first_tick"), "risk_score": i["risk_score"]}
                          for i in run.get("incidents", [])],
            "converged": run.get("converged", True)}


REPLAYS = bundle.DEFAULT_PATH.parent / "replays.json"


def replays(data: dict | None = None) -> dict:
    """The bundled replay traces, and a short index of them."""
    with open(REPLAYS, encoding="utf-8") as fh:
        payload = json.load(fh)
    payload = data or payload
    return {
        "generated_at": payload["generated_at"],
        "method": payload["method"],
        "index": [{"id": t["id"], "title": t["title"], "source": t["source"],
                   "attacker": t["attacker"], "window": t["window"],
                   "prefixes": t["prefixes"], "steps": len(t["steps"]),
                   "bucket_seconds": t["bucket_seconds"]} for t in payload["traces"]],
    }


def replay(trace_id: str, data: dict | None = None) -> dict:
    with open(REPLAYS, encoding="utf-8") as fh:
        payload = data or json.load(fh)
    for trace in payload["traces"]:
        if trace["id"] == trace_id:
            return trace
    raise ValueError(f"unknown replay {trace_id!r}")


def benchmark(data: dict | None = None) -> dict:
    """The before/after numbers the benchmark page shows, from the bundled results."""
    data = data or bundle.load()
    rows = []
    for inc in data["incidents"]:
        rows.append({
            "id": inc["id"], "title": inc["title"], "source": inc["source"],
            "detected": inc["detected"], "attributed": inc["attributed"],
            "class": inc["class"], "first_alarm": inc["first_alarm"],
            "watchlist_size": inc["watchlist_size"],
            "announcements": inc["announcements"],
            "incident_count": inc["incident_count"],
            "control_incident_count": inc["control_incident_count"],
            "control_alarms_on_watchlist": inc["control_alarms_on_watchlist"],
            "rank_by_blast": inc["rank_by_blast"], "rank_by_risk": inc["rank_by_risk"],
        })
    return {
        "generated_at": data.get("generated_at"),
        "method": data.get("method"),
        "sources": data.get("sources", []),
        "ranking_rule": "blast radius (distinct prefixes claimed), then risk score",
        "rows": rows,
    }
