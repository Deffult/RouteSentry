"""Back-test the detector against documented routing incidents in real archives.

Everything the detector judges comes from outside this project: RouteViews MRT
archives (real announcements), CAIDA AS relationships (real topology) and
published incident write-ups (ground truth). The detector itself is unchanged:
the same signals, classification and scoring that the lab uses.

Run: `python -m app.realdata --incident youtube-2008`
"""
from __future__ import annotations

import ipaddress
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..detector import detect
from . import baseline as baseline_mod
from . import observe
from .asrel import RelIndex


def ts(text: str) -> int:
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def iso(value: int) -> str:
    return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class RealWorld:
    """The little bit of `Topology` the detector actually uses."""

    def __init__(self, rel: RelIndex, peers, roas=()):
        self._rel = rel
        self.asns = tuple(sorted(peers))
        self.roas = tuple(roas)

    def relationships(self):
        return self._rel


@dataclass
class Incident:
    id: str
    title: str
    source: str
    attacker: int
    expected: str            # documented attack class
    window: tuple[str, str]
    control: tuple[str, str]
    rib: str
    asrel: str
    updates: list[str]
    control_updates: list[str]
    prefixes: list[str] = field(default_factory=list)
    signature: tuple[int, int] | None = None  # consecutive AS pair from the write-up
    derive: str = "signature"  # or "attacker_origin": prefixes the attacker should not originate
    note: str = ""

    def watchlist(self, paths: list[str], baseline=None) -> set[str]:
        """Documented prefixes, or the ones the published signature hits."""
        if self.prefixes:
            return set(self.prefixes)
        if self.derive == "attacker_origin":
            return self._attacker_origin(paths, baseline)
        if not self.signature:
            return set()
        a, b = self.signature
        found = set()
        for obs in observe.stream(paths, ts(self.window[0]), ts(self.window[1])):
            hops = obs.path
            for i in range(len(hops) - 1):
                if hops[i] == a and hops[i + 1] == b:
                    found.add(obs.prefix)
                    break
        return found

    def _attacker_origin(self, paths: list[str], baseline) -> set[str]:
        """Prefixes the attacker originated that the baseline says belong elsewhere."""
        found = set()
        for obs in observe.stream(paths, ts(self.window[0]), ts(self.window[1])):
            if obs.origin != self.attacker:
                continue
            known = baseline.get(obs.prefix) if baseline is not None else None
            if known is None or self.attacker not in known:
                found.add(obs.prefix)
        return found


def run_incident(inc: Incident, cache_dir: str, log=None, parts=("case", "control")) -> dict:
    log = log or (lambda message: print(message, file=sys.stderr))
    since, until = ts(inc.window[0]), ts(inc.window[1])
    rib_cache = f"{cache_dir}/baseline-{inc.id}.json"
    t0 = time.time()
    base = baseline_mod.cached([inc.rib], rib_cache)
    log(f"  baseline: {len(base):,} prefixes, {len(base.peers)} collector peers "
        f"({time.time() - t0:.0f}s)")
    rel = RelIndex.load(inc.asrel)
    log(f"  relationships: {len(rel):,} directed links")
    world = RealWorld(rel, base.peers)

    watch = inc.watchlist(inc.updates, base)
    log(f"  documented prefixes: {len(watch)}")

    t0 = time.time()
    seen = 0
    found: list[dict] = []

    def counted():
        nonlocal seen
        for event in observe.events(inc.updates, since, until):
            seen += 1
            yield event

    if "case" in parts:
        found = detect(counted(), world, base, population=len(base.peers))
        log(f"  {seen:,} announcements judged in {time.time() - t0:.0f}s -> {len(found)} incidents")

    case = evaluate(found, watch, inc)
    if "control" not in parts:
        return {"id": inc.id, "title": inc.title, "source": inc.source,
                "attacker": inc.attacker, "expected": inc.expected, "note": inc.note,
                "window": inc.window, "control": inc.control,
                "announcements": seen, "control_announcements": 0,
                "prefixes": sorted(watch), "hours": round((until - since) / 3600, 2),
                "case": case, "incidents": summarise(found),
                "control_incidents": [], "control_alarms_on_watchlist": []}
    c_since, c_until = ts(inc.control[0]), ts(inc.control[1])
    c_seen = 0

    def counted_control():
        nonlocal c_seen
        for event in observe.events(inc.control_updates, c_since, c_until):
            c_seen += 1
            yield event

    control = detect(counted_control(), world, base, population=len(base.peers))
    log(f"  control: {c_seen:,} announcements -> {len(control)} incidents")
    hours = (until - since) / 3600
    return {
        "id": inc.id, "title": inc.title, "source": inc.source,
        "attacker": inc.attacker, "expected": inc.expected, "note": inc.note,
        "window": inc.window, "control": inc.control,
        "announcements": seen, "control_announcements": c_seen,
        "prefixes": sorted(watch), "hours": round(hours, 2),
        "case": case, "incidents": summarise(found),
        "control_incidents": summarise(control),
        "control_alarms_on_watchlist": [i for i in summarise(control)
                                        if set(i["prefixes"]) & watch],
    }


def evaluate(found: list[dict], watch: set[str], inc: Incident) -> dict:
    """Did we raise an incident on a documented prefix that names the attacker?"""
    hits = [i for i in found if set(i["prefixes"]) & watch]
    named = [i for i in hits if i["suspect_asn"] == inc.attacker]
    return {
        "detected": bool(hits),
        "attributed": bool(named),
        "class": named[0]["kind"] if named else (hits[0]["kind"] if hits else None),
        "class_matches": bool(named) and named[0]["kind"] == inc.expected,
        "first_seen": iso(named[0]["first_ts"]) if named and named[0]["first_ts"] else None,
        "risk_score": named[0]["risk_score"] if named else None,
        "incidents_on_watchlist": len(hits),
        "suspects_on_watchlist": sorted({i["suspect_asn"] for i in hits}),
    }


def summarise(incidents: list[dict]) -> list[dict]:
    return [{"kind": i["kind"], "suspect_asn": i["suspect_asn"], "prefixes": i["prefixes"],
             "blast_radius": i.get("blast_radius", len(i["prefixes"])),
             "observers": len(i["observers"]), "risk_score": i["risk_score"],
             "severity": i["severity"], "confidence": i["confidence"],
             "first_ts": i["first_ts"], "last_ts": i["last_ts"],
             "sample_path": i["sample_path"]}
            for i in sorted(incidents, key=lambda i: (-i.get("blast_radius", 0),
                                                      -i["risk_score"], i["suspect_asn"]))]


def dumps(result: dict) -> str:
    return json.dumps(result, indent=2, default=str)
