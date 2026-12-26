"""Compact replay traces built from the real archives.

A replay is what a table cannot give: the state of one incident, in time order,
as the collectors saw it. Aggregated per time bucket and per origin, so a
five-hour window over 64,000 prefixes still fits in a small file.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from . import baseline as baseline_mod
from . import observe

BUCKET = 300  # seconds


def _ts(text: str) -> int:
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def build(inc, cache_dir: str, bucket_seconds: int = BUCKET, log=None) -> dict:
    log = log or (lambda message: None)
    since, until = _ts(inc.window[0]), _ts(inc.window[1])
    base = baseline_mod.cached([inc.rib], f"{cache_dir}/baseline-{inc.id}.json")
    watch = inc.watchlist(inc.updates, base)
    log(f"  replay: {len(watch):,} documented prefixes")

    buckets: dict[int, dict[int, dict]] = defaultdict(lambda: defaultdict(
        lambda: {"observers": set(), "prefixes": set(), "path": None}))
    for obs in observe.stream(inc.updates, since, until):
        if obs.prefix not in watch:
            continue
        slot = since + ((obs.ts - since) // bucket_seconds) * bucket_seconds
        entry = buckets[slot][obs.origin]
        entry["observers"].add(obs.observer)
        entry["prefixes"].add(obs.prefix)
        if entry["path"] is None or len(obs.path) < len(entry["path"]):
            entry["path"] = obs.path

    def shape(slot: int) -> list[dict]:
        return [{"origin": origin, "observers": len(entry["observers"]),
                 "prefixes": len(entry["prefixes"]), "path": list(entry["path"] or ())}
                for origin, entry in sorted(buckets[slot].items(),
                                            key=lambda kv: -len(kv[1]["prefixes"]))]

    # Every bucket in the window, carrying the last known state forward: an
    # incident is mostly silence between announcements, and the silence is part
    # of the story.
    steps = []
    state: list[dict] = []
    for slot in range(since, until + 1, bucket_seconds):
        if slot in buckets:
            state = shape(slot)
        steps.append({"ts": slot, "origins": [dict(o) for o in state],
                      "prefixes_seen": sum(o["prefixes"] for o in state)})
    return {
        "id": inc.id, "title": inc.title, "source": inc.source,
        "attacker": inc.attacker, "expected": inc.expected,
        "window": list(inc.window), "bucket_seconds": bucket_seconds,
        "prefixes": len(watch), "steps": steps,
    }
