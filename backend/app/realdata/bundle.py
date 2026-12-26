"""Trimmed, UI-ready form of the real-data back-test results.

The back-test produces full result files (one incident can name 64,000 prefixes).
The pages need the shape, not the bulk, so this module keeps a sample of prefixes
and the counts, and records the provenance of every number.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "data" / "realdata.json"
SAMPLE = 8


def _incident(inc: dict, rank: int) -> dict:
    prefixes = inc.get("prefixes") or []
    return {
        "rank": rank,
        "kind": inc["kind"],
        "suspect_asn": inc["suspect_asn"],
        "blast_radius": inc.get("blast_radius", len(prefixes)),
        "prefixes_sample": prefixes[:SAMPLE],
        "risk_score": inc["risk_score"],
        "severity": inc["severity"],
        "confidence": inc["confidence"],
        "first_ts": inc.get("first_ts"),
        "last_ts": inc.get("last_ts"),
        "sample_path": inc.get("sample_path") or [],
    }


def trim(result: dict) -> dict:
    """One result file, reduced to what a page shows."""
    incidents = result.get("incidents", [])
    ranked = sorted(incidents, key=lambda i: (-i.get("blast_radius", 0), -i["risk_score"],
                                              i["suspect_asn"]))
    by_risk = sorted(incidents, key=lambda i: (-i["risk_score"], i["suspect_asn"]))
    case = result["case"]
    true = next((i for i in ranked if i["suspect_asn"] == result["attacker"]
                 and i["kind"] == result["expected"]), None)
    return {
        "id": result["id"],
        "title": result["title"],
        "source": result["source"],
        "attacker": result["attacker"],
        "expected": result["expected"],
        "note": result.get("note", ""),
        "window": result["window"],
        "control": result["control"],
        "announcements": result["announcements"],
        "control_announcements": result.get("control_announcements", 0),
        "watchlist_size": len(result.get("prefixes", [])),
        "detected": case["detected"],
        "attributed": case["attributed"],
        "class": case["class"],
        "class_matches": case["class_matches"],
        "first_alarm": case["first_seen"],
        "risk_score": case["risk_score"],
        "incident_count": len(incidents),
        "control_incident_count": len(result.get("control_incidents", [])),
        "control_alarms_on_watchlist": len(result.get("control_alarms_on_watchlist", [])),
        "rank_by_blast": (ranked.index(true) + 1) if true else None,
        "rank_by_risk": (by_risk.index(true) + 1) if true else None,
        "top_incidents": [_incident(i, n) for n, i in enumerate(ranked[:12], 1)],
        "watchlist_sample": (result.get("prefixes") or [])[:SAMPLE],
    }


def merge(results: list[dict], sources: list[str] | None = None) -> dict:
    """Merge result files by incident id, so a control-only run fills a gap."""
    by_id: dict[str, dict] = {}
    for result in results:
        existing = by_id.get(result["id"])
        if existing is None:
            by_id[result["id"]] = dict(result)
            continue
        for key, value in result.items():
            if existing.get(key) in (None, [], 0, "") and value not in (None, [], 0, ""):
                existing[key] = value
    merged = list(by_id.values())
    return {
        "generated_at": datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "method": "python -m app.realdata, then scripts/bundle_realdata.py",
        "sources": sources or [],
        "incidents": [trim(r) for r in merged],
    }


def load(path: str | Path | None = None) -> dict:
    with open(path or DEFAULT_PATH, encoding="utf-8") as fh:
        return json.load(fh)
