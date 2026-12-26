"""Batch prefix analysis: the prefix report, one row per prefix, for a whole list.

A network asking "which of my prefixes is exposed?" should not have to paste them
in one at a time. This takes a list, answers each with the same report the single
lookup page uses, and adds a summary a human can act on.
"""
from __future__ import annotations

import ipaddress

from .pages import prefix_report
from .topology import Topology


def analyse(prefixes: list[str], topo: Topology, limit: int = 500) -> dict:
    if not prefixes:
        raise ValueError("prefixes: send at least one prefix")
    if len(prefixes) > limit:
        raise ValueError(f"prefixes: at most {limit} per request")
    rows, errors = [], []
    for raw in prefixes:
        text = str(raw).strip()
        if not text:
            continue
        try:
            rows.append(prefix_report(topo, text))
        except ValueError as exc:
            errors.append({"prefix": text, "error": str(exc)})
    states: dict[str, int] = {}
    for row in rows:
        states[row["rov_state"]] = states.get(row["rov_state"], 0) + 1
    exposed = [r["prefix"] for r in rows if r["hijack_visibility"].startswith("a forged-origin")]
    unprotected = [r["prefix"] for r in rows if r["rov_state"] == "not-found"]
    return {
        "asked": len(prefixes), "answered": len(rows), "errors": errors,
        "rows": rows,
        "summary": {
            "rov_states": states,
            "in_lab": sum(1 for r in rows if r["in_lab"]),
            "more_specifics": sum(1 for r in rows if r["more_specific_of_lab_prefix"]),
            "rejects_foreign_origin": sum(1 for r in rows if r["would_accept_outsider"] == "invalid"),
            "accepts_foreign_origin": sum(1 for r in rows if r["would_accept_outsider"] == "valid"),
            "loose_max_length": exposed,
            "no_roa": unprotected,
        },
        "csv": to_csv(rows),
        "note": "Every row comes from the same report the prefix page shows; nothing is estimated.",
    }


def to_csv(rows: list[dict]) -> str:
    head = ["prefix", "origin", "rov_state", "max_length", "covered_by",
            "would_accept_outsider", "hijack_visibility"]
    lines = [",".join(head)]
    for r in rows:
        cells = [str(r.get("prefix", "")), str(r.get("origin") or ""), r["rov_state"],
                 "" if r["max_length"] is None else str(r["max_length"]),
                 str(r.get("covered_by") or ""), str(r["would_accept_outsider"] or ""),
                 r["hijack_visibility"]]
        lines.append(",".join('"' + c.replace('"', "'") + '"' for c in cells))
    return "\n".join(lines) + "\n"


def parse_list(text: str) -> list[str]:
    """A pasted list: one per line, or comma/space separated."""
    out = []
    for chunk in text.replace(",", "\n").split("\n"):
        for item in chunk.split():
            if item:
                out.append(item)
    return out


def is_prefix(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False
