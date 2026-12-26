"""Command line entry point for the real-data back-test.

    python -m app.realdata --list
    python -m app.realdata youtube-2008 verizon-leak-2019 --cache data-cache
"""
from __future__ import annotations

import argparse
import glob
import os
import sys

from .backtest import Incident, dumps, run_incident

DEFAULT_DATA = os.environ.get("ROUTESENTRY_DATA", "data-cache")


def _files(data: str, pattern: str) -> list[str]:
    return sorted(glob.glob(os.path.join(data, pattern)))


def incidents(data: str) -> dict[str, Incident]:
    """The documented incidents, with paths resolved under `data`."""
    return {
        "youtube-2008": Incident(
            id="youtube-2008",
            title="Pakistan Telecom hijacks YouTube's 208.65.153.0/24",
            source="https://www.ripe.net/about-us/news/youtube-hijacking-a-ripe-ncc-ris-case-study/",
            attacker=17557,
            expected="subprefix_hijack",
            window=("2008-02-24T16:00:00Z", "2008-02-24T22:00:00Z"),
            control=("2008-02-17T16:00:00Z", "2008-02-17T22:00:00Z"),
            rib=os.path.join(data, "rib.20080201.0132.bz2"),
            asrel=os.path.join(data, "caida-2008-02.as-rel.txt.bz2"),
            updates=_files(data, "2008/updates.20080224.*.bz2"),
            control_updates=_files(data, "2008ctrl/updates.20080217.*.bz2"),
            prefixes=["208.65.153.0/24"],
            note="RIPE NCC RIS: AS17557 announced the /24 at 18:47 UTC, withdrawn 21:01.",
        ),
        "verizon-leak-2019": Incident(
            id="verizon-leak-2019",
            title="Allegheny Technologies leak through Verizon (AS701)",
            source="https://blog.cloudflare.com/the-deep-dive-into-how-verizon-and-a-bgp-optimizer-knocked-large-parts-of-the-internet-offline-monday/",
            attacker=396531,
            expected="route_leak",
            window=("2019-06-24T10:00:00Z", "2019-06-24T11:00:00Z"),
            control=("2019-06-11T10:00:00Z", "2019-06-11T11:00:00Z"),
            rib=os.path.join(data, "rib-amsix-20190624.bz2"),
            asrel=os.path.join(data, "caida-2019-06.as-rel2.txt.bz2"),
            updates=_files(data, "2019/updates.20190624.*.bz2"),
            control_updates=_files(data, "ctrl/updates.20190611.*.bz2"),
            signature=(701, 396531),
            note="Cloudflare: AS396531 re-announced routes learned from AS701 to other providers.",
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.realdata", description=__doc__)
    parser.add_argument("chosen", nargs="*", help="incident ids to run (default: all)")
    parser.add_argument("--cache", default=DEFAULT_DATA, help="directory holding the archives")
    parser.add_argument("--json", action="store_true", help="print the raw result")
    parser.add_argument("--list", action="store_true", help="list the incidents")
    parser.add_argument("--case-only", action="store_true", help="skip the control window")
    parser.add_argument("--control-only", action="store_true", help="only the control window")
    args = parser.parse_args(argv)

    available = incidents(args.cache)
    if args.list:
        for key, inc in available.items():
            print(f"{key:20} {inc.title}")
        return 0
    results = []
    for key in args.chosen or list(available):
        if key not in available:
            print(f"unknown incident {key!r}", file=sys.stderr)
            return 2
        print(f"[{key}] {available[key].title}", file=sys.stderr)
        parts = ("case",) if args.case_only else ("control",) if args.control_only else ("case", "control")
        results.append(run_incident(available[key], args.cache, parts=parts))
    print(dumps(results) if args.json else summary(results))
    return 0


def summary(results: list[dict]) -> str:
    lines = ["", "| incident | detected | attacker named | class | first alarm | control alarms |",
             "|---|---|---|---|---|---|"]
    for r in results:
        c = r["case"]
        lines.append(f"| {r['id']} | {'yes' if c['detected'] else 'no'} | "
                     f"{'yes' if c['attributed'] else 'no'} | {c['class'] or '-'} | "
                     f"{c['first_seen'] or '-'} | {len(r['control_incidents'])} |")
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
