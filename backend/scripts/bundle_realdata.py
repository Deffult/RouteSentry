"""Bundle back-test result files into backend/data/realdata.json for the pages.

    python -m app.realdata --cache ../data-cache --json > /tmp/results.json
    python scripts/bundle_realdata.py /tmp/results.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from app.realdata import bundle

SOURCES = [
    "RouteViews MRT archives (archive.routeviews.org)",
    "CAIDA AS-relationship datasets (publicdata.caida.org)",
    "RIPE NCC RIS case study, 2008 YouTube hijack",
    "Cloudflare analysis, 2019 Verizon / Allegheny leak",
    "APNIC / MANRS analysis, 2021 Vodafone Idea mis-origination",
]


def main(argv: list[str]) -> int:
    results: list[dict] = []
    for path in argv:
        with open(path, encoding="utf-8") as fh:
            results.extend(json.load(fh))
    out = Path(__file__).resolve().parents[1] / "data" / "realdata.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle.merge(results, SOURCES), indent=1), encoding="utf-8")
    print(f"{out} ({out.stat().st_size / 1024:.0f} KB, {len(results)} incidents)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
