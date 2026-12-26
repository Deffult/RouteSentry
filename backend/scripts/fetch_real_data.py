"""Download the public archives the real-data back-test needs.

    python scripts/fetch_real_data.py --into data-cache

Everything here is public and free: RouteViews MRT archives, CAIDA AS
relationships. Nothing is scraped from a service that needs an account. The
download is about 250 MB, once; the back-test then runs offline.

The incident definitions live in `app/realdata/__main__.py`; this script only
fetches what those definitions point at.
"""
from __future__ import annotations

import argparse
import os
import sys
import urllib.request

ROUTEVIEWS = "https://archive.routeviews.org/bgpdata"
CAIDA = "https://publicdata.caida.org/datasets/as-relationships"

# (remote URL, path under the cache directory)
FILES = [
    # 2008: baseline table from before the incident, updates for the incident day
    # and for a quiet Sunday with the same hours (the control window).
    (f"{ROUTEVIEWS}/2008.02/RIBS/rib.20080201.0132.bz2", "rib.20080201.0132.bz2"),
    (f"{CAIDA}/serial-1/20080201.as-rel.txt.bz2", "caida-2008-02.as-rel.txt.bz2"),
    # 2019: a smaller collector's table (the full one is 30M entries) plus the
    # incident hour and the same hour a fortnight earlier.
    ("https://archive.routeviews.org/route-views.amsix/bgpdata/2019.06/RIBS/rib.20190624.0000.bz2",
     "rib-amsix-20190624.bz2"),
    (f"{CAIDA}/serial-2/20190601.as-rel2.txt.bz2", "caida-2019-06.as-rel2.txt.bz2"),
]


def _updates(day: str, hours: str, into: str, subdir: str) -> list[tuple[str, str]]:
    """RouteViews publishes one file per ~15 minutes; list the day and take the hours."""
    month = f"{day[:4]}.{day[4:6]}"
    index = f"{ROUTEVIEWS}/{month}/UPDATES/"
    with urllib.request.urlopen(index, timeout=60) as response:
        html = response.read().decode("utf-8", "replace")
    names = sorted({part.split('"')[0] for part in html.split(f"updates.{day}.")[1:]
                    if part[:4].isdigit()})
    picked = [f"updates.{day}.{n}" for n in names if n[:2] in hours.split(",")]
    return [(f"{index}{name}", os.path.join(subdir, name)) for name in picked]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--into", default="data-cache", help="cache directory")
    args = parser.parse_args(argv)

    plan: list[tuple[str, str]] = list(FILES)
    plan += _updates("20080224", "16,17,18,19,20,21", args.into, "2008")
    plan += _updates("20080217", "16,17,18,19,20,21", args.into, "2008ctrl")
    plan += _updates("20190624", "10", args.into, "2019")
    plan += _updates("20190611", "10", args.into, "ctrl")

    for url, name in plan:
        target = os.path.join(args.into, name)
        if os.path.exists(target) and os.path.getsize(target) > 0:
            continue
        os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
        print(f"{url} -> {target}", file=sys.stderr)
        with urllib.request.urlopen(url, timeout=300) as response, open(target + ".part", "wb") as fh:
            while chunk := response.read(1 << 20):
                fh.write(chunk)
        os.replace(target + ".part", target)
    print(f"{len(plan)} files in {args.into}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
