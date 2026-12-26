"""Measure the run times the docs publish, and write them to data/timings.json.

Every number is a wall-clock measurement of a real run on this machine. Run it
with the MRT cache in place:

    python scripts/measure_timings.py --cache /path/to/cache --out data/timings.json

Each entry records the command, the wall-clock seconds and the machine it ran on,
so a reader can see exactly what was timed.
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def _machine() -> dict:
    cpu = platform.processor() or platform.machine()
    try:
        cpu = f"{platform.machine()}, {__import__('os').cpu_count()} cores"
    except Exception:  # pragma: no cover - informational only
        pass
    return {"platform": platform.platform(), "cpu": cpu, "python": platform.python_version()}


def timed(name: str, note: str, argv: list[str]) -> dict:
    started = time.monotonic()
    proc = subprocess.run(argv, capture_output=True, text=True)
    seconds = round(time.monotonic() - started, 1)
    if proc.returncode != 0:
        print(proc.stdout[-2000:], proc.stderr[-2000:], file=sys.stderr)
        raise SystemExit(f"{name} failed")
    print(f"{name}: {seconds}s", flush=True)
    return {"id": name, "note": note, "command": " ".join(argv), "seconds": seconds,
            "measured_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cache", required=True, help="directory holding the MRT and relationship files")
    ap.add_argument("--out", default="data/timings.json")
    ap.add_argument("--only", default="", help="comma-separated ids to run")
    args = ap.parse_args(argv)
    py = sys.executable
    cache = args.cache
    want = {x.strip() for x in args.only.split(",") if x.strip()}

    plan = [
        ("replay-2008", "replay trace built from the 2008 window files",
         [py, "-m", "app.realdata", "--cache", cache, "--replay", "--json", "youtube-2008"]),
        ("replay-2021", "replay trace built from the 2021 window files",
         [py, "-m", "app.realdata", "--cache", cache, "--replay", "--json", "vodafone-2021"]),
        ("case-2008", "2008 window: baseline from the collector RIB, then 332,359 announcements scored",
         [py, "-m", "app.realdata", "--cache", cache, "--case-only", "--json", "youtube-2008"]),
        ("case-2021", "2021 window: baseline from the collector RIB, then the case week scored",
         [py, "-m", "app.realdata", "--cache", cache, "--case-only", "--json", "vodafone-2021"]),
        ("control-2021", "2021 control week, same pipeline, no incident",
         [py, "-m", "app.realdata", "--cache", cache, "--control-only", "--json", "vodafone-2021"]),
        ("lab-suite", "the whole lab test suite",
         [py, "-m", "pytest", "-q"]),
        ("demo-build", "the single-file offline demo built from the engine",
         [py, "-m", "app.demo_build"]),
    ]
    results = []
    for name, note, cmd in plan:
        if want and name not in want:
            continue
        results.append(timed(name, note, cmd))
    out = Path(args.out)
    kept = {}
    if out.is_file():
        try:
            for row in json.loads(out.read_text(encoding="utf-8")).get("runs", []):
                kept[row["id"]] = row
        except json.JSONDecodeError:
            kept = {}
    for row in results:
        kept[row["id"]] = row
    order = [name for name, _, _ in plan]
    merged = [kept[k] for k in order if k in kept]
    payload = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "machine": _machine(), "runs": merged,
               "note": "Wall-clock seconds on the machine above. Run this script to reproduce."}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
