"""Bundle replay traces into backend/data/replays.json for the Replay page.

    python -m app.realdata youtube-2008 vodafone-2021 --cache ../data-cache --replay --json > /tmp/replays.json
    python scripts/bundle_replays.py /tmp/replays.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from app.realdata import bundle


def main(argv: list[str]) -> int:
    traces: list[dict] = []
    for path in argv:
        with open(path, encoding="utf-8") as fh:
            traces.extend(json.load(fh))
    out = Path(__file__).resolve().parents[1] / "data" / "replays.json"
    payload = {
        "generated_at": bundle.load()["generated_at"],
        "method": "python -m app.realdata --replay, then scripts/bundle_replays.py",
        "traces": traces,
    }
    out.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    print(f"{out} ({out.stat().st_size / 1024:.0f} KB, {len(traces)} traces)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
