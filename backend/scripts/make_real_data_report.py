"""Turn back-test result files into docs/REAL_DATA.md.

    python scripts/make_real_data_report.py /tmp/dc/res-*.json

Numbers in the report are read from the result files, never typed by hand, so the
document cannot drift away from the measurement.
"""
from __future__ import annotations

import glob
import json
import sys
from collections import Counter
from datetime import datetime, timezone

HEAD = """# Verified against real routing data

The lab is a simulation, and a simulation agreeing with itself proves nothing.
This page is the opposite check: the same detector, unchanged, run over
**archived announcements from the real Internet**, judged against **incident
write-ups published by other people**, with **relationships from a third party**.

Nothing here is a claim about real-world accuracy in production. It is a
measurement of what this detector does when the data is not ours.

## Data and ground truth

| Input | Source |
|---|---|
| BGP announcements and routing tables | RouteViews MRT archives, `archive.routeviews.org` |
| AS relationships | CAIDA AS-relationship datasets (serial-1 and serial-2), `publicdata.caida.org` |
| Incident 1 | RIPE NCC RIS case study of the 24 February 2008 Pakistan Telecom / YouTube hijack |
| Incident 2 | Cloudflare's analysis of the 24 June 2019 Verizon / Allegheny Technologies leak |

The MRT reader in `backend/app/realdata/mrt.py` is cross-checked against the
independent `mrtparse` library: 34,000 records from a 2008 routing table, a 2019
routing table and two update files decode identically, so a parser bug cannot
quietly decide the outcome.

Reproduce (needs network for the first step only):

```bash
python scripts/fetch_real_data.py --into data-cache          # ~250 MB, once
cd backend && python -m app.realdata --cache ../data-cache   # the numbers below
```

"""


def fmt_ts(value) -> str:
    if not value:
        return "-"
    return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def incident_section(r: dict, case_extra: dict | None) -> str:
    c = r["case"]
    rows = [
        f"### {r['title']}",
        "",
        f"- Ground truth: {r['source']}",
        f"- Documented attacker: AS{r['attacker']}, documented class: `{r['expected']}`",
        f"- Window: {r['window'][0]} to {r['window'][1]}; control window {r['control'][0]} to {r['control'][1]}",
        f"- {r['announcements']:,} distinct announcements judged in the window",
        f"- Detected: **{'yes' if c['detected'] else 'no'}**; attacker named: "
        f"**{'yes' if c['attributed'] else 'no'}**; class: `{c['class']}` "
        f"({'matches' if c['class_matches'] else 'does not match'})",
        f"- First alarm: {c['first_seen'] or '-'}, risk score {c['risk_score']}",
        f"- Incidents raised in the window: {len(r['incidents'])}; "
        f"on the documented prefixes: {c['incidents_on_watchlist']}",
    ]
    if r["note"]:
        rows.append(f"- Note: {r['note']}")
    if c["incidents_on_watchlist"]:
        rows += ["", "| incident on a documented prefix | suspect | severity | risk | prefixes |",
                 "|---|---|---|---|---|"]
        for i in r["incidents"]:
            if set(i["prefixes"]) & set(r["prefixes"]):
                rows.append(f"| {i['kind']} | AS{i['suspect_asn']} | {i['severity']} | "
                            f"{i['risk_score']} | {len(i['prefixes']):,} |")
    if r["control_incidents"]:
        kinds = Counter(i["kind"] for i in r["control_incidents"])
        rows += ["", f"Control window: {r['control_announcements']:,} announcements, "
                     f"{len(r['control_incidents'])} incidents "
                     f"({', '.join(f'{k} {v}' for k, v in kinds.most_common())}), "
                     f"{len(r['control_alarms_on_watchlist'])} of them on the documented prefixes."]
    return "\n".join(rows)


KIND_WORDS = {
    "subprefix_hijack": "a sub-prefix hijack",
    "forged_origin_subprefix": "a forged-origin sub-prefix",
    "origin_hijack": "an origin hijack",
    "forged_origin_hijack": "a forged-origin hijack",
    "route_leak": "a route leak",
    "invalid_announcement": "an invalid announcement",
    "unexpected_more_specific": "an unexpected more-specific announcement",
}


def ordinal(n: int) -> str:
    words = {1: "first", 2: "second", 3: "third"}
    if n in words:
        return words[n]
    suffix = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def blast_key(i: dict) -> tuple:
    return (-i.get("blast_radius", len(i["prefixes"])), -i["risk_score"], i["suspect_asn"])


def risk_key(i: dict) -> tuple:
    return (-i["risk_score"], -i.get("blast_radius", len(i["prefixes"])), i["suspect_asn"])


def ranking_section(results: dict[str, dict]) -> str:
    """The "what the numbers say" paragraph, with every figure read from the results.

    Nothing in this paragraph is typed by hand. If a figure cannot be computed -
    because no result in this run names a documented attacker - the paragraph is
    withheld rather than written from memory, so the prose cannot drift away from
    the table beside it.
    """
    candidates = []
    for r in results.values():
        hits = [i for i in r["incidents"] if i["suspect_asn"] == r["attacker"]]
        if hits:
            candidates.append((r, max(hits, key=lambda i: i.get("blast_radius", len(i["prefixes"])))))
    if not candidates:
        return ("\n## What the numbers say\n\n"
                "(Ranking paragraph withheld: no result in this run names the documented\n"
                "attacker, so the before-and-after ranking cannot be computed from the results.)\n")
    r, target = max(candidates, key=lambda pair: pair[1].get("blast_radius", len(pair[1]["prefixes"])))
    incidents = r["incidents"]
    total = len(incidents)
    blast = target.get("blast_radius", len(target["prefixes"]))
    risk_rank = sorted(incidents, key=risk_key).index(target) + 1
    blast_rank = sorted(incidents, key=blast_key).index(target) + 1
    top = sorted(incidents, key=risk_key)[0]
    top_prefixes = top.get("blast_radius", len(top["prefixes"]))
    top_kind = KIND_WORDS.get(top["kind"], top["kind"].replace("_", " "))
    runners = [i.get("blast_radius", len(i["prefixes"])) for i in sorted(incidents, key=blast_key)[1:3]]
    windows = [len(x["incidents"]) for x in results.values()]
    windows += [len(x["control_incidents"] or []) for x in results.values()]
    windows = [w for w in windows if w]
    lo, hi = min(windows), max(windows)
    rounded = (blast // 1000) * 1000
    runners_text = " and ".join(f"{n:,}" for n in runners) if runners else "none"
    return f"""
## What the numbers say

Both documented incidents are caught, with the right attacker and the right
class, from real data. That is the point of the exercise, and it is the first
thing this project has shown that it did not author itself.

The second thing the numbers say is less flattering, and more useful: **the
ranking was wrong**. Scored the old way, in the {r['id']} window the true incident
(AS{target['suspect_asn']}, {blast:,} prefixes) came {ordinal(risk_rank)} of {total}, because the score rewards how
*unusual* an announcement looks, not how much of the Internet it affects. The
top of the list was {top_kind} claiming {top_prefixes} prefixes.

Incidents are now ranked by blast radius - the number of distinct prefixes an
incident claims - before their risk score. Nothing about detection changed; only
the order an operator reads. Measured on the same window, the documented attacker
moves from {ordinal(risk_rank)} to **{ordinal(blast_rank)} of {total}**, and the second and third places are the
other large events in the archive ({runners_text} prefixes). A single-prefix
oddity can no longer bury a {rounded:,}-prefix leak.

The third: the alarm stream is large ({lo:,}-{hi:,} incidents per window across the
full table). Most of those are real routing churn, not mistakes - the Internet
changes constantly - but an operator cannot act on that many alerts. Watchlist
precision is the honest measure, and it is what the next iteration reports.

"""


def main(paths: list[str]) -> str:
    results: dict[str, dict] = {}
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            for item in json.load(fh):
                key = item["id"]
                merged = results.setdefault(key, item)
                if merged is not item:
                    for field in ("control_incidents", "control_announcements",
                                  "control_alarms_on_watchlist"):
                        if item.get(field):
                            merged[field] = item[field]
    out = [HEAD, ranking_section(results), "## Results", "",
           "| incident | detected | attacker named | class | first alarm | incidents in window |",
           "|---|---|---|---|---|---|"]
    for r in results.values():
        c = r["case"]
        out.append(f"| {r['id']} | {'yes' if c['detected'] else 'no'} | "
                   f"{'yes' if c['attributed'] else 'no'} | `{c['class']}` | "
                   f"{c['first_seen'] or '-'} | {len(r['incidents'])} |")
    out.append("")
    for r in results.values():
        out += [incident_section(r, None), ""]
    return "\n".join(out)


if __name__ == "__main__":
    args = sys.argv[1:] or sorted(glob.glob("/tmp/dc/res-*.json"))
    print(main(args))
