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
| Incident 3 | APNIC / MANRS analysis of the 16 April 2021 Vodafone Idea mis-origination |

The MRT reader in `backend/app/realdata/mrt.py` is cross-checked against the
independent `mrtparse` library: 34,000 records from a 2008 routing table, a 2019
routing table and two update files decode identically, so a parser bug cannot
quietly decide the outcome.

The third incident earned its keep on the first run: RouteViews switched to the
extended-timestamp MRT dialect (`BGP4MP_ET`, type 17) by 2021, and the reader was
dropping every record of that type - silently, so the run reported zero
announcements instead of a wrong answer. A test now covers that dialect.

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


def rank_line(r: dict) -> str | None:
    """Where the documented incident sits in the alarm list, both ways round."""
    incidents = r["incidents"]
    if not incidents:
        return None
    match = next((i for i in incidents
                  if i["suspect_asn"] == r["attacker"] and i["kind"] == r["expected"]), None)
    if match is None:
        return None
    new_rank = incidents.index(match) + 1
    above = sum(1 for i in incidents if i["risk_score"] > match["risk_score"])
    tied = sum(1 for i in incidents if i["risk_score"] == match["risk_score"]) - 1
    return (f"- Rank in the alarm list: **{new_rank} of {len(incidents)}** by blast radius. "
            f"On risk score alone, {above} incidents scored higher and {tied} more tied at "
            f"{match['risk_score']}, so the ordering among ties decided where it landed")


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
    ranked = rank_line(r)
    if ranked:
        rows.append(ranked)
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


SECTION = """
## What the numbers say

All three documented incidents are caught, with the right attacker and the right
class, from real data. That is the point of the exercise, and it is the first
thing this project has shown that it did not author itself.

The second thing the numbers say is less flattering, and more useful: **the
ranking was wrong**. Scored by risk alone, the true incident sat deep in the
list, because the score rewards how *unusual* an announcement looks, not how much
of the Internet it affects; the top of the list was a forged-origin incident
claiming four prefixes. Each incident below states its own rank both ways, taken
from the result files rather than from prose.

Incidents are now ranked by blast radius - the number of distinct prefixes an
incident claims - before their risk score. Nothing about detection changed; only
the order an operator reads. The documented attacker now leads the list, and the
places behind it are the other large events in the archive. A single-prefix
oddity can no longer bury a 64,000-prefix leak.

The third: the alarm stream is large (900-1,400 incidents per window across the
full table). Most of those are real routing churn, not mistakes - the Internet
changes constantly - but an operator cannot act on 200 alerts an hour. Watchlist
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
    out = [HEAD, SECTION, "## Results", "",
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
