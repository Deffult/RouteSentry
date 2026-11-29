# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Markdown incident report for a stored run."""


def markdown_report(run: dict) -> str:
    lines = [f"# RouteSentry incident report: run #{run['id']}", "",
             "> Isolated lab simulation. Private ASNs and documentation prefixes only.", "",
             "## Scenario", "",
             f"- Attack: `{run['anomaly']}`",
             f"- Victim prefix: `{run['victim_prefix']}` (origin AS{run['victim_origin']})"]
    if run["anomaly"] != "none":
        lines.append(f"- Attacker: AS{run['attacker']}")
    deployed = [f"{k.upper()} on " + ", ".join(f"AS{a}" for a in v)
                for k, v in run["defenses"].items() if v]
    lines += [f"- Defenses: {'; '.join(deployed) or 'none'}", "", "## Impact", "",
              (f"Traffic to `{run['target_address']}` is harmed for "
               f"{len(run['harmed_asns'])} of {run['population']} observer ASes."), "",
              "| AS | Outcome | Forwarding path |", "|---|---|---|"]
    for asn, t in sorted(run["frames"][-1]["traffic"].items()):
        lines.append(f"| AS{asn} | {t['status']} | {' → '.join(f'AS{h}' for h in t['hops'])} |")
    lines += ["", f"## Incidents ({len(run['incidents'])})", ""]
    if not run["incidents"]:
        lines.append("No incidents detected.")
    for inc in run["incidents"]:
        x = inc["explanation"]
        risk = (f"Risk **{inc['risk_score']}/100** ({inc['severity']}), "
                f"confidence {inc['confidence']}.")
        lines += [f"### {x['title']}: AS{inc['suspect_asn']} (suspected)", "", risk, "",
                  x["summary"], ""]
        lines += [f"- {e}" for e in x["evidence"]]
        lines += ["", f"Score: {x['why_this_score']}", "",
                  f"**Recommended action:** {x['recommended_action']}", ""]
    if run["rejected"]:
        lines += ["", f"## Announcements rejected by defenses ({len(run['rejected'])})", ""]
        lines += [f"- AS{r['asn']} dropped `{r['prefix']}` from AS{r['from']} ({r['reason']})"
                  for r in run["rejected"]]
    return "\n".join(lines) + "\n"
