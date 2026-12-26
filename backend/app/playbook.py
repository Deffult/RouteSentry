"""Turn an incident into filters an operator can paste into a configuration.

The output is deliberately conservative: it names the suspect and the prefixes it
claimed, and gives the same rule in two common dialects. It is not applied
anywhere - this is a lab - and the header says so.
"""
from __future__ import annotations

from .report import provenance

HEADER = """# RouteSentry operator playbook - run #{run_id}
# Engine {version}, generated {when}
# {anomaly} by AS{attacker} against {prefix} (origin AS{origin})
#
# Lab output, not a router configuration. Apply on sessions with the suspect,
# review with the prefix owner first, and keep an explicit accept for the
# legitimate origin so a filter cannot black-hole the prefix by accident.
"""

RULES = {
    "origin_hijack": "reject announcements of these prefixes whose origin is AS{who}",
    "subprefix_hijack": "reject the more-specific announcements below unless AS{who} is the owner",
    "forged_origin_hijack": "reject paths that reach the origin through AS{who} (ASPA or an as-path filter)",
    "forged_origin_subprefix": "reject the more-specific below, and tighten the ROA maxLength",
    "route_leak": "reject routes from AS{who} that carry a provider or peer path (BGP roles / OTC)",
    "invalid_announcement": "reject the RPKI-invalid announcement below",
    "unexpected_more_specific": "confirm with the owner before filtering; treat as traffic engineering",
}


def _cisco(prefixes: list[str], who: int) -> str:
    lines = ["! Cisco IOS", f"ip as-path access-list 10 deny _{who}_"]
    for n, prefix in enumerate(prefixes, 1):
        lines.append(f"ip prefix-list RS-DENY-{n} seq 5 deny {prefix}")
    lines.append("! apply on ingress from AS" + str(who) + ":")
    lines.append("route-map RS-IN deny 10")
    lines.append(" match as-path 10")
    return "\n".join(lines)


def _junos(prefixes: list[str], who: int) -> str:
    lines = ["# Junos", "policy-statement RS-DENY {"]
    lines += [f"    term p{n} {{ from prefix-list-filter {p} exact; then reject; }}"
              for n, p in enumerate(prefixes, 1)]
    lines += [f'    term origin {{ from as-path origin-as "{who}"; then reject; }}',
              "}"]
    return "\n".join(lines)


def playbook(run: dict) -> str:
    prov = provenance(run)
    incidents = run.get("incidents") or []
    out = [HEADER.format(run_id=run.get("id"), version=prov["engine_version"],
                         when=prov["generated_at"], anomaly=run["anomaly"],
                         attacker=run["attacker"], prefix=run["victim_prefix"],
                         origin=run.get("victim_origin"))]
    if not incidents:
        out.append("# No incident was raised for this run, so there is nothing to filter.\n")
        return "\n".join(out)
    for n, inc in enumerate(incidents, 1):
        who = inc["suspect_asn"]
        prefixes = list(inc["prefixes"])[:12]
        rule = RULES.get(inc["kind"], "review the announcement below")
        out += [f"## Incident {n}: {inc['kind']}, suspect AS{who}, risk {inc['risk_score']}"
                f" ({inc['severity']}), {len(inc['prefixes'])} prefix(es)",
                f"# {rule.format(who=who)}", "", "prefixes:"]
        out += [f"  {p}" for p in prefixes]
        if len(inc["prefixes"]) > len(prefixes):
            out.append(f"  ... and {len(inc['prefixes']) - len(prefixes)} more")
        out += ["", _cisco(prefixes, who), "", _junos(prefixes, who), ""]
    return "\n".join(out)
