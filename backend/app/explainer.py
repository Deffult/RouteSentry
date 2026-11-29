# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Template-based explanations filled only from detector evidence (no generative text)."""

TITLE = {
    "origin_hijack": "Origin hijack",
    "subprefix_hijack": "Sub-prefix hijack",
    "forged_origin_hijack": "Forged-origin hijack",
    "forged_origin_subprefix": "Forged-origin sub-prefix hijack",
    "route_leak": "Route leak",
    "invalid_announcement": "RPKI-invalid announcement",
    "unexpected_more_specific": "Unexpected more-specific prefix",
}
SUMMARY = {
    "origin_hijack": "AS{who} is announcing {prefix} as its own origin. This is not who originated the address space before.",
    "subprefix_hijack": "AS{who} is announcing {prefix}, a more specific part of an existing prefix. Routers prefer the longest match, so it attracts traffic wherever it is accepted.",
    "forged_origin_hijack": "A path claims AS{who} connects directly to the legitimate origin of {prefix}, but no such link is known. The origin looks correct, so origin validation alone cannot reject it.",
    "forged_origin_subprefix": "AS{who} appears to forge a link to the legitimate origin to announce the more specific {prefix}. It wins by longest-prefix match wherever it is accepted.",
    "route_leak": "AS{who} passed routes learned from a provider or peer on to another provider or peer, pulling traffic through a network that should not carry it.",
    "invalid_announcement": "{prefix} is announced with a length the ROA does not allow, with AS{who} as origin. It may be a misconfiguration, or a neighbor of AS{who} forging the path, which route data alone cannot distinguish.",
    "unexpected_more_specific": "{prefix} appeared inside an existing prefix with the same origin, AS{who}. It may be legitimate traffic engineering, or a neighbor of AS{who} forging the path; verify with the owner.",
}
ACTION = {
    "origin_hijack": "Reject RPKI-invalid routes on transit and peering sessions, and contact the AS{who} operator.",
    "subprefix_hijack": "Reject RPKI-invalid routes and keep ROA maxLength equal to the announced length (RFC 9319).",
    "forged_origin_hijack": "Filter AS{who}'s announcements, and deploy ASPA verification on its providers and peers.",
    "forged_origin_subprefix": "Remove the loose ROA maxLength (RFC 9319) and deploy ASPA verification on AS{who}'s providers and peers.",
    "route_leak": "Enable BGP roles with Only-To-Customer (RFC 9234) or ASPA verification on sessions with AS{who}; add customer prefix filters.",
    "invalid_announcement": "Check with the owner of AS{who} whether it sent this; fix the announcement or the ROA.",
    "unexpected_more_specific": "Confirm the announcement with the prefix owner.",
}


def _asns(path):
    return " → ".join(f"AS{a}" for a in path)


def _evidence_line(s: dict) -> str:
    name = s["signal"]
    if name == "rpki_invalid_origin":
        allowed = ", ".join(f"AS{a}" for a in s["authorized_origins"])
        return f"RPKI: {s['prefix']} is Invalid (RFC 6811). The covering ROA authorizes {allowed}."
    if name == "rpki_invalid_length":
        return f"RPKI: {s['prefix']} is Invalid because it is longer than ROA maxLength /{s['max_length']}."
    if name == "origin_change":
        before = ", ".join(f"AS{a}" for a in s["previous_origins"])
        return f"Baseline: the origin changed (previously {before})."
    if name == "new_more_specific":
        return f"Baseline: {s['prefix']} was not announced before; it falls inside {s['covering_prefix']}."
    if name == "unknown_adjacency":
        x, y = s["link"]
        return f"Relationships: no known link AS{x}–AS{y} in path {_asns(s['path'])}."
    x, y = s["link"]
    return f"Relationships: path {_asns(s['path'])} is not valley-free; AS{x} re-exported to AS{y}."


def explain(inc: dict) -> dict:
    values = {"who": inc["suspect_asn"], "prefix": inc["sample_prefix"]}
    b = inc["score_breakdown"]
    return {
        "title": TITLE[inc["kind"]],
        "summary": SUMMARY[inc["kind"]].format(**values),
        "evidence": [_evidence_line(s) for s in inc["signals"]],
        "why_this_score": f"{b['attack_class']} for the attack class + {b['corroboration']} for "
                          f"corroboration across {len(inc['evidence_sources'])} evidence source(s) + "
                          f"{b['spread']} for spread to {len(inc['observers'])} AS(es), capped at 100.",
        "recommended_action": ACTION[inc["kind"]].format(**values),
    }
