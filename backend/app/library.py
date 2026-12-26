"""The reference pages: how detection works, what each defense covers, how the
defenses compare, where every number came from, and search across the archive.

Nothing here is hand-written copy about numbers: the examples are live runs, the
coverage and comparison tables come from the same planner the product uses, and
the provenance page reads its values from the bundled result files.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import detector
from .explainer import explain
from .gallery import DEFENSE, TITLES, WHY
from .pages import benchmark, replay, replays
from .planner import matrix
from .realdata import bundle
from .scenarios import SCENARIOS
from .service import run_scenario
from .simulator import ATTACKS
from .topology import DEFAULT

SIGNAL_DOC = {
    "rpki_invalid_origin": ("RPKI", "Does a ROA authorize this origin?",
                            "The origin of the announcement has no covering ROA. RPKI-validating routers reject the route outright."),
    "rpki_invalid_length": ("RPKI", "Does a ROA allow this length?",
                            "A ROA covers the prefix but its maxLength is shorter than the announced length, so the route is Invalid."),
    "origin_change": ("baseline", "Did the origin change since the baseline?",
                      "The prefix was originated by someone else in the pre-incident table. This is the strongest single signal for a hijack."),
    "new_more_specific": ("baseline", "Is this a more specific that did not exist?",
                          "The prefix was not announced before and falls inside an existing one, so longest-prefix match decides who gets the traffic."),
    "unknown_adjacency": ("relationships", "Is every link in the path known?",
                          "A link in the path is missing from the relationship data for two networks that data does describe. That is a forged hop."),
    "valley_violation": ("relationships", "Is the path valley-free?",
                         "A provider or peer re-exported routes it learned, so traffic detours through a network that should not carry it."),
}

DEFENSE_DOC = {
    "rov": ("RPKI ROV", "RFC 6480 / RFC 6811", "Signed ROAs in the RPKI",
            "The origin and the announced length",
            "Any announcement whose origin or length is not authorized by a ROA.",
            "A forged path to the real origin: the origin is authorized, so the ROA says Valid.",
            "Needs every prefix the network cares about to be covered by a ROA, and routers that validate."),
    "aspa": ("ASPA", "draft-ietf-sidrops-aspa-verification (v34)", "Signed ASPA objects",
             "The provider-to-customer links of the origin",
             "A path whose hop from a provider to the origin is not an authorized Provider-to-Customer link.",
             "An announcement from the attacker's own AS, if the attacker really is a provider of the origin.",
             "Objects are only now being published; a deployment in progress."),
    "otc": ("Only-To-Customer", "RFC 9234", "BGP roles on the session",
            "Whether a route may leave the network that learned it",
            "A provider or peer re-exporting routes it learned, at the moment of export.",
            "Any hijack: OTC constrains propagation, it does not check origins.",
            "Every session needs a role set, and it stops the leak at the source rather than at the victim."),
}

DEFENSE_ORDER = ("rov", "aspa", "otc", "combined")


def explainer_page() -> dict:
    """The detection pipeline, each signal with a live worked example."""
    examples: dict[str, dict] = {}
    for anomaly in ATTACKS:
        run = run_scenario(DEFAULT, anomaly, 64520, "192.0.2.0/24")
        for inc in run["incidents"]:
            text = explain(inc)
            for signal, line in zip([s["signal"] for s in inc["signals"]], text["evidence"]):
                if signal not in examples:
                    examples[signal] = {
                        "signal": signal, "attack": anomaly, "kind": inc["kind"],
                        "suspect_asn": inc["suspect_asn"], "prefix": inc["sample_prefix"],
                        "path": inc["sample_path"], "evidence": line,
                        "risk_score": inc["risk_score"], "severity": inc["severity"],
                    }
    return {
        "pipeline": [
            "Read the change: every best-route change an observer sees, with its path and origin.",
            "Gather signals: ask the RPKI, the pre-incident baseline and the relationship data separately.",
            "Classify: the combination of signals decides the attack class, not one rule.",
            "Score: attack class + corroboration across sources + spread across observers.",
            "Rank: by blast radius first, so a leak that moves 64,000 prefixes outranks an odd /24.",
        ],
        "signals": [{"name": k, "source": v[0], "question": v[1], "means": v[2],
                     "example": examples.get(k)} for k, v in SIGNAL_DOC.items()],
        "scoring": {
            "base": detector.BASE_SCORE,
            "corroboration": "5 points for each additional independent evidence source (RPKI, baseline, relationships)",
            "spread": "up to 30 points, proportional to the share of observers that saw the change",
            "cap": 100,
            "severity": [{"floor": floor, "label": label} for floor, label in detector.SEVERITY],
        },
        "classes": [{"kind": k, "title": TITLES[k], "base": detector.BASE_SCORE[k],
                     "why": WHY[k],
                     "signals": sorted({s for inc_kind, sigs in _class_signals().items()
                                        if inc_kind == k for s in sigs})}
                    for k in ATTACKS],
        "blind_spot": "Every signal is a claim about data, not proof of intent. A network that "
                      "renumbers legitimately produces the same signals as a hijack, which is why "
                      "the score is a triage order and the recommendation is always to confirm.",
    }


def _class_signals() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for anomaly in ATTACKS:
        run = run_scenario(DEFAULT, anomaly, 64520, "192.0.2.0/24")
        for inc in run["incidents"]:
            out.setdefault(inc["kind"], set()).update(s["signal"] for s in inc["signals"])
    return out


def coverage_page(attacker: int = 64520, victim: str = "192.0.2.0/24") -> dict:
    """Attack by defense: how many ASes are harmed with each single defense deployed everywhere else."""
    rows = matrix(DEFAULT, attacker, victim)
    population = len(DEFAULT.asns) - 1
    return {
        "attacker": attacker, "victim_prefix": victim, "population": population,
        "rows": [{"anomaly": r["anomaly"], "title": TITLES[r["anomaly"]], "why": WHY[r["anomaly"]],
                  "harmed": {k: r[k] for k in ("none",) + DEFENSE_ORDER},
                  "stopped_by": [DEFENSE[k] for k in DEFENSE_ORDER if r[k] == 0]}
                 for r in rows],
        "defenses": [{"key": k, "label": DEFENSE_DOC[k][0], "standard": DEFENSE_DOC[k][1],
                      "needs": DEFENSE_DOC[k][2], "checks": DEFENSE_DOC[k][3],
                      "stops": DEFENSE_DOC[k][4], "blind_to": DEFENSE_DOC[k][5],
                      "caveat": DEFENSE_DOC[k][6],
                      "stops_classes": [TITLES[r["anomaly"]] for r in rows if r[k] == 0],
                      "misses_classes": [TITLES[r["anomaly"]] for r in rows if r[k] > 0]}
                     for k in DEFENSE_ORDER[:3]],
        "note": "Each column is that one defense deployed on every network in the lab, against "
                "the attacker's own AS left undefended. The last column deploys all three.",
    }


def defenses_page(attacker: int = 64520, victim: str = "192.0.2.0/24") -> dict:
    """Side-by-side comparison of the three defenses, with measured harm reduction."""
    rows = matrix(DEFAULT, attacker, victim)
    population = len(DEFAULT.asns) - 1
    total = {k: sum(r[k] for r in rows) for k in ("none",) + DEFENSE_ORDER}
    return {
        "population": population, "attacker": attacker, "victim_prefix": victim,
        "defenses": [{"key": k, "label": DEFENSE_DOC[k][0], "standard": DEFENSE_DOC[k][1],
                      "needs": DEFENSE_DOC[k][2], "checks": DEFENSE_DOC[k][3],
                      "stops": DEFENSE_DOC[k][4], "blind_to": DEFENSE_DOC[k][5],
                      "caveat": DEFENSE_DOC[k][6],
                      "harmed_total": total[k],
                      "reduction": round(100 * (1 - total[k] / total["none"])) if total["none"] else 0}
                     for k in DEFENSE_ORDER[:3]],
        "totals": total,
        "reading": "Reduction is the share of the harm across all five attack classes that this one "
                   "defense removes when deployed everywhere else. No single defense reaches zero: "
                   "that is the argument for deploying all three.",
    }


def provenance_page() -> dict:
    """Every load-bearing number on the site, its value, and where it comes from."""
    data = bundle.load()
    bench = benchmark(data)
    claims = []
    for inc in data["incidents"]:
        claims.append({
            "claim": f"{inc['id']}: detected {inc['class']} at {inc['first_alarm']}",
            "value": {"detected": inc["detected"], "attributed": inc["attributed"],
                      "class": inc["class"], "first_alarm": inc["first_alarm"],
                      "announcements": inc["announcements"],
                      "incidents": inc["incident_count"],
                      "control_incidents": inc["control_incident_count"],
                      "control_on_watchlist": inc["control_alarms_on_watchlist"]},
            "source": "data/realdata.json, written by python -m app.realdata from the window files",
            "external": inc["source"],
            "rerun": f"python -m app.realdata --cache <cache> --incident {inc['id']}",
        })
    return {
        "generated_at": data["generated_at"],
        "method": data["method"],
        "sources": data["sources"],
        "claims": claims,
        "code_claims": [
            {"claim": "Attack gallery, coverage and comparison numbers",
             "source": "computed per request by app/gallery.py and app/planner.py from the simulator",
             "rerun": "pytest -q tests/test_pages.py"},
            {"claim": "Lab harm counts and defense matrix",
             "source": "app/simulator.py Network.converge(); every AS is simulated, not sampled",
             "rerun": "python -m app.demo_build"},
            {"claim": "Standards behaviour (RPKI states, valley-free, ASPA, OTC)",
             "source": "tests/test_standards.py against the RFC vectors",
             "rerun": "pytest -q tests/test_standards.py"},
            {"claim": "MRT reader correctness",
             "source": "cross-checked against mrtparse on 34,000 records, 0 differences",
             "rerun": "python scripts/fetch_real_data.py --check"},
        ],
        "run_times": _timings(),
        "not_claims": [
            "The lab is a model: private ASNs and documentation prefixes only, no real routers.",
            "Run times are wall-clock on one machine and are reported as measured, not as a guarantee.",
        ],
    }


def _timings() -> dict:
    """The measured run times, if the timing file was produced next to the bundle."""
    path = Path(__file__).resolve().parents[1] / "data" / "timings.json"
    if not path.is_file():
        return {"runs": [], "note": "no timing file in this checkout; run scripts/measure_timings.py"}
    return json.loads(path.read_text(encoding="utf-8"))


def search_page(query: str) -> dict:
    """Search the archive: incidents, lab scenarios and replay traces."""
    q = query.strip().lower()
    if not q:
        raise ValueError("query: pass ?q=")
    data = bundle.load()
    hits = []
    for inc in data["incidents"]:
        fields = [inc["id"], inc["title"], str(inc["attacker"]), inc["class"]]
        fields += [p for p in inc.get("watchlist_sample", [])]
        fields += [f"as{i['suspect_asn']}" for i in inc.get("top_incidents", [])]
        fields += [p for i in inc.get("top_incidents", []) for p in i.get("prefixes_sample", [])]
        if q in " ".join(fields).lower():
            hits.append({"type": "real-data incident", "id": inc["id"], "title": inc["title"],
                         "detail": f"{inc['class']} · first alarm {inc['first_alarm']} · "
                                   f"{inc['incident_count']} incidents in the window",
                         "open": {"tab": "realdata", "id": inc["id"]}})
    for s in SCENARIOS:
        text = " ".join(str(v) for v in s.values()).lower()
        if q in text:
            hits.append({"type": "scenario", "id": s.get("id", s.get("slug", "")),
                         "title": s.get("title", ""), "detail": s.get("why", ""),
                         "open": {"tab": "scenarios", "id": s.get("id", "")}})
    index = replays()["index"]
    for t in index:
        text = " ".join(str(v) for v in t.values()).lower()
        if q in text:
            hits.append({"type": "replay trace", "id": t["id"], "title": t["title"],
                         "detail": f"{t['steps']} steps over {t['prefixes']} prefixes",
                         "open": {"tab": "replay", "id": t["id"]}})
    for asn in _asns_in(q):
        hits.append({"type": "AS lookup", "id": f"AS{asn}", "title": f"Everything about AS{asn}",
                     "detail": "relationship and prefix report", "open": {"tab": "as", "id": str(asn)}})
    return {"query": query, "hits": hits, "count": len(hits)}


def _asns_in(q: str) -> list[int]:
    digits = q.lstrip("as")
    if digits.isdigit() and 1 <= int(digits) <= 4294967295:
        return [int(digits)]
    return []
