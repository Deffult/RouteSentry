"""The OpenAPI document, generated from the routes the app actually serves.

A hand-written spec drifts the first time a route changes. This builds the path
list by walking the live route table, so a route that exists is in the document
and a route that was removed leaves it. Descriptions come from the table below;
a route with no entry still appears, marked as undocumented, and a test fails if
one does.
"""
from __future__ import annotations

import re

from pydantic import BaseModel

from . import __version__
from . import schemas

MODELS = [schemas.RoaIn, schemas.TopologyIn, schemas.ScenarioIn, schemas.RunIn,
          schemas.RoaOut, schemas.PrefixOut, schemas.AsOut, schemas.TimelineOut,
          schemas.BenchmarkOut]

TAGS = [
    {"name": "lab", "description": "The simulated network: topology, demo, scenarios, runs."},
    {"name": "analysis", "description": "Read-only reports: prefixes, ASes, batch, search."},
    {"name": "defense", "description": "Coverage, comparison and planning."},
    {"name": "archive", "description": "Real-world back-tests, replay traces and their provenance."},
]

# (method, path) -> summary, tag, params, request model, response model
META: dict[tuple[str, str], dict] = {
    ("GET", "/api/health"): {"summary": "Liveness and version.", "tag": "lab"},
    ("GET", "/api/topology"): {"summary": "The default lab topology.", "tag": "lab"},
    ("POST", "/api/topology/validate"): {
        "summary": "Validate a topology document and echo it back.", "tag": "lab",
        "request": "TopologyIn"},
    ("GET", "/api/demo"): {"summary": "The guided demo, step by step.", "tag": "lab"},
    ("GET", "/api/scenarios"): {"summary": "The scenario library with permalinks.", "tag": "lab"},
    ("GET", "/api/attacks"): {"summary": "One live run per attack class, with evidence.", "tag": "defense"},
    ("GET", "/api/explainer"): {"summary": "How detection works, with a live example per signal.",
                                "tag": "defense"},
    ("GET", "/api/coverage"): {"summary": "Attack by defense: what each one takes to zero.",
                               "tag": "defense"},
    ("GET", "/api/defenses"): {"summary": "The three defenses compared, with harm removed.",
                               "tag": "defense"},
    ("GET", "/api/provenance"): {"summary": "Every published number and where it came from.",
                                 "tag": "archive"},
    ("GET", "/api/search"): {"summary": "Search incidents, scenarios, replay traces and AS numbers.",
                             "tag": "analysis",
                             "params": [{"name": "q", "in": "query", "required": True,
                                         "schema": {"type": "string"}}]},
    ("POST", "/api/simulations"): {"summary": "Run one attack scenario and store the result.",
                                   "tag": "lab", "request": "RunIn"},
    ("GET", "/api/simulations/{run_id}"): {"summary": "Read back a stored run.", "tag": "lab"},
    ("GET", "/api/simulations/{run_id}/report.md"): {"summary": "The run as a Markdown report.",
                                                     "tag": "lab"},
    ("GET", "/api/simulations/{run_id}/report.json"): {"summary": "The run as JSON with provenance.",
                                                       "tag": "lab"},
    ("GET", "/api/simulations/{run_id}/playbook.txt"): {"summary": "The operator playbook for a run.",
                                                        "tag": "lab"},
    ("GET", "/api/simulations/{run_id}/timeline"): {"summary": "The run's frames as a timeline.",
                                                    "tag": "lab", "response": "TimelineOut"},
    ("POST", "/api/plan"): {"summary": "The smallest defense deployment that stops a scenario.",
                            "tag": "defense", "request": "ScenarioIn"},
    ("GET", "/api/realdata"): {"summary": "The bundled real-world back-test results.", "tag": "archive"},
    ("GET", "/api/replay"): {"summary": "The replay trace index.", "tag": "archive"},
    ("GET", "/api/replay/{trace_id}"): {"summary": "One replay trace, step by step.", "tag": "archive"},
    ("GET", "/api/benchmark"): {"summary": "Detector versus baseline, per incident.", "tag": "archive",
                                "response": "BenchmarkOut"},
    ("GET", "/api/prefix"): {"summary": "Everything the lab knows about one prefix.", "tag": "analysis",
                             "params": [{"name": "prefix", "in": "query", "required": True,
                                         "schema": {"type": "string"}}],
                             "response": "PrefixOut"},
    ("GET", "/api/as/{asn}"): {"summary": "One AS: neighbours, role, what it originates.",
                               "tag": "analysis", "response": "AsOut"},
    ("POST", "/api/batch"): {"summary": "Analyse a list of prefixes in one request.", "tag": "analysis"},
}


def _schema_defs() -> dict:
    out = {}
    for model in MODELS:
        if issubclass(model, BaseModel):
            out[model.__name__] = model.model_json_schema(
                ref_template="#/components/schemas/{model}")
    return out


def _clean(path: str) -> str:
    """Starlette writes converters as {name:int}; OpenAPI wants {name}."""
    return re.sub(r"\{(\w+):[a-z]+\}", r"{\1}", path)


def build(app) -> dict:
    from starlette.routing import Route

    paths: dict[str, dict] = {}
    undocumented = []
    for route in app.routes:
        if not isinstance(route, Route) or not route.path.startswith("/api"):
            continue
        if route.path == "/api/{rest:path}":
            continue
        shown = _clean(route.path)
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            entry = META.get((method, shown))
            if entry is None:
                undocumented.append(f"{method} {shown}")
                entry = {"summary": "Undocumented route.", "tag": "lab"}
            op: dict = {"summary": entry["summary"], "tags": [entry.get("tag", "lab")],
                        "responses": {"200": {"description": "Success"},
                                      "422": {"description": "Refused input"}}}
            if entry.get("params"):
                op["parameters"] = entry["params"]
            if entry.get("request"):
                op["requestBody"] = {"required": True, "content": {"application/json": {
                    "schema": {"$ref": f"#/components/schemas/{entry['request']}"}}}}
            if entry.get("response"):
                op["responses"]["200"]["content"] = {"application/json": {
                    "schema": {"$ref": f"#/components/schemas/{entry['response']}"}}}
            paths.setdefault(shown, {})[method.lower()] = op
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "RouteSentry",
            "version": __version__,
            "summary": "BGP hijack and route-leak lab: detection, evidence and defense planning.",
            "description": (
                "An isolated simulation. Every number in a response comes from the engine or "
                "from a bundled back-test result; the lab uses private ASNs and documentation "
                "prefixes only (RFC 5737, RFC 3849), so no real router or feed is involved. "
                "The same app also serves a UI at / and a single-file offline demo at /demo.html."),
            "license": {"name": "MIT"},
        },
        "servers": [{"url": "http://localhost:8000", "description": "local uvicorn"}],
        "tags": TAGS,
        "paths": paths,
        "components": {"schemas": _schema_defs()},
        "x-undocumented": undocumented,
    }
