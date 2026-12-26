"""HTTP API (Starlette) and static hosting for the built UI."""
from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from .demo import STEPS
from .pages import as_report, benchmark, prefix_report, replay, replays, timeline
from .gallery import attacks
from . import library, spec
from .batch import analyse as batch_analyse, parse_list
from .scenarios import SCENARIOS
from .playbook import playbook
from .report import provenance
from .planner import plan
from .report import markdown_report
from .realdata import bundle as realdata_bundle
from .schemas import AsOut, BenchmarkOut, PrefixOut, RunIn, ScenarioIn, TimelineOut, TopologyIn
from .service import run_scenario
from .store import Store
from .topology import DEFAULT

BANNER = "ISOLATED LAB SIMULATION — RFC 6996 PRIVATE ASNs"
MAX_BODY = 32 * 1024
UI_DIR = Path(__file__).resolve().parents[2] / "frontend" / "dist"
HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy",
     (b"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
      b"object-src 'none'; base-uri 'none'; frame-ancestors 'none'")),
]


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def with_headers(message):
            if message["type"] == "http.response.start":
                message["headers"] = [*message.get("headers", []), *HEADERS]
            await send(message)

        await self.app(scope, receive, with_headers if scope["type"] == "http" else send)


async def read_model(request, model):
    """Parse a size-limited JSON object into a pydantic model."""
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
        raise HTTPException(415, "send the request as application/json")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise HTTPException(413, "request body too large")
    try:
        return model.model_validate(json.loads(body))
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"]) or "body"
        raise HTTPException(422, f"{where}: {first['msg']}") from None
    except (ValueError, RecursionError):
        raise HTTPException(400, "body is not valid JSON") from None


def checked(fn, *args):
    try:
        return fn(*args)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None


async def health(request):
    return JSONResponse({"status": "ok", "banner": BANNER})


async def topology(request):
    return JSONResponse(DEFAULT.to_dict())


async def demo(request):
    return JSONResponse(STEPS)


async def scenarios(request):
    return JSONResponse(SCENARIOS)


async def attacks_page(request):
    return JSONResponse(attacks())


async def explainer_page(request):
    return JSONResponse(library.explainer_page())


async def coverage_map(request):
    return JSONResponse(library.coverage_page())


async def defenses_page(request):
    return JSONResponse(library.defenses_page())


async def provenance_page_route(request):
    return JSONResponse(library.provenance_page())


async def search_page_route(request):
    text = request.query_params.get("q", "")
    try:
        return JSONResponse(library.search_page(text))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


async def openapi_page(request):
    return JSONResponse(spec.build(request.app))


async def batch_page(request):
    try:
        body = await request.json()
    except Exception as exc:  # noqa: BLE001 - malformed JSON is a refusal
        raise HTTPException(422, "send JSON: {\"prefixes\": [\"192.0.2.0/24\"]}") from exc
    raw = body.get("prefixes") if isinstance(body, dict) else None
    if isinstance(raw, str):
        raw = parse_list(raw)
    if not isinstance(raw, list):
        raise HTTPException(422, "prefixes: a list of prefixes, or one pasted string")
    try:
        return JSONResponse(batch_analyse([str(x) for x in raw], DEFAULT))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


async def validate_topology(request):
    body = await read_model(request, TopologyIn)
    return JSONResponse(checked(body.build).to_dict())


async def simulate(request):
    body = await read_model(request, RunIn)

    def work():
        topo = body.build_topology()
        result = run_scenario(topo, body.anomaly, body.attacker, body.victim_prefix, body.defenses)
        return dict(result, id=request.app.state.store.save(result))

    return JSONResponse(await run_in_threadpool(checked, work))


async def make_plan(request):
    body = await read_model(request, ScenarioIn)

    def work():
        return plan(body.build_topology(), body.anomaly, body.attacker, body.victim_prefix)

    async with request.app.state.planner_slots:  # the search is CPU bound
        return JSONResponse(await run_in_threadpool(checked, work))


async def _load(request):
    run = await run_in_threadpool(request.app.state.store.get, request.path_params["run_id"])
    if run is None:
        raise HTTPException(404, "run not found")
    return run


async def get_run(request):
    return JSONResponse(await _load(request))


async def get_report(request):
    run = await _load(request)
    return PlainTextResponse(markdown_report(run), media_type="text/markdown; charset=utf-8", headers={
        "content-disposition": f'attachment; filename="routesentry-run-{run["id"]}.md"'})


async def realdata_page(request):
    """The bundled back-test results the real-data and benchmark pages read."""
    return JSONResponse(realdata_bundle.load())


async def benchmark_page(request):
    return JSONResponse(BenchmarkOut.model_validate(benchmark()).model_dump(by_alias=True))


async def prefix_page(request):
    text = request.query_params.get("prefix", "")
    if not text:
        raise HTTPException(422, "prefix: pass ?prefix=192.0.2.0/24")
    return JSONResponse(PrefixOut.model_validate(
        checked(prefix_report, DEFAULT, text)).model_dump())


async def as_page(request):
    asn = request.path_params["asn"]
    return JSONResponse(AsOut.model_validate(checked(as_report, DEFAULT, asn)).model_dump())


async def replays_page(request):
    return JSONResponse(replays())


async def replay_page(request):
    trace_id = request.path_params["trace_id"]
    return JSONResponse(checked(replay, trace_id))


async def run_timeline(request):
    run = await _load(request)
    return JSONResponse(TimelineOut.model_validate(timeline(run)).model_dump())


async def get_playbook(request):
    run = await _load(request)
    return PlainTextResponse(playbook(run), media_type="text/plain; charset=utf-8", headers={
        "content-disposition": f'attachment; filename="routesentry-playbook-{run["id"]}.txt"'})


async def get_report_json(request):
    run = await _load(request)
    return JSONResponse(dict(run, provenance=provenance(run)))


async def http_error(request, exc):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


async def not_found_api(request):
    raise HTTPException(404, "unknown API route")


def create_app(db: str | None = None, ui_dir: Path | None = UI_DIR) -> Starlette:
    @asynccontextmanager
    async def lifespan(app):
        app.state.store = Store(db)
        app.state.planner_slots = asyncio.Semaphore(2)
        yield

    routes = [
        Route("/api/health", health),
        Route("/api/topology", topology),
        Route("/api/topology/validate", validate_topology, methods=["POST"]),
        Route("/api/demo", demo),
        Route("/api/scenarios", scenarios),
        Route("/api/attacks", attacks_page),
        Route("/api/explainer", explainer_page),
        Route("/api/coverage", coverage_map),
        Route("/api/defenses", defenses_page),
        Route("/api/provenance", provenance_page_route),
        Route("/api/search", search_page_route),
        Route("/api/simulations", simulate, methods=["POST"]),
        Route("/api/simulations/{run_id:int}", get_run),
        Route("/api/simulations/{run_id:int}/report.md", get_report),
        Route("/api/simulations/{run_id:int}/report.json", get_report_json),
        Route("/api/simulations/{run_id:int}/playbook.txt", get_playbook),
        Route("/api/plan", make_plan, methods=["POST"]),
        Route("/api/realdata", realdata_page),
        Route("/api/replay", replays_page),
        Route("/api/replay/{trace_id}", replay_page),
        Route("/api/benchmark", benchmark_page),
        Route("/api/prefix", prefix_page),
        Route("/api/batch", batch_page, methods=["POST"]),
        Route("/openapi.json", openapi_page),
        Route("/api/as/{asn:int}", as_page),
        Route("/api/simulations/{run_id:int}/timeline", run_timeline),
        Route("/api/{rest:path}", not_found_api),
    ]
    if ui_dir and (ui_dir / "index.html").is_file():
        routes.append(Mount("/", StaticFiles(directory=ui_dir, html=True)))
    else:
        async def no_ui(request):
            return PlainTextResponse(
                "RouteSentry API is running. Build the UI with: cd frontend && npm ci && npm run build")
        routes.append(Route("/", no_ui))
    return Starlette(routes=routes, lifespan=lifespan, middleware=[Middleware(SecurityHeaders)],
                     exception_handlers={HTTPException: http_error})


app = create_app(os.environ.get("ROUTESENTRY_DB"))
