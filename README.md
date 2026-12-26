# RouteSentry

**Watch a BGP attack spread, see the evidence that gives it away, and find the smallest set of networks that need a filter to stop it.**

RouteSentry is an isolated BGP security lab. It simulates routing between private-use networks, injects hijacks and route leaks, traces where traffic really goes, explains each detection, and searches for the best place to deploy a defense.

> Simulation only: RFC 6996 private ASNs and RFC 5737 / RFC 3849 documentation prefixes. No real routers, no live BGP feeds.

## Verified against real routing data

The lab is a simulation, and a simulation agreeing with itself proves nothing. So
the same detector, unchanged, also runs over archived Internet routing data and is
measured against incidents other people documented.

| Documented incident | Detected | Attacker named | Class | First alarm |
|---|---|---|---|---|
| 2008 Pakistan Telecom / YouTube hijack (AS17557, 208.65.153.0/24) | yes | AS17557 | sub-prefix hijack | 57 s after the announcement |
| 2019 Verizon / Allegheny Technologies leak (AS396531) | yes | AS396531 | route leak | 29 min after the first leaked path |
| 2021 Vodafone Idea mis-origination (AS55410, 33,848 prefixes) | yes | AS55410 | origin hijack | 58 s after the documented start |

Inputs are RouteViews MRT archives, CAIDA AS relationships and the published
write-ups; none of it is produced by this project. The 2021 case also found a real
bug: RouteViews switched to the extended-timestamp MRT dialect that year and the
reader was silently dropping those records. The same page reports the
false-positive numbers and the two things the measurement showed were wrong
(ranking by novelty instead of blast radius, and an alarm volume no operator
could work through): [docs/REAL_DATA.md](docs/REAL_DATA.md).

```bash
cd backend
python scripts/fetch_real_data.py --into ../data-cache   # once, ~250 MB
python -m app.realdata --cache ../data-cache             # the numbers above
```

![Attack Lab showing a route leak](docs/images/attack-lab.png)

## What it does

Views served by the same engine:

| Page | What it answers |
|---|---|
| **Attack Lab** | Five attacks (origin, sub-prefix, forged-origin, forged-origin sub-prefix, route leak), replayed round by round with per-AS forwarding paths: delivered, intercepted or hijacked. |
| **Defense Planner** | The fewest ASes where ROV (RFC 6811), ASPA (IETF draft) or Only-To-Customer (RFC 9234) contain the attack, plus an attack x defense matrix. Checked against brute force over every subset. |
| **Timeline** | One incident's propagation round by round: who changed their route, how many are harmed, when the alert fired. |
| **Replay** | A documented incident stepped through from the real archive: which origins were announcing the prefixes, how many collectors saw them, in five-minute steps. |
| **Real data** | The detector run over archived Internet announcements, judged against three independently documented incidents, with the sources and the incidents it raised. |
| **Benchmark** | The before/after numbers: detection, first-alarm time, both rankings, and the alarm volume against a quiet control window. |
| **Prefix lookup** | For any documentation prefix: who originates it, which ROA covers it, its ROV state, and what RPKI would and would not stop here. |
| **AS explorer** | For any AS in the lab: providers, customers, peers, what it originates, what it can reach. |
| **Network** | Edit the topology and ROAs as JSON (up to 12 ASes), validated server-side. |

Every number on a page comes from an endpoint (`/api/prefix`, `/api/as/{asn}`,
`/api/simulations/{id}/timeline`, `/api/realdata`, `/api/benchmark`), each with a
typed response model and tests. No page computes a number of its own.

![Defense Planner](docs/images/defense-planner.png)

## Screenshots

**Replay from the 2008 archive**

![Replay from the 2008 archive](docs/images/replay-2008.png)

**Detection results and sources**

![Detection results and sources](docs/images/real-data-2008.png)

**Examples of detection evidence and defense outcomes**

![Examples of detection evidence and defense outcomes](docs/images/attack-gallery.png)

**Defense coverage in the lab**

![Defense coverage in the lab](docs/images/defense-coverage.png)

**Benchmark across three incidents and their control windows**

![Benchmark across three incidents and their control windows](docs/images/benchmark.png)

## Open it without installing anything

`demo/routesentry-demo.html` is a single self-contained page: the guided story,
every attack against the default lab, the incident evidence and the defense
matrix, all computed by the same engine and embedded as data. No server, no build
step, no network - double-click it, or put it on any static host.

```bash
cd backend && python -m app.demo_build --out ../demo/routesentry-demo.html
```

A test re-runs the engine and fails if the page ever shows a number the simulator
does not produce.

## Run it

**Container**

```bash
docker compose up --build        # then open http://localhost:8080
```

**Local** (Python 3.13 and Node 22)

```bash
cd frontend && npm ci && npm run build && cd ..
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m app                    # then open http://127.0.0.1:8000
```

**Development:** run `python -m app` in `backend/` and `npm run dev` in `frontend/` (Vite proxies `/api` to port 8000).

**Tests**

```bash
cd backend && pip install -r requirements-dev.txt && python -m pytest -q
```

The seven-step guided demo at the top of the Attack Lab is the quickest tour. Tests assert the harm count of every step. The real-data back-test has its own offline tests: they build small MRT archives in a temporary directory, so `python -m pytest -q` exercises the archive reader and the detection path without a download.

## Results on the default 9-AS lab

Harmed ASes (of 7) for attacker AS64520 against 192.0.2.0/24, with each defense on every other AS:

| Attack | None | ROV | ASPA | OTC | All three |
|---|---|---|---|---|---|
| Origin hijack | 3 | 0 | 3 | 3 | 0 |
| Sub-prefix hijack | 7 | 0 | 7 | 7 | 0 |
| Forged-origin hijack | 3 | 3 | 0 | 3 | 0 |
| Forged-origin sub-prefix | 7 | 0 | 0 | 7 | 0 |
| Route leak | 3 | 3 | 0 | 0 | 0 |

Detection was measured over every valid attacker and victim pair; see [docs/EVALUATION.md](docs/EVALUATION.md), including the case it cannot attribute. Both sets of numbers are checked by the test suite.

## API

| Method and path | Purpose |
|---|---|
| `GET /api/health` | Liveness |
| `GET /api/topology` | Default topology and ROAs |
| `POST /api/topology/validate` | Check a custom topology |
| `GET /api/demo` | Guided demo steps |
| `POST /api/simulations` | `{anomaly, attacker, victim_prefix, defenses?, topology?}` |
| `GET /api/simulations/{id}` | Stored run (the latest 200 are kept) |
| `GET /api/simulations/{id}/report.md` | Markdown incident report, with provenance |
| `GET /api/simulations/{id}/report.json` | The run record plus provenance (engine version, topology fingerprint) |
| `GET /api/simulations/{id}/playbook.txt` | Operator playbook: prefixes, suspect, filter in Cisco and Junos syntax |
| `GET /api/simulations/{id}/timeline` | Round-by-round timeline for the Timeline page |
| `GET /api/prefix?prefix=...` | Prefix lookup: owner, ROA, ROV state |
| `GET /api/as/{asn}` | AS relationships and reachability |
| `GET /api/realdata` and `/api/benchmark` | The bundled back-test results and the before/after table |
| `GET /api/replay` · `GET /api/replay/{id}` | The bundled replay traces and one trace, step by step |
| `GET /api/scenarios` | The named scenarios behind the permalinks |
| `POST /api/plan` | `{anomaly, attacker, victim_prefix, topology?}` |

`anomaly` is one of `none`, `origin_hijack`, `subprefix_hijack`, `forged_origin_hijack`, `forged_origin_subprefix`, `route_leak`. `defenses` looks like `{"rov": [64516], "aspa": [], "otc": []}`.

## Limitations

- AS-level model: one router per AS, no MEDs, communities, prepending policy, timers or iBGP.
- Longest-prefix filtering conventions (such as rejecting IPv4 longer than /24) are not modelled.
- AS relationships and the RPKI data are assumed correct; ASPA assumes every AS has registered its providers.
- The detector observes best-route changes at every AS, which is far more visibility than real monitors have.
- One attack per run. The planner is exact for this model only and is limited to small topologies.
- A local lab tool: no authentication or rate limiting. Do not expose it to the Internet.

More: [architecture](docs/ARCHITECTURE.md) · [detection method](docs/DETECTION_METHODOLOGY.md) · [threat model](docs/THREAT_MODEL.md)
