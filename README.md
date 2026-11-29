# RouteSentry

**Watch a BGP attack spread, see the evidence that gives it away, and find the smallest set of networks that need a filter to stop it.**

RouteSentry is an isolated BGP security lab. It simulates routing between private-use networks, injects hijacks and route leaks, traces where traffic really goes, explains each detection, and searches for the best place to deploy a defense.

> Simulation only: RFC 6996 private ASNs and RFC 5737 / RFC 3849 documentation prefixes. No real routers, no live BGP feeds.

![Attack Lab showing a route leak](docs/images/attack-lab.png)

## What it does

| | |
|---|---|
| **Attack Lab** | Five attacks (origin, sub-prefix, forged-origin, forged-origin sub-prefix, route leak), replayed round by round with per-AS forwarding paths: delivered, intercepted or hijacked. |
| **Explainable detection** | Correlates RPKI, baseline and AS-relationship evidence into one incident, with a risk score you can add up yourself. |
| **Defense Planner** | Exhaustively searches for the fewest ASes where ROV (RFC 6811), ASPA (IETF draft) or Only-To-Customer (RFC 9234) contain the attack, and shows an attack × defense matrix. |
| **Your own network** | Edit the topology and ROAs as JSON (up to 12 ASes), validated server-side. |

![Defense Planner](docs/images/defense-planner.png)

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

The seven-step guided demo at the top of the Attack Lab is the quickest tour. Tests assert the harm count of every step.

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
| `GET /api/simulations/{id}/report.md` | Markdown incident report |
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
##ConTact
**DM** · [Gmail](mrdffult@gmail.com)
## Author
**Ahmed A. Ahmed (Mr.Deffult)** · [GitHub](https://github.com/Deffult)
