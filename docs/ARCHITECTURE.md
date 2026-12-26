# Architecture

```
React + Cytoscape UI (8 pages) ──HTTP──▶ Starlette API (main.py, schemas.py)
                                  │
                   ┌──────────────┼───────────────┐
              service.py      planner.py       store.py (SQLite)
                   │               │
     simulator.py ─┴── security.py (ROV, ASPA, valley-free)
          │
     forwarding.py ─▶ detector.py ─▶ explainer.py ─▶ report.py
```

## Routing model (`simulator.py`)
- Local preference: customer (300) > peer (200) > provider (100), then shortest AS path, then lowest path.
- Export: own and customer routes go to everyone; peer and provider routes go only to customers (a leaker ignores this).
- One Adj-RIB-In entry per neighbour. New announcements replace old ones and withdrawals propagate.
- Pending updates are delivered one session at a time in sorted order. A tick is one round. No randomness or clock.
- The attack is injected into the converged baseline, so the replay shows only what the attack changed.

## Data plane (`forwarding.py`)
For each AS, follow longest-prefix match hop by hop to the victim address. Outcomes: delivered, intercepted (delivered, but newly through the attacker), hijacked, loop, unreachable.

## Planner (`planner.py`)
For each defense, first measure harm with it on every AS except the attacker. Then try AS subsets from size 1 upward and return the smallest that does at least as well. Ties go to the least remaining harm, then the lowest ASNs. Cost grows exponentially with AS count, which is why topologies are capped at 12.

## Pages and endpoints
Each page is a view of one function, so no page can show a number the engine did
not produce: `pages.prefix_report` (`/api/prefix`), `pages.as_report`
(`/api/as/{asn}`), `pages.timeline` (`/api/simulations/{id}/timeline`),
`pages.benchmark` (`/api/benchmark`) and the bundled back-test results
(`/api/realdata`, from `backend/data/realdata.json`). Every response is validated
through a pydantic model in `schemas.py` before it leaves the server.

## Design choices
- Defenses configured on the attacker are ignored: a hostile or broken network cannot be relied on.
- The detector receives no scenario parameters.
- Results are only shown in the UI together with the topology they were computed on.
- Same origin only (no CORS), strict request schemas, 32 KB body limit, content security policy.
