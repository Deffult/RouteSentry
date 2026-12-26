# Evaluation

Every attack was run from every AS against every prefix it does not own, on the default topology with no defenses. "Spread" means at least one other AS selected a route involving the attacker. "Attributed" means an incident named both the correct attack class and the attacker.

| Attack | Runs that spread | Detected | Attributed | Alerts in runs that did not spread |
|---|---|---|---|---|
| Origin hijack | 30 | 30 | 30 | 0 |
| Sub-prefix hijack | 32 | 32 | 32 | 0 |
| Forged-origin hijack | 23 | 23 | 23 | 0 |
| Forged-origin sub-prefix | 32 | 32 | 27 | 0 |
| Route leak | 15 | 15 | 15 | 0 |

Baseline runs produced no incidents.

**The five unattributed cases** are attackers that really are neighbours of the victim's origin. The forged link then looks exactly like a real one. RouteSentry still alerts (RPKI-invalid length or unexpected more-specific) but names the origin and says route data alone cannot tell the two apart.

## What these numbers do not show
This is a self-consistency check on a clean simulator: the detector has complete visibility and correct relationship data, and the attacks are the ones it was designed around. It is **not** an estimate of accuracy on real Internet data.

Reproduce: `cd backend && python -m pytest -q tests/test_detector.py tests/test_planner.py`

## The planner, checked against brute force

`smallest_deployment` claims the fewest ASes that reach the best achievable
outcome. That claim is now checked against an independent enumeration of every
subset of ASes (`tests/test_planner_bruteforce.py`, 12 combinations of attack and
strategy): the planner's remaining harm equals the best harm any subset reaches,
and it uses no more ASes than the smallest subset that reaches it.

## Does a defense ever make things worse?

A single defense deployed on a single AS, scanned over every attack and every
attacker position on the default topology: **no case where it increased harm**.
That is a negative result for this model, not a general claim - BGP is known to
produce such cases with richer policy, and the scan is cheap to repeat on a
custom topology.
