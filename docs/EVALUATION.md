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

## Standards conformance

`tests/test_standards.py` takes its expectations from the documents, not from our
code:

- **RFC 6811** route origin validation: Valid, Invalid and NotFound cases,
  including origin mismatch, a length beyond maxLength, several ROAs covering one
  prefix (one Valid match is enough), and IPv4/IPv6 separation.
- **RFC 6483 section 4**: an AS0 ROA makes the prefix Invalid for every origin.
- **RFC 9234** BGP roles and Only-To-Customer: a provider route re-exported to a
  peer is refused when the OTC check is on, the same leak spreads when it is off,
  and customer routes travel without the attribute.

The ASPA verification draft (version 34) no longer ships a table of test vectors,
so ASPA is covered by the differential simulator below rather than by a quoted
table; saying otherwise would overclaim.

## Differential simulator

`tests/test_differential.py` contains a second simulator written from the policy
rules rather than from `simulator.py`: instead of incremental updates with one
Adj-RIB-In per neighbour, it recomputes every AS's best route from scratch until
the whole system stops changing. The two are compared on 30 randomly generated
topologies (4-7 ASes, random provider-customer trees, peering links, loose ROAs)
across all five attacks and random ROV/ASPA deployments: every (AS, prefix) pair
must agree on both the path and how the route was learned. Thirty seeds, no
disagreement.

Only what both designs can express is compared. OTC is excluded on purpose: the
attribute's state depends on the order updates travel, which is exactly the thing
the two algorithms do differently, so agreement there would prove nothing.
