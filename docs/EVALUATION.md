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


---

**Author:** Ahmed A. Ahmed (Mr.Deffult) · [GitHub](https://github.com/Deffult)
