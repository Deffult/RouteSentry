# Demo video script (target 2:40, hard limit 3:00)

**Before recording:** start the app, open it at 1366×900 or larger, browser zoom 100%, close other tabs. Click step 1. Do one silent rehearsal.

| Time | Do | Say |
|---|---|---|
| 0:00 | Step 1 on screen | "The Internet routes traffic on trust. If one network announces an address it doesn't own, others may believe it. RouteSentry is a lab where you can watch that happen, understand it, and stop it. Everything here is simulated." |
| 0:18 | Point at graph | "Nine networks. Arrows run from provider to customer. AS64517 owns this prefix, and everyone reaches it." |
| 0:28 | Click step 2, let replay finish | "Now AS64520 announces the same prefix. Round by round, three networks start sending their traffic to the attacker." |
| 0:45 | Click AS64519, then scroll to the incident | "Click any network to trace its traffic. RouteSentry raises one incident, not a flood: the origin changed, and RPKI says it's invalid. The score is a sum you can check." |
| 1:05 | Click step 3 | "Origin validation on just one network, AS64516, stops it." |
| 1:15 | Click step 4 | "So the attacker adapts and forges the path, so the real owner still appears as origin. Origin validation is now on every network and does nothing. The link that doesn't exist gives it away." |
| 1:35 | Click step 5 | "Path validation, ASPA, on one network closes the gap." |
| 1:45 | Click step 6, then "Find where to filter" | "A route leak is different: nobody lies, traffic just detours through the wrong network. Where should we filter? The planner re-runs the simulator across combinations and returns the smallest deployment that works." |
| 2:05 | Hold on the matrix | "This matrix shows no single defense covers everything. ROV misses leaks and forged-origin hijacks. OTC only addresses leaks." |
| 2:20 | Attack Lab, click step 7 | "And configuration matters. This ROA allows longer prefixes than are announced, so a forged sub-prefix is RPKI-valid everywhere and takes all the traffic." |
| 2:35 | Hold | "RouteSentry: see the attack, read the evidence, place the filter." |

**Technical line to add if time allows:** "The backend is a deterministic Gao-Rexford BGP simulator with Python tests covering every attacker and victim pair."

Say "in this lab model" at least once. Do not claim real-world detection accuracy.


---

**Author:** Ahmed A. Ahmed (Mr.Deffult) · [GitHub](https://github.com/Deffult)
