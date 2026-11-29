# Threat model

## Simulated
| Threat | Attacker capability |
|---|---|
| Origin hijack | Originates someone else's prefix |
| Sub-prefix hijack | Originates a more specific part of it |
| Forged-origin (both variants) | Appends the legitimate origin to a fabricated path |
| Route leak | Re-exports provider and peer routes to everyone |

## Not simulated
Longer forged paths, AS-path manipulation other than a forged origin, BGPsec, RTR and RPKI repository attacks, incomplete or wrong ROA/ASPA data, colluding attackers, data-plane measurement, live feeds.

## Assumptions
ROAs and relationship data are correct. ASPA registration is complete. The monitor sees every AS's best-route changes.

## Safety of the tool itself
No code opens BGP sessions or configures routers. Only private ASNs and documentation prefixes are accepted. The server binds to localhost by default. It has no authentication or rate limiting, and the planner is CPU-bound, so it must not be exposed publicly as is.

## References
RFC 6811 (origin validation), RFC 9319 (maxLength), RFC 9234 (roles and OTC), RFC 7908 (route leak definitions), RFC 6996, RFC 5737, RFC 3849, draft-ietf-sidrops-aspa-verification.


---

**Author:** Ahmed A. Ahmed (Mr.Deffult) · [GitHub](https://github.com/Deffult)
