# Detection methodology

**Input:** best-route changes after the incident starts, plus the baseline origins, the ROAs and the AS relationships. The attacker's own local announcement is excluded.

## Signals

| Signal | Source | Fires when |
|---|---|---|
| rpki_invalid_origin | RPKI | Route is Invalid (RFC 6811) and no covering ROA names its origin |
| rpki_invalid_length | RPKI | Origin is named, but the prefix exceeds maxLength |
| origin_change | Baseline | Origin differs from the one seen for the covering prefix |
| new_more_specific | Baseline | Prefix is new and falls inside a known prefix |
| unknown_adjacency | Relationships | The path contains a link that is not in the relationship data |
| valley_violation | Relationships | A provider or peer route was re-exported to a provider or peer |

## Classification (first match wins)
1. Unknown adjacency → forged-origin hijack (sub-prefix variant if more specific).
2. Origin change or RPKI-invalid origin → origin or sub-prefix hijack.
3. Valley violation → route leak.
4. Invalid length only → RPKI-invalid announcement.
5. Otherwise → unexpected more-specific.

Observations are grouped by (class, suspected AS) so one attack produces one incident.

## Risk score
`min(100, class + corroboration + spread)`

- class: sub-prefix hijacks 60, origin and forged-origin hijacks 50, leak 45, invalid announcement 25, unexpected more-specific 20
- corroboration: 5 for each evidence source beyond the first
- spread: up to 30, proportional to the share of other ASes that selected the route

Severity: 80+ critical, 60+ high, 35+ medium, otherwise low. Confidence is "high" with two or more evidence sources.

The weights are hand-chosen for triage ordering. They are not calibrated probabilities.

Explanations are fixed templates filled from the evidence. No generative model is involved.


---

**Author:** Ahmed A. Ahmed (Mr.Deffult) · [GitHub](https://github.com/Deffult)
