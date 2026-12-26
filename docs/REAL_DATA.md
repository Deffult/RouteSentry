# Verified against real routing data

The lab is a simulation, and a simulation agreeing with itself proves nothing.
This page is the opposite check: the same detector, unchanged, run over
**archived announcements from the real Internet**, judged against **incident
write-ups published by other people**, with **relationships from a third party**.

Nothing here is a claim about real-world accuracy in production. It is a
measurement of what this detector does when the data is not ours.

## Data and ground truth

| Input | Source |
|---|---|
| BGP announcements and routing tables | RouteViews MRT archives, `archive.routeviews.org` |
| AS relationships | CAIDA AS-relationship datasets (serial-1 and serial-2), `publicdata.caida.org` |
| Incident 1 | RIPE NCC RIS case study of the 24 February 2008 Pakistan Telecom / YouTube hijack |
| Incident 2 | Cloudflare's analysis of the 24 June 2019 Verizon / Allegheny Technologies leak |

The MRT reader in `backend/app/realdata/mrt.py` is cross-checked against the
independent `mrtparse` library: 34,000 records from a 2008 routing table, a 2019
routing table and two update files decode identically, so a parser bug cannot
quietly decide the outcome.

Reproduce (needs network for the first step only):

```bash
python scripts/fetch_real_data.py --into data-cache          # ~250 MB, once
cd backend && python -m app.realdata --cache ../data-cache   # the numbers below
```



## What the numbers say

Both documented incidents are caught, with the right attacker and the right
class, from real data. That is the point of the exercise, and it is the first
thing this project has shown that it did not author itself.

The second thing the numbers say is less flattering, and more useful: **the
ranking was wrong**. Scored the old way, in the verizon-leak-2019 window the true incident
(AS396531, 64,034 prefixes) came 60th of 619, because the score rewards how
*unusual* an announcement looks, not how much of the Internet it affects. The
top of the list was a sub-prefix hijack claiming 40 prefixes.

Incidents are now ranked by blast radius - the number of distinct prefixes an
incident claims - before their risk score. Nothing about detection changed; only
the order an operator reads. Measured on the same window, the documented attacker
moves from 60th to **first of 619**, and the second and third places are the
other large events in the archive (13,828 and 2,228 prefixes). A single-prefix
oddity can no longer bury a 64,000-prefix leak.

The third: the alarm stream is large (619-1,455 incidents per window across the
full table). Most of those are real routing churn, not mistakes - the Internet
changes constantly - but an operator cannot act on that many alerts. Watchlist
precision is the honest measure, and it is what the next iteration reports.


## Results

| incident | detected | attacker named | class | first alarm | incidents in window |
|---|---|---|---|---|---|
| youtube-2008 | yes | yes | `subprefix_hijack` | 2008-02-24T18:47:57Z | 989 |
| verizon-leak-2019 | yes | yes | `route_leak` | 2019-06-24T10:34:21Z | 619 |

### Pakistan Telecom hijacks YouTube's 208.65.153.0/24

- Ground truth: https://www.ripe.net/about-us/news/youtube-hijacking-a-ripe-ncc-ris-case-study/
- Documented attacker: AS17557, documented class: `subprefix_hijack`
- Window: 2008-02-24T16:00:00Z to 2008-02-24T22:00:00Z; control window 2008-02-17T16:00:00Z to 2008-02-17T22:00:00Z
- 368,445 distinct announcements judged in the window
- Detected: **yes**; attacker named: **yes**; class: `subprefix_hijack` (matches)
- First alarm: 2008-02-24T18:47:57Z, risk score 93
- Incidents raised in the window: 989; on the documented prefixes: 3
- Note: RIPE NCC RIS: AS17557 announced the /24 at 18:47 UTC, withdrawn 21:01.

| incident on a documented prefix | suspect | severity | risk | prefixes |
|---|---|---|---|---|
| unexpected_more_specific | AS36561 | medium | 48 | 3 |
| subprefix_hijack | AS17557 | critical | 93 | 2 |
| forged_origin_subprefix | AS4323 | high | 66 | 1 |

Control window: 367,403 announcements, 911 incidents (subprefix_hijack 286, unexpected_more_specific 183, route_leak 170, forged_origin_hijack 150, origin_hijack 73, forged_origin_subprefix 49), 0 of them on the documented prefixes.

### Allegheny Technologies leak through Verizon (AS701)

- Ground truth: https://blog.cloudflare.com/the-deep-dive-into-how-verizon-and-a-bgp-optimizer-knocked-large-parts-of-the-internet-offline-monday/
- Documented attacker: AS396531, documented class: `route_leak`
- Window: 2019-06-24T10:00:00Z to 2019-06-24T11:00:00Z; control window 2019-06-11T10:00:00Z to 2019-06-11T11:00:00Z
- 666,624 distinct announcements judged in the window
- Detected: **yes**; attacker named: **yes**; class: `route_leak` (matches)
- First alarm: 2019-06-24T10:34:21Z, risk score 80
- Incidents raised in the window: 619; on the documented prefixes: 70
- Note: Cloudflare: AS396531 re-announced routes learned from AS701 to other providers.

| incident on a documented prefix | suspect | severity | risk | prefixes |
|---|---|---|---|---|
| route_leak | AS396531 | critical | 80 | 64,034 |
| route_leak | AS20130 | medium | 51 | 13,828 |
| forged_origin_hijack | AS57463 | high | 61 | 2,228 |
| route_leak | AS3491 | critical | 80 | 1,502 |
| route_leak | AS3910 | high | 64 | 916 |
| route_leak | AS29791 | high | 66 | 168 |
| route_leak | AS3356 | medium | 57 | 134 |
| forged_origin_hijack | AS31019 | medium | 51 | 115 |
| forged_origin_hijack | AS37100 | medium | 51 | 105 |
| route_leak | AS31463 | medium | 46 | 90 |
| forged_origin_hijack | AS3356 | critical | 80 | 85 |
| forged_origin_hijack | AS174 | high | 66 | 84 |
| forged_origin_hijack | AS209 | high | 60 | 53 |
| forged_origin_hijack | AS12552 | medium | 56 | 51 |
| route_leak | AS8391 | medium | 52 | 48 |
| subprefix_hijack | AS4323 | critical | 95 | 40 |
| forged_origin_hijack | AS4809 | high | 67 | 19 |
| route_leak | AS47887 | medium | 48 | 19 |
| forged_origin_subprefix | AS3356 | critical | 95 | 15 |
| route_leak | AS9929 | high | 63 | 15 |
| forged_origin_hijack | AS20485 | medium | 51 | 14 |
| route_leak | AS396181 | medium | 48 | 14 |
| forged_origin_hijack | AS34224 | medium | 51 | 11 |
| forged_origin_subprefix | AS209 | critical | 95 | 10 |
| route_leak | AS4837 | medium | 53 | 8 |
| origin_hijack | AS61157 | high | 69 | 7 |
| forged_origin_hijack | AS9002 | medium | 53 | 7 |
| forged_origin_subprefix | AS1239 | critical | 95 | 6 |
| origin_hijack | AS33438 | medium | 56 | 6 |
| forged_origin_subprefix | AS4809 | high | 78 | 5 |
| forged_origin_hijack | AS20473 | medium | 56 | 5 |
| origin_hijack | AS33659 | medium | 56 | 5 |
| origin_hijack | AS134395 | medium | 56 | 5 |
| forged_origin_hijack | AS20764 | medium | 51 | 5 |
| forged_origin_subprefix | AS174 | critical | 95 | 4 |
| subprefix_hijack | AS9009 | high | 71 | 4 |
| forged_origin_hijack | AS34772 | medium | 51 | 4 |
| route_leak | AS13335 | medium | 46 | 4 |
| unexpected_more_specific | AS209 | low | 23 | 4 |
| origin_hijack | AS207176 | medium | 56 | 3 |
| subprefix_hijack | AS4200010345 | high | 71 | 2 |
| origin_hijack | AS174 | medium | 58 | 2 |
| origin_hijack | AS3549 | medium | 56 | 2 |
| origin_hijack | AS30633 | medium | 56 | 2 |
| forged_origin_hijack | AS1239 | medium | 51 | 2 |
| origin_hijack | AS7046 | medium | 51 | 2 |
| route_leak | AS17477 | medium | 46 | 2 |
| subprefix_hijack | AS1790 | critical | 95 | 1 |
| subprefix_hijack | AS209 | critical | 85 | 1 |
| subprefix_hijack | AS4200000006 | high | 71 | 1 |
| subprefix_hijack | AS4200010036 | high | 71 | 1 |
| subprefix_hijack | AS4200010173 | high | 71 | 1 |
| origin_hijack | AS4544 | medium | 56 | 1 |
| origin_hijack | AS25512 | medium | 56 | 1 |
| origin_hijack | AS29736 | medium | 56 | 1 |
| origin_hijack | AS30174 | medium | 56 | 1 |
| origin_hijack | AS31229 | medium | 56 | 1 |
| origin_hijack | AS39290 | medium | 56 | 1 |
| origin_hijack | AS48519 | medium | 56 | 1 |
| origin_hijack | AS54054 | medium | 56 | 1 |
| origin_hijack | AS202015 | medium | 56 | 1 |
| origin_hijack | AS393451 | medium | 56 | 1 |
| origin_hijack | AS206733 | medium | 54 | 1 |
| forged_origin_hijack | AS12271 | medium | 53 | 1 |
| forged_origin_hijack | AS852 | medium | 51 | 1 |
| forged_origin_hijack | AS21918 | medium | 51 | 1 |
| origin_hijack | AS132198 | medium | 51 | 1 |
| route_leak | AS36917 | medium | 46 | 1 |
| route_leak | AS200187 | medium | 46 | 1 |
| unexpected_more_specific | AS34536 | low | 24 | 1 |

Control window: 674,741 announcements, 1455 incidents (subprefix_hijack 452, route_leak 323, unexpected_more_specific 266, forged_origin_hijack 207, origin_hijack 176, forged_origin_subprefix 31), 41 of them on the documented prefixes.

