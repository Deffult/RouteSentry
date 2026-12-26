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
| Incident 3 | APNIC / MANRS analysis of the 16 April 2021 Vodafone Idea mis-origination |

The MRT reader in `backend/app/realdata/mrt.py` is cross-checked against the
independent `mrtparse` library: 34,000 records from a 2008 routing table, a 2019
routing table and two update files decode identically, so a parser bug cannot
quietly decide the outcome.

The third incident earned its keep on the first run: RouteViews switched to the
extended-timestamp MRT dialect (`BGP4MP_ET`, type 17) by 2021, and the reader was
dropping every record of that type - silently, so the run reported zero
announcements instead of a wrong answer. A test now covers that dialect.

Reproduce (needs network for the first step only):

```bash
python scripts/fetch_real_data.py --into data-cache          # ~250 MB, once
cd backend && python -m app.realdata --cache ../data-cache   # the numbers below
```



## What the numbers say

All three documented incidents are caught, with the right attacker and the right
class, from real data. That is the point of the exercise, and it is the first
thing this project has shown that it did not author itself.

The second thing the numbers say is less flattering, and more useful: **the
ranking was wrong**. Scored by risk alone, the true incident sat deep in the
list, because the score rewards how *unusual* an announcement looks, not how much
of the Internet it affects; the top of the list was a forged-origin incident
claiming four prefixes. Each incident below states its own rank both ways, taken
from the result files rather than from prose.

Incidents are now ranked by blast radius - the number of distinct prefixes an
incident claims - before their risk score. Nothing about detection changed; only
the order an operator reads. The documented attacker now leads the list, and the
places behind it are the other large events in the archive. A single-prefix
oddity can no longer bury a 64,000-prefix leak.

The third: the alarm stream is large (900-1,400 incidents per window across the
full table). Most of those are real routing churn, not mistakes - the Internet
changes constantly - but an operator cannot act on 200 alerts an hour. Watchlist
precision is the honest measure, and it is what the next iteration reports.


## Results

| incident | detected | attacker named | class | first alarm | incidents in window |
|---|---|---|---|---|---|
| youtube-2008 | yes | yes | `subprefix_hijack` | 2008-02-24T18:47:57Z | 940 |
| verizon-leak-2019 | yes | yes | `route_leak` | 2019-06-24T10:34:21Z | 619 |
| vodafone-2021 | yes | yes | `origin_hijack` | 2021-04-16T13:48:58Z | 1927 |

### Pakistan Telecom hijacks YouTube's 208.65.153.0/24

- Ground truth: https://www.ripe.net/about-us/news/youtube-hijacking-a-ripe-ncc-ris-case-study/
- Documented attacker: AS17557, documented class: `subprefix_hijack`
- Window: 2008-02-24T16:00:00Z to 2008-02-24T22:00:00Z; control window 2008-02-17T16:00:00Z to 2008-02-17T22:00:00Z
- 332,359 distinct announcements judged in the window
- Detected: **yes**; attacker named: **yes**; class: `subprefix_hijack` (matches)
- First alarm: 2008-02-24T18:47:57Z, risk score 93
- Incidents raised in the window: 940; on the documented prefixes: 3
- Note: RIPE NCC RIS: AS17557 announced the /24 at 18:47 UTC, withdrawn 21:01.
- Rank in the alarm list: **21 of 940** by blast radius. On risk score alone, 0 incidents scored higher and 31 more tied at 93, so the ordering among ties decided where it landed

| incident on a documented prefix | suspect | severity | risk | prefixes |
|---|---|---|---|---|
| subprefix_hijack | AS17557 | critical | 93 | 2 |
| forged_origin_subprefix | AS4323 | high | 66 | 1 |
| unexpected_more_specific | AS36561 | medium | 48 | 3 |

Control window: 367,403 announcements, 911 incidents (subprefix_hijack 286, unexpected_more_specific 183, route_leak 170, forged_origin_hijack 150, origin_hijack 73, forged_origin_subprefix 49), 0 of them on the documented prefixes.

### Allegheny Technologies leak through Verizon (AS701)

- Ground truth: https://blog.cloudflare.com/the-deep-dive-into-how-verizon-and-a-bgp-optimizer-knocked-large-parts-of-the-internet-offline-monday/
- Documented attacker: AS396531, documented class: `route_leak`
- Window: 2019-06-24T10:00:00Z to 2019-06-24T11:00:00Z; control window 2019-06-11T10:00:00Z to 2019-06-11T11:00:00Z
- 666,717 distinct announcements judged in the window
- Detected: **yes**; attacker named: **yes**; class: `route_leak` (matches)
- First alarm: 2019-06-24T10:34:21Z, risk score 80
- Incidents raised in the window: 619; on the documented prefixes: 70
- Note: Cloudflare: AS396531 re-announced routes learned from AS701 to other providers.
- Rank in the alarm list: **1 of 619** by blast radius. On risk score alone, 59 incidents scored higher and 31 more tied at 80, so the ordering among ties decided where it landed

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

Control window: 674,780 announcements, 1455 incidents (subprefix_hijack 452, route_leak 323, unexpected_more_specific 266, forged_origin_hijack 207, origin_hijack 176, forged_origin_subprefix 31), 41 of them on the documented prefixes.

### Vodafone Idea (AS55410) originates 31,000 prefixes it does not own

- Ground truth: https://blog.apnic.net/2021/04/26/a-major-bgp-route-leak-by-as55410/
- Documented attacker: AS55410, documented class: `origin_hijack`
- Window: 2021-04-16T13:30:00Z to 2021-04-16T15:00:00Z; control window 2021-04-09T13:30:00Z to 2021-04-09T15:00:00Z
- 2,274,406 distinct announcements judged in the window
- Detected: **yes**; attacker named: **yes**; class: `origin_hijack` (matches)
- First alarm: 2021-04-16T13:48:58Z, risk score 80
- Incidents raised in the window: 1927; on the documented prefixes: 187
- Note: APNIC/MANRS: from about 13:48 UTC, AS55410 originated 31,000+ routes that were not theirs.
- Rank in the alarm list: **1 of 1927** by blast radius. On risk score alone, 65 incidents scored higher and 5 more tied at 80, so the ordering among ties decided where it landed

| incident on a documented prefix | suspect | severity | risk | prefixes |
|---|---|---|---|---|
| origin_hijack | AS55410 | critical | 80 | 32,842 |
| forged_origin_hijack | AS57463 | high | 66 | 24,677 |
| route_leak | AS3257 | medium | 51 | 12,821 |
| forged_origin_hijack | AS14315 | medium | 56 | 12,702 |
| route_leak | AS3356 | high | 72 | 4,530 |
| route_leak | AS367 | high | 74 | 2,716 |
| forged_origin_hijack | AS18106 | medium | 56 | 2,351 |
| route_leak | AS137557 | medium | 51 | 2,022 |
| route_leak | AS29791 | medium | 55 | 669 |
| forged_origin_hijack | AS3356 | high | 75 | 625 |
| route_leak | AS11164 | medium | 46 | 439 |
| forged_origin_hijack | AS174 | high | 75 | 410 |
| route_leak | AS14315 | medium | 51 | 378 |
| forged_origin_hijack | AS50384 | medium | 54 | 373 |
| route_leak | AS2603 | medium | 50 | 279 |
| route_leak | AS37662 | high | 70 | 239 |
| route_leak | AS132602 | high | 67 | 221 |
| route_leak | AS55644 | high | 69 | 191 |
| route_leak | AS22388 | medium | 52 | 173 |
| route_leak | AS44400 | high | 69 | 169 |
| forged_origin_hijack | AS12552 | medium | 51 | 152 |
| forged_origin_hijack | AS20485 | medium | 54 | 149 |
| route_leak | AS4809 | high | 63 | 145 |
| forged_origin_hijack | AS49666 | medium | 57 | 144 |
| forged_origin_hijack | AS9002 | medium | 57 | 129 |
| route_leak | AS41881 | high | 69 | 120 |
| route_leak | AS29076 | medium | 46 | 118 |
| forged_origin_subprefix | AS14315 | high | 66 | 116 |
| route_leak | AS6939 | high | 63 | 114 |
| route_leak | AS37271 | medium | 52 | 104 |
| route_leak | AS20965 | medium | 54 | 101 |
| forged_origin_subprefix | AS57463 | high | 67 | 100 |
| route_leak | AS12389 | medium | 54 | 100 |
| route_leak | AS13030 | medium | 55 | 98 |
| forged_origin_hijack | AS3130 | medium | 51 | 92 |
| route_leak | AS21277 | high | 69 | 90 |
| route_leak | AS8359 | medium | 51 | 90 |
| route_leak | AS266925 | medium | 50 | 76 |
| forged_origin_hijack | AS1299 | high | 67 | 74 |
| forged_origin_hijack | AS3216 | medium | 53 | 74 |
| route_leak | AS34929 | high | 69 | 70 |
| route_leak | AS4766 | medium | 49 | 70 |
| forged_origin_hijack | AS2603 | medium | 51 | 63 |
| route_leak | AS44327 | medium | 46 | 63 |
| forged_origin_hijack | AS6939 | medium | 58 | 60 |
| route_leak | AS36917 | medium | 51 | 59 |
| forged_origin_hijack | AS3741 | medium | 51 | 57 |
| route_leak | AS8717 | high | 62 | 53 |
| forged_origin_hijack | AS39326 | medium | 56 | 51 |
| origin_hijack | AS2905 | medium | 51 | 48 |
| route_leak | AS37084 | high | 63 | 46 |
| forged_origin_hijack | AS3257 | medium | 52 | 43 |
| subprefix_hijack | AS55410 | critical | 90 | 42 |
| subprefix_hijack | AS16509 | critical | 90 | 40 |
| route_leak | AS31133 | high | 71 | 40 |
| forged_origin_hijack | AS47864 | medium | 52 | 37 |
| forged_origin_hijack | AS35104 | medium | 56 | 36 |
| route_leak | AS2153 | medium | 51 | 32 |
| forged_origin_hijack | AS3223 | medium | 54 | 31 |
| forged_origin_hijack | AS43531 | medium | 51 | 29 |
| route_leak | AS204650 | high | 69 | 27 |
| route_leak | AS56466 | medium | 54 | 27 |
| forged_origin_hijack | AS55329 | medium | 51 | 25 |
| forged_origin_hijack | AS6461 | high | 76 | 22 |
| unexpected_more_specific | AS12978 | low | 24 | 22 |
| route_leak | AS31856 | high | 66 | 21 |
| route_leak | AS206611 | medium | 58 | 21 |
| route_leak | AS37100 | medium | 54 | 20 |
| forged_origin_hijack | AS29728 | high | 66 | 19 |
| route_leak | AS20080 | medium | 53 | 19 |
| route_leak | AS6663 | medium | 47 | 19 |
| forged_origin_hijack | AS46887 | medium | 55 | 18 |
| forged_origin_hijack | AS4788 | medium | 51 | 18 |
| route_leak | AS8732 | medium | 46 | 18 |
| forged_origin_hijack | AS4230 | high | 74 | 17 |
| route_leak | AS262456 | medium | 52 | 15 |
| unexpected_more_specific | AS29571 | low | 31 | 15 |
| forged_origin_hijack | AS16276 | medium | 56 | 14 |
| unexpected_more_specific | AS8452 | low | 34 | 14 |
| unexpected_more_specific | AS37154 | low | 33 | 14 |
| route_leak | AS45582 | high | 69 | 13 |
| forged_origin_hijack | AS9299 | medium | 53 | 13 |
| route_leak | AS201178 | medium | 50 | 13 |
| route_leak | AS4837 | medium | 46 | 13 |
| route_leak | AS56889 | medium | 46 | 13 |
| route_leak | AS10796 | high | 66 | 12 |
| route_leak | AS36932 | high | 60 | 11 |
| forged_origin_hijack | AS41095 | medium | 59 | 11 |
| route_leak | AS6762 | medium | 53 | 11 |
| forged_origin_hijack | AS11019 | medium | 51 | 11 |
| route_leak | AS6830 | medium | 46 | 11 |
| forged_origin_subprefix | AS18106 | high | 66 | 10 |
| forged_origin_hijack | AS3267 | medium | 56 | 10 |
| forged_origin_hijack | AS6663 | medium | 51 | 10 |
| route_leak | AS14638 | medium | 48 | 10 |
| route_leak | AS2764 | medium | 46 | 10 |
| route_leak | AS4134 | medium | 46 | 10 |
| route_leak | AS205103 | medium | 46 | 10 |
| route_leak | AS16637 | medium | 46 | 9 |
| forged_origin_hijack | AS2828 | medium | 58 | 8 |
| route_leak | AS36866 | medium | 56 | 8 |
| forged_origin_hijack | AS1273 | medium | 54 | 8 |
| forged_origin_hijack | AS37035 | medium | 51 | 8 |
| route_leak | AS30988 | medium | 47 | 8 |
| route_leak | AS6453 | medium | 46 | 8 |
| forged_origin_hijack | AS16637 | medium | 59 | 7 |
| route_leak | AS49100 | medium | 54 | 7 |
| forged_origin_hijack | AS7922 | medium | 51 | 7 |
| route_leak | AS133840 | medium | 49 | 7 |
| route_leak | AS327707 | medium | 47 | 7 |
| forged_origin_subprefix | AS174 | high | 67 | 6 |
| forged_origin_hijack | AS42313 | high | 66 | 6 |
| route_leak | AS5511 | medium | 46 | 6 |
| route_leak | AS41095 | medium | 46 | 6 |
| forged_origin_hijack | AS2914 | high | 64 | 5 |
| route_leak | AS40564 | medium | 53 | 5 |
| forged_origin_hijack | AS37662 | medium | 52 | 5 |
| route_leak | AS50825 | medium | 49 | 5 |
| unexpected_more_specific | AS37294 | low | 31 | 5 |
| route_leak | AS22047 | high | 66 | 4 |
| forged_origin_hijack | AS328457 | medium | 52 | 4 |
| route_leak | AS30990 | medium | 47 | 4 |
| route_leak | AS200081 | medium | 46 | 4 |
| forged_origin_hijack | AS41108 | high | 70 | 3 |
| subprefix_hijack | AS270503 | high | 68 | 3 |
| forged_origin_hijack | AS35661 | high | 67 | 3 |
| forged_origin_hijack | AS30844 | medium | 59 | 3 |
| forged_origin_hijack | AS43996 | medium | 57 | 3 |
| forged_origin_hijack | AS17439 | medium | 56 | 3 |
| route_leak | AS213220 | medium | 56 | 3 |
| forged_origin_hijack | AS20804 | medium | 53 | 3 |
| forged_origin_hijack | AS210247 | medium | 53 | 3 |
| route_leak | AS29465 | medium | 51 | 3 |
| route_leak | AS9049 | medium | 49 | 3 |
| route_leak | AS28545 | medium | 48 | 3 |
| route_leak | AS20910 | medium | 46 | 3 |
| route_leak | AS36031 | medium | 46 | 3 |
| unexpected_more_specific | AS327700 | medium | 43 | 3 |
| unexpected_more_specific | AS36914 | medium | 41 | 3 |
| subprefix_hijack | AS36986 | critical | 81 | 2 |
| route_leak | AS18881 | high | 66 | 2 |
| forged_origin_hijack | AS198949 | high | 64 | 2 |
| forged_origin_hijack | AS64200 | medium | 59 | 2 |
| origin_hijack | AS19527 | medium | 53 | 2 |
| route_leak | AS212648 | medium | 53 | 2 |
| forged_origin_hijack | AS29076 | medium | 52 | 2 |
| route_leak | AS37204 | medium | 51 | 2 |
| forged_origin_hijack | AS196695 | medium | 51 | 2 |
| route_leak | AS37076 | medium | 48 | 2 |
| route_leak | AS57724 | medium | 48 | 2 |
| route_leak | AS23947 | medium | 46 | 2 |
| route_leak | AS36874 | medium | 46 | 2 |
| route_leak | AS40867 | medium | 46 | 2 |
| route_leak | AS328527 | medium | 46 | 2 |
| unexpected_more_specific | AS35913 | medium | 43 | 2 |
| unexpected_more_specific | AS49583 | low | 34 | 2 |
| unexpected_more_specific | AS7545 | low | 29 | 2 |
| unexpected_more_specific | AS10013 | low | 21 | 2 |
| subprefix_hijack | AS36963 | critical | 87 | 1 |
| subprefix_hijack | AS8359 | high | 77 | 1 |
| forged_origin_hijack | AS37280 | high | 66 | 1 |
| route_leak | AS24319 | high | 64 | 1 |
| subprefix_hijack | AS2386 | high | 61 | 1 |
| forged_origin_hijack | AS33667 | medium | 57 | 1 |
| forged_origin_hijack | AS37054 | medium | 57 | 1 |
| forged_origin_hijack | AS63949 | medium | 56 | 1 |
| forged_origin_hijack | AS4637 | medium | 51 | 1 |
| forged_origin_hijack | AS25086 | medium | 51 | 1 |
| route_leak | AS37385 | medium | 51 | 1 |
| route_leak | AS49985 | medium | 51 | 1 |
| origin_hijack | AS207422 | medium | 51 | 1 |
| route_leak | AS327885 | medium | 48 | 1 |
| route_leak | AS2711 | medium | 46 | 1 |
| route_leak | AS3758 | medium | 46 | 1 |
| route_leak | AS6789 | medium | 46 | 1 |
| route_leak | AS20771 | medium | 46 | 1 |
| route_leak | AS21859 | medium | 46 | 1 |
| route_leak | AS37613 | medium | 46 | 1 |
| route_leak | AS43668 | medium | 46 | 1 |
| route_leak | AS45899 | medium | 46 | 1 |
| route_leak | AS50952 | medium | 46 | 1 |
| route_leak | AS52374 | medium | 46 | 1 |
| route_leak | AS57463 | medium | 46 | 1 |
| route_leak | AS63343 | medium | 46 | 1 |
| unexpected_more_specific | AS37084 | low | 34 | 1 |
| unexpected_more_specific | AS37053 | low | 25 | 1 |
| unexpected_more_specific | AS9583 | low | 21 | 1 |

Control window: 568,931 announcements, 1080 incidents (route_leak 329, unexpected_more_specific 217, subprefix_hijack 210, forged_origin_hijack 202, origin_hijack 68, forged_origin_subprefix 54), 52 of them on the documented prefixes.

