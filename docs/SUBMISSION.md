# Devpost submission draft (General Track)

Edit this into your own voice and check every statement before submitting.

## Tagline
Watch a BGP attack spread, see why it's flagged, and find the smallest place to stop it.

## What it does
RouteSentry is an isolated BGP security lab. Pick one of five attacks and watch it propagate across a network of autonomous systems. For every network it shows whether traffic is delivered, intercepted or hijacked, and the exact forwarding path. A rule-based detector correlates RPKI, baseline and AS-relationship evidence into one explained incident with a transparent score. The Defense Planner then searches for the fewest networks that need route origin validation, ASPA or Only-To-Customer to contain the attack, and compares all attacks against all defenses.

## Why it matters
Operators cannot safely experiment with hijacks on the real Internet, and it is hard to see why a defense that stops one attack does nothing against the next. RouteSentry makes that visible in a few clicks. The scope is education and experimentation, not production monitoring.

## What it is now
Eight pages over one engine: the attack lab, the defense planner, an incident
timeline, the real-data results, a benchmark page, a prefix lookup, an AS
relationship explorer and a topology editor. Every page reads a typed endpoint,
so no page can show a number the simulator did not produce.

## How we built it
- A deterministic Gao-Rexford BGP simulator in Python, with per-neighbour routing tables and withdrawals.
- RFC 6811 origin validation, ASPA path verification (IETF draft) and RFC 9234 OTC.
- A data-plane tracer using longest-prefix match.
- An exhaustive minimal-deployment search over AS subsets.
- Starlette API with strict validation, SQLite, React and TypeScript with Cytoscape.

## Challenges
An earlier version never withdrew routes, so some networks kept paths their neighbours no longer used. Rebuilding propagation around per-neighbour routing tables fixed it, and a test now checks that every learned route matches what the next hop actually uses. Forged-origin attacks by a real neighbour of the victim cannot be attributed from route data; we report that instead of guessing.

## What we're proud of
Every guided demo step, the defense matrix and the detection figures are asserted by tests. Limitations are documented next to results.

We also ran the detector over real archived Internet routing data and checked it against two incidents other people documented: the 2008 Pakistan Telecom / YouTube hijack and the 2019 Verizon / Allegheny Technologies leak. It caught both and named the right attacker in both. The same exercise showed our ranking was wrong - it rewards how unusual an announcement looks rather than how much of the Internet it affects - and we published that finding with the numbers instead of hiding it.

## What's next
Partial ASPA and ROA adoption; larger topologies with a faster search; replaying recorded public routing data in MRT format; comparison against a reference router implementation such as BIRD or FRRouting.

## Built with
python, starlette, pydantic, sqlite, react, typescript, cytoscape.js, docker

## Before you submit
- [ ] Public repository link
- [ ] Demo video (2–3 minutes) on YouTube or Vimeo
- [ ] This description, edited
- [ ] Track: General
- [ ] Any disclosure of AI assistance or pre-existing work that the official rules require
