"""Build a single-file, offline demo of RouteSentry.

    python -m app.demo_build --out ../demo/routesentry-demo.html

The page embeds results computed by the same engine the app uses - the guided
story, every attack against the default lab, and the defense matrix - so it opens
from a file, a USB stick or any static host with no server, no build step and no
network. `tests/test_demo_build.py` re-runs the engine and compares it with what
the page claims, so the demo cannot drift away from the simulator.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .demo import STEPS
from .planner import matrix
from .service import run_scenario
from .topology import DEFAULT

TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RouteSentry - offline demo</title>
<style>
:root { --bg:#0b1220; --card:#131c2e; --line:#26344d; --text:#e8eef8; --muted:#93a4c0;
        --good:#2f9e6e; --warn:#d98e04; --bad:#d64545; --loop:#8b5cf6; --grey:#6b7280; --accent:#7cc4ff; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text);
       font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
.banner { background:#1b2436; color:var(--muted); font-size:12px; letter-spacing:.04em;
          text-transform:uppercase; padding:6px 16px; border-bottom:1px solid var(--line); }
header { padding:18px 20px 6px; }
h1 { margin:0; font-size:22px; letter-spacing:-.01em; }
header p { margin:6px 0 0; color:var(--muted); }
main { padding:0 20px 40px; display:grid; grid-template-columns:minmax(0,1fr) minmax(0,1fr); gap:16px; }
@media (max-width:1000px) { main { grid-template-columns:1fr; } }
.card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; margin-bottom:14px; }
h2 { font-size:15px; margin:0 0 10px; letter-spacing:.01em; }
.chips { display:flex; flex-wrap:wrap; gap:6px; margin:4px 0 10px; }
.chip { background:#1a2438; color:var(--text); border:1px solid var(--line); border-radius:999px;
        padding:5px 11px; font-size:12.5px; cursor:pointer; }
.chip.on { background:#233a5c; border-color:var(--accent); }
.story { color:var(--text); margin:0 0 8px; }
.muted { color:var(--muted); font-size:13px; }
.headline { font-size:26px; font-weight:650; margin:2px 0 6px; }
.headline span { display:block; font-size:12.5px; font-weight:400; color:var(--muted); }
.headline.bad { color:#ff8a8a; } .headline.good { color:#6fe0ad; }
.legend { display:flex; flex-wrap:wrap; gap:10px; margin:8px 0 0; font-size:12px; color:var(--muted); }
.legend i { display:inline-block; width:9px; height:9px; border-radius:2px; margin-right:4px; }
svg { width:100%; height:auto; display:block; }
.node rect { stroke:#0b1220; stroke-width:2; rx:9; }
.node text { fill:#fff; font-size:10.5px; font-weight:600; text-anchor:middle; pointer-events:none; }
.node { cursor:pointer; }
.node.sel rect { stroke:var(--accent); stroke-width:4; }
.edge { stroke:#52627a; stroke-width:2; fill:none; marker-end:url(#arrow); }
.edge.peer { stroke-dasharray:5 5; marker-end:none; }
.edge.trace { stroke:var(--accent); stroke-width:5; }
input[type=range] { width:100%; }
.row { display:flex; align-items:center; gap:10px; }
button { background:#22304a; color:var(--text); border:1px solid var(--line); border-radius:8px;
         padding:6px 12px; font-size:13px; cursor:pointer; }
button:hover { border-color:var(--accent); }
table { width:100%; border-collapse:collapse; font-size:12.5px; }
th, td { text-align:left; padding:5px 6px; border-bottom:1px solid var(--line); }
th { color:var(--muted); font-weight:600; }
td.n { font-variant-numeric:tabular-nums; }
.inc { border-left:3px solid var(--bad); padding-left:10px; margin:10px 0; }
.inc h3 { margin:0 0 2px; font-size:13.5px; }
.inc ul { margin:6px 0 0 16px; padding:0; font-size:12.5px; color:#cdd9ec; }
.pill { border:1px solid var(--line); border-radius:999px; padding:1px 8px; font-size:11.5px; color:var(--muted); }
.matrix td button { width:100%; padding:3px 0; }
.matrix .good { background:#123528; } .matrix .mid { background:#3a2f12; } .matrix .bad { background:#3a1620; }
footer { padding:0 20px 30px; color:var(--muted); font-size:12px; }
code { background:#1a2438; padding:1px 5px; border-radius:4px; font-size:12px; }
</style>
</head>
<body>
<div class="banner">Isolated lab simulation &middot; private ASNs and documentation prefixes only &middot; no real routers or feeds</div>
<header>
  <h1>RouteSentry</h1>
  <p>Watch a BGP attack spread, read the evidence, find the smallest place to stop it. This page is a static recording of the real engine: no server, no install.</p>
</header>
<main>
  <div>
    <section class="card">
      <div class="chips" id="chips"></div>
      <p class="story" id="story"></p>
      <div class="row"><button id="play">&#9654; Replay</button><span class="muted" id="round"></span></div>
      <input type="range" id="scrub" min="0" value="0">
    </section>
    <section class="card">
      <h2 id="outcomeTitle">Outcome</h2>
      <p class="headline" id="headline"></p>
      <p class="muted" id="notes"></p>
      <div class="legend" id="legend"></div>
    </section>
    <section class="card" id="incidentsCard">
      <h2>Incidents</h2>
      <div id="incidents"></div>
    </section>
  </div>
  <div>
    <section class="card">
      <h2 id="graphTitle">Network</h2>
      <svg id="graph" viewBox="0 0 560 300" role="img" aria-label="AS-level network"></svg>
      <p class="muted" id="traceLine">Click a network to trace its traffic.</p>
    </section>
    <section class="card">
      <h2>Attack &times; defense</h2>
      <p class="muted">Harmed ASes when a defense is deployed on every AS except the attacker.</p>
      <table class="matrix"><thead><tr><th>Attack</th><th>None</th><th>ROV</th><th>ASPA</th><th>OTC</th><th>All three</th></tr></thead>
      <tbody id="matrix"></tbody></table>
    </section>
  </div>
</main>
<footer>
  Static build of the RouteSentry engine. Every number here was computed by the simulator in
  <code>backend/app</code> and is re-checked by the test suite; the lab models private-use ASNs and
  documentation prefixes only. Verified separately against real archived routing data:
  <code>docs/REAL_DATA.md</code>.
</footer>
<script>
const D = __DATA__;
const COLOR = {delivered:"#2f9e6e", intercepted:"#d98e04", hijacked:"#d64545", loop:"#8b5cf6", unreachable:"#6b7280"};
const STATUS = {delivered:"Delivered", intercepted:"Intercepted", hijacked:"Hijacked", loop:"Looping", unreachable:"Unreachable"};
const ATTACK = {none:"No attack (baseline)", origin_hijack:"Origin hijack", subprefix_hijack:"Sub-prefix hijack",
  forged_origin_hijack:"Forged-origin hijack", forged_origin_subprefix:"Forged-origin sub-prefix", route_leak:"Route leak"};
const state = {step:0, frame:0, playing:false, picked:null, timer:null};

// --- layout: providers above customers, same rule as the React UI -----------
function positions(t) {
  const depth = {}; t.asns.forEach(a => depth[a] = 0);
  t.asns.forEach(() => t.p2c.forEach(([p,c]) => { depth[c] = Math.max(depth[c], depth[p]+1); }));
  const out = {}, tiers = Math.max(...Object.values(depth)) + 1;
  for (let d = 0; d < tiers; d++) {
    const anchor = a => { const ps = t.p2c.filter(([,c]) => c === a).map(([p]) => out[p].x);
                          return ps.length ? ps.reduce((s,x)=>s+x,0)/ps.length : 0; };
    const row = t.asns.filter(a => depth[a] === d).sort((a,b) => anchor(a)-anchor(b) || a-b);
    row.forEach((a,i) => { out[a] = { x: 70 + (i + (tiers-1-d)*0.5) * (440 / Math.max(row.length,1)) + (row.length===1?160:0), y: 40 + d*95 }; });
  }
  return out;
}
const pos = positions(D.topology);
const W = 560, H = Math.max(220, 60 + Math.max(...Object.values(pos).map(p => p.y)));
document.getElementById("graph").setAttribute("viewBox", `0 0 ${W} ${H}`);

function svgEl(name, attrs) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const k in attrs) el.setAttribute(k, attrs[k]);
  return el;
}
function drawGraph(run, frame, picked) {
  const svg = document.getElementById("graph"); svg.innerHTML = "";
  const defs = svgEl("defs", {}); const marker = svgEl("marker", {id:"arrow", markerWidth:8, markerHeight:8,
    refX:7, refY:4, orient:"auto"}); marker.appendChild(svgEl("path", {d:"M0,0 L8,4 L0,8 z", fill:"#52627a"}));
  defs.appendChild(marker); svg.appendChild(defs);
  const traffic = frame ? frame.traffic : {};
  const hops = picked !== null && traffic[picked] ? traffic[picked].hops : [];
  const traced = new Set(); for (let i=0;i+1<hops.length;i++) traced.add(hops[i]+">"+hops[i+1]);
  D.topology.p2c.forEach(([p,c]) => {
    const a = pos[p], b = pos[c];
    const on = traced.has(p+">"+c) || traced.has(c+">"+p);
    svg.appendChild(svgEl("line", {x1:a.x, y1:a.y+16, x2:b.x, y2:b.y-16, class:"edge" + (on?" trace":"")}));
  });
  D.topology.peers.forEach(([p,q]) => {
    const a = pos[p], b = pos[q];
    const on = traced.has(p+">"+q) || traced.has(q+">"+p);
    svg.appendChild(svgEl("line", {x1:a.x, y1:a.y, x2:b.x, y2:b.y, class:"edge peer" + (on?" trace":"")}));
  });
  const run_ = D.steps[state.step].run;
  D.topology.asns.forEach(a => {
    const st = traffic[String(a)] ? traffic[String(a)].status : null;
    const role = a === run_.attacker && run_.anomaly !== "none" ? "ATTACKER"
               : a === run_.victim_origin ? "OWNER" : st ? STATUS[st] : "";
    const fill = a === run_.attacker && run_.anomaly !== "none" ? "#8f2230"
               : a === run_.victim_origin ? "#1f6f55" : st ? COLOR[st] : "#3d6a99";
    const g = svgEl("g", {class: "node" + (a === picked ? " sel" : ""), transform:`translate(${pos[a].x},${pos[a].y})`});
    g.appendChild(svgEl("rect", {x:-40, y:-16, width:80, height:34, fill, class:"node"}));
    const t1 = svgEl("text", {y:-2}); t1.textContent = "AS" + a; g.appendChild(t1);
    const t2 = svgEl("text", {y:10, style:"font-weight:400;font-size:9px;fill:#dbe6f6"}); t2.textContent = role; g.appendChild(t2);
    g.addEventListener("click", () => { state.picked = a; render(); });
    svg.appendChild(g);
  });
}
function render() {
  const step = D.steps[state.step], run = step.run;
  const last = run.frames.length - 1;
  const frame = run.frames[Math.min(state.frame, last)];
  document.getElementById("story").textContent = step.story;
  document.getElementById("round").textContent = frame.tick === 0 ? "injection" : "round " + frame.tick;
  document.getElementById("scrub").max = last;
  document.getElementById("scrub").value = Math.min(state.frame, last);
  const n = run.harmed_asns.length;
  const head = document.getElementById("headline");
  head.className = "headline " + (n ? "bad" : "good");
  head.innerHTML = `${n} of ${run.population}<span>ASes have their traffic to ${run.target_address} harmed</span>`;
  document.getElementById("outcomeTitle").textContent = ATTACK[run.anomaly] + " · " + run.target_address;
  document.getElementById("notes").textContent = run.notes.join(" ");
  document.getElementById("graphTitle").textContent = ATTACK[run.anomaly] + " · traffic to " + run.target_address;
  drawGraph(run, frame, state.picked);
  const picked = state.picked;
  document.getElementById("traceLine").textContent = picked !== null && frame.traffic[String(picked)]
    ? `Path from AS${picked}: ${frame.traffic[String(picked)].hops.map(h => "AS"+h).join(" -> ")} (${STATUS[frame.traffic[String(picked)].status].toLowerCase()})`
    : "Click a network to trace its traffic.";
  const legend = document.getElementById("legend"); legend.innerHTML = "";
  const counts = {}; Object.values(frame.traffic).forEach(t => counts[t.status] = (counts[t.status]||0)+1);
  Object.keys(STATUS).filter(s => counts[s]).forEach(s => {
    const span = document.createElement("span"); span.innerHTML = `<i style="background:${COLOR[s]}"></i>${STATUS[s]}: ${counts[s]}`;
    legend.appendChild(span);
  });
  const box = document.getElementById("incidents"); box.innerHTML = "";
  if (!run.incidents.length) box.innerHTML = '<p class="muted">No incidents: this is the converged baseline.</p>';
  run.incidents.slice(0, 4).forEach(inc => {
    const div = document.createElement("div"); div.className = "inc";
    div.innerHTML = `<h3>${inc.explanation.title}: AS${inc.suspect_asn} (suspected)</h3>
      <p class="muted">risk <b>${inc.risk_score}/100</b> (${inc.severity}) · confidence ${inc.confidence} · ${inc.prefixes.length} prefix(es) · ${inc.observers.length} observer(s)</p>
      <ul>${inc.explanation.evidence.map(e => `<li>${e}</li>`).join("")}</ul>
      <p class="muted">${inc.explanation.why_this_score}</p>
      <p class="muted"><b>Recommended:</b> ${inc.explanation.recommended_action}</p>`;
    box.appendChild(div);
  });
}
function play() {
  clearInterval(state.timer);
  const last = D.steps[state.step].run.frames.length - 1;
  state.frame = 0; state.playing = true; render();
  state.timer = setInterval(() => {
    state.frame += 1;
    if (state.frame >= last) { clearInterval(state.timer); state.playing = false; state.frame = last; }
    render();
  }, 900);
}
document.getElementById("play").addEventListener("click", play);
document.getElementById("scrub").addEventListener("input", e => {
  clearInterval(state.timer); state.frame = Number(e.target.value); render();
});
const chips = document.getElementById("chips");
D.steps.forEach((s, i) => {
  const b = document.createElement("button");
  b.className = "chip" + (i === 0 ? " on" : ""); b.textContent = `${i+1}. ${s.title}`;
  b.addEventListener("click", () => {
    state.step = i; state.picked = null;
    document.querySelectorAll(".chip").forEach((c, j) => c.classList.toggle("on", j === i));
    clearInterval(state.timer);
    state.frame = D.steps[i].run.frames.length - 1;
    render();
  });
  chips.appendChild(b);
});
const rows = document.getElementById("matrix");
D.matrix.forEach(row => {
  const tr = document.createElement("tr");
  tr.innerHTML = `<th scope="row">${ATTACK[row.anomaly]}</th>`;
  ["none","rov","aspa","otc","combined"].forEach(k => {
    const td = document.createElement("td");
    const btn = document.createElement("button");
    btn.className = row[k] === 0 ? "good" : row[k] < row.none ? "mid" : "bad";
    btn.textContent = row[k];
    btn.title = ATTACK[row.anomaly] + " with " + k + ": " + row[k] + " harmed";
    td.appendChild(btn); tr.appendChild(td);
  });
  rows.appendChild(tr);
});
const wanted = Number((location.hash.match(/step=(\\d+)/) || [])[1] || 1) - 1;
if (wanted > 0 && wanted < D.steps.length) {
  state.step = wanted;
  document.querySelectorAll(".chip").forEach((c, j) => c.classList.toggle("on", j === wanted));
}
state.frame = D.steps[state.step].run.frames.length - 1;
render();
</script>
</body>
</html>
"""


def build() -> dict:
    """Run the engine and return everything the page shows."""
    steps = []
    for step in STEPS:
        result = run_scenario(DEFAULT, step["request"]["anomaly"], step["request"]["attacker"],
                              step["request"]["victim_prefix"], step["request"].get("defenses"))
        steps.append({"id": step["id"], "title": step["title"], "story": step["story"],
                      "run": {k: result[k] for k in (
                          "anomaly", "attacker", "victim_prefix", "victim_origin", "target_address",
                          "announced_prefix", "defenses", "frames", "harmed_asns", "population",
                          "incidents", "notes", "converged")}})
    return {"topology": DEFAULT.to_dict(), "steps": steps,
            "matrix": matrix(DEFAULT, 64520, "192.0.2.0/24")}


def render(out: Path) -> Path:
    data = build()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(TEMPLATE.replace("__DATA__", json.dumps(data, separators=(",", ":"))),
                   encoding="utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.demo_build", description=__doc__)
    parser.add_argument("--out", default="../demo/routesentry-demo.html")
    args = parser.parse_args(argv)
    path = render(Path(args.out))
    print(f"{path} ({path.stat().st_size / 1024:.0f} KB, {len(STEPS)} scenarios)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
