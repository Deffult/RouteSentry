"""Export the read-only pages as one HTML file that opens from disk.

A judge, a reviewer or a colleague with no Python should still be able to open the
evidence. This runs the same functions the live app serves, embeds the results in
a single HTML file and writes it next to a plain data.json. No server, no build
step, no network: double-click it.

    python scripts/export_static.py --out ../site
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import __version__, library  # noqa: E402
from app.gallery import attacks  # noqa: E402
from app.pages import benchmark, replays  # noqa: E402
from app.realdata import bundle  # noqa: E402
from app.scenarios import SCENARIOS  # noqa: E402

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RouteSentry — static evidence pack</title>
<style>
:root { color-scheme: dark; --bg:#0e1116; --panel:#151b23; --line:#243040; --text:#e6edf3;
        --muted:#94a3b8; --accent:#4fb3ff; --bad:#ff6b6b; --ok:#3ddc97; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text);
       font: 15px/1.5 ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
header { padding:1.2rem 1.5rem; border-bottom:1px solid var(--line); }
h1 { margin:0 0 .2rem; font-size:1.35rem; }
h2 { margin:0 0 .6rem; font-size:1.1rem; }
h3 { margin:.9rem 0 .3rem; font-size:.98rem; }
main { padding:1rem 1.5rem 3rem; max-width:1100px; }
section { background:var(--panel); border:1px solid var(--line); border-radius:10px;
          padding:1rem 1.1rem; margin:0 0 1rem; }
.muted { color:var(--muted); }
.tag { font-size:.72rem; text-transform:uppercase; letter-spacing:.04em; color:var(--accent);
       border:1px solid var(--line); border-radius:999px; padding:.05rem .45rem; margin-left:.4rem; }
table { width:100%; border-collapse:collapse; margin:.4rem 0; font-size:.9rem; }
th, td { text-align:left; padding:.35rem .5rem; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; }
td.ok { color:var(--ok); } td.bad { color:var(--bad); }
code { color:var(--accent); font-size:.85em; }
ul, ol { margin:.3rem 0 .6rem 1.1rem; padding:0; }
li { margin:.15rem 0; }
blockquote { margin:.4rem 0; padding:.5rem .8rem; border-left:3px solid var(--accent);
             background:#101720; border-radius:0 6px 6px 0; }
.nav { margin-top:.6rem; display:flex; flex-wrap:wrap; gap:.4rem; }
.nav a { color:var(--text); text-decoration:none; border:1px solid var(--line);
         border-radius:999px; padding:.15rem .6rem; font-size:.85rem; }
.nav a:hover { border-color:var(--accent); }
.headline { font-size:1.6rem; font-weight:700; margin:.2rem 0; }
.headline span { display:block; font-size:.85rem; font-weight:400; color:var(--muted); }
</style>
</head>
<body>
<header>
  <h1>RouteSentry — static evidence pack</h1>
  <p class="muted">Version __VERSION__ · generated __GENERATED__ · every number below was produced by the
  engine or by the bundled back-test results, then written into this file. No server needed.</p>
  <nav class="nav">
    <a href="#attacks">Attack gallery</a><a href="#coverage">Defense coverage</a>
    <a href="#compare">Compare defenses</a><a href="#detection">How detection works</a>
    <a href="#realdata">Real incidents</a><a href="#benchmark">Benchmark</a>
    <a href="#replay">Replay traces</a><a href="#scenarios">Scenarios</a>
    <a href="#provenance">Provenance</a>
  </nav>
</header>
<main id="app"></main>
<script id="payload" type="application/json">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('payload').textContent);
const el = (tag, cls, text) => { const n = document.createElement(tag);
  if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const add = (parent, ...kids) => { kids.forEach(k => k && parent.appendChild(k)); return parent; };
const section = (id, title, note) => { const s = el('section'); s.id = id;
  add(s, el('h2', '', title)); if (note) add(s, el('p', 'muted', note)); return s; };
const table = (head, rows) => { const t = el('table');
  const hr = el('tr'); head.forEach(h => hr.appendChild(el('th', '', h)));
  const th = el('thead'); th.appendChild(hr); t.appendChild(th);
  const tb = el('tbody'); rows.forEach(r => { const tr = el('tr');
    r.forEach(([text, cls, isHead]) => tr.appendChild(el(isHead ? 'th' : 'td', cls || '', text)));
    tb.appendChild(tr); }); t.appendChild(tb); return t; };
const list = (items, ordered) => { const l = el(ordered ? 'ol' : 'ul');
  items.forEach(i => l.appendChild(el('li', '', i))); return l; };

const app = document.getElementById('app');

// Attack gallery
const gal = section('attacks', 'The five attacks, side by side',
  'Each card is a live run of that attack by AS' + D.attacks.attacker + ' against ' +
  D.attacks.victim_prefix + ' on the default lab, the evidence the detector produced, and which ' +
  'defense takes the harm to zero when deployed everywhere else.');
D.attacks.attacks.forEach(a => {
  const card = el('div');
  add(card, el('h3', '', a.title), el('p', 'muted', a.why));
  const head = el('p', 'headline', a.harmed + ' of ' + a.population);
  add(head, el('span', '', 'ASes lose their traffic to ' + a.target_address +
    (a.announced_prefix ? ' (announced ' + a.announced_prefix + ')' : '')));
  add(card, head);
  a.incidents.forEach(i => {
    add(card, el('h3', '', i.kind + ': AS' + i.suspect_asn + ' (suspected) · risk ' + i.risk_score +
      ' (' + i.severity + ')'), el('p', 'muted', i.summary), list(i.evidence),
      el('p', 'muted', 'Recommended: ' + i.action));
  });
  add(card, table(['Defense deployed everywhere else', 'None', 'ROV', 'ASPA', 'OTC', 'All three'],
    [[['Harmed ASes', '', true],
      [String(a.defenses.none), 'bad'], [String(a.defenses.rov), a.defenses.rov === 0 ? 'ok' : ''],
      [String(a.defenses.aspa), a.defenses.aspa === 0 ? 'ok' : ''],
      [String(a.defenses.otc), a.defenses.otc === 0 ? 'ok' : ''],
      [String(a.defenses.combined), 'ok']]]));
  add(card, el('p', 'muted', a.stopped_by.length ? 'Stopped by: ' + a.stopped_by.join(', ') + '.'
    : 'No single defense stops it on this lab.'));
  card.appendChild(el('hr'));
  section_append(card);
});
function section_append(node) { gal.appendChild(node); }
app.appendChild(gal);

// Coverage
const cov = section('coverage', 'What each defense covers', D.coverage.note);
cov.appendChild(table(['Attack', 'No defense', 'ROV', 'ASPA', 'OTC', 'All three', 'Stopped by'],
  D.coverage.rows.map(r => [[r.title, '', true], [String(r.harmed.none), 'bad'],
    [String(r.harmed.rov), r.harmed.rov === 0 ? 'ok' : ''],
    [String(r.harmed.aspa), r.harmed.aspa === 0 ? 'ok' : ''],
    [String(r.harmed.otc), r.harmed.otc === 0 ? 'ok' : ''],
    [String(r.harmed.combined), 'ok'],
    [r.stopped_by.length ? r.stopped_by.join(', ') : 'nothing alone']])));
D.coverage.defenses.forEach(d => add(cov, el('h3', '', d.label + ' (' + d.standard + ')'),
  el('p', '', 'Needs: ' + d.needs), el('p', '', 'Checks: ' + d.checks),
  el('p', '', 'Stops: ' + d.stops), el('p', '', 'Blind to: ' + d.blind_to),
  el('p', 'muted', d.caveat)));
app.appendChild(cov);

// Comparison
const cmp = section('compare', 'Three defenses, side by side', D.comparison.reading);
cmp.appendChild(table(['', ...D.comparison.defenses.map(d => d.label)],
  [['Standard', '', true], ['Needs', '', true], ['Checks', '', true], ['Stops', '', true],
   ['Blind to', '', true], ['Reality', '', true]].map((row, i) => {
    const key = ['standard', 'needs', 'checks', 'stops', 'blind_to', 'caveat'][i];
    return [row, ...D.comparison.defenses.map(d => [d[key], key === 'caveat' ? 'muted' : ''])];
  }).concat([[['Harmed ASes left', '', true],
    ...D.comparison.defenses.map(d => [String(d.harmed_total)])],
   [['Harm removed', '', true], ...D.comparison.defenses.map(d => [d.reduction + '%'])]])));
app.appendChild(cmp);

// Detection
const det = section('detection', 'How a hijack becomes an alarm', null);
det.appendChild(list(D.explainer.pipeline, true));
D.explainer.signals.forEach(s => {
  const box = el('div');
  add(box, el('h3', '', s.name + ' (' + s.source + ')'),
    el('p', '', s.question + ' ' + s.means));
  if (s.example) {
    const q = el('blockquote');
    add(q, el('p', '', s.example.evidence),
      el('p', 'muted', 'Live example: ' + s.example.attack.replace(/_/g, ' ') + ' → ' +
        s.example.kind.replace(/_/g, ' ') + ', AS' + s.example.suspect_asn + ', ' +
        s.example.prefix + ', risk ' + s.example.risk_score + ' (' + s.example.severity + ').'));
    box.appendChild(q);
  }
  det.appendChild(box);
});
det.appendChild(table(['Attack class', 'Base points', 'Signals that lead here'],
  D.explainer.classes.map(c => [[c.title, '', true], [String(c.base)], [c.signals.join(', ')]])));
det.appendChild(el('p', 'muted', D.explainer.blind_spot));
app.appendChild(det);

// Real data
const rd = section('realdata', 'Real incidents, replayed from public archives',
  'Each row is a window of RouteViews archives scored with the same detector, plus a control ' +
  'window from the same collector with no incident in it.');
rd.appendChild(table(['Incident', 'Detected', 'Class', 'First alarm', 'Incidents in window',
                      'Control incidents', 'Alarms on watchlist in control'],
  D.realdata.incidents.map(i => [[i.title, '', true], [String(i.detected), i.detected ? 'ok' : 'bad'],
    [i.class], [i.first_alarm], [String(i.incident_count)], [String(i.control_incident_count)],
    [String(i.control_alarms_on_watchlist)]])));
app.appendChild(rd);

// Benchmark
const bm = section('benchmark', 'Detector versus the baseline', D.benchmark.method);
bm.appendChild(table(['Incident', 'Detector rank', 'Announcements', 'Watchlist'],
  D.benchmark.rows.map(r => [[r.title, '', true], ['blast #' + r.rank_by_blast + ' / risk #' + r.rank_by_risk],
    [String(r.announcements)], [String(r.watchlist_size)]])));
app.appendChild(bm);

// Replay
const rp = section('replay', 'Replay traces', 'What the collectors saw, bucket by bucket, so an ' +
  'alarm can be stepped through after the fact.');
rp.appendChild(table(['Trace', 'Steps', 'Prefixes', 'Attacker'],
  D.replay.index.map(t => [[t.title, '', true], [String(t.steps)], [String(t.prefixes)],
    ['AS' + t.attacker]])));
app.appendChild(rp);

// Scenarios
const sc = section('scenarios', 'Scenario library', 'Each scenario is a permalink into the lab app: ' +
  'the same parameters, reproducible.');
sc.appendChild(table(['Scenario', 'Attack', 'Attacker', 'Victim prefix'],
  D.scenarios.map(s => [[s.title, '', true], [s.anomaly], ['AS' + s.attacker], [s.victim_prefix]])));
app.appendChild(sc);

// Provenance
const pv = section('provenance', 'Where every number comes from',
  'Bundle generated ' + D.provenance.generated_at + ' by ' + D.provenance.method + '.');
pv.appendChild(list(D.provenance.sources));
D.provenance.claims.forEach(c => {
  add(pv, el('h3', '', c.claim),
    table(['Field', 'Value'], Object.entries(c.value).map(([k, v]) => [[k.replace(/_/g, ' '), '', true], [String(v)]])),
    el('p', 'muted', 'Source: ' + c.source), el('p', 'muted', 'Reproduce: ' + c.rerun));
});
if (D.timings && D.timings.runs && D.timings.runs.length) {
  add(pv, el('h3', '', 'Measured run times'),
    el('p', 'muted', D.timings.note + ' ' + (D.timings.machine ? D.timings.machine.platform : '')),
    table(['Run', 'What it does', 'Seconds'],
      D.timings.runs.map(r => [[r.id, '', true], [r.note], [String(r.seconds)]])));
}
add(pv, el('h3', '', 'What this pack does not claim'), list(D.provenance.not_claims));
app.appendChild(pv);
</script>
</body>
</html>
"""


def build(out: Path) -> dict:
    data = {
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "attacks": attacks(),
        "coverage": library.coverage_page(),
        "comparison": library.defenses_page(),
        "explainer": library.explainer_page(),
        "realdata": bundle.load(),
        "benchmark": benchmark(),
        "replay": replays(),
        "scenarios": SCENARIOS,
        "provenance": library.provenance_page(),
        "timings": library._timings(),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "data.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    html = (PAGE.replace("__VERSION__", data["version"])
                .replace("__GENERATED__", data["generated_at"])
                .replace("__DATA__", json.dumps(data, separators=(",", ":"))
                         .replace("</", "<\\/")))
    (out / "index.html").write_text(html, encoding="utf-8")
    return {"index": str(out / "index.html"), "data": str(out / "data.json"),
            "bytes": (out / "index.html").stat().st_size}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parents[2] / "site"))
    args = ap.parse_args(argv)
    result = build(Path(args.out))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
