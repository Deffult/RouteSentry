// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import type { Incident, Run } from "../types";
import { asList, asPath } from "../lib/labels";

function Card({ incident: i }: { incident: Incident }) {
  const x = i.explanation;
  return (
    <article className={`incident ${i.severity}`}>
      <header>
        <div><h3>{x.title}</h3><small>Suspected: AS{i.suspect_asn} · {i.prefixes.join(", ")}</small></div>
        <div className="score" title={x.why_this_score}><b>{i.risk_score}</b><small>{i.severity}</small></div>
      </header>
      <p>{x.summary}</p>
      <h4>Evidence · {i.confidence} confidence</h4>
      <ul>{x.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
      <p className="muted">Score: {x.why_this_score}</p>
      <p><b>Recommended action:</b> {x.recommended_action}</p>
      <small className="muted">Observed by {asList(i.observers)}</small>
    </article>
  );
}

export default function IncidentList({ run }: { run: Run }) {
  const reasons: Record<string, string> = { rov: "ROV: RPKI Invalid", aspa: "ASPA: invalid path", "otc-ingress": "OTC: leak detected on import", "otc-egress": "OTC: export blocked" };
  return (
    <section className="card">
      <h2>Incidents ({run.incidents.length})</h2>
      {!run.incidents.length && <p className="muted">{run.rejected.length
        ? "No anomalous route was accepted by an observed AS. See the filtered announcements below."
        : "No incidents detected."}</p>}
      {run.incidents.map((i) => <Card key={`${i.kind}-${i.suspect_asn}`} incident={i} />)}
      {run.rejected.length > 0 && (
        <details open={!run.incidents.length}>
          <summary>Filtered by defenses ({run.rejected.length})</summary>
          <ul>{run.rejected.map((r, k) => (
            <li key={k}><b>AS{r.asn}</b> dropped {r.prefix} from AS{r.from}. {reasons[r.reason] ?? r.reason}.<br /><small className="muted">{asPath(r.path)}</small></li>))}</ul>
        </details>
      )}
    </section>
  );
}
