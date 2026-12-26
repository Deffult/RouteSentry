import { useEffect, useState } from "react";
import type { Gallery as GalleryData } from "../types";
import { getAttacks } from "../api/client";

/** One screen per attack class: the live run, the evidence it produces, what stops it. */
export default function Gallery() {
  const [data, setData] = useState<GalleryData>();
  const [error, setError] = useState("");
  useEffect(() => { getAttacks().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Running every attack class…</p>;
  return (
    <div>
      <section className="card">
        <h2>The five attacks, side by side</h2>
        <p className="muted">
          Each card is a live run of that attack by AS{data.attacker} against {data.victim_prefix} on
          the default lab, the evidence the detector produced, and which defense takes the harm to
          zero when deployed everywhere else.
        </p>
      </section>
      {data.attacks.map((a) => (
        <section className="card" key={a.anomaly}>
          <h2>{a.title}</h2>
          <p className="muted">{a.why}</p>
          <p className={`headline ${a.harmed ? "bad" : "good"}`}>
            {a.harmed} of {a.population}
            <span>ASes lose their traffic to {a.target_address}{a.announced_prefix ? ` (announced ${a.announced_prefix})` : ""}</span>
          </p>
          {a.incidents.map((i) => (
            <div className="inc" key={`${i.kind}-${i.suspect_asn}`}>
              <h3>{i.kind}: AS{i.suspect_asn} (suspected) · risk {i.risk_score} ({i.severity})</h3>
              <p className="muted">{i.summary}</p>
              <ul>{i.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
              <p className="muted"><b>Recommended:</b> {i.action}</p>
            </div>
          ))}
          <table>
            <thead><tr><th>Defense deployed everywhere else</th><th>None</th><th>ROV</th><th>ASPA</th><th>OTC</th><th>All three</th></tr></thead>
            <tbody><tr>
              <th scope="row">Harmed ASes</th>
              {(["none", "rov", "aspa", "otc", "combined"] as const).map((k) => (
                <td key={k} className={a.defenses[k] === 0 ? "ok" : undefined}>{a.defenses[k]}</td>))}
            </tr></tbody>
          </table>
          <p className="muted">
            {a.stopped_by.length ? `Stopped by: ${a.stopped_by.join(", ")}.` : "No single defense stops it on this lab."}
          </p>
        </section>
      ))}
    </div>
  );
}
