import { useEffect, useState } from "react";
import type { Explainer } from "../types";
import { getExplainer } from "../api/client";

/** How the detector works: the pipeline, each signal with a live example, the score. */
export default function Detection() {
  const [data, setData] = useState<Explainer>();
  const [error, setError] = useState("");
  useEffect(() => { getExplainer().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Running the detector to collect examples…</p>;
  return (
    <div>
      <section className="card">
        <h2>How a hijack becomes an alarm</h2>
        <ol className="pipeline">{data.pipeline.map((p) => <li key={p}>{p}</li>)}</ol>
      </section>
      <section className="card">
        <h2>The six signals</h2>
        <p className="muted">Each signal answers one question from one source. Below each is a real
          example the detector produced on the lab, with the sentence an operator would read.</p>
        {data.signals.map((s) => (
          <div className="signal" key={s.name}>
            <h3><code>{s.name}</code> <span className="tag">{s.source}</span></h3>
            <p><b>{s.question}</b> {s.means}</p>
            {s.example && (
              <blockquote>
                <p>{s.example.evidence}</p>
                <p className="muted">
                  Live example: {s.example.attack.replace(/_/g, " ")} → {s.example.kind.replace(/_/g, " ")},
                  AS{s.example.suspect_asn}, {s.example.prefix}, risk {s.example.risk_score} ({s.example.severity}),
                  path {s.example.path.join(" → ")}.
                </p>
              </blockquote>
            )}
          </div>
        ))}
      </section>
      <section className="card">
        <h2>The score</h2>
        <table>
          <thead><tr><th>Attack class</th><th>Base points</th><th>Signals that lead here</th></tr></thead>
          <tbody>{data.classes.map((c) => (
            <tr key={c.kind}><th scope="row">{c.title}</th><td>{c.base}</td>
              <td>{c.signals.map((s) => <code key={s} className="sig">{s}</code>)}</td></tr>))}
          </tbody>
        </table>
        <ul className="muted">
          <li>{data.scoring.corroboration}</li>
          <li>{data.scoring.spread}</li>
          <li>Total is capped at {data.scoring.cap}. Severity floors: {data.scoring.severity.map((s) => `${s.label} ≥ ${s.floor}`).join(", ")}.</li>
        </ul>
        <p className="note">{data.blind_spot}</p>
      </section>
    </div>
  );
}
