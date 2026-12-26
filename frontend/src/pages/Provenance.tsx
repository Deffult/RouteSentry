import { useEffect, useState } from "react";
import type { Provenance } from "../types";
import { getProvenance } from "../api/client";

/** Every load-bearing number on the site, its value and where it came from. */
export default function Provenance() {
  const [data, setData] = useState<Provenance>();
  const [error, setError] = useState("");
  useEffect(() => { getProvenance().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Collecting sources…</p>;
  return (
    <div>
      <section className="card">
        <h2>Where every number comes from</h2>
        <p className="muted">Bundle generated {data.generated_at} by <code>{data.method}</code>.</p>
        <ul>{data.sources.map((s) => <li key={s}>{s}</li>)}</ul>
      </section>
      {data.claims.map((c) => (
        <section className="card" key={c.claim}>
          <h3>{c.claim}</h3>
          <table>
            <tbody>{Object.entries(c.value).map(([k, v]) => (
              <tr key={k}><th scope="row">{k.replace(/_/g, " ")}</th><td>{String(v)}</td></tr>))}
            </tbody>
          </table>
          <p className="muted">Source: {c.source}</p>
          <p className="muted">Published analysis: <a href={c.external} target="_blank" rel="noreferrer">{c.external}</a></p>
          <p className="muted">Reproduce: <code>{c.rerun}</code></p>
        </section>
      ))}
      <section className="card">
        <h2>Produced by the code, per request</h2>
        <ul>{data.code_claims.map((c) => (
          <li key={c.claim}><b>{c.claim}</b> — {c.source} (<code>{c.rerun}</code>)</li>))}</ul>
      </section>
      {data.run_times.runs.length > 0 && (
        <section className="card">
          <h2>Measured run times</h2>
          <p className="muted">{data.run_times.note} Machine: {data.run_times.machine?.platform}, {data.run_times.machine?.cpu}.</p>
          <table>
            <thead><tr><th>Run</th><th>What it does</th><th>Seconds</th><th>Measured</th></tr></thead>
            <tbody>{data.run_times.runs.map((r) => (
              <tr key={r.id}><th scope="row">{r.id}</th><td>{r.note}<br /><code>{r.command}</code></td>
                <td className="big">{r.seconds}</td><td className="muted">{r.measured_at}</td></tr>))}
            </tbody>
          </table>
        </section>
      )}
      <section className="card">
        <h2>What this site does not claim</h2>
        <ul>{data.not_claims.map((n) => <li key={n}>{n}</li>)}</ul>
      </section>
    </div>
  );
}
