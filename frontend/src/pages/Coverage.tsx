import { useEffect, useState } from "react";
import type { Coverage } from "../types";
import { getCoverage } from "../api/client";

/** Attack by defense: what each single defense takes to zero, and what it cannot see. */
export default function Coverage() {
  const [data, setData] = useState<Coverage>();
  const [error, setError] = useState("");
  useEffect(() => { getCoverage().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Computing the coverage matrix…</p>;
  return (
    <div>
      <section className="card">
        <h2>What each defense covers</h2>
        <p className="muted">{data.note} Population: {data.population} ASes; attacker AS{data.attacker};
          victim {data.victim_prefix}.</p>
        <table>
          <thead><tr><th>Attack</th><th>No defense</th><th>ROV</th><th>ASPA</th><th>OTC</th><th>All three</th><th>Stopped by</th></tr></thead>
          <tbody>{data.rows.map((r) => (
            <tr key={r.anomaly}>
              <th scope="row">{r.title}</th>
              <td className="bad">{r.harmed.none}</td>
              {(["rov", "aspa", "otc", "combined"] as const).map((k) => (
                <td key={k} className={r.harmed[k] === 0 ? "ok" : undefined}>{r.harmed[k]}</td>))}
              <td>{r.stopped_by.length ? r.stopped_by.join(", ") : "nothing alone"}</td>
            </tr>))}
          </tbody>
        </table>
      </section>
      {data.defenses.map((d) => (
        <section className="card" key={d.key}>
          <h2>{d.label} <span className="tag">{d.standard}</span></h2>
          <p><b>Needs:</b> {d.needs}</p>
          <p><b>Checks:</b> {d.checks}</p>
          <p><b>Stops:</b> {d.stops}</p>
          <p><b>Blind to:</b> {d.blind_to}</p>
          <p className="muted">{d.caveat}</p>
          <p className="muted">On this lab it takes <b>{d.stops_classes.join(", ")}</b> to zero harm
            {d.misses_classes.length ? ` and does not stop ${d.misses_classes.join(", ")}` : ""}.</p>
        </section>
      ))}
    </div>
  );
}
