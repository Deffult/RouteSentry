import { useEffect, useState } from "react";
import type { BenchmarkData } from "../types";
import { getBenchmark } from "../api/client";

/** Before and after, on the same windows, from the same result files the report uses. */
export default function Benchmark() {
  const [data, setData] = useState<BenchmarkData>();
  const [error, setError] = useState("");
  useEffect(() => { getBenchmark().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Loading the benchmark…</p>;
  return (
    <div>
      <section className="card">
        <h2>Before and after</h2>
        <p className="muted">
          Ranking rule in this build: <b>{data.ranking_rule}</b>. Numbers are read from the bundled
          back-test results ({data.generated_at}), not typed into the page.
        </p>
        <table>
          <thead><tr><th>Incident</th><th>Detected</th><th>Attacker named</th><th>First alarm</th><th>Rank by blast radius</th><th>Rank by risk score</th><th>Incidents in window</th></tr></thead>
          <tbody>{data.rows.map((r) => (
            <tr key={r.id}>
              <td>{r.title}</td>
              <td>{r.detected ? "yes" : "no"}</td>
              <td>{r.attributed ? "yes" : "no"}</td>
              <td>{r.first_alarm || "—"}</td>
              <td><b>{r.rank_by_blast}</b> of {r.incident_count}</td>
              <td>{r.rank_by_risk} of {r.incident_count}</td>
              <td>{r.incident_count}</td>
            </tr>))}</tbody>
        </table>
      </section>
      <section className="card">
        <h2>Alarm volume, and what it means</h2>
        <table>
          <thead><tr><th>Incident</th><th>Announcements judged</th><th>Incidents raised</th><th>Same-hour control</th><th>Control alarms on documented prefixes</th></tr></thead>
          <tbody>{data.rows.map((r) => (
            <tr key={r.id}>
              <td>{r.id}</td><td>{r.announcements.toLocaleString()}</td><td>{r.incident_count}</td>
              <td>{r.control_incident_count}</td><td>{r.control_alarms_on_watchlist}</td>
            </tr>))}</tbody>
        </table>
        <p className="muted">
          A control window is the same hour on a quiet day. Most alarms in either window are real
          routing churn, not mistakes: the Internet changes constantly. Per documented prefix the
          signal is clean; as a firehose it is not, and that is the next thing to fix.
        </p>
      </section>
    </div>
  );
}
