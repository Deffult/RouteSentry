import { useEffect, useState } from "react";
import type { TimelineData } from "../types";
import { getTimeline } from "../api/client";
import { ATTACKS, STATUS } from "../lib/labels";

/** How one incident spread, round by round, from the run's own frames. */
export default function Timeline({ runId, onRun }: { runId?: number; onRun: () => void }) {
  const [data, setData] = useState<TimelineData>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!runId) return;
    setData(undefined);
    getTimeline(runId).then(setData).catch((e) => setError((e as Error).message));
  }, [runId]);

  if (!runId) return <section className="card"><h2>Incident timeline</h2><p>Run a simulation in the Attack Lab first: the timeline is drawn from that run's rounds.</p></section>;
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Loading the timeline…</p>;

  const width = 640, height = 160, pad = 24;
  const peak = Math.max(1, ...data.steps.map((s) => s.harmed));
  const point = (i: number, value: number) => {
    const x = pad + (i * (width - 2 * pad)) / Math.max(1, data.steps.length - 1);
    const y = height - pad - (value * (height - 2 * pad)) / peak;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  };
  return (
    <div>
      {data.anomaly === "none" && (
        <section className="card">
          <h2>Incident timeline</h2>
          <p className="muted">
            The current run is the healthy baseline, so there is nothing to spread. Run a hijack to
            see the timeline: each round, which ASes changed their route, and how many are harmed.
          </p>
          <button className="primary" onClick={onRun}>Show the origin-hijack timeline</button>
        </section>)}
      <section className="card">
        <h2>{ATTACKS[data.anomaly]} by AS{data.attacker} · timeline</h2>
        <p className="muted">Harmed ASes after each propagation round, from the run's own frames. {data.converged ? "Converged." : "Did not converge."}</p>
        <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "auto" }} role="img" aria-label="Harmed ASes per round">
          <polyline fill="none" stroke="#d64545" strokeWidth={2.5}
                    points={data.steps.map((s, i) => point(i, s.harmed)).join(" ")} />
          {data.steps.map((s, i) => {
            const [x, y] = point(i, s.harmed).split(",");
            return <circle key={i} cx={x} cy={y} r={3} fill="#d64545" />;
          })}
        </svg>
        <table>
          <thead><tr><th>Round</th><th>Changed</th><th>Harmed</th><th>Outcomes</th></tr></thead>
          <tbody>{data.steps.map((s) => (
            <tr key={s.tick}>
              <td>{s.tick === 0 ? "injection" : s.tick}</td>
              <td>{s.changed_asns.map((a) => `AS${a}`).join(", ") || "—"}</td>
              <td>{s.harmed}</td>
              <td>{Object.entries(s.counts).map(([k, v]) => `${STATUS[k as keyof typeof STATUS]?.label ?? k}: ${v}`).join(" · ")}</td>
            </tr>))}</tbody>
        </table>
        {data.incidents.length > 0 && (
          <p className="muted">Incidents: {data.incidents.map((i) => `${i.kind} AS${i.suspect_asn} (risk ${i.risk_score}, from round ${i.first_tick})`).join("; ")}</p>)}
      </section>
    </div>
  );
}
