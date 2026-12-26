import { useEffect, useMemo, useRef, useState } from "react";
import type { ReplayIndex, ReplayTrace } from "../types";
import { getReplay, getReplays } from "../api/client";

const when = (ts: number) => new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 16) + "Z";

/** A documented incident, replayed from the real archive, step by step. */
export default function Replay() {
  const [index, setIndex] = useState<ReplayIndex>();
  const [trace, setTrace] = useState<ReplayTrace>();
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [error, setError] = useState("");
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => { getReplays().then(setIndex).catch((e) => setError((e as Error).message)); }, []);
  useEffect(() => {
    if (!index?.index.length) return;
    getReplay(index.index[0].id).then((t) => {
      setTrace(t);
      // Open where the incident starts, not on the empty hours before it.
      const first = t.steps.findIndex((s) => s.prefixes_seen > 0);
      setStep(first > 0 ? first : 0);
    })
      .catch((e) => setError((e as Error).message));
  }, [index]);

  useEffect(() => {
    if (!playing || !trace) return;
    timer.current = window.setInterval(() => {
      setStep((s) => {
        if (s + 1 >= trace.steps.length) { setPlaying(false); return s; }
        return s + 1;
      });
    }, 700);
    return () => window.clearInterval(timer.current);
  }, [playing, trace]);

  const peak = useMemo(
    () => Math.max(1, ...(trace?.steps.map((s) => s.prefixes_seen) ?? [1])), [trace]);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!index || !trace) return <p>Loading the replay…</p>;

  const current = trace.steps[Math.min(step, trace.steps.length - 1)];
  const width = 640, height = 110, pad = 12;
  const point = (i: number, v: number) =>
    `${pad + (i * (width - 2 * pad)) / Math.max(1, trace.steps.length - 1)},` +
    `${height - pad - (v * (height - 2 * pad)) / peak}`;

  return (
    <div>
      <section className="card">
        <h2>Replay a real incident</h2>
        <p className="muted">
          Every step below is read from archived announcements: how many of the documented prefixes
          each origin was announcing, and how many collectors saw it. Nothing here is simulated.
        </p>
        <div className="row">
          <select aria-label="Incident" value={trace.id}
                  onChange={(e) => {
                    const next = index.index.find((i) => i.id === e.target.value);
                    if (!next) return;
                    setPlaying(false);
                    getReplay(next.id).then((t) => {
                      setTrace(t);
                      const first = t.steps.findIndex((s) => s.prefixes_seen > 0);
                      setStep(first > 0 ? first : 0);
                    }).catch((err) => setError((err as Error).message));
                  }}>
            {index.index.map((i) => <option key={i.id} value={i.id}>{i.title}</option>)}
          </select>
          <button className="primary" onClick={() => setPlaying(!playing)}>{playing ? "Pause" : "Play"}</button>
          <span className="muted">{when(current.ts)} · step {step + 1} of {trace.steps.length}</span>
        </div>
        <input type="range" aria-label="Replay position" min={0} max={trace.steps.length - 1}
               value={step} onChange={(e) => { setPlaying(false); setStep(Number(e.target.value)); }} />
        <svg viewBox={`0 0 ${width} ${height}`} style={{ width: "100%", height: "auto" }} role="img"
             aria-label="Documented prefixes announced over time">
          <polyline fill="none" stroke="#7cc4ff" strokeWidth={2}
                    points={trace.steps.map((s, i) => point(i, s.prefixes_seen)).join(" ")} />
          <circle cx={point(step, current.prefixes_seen).split(",")[0]}
                  cy={point(step, current.prefixes_seen).split(",")[1]} r={4} fill="#7cc4ff" />
        </svg>
      </section>

      <section className="card">
        <h2>{when(current.ts)} · {current.prefixes_seen.toLocaleString()} documented prefixes seen</h2>
        <p className="muted">
          {trace.prefixes.toLocaleString()} prefixes in the documented set, {trace.window[0]} → {trace.window[1]},
          buckets of {trace.bucket_seconds / 60} minutes.
        </p>
        <table>
          <thead><tr><th>Origin</th><th>Prefixes</th><th>Collectors</th><th>Sample path</th></tr></thead>
          <tbody>{current.origins.slice(0, 12).map((o) => (
            <tr key={o.origin} className={o.origin === trace.attacker ? "bad" : undefined}>
              <td>AS{o.origin}{o.origin === trace.attacker ? " (documented attacker)" : ""}</td>
              <td>{o.prefixes.toLocaleString()}</td>
              <td>{o.observers}</td>
              <td>{o.path.map((a) => `AS${a}`).join(" → ") || "—"}</td>
            </tr>))}</tbody>
        </table>
        {current.origins.length > 12 && <p className="muted">and {current.origins.length - 12} more origins in this bucket.</p>}
        <p className="muted">Source: <a href={trace.source} target="_blank" rel="noreferrer noopener">{trace.source}</a></p>
      </section>
    </div>
  );
}
