import { useEffect, useState } from "react";
import type { Run, RunRequest, Status, Topology } from "../types";
import NetworkGraph from "../components/NetworkGraph";
import ScenarioControls from "../components/ScenarioControls";
import IncidentList from "../components/IncidentList";
import { ATTACKS, STATUS, asPath, noDefenses } from "../lib/labels";
import { playbookUrl, reportJsonUrl, reportUrl } from "../api/client";

interface Props { topo: Topology; req: RunRequest; setReq: (r: RunRequest) => void; run?: Run; busy: boolean; stale: boolean; onRun: () => void; onPlan: () => void; }

/** Replay position for one run: animates from injection to the final state. */
function useReplay(run?: Run) {
  const last = run ? run.frames.length - 1 : 0;
  const still = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const [state, setState] = useState({ id: run?.id, frame: last, playing: false });
  // Reset during render so a new run never shows the previous run's position.
  if (state.id !== run?.id) setState({ id: run?.id, frame: still() ? last : 0, playing: !still() && last > 0 });
  const frame = Math.min(state.frame, last);
  useEffect(() => {
    if (!state.playing) return;
    const timer = setTimeout(() => setState((s) => ({ ...s, frame: Math.min(s.frame + 1, last), playing: s.frame + 1 < last })), 1100);
    return () => clearTimeout(timer);
  }, [state, last]);
  return {
    frame, last, playing: state.playing,
    seek: (f: number) => setState((s) => ({ ...s, frame: f, playing: false })),
    toggle: () => setState((s) => (s.playing ? { ...s, playing: false } : { ...s, frame: s.frame >= last ? 0 : s.frame, playing: true })),
  };
}

export default function AttackLab({ topo, req, setReq, run, busy, stale, onRun, onPlan }: Props) {
  const replay = useReplay(run);
  const [picked, setPicked] = useState<number>();
  const frame = run?.frames[replay.frame];
  const attacker = run && run.anomaly !== "none" ? run.attacker : undefined;
  const traffic = frame?.traffic;
  const selected = picked !== undefined && traffic?.[String(picked)] ? picked : run?.harmed_asns[0];
  const counts = Object.values(traffic ?? {}).reduce<Partial<Record<Status, number>>>((c, t) => ({ ...c, [t.status]: (c[t.status] ?? 0) + 1 }), {});
  const events = run && frame ? run.events.filter((e) => e.tick <= frame.tick) : [];

  return (
    <div className="lab">
      <div>
        <ScenarioControls topo={topo} value={req} onChange={setReq} onRun={onRun} busy={busy} stale={stale} />
        {run && (
          <section className="card result" aria-live="polite">
            <h2>Outcome</h2>
            <p className={run.harmed_asns.length ? "headline bad" : "headline good"}>
              {run.harmed_asns.length} of {run.population}
              <span>ASes have their traffic to {run.target_address} harmed</span>
            </p>
            {run.notes.map((n) => <p key={n} className="muted">{n}</p>)}
            {!run.converged && <p className="warn">Routing did not converge within the tick limit; treat this result with caution.</p>}
            {run.anomaly !== "none" && <button className="wide" onClick={onPlan}>Find where to filter →</button>}
            <a className="button wide" href={reportUrl(run.id)} download>Incident report (Markdown)</a>
            <a className="button wide" href={reportJsonUrl(run.id)} download>Run record (JSON)</a>
            <a className="button wide" href={playbookUrl(run.id)} download>Operator playbook (filters)</a>
          </section>
        )}
      </div>

      <div>
        <section className="card">
          <div className="title-row">
            <h2>{run ? `${ATTACKS[run.anomaly]} · traffic to ${run.target_address}` : "Network"}</h2>
            <div className="counts">{(Object.keys(STATUS) as Status[]).filter((s) => counts[s]).map((s) => (
              <span key={s} className="pill" style={{ borderColor: STATUS[s].color }}><i style={{ background: STATUS[s].color }} />{STATUS[s].label}: {counts[s]}</span>))}</div>
          </div>
          <NetworkGraph topo={topo} traffic={traffic} attacker={attacker} victim={run?.victim_origin}
            defenses={run?.defenses ?? noDefenses()} selected={selected} onSelect={setPicked} />
          <p className="muted legend">Arrows point from provider to customer; dashed lines are peering. Green border: prefix owner. Red octagon: attacker. Click an AS to trace its traffic.</p>
          {run && replay.last > 0 && (
            <div className="timeline">
              <button onClick={replay.toggle} aria-label={replay.playing ? "Pause replay" : "Play replay"}>{replay.playing ? "❚❚ Pause" : "▶ Replay"}</button>
              <input type="range" aria-label="Propagation round" min={0} max={replay.last} value={replay.frame} onChange={(e) => replay.seek(Number(e.target.value))} />
              <span>{frame?.tick === 0 ? "Injection" : `Round ${frame?.tick}`} · {replay.frame + 1}/{replay.last + 1}</span>
            </div>
          )}
          {traffic && selected !== undefined && traffic[String(selected)] && (
            <p className="trace-line">Path from AS{selected}: <b>{asPath(traffic[String(selected)].hops)}</b> ({STATUS[traffic[String(selected)].status].label.toLowerCase()})</p>
          )}
          {traffic && (
            <details>
              <summary>Traffic table</summary>
              <table><thead><tr><th>Source</th><th>Outcome</th><th>Forwarding path</th></tr></thead>
                <tbody>{Object.entries(traffic).map(([a, t]) => <tr key={a}><td><button className="link" onClick={() => setPicked(Number(a))}>AS{a}</button></td><td>{STATUS[t.status].label}</td><td>{asPath(t.hops)}</td></tr>)}</tbody></table>
            </details>
          )}
          {events.length > 0 && (
            <details>
              <summary>Route changes so far ({events.length})</summary>
              <table><thead><tr><th>Round</th><th>AS</th><th>Prefix</th><th>New best path</th></tr></thead>
                <tbody>{events.map((e, i) => <tr key={i}><td>{e.tick}</td><td>AS{e.asn}</td><td>{e.prefix}</td><td>{e.path ? asPath(e.path) : "withdrawn"}</td></tr>)}</tbody></table>
            </details>
          )}
        </section>
        {run ? <IncidentList run={run} /> : <p className="muted">{busy ? "Running the first scenario…" : "Run a simulation to see incidents."}</p>}
      </div>
    </div>
  );
}
