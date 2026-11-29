// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import type { Defense, RunRequest, Topology } from "../types";
import { ATTACKS, DEFENSES, DEFENSE_KEYS, noDefenses } from "../lib/labels";

interface Props { topo: Topology; value: RunRequest; onChange: (v: RunRequest) => void; onRun: () => void; busy: boolean; stale: boolean; }

export default function ScenarioControls({ topo, value, onChange, onRun, busy, stale }: Props) {
  const owner = topo.origins[value.victim_prefix];
  const set = (change: Partial<RunRequest>) => {
    const next = { ...value, ...change };
    // An attacker may not be the legitimate owner of the targeted prefix.
    if (next.attacker === topo.origins[next.victim_prefix])
      next.attacker = [...topo.asns].reverse().find((a) => a !== topo.origins[next.victim_prefix])!;
    onChange(next);
  };
  const toggle = (kind: Defense, asns: number[], on: boolean) => {
    const rest = value.defenses[kind].filter((a) => !asns.includes(a));
    set({ defenses: { ...value.defenses, [kind]: on ? [...rest, ...asns].sort((a, b) => a - b) : rest } });
  };
  const deployed = DEFENSE_KEYS.reduce((n, k) => n + value.defenses[k].length, 0);
  return (
    <section className="card">
      <h2>Scenario</h2>
      <label>Attack
        <select value={value.anomaly} onChange={(e) => set({ anomaly: e.target.value })}>
          {Object.entries(ATTACKS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </label>
      <label>Victim prefix
        <select value={value.victim_prefix} onChange={(e) => set({ victim_prefix: e.target.value })}>
          {Object.entries(topo.origins).map(([p, a]) => <option key={p} value={p}>{p} (AS{a})</option>)}
        </select>
      </label>
      <label>Attacking or leaking AS
        <select value={value.attacker} disabled={value.anomaly === "none"} onChange={(e) => set({ attacker: Number(e.target.value) })}>
          {topo.asns.filter((a) => a !== owner).map((a) => <option key={a} value={a}>AS{a}</option>)}
        </select>
      </label>
      <details className="defenses">
        <summary>Defenses ({deployed ? `${deployed} deployed` : "none"})</summary>
        <table>
          <thead><tr><th>AS</th>{DEFENSE_KEYS.map((k) => (
            <th key={k} title={DEFENSES[k].hint}>{DEFENSES[k].name}<br />
              <input type="checkbox" aria-label={`${DEFENSES[k].name} on every AS`} checked={value.defenses[k].length === topo.asns.length}
                onChange={(e) => toggle(k, topo.asns, e.target.checked)} /></th>))}</tr></thead>
          <tbody>{topo.asns.map((a) => (
            <tr key={a}><td>AS{a}</td>{DEFENSE_KEYS.map((k) => (
              <td key={k}><input type="checkbox" aria-label={`${DEFENSES[k].name} on AS${a}`} checked={value.defenses[k].includes(a)}
                onChange={(e) => toggle(k, [a], e.target.checked)} /></td>))}</tr>))}</tbody>
        </table>
        <ul className="hints">{DEFENSE_KEYS.map((k) => <li key={k}><b>{DEFENSES[k].name}</b> {DEFENSES[k].hint}.</li>)}</ul>
        <button disabled={!deployed} onClick={() => set({ defenses: noDefenses() })}>Clear defenses</button>
      </details>
      <button className="primary wide" disabled={busy} onClick={onRun}>{busy ? "Running…" : "Run simulation"}</button>
      {stale && <p className="warn" role="status">Settings changed. Run again to update the results.</p>}
    </section>
  );
}
