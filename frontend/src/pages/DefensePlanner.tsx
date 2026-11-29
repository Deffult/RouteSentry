// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import type { Defense, Defenses, Plan, RunRequest, Strategy } from "../types";
import { ATTACKS, DEFENSES, DEFENSE_KEYS, asList, noDefenses } from "../lib/labels";

const NAMES: Record<string, string> = { rov: "ROV only", aspa: "ASPA only", otc: "OTC only", combined: "All three together" };
const COLUMNS = ["none", "rov", "aspa", "otc", "combined"] as const;

function verdict(s: Strategy) {
  if (s.status === "no_harm") return "Nothing to stop: this attack harms no one here.";
  if (s.status === "ineffective") return "Does not help, even when deployed on every other AS.";
  return `${s.status === "stops" ? "Stops the attack" : "Reduces the damage"} when deployed on ${asList(s.asns)}.`;
}

interface Props {
  plan?: Plan; req: RunRequest; asns: number[]; busy: boolean; stale: boolean;
  onPlan: () => void; onApply: (r: RunRequest) => void;
}

export default function DefensePlanner({ plan, req, asns, busy, stale, onPlan, onApply }: Props) {
  if (req.anomaly === "none") return <section className="card"><h2>Defense planner</h2><p>Choose an attack in the Attack Lab first.</p></section>;
  const deploy = (kinds: Defense[], where: number[]): Defenses => {
    const d = noDefenses();
    kinds.forEach((k) => (d[k] = where));
    return d;
  };
  return (
    <div>
      <section className="card">
        <h2>Where is the smallest deployment that contains this attack?</h2>
        <p>{ATTACKS[req.anomaly]} by AS{req.attacker} against {req.victim_prefix}. The planner searches AS combinations from smallest to largest by re-running the simulator, so the answer is exact for this model.</p>
        <button className="primary" disabled={busy} onClick={onPlan}>{busy ? "Searching…" : plan && !stale ? "Search again" : "Run planner"}</button>
      </section>
      {plan && !stale && (
        <>
          <div className="strategies">
            {([...DEFENSE_KEYS, "combined"] as const).map((key) => {
              const s = plan.strategies[key];
              const good = s.status === "stops" || s.status === "reduces";
              return (
                <article key={key} className={`card strategy ${s.status}`}>
                  <h3>{NAMES[key]}</h3>
                  <p className="headline">{s.harm_without} → {s.harm_with}<span>harmed ASes</span></p>
                  <p>{verdict(s)}</p>
                  {good && <button onClick={() => onApply({ ...req, defenses: deploy(s.defenses, s.asns) })}>Apply and watch</button>}
                </article>
              );
            })}
          </div>
          <section className="card">
            <h2>Attack × defense matrix</h2>
            <p className="muted">Harmed ASes (of {plan.population}) when a defense is deployed on every AS except the attacker. Attacker AS{plan.attacker}, victim {plan.victim_prefix}. Click a cell to watch it.</p>
            <table className="matrix">
              <thead><tr><th>Attack</th>{COLUMNS.map((c) => <th key={c}>{c === "none" ? "No defense" : c === "combined" ? "All three" : DEFENSES[c].name}</th>)}</tr></thead>
              <tbody>{plan.matrix.map((row) => (
                <tr key={row.anomaly}><th scope="row">{ATTACKS[row.anomaly]}</th>{COLUMNS.map((c) => (
                  <td key={c}><button className={row[c] === 0 ? "cell good" : row[c] < row.none ? "cell mid" : "cell bad"}
                    aria-label={`${ATTACKS[row.anomaly]}, ${c}: ${row[c]} harmed`}
                    onClick={() => onApply({ ...req, anomaly: row.anomaly, defenses: c === "none" ? noDefenses()
                      : deploy(c === "combined" ? DEFENSE_KEYS : [c], asns.filter((a) => a !== req.attacker)) })}>{row[c]}</button></td>))}</tr>))}</tbody>
            </table>
            <p className="muted">Results describe this lab model only. ASPA assumes complete registration. A zero can also mean the attacker's position never allowed harm.</p>
          </section>
        </>
      )}
    </div>
  );
}
