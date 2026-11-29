// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import type { DemoStep } from "../types";

export default function DemoGuide({ steps, active, onPick, busy }: { steps: DemoStep[]; active?: string; onPick: (s: DemoStep) => void; busy: boolean }) {
  const index = steps.findIndex((s) => s.id === active);
  const step = steps[index];
  const next = steps[index + 1];
  return (
    <section className="card demo" aria-label="Guided demo">
      <div className="steps">
        <strong>Guided demo</strong>
        {steps.map((s, i) => (
          <button key={s.id} className={s.id === active ? "chip on" : "chip"} disabled={busy} aria-pressed={s.id === active} onClick={() => onPick(s)}>
            {i + 1}. {s.title}
          </button>
        ))}
      </div>
      <div className="story">
        <p>{step ? step.story : "Custom scenario. Pick a step to return to the guided story."}</p>
        {next && <button className="primary" disabled={busy} onClick={() => onPick(next)}>Next: {next.title} →</button>}
      </div>
    </section>
  );
}
