import { useEffect, useState } from "react";
import type { Scenario } from "../types";
import { getScenarios } from "../api/client";

/** Named scenarios, each with a permalink so a specific lab can be opened from a URL. */
export default function Scenarios({ onOpen }: { onOpen: (s: Scenario) => void }) {
  const [items, setItems] = useState<Scenario[]>([]);
  const [error, setError] = useState("");
  useEffect(() => { getScenarios().then(setItems).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  return (
    <div>
      <section className="card">
        <h2>Scenario library</h2>
        <p className="muted">
          Every card runs the engine on the default lab and gives you a link you can paste into a
          message: <code>#scenario/&lt;id&gt;</code>. Opening that link runs the same scenario.
        </p>
      </section>
      <div className="strategies">
        {items.map((s) => (
          <article key={s.id} className="card strategy">
            <h3>{s.title}</h3>
            <p className="muted">{s.why}</p>
            <p className="muted"><code>#{`scenario/${s.id}`}</code></p>
            <button onClick={() => onOpen(s)}>Open in the Attack Lab</button>
          </article>
        ))}
      </div>
    </div>
  );
}
