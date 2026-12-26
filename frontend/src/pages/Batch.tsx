import { useEffect, useState } from "react";
import type { BatchResult } from "../types";
import { postBatch } from "../api/client";

const SAMPLE = "192.0.2.0/24\n192.0.2.128/25\n198.51.100.0/24\n203.0.113.0/26";

/** Analyse a whole list of prefixes at once, with a CSV an operator can keep. */
export default function Batch() {
  const [text, setText] = useState(SAMPLE);
  const [res, setRes] = useState<BatchResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // Show a real result on arrival; the sample is editable and re-runnable.
  useEffect(() => {
    postBatch(SAMPLE.split("\n")).then(setRes).catch(() => undefined);
  }, []);
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError("");
    postBatch(text.split(/[\s,]+/).filter(Boolean))
      .then(setRes).catch((err) => { setError((err as Error).message); setRes(undefined); })
      .finally(() => setBusy(false));
  };
  const download = () => {
    if (!res) return;
    const url = URL.createObjectURL(new Blob([res.csv], { type: "text/csv" }));
    const a = document.createElement("a");
    a.href = url; a.download = "routesentry-batch.csv"; a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div>
      <section className="card">
        <h2>Check a list of prefixes</h2>
        <p className="muted">Paste one per line, or comma separated. Each row is the same report the
          single-prefix page gives: who originates it, its RPKI state, and whether a forged-origin
          hijack would stay valid. Nothing is estimated.</p>
        <form onSubmit={submit}>
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={7} aria-label="Prefixes" />
          <div className="row">
            <button type="submit" disabled={busy}>{busy ? "Checking…" : "Check prefixes"}</button>
            {res && <button type="button" onClick={download}>Download CSV</button>}
          </div>
        </form>
        {error && <p className="error" role="alert">{error}</p>}
      </section>
      {res && (
        <>
          <section className="card">
            <h2>{res.answered} of {res.asked} answered</h2>
            <ul className="muted">
              <li>RPKI states: {Object.entries(res.summary.rov_states).map(([k, v]) => `${k} ${v}`).join(", ")}</li>
              <li>Origins RPKI would reject: {res.summary.rejects_foreign_origin} · would accept: {res.summary.accepts_foreign_origin}</li>
              <li>More specifics of a lab prefix: {res.summary.more_specifics}</li>
              {res.summary.loose_max_length.length > 0 && <li>Loose maxLength (forged-origin sub-prefix stays valid): {res.summary.loose_max_length.join(", ")}</li>}
              {res.summary.no_roa.length > 0 && <li>No covering ROA: {res.summary.no_roa.join(", ")}</li>}
            </ul>
            <table>
              <thead><tr><th>Prefix</th><th>Origin</th><th>RPKI</th><th>maxLength</th><th>A forged origin would be</th><th>Verdict</th></tr></thead>
              <tbody>{res.rows.map((r) => (
                <tr key={r.prefix}>
                  <th scope="row">{r.prefix}</th>
                  <td>{r.origin ? `AS${r.origin}` : "not in lab"}</td>
                  <td className={r.rov_state === "valid" ? "ok" : r.rov_state === "invalid" ? "bad" : undefined}>{r.rov_state}</td>
                  <td>{r.max_length ?? "—"}</td>
                  <td>{r.would_accept_outsider ?? "—"}</td>
                  <td className="muted">{r.hijack_visibility}</td>
                </tr>))}
              </tbody>
            </table>
          </section>
          {res.errors.length > 0 && (
            <section className="card">
              <h2>Refused</h2>
              <ul>{res.errors.map((e) => <li key={e.prefix}><code>{e.prefix}</code> — {e.error}</li>)}</ul>
            </section>
          )}
        </>
      )}
    </div>
  );
}
