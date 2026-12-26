import { useEffect, useState } from "react";
import type { PrefixReport } from "../types";
import { getPrefix } from "../api/client";

/** Ask the engine about one prefix: who owns it, what the ROAs say, what RPKI would stop. */
export default function PrefixLookup() {
  const [text, setText] = useState("192.0.2.0/24");
  const [report, setReport] = useState<PrefixReport>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  // Look up the default prefix on arrival, so the page opens with an answer.
  useEffect(() => { void look(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, []);

  const look = async () => {
    setBusy(true); setError(""); setReport(undefined);
    try { setReport(await getPrefix(text)); } catch (e) { setError((e as Error).message); }
    setBusy(false);
  };
  return (
    <div>
      <section className="card">
        <h2>Prefix lookup</h2>
        <p className="muted">Documentation prefixes only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and their sub-prefixes).</p>
        <div className="row">
          <input aria-label="Prefix" value={text} onChange={(e) => setText(e.target.value)}
                 onKeyDown={(e) => { if (e.key === "Enter") void look(); }} />
          <button className="primary" disabled={busy} onClick={() => void look()}>{busy ? "Looking…" : "Look up"}</button>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
      </section>
      {report && (
        <section className="card">
          <h2>{report.prefix}</h2>
          <table>
            <tbody>
              <tr><th>In this lab</th><td>{report.in_lab ? `originated by AS${report.origin}` : "not originated (sub-prefix of a lab prefix)"}</td></tr>
              <tr><th>Covered by</th><td>{report.covered_by || "nothing"} {report.covered_by_origin ? `(AS${report.covered_by_origin})` : ""}</td></tr>
              <tr><th>ROV state for its owner</th><td>{report.rov_state}</td></tr>
              <tr><th>Authorised origins</th><td>{report.authorised_origins.length ? report.authorised_origins.map((a) => `AS${a}`).join(", ") : "none"}</td></tr>
              <tr><th>ROA maxLength</th><td>{report.max_length ?? "no ROA"}</td></tr>
              <tr><th>If a foreign AS originated it</th><td>{report.would_accept_outsider ?? "—"}</td></tr>
              <tr><th>If the owner forged a sub-prefix</th><td>{report.same_origin_state ?? "—"}</td></tr>
            </tbody>
          </table>
          <p className={report.hijack_visibility.startsWith("a forged") ? "warn" : "muted"}>{report.hijack_visibility}</p>
          {report.roas.length > 0 && (
            <table>
              <thead><tr><th>ROA prefix</th><th>Origin</th><th>maxLength</th></tr></thead>
              <tbody>{report.roas.map((r, i) => <tr key={i}><td>{r.prefix}</td><td>AS{r.origin}</td><td>/{r.max_length}</td></tr>)}</tbody>
            </table>)}
        </section>
      )}
    </div>
  );
}
