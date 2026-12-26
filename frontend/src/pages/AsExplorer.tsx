import { useEffect, useState } from "react";
import type { AsReport } from "../types";
import { getAs } from "../api/client";

const list = (asns: number[], pick: (a: number) => void) =>
  asns.length ? asns.map((a) => (
    <button key={a} className="link" onClick={() => pick(a)}>AS{a}</button>
  )) : <span className="muted">none</span>;

/** One AS's position: who it buys from, sells to, peers with, and what it can reach. */
export default function AsExplorer() {
  const [asn, setAsn] = useState(64512);
  const [text, setText] = useState("64512");
  const [report, setReport] = useState<AsReport>();
  const [error, setError] = useState("");

  useEffect(() => {
    setError("");
    getAs(asn).then(setReport).catch((e) => { setReport(undefined); setError((e as Error).message); });
  }, [asn]);

  return (
    <div>
      <section className="card">
        <h2>AS relationship explorer</h2>
        <p className="muted">Private ASNs in the lab: 64512 to 64520.</p>
        <div className="row">
          <input aria-label="ASN" value={text} onChange={(e) => setText(e.target.value)}
                 onKeyDown={(e) => { if (e.key === "Enter") setAsn(Number(text)); }} />
          <button className="primary" onClick={() => setAsn(Number(text))}>Inspect</button>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
      </section>
      {report && (
        <section className="card">
          <h2>AS{report.asn} · {report.role}</h2>
          <table>
            <tbody>
              <tr><th>Providers</th><td>{list(report.providers, setAsn)}</td></tr>
              <tr><th>Customers</th><td>{list(report.customers, setAsn)}</td></tr>
              <tr><th>Peers</th><td>{list(report.peers, setAsn)}</td></tr>
              <tr><th>Originates</th><td>{report.originates.length ? report.originates.join(", ") : <span className="muted">nothing</span>}</td></tr>
              <tr><th>Prefixes it can reach</th><td>{report.reaches} of {report.prefixes_in_lab}</td></tr>
              <tr><th>Cannot reach</th><td>{report.cannot_reach.length ? report.cannot_reach.join(", ") : "none"}</td></tr>
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
