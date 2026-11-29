// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import { useEffect, useState } from "react";
import type { Topology } from "../types";
import NetworkGraph from "../components/NetworkGraph";
import { validateTopology } from "../api/client";

const pretty = (t: Topology) => {
  const line = (v: unknown) => JSON.stringify(v);
  return `{\n  "asns": ${line(t.asns)},\n  "p2c": ${line(t.p2c)},\n  "peers": ${line(t.peers)},\n  "origins": ${line(t.origins)},\n  "roas": [\n${t.roas.map((r) => `    ${line(r)}`).join(",\n")}\n  ]\n}`;
};

export default function NetworkPage({ topo, custom, onApply, onReset }: { topo: Topology; custom: boolean; onApply: (t: Topology) => void; onReset: () => void }) {
  const [text, setText] = useState(() => pretty(topo));
  const [message, setMessage] = useState<{ ok: boolean; text: string }>();
  const [busy, setBusy] = useState(false);
  useEffect(() => setText(pretty(topo)), [topo]);
  const apply = async () => {
    setMessage(undefined);
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch (e) { setMessage({ ok: false, text: `Not valid JSON: ${(e as Error).message}` }); return; }
    setBusy(true);
    try {
      onApply(await validateTopology(parsed));
      setMessage({ ok: true, text: "Topology applied. Go to the Attack Lab to simulate on it." });
    } catch (e) { setMessage({ ok: false, text: (e as Error).message }); }
    setBusy(false);
  };
  return (
    <div className="lab network">
      <div>
        <section className="card">
          <h2>Edit the network</h2>
          <p className="muted">Up to 12 private ASNs (RFC 6996) and documentation prefixes (RFC 5737, RFC 3849). <code>p2c</code> is [provider, customer].</p>
          <textarea aria-label="Topology JSON" spellCheck={false} rows={22} value={text} onChange={(e) => setText(e.target.value)} />
          <div className="row">
            <button className="primary" disabled={busy} onClick={apply}>{busy ? "Checking…" : "Validate and use"}</button>
            <button disabled={busy || (!custom && text === pretty(topo))} onClick={() => { setMessage(undefined); setText(pretty(topo)); onReset(); }}>Reset to default</button>
          </div>
          {message && <p role="status" className={message.ok ? "ok" : "error"}>{message.text}</p>}
        </section>
      </div>
      <div>
        <section className="card"><h2>{custom ? "Custom topology" : "Default topology"}</h2><NetworkGraph topo={topo} /></section>
        <section className="card">
          <h2>RPKI ROA registry</h2>
          <table><thead><tr><th>Prefix</th><th>Authorized origin</th><th>maxLength</th></tr></thead>
            <tbody>{topo.roas.map((r, i) => {
              const length = Number(r.prefix.split("/")[1]);
              return <tr key={i}><td>{r.prefix}</td><td>AS{r.origin}</td><td>/{r.max_length}{r.max_length > length && <span className="warn"> loose: forged-origin sub-prefixes stay RPKI-valid (RFC 9319)</span>}</td></tr>;
            })}</tbody></table>
          {!topo.roas.length && <p className="muted">No ROAs: origin validation will report every route as NotFound.</p>}
        </section>
      </div>
    </div>
  );
}
