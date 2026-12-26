import { useEffect, useMemo, useState } from "react";
import type { RealDataBundle, RealDataIncident } from "../types";
import { getRealData } from "../api/client";

type Row = RealDataIncident["top_incidents"][number];
type SortKey = "blast" | "risk" | "time" | "rank";
const SEVERITIES = ["critical", "high", "medium", "low"] as const;

const when = (ts: number | null) =>
  ts ? new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) : "—";

/** What the detector did on real archived BGP data, with the sources it was judged against. */
export default function RealData() {
  const [data, setData] = useState<RealDataBundle>();
  const [error, setError] = useState("");
  const [kind, setKind] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [sort, setSort] = useState<SortKey>("blast");
  const [desc, setDesc] = useState(true);
  const [open, setOpen] = useState<string>();

  useEffect(() => { getRealData().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Loading the back-test results…</p>;

  const kinds = ["all", ...Array.from(new Set(data.incidents.flatMap(
    (i) => i.top_incidents.map((r) => r.kind)))).sort()];

  return (
    <div>
      <section className="card">
        <h2>Measured against real routing data</h2>
        <p className="muted">
          The detector, unchanged, run over archived Internet announcements and judged against incident
          write-ups by other people. Bundled at {data.generated_at}; regenerated with
          <code> python -m app.realdata</code>.
        </p>
        <ul className="muted">{data.sources.map((s) => <li key={s}>{s}</li>)}</ul>
      </section>
      {data.incidents.map((inc) => (
        <IncidentCard key={inc.id} inc={inc} kinds={kinds} kind={kind} severity={severity}
          sort={sort} desc={desc} open={open}
          onKind={setKind} onSeverity={setSeverity} onOpen={setOpen}
          onSort={(key) => { if (key === sort) setDesc(!desc); else { setSort(key); setDesc(true); } }} />
      ))}
    </div>
  );
}

function IncidentCard({ inc, kinds, kind, severity, sort, desc, open, onKind, onSeverity, onOpen, onSort }: {
  inc: RealDataIncident; kinds: string[]; kind: string; severity: string; sort: SortKey;
  desc: boolean; open?: string;
  onKind: (v: string) => void; onSeverity: (v: string) => void;
  onOpen: (v?: string) => void; onSort: (key: SortKey) => void;
}) {
  const rows = useMemo(() => {
    const filtered = inc.top_incidents.filter((r) =>
      (kind === "all" || r.kind === kind) && (severity === "all" || r.severity === severity));
    const key = (r: Row) => sort === "blast" ? r.blast_radius : sort === "risk" ? r.risk_score
      : sort === "time" ? (r.first_ts ?? 0) : r.rank;
    const sorted = [...filtered].sort((a, b) => (key(a) - key(b)) * (desc ? -1 : 1));
    return sorted;
  }, [inc, kind, severity, sort, desc]);

  const arrow = (key: SortKey) => (sort === key ? (desc ? " ↓" : " ↑") : "");
  return (
    <section className="card">
      <h2>{inc.title}</h2>
      <p className={`headline ${inc.detected ? "good" : "bad"}`}>
        {inc.detected ? "Detected" : "Missed"} · {inc.attributed ? `attacker named AS${inc.attacker}` : "attacker not named"}
        <span>{inc.class} · first alarm {inc.first_alarm || "—"} · {inc.announcements.toLocaleString()} announcements judged</span>
      </p>
      <p className="muted">{inc.note}</p>
      <table>
        <tbody>
          <tr><th>Documented attacker</th><td>AS{inc.attacker}</td></tr>
          <tr><th>Window</th><td>{inc.window[0]} → {inc.window[1]}</td></tr>
          <tr><th>Control window</th><td>{inc.control[0]} → {inc.control[1]} ({inc.control_announcements.toLocaleString()} announcements, {inc.control_incident_count} incidents, {inc.control_alarms_on_watchlist} on the documented prefixes)</td></tr>
          <tr><th>Prefixes in the documented set</th><td>{inc.watchlist_size.toLocaleString()}</td></tr>
          <tr><th>Incidents raised in the window</th><td>{inc.incident_count}</td></tr>
          <tr><th>Rank by blast radius</th><td>{inc.rank_by_blast} of {inc.incident_count}</td></tr>
          <tr><th>Rank by risk score</th><td>{inc.rank_by_risk} of {inc.incident_count}</td></tr>
          <tr><th>Ground truth</th><td><a href={inc.source} target="_blank" rel="noreferrer noopener">{inc.source}</a></td></tr>
        </tbody>
      </table>

      <div className="row">
        <h3 style={{ margin: 0 }}>The widest incidents it raised</h3>
        <label className="muted">class
          <select aria-label="Filter by attack class" value={kind} onChange={(e) => onKind(e.target.value)}>
            {kinds.map((k) => <option key={k} value={k}>{k}</option>)}
          </select></label>
        <label className="muted">severity
          <select aria-label="Filter by severity" value={severity} onChange={(e) => onSeverity(e.target.value)}>
            <option value="all">all</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select></label>
        <span className="muted">{rows.length} shown of {inc.top_incidents.length} in the bundle</span>
      </div>

      <table>
        <thead><tr>
          <th>#</th><th>Class</th><th>Suspect</th>
          <th><button className="link" onClick={() => onSort("blast")}>Prefixes{arrow("blast")}</button></th>
          <th><button className="link" onClick={() => onSort("risk")}>Risk{arrow("risk")}</button></th>
          <th>Severity</th>
          <th><button className="link" onClick={() => onSort("time")}>First seen (UTC){arrow("time")}</button></th>
        </tr></thead>
        <tbody>{rows.map((r) => {
          const key = `${inc.id}-${r.kind}-${r.suspect_asn}`;
          const shown = open === key;
          return (
            <>
              <tr key={key}>
                <td>{r.rank}</td>
                <td>{r.kind}</td>
                <td><button className="link" onClick={() => onOpen(shown ? undefined : key)}>AS{r.suspect_asn}</button></td>
                <td>{r.blast_radius.toLocaleString()}</td>
                <td>{r.risk_score}</td>
                <td>{r.severity}</td>
                <td>{when(r.first_ts)}</td>
              </tr>
              {shown && (
                <tr key={`${key}-detail`}>
                  <td colSpan={7}>
                    <p className="muted">
                      Confidence {r.confidence} · first seen {when(r.first_ts)} · last seen {when(r.last_ts)} ·
                      {" "}{r.blast_radius.toLocaleString()} prefixes
                    </p>
                    <p className="muted">Sample prefixes: {r.prefixes_sample.join(", ") || "—"}</p>
                    <p className="muted">Sample AS path: {r.sample_path.length ? r.sample_path.map((a) => `AS${a}`).join(" → ") : "—"}</p>
                  </td>
                </tr>)}
            </>
          );
        })}</tbody>
      </table>
    </section>
  );
}
