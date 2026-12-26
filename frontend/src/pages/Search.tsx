import { useState } from "react";
import type { SearchResult } from "../types";
import { search as searchApi } from "../api/client";

/** Search the archive: real incidents, scenarios, replay traces, AS numbers. */
export default function Search({ onOpen }: { onOpen: (tab: string, id: string) => void }) {
  const [q, setQ] = useState("");
  const [res, setRes] = useState<SearchResult>();
  const [error, setError] = useState("");
  const go = (e: React.FormEvent) => {
    e.preventDefault();
    if (!q.trim()) return;
    searchApi(q).then(setRes).catch((err) => { setError((err as Error).message); setRes(undefined); });
  };
  return (
    <div>
      <section className="card">
        <h2>Search the archive</h2>
        <form onSubmit={go} className="row">
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="AS396531, 208.65.153.0/24, vodafone, replay, route leak" aria-label="Search" />
          <button type="submit">Search</button>
        </form>
        {error && <p className="error" role="alert">{error}</p>}
        {res && <p className="muted">{res.count} result(s) for “{res.query}”.</p>}
      </section>
      {res && res.hits.map((h) => (
        <section className="card hit" key={`${h.type}-${h.id}`}>
          <h3>{h.title} <span className="tag">{h.type}</span></h3>
          <p className="muted">{h.detail}</p>
          <button onClick={() => onOpen(h.open.tab, h.open.id)}>Open {h.open.tab}</button>
        </section>
      ))}
    </div>
  );
}
