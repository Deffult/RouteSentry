import { useEffect, useState } from "react";
import type { Comparison } from "../types";
import { getDefenses } from "../api/client";

/** The three defenses side by side, with the harm each one removes. */
export default function Compare() {
  const [data, setData] = useState<Comparison>();
  const [error, setError] = useState("");
  useEffect(() => { getDefenses().then(setData).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <section className="card error" role="alert">{error}</section>;
  if (!data) return <p>Comparing the defenses…</p>;
  return (
    <div>
      <section className="card">
        <h2>Three defenses, side by side</h2>
        <p className="muted">{data.reading}</p>
        <table>
          <thead><tr><th></th>{data.defenses.map((d) => <th key={d.key}>{d.label}</th>)}</tr></thead>
          <tbody>
            <tr><th scope="row">Standard</th>{data.defenses.map((d) => <td key={d.key}>{d.standard}</td>)}</tr>
            <tr><th scope="row">Needs</th>{data.defenses.map((d) => <td key={d.key}>{d.needs}</td>)}</tr>
            <tr><th scope="row">Checks</th>{data.defenses.map((d) => <td key={d.key}>{d.checks}</td>)}</tr>
            <tr><th scope="row">Stops</th>{data.defenses.map((d) => <td key={d.key}>{d.stops}</td>)}</tr>
            <tr><th scope="row">Blind to</th>{data.defenses.map((d) => <td key={d.key}>{d.blind_to}</td>)}</tr>
            <tr><th scope="row">Reality</th>{data.defenses.map((d) => <td key={d.key} className="muted">{d.caveat}</td>)}</tr>
            <tr><th scope="row">Harmed ASes left (all five attacks)</th>
              {data.defenses.map((d) => <td key={d.key} className="big">{d.harmed_total}</td>)}</tr>
            <tr><th scope="row">Harm removed</th>
              {data.defenses.map((d) => <td key={d.key} className="big">{d.reduction}%</td>)}</tr>
          </tbody>
        </table>
        <p className="note">All three together leave {data.totals.combined} of {data.totals.none} harmed
          ASes, against {data.totals.none} with nothing deployed.</p>
      </section>
    </div>
  );
}
