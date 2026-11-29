// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import { useCallback, useEffect, useRef, useState } from "react";
import type { DemoStep, Plan, Run, RunRequest, Topology } from "./types";
import { getDemo, getPlan, getTopology, runSimulation } from "./api/client";
import { noDefenses, withDefaults } from "./lib/labels";
import DemoGuide from "./components/DemoGuide";
import AttackLab from "./pages/AttackLab";
import DefensePlanner from "./pages/DefensePlanner";
import NetworkPage from "./pages/NetworkPage";

const TABS = [["lab", "Attack Lab"], ["planner", "Defense Planner"], ["network", "Network"]] as const;
type Tab = (typeof TABS)[number][0];

const START: RunRequest = { anomaly: "none", attacker: 64520, victim_prefix: "192.0.2.0/24", defenses: noDefenses() };
const scenarioKey = (r: { anomaly: string; attacker: number; victim_prefix: string }) => `${r.anomaly}|${r.attacker}|${r.victim_prefix}`;
const runKey = (r: RunRequest) => `${scenarioKey(r)}|${JSON.stringify([r.defenses.rov, r.defenses.aspa, r.defenses.otc])}`;

export default function App() {
  const [base, setBase] = useState<Topology>();
  const [custom, setCustom] = useState<Topology>();
  const [steps, setSteps] = useState<DemoStep[]>([]);
  const [step, setStep] = useState<string>();
  const [req, setReq] = useState<RunRequest>(START);
  // A result is only shown with the topology it was computed on.
  const [record, setRecord] = useState<{ result: Run; custom?: Topology }>();
  const [planRecord, setPlanRecord] = useState<{ result: Plan; custom?: Topology }>();
  const [tab, setTab] = useState<Tab>("lab");
  const [busy, setBusy] = useState(false);
  const [planning, setPlanning] = useState(false);
  const [error, setError] = useState("");
  // Only the newest request may update the screen.
  const runSeq = useRef(0);
  const planSeq = useRef(0);

  const execute = useCallback(async (next: RunRequest, topology?: Topology) => {
    const seq = ++runSeq.current;
    setReq(next); setBusy(true); setError("");
    try {
      const result = await runSimulation(next, topology);
      if (seq === runSeq.current) setRecord({ result, custom: topology });
    } catch (e) {
      if (seq === runSeq.current) { setRecord(undefined); setError((e as Error).message); }
    }
    if (seq === runSeq.current) setBusy(false);
  }, []);

  const pickStep = useCallback((s: DemoStep) => {
    setStep(s.id); setCustom(undefined); setTab("lab");
    void execute({ ...s.request, defenses: withDefaults(s.request.defenses) });
  }, [execute]);

  const load = useCallback(async () => {
    setError("");
    try {
      const [topology, demo] = await Promise.all([getTopology(), getDemo()]);
      setBase(topology); setSteps(demo);
      if (demo.length) pickStep(demo[0]);
    } catch (e) { setError((e as Error).message); }
  }, [pickStep]);
  useEffect(() => { void load(); }, [load]);

  const makePlan = async (scenario: RunRequest) => {
    const seq = ++planSeq.current;
    setPlanning(true); setError("");
    try {
      const result = await getPlan(scenario, custom);
      if (seq === planSeq.current) setPlanRecord({ result, custom });
    } catch (e) {
      if (seq === planSeq.current) setError((e as Error).message);
    }
    if (seq === planSeq.current) setPlanning(false);
  };

  const useTopology = (next?: Topology) => {
    const topology = next ?? base!;
    const [prefix, owner] = Object.entries(topology.origins)[0];
    runSeq.current++; planSeq.current++;
    setCustom(next); setStep(undefined); setRecord(undefined); setPlanRecord(undefined); setBusy(false); setPlanning(false); setError("");
    setReq(next ? { anomaly: "origin_hijack", attacker: [...topology.asns].reverse().find((a) => a !== owner)!, victim_prefix: prefix, defenses: noDefenses() }
      : { ...START, anomaly: "origin_hijack" });
  };

  const topo = custom ?? base;
  const run = record && record.custom === custom ? record.result : undefined;
  const plan = planRecord && planRecord.custom === custom ? planRecord.result : undefined;
  const stale = !!run && runKey(run) !== runKey(req);
  const planStale = !!plan && scenarioKey(plan) !== scenarioKey(req);
  const manual = (next: RunRequest) => { setStep(undefined); setReq(next); };

  return (
    <>
      <div className="banner">ISOLATED LAB SIMULATION · private ASNs and documentation prefixes only · no real routers or feeds</div>
      <header className="top">
        <div><h1>RouteSentry</h1><p>Detect BGP hijacks and leaks, explain the evidence, and find where one filter stops them.</p></div>
        <nav aria-label="Sections">{TABS.map(([key, label]) => (
          <button key={key} className={tab === key ? "tab on" : "tab"} aria-current={tab === key ? "page" : undefined}
            onClick={() => { setTab(key); if (key === "planner" && req.anomaly !== "none" && (!plan || planStale) && !planning && topo) void makePlan(req); }}>{label}</button>))}</nav>
      </header>
      <main>
        {error && <div className="card error" role="alert">{error} {!base && <button onClick={() => void load()}>Retry</button>}</div>}
        {!topo ? (!error && <p>Loading…</p>) : (
          <>
            {tab === "lab" && <>
              <DemoGuide steps={steps} active={step} onPick={pickStep} busy={busy} />
              <AttackLab topo={topo} req={req} setReq={manual} run={run} busy={busy} stale={stale}
                onRun={() => void execute(req, custom)}
                onPlan={() => { const s = { ...req, anomaly: run!.anomaly, attacker: run!.attacker, victim_prefix: run!.victim_prefix }; setReq(s); setTab("planner"); void makePlan(s); }} />
            </>}
            {tab === "planner" && <DefensePlanner plan={plan} req={req} asns={topo.asns} busy={planning} stale={planStale}
              onPlan={() => void makePlan(req)}
              onApply={(r) => { setStep(undefined); setTab("lab"); void execute(r, custom); }} />}
            {tab === "network" && <NetworkPage topo={topo} custom={!!custom} onApply={useTopology} onReset={() => useTopology(undefined)} />}
          </>
        )}
      </main>

      <footer className="app-footer">
        <span>Developed by <a href="https://github.com/Deffult"
          target="_blank" rel="noopener noreferrer">Mr.Deffult</a></span>
        <span>© 2026 Ahmed A. Ahmed</span>
      </footer>
    </>
  );
}
