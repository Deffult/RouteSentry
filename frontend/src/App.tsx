import { useCallback, useEffect, useRef, useState } from "react";
import type { DemoStep, Plan, Run, RunRequest, Scenario, Topology } from "./types";
import { getDemo, getPlan, getScenarios, getTopology, runSimulation } from "./api/client";
import { noDefenses, withDefaults } from "./lib/labels";
import DemoGuide from "./components/DemoGuide";
import Gallery from "./pages/Gallery";
import Detection from "./pages/Detection";
import CoveragePage from "./pages/Coverage";
import Compare from "./pages/Compare";
import ProvenancePage from "./pages/Provenance";
import SearchPage from "./pages/Search";
import Batch from "./pages/Batch";
import AsExplorer from "./pages/AsExplorer";
import AttackLab from "./pages/AttackLab";
import Benchmark from "./pages/Benchmark";
import DefensePlanner from "./pages/DefensePlanner";
import NetworkPage from "./pages/NetworkPage";
import PrefixLookup from "./pages/PrefixLookup";
import Scenarios from "./pages/Scenarios";
import RealData from "./pages/RealData";
import Replay from "./pages/Replay";
import Timeline from "./pages/Timeline";

const TABS = [
  ["gallery", "Attack gallery"], ["scenarios", "Scenarios"], ["lab", "Attack Lab"], ["planner", "Defense Planner"], ["timeline", "Timeline"],
  ["replay", "Replay"], ["realdata", "Real data"], ["benchmark", "Benchmark"],
  ["prefix", "Prefix lookup"], ["batch", "Batch check"], ["as", "AS explorer"], ["network", "Network"],
  ["detect", "How detection works"], ["coverage", "Defense coverage"], ["compare", "Compare defenses"],
  ["provenance", "Provenance"], ["search", "Search"],
] as const;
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
  const initial = (typeof location !== "undefined" && location.hash.slice(1)) as Tab;
  const [tab, setTab] = useState<Tab>(TABS.some(([key]) => key === initial) ? initial : "lab");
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

  const pickStep = useCallback((s: DemoStep, focus = true) => {
    setStep(s.id); setCustom(undefined);
    if (focus) setTab("lab");  // a click moves to the lab; the first load must not
    void execute({ ...s.request, defenses: withDefaults(s.request.defenses) });
  }, [execute]);

  // A scenario is a permalink: #scenario/<id> opens the lab on that scenario.
  const openScenario = useCallback((s: Scenario) => {
    const next = { ...s.request, defenses: withDefaults(s.request.defenses) };
    setStep(undefined); setCustom(undefined); setTab("lab");
    history.replaceState(null, "", `#scenario/${s.id}`);
    void execute(next, undefined);
  }, [execute]);

  const load = useCallback(async () => {
    setError("");
    try {
      const [topology, demo] = await Promise.all([getTopology(), getDemo()]);
      setBase(topology); setSteps(demo);
      const wanted = location.hash.match(/^#scenario\/(.+)$/);
      if (wanted) {
        const all = await getScenarios();
        const found = all.find((s) => s.id === wanted[1]);
        if (found) { openScenario(found); return; }
      }
      if (demo.length) pickStep(demo[0], false);
    } catch (e) { setError((e as Error).message); }
  }, [pickStep, openScenario]);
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
            onClick={() => { setTab(key); history.replaceState(null, "", `#${key}`); if (key === "planner" && req.anomaly !== "none" && (!plan || planStale) && !planning && topo) void makePlan(req); }}>{label}</button>))}</nav>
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
            {tab === "gallery" && <Gallery />}
            {tab === "batch" && <Batch />}
            {tab === "detect" && <Detection />}
            {tab === "coverage" && <CoveragePage />}
            {tab === "compare" && <Compare />}
            {tab === "provenance" && <ProvenancePage />}
            {tab === "search" && <SearchPage onOpen={(t, id) => { setTab(t as Tab); window.location.hash = t; if (id) window.location.hash = t; }} />}
            {tab === "scenarios" && <Scenarios onOpen={openScenario} />}
            {tab === "timeline" && <Timeline runId={run?.id} onRun={() => void execute({ ...START, anomaly: "origin_hijack" }, custom)} />}
            {tab === "replay" && <Replay />}
            {tab === "realdata" && <RealData />}
            {tab === "benchmark" && <Benchmark />}
            {tab === "prefix" && <PrefixLookup />}
            {tab === "as" && <AsExplorer />}
            {tab === "network" && <NetworkPage topo={topo} custom={!!custom} onApply={useTopology} onReset={() => useTopology(undefined)} />}
          </>
        )}
      </main>
      <footer className="foot">
        Every number on these pages comes from the simulator or from the bundled back-test results
        (<code>docs/REAL_DATA.md</code>); the lab models private-use ASNs and documentation prefixes only.
      </footer>
    </>
  );
}
