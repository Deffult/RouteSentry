import type { AsReport, BatchResult, BenchmarkData, Comparison, Coverage, DemoStep, Explainer, Gallery, Plan, PrefixReport, Provenance, SearchResult, RealDataBundle, ReplayIndex, ReplayTrace, Run, RunRequest, Scenario, TimelineData, Topology } from "../types";

async function call<T>(url: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, body === undefined ? undefined
      : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch {
    throw new Error("Cannot reach the RouteSentry API. Is the backend running?");
  }
  const data = await res.json().catch(() => null);
  if (!res.ok || data === null) throw new Error(data?.detail ?? `Request failed (HTTP ${res.status})`);
  return data as T;
}

// The default topology is implied; only a custom one is sent.
const withTopology = (body: object, custom?: Topology) => (custom ? { ...body, topology: custom } : body);

export const getTopology = () => call<Topology>("/api/topology");
export const getDemo = () => call<DemoStep[]>("/api/demo");
export const runSimulation = (b: RunRequest, custom?: Topology) =>
  call<Run>("/api/simulations", withTopology(b, custom));
export const getPlan = ({ defenses: _unused, ...scenario }: RunRequest, custom?: Topology) =>
  call<Plan>("/api/plan", withTopology(scenario, custom));
export const validateTopology = (t: unknown) => call<Topology>("/api/topology/validate", t);
export const reportUrl = (id: number) => `/api/simulations/${id}/report.md`;
export const reportJsonUrl = (id: number) => `/api/simulations/${id}/report.json`;
export const playbookUrl = (id: number) => `/api/simulations/${id}/playbook.txt`;

export const getPrefix = (prefix: string) =>
  call<PrefixReport>(`/api/prefix?prefix=${encodeURIComponent(prefix)}`);
export const getAs = (asn: number) => call<AsReport>(`/api/as/${asn}`);
export const getTimeline = (id: number) => call<TimelineData>(`/api/simulations/${id}/timeline`);
export const getRealData = () => call<RealDataBundle>("/api/realdata");
export const getBenchmark = () => call<BenchmarkData>("/api/benchmark");
export const getScenarios = () => call<Scenario[]>("/api/scenarios");
export const getReplays = () => call<ReplayIndex>("/api/replay");
export const getReplay = (id: string) => call<ReplayTrace>(`/api/replay/${id}`);
export const getAttacks = () => call<Gallery>("/api/attacks");
export const getExplainer = () => call<Explainer>("/api/explainer");
export const getCoverage = () => call<Coverage>("/api/coverage");
export const getDefenses = () => call<Comparison>("/api/defenses");
export const getProvenance = () => call<Provenance>("/api/provenance");
export const search = (q: string) => call<SearchResult>(`/api/search?q=${encodeURIComponent(q)}`);
export const postBatch = (prefixes: string[]) => call<BatchResult>("/api/batch", { prefixes });
