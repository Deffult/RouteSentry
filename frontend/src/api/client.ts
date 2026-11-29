// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import type { DemoStep, Plan, Run, RunRequest, Topology } from "../types";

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
