// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

export type Defense = "rov" | "aspa" | "otc";
export type Defenses = Record<Defense, number[]>;
export type Status = "delivered" | "intercepted" | "hijacked" | "loop" | "unreachable";

export interface Topology {
  asns: number[];
  p2c: [number, number][];
  peers: [number, number][];
  origins: Record<string, number>;
  roas: { prefix: string; origin: number; max_length: number }[];
}
export interface RunRequest { anomaly: string; attacker: number; victim_prefix: string; defenses: Defenses; }
export interface RoutingEvent { tick: number; asn: number; prefix: string; path: number[] | null; }
export type Traffic = Record<string, { status: Status; hops: number[] }>;
export interface Frame { tick: number; traffic: Traffic; asns_changed: number[]; }
export interface Rejected { asn: number; from: number; prefix: string; path: number[]; reason: string; }
export interface Incident {
  kind: string; suspect_asn: number; prefixes: string[]; observers: number[];
  risk_score: number; severity: "low" | "medium" | "high" | "critical"; confidence: string;
  score_breakdown: Record<string, number>;
  explanation: { title: string; summary: string; evidence: string[]; why_this_score: string; recommended_action: string };
}
export interface Run extends RunRequest {
  id: number; victim_origin: number; announced_prefix: string | null; target_address: string;
  converged: boolean; events: RoutingEvent[]; frames: Frame[]; harmed_asns: number[];
  population: number; rejected: Rejected[]; incidents: Incident[]; notes: string[];
}
export interface DemoStep { id: string; title: string; story: string; request: Omit<RunRequest, "defenses"> & { defenses: Partial<Defenses> }; }
export interface Strategy {
  defenses: Defense[]; status: "stops" | "reduces" | "ineffective" | "no_harm";
  asns: number[]; harm_without: number; harm_with: number; harm_everywhere: number;
}
export type MatrixRow = { anomaly: string } & Record<"none" | "combined" | Defense, number>;
export interface Plan {
  anomaly: string; attacker: number; victim_prefix: string; population: number;
  strategies: Record<Defense | "combined", Strategy>; matrix: MatrixRow[];
}
