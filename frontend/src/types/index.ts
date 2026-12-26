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
  blast_radius?: number;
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

export interface PrefixReport {
  prefix: string; in_lab: boolean; origin: number | null; origin_as_name: string | null;
  covered_by: string | null; covered_by_origin: number | null; more_specific_of_lab_prefix: boolean;
  roas: { prefix: string; origin: number; max_length: number }[];
  authorised_origins: number[]; rov_state: string; max_length: number | null;
  would_accept_outsider: string | null; same_origin_state: string | null; hijack_visibility: string;
}
export interface AsReport {
  asn: number; providers: number[]; customers: number[]; peers: number[];
  degree: number; role: string; originates: string[]; reaches: number;
  prefixes_in_lab: number; cannot_reach: string[];
}
export interface TimelineStep { tick: number; changed_asns: number[]; counts: Record<string, number>; harmed: number; }
export interface TimelineData {
  run_id: number | null; anomaly: string; attacker: number; victim_prefix: string;
  steps: TimelineStep[];
  incidents: { kind: string; suspect_asn: number; first_tick: number | null; risk_score: number }[];
  converged: boolean;
}
export interface RealDataIncident {
  id: string; title: string; source: string; attacker: number; expected: string; note: string;
  window: [string, string]; control: [string, string];
  announcements: number; control_announcements: number; watchlist_size: number;
  detected: boolean; attributed: boolean; class: string | null; class_matches: boolean;
  first_alarm: string | null; risk_score: number | null;
  incident_count: number; control_incident_count: number; control_alarms_on_watchlist: number;
  rank_by_blast: number | null; rank_by_risk: number | null;
  top_incidents: {
    rank: number; kind: string; suspect_asn: number; blast_radius: number;
    prefixes_sample: string[]; risk_score: number; severity: string; confidence: string;
    first_ts: number | null; last_ts: number | null; sample_path: number[];
  }[];
  watchlist_sample: string[];
}
export interface RealDataBundle { generated_at: string; method: string; sources: string[]; incidents: RealDataIncident[]; }
export interface BenchmarkRow {
  id: string; title: string; source: string; detected: boolean; attributed: boolean;
  class: string | null; first_alarm: string | null; watchlist_size: number; announcements: number;
  incident_count: number; control_incident_count: number; control_alarms_on_watchlist: number;
  rank_by_blast: number | null; rank_by_risk: number | null;
}
export interface BenchmarkData {
  generated_at: string; method: string; sources: string[]; ranking_rule: string; rows: BenchmarkRow[];
}

export interface Scenario {
  id: string; title: string; why: string;
  request: { anomaly: string; attacker: number; victim_prefix: string; defenses: Partial<Defenses> };
}

export interface ReplayIndex {
  generated_at: string; method: string;
  index: { id: string; title: string; source: string; attacker: number; window: [string, string];
           prefixes: number; steps: number; bucket_seconds: number }[];
}
export interface ReplayStep {
  ts: number; prefixes_seen: number;
  origins: { origin: number; prefixes: number; observers: number; path: number[] }[];
}
export interface ReplayTrace {
  id: string; title: string; source: string; attacker: number; expected: string;
  window: [string, string]; bucket_seconds: number; prefixes: number; steps: ReplayStep[];
}

export interface GalleryAttack {
  anomaly: string; title: string; why: string; attacker: number; victim_prefix: string;
  harmed: number; population: number; target_address: string; announced_prefix: string | null;
  incidents: { kind: string; suspect_asn: number; risk_score: number; severity: string;
               confidence: string; prefixes: string[]; evidence: string[]; summary: string;
               action: string; score_breakdown: Record<string, number> }[];
  defenses: Record<"none" | "rov" | "aspa" | "otc" | "combined", number>;
  stopped_by: string[];
}
export interface Gallery { attacker: number; victim_prefix: string; attacks: GalleryAttack[]; }

export interface ExplainerSignal {
  name: string; source: string; question: string; means: string;
  example: { signal: string; attack: string; kind: string; suspect_asn: number; prefix: string;
             path: number[]; evidence: string; risk_score: number; severity: string } | null;
}
export interface Explainer {
  pipeline: string[];
  signals: ExplainerSignal[];
  scoring: { base: Record<string, number>; corroboration: string; spread: string; cap: number;
             severity: { floor: number; label: string }[] };
  classes: { kind: string; title: string; base: number; why: string; signals: string[] }[];
  blind_spot: string;
}
export interface Coverage {
  attacker: number; victim_prefix: string; population: number;
  rows: { anomaly: string; title: string; why: string;
          harmed: Record<"none" | "rov" | "aspa" | "otc" | "combined", number>; stopped_by: string[] }[];
  defenses: { key: string; label: string; standard: string; needs: string; checks: string;
              stops: string; blind_to: string; caveat: string; stops_classes: string[]; misses_classes: string[] }[];
  note: string;
}
export interface Comparison {
  population: number; attacker: number; victim_prefix: string;
  defenses: { key: string; label: string; standard: string; needs: string; checks: string; stops: string;
              blind_to: string; caveat: string; harmed_total: number; reduction: number }[];
  totals: Record<"none" | "rov" | "aspa" | "otc" | "combined", number>;
  reading: string;
}
export interface Provenance {
  generated_at: string; method: string; sources: string[];
  claims: { claim: string; value: Record<string, unknown>; source: string; external: string; rerun: string }[];
  code_claims: { claim: string; source: string; rerun: string }[];
  run_times: { runs: { id: string; note: string; command: string; seconds: number; measured_at: string }[];
               note: string; machine?: { platform: string; cpu: string } };
  not_claims: string[];
}
export interface SearchHit { type: string; id: string; title: string; detail: string; open: { tab: string; id: string } }
export interface SearchResult { query: string; count: number; hits: SearchHit[] }

export interface BatchRow {
  prefix: string; origin: number | null; rov_state: string; max_length: number | null;
  covered_by: string | null; would_accept_outsider: string | null; hijack_visibility: string;
  in_lab: boolean; more_specific_of_lab_prefix: boolean;
}
export interface BatchResult {
  asked: number; answered: number; rows: BatchRow[];
  errors: { prefix: string; error: string }[];
  summary: { rov_states: Record<string, number>; in_lab: number; more_specifics: number;
             rejects_foreign_origin: number; accepts_foreign_origin: number;
             loose_max_length: string[]; no_roa: string[] };
  csv: string; note: string;
}
