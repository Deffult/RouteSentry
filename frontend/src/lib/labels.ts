// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import type { Defense, Defenses, Status } from "../types";

export const ATTACKS: Record<string, string> = {
  none: "No attack (baseline)",
  origin_hijack: "Origin hijack",
  subprefix_hijack: "Sub-prefix hijack",
  forged_origin_hijack: "Forged-origin hijack",
  forged_origin_subprefix: "Forged-origin sub-prefix",
  route_leak: "Route leak",
};
export const DEFENSE_KEYS: Defense[] = ["rov", "aspa", "otc"];
export const DEFENSES: Record<Defense, { name: string; hint: string }> = {
  rov: { name: "ROV", hint: "RPKI route origin validation (RFC 6811): drops Invalid routes" },
  aspa: { name: "ASPA", hint: "AS path verification (IETF draft); assumes every AS published its providers" },
  otc: { name: "OTC", hint: "BGP roles and Only-To-Customer (RFC 9234): blocks route leaks" },
};
export const STATUS: Record<Status, { label: string; color: string }> = {
  delivered: { label: "Delivered", color: "#2f9e6e" },
  intercepted: { label: "Intercepted", color: "#d98e04" },
  hijacked: { label: "Hijacked", color: "#d64545" },
  loop: { label: "Looping", color: "#8b5cf6" },
  unreachable: { label: "Unreachable", color: "#6b7280" },
};
export const noDefenses = (): Defenses => ({ rov: [], aspa: [], otc: [] });
export const withDefaults = (d: Partial<Defenses>): Defenses => ({ ...noDefenses(), ...d });
export const asList = (asns: number[]) => asns.map((a) => `AS${a}`).join(", ");
export const asPath = (asns: number[]) => asns.map((a) => `AS${a}`).join(" → ");
