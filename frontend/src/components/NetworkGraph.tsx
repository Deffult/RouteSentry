// RouteSentry
// Author: Ahmed A. Ahmed (Mr.Deffult)
// GitHub: https://github.com/Deffult

import { useEffect, useRef } from "react";
import cytoscape from "cytoscape";
import type { Defenses, Topology, Traffic } from "../types";
import { DEFENSES, DEFENSE_KEYS, STATUS } from "../lib/labels";

/** Tiered layout: providers above customers, each AS placed near its providers. */
function positions(t: Topology): Record<number, { x: number; y: number }> {
  const depth: Record<number, number> = {};
  t.asns.forEach((a) => (depth[a] = 0));
  t.asns.forEach(() => t.p2c.forEach(([p, c]) => { depth[c] = Math.max(depth[c], depth[p] + 1); }));
  const out: Record<number, { x: number; y: number }> = {};
  const tiers = Math.max(...Object.values(depth)) + 1;
  for (let d = 0; d < tiers; d++) {
    const anchor = (a: number) => {
      const parents = t.p2c.filter(([, c]) => c === a).map(([p]) => out[p].x);
      return parents.length ? parents.reduce((s, x) => s + x, 0) / parents.length : 0;
    };
    const row = t.asns.filter((a) => depth[a] === d).sort((a, b) => anchor(a) - anchor(b) || a - b);
    row.forEach((a, i) => { out[a] = { x: (i - (row.length - 1) / 2) * (d === 0 ? 260 : 150), y: d * 140 }; });
  }
  return out;
}

interface Props {
  topo: Topology;
  traffic?: Traffic;
  attacker?: number;
  victim?: number;
  defenses?: Defenses;
  selected?: number;
  onSelect?: (asn: number) => void;
}

export default function NetworkGraph({ topo, traffic, attacker, victim, defenses, selected, onSelect }: Props) {
  const el = useRef<HTMLDivElement | null>(null);
  const cy = useRef<cytoscape.Core | null>(null);
  const select = useRef(onSelect);
  select.current = onSelect;

  useEffect(() => {
    const at = positions(topo);
    const peerStyle = ([a, b]: [number, number]) => {
      const [left, right] = at[a].x <= at[b].x ? [a, b] : [b, a];
      const crowded = topo.asns.some((n) => n !== a && n !== b && at[n].y === at[a].y && at[a].y === at[b].y
        && at[n].x > at[left].x && at[n].x < at[right].x);
      return { data: { id: `${a}~${b}`, source: String(left), target: String(right), kind: "peer", bend: crowded ? -80 : 0 } };
    };
    const graph = cytoscape({
      container: el.current,
      elements: [
        ...topo.asns.map((a) => ({ data: { id: String(a), label: `AS${a}`, color: "#3d6a99" }, position: { ...at[a] } })),
        ...topo.p2c.map(([p, c]) => ({ data: { id: `${p}-${c}`, source: String(p), target: String(c), kind: "p2c" } })),
        ...topo.peers.map(peerStyle),
      ],
      layout: { name: "preset" },
      userZoomingEnabled: false,
      userPanningEnabled: false,
      autoungrabify: true,
      style: [
        { selector: "node", style: { label: "data(label)", "background-color": "data(color)", color: "#fff", "text-valign": "center",
          "text-wrap": "wrap", "font-size": 12, "font-weight": "bold", shape: "round-rectangle", width: 92, height: 54, "border-width": 2, "border-color": "#0b1220" } },
        { selector: "edge", style: { width: 2, "line-color": "#52627a", "target-arrow-shape": "triangle", "target-arrow-color": "#52627a", "curve-style": "bezier" } },
        { selector: "edge[kind='peer']", style: { "line-style": "dashed", "target-arrow-shape": "none", "curve-style": "unbundled-bezier",
          "control-point-distances": "data(bend)", "control-point-weights": 0.5 } },
        { selector: ".attacker", style: { "border-color": "#ff6b6b", "border-width": 5, shape: "octagon", height: 66, width: 100 } },
        { selector: ".victim", style: { "border-color": "#5ee0a8", "border-width": 5 } },
        { selector: ".selected", style: { "overlay-color": "#7cc4ff", "overlay-opacity": 0.12, "overlay-padding": 8 } },
        { selector: ".trace", style: { width: 6, "line-color": "#7cc4ff", "target-arrow-color": "#7cc4ff", "z-index": 10 } },
      ],
    });
    graph.on("tap", "node", (e) => select.current?.(Number(e.target.id())));
    const observer = new ResizeObserver(() => { graph.resize(); graph.fit(undefined, 24); });
    observer.observe(el.current!);
    cy.current = graph;
    return () => { observer.disconnect(); graph.destroy(); cy.current = null; };
  }, [topo]);

  useEffect(() => {
    const graph = cy.current;
    if (!graph) return;
    graph.batch(() => {
      graph.elements().removeClass("attacker victim selected trace");
      topo.asns.forEach((a) => {
        const node = graph.getElementById(String(a));
        const state = traffic?.[String(a)]?.status;
        const role = a === attacker ? "ATTACKER" : a === victim ? "OWNER" : state ? STATUS[state].label : "";
        const shields = defenses ? DEFENSE_KEYS.filter((k) => defenses[k].includes(a) && a !== attacker).map((k) => DEFENSES[k].name) : [];
        node.data("label", [`AS${a}`, role, shields.join("·")].filter(Boolean).join("\n"));
        node.data("color", a === attacker ? "#8f2230" : a === victim ? "#1f6f55" : state ? STATUS[state].color : "#3d6a99");
        if (a === attacker) node.addClass("attacker");
        if (a === victim) node.addClass("victim");
        if (a === selected) node.addClass("selected");
      });
      const hops = selected !== undefined ? traffic?.[String(selected)]?.hops ?? [] : [];
      for (let i = 0; i + 1 < hops.length; i++) {
        const [x, y] = [hops[i], hops[i + 1]];
        graph.edges().filter((e) => (e.source().id() === String(x) && e.target().id() === String(y))
          || (e.source().id() === String(y) && e.target().id() === String(x))).addClass("trace");
      }
    });
  }, [topo, traffic, attacker, victim, defenses, selected]);

  return <div ref={el} className="graph" role="img" aria-label="AS-level network graph. The traffic table below lists the same information as text." />;
}
