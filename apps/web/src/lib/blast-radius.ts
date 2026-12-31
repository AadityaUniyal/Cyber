import type { GateVerdict, ScanItem } from "./types.ts";

const RISK: GateVerdict[] = ["block", "error", "warn"];

export interface Exposure {
  dependency: string; // a direct dependency in the scanned project
  worst: GateVerdict;
  items: ScanItem[]; // risky packages its install pulls in
}

/** Which direct dependencies bring in risky packages, worst first: where a fix pays off most. */
export function blastRadius(items: ScanItem[]): Exposure[] {
  const groups = new Map<string, ScanItem[]>();
  for (const item of items) {
    if (!RISK.includes(item.verdict)) continue;
    for (const dependency of item.introduced_by) groups.set(dependency, [...(groups.get(dependency) ?? []), item]);
  }
  const rank = (v: GateVerdict) => RISK.indexOf(v);
  return [...groups.entries()]
    .map(([dependency, risky]) => {
      const sorted = [...risky].sort((a, b) => rank(a.verdict) - rank(b.verdict) || a.name.localeCompare(b.name));
      return { dependency, worst: sorted[0].verdict, items: sorted };
    })
    .sort((a, b) => rank(a.worst) - rank(b.worst) || b.items.length - a.items.length || a.dependency.localeCompare(b.dependency));
}

/** "express › body-parser › qs" for a transitive package; empty for a direct one. */
export function installChain(item: ScanItem): string {
  return item.path.length > 1 ? item.path.join(" › ") : "";
}
