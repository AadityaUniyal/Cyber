import type { Finding, Rule, Technique } from "./types.ts";

// ATT&CK Enterprise tactics in matrix order (kill-chain order); mirrors packsentinel_rules.attack.
export const TACTICS = [
  "Initial Access",
  "Execution",
  "Persistence",
  "Defense Evasion",
  "Credential Access",
  "Command and Control",
  "Exfiltration",
] as const;

export interface ChainTechnique extends Technique {
  rules: string[];
}

export interface ChainStage {
  tactic: string;
  techniques: ChainTechnique[];
}

/** Group the techniques that this version's risk findings point to by tactic, in kill-chain order. */
export function attackChain(findings: Finding[], rules: Map<string, Rule>): ChainStage[] {
  const byId = new Map<string, ChainTechnique>();
  for (const finding of findings) {
    if (finding.weight <= 0) continue; // trust signals and zero-weight notes are not attack evidence
    for (const technique of rules.get(finding.rule_id)?.attack ?? []) {
      const entry = byId.get(technique.id) ?? { ...technique, rules: [] };
      if (!entry.rules.includes(finding.rule_id)) entry.rules.push(finding.rule_id);
      byId.set(technique.id, entry);
    }
  }
  return TACTICS.map((tactic) => ({
    tactic,
    techniques: [...byId.values()].filter((t) => t.tactic === tactic).sort((a, b) => a.id.localeCompare(b.id)),
  })).filter((stage) => stage.techniques.length > 0);
}
