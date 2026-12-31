import { attackChain } from "@/lib/attack";
import type { Finding, Rule } from "@/lib/types";

export function AttackChain({ findings, rules }: { findings: Finding[]; rules: Map<string, Rule> }) {
  const chain = attackChain(findings, rules);
  if (chain.length === 0) {
    return (
      <p className="text-sm text-zinc-500 dark:text-zinc-400">
        No finding points to an attacker technique. Context signals (age, size, repository) are not mapped.
      </p>
    );
  }
  return (
    <ol className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {chain.map((stage, index) => (
        <li key={stage.tactic} className="rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
          <p className="text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            {index + 1}. {stage.tactic}
          </p>
          <ul className="mt-2 space-y-2">
            {stage.techniques.map((t) => (
              <li key={t.id} className="text-sm">
                <a href={t.url} target="_blank" rel="noopener noreferrer" className="hover:underline">
                  <span className="font-mono">{t.id}</span> {t.name}
                  <span className="sr-only"> (opens MITRE ATT&CK in a new tab)</span>
                </a>
                <p className="mt-0.5 font-mono text-xs text-zinc-500 dark:text-zinc-400">{t.rules.join(", ")}</p>
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ol>
  );
}
