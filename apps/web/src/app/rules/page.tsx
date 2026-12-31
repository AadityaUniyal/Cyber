import { Suspense } from "react";

import { ScrollToHash } from "@/components/scroll-to-hash";
import { Loading } from "@/components/states";
import { getRuleset } from "@/lib/api";
import type { Family } from "@/lib/types";

const FAMILIES: { id: Family; title: string; intro: string }[] = [
  { id: "static", title: "Package contents", intro: "Patterns in the files of the version being analyzed." },
  { id: "meta", title: "Registry metadata", intro: "Facts from the registry: age, maintainers, name, provenance." },
  { id: "diff", title: "Changes since the previous release", intro: "What this version gained compared with the one before it." },
  { id: "dynamic", title: "Sandbox behavior", intro: "What the package did when installed and imported in an isolated sandbox seeded with fake credentials." },
];

export default function RulesPage() {
  return (
    <>
      <h1 className="text-3xl font-semibold tracking-tight">Rules</h1>
      <p className="mt-3 max-w-2xl text-zinc-600 dark:text-zinc-400">
        Every signal PackSentinel can report. A verdict is the sum of the rules that fired, each
        counted once as weight × confidence and capped at 100: below 40 allow, 40–69 warn, 70+
        block. Weights are starting values, to be tuned on a validation set.
      </p>
      <Suspense fallback={<Loading label="Loading rules" />}>
        <RuleList />
      </Suspense>
    </>
  );
}

async function RuleList() {
  const result = await getRuleset();
  if (!result.ok) return <p className="mt-8 text-sm text-zinc-500 dark:text-zinc-400">{result.message}</p>;
  const { rules, analyzer_version, ruleset_hash } = result.data;
  return (
    <>
      <ScrollToHash />
      <p className="mt-2 text-xs text-zinc-500 dark:text-zinc-400">
        Analyzer {analyzer_version} · ruleset {ruleset_hash.slice(0, 12)} · {rules.length} rules
      </p>
      {FAMILIES.map((family) => (
        <section key={family.id} className="mt-10" aria-labelledby={`fam-${family.id}`}>
          <h2 id={`fam-${family.id}`} className="text-lg font-semibold">{family.title}</h2>
          <p className="text-sm text-zinc-500 dark:text-zinc-400">{family.intro}</p>
          <dl className="mt-4 divide-y divide-zinc-200 dark:divide-zinc-800">
            {rules
              .filter((r) => r.family === family.id)
              .map((rule) => (
                <div key={rule.id} id={rule.id} className="scroll-mt-6 py-3 target:rounded target:bg-zinc-100 target:px-2 dark:target:bg-zinc-900">
                  <dt className="flex flex-wrap items-center gap-3">
                    <span className="font-mono text-sm">{rule.id}</span>
                    <span className="text-xs uppercase text-zinc-500 dark:text-zinc-400">{rule.severity}</span>
                    <span className="ml-auto text-sm tabular-nums">
                      {rule.weight > 0 ? `+${rule.weight}` : `−${Math.abs(rule.weight)}`}
                    </span>
                  </dt>
                  <dd className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{rule.description}</dd>
                  {rule.attack.length > 0 && (
                    <dd className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs text-zinc-500 dark:text-zinc-400">
                      <span>ATT&amp;CK:</span>
                      {rule.attack.map((t) => (
                        <a key={t.id} href={t.url} target="_blank" rel="noopener noreferrer" title={`${t.tactic}: ${t.name}`} className="font-mono hover:underline">
                          {t.id}
                        </a>
                      ))}
                    </dd>
                  )}
                </div>
              ))}
          </dl>
        </section>
      ))}
    </>
  );
}
