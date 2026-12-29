import { revealInvisible } from "@/lib/display";
import type { Family, Finding, Rule, Severity } from "@/lib/types";

const FAMILY_TITLES: Record<Family, string> = {
  static: "Package contents",
  meta: "Registry metadata",
  diff: "Changes since the previous release",
  dynamic: "Sandbox behavior",
};
const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "border-[#dc3c3d] text-[#b42324] dark:text-[#ff7b7b]",
  high: "border-[#dc3c3d]/60 text-[#b42324] dark:text-[#ff9a9a]",
  medium: "border-zinc-400 text-zinc-700 dark:text-zinc-300",
  low: "border-zinc-300 text-zinc-500 dark:text-zinc-400",
  info: "border-zinc-300 text-zinc-500 dark:text-zinc-400",
};

export function FindingsList({ findings, rules }: { findings: Finding[]; rules: Map<string, Rule> }) {
  const visible = findings.filter((f) => f.weight !== 0 || f.rule_id === "static.engine_rule_error");
  if (visible.length === 0) {
    return <p className="text-sm text-zinc-500 dark:text-zinc-400">No findings. None of the rules matched this version.</p>;
  }
  const families = (Object.keys(FAMILY_TITLES) as Family[]).filter((fam) => visible.some((f) => f.family === fam));
  return (
    <div className="space-y-8">
      {families.map((family) => (
        <section key={family} aria-labelledby={`family-${family}`}>
          <h3 id={`family-${family}`} className="text-sm font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            {FAMILY_TITLES[family]}
          </h3>
          <ul className="mt-3 space-y-3">
            {visible
              .filter((f) => f.family === family)
              .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity))
              .map((finding, index) => (
                <FindingItem key={`${finding.rule_id}-${index}`} finding={finding} rule={rules.get(finding.rule_id)} />
              ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function FindingItem({ finding, rule }: { finding: Finding; rule: Rule | undefined }) {
  const location = finding.file_path ? `${finding.file_path}${finding.line ? `:${finding.line}` : ""}` : null;
  const dampener = finding.weight < 0;
  return (
    <li className="rounded-lg border border-zinc-200 p-4 dark:border-zinc-800">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={`rounded border px-1.5 py-0.5 text-xs font-medium uppercase ${
            dampener ? "border-[#0aac23] text-[#006c10] dark:text-[#53c556]" : SEVERITY_STYLE[finding.severity]
          }`}
        >
          {dampener ? "trust" : finding.severity}
        </span>
        <a href={`/rules#${finding.rule_id}`} className="font-mono text-sm hover:underline">
          {finding.rule_id}
        </a>
        {finding.confidence < 1 && (
          <span className="text-xs text-zinc-500 dark:text-zinc-400">confidence {finding.confidence}</span>
        )}
        {location && <span className="ml-auto font-mono text-xs text-zinc-500 dark:text-zinc-400">{revealInvisible(location)}</span>}
      </div>
      <p className="mt-2 text-sm">{revealInvisible(finding.message)}</p>
      {finding.evidence && (
        <pre className="mt-2 overflow-x-auto rounded bg-zinc-100 px-3 py-2 font-mono text-xs dark:bg-zinc-900">
          <code>{revealInvisible(finding.evidence)}</code>
        </pre>
      )}
      {rule && (
        <details className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">
          <summary className="cursor-pointer select-none text-xs">Why this rule exists</summary>
          <p className="mt-1">{rule.description}</p>
        </details>
      )}
    </li>
  );
}
