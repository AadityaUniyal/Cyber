import { formatBytes, revealInvisible } from "@/lib/display";
import type { DiffSummary } from "@/lib/types";

/** Side-by-side summary of what changed since the previous release. New capabilities and
 * install scripts come first: they are what hijacked releases have in common. */
export function DiffView({ diff, version }: { diff: DiffSummary; version: string }) {
  const hooks = Array.from(new Set([...Object.keys(diff.install_scripts.before), ...Object.keys(diff.install_scripts.after)])).sort();
  return (
    <div className="space-y-6 text-sm">
      <div>
        <h3 className="font-medium">Capabilities</h3>
        <ul className="mt-2 flex flex-wrap gap-2">
          {diff.capabilities.added.map((c) => (
            <li key={c.name} className="rounded-full border border-[#dc3c3d] px-2.5 py-0.5 text-[#b42324] dark:text-[#ff9a9a]">
              <span aria-hidden>+ </span>
              {c.name}
              <span className="sr-only"> (new)</span>
              {c.file && <span className="ml-1 font-mono text-xs text-zinc-500 dark:text-zinc-400">{revealInvisible(c.file)}</span>}
            </li>
          ))}
          {diff.capabilities.unchanged.map((c) => (
            <li key={c} className="rounded-full border border-zinc-300 px-2.5 py-0.5 text-zinc-600 dark:border-zinc-700 dark:text-zinc-400">
              {c}
            </li>
          ))}
          {diff.capabilities.removed.map((c) => (
            <li key={c} className="rounded-full border border-dashed border-zinc-300 px-2.5 py-0.5 text-zinc-500 dark:text-zinc-400 line-through dark:border-zinc-700">
              {c}
              <span className="sr-only"> (removed)</span>
            </li>
          ))}
          {diff.capabilities.added.length + diff.capabilities.unchanged.length + diff.capabilities.removed.length === 0 && (
            <li className="text-zinc-500 dark:text-zinc-400">None detected in either version.</li>
          )}
        </ul>
      </div>

      <table className="w-full table-fixed border-collapse">
        <caption className="sr-only">Before and after</caption>
        <thead>
          <tr className="border-b border-zinc-200 text-left text-xs text-zinc-500 dark:text-zinc-400 dark:border-zinc-800">
            <th className="w-28 py-2 font-medium sm:w-40" scope="col"></th>
            <th className="py-2 font-medium" scope="col">{diff.baseline_version}</th>
            <th className="py-2 font-medium" scope="col">{version}</th>
          </tr>
        </thead>
        <tbody className="align-top">
          {hooks.map((hook) => {
            const before = diff.install_scripts.before[hook];
            const after = diff.install_scripts.after[hook];
            return (
              <Row key={hook} label={`${hook} script`} before={before ?? "—"} after={after ?? "—"} changed={before !== after} mono />
            );
          })}
          {hooks.length === 0 && <Row label="Install scripts" before="none" after="none" />}
          <Row
            label="Maintainers"
            before={diff.maintainers.removed.length ? `− ${diff.maintainers.removed.join(", ")}` : "no removals"}
            after={diff.maintainers.added.length ? `+ ${diff.maintainers.added.join(", ")}` : "no additions"}
            changed={diff.maintainers.added.length > 0}
          />
          <Row
            label="Dependencies"
            before={diff.dependencies.removed.length ? `− ${diff.dependencies.removed.join(", ")}` : "no removals"}
            after={diff.dependencies.added.length ? `+ ${diff.dependencies.added.join(", ")}` : "no additions"}
            changed={diff.dependencies.added.length > 0}
          />
          <Row label="Unpacked size" before={formatBytes(diff.unpacked_bytes.before)} after={formatBytes(diff.unpacked_bytes.after)} />
          <Row
            label="Provenance"
            before={provenance(diff.provenance.before)}
            after={provenance(diff.provenance.after)}
            changed={diff.provenance.before === true && diff.provenance.after === false}
          />
        </tbody>
      </table>
    </div>
  );
}

function provenance(value: boolean | null): string {
  return value == null ? "unknown" : value ? "yes" : "no";
}

function Row({ label, before, after, changed = false, mono = false }: {
  label: string; before: string; after: string; changed?: boolean; mono?: boolean;
}) {
  const cell = `py-2 pr-3 break-words ${mono ? "font-mono text-xs" : ""}`;
  return (
    <tr className="border-b border-zinc-100 dark:border-zinc-900">
      <th scope="row" className="py-2 pr-3 text-left font-normal text-zinc-500 dark:text-zinc-400">{label}</th>
      <td className={cell}>{revealInvisible(before)}</td>
      <td className={`${cell} ${changed ? "font-medium text-[#b42324] dark:text-[#ff9a9a]" : ""}`}>
        {changed && <span className="sr-only">Changed: </span>}
        {revealInvisible(after)}
      </td>
    </tr>
  );
}
