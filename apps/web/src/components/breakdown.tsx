import type { Contribution } from "@/lib/types";

/** One bar per rule: how many points it added (or a dampener removed). Diverging around
 * zero; values are printed, so the list doubles as its own table view. */
export function ScoreBreakdown({ items }: { items: Contribution[] }) {
  if (items.length === 0) {
    return <p className="text-sm text-zinc-500 dark:text-zinc-400">No rule added points.</p>;
  }
  const max = Math.max(...items.map((i) => Math.abs(i.points)), 1);
  const hasNegative = items.some((i) => i.points < 0);
  return (
    <ul className="space-y-1.5" aria-label="Points per rule">
      {items.map((item) => {
        const width = `${(Math.abs(item.points) / max) * (hasNegative ? 50 : 100)}%`;
        const positive = item.points >= 0;
        return (
          <li
            key={item.rule_id}
            className="grid grid-cols-[1fr_3.5rem] items-center gap-x-3 gap-y-1 text-sm sm:grid-cols-[minmax(0,14rem)_1fr_3.5rem]"
            title={`${item.rule_id}: ${positive ? "+" : ""}${item.points} points`}
          >
            <a href={`/rules#${item.rule_id}`} className="col-span-2 truncate font-mono text-xs hover:underline sm:col-span-1">
              {item.rule_id}
            </a>
            <div className="relative h-3">
              {hasNegative && <span className="absolute left-1/2 h-3 w-px bg-zinc-300 dark:bg-zinc-600" aria-hidden />}
              <span
                className={`absolute h-3 ${positive ? "rounded-r bg-zinc-700 dark:bg-zinc-300" : "rounded-l bg-[#0aac23]"}`}
                style={
                  hasNegative
                    ? positive
                      ? { left: "50%", width }
                      : { right: "50%", width }
                    : { left: 0, width }
                }
              />
            </div>
            <span className="text-right tabular-nums text-zinc-700 dark:text-zinc-300">
              {positive ? "+" : "−"}
              {Math.abs(item.points)}
            </span>
          </li>
        );
      })}
    </ul>
  );
}
