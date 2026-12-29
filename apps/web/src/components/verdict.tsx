import type { Verdict } from "@/lib/types";

// Status colors are reserved for verdicts and always paired with an icon and a label,
// so the verdict never depends on color alone (dataviz status palette).
const STYLES: Record<Verdict | "pending", { label: string; icon: string; className: string }> = {
  allow: { label: "Allow", icon: "✓", className: "bg-[#0aac23] text-white" },
  warn: { label: "Warn", icon: "!", className: "bg-[#fbb315] text-[#0b0b0b]" },
  block: { label: "Block", icon: "✕", className: "bg-[#dc3c3d] text-white" },
  error: { label: "Error", icon: "?", className: "bg-zinc-500 text-white" },
  pending: { label: "Analyzing", icon: "…", className: "bg-zinc-200 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300" },
};

export function VerdictBadge({ verdict, size = "md" }: { verdict: Verdict | "pending"; size?: "sm" | "md" }) {
  const style = STYLES[verdict];
  const sizing = size === "sm" ? "px-2 py-0.5 text-xs" : "px-3 py-1 text-sm";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full font-semibold ${sizing} ${style.className}`}>
      <span aria-hidden>{style.icon}</span>
      {style.label}
    </span>
  );
}

const FILL: Record<Verdict, string> = {
  allow: "bg-[#0aac23]",
  warn: "bg-[#fbb315]",
  block: "bg-[#dc3c3d]",
  error: "bg-zinc-500",
};
const TRACK: Record<Verdict, string> = {
  allow: "bg-[#0aac23]/20",
  warn: "bg-[#fbb315]/25",
  block: "bg-[#dc3c3d]/20",
  error: "bg-zinc-500/20",
};

/** Hero number plus a meter. The track is a lighter step of the fill's own hue, and the
 * policy thresholds are marked so the reader sees how close the score is to the next one. */
export function ScoreMeter({
  score,
  verdict,
  warnAt = 40,
  blockAt = 70,
}: {
  score: number;
  verdict: Verdict;
  warnAt?: number;
  blockAt?: number;
}) {
  return (
    <div>
      <div className="flex items-baseline gap-1">
        <span className="text-4xl font-semibold tabular-nums">{score}</span>
        <span className="text-sm text-zinc-500 dark:text-zinc-400">/ 100 risk score</span>
      </div>
      <div
        role="meter"
        aria-label="Risk score"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={score}
        aria-valuetext={`${score} out of 100, verdict ${verdict}`}
        className={`relative mt-3 h-2 w-full rounded-full ${TRACK[verdict]}`}
      >
        <div className={`h-2 rounded-full ${FILL[verdict]}`} style={{ width: `${Math.max(score, 1)}%` }} />
        {[warnAt, blockAt].map((t) => (
          <span key={t} className="absolute -top-1 h-4 w-0.5 bg-zinc-400 dark:bg-zinc-500" style={{ left: `${t}%` }} aria-hidden />
        ))}
      </div>
      <div className="relative mt-1 h-4 text-xs text-zinc-500 dark:text-zinc-400" aria-hidden>
        <span className="absolute -translate-x-1/2" style={{ left: `${warnAt}%` }}>warn {warnAt}</span>
        <span className="absolute -translate-x-1/2" style={{ left: `${blockAt}%` }}>block {blockAt}</span>
      </div>
    </div>
  );
}
