import { getApiHealth } from "@/lib/api";

export async function ApiStatus() {
  const health = await getApiHealth();
  return health.reachable ? (
    <StatusPill tone="ok" label={`API online · v${health.version}`} />
  ) : (
    <StatusPill tone="down" label="API unreachable" />
  );
}

export function ApiStatusFallback() {
  return <StatusPill tone="pending" label="Checking API…" />;
}

const tones = {
  ok: "bg-emerald-500",
  down: "bg-red-500",
  pending: "bg-zinc-400 animate-pulse",
} as const;

function StatusPill({ tone, label }: { tone: keyof typeof tones; label: string }) {
  return (
    <span
      role="status"
      className="inline-flex items-center gap-2 rounded-full border border-zinc-200 px-3 py-1 text-sm text-zinc-700 dark:border-zinc-800 dark:text-zinc-300"
    >
      <span className={`h-2 w-2 rounded-full ${tones[tone]}`} aria-hidden />
      {label}
    </span>
  );
}
