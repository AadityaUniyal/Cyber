import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";

import { ApiError, Empty, Loading } from "@/components/states";
import { getAlerts } from "@/lib/api";
import { formatDate, revealInvisible } from "@/lib/display";
import { packagePath } from "@/lib/package-ref";

export const metadata: Metadata = { title: "Alerts · PackSentinel" };

export default function AlertsPage() {
  return (
    <>
      <h1 className="text-3xl font-semibold tracking-tight">Alerts</h1>
      <p className="mt-3 max-w-2xl text-zinc-600 dark:text-zinc-400">
        Package versions your scans included that were later reported as malware (OSV{" "}
        <span className="whitespace-nowrap font-mono">MAL-</span> advisories, checked hourly). Gates now block
        these versions; remove them and rotate any secrets the build could reach.
      </p>
      <Suspense fallback={<Loading label="Loading alerts" />}>
        <AlertList />
      </Suspense>
    </>
  );
}

async function AlertList() {
  const result = await getAlerts(100);
  if (!result.ok) return <ApiError status={result.status} message={result.message} />;
  if (result.data.length === 0) {
    return <Empty title="No alerts">None of the versions in your scans has a known-malicious advisory.</Empty>;
  }
  return (
    <ul className="mt-8 space-y-3">
      {result.data.map((alert) => (
        <li key={`${alert.advisory}-${alert.name}@${alert.version}`} className="rounded-lg border border-[#dc3c3d]/40 p-4">
          <div className="flex flex-wrap items-center gap-3">
            <span aria-hidden className="text-[#dc3c3d]">⛔</span>
            <Link href={packagePath({ ecosystem: "npm", name: alert.name, version: alert.version })} className="font-mono font-medium hover:underline">
              {alert.name}@{alert.version}
            </Link>
            <a
              href={`https://osv.dev/vulnerability/${encodeURIComponent(alert.advisory)}`}
              rel="noreferrer noopener"
              target="_blank"
              className="font-mono text-sm text-zinc-500 dark:text-zinc-400 underline"
            >
              {alert.advisory}
            </a>
            <span className="ml-auto text-sm text-zinc-500 dark:text-zinc-400">reported {formatDate(alert.first_seen_at)}</span>
          </div>
          {alert.summary && <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">{revealInvisible(alert.summary)}</p>}
          <p className="mt-2 text-sm">
            In{" "}
            {alert.repositories.length > 0 ? alert.repositories.join(", ") : "local scans"} ·{" "}
            <Link href={`/scans/${alert.last_scan_id}`} className="underline">latest scan</Link>
          </p>
        </li>
      ))}
    </ul>
  );
}
