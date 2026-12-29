import type { Metadata } from "next";
import Link from "next/link";
import { Suspense } from "react";

import { ApiError, Empty, Loading } from "@/components/states";
import { VerdictBadge } from "@/components/verdict";
import { getScans } from "@/lib/api";
import { formatDate, plural } from "@/lib/display";

export const metadata: Metadata = { title: "Scans · PackSentinel" };

export default function ScansPage() {
  return (
    <>
      <h1 className="text-3xl font-semibold tracking-tight">Scans</h1>
      <p className="mt-3 max-w-2xl text-zinc-600 dark:text-zinc-400">
        Lockfiles gated by the CLI or the GitHub Action, newest first. Verdicts are worked out
        again each time you look, so a scan reflects the latest analyses and advisories.
      </p>
      <Suspense fallback={<Loading label="Loading scans" />}>
        <ScanList />
      </Suspense>
    </>
  );
}

async function ScanList() {
  const result = await getScans(50);
  if (!result.ok) return <ApiError status={result.status} message={result.message} />;
  if (result.data.length === 0) {
    return (
      <Empty title="No scans yet">
        Run <code className="font-mono">packsentinel scan package-lock.json</code> or add the
        GitHub Action to a repository.
      </Empty>
    );
  }
  return (
    <ul className="mt-8 divide-y divide-zinc-200 rounded-lg border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
      {result.data.map((scan) => {
        const flagged = scan.counts.block + scan.counts.warn + scan.counts.error;
        const total = Object.values(scan.counts).reduce((a, b) => a + b, 0);
        return (
          <li key={scan.id}>
            <Link
              href={`/scans/${scan.id}`}
              className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 hover:bg-zinc-50 focus-visible:bg-zinc-50 dark:hover:bg-zinc-900 dark:focus-visible:bg-zinc-900"
            >
              <VerdictBadge verdict={scan.verdict === "pending" ? "pending" : scan.verdict} size="sm" />
              <span className="font-medium">{scan.repository ?? "Local scan"}</span>
              {scan.commit_sha && <span className="font-mono text-xs text-zinc-500 dark:text-zinc-400">{scan.commit_sha.slice(0, 7)}</span>}
              <span className="text-sm text-zinc-500 dark:text-zinc-400">
                {plural(total, "package")}
                {flagged > 0 ? ` · ${flagged} ${flagged === 1 ? "needs" : "need"} attention` : ""}
              </span>
              <span className="ml-auto text-sm text-zinc-500 dark:text-zinc-400">{formatDate(scan.created_at)}</span>
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
