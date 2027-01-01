import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Suspense } from "react";

import { AutoRefresh } from "@/components/auto-refresh";
import { ApiError, Loading } from "@/components/states";
import { VerdictBadge } from "@/components/verdict";
import { getScan } from "@/lib/api";
import { blastRadius, installChain } from "@/lib/blast-radius";
import { formatDate, revealInvisible } from "@/lib/display";
import { packagePath } from "@/lib/package-ref";
import type { GateVerdict } from "@/lib/types";

export const metadata: Metadata = { title: "Scan · PackSentinel" };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ORDER: GateVerdict[] = ["block", "error", "warn", "pending", "allow"];

export default function ScanPage({ params }: PageProps<"/scans/[id]">) {
  return (
    <Suspense fallback={<Loading label="Loading scan" />}>
      {params.then(({ id }) => (
        <ScanReport id={id} />
      ))}
    </Suspense>
  );
}

async function ScanReport({ id }: { id: string }) {
  if (!UUID.test(id)) notFound();
  const result = await getScan(id);
  if (!result.ok) {
    if (result.status === 404) notFound();
    return <ApiError status={result.status} message={result.message} />;
  }
  const scan = result.data;
  const pending = scan.counts.pending > 0;
  const exposures = blastRadius(scan.items);
  return (
    <>
      {pending && <AutoRefresh />}
      <nav aria-label="Breadcrumb" className="text-sm text-zinc-500 dark:text-zinc-400">
        <Link href="/scans" className="hover:underline">Scans</Link> /
      </nav>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-semibold">{scan.repository ?? "Local scan"}</h1>
        <VerdictBadge verdict={scan.verdict} />
      </div>
      <p className="mt-2 text-sm text-zinc-500 dark:text-zinc-400">
        {formatDate(scan.created_at)} · from {scan.source}
        {scan.commit_sha && <> · commit <span className="font-mono">{scan.commit_sha.slice(0, 12)}</span></>}
        {" · "}
        <a href={`/scans/${id}/sbom`} download className="underline">
          Download SBOM (CycloneDX)
        </a>
        {scan.verdict !== "pending" && (
          <>
            {" · "}
            <a href={`/scans/${id}/attestation`} download className="underline">
              Signed verdict
            </a>{" "}
            (<a href="/attestation-key" download className="underline">key</a>)
          </>
        )}
      </p>

      <dl className="mt-6 grid grid-cols-3 gap-2 sm:grid-cols-5 sm:gap-3">
        {ORDER.map((v) => (
          <div key={v} className="rounded-lg border border-zinc-200 p-2 sm:p-3 dark:border-zinc-800">
            <dt className="text-xs uppercase tracking-wide text-zinc-500 dark:text-zinc-400">{v}</dt>
            <dd className="text-2xl font-semibold tabular-nums">{scan.counts[v]}</dd>
          </div>
        ))}
      </dl>
      {pending && (
        <p role="status" className="mt-4 text-sm text-zinc-600 dark:text-zinc-400">
          Some packages are still being analyzed. This page updates by itself.
        </p>
      )}

      {exposures.length > 0 && (
        <section className="mt-8" aria-labelledby="radius-heading">
          <h2 id="radius-heading" className="text-lg font-semibold">Blast radius</h2>
          <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
            Your direct dependencies that pull in flagged packages. Upgrading or replacing these fixes the most.
          </p>
          <ul className="mt-3 grid gap-3 sm:grid-cols-2">
            {exposures.map((e) => (
              <li key={e.dependency} className="rounded-lg border border-zinc-200 p-3 dark:border-zinc-800">
                <div className="flex items-center gap-2">
                  <VerdictBadge verdict={e.worst} size="sm" />
                  <span className="break-all font-mono text-sm font-medium">{e.dependency}</span>
                  <span className="ml-auto text-xs text-zinc-500 dark:text-zinc-400">
                    {e.items.length} flagged
                  </span>
                </div>
                <p className="mt-2 break-all font-mono text-xs text-zinc-600 dark:text-zinc-400">
                  {e.items.map((i) => `${i.name}@${i.version ?? ""} (${i.verdict})`).join(", ")}
                </p>
              </li>
            ))}
          </ul>
        </section>
      )}

      <ul className="mt-8 divide-y divide-zinc-200 rounded-lg border border-zinc-200 sm:hidden dark:divide-zinc-800 dark:border-zinc-800">
        {scan.items.map((item) => (
          <li key={`${item.name}@${item.version ?? ""}`} className="p-3">
            <div className="flex items-center gap-2">
              <VerdictBadge verdict={item.verdict} size="sm" />
              <span className="ml-auto text-sm tabular-nums text-zinc-500 dark:text-zinc-400">{item.score ?? "–"}</span>
            </div>
            <p className="mt-2 break-all font-mono text-sm">
              {item.version ? (
                <Link href={packagePath({ ecosystem: "npm", name: item.name, version: item.version })} className="underline">
                  {item.name}@{item.version}
                </Link>
              ) : (
                item.name
              )}
              {item.dev && <span className="ml-2 rounded bg-zinc-100 px-1.5 py-0.5 font-sans text-xs text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">dev</span>}
            </p>
            <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{revealInvisible(item.reason)}</p>
            {installChain(item) && (
              <p className="mt-1 break-all font-mono text-xs text-zinc-500 dark:text-zinc-400">via {installChain(item)}</p>
            )}
          </li>
        ))}
      </ul>

      <div className="mt-8 hidden overflow-x-auto rounded-lg border border-zinc-200 sm:block dark:border-zinc-800">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Packages in this scan, worst verdict first</caption>
          <thead className="bg-zinc-50 text-xs uppercase tracking-wide text-zinc-500 dark:text-zinc-400 dark:bg-zinc-900">
            <tr>
              <th scope="col" className="px-4 py-2">Verdict</th>
              <th scope="col" className="px-4 py-2">Package</th>
              <th scope="col" className="px-4 py-2 text-right">Score</th>
              <th scope="col" className="px-4 py-2">Why</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
            {scan.items.map((item) => (
              <tr key={`${item.name}@${item.version ?? ""}`} className="align-top">
                <td className="px-4 py-2"><VerdictBadge verdict={item.verdict} size="sm" /></td>
                <td className="whitespace-nowrap px-4 py-2 font-mono">
                  {item.version ? (
                    <Link href={packagePath({ ecosystem: "npm", name: item.name, version: item.version })} className="hover:underline">
                      {item.name}@{item.version}
                    </Link>
                  ) : (
                    item.name
                  )}
                  {item.dev && <span className="ml-2 rounded bg-zinc-100 px-1.5 py-0.5 font-sans text-xs text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">dev</span>}
                  {installChain(item) && (
                    <span className="block font-sans text-xs text-zinc-500 dark:text-zinc-400">via {installChain(item)}</span>
                  )}
                </td>
                <td className="px-4 py-2 text-right tabular-nums">{item.score ?? "–"}</td>
                <td className="px-4 py-2 text-zinc-600 dark:text-zinc-400">
                  {revealInvisible(item.reason)}
                  {item.findings[0] && (
                    <span className="block text-xs text-zinc-500 dark:text-zinc-400">{revealInvisible(item.findings[0].message)}</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
