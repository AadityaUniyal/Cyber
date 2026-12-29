import Link from "next/link";
import { Suspense } from "react";

import { LookupForm } from "@/components/lookup-form";
import { Loading } from "@/components/states";
import { VerdictBadge } from "@/components/verdict";
import { getRecentAnalyses } from "@/lib/api";
import { formatDate } from "@/lib/display";
import { packagePath } from "@/lib/package-ref";

const signals = [
  { name: "Static analysis", detail: "Install scripts, obfuscation, credential-file access, exfiltration channels." },
  { name: "Registry metadata", detail: "Package age, maintainer changes, typosquatting, provenance." },
  { name: "Version diff", detail: "Capabilities a release gained since the previous version." },
  { name: "Sandbox", detail: "Install and import inside a gVisor sandbox seeded with fake credentials." },
];

const examples = ["left-pad@1.3.0", "esbuild@0.24.0", "crossenv@0.0.2-security"];

export default function Home() {
  return (
    <>
      <h1 className="max-w-2xl text-4xl font-semibold tracking-tight">
        Catch malicious npm packages before they are installed.
      </h1>
      <p className="mt-4 max-w-2xl text-lg text-zinc-600 dark:text-zinc-400">
        Advisory scanners only know about malware someone has already reported. PackSentinel
        analyzes each package version first and explains its verdict.
      </p>
      <LookupForm />
      <p className="mt-2 text-sm text-zinc-500 dark:text-zinc-400">
        Try{" "}
        {examples.map((e, i) => (
          <span key={e}>
            {i > 0 && ", "}
            <code className="font-mono">{e}</code>
          </span>
        ))}
        .
      </p>

      <section className="mt-14" aria-labelledby="recent-heading">
        <h2 id="recent-heading" className="text-lg font-semibold">Recently analyzed</h2>
        <Suspense fallback={<Loading label="Loading recent analyses" />}>
          <RecentAnalyses />
        </Suspense>
      </section>

      <section className="mt-14 grid gap-4 sm:grid-cols-2" aria-label="Detection signals">
        {signals.map((signal) => (
          <div key={signal.name} className="rounded-lg border border-zinc-200 p-5 dark:border-zinc-800">
            <h2 className="font-medium">{signal.name}</h2>
            <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{signal.detail}</p>
          </div>
        ))}
      </section>
    </>
  );
}

async function RecentAnalyses() {
  const result = await getRecentAnalyses(10);
  if (!result.ok) return <p className="mt-3 text-sm text-zinc-500 dark:text-zinc-400">{result.message}</p>;
  if (result.data.length === 0) {
    return <p className="mt-3 text-sm text-zinc-500 dark:text-zinc-400">Nothing analyzed yet with the current rules.</p>;
  }
  return (
    <ul className="mt-3 divide-y divide-zinc-200 rounded-lg border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
      {result.data.map((a) => (
        <li key={`${a.name}@${a.version}`}>
          <Link
            href={packagePath({ ecosystem: a.ecosystem, name: a.name, version: a.version })}
            className="flex items-center gap-3 px-4 py-2.5 text-sm hover:bg-zinc-50 dark:hover:bg-zinc-900"
          >
            <span className="min-w-0 truncate font-mono">{a.name}@{a.version}</span>
            <span className="ml-auto tabular-nums text-zinc-500 dark:text-zinc-400">{a.score ?? "–"}</span>
            {a.verdict && <VerdictBadge verdict={a.verdict} size="sm" />}
            <span className="hidden w-24 text-right text-xs sm:inline text-zinc-500 dark:text-zinc-400">{formatDate(a.finished_at)}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
