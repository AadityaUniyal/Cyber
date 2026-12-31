import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Suspense } from "react";

import { AttackChain } from "@/components/attack-chain";
import { AutoRefresh } from "@/components/auto-refresh";
import { ScoreBreakdown } from "@/components/breakdown";
import { DiffView } from "@/components/diff-view";
import { FindingsList } from "@/components/findings";
import { LookupForm } from "@/components/lookup-form";
import { Loading } from "@/components/states";
import { ScoreMeter, VerdictBadge } from "@/components/verdict";
import { getPackageVersion, getRuleset } from "@/lib/api";
import { formatBytes, formatDate } from "@/lib/display";
import { refFromSegments } from "@/lib/package-ref";
import type { Analysis, PackageVersion, Rule } from "@/lib/types";

export async function generateMetadata({ params }: PageProps<"/packages/[ecosystem]/[...ref]">): Promise<Metadata> {
  const { ecosystem, ref } = await params;
  const parsed = refFromSegments(ecosystem, ref);
  return { title: parsed.ok ? `${parsed.ref.name}@${parsed.ref.version} · PackSentinel` : "PackSentinel" };
}

export default function PackagePage({ params, searchParams }: PageProps<"/packages/[ecosystem]/[...ref]">) {
  return (
    <Suspense fallback={<Loading label="Loading report" />}>
      {Promise.all([params, searchParams]).then(([{ ecosystem, ref }, query]) => (
        <Report ecosystem={ecosystem} segments={ref} requested={query.requested === "1"} />
      ))}
    </Suspense>
  );
}

async function Report({
  ecosystem,
  segments,
  requested,
}: {
  ecosystem: string;
  segments: string[];
  requested: boolean;
}) {
  const parsed = refFromSegments(ecosystem, segments);
  if (!parsed.ok) notFound();
  const ref = parsed.ref;
  const [result, ruleset] = await Promise.all([getPackageVersion(ref), getRuleset()]);
  const title = `${ref.name}@${ref.version}`;

  if (!result.ok) {
    return (
      <>
        <h1 className="font-mono text-2xl font-semibold">{title}</h1>
        {result.status === 404 ? (
          <>
            <p className="mt-4 text-zinc-600 dark:text-zinc-400">This version has not been analyzed yet.</p>
            <div className="mt-4 max-w-xl">
              <LookupForm defaultValue={`${ref.name}@${ref.version}`} compact />
            </div>
          </>
        ) : (
          <p role="alert" className="mt-4 text-[#b42324] dark:text-[#ff9a9a]">{result.message}</p>
        )}
      </>
    );
  }

  const data = result.data;
  const analysis = data.analysis;
  const rules = new Map<string, Rule>(ruleset.ok ? ruleset.data.rules.map((r) => [r.id, r]) : []);
  const fetchFailed = data.ingest_status === "error" && !data.artifact_key;
  const unfinished = !fetchFailed && (!analysis || analysis.status === "running");
  // Wait only when work was just requested; otherwise nothing may be queued, so offer to.
  const sandboxQueued = analysis?.status === "done" && analysis.dynamic_status === "queued";
  const inProgress = (unfinished && (requested || analysis?.status === "running")) || sandboxQueued;
  const notAnalyzed = unfinished && !inProgress;
  // A confirmed advisory outranks the heuristic score, exactly as the gate does.
  const knownMalicious = data.advisories.length > 0;

  return (
    <>
      {inProgress && <AutoRefresh />}
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="font-mono text-2xl font-semibold">{title}</h1>
        {knownMalicious ? (
          <VerdictBadge verdict="block" />
        ) : (
          !notAnalyzed && <VerdictBadge verdict={inProgress ? "pending" : (analysis?.verdict ?? "error")} />
        )}
        <a
          href={`https://www.npmjs.com/package/${ref.name}/v/${ref.version}`}
          rel="noreferrer noopener"
          target="_blank"
          className="ml-auto text-sm text-zinc-500 dark:text-zinc-400 hover:underline"
        >
          View on npm ↗
        </a>
      </div>

      {data.advisories.length > 0 && (
        <div
          role="alert"
          className="mt-6 rounded-md border border-[#b42324] bg-[#fdecec] p-4 text-[#7a1516] dark:border-[#ff9a9a] dark:bg-[#3a1414] dark:text-[#ffd0d0]"
        >
          <p className="font-semibold">⛔ Known malicious: this version is listed in a public advisory.</p>
          <ul className="mt-2 list-disc pl-5 text-sm">
            {data.advisories.map((a) => (
              <li key={a.id}>
                <a
                  href={`https://osv.dev/vulnerability/${encodeURIComponent(a.id)}`}
                  rel="noreferrer noopener"
                  target="_blank"
                  className="font-mono underline"
                >
                  {a.id}
                </a>
                {a.summary ? ` — ${a.summary}` : ""}
              </li>
            ))}
          </ul>
          <p className="mt-2 text-sm">Policy gates block this version whatever its score or allow list.</p>
        </div>
      )}
      {fetchFailed && (
        <p role="alert" className="mt-6 text-[#b42324] dark:text-[#ff9a9a]">
          The package could not be fetched: <code className="font-mono">{data.ingest_error}</code>.
        </p>
      )}
      {inProgress && (
        <p role="status" className="mt-6 text-zinc-600 dark:text-zinc-400">
          {data.ingest_status === "pending"
            ? "Downloading and verifying the tarball…"
            : "Running the rules… this page updates by itself."}
        </p>
      )}
      {notAnalyzed && (
        <div className="mt-6 max-w-xl">
          <p className="mb-3 text-zinc-600 dark:text-zinc-400">
            This version has not been analyzed with the current rules yet.
          </p>
          <LookupForm defaultValue={title} compact />
        </div>
      )}
      {analysis?.status === "error" && (
        <p role="alert" className="mt-6 text-[#b42324] dark:text-[#ff9a9a]">
          The analysis failed ({analysis.error}). Request it again to retry.
        </p>
      )}

      {analysis?.status === "done" && analysis.verdict && analysis.score != null && (
        <>
          <section className="mt-8 grid gap-10 md:grid-cols-[18rem_1fr]" aria-label="Verdict">
            <div>
              <ScoreMeter score={analysis.score} verdict={analysis.verdict} />
              <Facts data={data} />
            </div>
            <div>
              <h2 className="text-lg font-semibold">Score breakdown</h2>
              <p className="mb-3 text-sm text-zinc-500 dark:text-zinc-400">
                Each rule counts once, at its strongest finding. Green bars are trust signals.
              </p>
              <ScoreBreakdown items={analysis.breakdown} />
            </div>
          </section>

          <SandboxStatus analysis={analysis} />

          <section className="mt-12" aria-labelledby="diff-heading">
            <h2 id="diff-heading" className="text-lg font-semibold">
              {analysis.diff ? `Changes since ${analysis.diff.baseline_version}` : "Changes since the previous release"}
            </h2>
            <div className="mt-3">
              {analysis.diff ? (
                <DiffView diff={analysis.diff} version={ref.version} />
              ) : (
                <p className="text-sm text-zinc-500 dark:text-zinc-400">
                  {data.previous_version
                    ? `The previous release (${data.previous_version}) could not be compared, so diff signals were not used.`
                    : "This is the first release, so there is nothing to compare with."}
                </p>
              )}
            </div>
          </section>

          <section className="mt-12" aria-labelledby="attack-heading">
            <h2 id="attack-heading" className="text-lg font-semibold">Attack chain</h2>
            <p className="mt-1 mb-4 text-sm text-zinc-500 dark:text-zinc-400">
              MITRE ATT&amp;CK techniques the findings are evidence of, in kill-chain order.
            </p>
            <AttackChain findings={analysis.findings} rules={rules} />
          </section>

          <section className="mt-12" aria-labelledby="findings-heading">
            <h2 id="findings-heading" className="mb-4 text-lg font-semibold">Findings</h2>
            <FindingsList findings={analysis.findings} rules={rules} />
          </section>

          <p className="mt-12 text-xs text-zinc-500 dark:text-zinc-400">
            Analyzer {analysis.analyzer_version} · ruleset {analysis.ruleset_hash.slice(0, 12)} · finished{" "}
            {formatDate(analysis.finished_at)}
            {analysis.truncated && " · some files were too large or binary to scan"}
          </p>
        </>
      )}
    </>
  );
}

function Facts({ data }: { data: PackageVersion }) {
  const rows: [string, string][] = [
    ["Published", formatDate(data.published_at)],
    ["Size", `${formatBytes(data.size_bytes)} packed, ${formatBytes(data.unpacked_bytes)} unpacked`],
    ["Files", data.file_count?.toString() ?? "unknown"],
    ["Install script", data.has_install_script ? "yes" : "no"],
    ["Provenance", provenanceText(data)],
    ["Maintainers", data.maintainers.join(", ") || "unknown"],
    ["Previous release", data.previous_version ?? "none"],
  ];
  return (
    <dl className="mt-8 space-y-2 text-sm">
      {rows.map(([label, value]) => (
        <div key={label} className="grid grid-cols-[7.5rem_1fr] gap-2">
          <dt className="text-zinc-500 dark:text-zinc-400">{label}</dt>
          <dd className="break-words">{value}</dd>
        </div>
      ))}
      {data.integrity && (
        <div className="grid grid-cols-[7.5rem_1fr] gap-2">
          <dt className="text-zinc-500 dark:text-zinc-400">Integrity</dt>
          <dd className="truncate font-mono text-xs" title={data.integrity}>{data.integrity}</dd>
        </div>
      )}
    </dl>
  );
}


const SANDBOX_TEXT: Record<NonNullable<Analysis["dynamic_status"]>, string> = {
  queued: "Running in the sandbox. The score may still rise; this page refreshes on its own.",
  done: "Installed and imported in the sandbox. Its behavior is part of the score.",
  error: "The sandbox run failed, so behavior was not checked. The verdict uses the other signals only.",
  unavailable: "No safe sandbox was available, so behavior was not checked. The verdict uses the other signals only.",
};

function SandboxStatus({ analysis }: { analysis: Analysis }) {
  if (!analysis.dynamic_status) return null;
  const warn = analysis.dynamic_status === "error" || analysis.dynamic_status === "unavailable";
  return (
    <section className="mt-8" aria-labelledby="sandbox-heading">
      <h2 id="sandbox-heading" className="text-lg font-semibold">Sandbox</h2>
      <p className={`mt-2 text-sm ${warn ? "text-[#8a5a00] dark:text-[#fbb315]" : "text-zinc-600 dark:text-zinc-400"}`}>
        {SANDBOX_TEXT[analysis.dynamic_status]}
        {analysis.dynamic_runtime && ` Runtime: ${analysis.dynamic_runtime}.`}
        {analysis.dynamic_detail && ` ${analysis.dynamic_detail}.`}
      </p>
    </section>
  );
}

function provenanceText(data: PackageVersion): string {
  if (data.has_provenance == null) return "unknown";
  if (!data.has_provenance) return "no";
  switch (data.provenance_status) {
    case "verified":
      return `verified (Sigstore), built from ${data.provenance_repo ?? "an unnamed repository"}`;
    case "invalid":
      return "present but failed verification";
    case "unavailable":
      return "present, could not be verified";
    default:
      return "yes (not verified)";
  }
}
