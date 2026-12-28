import { Suspense } from "react";

import { ApiStatus, ApiStatusFallback } from "@/components/api-status";

const signals = [
  {
    name: "Static analysis",
    detail: "Install scripts, obfuscation, credential-file access, exfiltration channels.",
  },
  {
    name: "Registry metadata",
    detail: "Package age, maintainer changes, typosquatting, provenance.",
  },
  {
    name: "Version diff",
    detail: "Capabilities a release gained since the previous version.",
  },
  {
    name: "Sandbox",
    detail: "Install under gVisor with honeytokens; record network, file and process activity.",
  },
];

export default function Home() {
  return (
    <div className="flex flex-1 flex-col">
      <header className="border-b border-zinc-200 dark:border-zinc-800">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <span className="font-semibold tracking-tight">PackSentinel</span>
          <Suspense fallback={<ApiStatusFallback />}>
            <ApiStatus />
          </Suspense>
        </div>
      </header>

      <main className="mx-auto w-full max-w-5xl flex-1 px-6 py-16">
        <h1 className="max-w-2xl text-4xl font-semibold tracking-tight">
          Catch malicious npm packages before they are installed.
        </h1>
        <p className="mt-4 max-w-2xl text-lg text-zinc-600 dark:text-zinc-400">
          Advisory scanners only know about malware someone has already reported. PackSentinel
          analyzes each package version first and explains its verdict.
        </p>

        <form className="mt-10 flex max-w-xl gap-2" aria-label="Package lookup">
          <input
            name="package"
            placeholder="left-pad@1.3.0"
            disabled
            className="flex-1 rounded-md border border-zinc-300 bg-transparent px-3 py-2 font-mono text-sm disabled:opacity-60 dark:border-zinc-700"
          />
          <button
            type="submit"
            disabled
            className="rounded-md bg-zinc-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-60 dark:bg-zinc-100 dark:text-zinc-900"
          >
            Analyze
          </button>
        </form>
        <p className="mt-2 text-sm text-zinc-500">Package lookup arrives in milestone M5.</p>

        <section className="mt-16 grid gap-4 sm:grid-cols-2" aria-label="Detection signals">
          {signals.map((signal) => (
            <div
              key={signal.name}
              className="rounded-lg border border-zinc-200 p-5 dark:border-zinc-800"
            >
              <h2 className="font-medium">{signal.name}</h2>
              <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-400">{signal.detail}</p>
            </div>
          ))}
        </section>
      </main>
    </div>
  );
}
