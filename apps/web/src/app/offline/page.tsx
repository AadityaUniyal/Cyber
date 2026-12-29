import type { Metadata } from "next";

export const metadata: Metadata = { title: "Offline · PackSentinel" };

export default function OfflinePage() {
  return (
    <div className="max-w-xl">
      <h1 className="text-2xl font-semibold">You are offline</h1>
      <p className="mt-3 text-zinc-600 dark:text-zinc-400">
        PackSentinel needs a connection to your PackSentinel server to look up packages.
        Verdicts are never shown from a cache, so an old result cannot pass for a current one.
      </p>
      <p className="mt-6 text-sm text-zinc-500 dark:text-zinc-400">Reconnect and reload this page.</p>
    </div>
  );
}
