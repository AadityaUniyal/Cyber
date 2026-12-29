"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

/** Re-renders the server page every few seconds while an analysis is running, and gives
 * up after ``maxMs`` so a stuck job cannot keep a tab polling forever. */
export function AutoRefresh({ intervalMs = 2000, maxMs = 180_000 }: { intervalMs?: number; maxMs?: number }) {
  const router = useRouter();
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    const started = Date.now();
    const id = setInterval(() => {
      if (Date.now() - started > maxMs) {
        clearInterval(id);
        setExpired(true);
        return;
      }
      router.refresh();
    }, intervalMs);
    return () => clearInterval(id);
  }, [router, intervalMs, maxMs]);
  return expired ? (
    <p role="status" className="mt-4 text-sm text-zinc-500 dark:text-zinc-400">
      Still not finished after {Math.round(maxMs / 60000)} minutes. Reload the page later, or check the worker logs.
    </p>
  ) : null;
}
