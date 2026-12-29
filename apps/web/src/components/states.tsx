import Link from "next/link";
import type { ReactNode } from "react";

/** Shared loading, empty and error states, so every page says the same thing the same way. */
export function Loading({ label }: { label: string }) {
  return (
    <div role="status" aria-live="polite" className="mt-8 space-y-3">
      <span className="sr-only">{label}</span>
      {[0, 1, 2].map((i) => (
        <div key={i} aria-hidden className="h-12 animate-pulse rounded-md bg-zinc-100 motion-reduce:animate-none dark:bg-zinc-900" />
      ))}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="mt-8 rounded-lg border border-dashed border-zinc-300 p-8 text-center dark:border-zinc-700">
      <p className="font-medium">{title}</p>
      {children && <div className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">{children}</div>}
    </div>
  );
}

export function ApiError({ status, message }: { status: number | null; message: string }) {
  const hint =
    status === 401 || status === 403
      ? "The dashboard's API key is missing or lacks a scope. Set PACKSENTINEL_API_KEY to a key with package:read and scan:read."
      : status === null
        ? "Check that the PackSentinel API is running and PACKSENTINEL_API_URL points at it."
        : null;
  return (
    <div role="alert" className="mt-8 rounded-lg border border-zinc-200 p-6 dark:border-zinc-800">
      <p className="font-medium text-[#b42324] dark:text-[#ff9a9a]">{message}</p>
      {hint && <p className="mt-2 text-sm text-zinc-600 dark:text-zinc-400">{hint}</p>}
      <Link href="/" className="mt-4 inline-block text-sm underline">Back to lookup</Link>
    </div>
  );
}
