"use client";

import { useActionState } from "react";

import { lookupPackage, type LookupState } from "@/app/actions";

export function LookupForm({ defaultValue = "", compact = false }: { defaultValue?: string; compact?: boolean }) {
  const [state, action, pending] = useActionState<LookupState, FormData>(lookupPackage, {
    error: null,
    input: defaultValue,
  });
  return (
    <form action={action} className={compact ? "" : "mt-10 max-w-xl"} aria-label="Package lookup">
      <div className="flex gap-2">
        <label htmlFor="package" className="sr-only">Package and version</label>
        <input
          id="package"
          name="package"
          required
          defaultValue={state.input}
          placeholder="left-pad@1.3.0"
          autoComplete="off"
          spellCheck={false}
          aria-invalid={state.error ? true : undefined}
          aria-describedby={state.error ? "lookup-error" : undefined}
          className="flex-1 rounded-md border border-zinc-300 bg-transparent px-3 py-2 font-mono text-sm dark:border-zinc-700"
        />
        <button
          type="submit"
          disabled={pending}
          className="rounded-md bg-zinc-900 px-4 py-2 text-sm font-medium text-white disabled:opacity-60 dark:bg-zinc-100 dark:text-zinc-900"
        >
          {pending ? "Analyzing…" : "Analyze"}
        </button>
      </div>
      {state.error && (
        <p id="lookup-error" role="alert" className="mt-2 text-sm text-[#b42324] dark:text-[#ff9a9a]">
          {state.error}
        </p>
      )}
    </form>
  );
}
