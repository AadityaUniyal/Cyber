"use server";

import { redirect } from "next/navigation";

import { requestAnalysis } from "@/lib/api";
import { packagePath, parsePackageRef } from "@/lib/package-ref";

export interface LookupState {
  error: string | null;
  input: string;
}

/** Validate the typed reference, ask the API to analyze it, then open its report page.
 * Anonymous and read-only for now; authentication arrives in M9 (threat model T8). */
export async function lookupPackage(_previous: LookupState, formData: FormData): Promise<LookupState> {
  const raw = formData.get("package");
  const input = typeof raw === "string" ? raw.slice(0, 600) : "";
  const parsed = parsePackageRef(input);
  if (!parsed.ok) return { error: parsed.error, input };
  const result = await requestAnalysis(parsed.ref);
  if (!result.ok) return { error: result.message, input };
  // The flag tells the report page that work was just queued, so it should wait for it.
  redirect(`${packagePath(parsed.ref)}?requested=1`);
}
