import "server-only";

import { resolveApiKey, resolveApiUrl } from "@/lib/api-key";
import type { PackageRef } from "@/lib/package-ref";
import type { Alert, PackageVersion, RecentAnalysis, Ruleset, Scan, ScanSummary } from "@/lib/types";

// Server-side base URL of the PackSentinel API. Never exposed to the browser: pages and
// server actions call it on the user's behalf.
const API_URL = resolveApiUrl(process.env);
const TIMEOUT_MS = 5000;
// Dashboard key when the API requires authentication: package:read and scan:read to view,
// scan:write for the Analyze button. Server-side only.
const API_KEY = resolveApiKey(process.env);
const AUTH_HEADERS: Record<string, string> = API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {};

export type ApiHealth = { reachable: true; version: string } | { reachable: false };

export type ApiResult<T> =
  | { ok: true; data: T }
  | { ok: false; status: number | null; message: string };

export async function getApiHealth(): Promise<ApiHealth> {
  try {
    const response = await fetch(`${API_URL}/healthz`, {
      signal: AbortSignal.timeout(2000),
    });
    if (!response.ok) return { reachable: false };
    const body: unknown = await response.json();
    const version =
      typeof body === "object" && body !== null && "version" in body
        ? String(body.version)
        : "unknown";
    return { reachable: true, version };
  } catch {
    return { reachable: false };
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  try {
    const response = await fetch(`${API_URL}${path}`, {
      ...init,
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { Accept: "application/json", ...AUTH_HEADERS, ...init?.headers },
    });
    if (!response.ok) {
      let message = `API returned ${response.status}`;
      try {
        const body: unknown = await response.json();
        if (typeof body === "object" && body !== null && "detail" in body) {
          message = typeof body.detail === "string" ? body.detail : message;
        }
      } catch {
        // keep the generic message
      }
      return { ok: false, status: response.status, message };
    }
    return { ok: true, data: (await response.json()) as T };
  } catch {
    return { ok: false, status: null, message: "The PackSentinel API is unreachable." };
  }
}

function apiPath(ref: PackageRef): string {
  return `/api/v1/packages/${ref.ecosystem}/${encodeURIComponent(ref.name)}/${encodeURIComponent(ref.version)}`;
}

export function getPackageVersion(ref: PackageRef): Promise<ApiResult<PackageVersion>> {
  return call<PackageVersion>(apiPath(ref));
}

export function requestAnalysis(ref: PackageRef): Promise<ApiResult<PackageVersion>> {
  return call<PackageVersion>(`${apiPath(ref)}/analyze`, { method: "POST" });
}

export function getRuleset(): Promise<ApiResult<Ruleset>> {
  return call<Ruleset>("/api/v1/rules");
}

export function getRecentAnalyses(limit = 10): Promise<ApiResult<RecentAnalysis[]>> {
  return call<RecentAnalysis[]>(`/api/v1/analyses?limit=${limit}`);
}

export function getScans(limit = 20): Promise<ApiResult<ScanSummary[]>> {
  return call<ScanSummary[]>(`/api/v1/scans?limit=${limit}`);
}

export function getScan(id: string): Promise<ApiResult<Scan>> {
  return call<Scan>(`/api/v1/scans/${encodeURIComponent(id)}`);
}

export function getScanSbom(id: string): Promise<ApiResult<Record<string, unknown>>> {
  return call(`/api/v1/scans/${encodeURIComponent(id)}/sbom`);
}

export function getScanAttestation(id: string): Promise<ApiResult<Record<string, unknown>>> {
  return call(`/api/v1/scans/${encodeURIComponent(id)}/attestation`);
}

export function getAttestationKey(): Promise<ApiResult<{ algorithm: string; key_id: string; public_key_pem: string }>> {
  return call(`/api/v1/attestation/key`);
}

export function getAlerts(limit = 50): Promise<ApiResult<Alert[]>> {
  return call<Alert[]>(`/api/v1/alerts?limit=${limit}`);
}
