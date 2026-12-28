import "server-only";

// Server-side base URL of the PackSentinel API. Never exposed to the browser.
const API_URL = process.env.PACKSENTINEL_API_URL ?? "http://localhost:8000";

export type ApiHealth =
  | { reachable: true; version: string }
  | { reachable: false };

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
