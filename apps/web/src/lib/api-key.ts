import { createHash } from "node:crypto";

const MIN_SEED_LENGTH = 32;

/** Same derivation as packsentinel_core.apikeys.derive_key; a shared test vector pins both. */
export function deriveKey(seed: string): string {
  if (seed.length < MIN_SEED_LENGTH) throw new Error(`key seed must be at least ${MIN_SEED_LENGTH} characters`);
  const digest = createHash("sha256").update(`packsentinel-api-key:${seed}`).digest("base64url");
  return `psk_${digest.slice(0, 40)}`;
}

/** The dashboard's key: an explicit PACKSENTINEL_API_KEY, else one derived from a seed. */
export function resolveApiKey(env: Record<string, string | undefined>): string {
  if (env.PACKSENTINEL_API_KEY) return env.PACKSENTINEL_API_KEY;
  if (env.PACKSENTINEL_DEMO_KEY_SEED) return deriveKey(env.PACKSENTINEL_DEMO_KEY_SEED);
  return "";
}

/** The API base URL: explicit, else https://<host> (a platform-provided public hostname). */
export function resolveApiUrl(env: Record<string, string | undefined>): string {
  if (env.PACKSENTINEL_API_URL) return env.PACKSENTINEL_API_URL;
  if (env.PACKSENTINEL_API_HOST) return `https://${env.PACKSENTINEL_API_HOST}`;
  return "http://localhost:8000";
}
