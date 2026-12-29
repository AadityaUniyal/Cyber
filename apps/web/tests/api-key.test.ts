import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { deriveKey, resolveApiKey, resolveApiUrl } from "../src/lib/api-key.ts";

// Shared with packages/core/tests/test_apikeys.py: both implementations must derive this key.
const SEED = "render-generated-seed-0123456789abcdef";
const SEED_KEY_SHA256 = "69d46d4c23e535d47c839e02ed26580f08bd55a02c3c8454996401d7e5b5a7a6";

test("derives the same key as the Python implementation", () => {
  const key = deriveKey(SEED);
  assert.equal(key.length, 44);
  assert.ok(key.startsWith("psk_"));
  assert.equal(createHash("sha256").update(key).digest("hex"), SEED_KEY_SHA256);
});

test("refuses short seeds", () => {
  assert.throws(() => deriveKey("short"), /at least 32/);
});

test("an explicit key or URL wins over derived values", () => {
  assert.equal(resolveApiKey({ PACKSENTINEL_API_KEY: "explicit", PACKSENTINEL_DEMO_KEY_SEED: SEED }), "explicit");
  assert.equal(resolveApiKey({ PACKSENTINEL_DEMO_KEY_SEED: SEED }), deriveKey(SEED));
  assert.equal(resolveApiKey({}), "");
  assert.equal(resolveApiUrl({ PACKSENTINEL_API_HOST: "api.example.com" }), "https://api.example.com");
  assert.equal(resolveApiUrl({ PACKSENTINEL_API_URL: "http://x:1", PACKSENTINEL_API_HOST: "y" }), "http://x:1");
  assert.equal(resolveApiUrl({}), "http://localhost:8000");
});
