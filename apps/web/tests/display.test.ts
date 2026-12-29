import assert from "node:assert/strict";
import { test } from "node:test";

import { formatBytes, plural, revealInvisible } from "../src/lib/display.ts";

test("bidirectional overrides and zero-width characters become visible", () => {
  // A "Trojan Source" style line: the override would visually reorder the comment.
  const evil = 'const isAdmin = false; /*\u202E } if (isAdmin) \u2066 begin admins only */';
  const shown = revealInvisible(evil);
  assert.ok(shown.includes("⟦U+202E⟧"));
  assert.ok(shown.includes("⟦U+2066⟧"));
  assert.ok(!/[\u202A-\u202E\u2066-\u2069]/.test(shown));
  assert.equal(revealInvisible("a\u200Bb\u0000c"), "a⟦U+200B⟧b⟦U+0000⟧c");
});

test("ordinary text, tabs and newlines are unchanged", () => {
  const text = "line one\n\tline two — ünïcode ✓";
  assert.equal(revealInvisible(text), text);
});

test("byte formatting", () => {
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(3619), "3.5 kB");
  assert.equal(formatBytes(null), "unknown");
});

test("plural", () => {
  assert.equal(plural(1, "package"), "1 package");
  assert.equal(plural(0, "package"), "0 packages");
  assert.equal(plural(4, "package"), "4 packages");
});
