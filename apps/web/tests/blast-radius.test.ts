import assert from "node:assert/strict";
import { test } from "node:test";

import { blastRadius, installChain } from "../src/lib/blast-radius.ts";
import type { GateVerdict, ScanItem } from "../src/lib/types.ts";

const item = (name: string, verdict: GateVerdict, introduced_by: string[], path: string[] = []): ScanItem => ({
  name,
  version: "1.0.0",
  dev: false,
  verdict,
  reason: "",
  score: null,
  findings: [],
  introduced_by,
  path,
});

test("groups risky packages under the direct dependencies that pull them in, worst first", () => {
  const exposures = blastRadius([
    item("qs", "warn", ["express", "request"]),
    item("evil", "block", ["request"]),
    item("ok", "allow", ["express"]),
    item("slow", "pending", ["express"]),
    item("odd", "warn", ["webpack"]),
  ]);
  assert.deepEqual(
    exposures.map((e) => [e.dependency, e.worst, e.items.map((i) => i.name)]),
    [
      ["request", "block", ["evil", "qs"]],
      ["express", "warn", ["qs"]],
      ["webpack", "warn", ["odd"]],
    ],
  );
});

test("install chain only for transitive packages", () => {
  assert.equal(installChain(item("qs", "warn", [], ["express", "body-parser", "qs"])), "express › body-parser › qs");
  assert.equal(installChain(item("lodash", "warn", [], ["lodash"])), "");
});
