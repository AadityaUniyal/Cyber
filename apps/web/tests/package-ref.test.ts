import assert from "node:assert/strict";
import { test } from "node:test";

import { packagePath, parsePackageRef, refFromSegments } from "../src/lib/package-ref.ts";

test("parses plain, prefixed and scoped references", () => {
  assert.deepEqual(parsePackageRef("left-pad@1.3.0"), {
    ok: true,
    ref: { ecosystem: "npm", name: "left-pad", version: "1.3.0" },
  });
  assert.deepEqual(parsePackageRef(" npm:@types/node@22.10.0 "), {
    ok: true,
    ref: { ecosystem: "npm", name: "@types/node", version: "22.10.0" },
  });
  assert.equal(parsePackageRef("crossenv@0.0.2-security").ok, true);
});

test("rejects missing versions, ranges and invalid names", () => {
  for (const input of ["", "left-pad", "@types/node", "left-pad@^1.0.0", "left-pad@latest",
    "../../etc@1.0.0", "Left Pad@1.0.0", "a/b@1.0.0", `x@1.0.0-${"a".repeat(300)}`]) {
    assert.equal(parsePackageRef(input).ok, false, input);
  }
});

test("dashboard paths round-trip, including scoped names", () => {
  for (const text of ["left-pad@1.3.0", "@types/node@22.10.0", "x@1.0.0-rc.1+build.5"]) {
    const parsed = parsePackageRef(text);
    assert.ok(parsed.ok);
    const [, , ecosystem, ...segments] = packagePath(parsed.ref).split("/");
    assert.deepEqual(refFromSegments(ecosystem, segments), parsed);
  }
  assert.equal(packagePath({ ecosystem: "npm", name: "@types/node", version: "1.0.0" }),
    "/packages/npm/%40types/node/1.0.0");
  assert.equal(refFromSegments("pypi", ["requests", "2.0.0"]).ok, false);
});
