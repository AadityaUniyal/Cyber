import assert from "node:assert/strict";
import { test } from "node:test";

import { attackChain } from "../src/lib/attack.ts";
import type { Finding, Rule } from "../src/lib/types.ts";

const technique = (id: string, tactic: string) => ({ id, name: id, tactic, url: `https://attack.mitre.org/${id}` });
const rule = (id: string, attack: Rule["attack"]): Rule => ({
  id,
  family: "static",
  severity: "high",
  weight: 10,
  description: "",
  attack,
});
const finding = (rule_id: string, weight = 10): Finding => ({
  rule_id,
  family: "static",
  severity: "high",
  weight,
  confidence: 1,
  message: "",
  file_path: null,
  line: null,
  evidence: null,
});

const rules = new Map<string, Rule>([
  ["dyn.honeytoken_exfil", rule("dyn.honeytoken_exfil", [technique("T1552.001", "Credential Access"), technique("T1041", "Exfiltration")])],
  ["static.sensitive_paths", rule("static.sensitive_paths", [technique("T1552.001", "Credential Access")])],
  ["static.install_script", rule("static.install_script", [technique("T1195.001", "Initial Access")])],
  ["meta.established_package", rule("meta.established_package", [technique("T9999", "Initial Access")])],
]);

test("orders stages by kill chain and merges rules that share a technique", () => {
  const chain = attackChain(
    [finding("dyn.honeytoken_exfil"), finding("static.sensitive_paths"), finding("static.install_script"), finding("static.sensitive_paths")],
    rules,
  );
  assert.deepEqual(
    chain.map((s) => s.tactic),
    ["Initial Access", "Credential Access", "Exfiltration"],
  );
  assert.deepEqual(chain[1].techniques[0].rules, ["dyn.honeytoken_exfil", "static.sensitive_paths"]);
});

test("ignores trust signals, zero-weight notes and unknown rules", () => {
  assert.deepEqual(attackChain([finding("meta.established_package", -15), finding("static.install_script", 0), finding("nope")], rules), []);
});
