// Shapes returned by the PackSentinel API (apps/api). Kept by hand and small on purpose;
// every field the dashboard reads is listed here.

export type Verdict = "allow" | "warn" | "block" | "error";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Family = "static" | "meta" | "diff" | "dynamic";

export interface Finding {
  rule_id: string;
  family: Family;
  severity: Severity;
  weight: number;
  confidence: number;
  message: string;
  file_path: string | null;
  line: number | null;
  evidence: string | null;
}

export interface Contribution {
  rule_id: string;
  family: Family;
  points: number;
}

export interface DiffSummary {
  baseline_version: string;
  capabilities: { added: { name: string; file: string | null }[]; removed: string[]; unchanged: string[] };
  install_scripts: { before: Record<string, string>; after: Record<string, string> };
  dependencies: { added: string[]; removed: string[] };
  maintainers: { added: string[]; removed: string[] };
  unpacked_bytes: { before: number | null; after: number | null };
  provenance: { before: boolean | null; after: boolean | null };
}

export interface Analysis {
  status: "running" | "done" | "error";
  score: number | null;
  verdict: Verdict | null;
  error: string | null;
  analyzer_version: string;
  ruleset_hash: string;
  truncated: boolean;
  baseline_version: string | null;
  diff: DiffSummary | null;
  dynamic_status: "queued" | "done" | "error" | "unavailable" | null;
  dynamic_runtime: string | null;
  dynamic_detail: string | null;
  started_at: string;
  finished_at: string | null;
  findings: Finding[];
  breakdown: Contribution[];
}

export interface Advisory {
  id: string;
  source: string;
  summary: string | null;
  published_at: string | null;
  first_seen_at: string;
}

export interface PackageVersion {
  ecosystem: "npm";
  name: string;
  version: string;
  ingest_status: "pending" | "fetched" | "error";
  ingest_error: string | null;
  integrity: string | null;
  sha512: string | null;
  size_bytes: number | null;
  published_at: string | null;
  maintainers: string[];
  has_provenance: boolean | null;
  provenance_status: "verified" | "invalid" | "unavailable" | null;
  provenance_repo: string | null;
  has_install_script: boolean | null;
  previous_version: string | null;
  file_count: number | null;
  unpacked_bytes: number | null;
  fetched_at: string | null;
  artifact_key: string | null;
  analysis: Analysis | null;
  advisories: Advisory[];
}

export interface Technique {
  id: string;
  name: string;
  tactic: string;
  url: string;
}

export interface Rule {
  id: string;
  family: Family;
  severity: Severity;
  weight: number;
  description: string;
  attack: Technique[];
}

export interface Ruleset {
  analyzer_version: string;
  ruleset_hash: string;
  rules: Rule[];
}

export interface RecentAnalysis {
  ecosystem: "npm";
  name: string;
  version: string;
  verdict: Verdict | null;
  score: number | null;
  finished_at: string | null;
}

export type GateVerdict = Verdict | "pending";

export interface ScanSummary {
  id: string;
  created_at: string;
  source: string;
  repository: string | null;
  commit_sha: string | null;
  verdict: GateVerdict;
  counts: Record<GateVerdict, number>;
}

export interface ScanItem {
  name: string;
  version: string | null;
  dev: boolean;
  verdict: GateVerdict;
  reason: string;
  score: number | null;
  findings: { rule_id: string; severity: Severity; message: string }[];
  introduced_by: string[];
  path: string[];
}

export interface Scan extends ScanSummary {
  items: ScanItem[];
}

export interface Alert {
  advisory: string;
  summary: string | null;
  name: string;
  version: string;
  first_seen_at: string;
  repositories: string[];
  last_scan_id: string;
}
