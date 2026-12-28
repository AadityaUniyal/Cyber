# ADR 0008 · Built-in rule engine for static analysis (Semgrep deferred)

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

[07-detection-engine.md](../07-detection-engine.md) planned Semgrep for code patterns and
YARA for byte patterns. While starting M3 the trade-offs became concrete:

- Semgrep runs as a separate process with a start-up cost of seconds per invocation, which
  dominates the analysis time of a typical small npm package (most are under 50 files).
- Both tools add heavy native dependencies to the worker image and are awkward on the
  Windows development machine.
- Most of the M3 signals are *indicators* (a Discord webhook URL, `JSON.stringify(process.env)`,
  `_0x`-style identifiers) for which a regular expression is enough. The signals that are
  not (entropy, "the install script runs a file that talks to the network") need custom
  code in any case.

## Decision

Build a small in-process engine in `packages/rules`:

- **Pattern rules** are YAML files (ID, severity, weight, regexes, optional per-line
  excludes, minimum match count, rationale). Adding one needs no code change.
- **Python rules** cover checks that need logic: entropy, install-script analysis,
  co-occurrence of indicators in one file.
- **Every rule ships with fixtures**: at least one positive (must fire) and one negative
  (must not fire) benign imitation. A test fails if a rule has no fixtures.
- A **ruleset hash** (rule files + engine version) is stored with every analysis, so
  results are reproducible and stale analyses can be detected.
- Regexes must be linear-time in practice (no nested quantifiers); a test runs every
  pattern over a large adversarial input under a time budget (threat model T4).

## Alternatives considered

- **Semgrep now:** real syntax-aware matching (fewer false positives from comments and
  strings), large rule registry. Cost: process start-up, image size, and rules in a second
  language. Still the preferred upgrade path.
- **tree-sitter in-process:** fast and syntax-aware, but a larger build-out than M3 allows.

## Consequences

- Regexes cannot tell code from comments or strings; some false positives are expected.
  Weights are kept conservative, and co-occurrence ("combination") scoring in M5 plus diff
  analysis in M4 are the main mitigations.
- **Revisit after M8:** if the measured false-positive rate is driven by syntax confusion,
  add Semgrep or tree-sitter behind the same `Rule` interface.
