# Security Policy

PackSentinel handles untrusted and potentially malicious code, so security issues in the
tool itself are taken seriously.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository ("Security" tab → "Report a vulnerability").

Include: affected component, steps to reproduce, and impact. You should get a first
response within 7 days.

## Especially interesting

- Sandbox escapes or ways to reach the network or host from the sandbox.
- Archive-handling bugs (path traversal, symlink, decompression bombs).
- Ways to make a malicious package receive an `allow` verdict through a bug rather than
  through evasion of a heuristic.
- Cross-organization data access in the API.

## Handling malware samples

Never attach live malware to an issue or pull request. Describe the behavior, or link to
a public advisory (OSV / GitHub Advisory ID).
