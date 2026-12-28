# Contributing

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional scope>): <short summary in imperative mood>
```

| Type | Use for |
|------|---------|
| `feat` | A new capability (`feat(worker): add safe tarball extractor`) |
| `fix` | A bug fix |
| `docs` | Documentation only |
| `test` | Adding or fixing tests |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `chore` | Tooling, config, dependencies |
| `ci` | CI pipeline changes |
| `perf` | Performance improvement |
| `security` | Hardening or a security fix |

Scopes: `api`, `worker`, `web`, `cli`, `rules`, `sandbox`, `infra`, `eval`, `docs`.

**One commit = one logical change** that builds and passes tests on its own. Small, focused
commits are easier to review and to revert. Do not split a change into meaningless pieces,
and do not use messages like "update" or "fix stuff".

## Branches

- `main` is always deployable.
- During early solo development, small changes go straight to `main`.
- Once CI exists (M1), larger features use short-lived branches (`feat/static-rules`) and
  a pull request so CI runs before merge.

## Adding a detection rule

1. Add the rule file under `packages/rules/` with an ID, weight, severity and a short rationale.
2. Add at least one positive fixture (must fire) and one negative fixture (must not fire).
3. Never add a real malware sample as a fixture: write a minimal, **benign** imitation of
   the pattern.
   - Avoid strings that antivirus engines treat as signatures, such as piping a download
     into a shell (`curl … | sh`) or reverse-shell one-liners. Microsoft Defender
     quarantined a harmless `package.json` fixture containing `curl … | sh`, which breaks
     checkouts on contributors' machines. Imitate the *structure* the rule looks for, not
     a known payload.
   - Use reserved domains (`example.invalid`, `example.com`) and fake IDs/tokens that are
     obviously not real (all zeros, `FIXTURE`), so secret scanners do not fire either.
4. Document the rule in [docs/07-detection-engine.md](docs/07-detection-engine.md) if it is a
   new signal.

## Local checks (from M1)

```bash
uv run ruff check . && uv run mypy . && uv run pytest
pnpm --dir apps/web lint && pnpm --dir apps/web typecheck
```
