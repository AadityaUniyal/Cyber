# 08 · Data Model

PostgreSQL is the system of record. Package-level data (packages, versions, analyses,
findings) is **global** and shared by all organizations. Project-level data (scans,
policies, overrides) belongs to one organization.

```mermaid
erDiagram
  ORGANIZATION ||--o{ MEMBERSHIP : has
  USER ||--o{ MEMBERSHIP : has
  ORGANIZATION ||--o{ PROJECT : owns
  ORGANIZATION ||--o{ API_KEY : issues
  PROJECT ||--|| POLICY : has
  PROJECT ||--o{ SCAN : runs
  SCAN ||--o{ SCAN_ITEM : contains
  SCAN_ITEM }o--|| PACKAGE_VERSION : references
  PACKAGE ||--o{ PACKAGE_VERSION : has
  PACKAGE_VERSION ||--o{ ANALYSIS : analyzed_by
  ANALYSIS ||--o{ FINDING : produces
  ORGANIZATION ||--o{ OVERRIDE : grants
  OVERRIDE }o--|| PACKAGE_VERSION : targets
  ORGANIZATION ||--o{ AUDIT_LOG : records
```

## Tables

### Global package data

**`package`**
| column | type | notes |
|--------|------|-------|
| id | uuid PK | |
| ecosystem | text | `npm` (later `pypi`) |
| name | text | normalized name |
| first_published_at | timestamptz | |
| | | unique (`ecosystem`, `name`) |

**`package_version`** (implemented in M2)
| column | type | notes |
|--------|------|-------|
| id | uuid PK | |
| package_id | uuid FK | |
| version | text | validated semver |
| integrity | text null | `sha512-…` (or `sha1-…` for very old packages) from the registry. **Immutable once set**: a different value later is flagged as `integrity_changed` |
| sha512 | text null | hex SHA-512 of the bytes we downloaded; the content address |
| size_bytes | bigint null | compressed size |
| tarball_url | text null | must be on an allow-listed registry host |
| artifact_key | text null | object-storage key, `npm/sha512/<2 hex>/<sha512>.tgz` |
| published_at | timestamptz null | |
| maintainers | jsonb | maintainer **names** at publish time (emails are not stored) |
| has_provenance | bool null | `dist.attestations` present |
| has_install_script | bool null | `preinstall` / `install` / `postinstall` declared |
| previous_version | text null | highest lower semver release, used by the diff analyzer |
| file_count, unpacked_bytes | int, bigint null | from the safe extraction check |
| ingest_status | enum | `pending`, `fetched`, `error` |
| ingest_error | text null | stable reason code, e.g. `integrity_mismatch`, `unsafe_archive.path_traversal` |
| ingest_detail | text null | human-readable detail, size-limited |
| fetched_at, created_at, updated_at | timestamptz | |
| | | unique (`package_id`, `version`) |

> **Design change (M2):** the planned unique key was (`package_id`, `version`, `integrity`).
> A row is now created as soon as analysis is requested, before the integrity is known,
> so the key is (`package_id`, `version`) and `integrity` is write-once instead. This is
> stricter: npm never allows a version to be re-published, so any change is suspicious.

**`analysis`**
| column | type | notes |
|--------|------|-------|
| id | uuid PK | |
| package_version_id | uuid FK | |
| analyzer_version | text | semver of the engine |
| ruleset_hash | text | hash of the rules used |
| status | enum | `running`, `done`, `error` |
| score | int | 0–100 |
| verdict | enum | `allow`, `warn`, `block`, `error` |
| error | text null | exception class when `status = error` |
| truncated | bool | some files were too large or binary to scan |
| baseline_version | text null | release the diff rules compared against (M4) |
| diff_summary | jsonb null | before/after summary for the dashboard: capabilities, install scripts, dependencies, maintainers, size, provenance (M5) |
| external_label | enum null | e.g. `malicious` from OSV `MAL-` (planned) |
| dynamic_status | text null | `queued`, `done`, `error` or `unavailable`; null when the sandbox was not needed (M7) |
| dynamic_runtime | text null | container runtime used: `runsc`, or `runc` for demo fixtures only (M7) |
| dynamic_detail | text null | why the run failed or was refused, or a note that a weak runtime was used (M7) |
| started_at / finished_at | timestamptz | |
| | | unique (`package_version_id`, `analyzer_version`, `ruleset_hash`) |

> **Implemented in M3** (migration `c2c7745dce31`). There is no `queued` status: the row
> is created by the worker when it starts, so "queued" is simply "no current analysis
> yet". Old analyses are kept when the ruleset changes; the API reports only the one that
> matches the running analyzer version and ruleset hash.

**`finding`**
| column | type | notes |
|--------|------|-------|
| id | uuid PK | |
| analysis_id | uuid FK | |
| rule_id | text | e.g. `diff.new_install_script` |
| family | enum | `static`, `meta`, `diff`, `dynamic` |
| severity | enum | `info`, `low`, `medium`, `high`, `critical` |
| weight | int | rule weight; the score uses `weight × confidence` |
| confidence | float | 0–1 |
| message | text | human-readable explanation |
| file_path, line | text, int | nullable |
| evidence | text | **size-limited, untrusted**: always escaped when displayed |

### Organization data

**`organization`**, **`user`**, **`membership`** (`role`: owner/admin/member/viewer).

**`api_key`**: `id`, `org_id`, `name`, `prefix` (first 8 chars, for display),
`hash` (Argon2id or SHA-256 of a high-entropy key), `scopes text[]`, `last_used_at`,
`expires_at`, `revoked_at`. The full key is shown once at creation and never stored.

**`project`**: `id`, `org_id`, `name`, `repo_url`.

**`policy`**: `project_id`, `warn_threshold`, `block_threshold`, `min_release_age_hours`,
`dynamic_mode` (`auto`/`always`/`never`), `fail_mode` (`open`/`closed`), `allowlist jsonb`,
`denylist jsonb`.

**`scan`**: `id`, `project_id`, `source` (`cli`/`ci`/`web`), `commit_sha`, `status`,
`summary jsonb`, `created_at`.

**`scan_item`**: `scan_id`, `package_version_id`, `analysis_id`, `verdict_applied`
(after policy and overrides), `reason`.

> **As built in M6:** `scan` has `id`, `source`, `repository`, `commit_sha`,
> `policy jsonb` (as sent), `unverifiable jsonb` and `created_at`. `scan_item` has
> `scan_id`, `package_version_id`, `integrity` (from the lockfile) and `dev`, unique per
> scan. Verdicts are not stored: they are computed on read from the current analyses, so
> a scan never shows a stale result.

**`override`**: `org_id`, `project_id null` (null = org-wide), `package_version_id`,
`verdict`, `reason`, `created_by`, `expires_at`.

**`audit_log`**: append-only; `org_id`, `actor`, `action`, `target`, `metadata jsonb`,
`created_at`.

> **As built in M9** (migrations `ed123e753a28`, `c9acfe8c2666`):
>
> - `organization`: `id`, `name` (unique), `created_at`. Users and memberships wait for a
>   dashboard login.
> - `api_key`: as above, with a 12-character `prefix`, `key_hash` (SHA-256, unique; the
>   key carries 240 random bits, so a slow hash adds nothing) and `created_at`.
> - `scan.org_id`: nullable foreign key (cascade delete). Scans made without a key have
>   none and are visible only to other keyless requests. Projects are not built yet; the
>   policy stays on the scan.
> - `audit_log`: `org_id` (nullable, set null on delete), `actor` (`key:<prefix>`,
>   `admin-cli`, `system` or `anonymous`), `action`, `target`, `details jsonb`,
>   `created_at` (indexed). The code only ever inserts.
> - `advisory` (new, global): `package_version_id`, `advisory_id` (for example
>   `MAL-2026-1234`), `source` (`osv`), `summary`, `published_at`, `first_seen_at`;
>   unique per version and advisory.
> - Overrides are allow-list entries in the scan's policy (with an optional `expires`
>   date), so there is no `override` table yet.

## Indexes worth having from day one

- `package_version (package_id, version)` for lookups.
- `analysis (package_version_id, analyzer_version, ruleset_hash)` unique, for cache hits.
- `scan_item (package_version_id)` to answer "which projects use this?" for alerts.
- `finding (analysis_id)`.

## Retention

- Package artifacts: keep while referenced by any scan in the last 12 months.
- Sandbox traces: 90 days.
- Audit log: never deleted by the application.
