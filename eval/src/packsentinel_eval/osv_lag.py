"""How long npm malware stays installable before an advisory exists (docs/11, baseline
"npm audit / OSV at the package's publish time").

An advisory-based tool can only flag a package after the advisory. This measures that
gap from metadata alone, with no malicious code downloaded:

- advisory time: the earliest timestamp in the OSV ``MAL-`` record (``published`` or any
  source's ``modified_time``), i.e. when any feed first reported it;
- publish time: when the first affected version appeared on npm, from the registry
  ``time`` field, which npm keeps even after replacing the package with a security
  placeholder.

``sample`` draws advisories from the OSV export with a fixed seed; ``resolve`` adds the
registry publish times. Both write committed JSON so the numbers can be rechecked.
"""

import json
import random
import time
import zipfile
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from packsentinel_core.domain import Ecosystem
from packsentinel_core.packages import PackageRef
from packsentinel_worker.npm_registry import NpmRegistry, RegistryError

OSV_EXPORT_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        # OSV origins carry nanoseconds; Python accepts at most microseconds.
        head, _, rest = value.partition(".")
        return datetime.fromisoformat(head + "+00:00") if rest else None


def advisory_time(record: dict[str, Any]) -> datetime | None:
    times = [_time(record.get("published"))]
    origins = (record.get("database_specific") or {}).get("malicious-packages-origins") or []
    times += [_time(o.get("modified_time")) for o in origins if isinstance(o, dict)]
    found = [t for t in times if t is not None]
    return min(found) if found else None


def affected(record: dict[str, Any]) -> tuple[str, list[str]] | None:
    for item in record.get("affected") or []:
        package = item.get("package") or {}
        if package.get("ecosystem") == "npm" and isinstance(package.get("name"), str):
            return package["name"], [str(v) for v in item.get("versions") or []]
    return None


def iter_records(export: Path) -> Iterator[dict[str, Any]]:
    with zipfile.ZipFile(export) as archive:
        for name in archive.namelist():
            if name.startswith("MAL-") and name.endswith(".json"):
                yield json.loads(archive.read(name))


def sample(
    export: Path, *, since: datetime, until: datetime, size: int, seed: int = 0
) -> dict[str, Any]:
    pool = []
    for record in iter_records(export):
        when = advisory_time(record)
        target = affected(record)
        if when is None or target is None or record.get("withdrawn"):
            continue
        if since <= when < until:
            name, versions = target
            pool.append(
                {
                    "id": record["id"],
                    "package": name,
                    "versions": versions,
                    "advisory_time": when.isoformat(),
                }
            )
    pool.sort(key=lambda r: r["id"])
    chosen = random.Random(seed).sample(pool, min(size, len(pool)))  # noqa: S311 - sampling
    return {
        "source": OSV_EXPORT_URL,
        "window": [since.isoformat(), until.isoformat()],
        "population": len(pool),
        "seed": seed,
        "samples": sorted(chosen, key=lambda r: r["id"]),
    }


def first_publish(times: dict[str, Any], versions: list[str]) -> datetime | None:
    """Earliest publish time of the affected versions, or of every real version when the
    advisory lists none. Security placeholders and bookkeeping keys are ignored."""
    real = {
        v: t
        for v, t in times.items()
        if v not in ("created", "modified", "unpublished") and "-security" not in v
    }
    chosen = [real[v] for v in versions if v in real] or list(real.values())
    parsed = [t for t in (_time(x) for x in chosen) if t is not None]
    return min(parsed) if parsed else None


def resolve(
    sampled: dict[str, Any],
    registry: NpmRegistry,
    *,
    workers: int = 4,
    progress: Callable[[str], None] = lambda _: None,
) -> dict[str, Any]:
    def one(item: dict[str, Any]) -> dict[str, Any]:
        packument: dict[str, Any] | None = None
        for attempt in range(3):
            try:
                ref = PackageRef(Ecosystem.NPM, item["package"], "0.0.0")
                packument = registry.get_packument(ref)
                break
            except httpx.TransportError:
                if attempt == 2:
                    return {**item, "published_at": None, "error": "unreachable"}
                time.sleep(2 * (attempt + 1))
            except (RegistryError, ValueError) as exc:
                return {**item, "published_at": None, "error": getattr(exc, "reason", "invalid")}
        assert packument is not None  # noqa: S101 - the loop either breaks or returns
        times = packument.get("time") if isinstance(packument.get("time"), dict) else {}
        published = first_publish(times or {}, item["versions"])
        progress(item["id"])
        return {
            **item,
            "published_at": published.isoformat() if published else None,
            "error": None if published else "no_publish_time",
        }

    with ThreadPoolExecutor(workers) as pool:
        rows = list(pool.map(one, sampled["samples"]))
    return {**sampled, "samples": rows}


@dataclass(frozen=True)
class LagSummary:
    measured: int
    unresolved: int
    negative: int  # advisory before publish: a reused name or a clock quirk; excluded
    hours: list[float]

    def share_within(self, hours: float) -> float:
        return sum(h <= hours for h in self.hours) / len(self.hours) if self.hours else 0.0


def summarize(resolved: dict[str, Any]) -> LagSummary:
    hours, unresolved, negative = [], 0, 0
    for row in resolved["samples"]:
        published, advised = _time(row.get("published_at")), _time(row.get("advisory_time"))
        if published is None or advised is None:
            unresolved += 1
            continue
        lag = (advised - published).total_seconds() / 3600
        if lag < 0:
            negative += 1
            continue
        hours.append(lag)
    return LagSummary(len(hours), unresolved, negative, sorted(hours))
