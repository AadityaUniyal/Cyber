import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packsentinel_eval import osv_lag, report


def record(
    id_: str, published: str, origin: str | None = None, versions: tuple[str, ...] = ("1.0.0",)
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": id_,
        "published": published,
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": f"p-{id_.lower()}"},
                "versions": list(versions),
            }
        ],
    }
    if origin:
        data["database_specific"] = {"malicious-packages-origins": [{"modified_time": origin}]}
    return data


def test_advisory_time_takes_earliest_report_and_handles_nanoseconds() -> None:
    r = record("MAL-1", "2026-03-02T00:00:00Z", origin="2026-03-01T10:00:00.123456789Z")
    assert osv_lag.advisory_time(r) == datetime(2026, 3, 1, 10, 0, 0, 123456, tzinfo=UTC)


def test_first_publish_ignores_placeholders_and_prefers_listed_versions() -> None:
    times = {
        "created": "2026-03-05T00:00:00Z",
        "0.0.1-security": "2026-03-05T00:00:00Z",
        "1.0.0": "2026-02-01T00:00:00Z",
        "2.0.0": "2026-02-20T00:00:00Z",
    }
    assert osv_lag.first_publish(times, ["2.0.0"]) == datetime(2026, 2, 20, tzinfo=UTC)
    assert osv_lag.first_publish(times, []) == datetime(2026, 2, 1, tzinfo=UTC)
    assert osv_lag.first_publish({"created": "2026-01-01T00:00:00Z"}, []) is None


def test_sample_filters_window_and_is_reproducible(tmp_path: Path) -> None:
    export = tmp_path / "all.zip"
    with zipfile.ZipFile(export, "w") as z:
        for i in range(10):
            z.writestr(
                f"MAL-{i}.json", json.dumps(record(f"MAL-{i}", f"2026-0{1 + i % 3}-15T00:00:00Z"))
            )
        z.writestr("GHSA-x.json", json.dumps({"id": "GHSA-x"}))
    since, until = datetime(2026, 2, 1, tzinfo=UTC), datetime(2026, 4, 1, tzinfo=UTC)
    first = osv_lag.sample(export, since=since, until=until, size=3)
    assert first == osv_lag.sample(export, since=since, until=until, size=3)
    assert first["population"] == 6 and len(first["samples"]) == 3


def test_summarize_and_report_section() -> None:
    data = {
        "window": ["2026-01-01T00:00:00+00:00", "2026-12-28T00:00:00+00:00"],
        "population": 9,
        "seed": 0,
        "samples": [
            {
                "published_at": "2026-01-01T00:00:00+00:00",
                "advisory_time": "2026-01-01T12:00:00+00:00",
                "versions": ["1.0.0"],
            },
            {
                "published_at": "2026-01-01T00:00:00+00:00",
                "advisory_time": "2026-01-11T00:00:00+00:00",
                "versions": ["1.0.0"],
            },
            {
                "published_at": "2026-01-05T00:00:00+00:00",
                "advisory_time": "2026-01-01T00:00:00+00:00",
                "versions": [],
            },
            {"published_at": None, "advisory_time": "2026-01-01T00:00:00+00:00", "versions": []},
        ],
    }
    s = osv_lag.summarize(data)
    assert (s.measured, s.unresolved, s.negative) == (2, 1, 1)
    assert s.hours == [12.0, 240.0]
    assert s.share_within(24) == 0.5
    text = "\n".join(report._osv_lag_section(data))
    assert "| measured | 2 | 2 |" in text and "| within 1 day | 50.0% | 50.0% |" in text
