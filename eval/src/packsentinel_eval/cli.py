"""packsentinel-eval: freeze datasets, fetch tarballs, score, and write the report.

packsentinel-eval freeze-popular   # resolve names to exact versions (network)
packsentinel-eval fetch            # download tarballs into the cache (network)
packsentinel-eval run              # score everything offline
packsentinel-eval report           # write eval/REPORT.md from the results
"""

import argparse
import itertools
import json
import subprocess
import sys
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import yaml

from packsentinel_eval import external, guarddog, osv_lag, popular, synthetic
from packsentinel_eval.harness import read_results, run, write_results
from packsentinel_eval.report import load_notes, write_report
from packsentinel_eval.samples import Sample
from packsentinel_rules import ENGINE_VERSION, load_ruleset
from packsentinel_worker.npm_registry import NpmRegistry

EVAL_DIR = Path("eval")
DEFAULT_CACHE = Path.home() / ".cache" / "packsentinel-eval"


def _registry() -> NpmRegistry:
    timeout = httpx.Timeout(60.0, connect=10.0)
    return NpmRegistry(httpx.Client(timeout=timeout, follow_redirects=False))


def cmd_freeze(args: argparse.Namespace) -> int:
    names = popular.read_names(args.names)[: args.top]
    manifest = popular.freeze(names, _registry(), source=args.source)
    popular.write_manifest(manifest, args.manifest)
    print(f"{len(manifest['entries'])} packages frozen, {len(manifest['skipped'])} skipped")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    manifest = popular.read_manifest(args.manifest)
    failed = popular.fetch(manifest, _registry(), args.cache, progress=lambda s: print(s))
    for line in failed:
        print(f"failed: {line}", file=sys.stderr)
    return 1 if failed else 0


def _samples(args: argparse.Namespace) -> Iterator[Sample]:
    yield from synthetic.load(args.synthetic)
    yield from popular.load(popular.read_manifest(args.manifest), args.cache)
    if args.external:
        yield from external.load(args.external)


def cmd_run(args: argparse.Namespace) -> int:
    ruleset = load_ruleset()
    frozen = args.frozen.read_text(encoding="utf-8").strip() if args.frozen.exists() else None
    if frozen != ruleset.hash and not args.allow_unfrozen:
        print(
            f"ruleset {ruleset.hash} is not the frozen one ({frozen}); pass --allow-unfrozen "
            "for exploratory numbers",
            file=sys.stderr,
        )
        return 2
    samples = _samples(args)
    if args.limit:
        samples = itertools.islice(samples, args.limit)
    args.out.mkdir(parents=True, exist_ok=True)
    count = write_results(run(samples, ruleset), args.out / "results.jsonl")
    manifest = popular.read_manifest(args.manifest)
    meta = {
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "engine_version": ENGINE_VERSION,
        "ruleset_hash": ruleset.hash,
        "frozen_ruleset": frozen,
        "popular_frozen_at": manifest["frozen_at"],
        "popular_source": manifest["source"],
        "samples": count,
    }
    (args.out / "run.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    print(f"{count} samples scored -> {args.out}")
    return 0


def cmd_osv_sample(args: argparse.Namespace) -> int:
    since = datetime.fromisoformat(args.since).replace(tzinfo=UTC)
    until = datetime.fromisoformat(args.until).replace(tzinfo=UTC)
    sampled = osv_lag.sample(args.export, since=since, until=until, size=args.size)
    resolved = osv_lag.resolve(sampled, _registry())
    args.out.write_text(json.dumps(resolved, indent=1) + "\n", encoding="utf-8", newline="\n")
    summary = osv_lag.summarize(resolved)
    print(
        f"{summary.measured} measured of {len(resolved['samples'])} "
        f"(population {resolved['population']}) -> {args.out}"
    )
    return 0


def cmd_guarddog(args: argparse.Namespace) -> int:
    def docker(*cmd: str) -> str:
        return subprocess.run(  # noqa: S603 - fixed executable, arguments built here
            ["docker", *cmd],  # noqa: S607 - docker from PATH on the eval machine
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    ref = docker("image", "inspect", args.image, "--format", "{{index .RepoDigests 0}}")
    version = docker("run", "--rm", "--network", "none", ref, "--version").splitlines()[-1]
    items = list(guarddog.targets(popular.read_manifest(args.manifest), args.cache))
    if args.limit:
        items = items[: args.limit]
    samples = guarddog.scan(items, args.cache, image=ref)
    guarddog.write(samples, ref, version, args.out)
    s = guarddog.summarize({"samples": samples})
    print(f"GuardDog {version}: {s.any_issue}/{s.scanned} with findings, {s.errors} errors")
    print(f"-> {args.out}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    results = read_results(args.results / "results.jsonl")
    meta: dict[str, Any] = json.loads((args.results / "run.json").read_text(encoding="utf-8"))
    context = (
        yaml.safe_load(args.context.read_text(encoding="utf-8")) if args.context.exists() else {}
    )
    extra: dict[str, Any] = {}
    if args.osv_lag.exists():
        extra["osv_lag"] = json.loads(args.osv_lag.read_text(encoding="utf-8"))
    if args.guarddog.exists():
        extra["guarddog"] = json.loads(args.guarddog.read_text(encoding="utf-8"))
    write_report(results, {**meta, **(context or {}), **extra}, load_notes(args.notes), args.out)
    print(f"wrote {args.out}")
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="packsentinel-eval",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="command", required=True)
    manifest = EVAL_DIR / "datasets" / "popular.json"

    f = sub.add_parser("freeze-popular", help="resolve the popular set to exact versions")
    f.add_argument("--names", type=Path, default=EVAL_DIR / "datasets" / "popular-names.txt")
    f.add_argument("--top", type=int, default=500)
    f.add_argument("--source", required=True, help="where the names came from, for the report")
    f.add_argument("--manifest", type=Path, default=manifest)
    f.set_defaults(func=cmd_freeze)

    g = sub.add_parser("fetch", help="download the frozen tarballs into the cache")
    g.add_argument("--manifest", type=Path, default=manifest)
    g.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    g.set_defaults(func=cmd_fetch)

    r = sub.add_parser("run", help="score every sample offline")
    r.add_argument("--manifest", type=Path, default=manifest)
    r.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    r.add_argument("--synthetic", type=Path, default=EVAL_DIR / "fixtures" / "synthetic")
    r.add_argument("--external", type=Path, help="isolated host only: real samples directory")
    r.add_argument("--frozen", type=Path, default=EVAL_DIR / "datasets" / "ruleset.lock")
    r.add_argument("--allow-unfrozen", action="store_true")
    r.add_argument("--limit", type=int, default=0)
    r.add_argument("--out", type=Path, default=EVAL_DIR / "results")
    r.set_defaults(func=cmd_run)

    o = sub.add_parser("osv-sample", help="sample OSV MAL- advisories and measure their lag")
    o.add_argument(
        "--export", type=Path, required=True, help=f"local copy of {osv_lag.OSV_EXPORT_URL}"
    )
    o.add_argument("--since", required=True, help="advisory window start, YYYY-MM-DD")
    o.add_argument("--until", required=True, help="advisory window end (exclusive)")
    o.add_argument("--size", type=int, default=1000)
    o.add_argument("--out", type=Path, default=EVAL_DIR / "datasets" / "osv-mal-lag.json")
    o.set_defaults(func=cmd_osv_sample)

    gd = sub.add_parser("guarddog", help="run the GuardDog baseline on the popular set")
    gd.add_argument("--manifest", type=Path, default=manifest)
    gd.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    gd.add_argument("--image", default=guarddog.IMAGE)
    gd.add_argument("--limit", type=int, default=0)
    gd.add_argument("--out", type=Path, default=EVAL_DIR / "datasets" / "guarddog-benign.json")
    gd.set_defaults(func=cmd_guarddog)

    w = sub.add_parser("report", help="write the Markdown report")
    w.add_argument("--results", type=Path, default=EVAL_DIR / "results")
    w.add_argument("--notes", type=Path, default=EVAL_DIR / "failure-notes.yaml")
    w.add_argument("--context", type=Path, default=EVAL_DIR / "report-context.yaml")
    w.add_argument("--osv-lag", type=Path, default=EVAL_DIR / "datasets" / "osv-mal-lag.json")
    w.add_argument("--guarddog", type=Path, default=EVAL_DIR / "datasets" / "guarddog-benign.json")
    w.add_argument("--out", type=Path, default=EVAL_DIR / "REPORT.md")
    w.set_defaults(func=cmd_report)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
