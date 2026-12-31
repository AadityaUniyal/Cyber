"""Render a scan result for a terminal, for machines (JSON), or as a pull request comment.

Everything shown comes back from the API. Package names are validated before they are
stored, but reasons and finding messages are still escaped for Markdown so a comment can
never be turned into links, images or HTML.
"""

import json
import re
from typing import Any
from urllib.parse import quote

# The GitHub Action finds and updates its earlier comment by this marker.
COMMENT_MARKER = "<!-- packsentinel-scan -->"
MAX_ROWS = 50

ICON = {"allow": "✅", "pending": "⏳", "warn": "⚠️", "error": "❗", "block": "⛔"}
COLOUR = {"allow": "green", "pending": "cyan", "warn": "yellow", "error": "red", "block": "red"}
HEADLINE = {
    "allow": "No risky packages found",
    "pending": "Analysis still running",
    "warn": "Packages need a look",
    "error": "Some packages could not be checked",
    "block": "Blocked: risky packages in this lockfile",
}

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|<>~])")


def clean(text: str) -> str:
    """Drop control characters (terminal escape sequences, bidi overrides, newlines)."""
    return "".join(ch if ch.isprintable() else " " for ch in text)


def md_escape(text: str, limit: int = 200) -> str:
    text = " ".join(clean(text).split())  # no newlines: they would break the table
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return _MD_SPECIAL.sub(r"\\\1", text)


def _ref(item: dict[str, Any]) -> str:
    ref = f"{item['name']}@{item['version']}" if item.get("version") else item["name"]
    return clean(ref)


def _flagged(scan: dict[str, Any]) -> list[dict[str, Any]]:
    return [i for i in scan["items"] if i["verdict"] != "allow"]


def _summary(scan: dict[str, Any]) -> str:
    counts = scan["counts"]
    order = ["block", "error", "warn", "pending", "allow"]
    return ", ".join(f"{counts[v]} {v}" for v in order if counts.get(v))


def report_url(web_url: str, item: dict[str, Any]) -> str | None:
    if not web_url or not item.get("version"):
        return None
    name = "/".join(quote(part, safe="@") for part in item["name"].split("/"))
    return f"{web_url.rstrip('/')}/packages/npm/{name}/{quote(item['version'], safe='')}"


def _via(item: dict[str, Any]) -> str:
    """The dependency chain that installs a transitive package; empty for direct ones."""
    path = item.get("path") or []
    return " > ".join(path) if len(path) > 1 else ""


def render_json(scan: dict[str, Any]) -> str:
    return json.dumps(scan, indent=2, sort_keys=True)


def render_text(scan: dict[str, Any]) -> list[tuple[str, str | None]]:
    """Lines with an optional colour, so the caller decides whether to style them."""
    verdict = scan["verdict"]
    lines: list[tuple[str, str | None]] = [
        (f"{verdict.upper()}: {HEADLINE[verdict]} ({_summary(scan) or 'no packages'})",
         COLOUR[verdict]),
    ]  # fmt: skip
    for item in _flagged(scan):
        dev = " (dev)" if item.get("dev") else ""
        lines.append((f"  [{item['verdict']:<7}] {_ref(item)}{dev}", COLOUR[item["verdict"]]))
        lines.append((f"            {clean(item['reason'])}", None))
        if via := _via(item):
            lines.append((f"            via {clean(via)}", None))
        for f in item.get("findings", []):
            lines.append((f"            - {clean(f['rule_id'])}: {clean(f['message'])}", None))
    return lines


def render_markdown(scan: dict[str, Any], web_url: str = "") -> str:
    verdict = scan["verdict"]
    out = [
        COMMENT_MARKER,
        f"### {ICON[verdict]} PackSentinel: {HEADLINE[verdict]}",
        "",
        f"**{_summary(scan) or 'No packages to check'}** across "
        f"{len(scan['items'])} locked packages.",
    ]
    flagged = _flagged(scan)
    if flagged:
        out += ["", "| | Package | Why | Top finding |", "|---|---|---|---|"]
        for item in flagged[:MAX_ROWS]:
            code = _ref(item)[:120].replace("`", "'")
            name = f"`{code}`" + (" (dev)" if item.get("dev") else "")
            if url := report_url(web_url, item):
                name = f"[{name}]({url})"
            if via := _via(item):
                name += f"<br><sub>via {md_escape(via)}</sub>"
            findings = item.get("findings") or []
            top = (
                md_escape(f"{findings[0]['rule_id']}: {findings[0]['message']}") if findings else ""
            )
            out.append(
                f"| {ICON[item['verdict']]} | {name} | {md_escape(item['reason'])} | {top} |"
            )
        if len(flagged) > MAX_ROWS:
            out.append(f"\n…and {len(flagged) - MAX_ROWS} more. Run `packsentinel scan` locally.")
    policy = scan.get("policy") or {}
    out += [
        "",
        f"<sub>Policy: warn at {policy.get('warn_threshold')}, block at "
        f"{policy.get('block_threshold')}. Scan `{scan['id']}`.</sub>",
    ]
    return "\n".join(out) + "\n"
