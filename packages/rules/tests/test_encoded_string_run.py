"""static.encoded_string_run: escaped text is suspicious, escaped character tables are not."""

from packsentinel_rules.testing import RULESET, contents

TEXT = "Long encoded string (hides readable text)"
BINARY = "Long encoded string (binary data)"


def hex_escape(data: bytes) -> str:
    return "".join(f"\\x{b:02x}" for b in data)


def run(js: str) -> list[tuple[float, str]]:
    pkg = contents({"name": "demo"}, **{"index.js": js})
    return [(f.confidence, f.message) for f in RULESET.run(pkg, only=["static.encoded_string_run"])]


def test_hidden_ascii_text_is_reported() -> None:
    url = b"https://example.invalid/collect?token="
    assert run(f'const u = "{hex_escape(url)}";') == [(1.0, TEXT)]


def test_codepage_table_is_ignored() -> None:
    # mac_roman upper half, as font and iconv libraries ship it
    table = bytes.fromhex("c4c5c7c9d1d6dce1e0e2e4e3e5e7e9e8eaebedeceeeff1f3")
    assert run(f'const t = "{hex_escape(table)}";') == []


def test_binary_bytes_are_reported_at_lower_confidence() -> None:
    payload = bytes((i * 73 + 11) % 256 for i in range(40))  # like an encrypted blob
    assert run(f'const p = "{hex_escape(payload)}";') == [(0.5, BINARY)]


def test_unicode_escapes_are_decoded_too() -> None:
    text = "".join(f"\\u00{ord(c):02x}" for c in "require('child_process')")
    assert run(f'const s = "{text}";') == [(1.0, TEXT)]


def test_char_codes_are_decoded() -> None:
    codes = ", ".join(str(b) for b in b"https://example.invalid/x")
    assert run(f"const s = String.fromCharCode({codes});") == [(1.0, TEXT)]
