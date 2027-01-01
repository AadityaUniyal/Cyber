"""Attack fixtures for the safe extractor. Every archive is built in memory and is benign."""

import gzip
import io
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest

from packsentinel_worker.archive import ExtractionLimits, UnsafeArchiveError, safe_extract_tgz

Member = tuple[tarfile.TarInfo, bytes | None]


def regular(name: str, data: bytes = b"x", mode: int = 0o644) -> Member:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    return info, data


def special(name: str, kind: bytes, linkname: str = "") -> Member:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = linkname
    return info, None


def make_tgz(*members: Member, trailing_zeros: int = 0) -> io.BytesIO:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    payload = raw.getvalue() + b"\0" * trailing_zeros
    return io.BytesIO(gzip.compress(payload))


def test_extracts_a_normal_package(tmp_path: Path) -> None:
    archive = make_tgz(
        regular("package/package.json", b'{"name":"demo"}'),
        regular("package/lib/index.js", b"module.exports = 1\n"),
    )
    result = safe_extract_tgz(archive, tmp_path / "out")
    assert [f.path for f in result.files] == ["package/package.json", "package/lib/index.js"]
    assert (tmp_path / "out/package/lib/index.js").read_bytes() == b"module.exports = 1\n"
    assert result.total_bytes == 15 + 19


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("../evil.js", "path_traversal"),
        ("package/../../evil.js", "path_traversal"),
        ("/etc/cron.d/evil", "absolute_path"),
        ("C:/Windows/evil.dll", "absolute_path"),
        ("package\\..\\evil.js", "backslash_in_path"),
        ("package/" + "d/" * 50 + "f.js", "path_too_deep"),
    ],
)
def test_rejects_dangerous_paths(tmp_path: Path, name: str, reason: str) -> None:
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(make_tgz(regular(name)), tmp_path / "out")
    assert err.value.reason == reason
    assert not (tmp_path / "evil.js").exists()


@pytest.mark.parametrize(
    ("member", "reason"),
    [
        (special("package/link", tarfile.SYMTYPE, "/home/user/.ssh/id_rsa"), "link_member"),
        (special("package/hard", tarfile.LNKTYPE, "package/package.json"), "link_member"),
        (special("package/tty", tarfile.CHRTYPE), "special_file"),
        (special("package/disk", tarfile.BLKTYPE), "special_file"),
        (special("package/pipe", tarfile.FIFOTYPE), "special_file"),
    ],
)
def test_rejects_links_and_special_files(tmp_path: Path, member: Member, reason: str) -> None:
    archive = make_tgz(regular("package/package.json"), member)
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(archive, tmp_path / "out")
    assert err.value.reason == reason


def test_symlink_then_write_through_it_is_blocked(tmp_path: Path) -> None:
    """Classic two-step escape: a symlink to a directory, then a file written 'into' it."""
    archive = make_tgz(
        special("package/escape", tarfile.SYMTYPE, str(tmp_path)),
        regular("package/escape/pwned.txt", b"owned"),
    )
    with pytest.raises(UnsafeArchiveError):
        safe_extract_tgz(archive, tmp_path / "out")
    assert not (tmp_path / "pwned.txt").exists()


@pytest.mark.parametrize("second", ["package/index.js", "package/INDEX.js"])
def test_rejects_duplicate_entries(tmp_path: Path, second: str) -> None:
    archive = make_tgz(regular("package/index.js", b"good"), regular(second, b"evil"))
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(archive, tmp_path / "out")
    assert err.value.reason == "duplicate_entry"


def test_oversized_file_is_counted_but_not_written(tmp_path: Path) -> None:
    archive = make_tgz(
        regular("package/index.js", b"module.exports = 1"),
        regular("package/native.node", b"\0" * (2 * 1024 * 1024)),
    )
    limits = ExtractionLimits(max_file_bytes=1024 * 1024)
    result = safe_extract_tgz(archive, tmp_path / "out", limits)
    assert [f.path for f in result.files] == ["package/index.js"]
    assert [(f.path, f.size) for f in result.skipped] == [("package/native.node", 2 * 1024 * 1024)]
    assert not (tmp_path / "out" / "package" / "native.node").exists()
    assert result.total_bytes == 2 * 1024 * 1024 + len(b"module.exports = 1")


def test_gzip_bomb_in_a_skipped_member_still_hits_the_limits(tmp_path: Path) -> None:
    bomb = make_tgz(regular("package/zeros.bin", b"\0" * (4 * 1024 * 1024)))
    assert len(bomb.getvalue()) < 10_000  # 4 MiB compresses to a few KiB
    limits = ExtractionLimits(max_file_bytes=1024 * 1024, max_total_bytes=2 * 1024 * 1024)
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(bomb, tmp_path / "out", limits)
    assert err.value.reason == "archive_too_large"
    streamed = ExtractionLimits(max_file_bytes=1024 * 1024, max_stream_bytes=2 * 1024 * 1024)
    bomb.seek(0)
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(bomb, tmp_path / "out2", streamed)
    assert err.value.reason == "decompression_bomb"


def test_total_size_limit_across_members(tmp_path: Path) -> None:
    members = [regular(f"package/f{i}.bin", b"a" * 600_000) for i in range(4)]
    limits = ExtractionLimits(max_total_bytes=2_000_000)
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(make_tgz(*members), tmp_path / "out", limits)
    assert err.value.reason == "archive_too_large"


def test_stream_limit_catches_padding_outside_members(tmp_path: Path) -> None:
    """Decompressed bytes are capped even when member headers look small."""
    archive = make_tgz(regular("package/a.js"))
    big_padding = make_tgz(regular("package/a.js"), trailing_zeros=300_000)
    limits = ExtractionLimits(max_stream_bytes=100_000)
    safe_extract_tgz(archive, tmp_path / "ok", limits)
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(big_padding, tmp_path / "out", limits)
    assert err.value.reason == "decompression_bomb"


def test_too_many_files(tmp_path: Path) -> None:
    archive = make_tgz(*[regular(f"package/{i}.js") for i in range(11)])
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(archive, tmp_path / "out", ExtractionLimits(max_files=10))
    assert err.value.reason == "too_many_files"


def test_strips_executable_and_setuid_bits(tmp_path: Path) -> None:
    archive = make_tgz(regular("package/bin/run", b"#!/bin/sh\n", mode=0o4755))
    safe_extract_tgz(archive, tmp_path / "out")
    mode = (tmp_path / "out/package/bin/run").stat().st_mode & 0o7777
    assert not mode & 0o4111


@pytest.mark.parametrize(
    "make_bad",
    [
        lambda: io.BytesIO(b"definitely not gzip"),
        lambda: io.BytesIO(gzip.compress(b"not a tar archive at all" * 40)),
        lambda: io.BytesIO(make_tgz(regular("package/a.js", b"x" * 5000)).getvalue()[:-8]),
    ],
)
def test_corrupt_archives_are_rejected(tmp_path: Path, make_bad: Callable[[], io.BytesIO]) -> None:
    with pytest.raises(UnsafeArchiveError) as err:
        safe_extract_tgz(make_bad(), tmp_path / "out")
    assert err.value.reason in {"corrupt_archive", "decompression_bomb"}


def test_partial_output_is_removed_on_failure(tmp_path: Path) -> None:
    archive = make_tgz(regular("package/good.js"), regular("../evil.js"))
    with pytest.raises(UnsafeArchiveError):
        safe_extract_tgz(archive, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_refuses_non_empty_destination(tmp_path: Path) -> None:
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "existing").write_text("x")
    with pytest.raises(ValueError, match="empty"):
        safe_extract_tgz(make_tgz(regular("package/a.js")), tmp_path / "out")
