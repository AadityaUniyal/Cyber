"""Safe extraction of untrusted ``.tgz`` package archives (threat model T3, T4).

We never call ``tarfile.extractall``. Instead each member is checked and written by
hand, so that a malicious archive cannot:

* write outside the destination (``../``, absolute paths, drive letters, backslashes);
* plant symlinks, hard links, devices or FIFOs;
* overwrite a file it already wrote (duplicate entries);
* exhaust disk or memory (decompression bombs, huge or very many files);
* set executable or setuid bits.

Any violation raises :class:`UnsafeArchiveError` and the partial output is removed.
An archive that trips these checks is itself a strong signal that a package is hostile.

A single file over ``max_file_bytes`` is not a violation: native binaries (for example
``@next/swc-*``, over 100 MB) are normal. It is counted toward the total and stream limits
but not written, and listed in ``skipped``; the rules would not scan it anyway (they stop
at 2 MB), so analysis reports itself as truncated instead of failing.
"""

import gzip
import io
import shutil
import tarfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, BinaryIO, cast

_COPY_CHUNK = 64 * 1024


class UnsafeArchiveError(Exception):
    """The archive violates a safety rule. ``reason`` is a stable machine-readable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class ExtractionLimits:
    max_total_bytes: int = 200 * 1024 * 1024  # sum of decompressed member sizes
    max_stream_bytes: int = 256 * 1024 * 1024  # decompressed bytes read from gzip, incl. padding
    max_file_bytes: int = 50 * 1024 * 1024
    max_files: int = 20_000
    max_path_length: int = 1024
    max_path_depth: int = 40


@dataclass(frozen=True)
class ExtractedFile:
    path: str  # POSIX path relative to the extraction root
    size: int


@dataclass
class ExtractionResult:
    root: Path
    files: list[ExtractedFile] = field(default_factory=list)
    skipped: list[ExtractedFile] = field(default_factory=list)  # over max_file_bytes, not written

    @property
    def total_bytes(self) -> int:
        return sum(f.size for f in self.files) + sum(f.size for f in self.skipped)


class _LimitedReader(io.RawIOBase):
    """Counts bytes read from a stream and aborts once a limit is exceeded."""

    def __init__(self, inner: BinaryIO, limit: int) -> None:
        self._inner = inner
        self._limit = limit
        self.consumed = 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: memoryview) -> int:  # type: ignore[override]
        data = self._inner.read(len(buffer))
        self.consumed += len(data)
        if self.consumed > self._limit:
            raise UnsafeArchiveError("decompression_bomb", f"stream exceeds {self._limit} bytes")
        buffer[: len(data)] = data
        return len(data)


def _safe_relative_path(name: str, limits: ExtractionLimits) -> PurePosixPath:
    if not name or "\x00" in name:
        raise UnsafeArchiveError("invalid_name", repr(name[:80]))
    if len(name) > limits.max_path_length:
        raise UnsafeArchiveError("path_too_long", name[:80])
    if "\\" in name:
        raise UnsafeArchiveError("backslash_in_path", name[:200])
    path = PurePosixPath(name)
    if path.is_absolute() or (path.parts and path.parts[0].endswith(":")):
        raise UnsafeArchiveError("absolute_path", name[:200])
    parts = [p for p in path.parts if p not in ("", ".")]
    if ".." in parts:
        raise UnsafeArchiveError("path_traversal", name[:200])
    if not parts:
        raise UnsafeArchiveError("invalid_name", repr(name[:80]))
    if len(parts) > limits.max_path_depth:
        raise UnsafeArchiveError("path_too_deep", name[:200])
    return PurePosixPath(*parts)


def safe_extract_tgz(
    archive: IO[bytes], destination: Path, limits: ExtractionLimits | None = None
) -> ExtractionResult:
    """Extract a gzip-compressed tarball into ``destination`` (which must be empty or absent)."""
    limits = limits or ExtractionLimits()
    destination.mkdir(parents=True, exist_ok=True)
    if any(destination.iterdir()):
        raise ValueError("destination must be empty")
    root = destination.resolve()
    result = ExtractionResult(root=root)
    seen: set[str] = set()
    total = 0  # running sum: result.total_bytes would make the loop quadratic
    checked_dirs: set[Path] = {root}  # directories already created and verified

    try:
        gz = cast(BinaryIO, gzip.GzipFile(fileobj=archive, mode="rb"))
        stream = io.BufferedReader(_LimitedReader(gz, limits.max_stream_bytes))
        # "r|" = streaming mode: members are read strictly in order, no seeking.
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                rel = _safe_relative_path(member.name, limits)
                key = rel.as_posix().casefold()  # treat case-insensitive collisions as duplicates

                if member.isdir():
                    (root / rel).mkdir(parents=True, exist_ok=True)
                    continue
                if member.issym() or member.islnk():
                    raise UnsafeArchiveError("link_member", f"{rel} -> {member.linkname[:200]}")
                if not member.isfile():
                    raise UnsafeArchiveError("special_file", f"{rel} (type {member.type!r})")
                if key in seen:
                    raise UnsafeArchiveError("duplicate_entry", str(rel))
                if len(result.files) + len(result.skipped) >= limits.max_files:
                    raise UnsafeArchiveError("too_many_files", f"> {limits.max_files}")
                if total + member.size > limits.max_total_bytes:
                    raise UnsafeArchiveError("archive_too_large", f"> {limits.max_total_bytes}")
                if member.size > limits.max_file_bytes:
                    # Not written; tarfile reads past it, still under the stream limit.
                    seen.add(key)
                    total += member.size
                    result.skipped.append(ExtractedFile(rel.as_posix(), member.size))
                    continue

                target = root / rel
                parent = target.parent
                if parent not in checked_dirs:
                    # Resolve once per directory, not per file: links are refused above, so
                    # a directory verified here cannot be redirected later in the archive.
                    parent.mkdir(parents=True, exist_ok=True)
                    resolved = parent.resolve()
                    if resolved != parent or not resolved.is_relative_to(root):
                        raise UnsafeArchiveError("path_traversal", str(rel))
                    if parent.is_symlink():
                        raise UnsafeArchiveError("path_traversal", str(rel))
                    checked_dirs.add(parent)

                source = tar.extractfile(member)
                if source is None:  # pragma: no cover - isfile() members always have data
                    raise UnsafeArchiveError("special_file", str(rel))
                written = 0
                # "xb" refuses to overwrite anything that already exists.
                with source, open(target, "xb") as out:
                    while chunk := source.read(_COPY_CHUNK):
                        written += len(chunk)
                        if written > member.size:
                            raise UnsafeArchiveError("size_mismatch", str(rel))
                        out.write(chunk)
                target.chmod(0o644)  # never keep executable or setuid bits
                seen.add(key)
                total += written
                result.files.append(ExtractedFile(rel.as_posix(), written))
        # Tar stops at its end-of-archive marker. Read the rest of the gzip stream so that
        # the CRC is verified (truncation/corruption) and trailing padding counts toward
        # the decompression limit.
        while stream.read(_COPY_CHUNK):
            pass
    except UnsafeArchiveError:
        shutil.rmtree(root, ignore_errors=True)
        raise
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, OSError) as exc:
        shutil.rmtree(root, ignore_errors=True)
        raise UnsafeArchiveError("corrupt_archive", exc.__class__.__name__) from exc
    return result
