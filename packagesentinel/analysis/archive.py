from __future__ import annotations

import re
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath


TEXT_SUFFIXES = {
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json",
    ".toml", ".cfg", ".ini", ".sh", ".bash", ".ps1", ".bat", ".cmd",
    ".yml", ".yaml", ".txt", ".pth", ".html", ".xml", ".md",
}
MAX_FILES = 8000
MAX_TOTAL_UNCOMPRESSED = 35 * 1024 * 1024
MAX_SINGLE_FILE = 2 * 1024 * 1024

# sdist top-level directory: "<name>-<version>" e.g. grpcio-1.86.1/,
# durabletask-1.4.0/. Stripping it makes finding paths comparable across
# versions (otherwise every sdist finding looks newly introduced).
_VERSIONED_TOP_DIR = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]*-\d+(?:\.\d+)*"
    r"(?:[._-]?(?:a|alpha|b|beta|c|rc|dev|post|pre|preview)\.?\d*)?"
    r"(?:\+[A-Za-z0-9.-]+)?$",
    re.IGNORECASE,
)


@dataclass
class SourceFile:
    path: str
    text: str


def _safe_member_name(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return not path.is_absolute() and ".." not in path.parts and "\x00" not in name


def normalize_archive_path(name: str) -> str:
    """Strip a versioned sdist top-level directory from a member path."""
    normalized = name.replace("\\", "/").lstrip("./")
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if len(parts) > 1 and _VERSIONED_TOP_DIR.match(parts[0]):
        parts = parts[1:]
    return "/".join(parts)


def read_archive_text_with_stats(path: str) -> tuple[list[SourceFile], list[str], dict]:
    """Read bounded text files in memory; report what was skipped.

    Binary/non-text files are counted in stats but do not produce warnings
    (every wheel with a .so would otherwise be "incomplete"). Oversized
    text-like files and unsafe paths do produce warnings, because code we
    could not inspect is a genuine completeness gap.
    """
    files: list[SourceFile] = []
    warnings: list[str] = []
    stats = {
        "entries_seen": 0,
        "files_inspected": 0,
        "skipped_binary_files": 0,
        "skipped_oversized_text_files": 0,
        "skipped_oversized_binary_files": 0,
        "unsafe_paths_skipped": 0,
    }
    total = 0
    oversized_text: list[str] = []

    def consider(name: str, size: int, read_raw) -> bool:
        """Returns False when a hard limit stops further inspection."""
        nonlocal total
        stats["entries_seen"] += 1
        if stats["entries_seen"] > MAX_FILES:
            warnings.append("File-count limit reached; some archive entries were not inspected.")
            return False
        if not _safe_member_name(name):
            stats["unsafe_paths_skipped"] += 1
            warnings.append(f"Unsafe archive path skipped: {name[:120]}")
            return True
        suffix = PurePosixPath(name).suffix.lower()
        is_text = suffix in TEXT_SUFFIXES
        if size > MAX_SINGLE_FILE:
            if is_text:
                stats["skipped_oversized_text_files"] += 1
                oversized_text.append(normalize_archive_path(name))
            else:
                stats["skipped_oversized_binary_files"] += 1
                stats["skipped_binary_files"] += 1
            return True
        if not is_text:
            stats["skipped_binary_files"] += 1
            return True
        total += size
        if total > MAX_TOTAL_UNCOMPRESSED:
            warnings.append("Uncompressed-size limit reached; remaining entries were not inspected.")
            return False
        raw = read_raw()
        if raw is None:
            return True
        files.append(SourceFile(normalize_archive_path(name), raw.decode("utf-8", errors="replace")))
        stats["files_inspected"] += 1
        return True

    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    if not consider(info.filename, info.file_size,
                                    lambda info=info: archive.read(info)):
                        break
        else:
            with tarfile.open(path, mode="r:*") as tar_archive:
                for info in tar_archive:
                    if not info.isfile():
                        continue

                    def _read(info=info):
                        stream = tar_archive.extractfile(info)
                        if stream is None:
                            return None
                        raw = stream.read(MAX_SINGLE_FILE + 1)
                        return raw if len(raw) <= MAX_SINGLE_FILE else None

                    if not consider(info.name, info.size, _read):
                        break
    except (OSError, tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        warnings.append(f"Archive inspection was incomplete: {type(exc).__name__}: {exc}")
    if oversized_text:
        warnings.append(
            f"{len(oversized_text)} oversized text file(s) over "
            f"{MAX_SINGLE_FILE // (1024 * 1024)} MiB were not inspected: "
            + ", ".join(oversized_text[:5])
            + (" ..." if len(oversized_text) > 5 else "")
        )
    if not files and not warnings:
        warnings.append("No supported text files were found in the archive.")
    return files, warnings, stats


def read_archive_text(path: str) -> tuple[list[SourceFile], list[str]]:
    """Backward-compatible wrapper returning (files, warnings)."""
    files, warnings, _stats = read_archive_text_with_stats(path)
    return files, warnings
