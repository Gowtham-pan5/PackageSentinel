from __future__ import annotations

import io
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


@dataclass
class SourceFile:
    path: str
    text: str


def _safe_member_name(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return not path.is_absolute() and ".." not in path.parts and "\x00" not in name


def read_archive_text(path: str) -> tuple[list[SourceFile], list[str]]:
    """Read a bounded set of text files without extracting the archive to disk."""
    files: list[SourceFile] = []
    warnings: list[str] = []
    total = 0
    count = 0
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    count += 1
                    if count > MAX_FILES:
                        warnings.append("File-count limit reached; some archive entries were not inspected.")
                        break
                    if not _safe_member_name(info.filename):
                        warnings.append(f"Unsafe archive path skipped: {info.filename[:120]}")
                        continue
                    suffix = PurePosixPath(info.filename).suffix.lower()
                    if suffix not in TEXT_SUFFIXES or info.file_size > MAX_SINGLE_FILE:
                        continue
                    total += info.file_size
                    if total > MAX_TOTAL_UNCOMPRESSED:
                        warnings.append("Uncompressed-size limit reached; remaining entries were not inspected.")
                        break
                    raw = archive.read(info)
                    files.append(SourceFile(info.filename, raw.decode("utf-8", errors="replace")))
        else:
            with tarfile.open(path, mode="r:*") as archive:
                for info in archive:
                    if not info.isfile():
                        continue
                    count += 1
                    if count > MAX_FILES:
                        warnings.append("File-count limit reached; some archive entries were not inspected.")
                        break
                    if not _safe_member_name(info.name):
                        warnings.append(f"Unsafe archive path skipped: {info.name[:120]}")
                        continue
                    suffix = PurePosixPath(info.name).suffix.lower()
                    if suffix not in TEXT_SUFFIXES or info.size > MAX_SINGLE_FILE:
                        continue
                    total += info.size
                    if total > MAX_TOTAL_UNCOMPRESSED:
                        warnings.append("Uncompressed-size limit reached; remaining entries were not inspected.")
                        break
                    stream = archive.extractfile(info)
                    if stream is None:
                        continue
                    raw = stream.read(MAX_SINGLE_FILE + 1)
                    if len(raw) <= MAX_SINGLE_FILE:
                        files.append(SourceFile(info.name, raw.decode("utf-8", errors="replace")))
    except (OSError, tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        warnings.append(f"Archive inspection was incomplete: {type(exc).__name__}: {exc}")
    if not files and not warnings:
        warnings.append("No supported text files were found in the archive.")
    return files, warnings
