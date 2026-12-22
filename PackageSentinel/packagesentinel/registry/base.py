from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ReleaseArtifact:
    ecosystem: str
    package: str
    version: str
    url: str
    filename: str
    sha256: str | None = None
    hash_verified: bool = False
    expected_integrity: str | None = None
    dependencies: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    local_path: Path | None = None


@dataclass
class ReleasePair:
    previous: ReleaseArtifact | None
    candidate: ReleaseArtifact
    previous_label: str = "unknown"


class RegistryError(RuntimeError):
    pass
