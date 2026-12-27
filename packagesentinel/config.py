from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    api_host: str = os.getenv("PACKAGESENTINEL_API_HOST", "127.0.0.1")
    api_port: int = int(os.getenv("PACKAGESENTINEL_API_PORT", "8765"))
    data_dir: Path = Path(os.getenv("PACKAGESENTINEL_DATA_DIR", "./runtime-data"))
    api_token: str = os.getenv("PACKAGESENTINEL_API_TOKEN", "")
    docker_image: str = os.getenv("PACKAGESENTINEL_DOCKER_IMAGE", "packagesentinel-sandbox:latest")
    enable_sandbox: bool = os.getenv("PACKAGESENTINEL_ENABLE_SANDBOX", "true").lower() == "true"
    enable_bpftrace: bool = os.getenv("PACKAGESENTINEL_BPFTRACE", "true").lower() == "true"
    max_archive_bytes: int = int(os.getenv("PACKAGESENTINEL_MAX_ARCHIVE_MB", "80")) * 1024 * 1024
    request_timeout: int = int(os.getenv("PACKAGESENTINEL_REQUEST_TIMEOUT", "25"))

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    def ensure_dirs(self) -> None:
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
