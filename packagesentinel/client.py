from __future__ import annotations

import os
from pathlib import Path

import requests


class PackageSentinelClient:
    def __init__(self, base_url: str | None = None, token: str | None = None, timeout: int = 720):
        self.base_url = (base_url or os.getenv("PACKAGESENTINEL_API_URL") or "http://127.0.0.1:8765").rstrip("/")
        self.token = token if token is not None else os.getenv("PACKAGESENTINEL_API_TOKEN", "")
        self.timeout = timeout

    @property
    def headers(self):
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def health(self) -> dict:
        response = requests.get(f"{self.base_url}/health", timeout=10)
        response.raise_for_status()
        return response.json()

    def analyze(self, ecosystem: str, package: str, version: str | None = None, run_sandbox: bool = True) -> dict:
        response = requests.post(
            f"{self.base_url}/api/v1/analyze",
            json={"ecosystem": ecosystem, "package": package, "version": version, "run_sandbox": run_sandbox},
            headers=self.headers, timeout=self.timeout,
        )
        response.raise_for_status()
        return response.json()

    def download_pdf(self, report_id: str, destination: Path) -> Path:
        response = requests.get(f"{self.base_url}/api/v1/reports/{report_id}.pdf", headers=self.headers, timeout=60)
        response.raise_for_status()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(response.content)
        return destination

    def list_reports(self, query: str | None = None, limit: int = 200) -> list[dict]:
        params: dict[str, int | str] = {"limit": limit}
        if query:
            params["q"] = query
        response = requests.get(f"{self.base_url}/api/v1/reports", params=params, headers=self.headers, timeout=20)
        response.raise_for_status()
        return response.json()

    def download_json(self, report_id: str, destination: Path) -> Path:
        response = requests.get(f"{self.base_url}/api/v1/reports/{report_id}.json", headers=self.headers, timeout=30)
        response.raise_for_status()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(response.text, encoding="utf-8")
        return destination
