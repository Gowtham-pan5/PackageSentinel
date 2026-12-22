from __future__ import annotations

import json
import sqlite3
from pathlib import Path


class EvidenceStore:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            con.execute("""
                CREATE TABLE IF NOT EXISTS analyses (
                    report_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    package TEXT NOT NULL,
                    candidate_version TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                )
            """)

    def _connect(self):
        return sqlite3.connect(self.path)

    def save(self, report: dict) -> None:
        with self._connect() as con:
            con.execute(
                "INSERT OR REPLACE INTO analyses VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (report["report_id"], report["created_at"], report["ecosystem"], report["package"],
                 report["candidate_version"], report["decision"], report["risk_score"],
                 json.dumps(report, ensure_ascii=False)),
            )

    def get(self, report_id: str) -> dict | None:
        with self._connect() as con:
            row = con.execute("SELECT report_json FROM analyses WHERE report_id=?", (report_id,)).fetchone()
        return json.loads(row[0]) if row else None
