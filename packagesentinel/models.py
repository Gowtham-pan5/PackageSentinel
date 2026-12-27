from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, ValidationInfo, field_validator

Ecosystem = Literal["pypi", "npm"]


class AnalyzeRequest(BaseModel):
    ecosystem: Ecosystem
    package: str = Field(min_length=1, max_length=214)
    version: str | None = Field(default=None, max_length=100)
    run_sandbox: bool = True

    @field_validator("package")
    @classmethod
    def safe_package_name(cls, value: str, info: ValidationInfo) -> str:
        value = value.strip()
        if not value or any(ch in value for ch in "\\\x00\r\n") or any(ch.isspace() for ch in value):
            raise ValueError("Invalid package name")
        ecosystem = info.data.get("ecosystem")
        if ecosystem == "npm" and "/" in value:
            # npm scoped package names use exactly the form @scope/package.
            if not value.startswith("@") or value.count("/") != 1:
                raise ValueError("Invalid scoped npm package name")
            scope, name = value[1:].split("/", 1)
            if not scope or not name or "@" in scope or "@" in name:
                raise ValueError("Invalid scoped npm package name")
        elif "/" in value:
            raise ValueError("Package names must not contain path separators")
        return value


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid4())[:8])
    rule_id: str
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    confidence: Literal["high", "medium", "low"]
    description: str
    potential_impact: str
    file_path: str
    line_number: int | None = None
    code_snippet: str = ""
    introduced_in_candidate: bool = True
    source: Literal["static", "runtime", "metadata"] = "static"
    score: int = 0


class RuntimeEvent(BaseModel):
    event_type: str
    pid: int | None = None
    process: str = ""
    target: str = ""
    raw: str = ""


class DependencyRecord(BaseModel):
    """One row of the dependency inventory. Populated by the engine only from
    results it actually produced; the desktop UI must not fabricate rows."""

    package: str
    version: str
    ecosystem: Ecosystem | None = None
    parent: str | None = None  # None/"" means a direct (root) dependency
    analysis_status: Literal["complete", "partial", "not_analyzed"] = "not_analyzed"
    findings_count: int = 0
    verdict: Literal["ALLOW", "REVIEW", "BLOCK", "INCOMPLETE"] = "INCOMPLETE"


class AnalyzeResponse(BaseModel):
    report_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    ecosystem: Ecosystem
    package: str
    previous_version: str | None = None
    candidate_version: str
    previous_sha256: str | None = None
    candidate_sha256: str | None = None
    # INCOMPLETE must be returned whenever required evidence is missing rather
    # than guessing ALLOW/REVIEW/BLOCK from partial data (see risk_engine.py).
    decision: Literal["ALLOW", "REVIEW", "BLOCK", "INCOMPLETE"]
    risk_score: int
    risk_label: str
    analysis_complete: bool
    completeness: dict[str, Any] = Field(default_factory=dict)
    dependency_changes: dict[str, Any] = Field(default_factory=dict)
    dependency_inventory: list[DependencyRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    runtime: dict[str, Any] = Field(default_factory=dict)
    summary: str
    limitations: list[str] = Field(default_factory=list)
    pdf_filename: str | None = None
