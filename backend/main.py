"""FastAPI entry point: POST /scan, GET /reports/{id}."""
from fastapi import FastAPI
from pydantic import BaseModel

from backend.registry.version_pairer import pair_versions
from backend.static_analysis.static_diff import run_static_diff
from backend.sandbox.sandbox_controller import run_paired_install
from backend.sandbox.runtime_diff import diff_runtime
from backend.detection.risk_engine import score
from backend.evidence.report_generator import build_report

app = FastAPI(title="PackageSentinel")


class ScanRequest(BaseModel):
    ecosystem: str  # "npm" | "pypi"
    package: str
    version: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def scan(req: ScanRequest):
    candidate, previous = pair_versions(req.ecosystem, req.package, req.version)
    static = run_static_diff(req.ecosystem, candidate, previous)
    runtime = diff_runtime(*run_paired_install(req.ecosystem, candidate, previous))
    verdict = score(static, runtime)
    return build_report(req, static, runtime, verdict)
