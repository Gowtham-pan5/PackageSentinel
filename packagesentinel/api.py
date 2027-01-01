from __future__ import annotations

import logging
import re
import time
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse

from packagesentinel.analysis.engine import AnalysisEngine
from packagesentinel.config import settings
from packagesentinel.models import AnalyzeRequest
from packagesentinel.storage.db import EvidenceStore

app = FastAPI(
    title="PackageSentinel Analysis API",
    version="0.1.0",
    description="Research prototype API. Run only on a dedicated Linux analysis worker.",
)
engine = AnalysisEngine()
store = EvidenceStore(settings.data_dir / "evidence.sqlite3")
logger = logging.getLogger("packagesentinel.api")
_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@app.middleware("http")
async def correlation_and_logging(request: Request, call_next):
    incoming = request.headers.get("X-Correlation-ID", "")
    correlation_id = incoming if _CORRELATION_RE.match(incoming) else uuid4().hex
    request.state.correlation_id = correlation_id
    started = time.monotonic()
    response = await call_next(request)
    response.headers["X-Correlation-ID"] = correlation_id
    logger.info("request correlation_id=%s method=%s path=%s status=%s duration_ms=%d",
                correlation_id, request.method, request.url.path,
                response.status_code, int((time.monotonic() - started) * 1000))
    return response


def _authorize(request: Request, authorization: str | None) -> None:
    token = settings.api_token.strip()
    if token:
        if authorization != f"Bearer {token}":
            raise HTTPException(status_code=401, detail="Missing or invalid bearer token")
        return
    # No token is accepted only for loopback development. Never expose an unauthenticated worker.
    host = request.client.host if request.client else ""
    if settings.api_host not in ("127.0.0.1", "localhost", "::1") or host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=403, detail="Configure PACKAGESENTINEL_API_TOKEN before remote access")


@app.get("/health")
def health():
    import platform
    import shutil
    return {
        "status": "ok",
        "service": "PackageSentinel Analysis API",
        "platform": platform.platform(),
        "docker_available": bool(shutil.which("docker")),
        "bpftrace_available": bool(shutil.which("bpftrace")),
        "sandbox_image": settings.docker_image,
        "sandbox_enabled": settings.enable_sandbox,
        "install_protection": __import__("packagesentinel.gate", fromlist=["protection_status"]).protection_status(),
    }


@app.post("/api/v1/analyze")
def analyze(payload: AnalyzeRequest, request: Request, authorization: str | None = Header(default=None)):
    _authorize(request, authorization)
    try:
        return engine.analyze(payload)
    except Exception as exc:
        # Never leak exception text, stack traces or local paths to clients;
        # log the detail server-side under the correlation ID instead.
        correlation_id = getattr(request.state, "correlation_id", uuid4().hex)
        logger.exception("analysis failed correlation_id=%s", correlation_id)
        raise HTTPException(status_code=502, detail={
            "message": "Analysis failed",
            "correlation_id": correlation_id,
        }) from exc


@app.get("/api/v1/reports")
def list_reports(request: Request, q: str | None = None, limit: int = 200,
                  authorization: str | None = Header(default=None)):
    _authorize(request, authorization)
    return store.list_recent(limit=min(limit, 1000), query=q)


@app.get("/api/v1/reports/{report_id}.json")
def report_json(report_id: str, request: Request, authorization: str | None = Header(default=None)):
    _authorize(request, authorization)
    report = store.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@app.get("/api/v1/reports/{report_id}.pdf")
def report_pdf(report_id: str, request: Request, authorization: str | None = Header(default=None)):
    _authorize(request, authorization)
    report = store.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    filename = report.get("pdf_filename")
    if not filename or Path(filename).name != filename:
        raise HTTPException(status_code=404, detail="PDF report not found")
    path = settings.reports_dir / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="PDF report file is missing")
    return FileResponse(path, media_type="application/pdf", filename=filename)
