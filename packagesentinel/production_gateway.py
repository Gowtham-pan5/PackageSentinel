"""Tenant-scoped scan gateway with real background job execution.

Honesty boundary: jobs run in-process via the existing AnalysisEngine
(static analysis by default, ``run_sandbox=False``). No Firecracker
microVM is launched by this code; the isolation block in every response
says so explicitly instead of claiming a VM exists. API keys are loaded
from the environment (hashed), never hard-coded; a demo key exists only
behind an explicit opt-in flag for local testing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, field_validator


@dataclass(frozen=True)
class TenantPrincipal:
    tenant_id: str
    role: str  # "admin" | "scanner" | "readonly"


def load_tenant_registry() -> Dict[str, TenantPrincipal]:
    """Hashed API keys from PACKAGESENTINEL_TENANT_KEYS_JSON.

    Format: {"<sha256-hex>": {"tenant_id": "...", "role": "scanner"}}
    (or ["tenant-id", "role"]). In production, inject this from KMS/Vault.
    The demo key is registered only with PACKAGESENTINEL_ENABLE_DEMO_KEY=1.
    """
    registry: Dict[str, TenantPrincipal] = {}
    raw = os.environ.get("PACKAGESENTINEL_TENANT_KEYS_JSON", "")
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {}
        if isinstance(parsed, dict):
            for digest, value in parsed.items():
                try:
                    if isinstance(value, dict):
                        principal = TenantPrincipal(str(value["tenant_id"]), str(value.get("role", "scanner")))
                    else:
                        principal = TenantPrincipal(str(value[0]), str(value[1]) if len(value) > 1 else "scanner")
                except (KeyError, IndexError, TypeError):
                    continue
                registry[str(digest).lower()] = principal
    if os.environ.get("PACKAGESENTINEL_ENABLE_DEMO_KEY") == "1":
        registry[hashlib.sha256(b"ps_live_demo_tenant_a").hexdigest()] = TenantPrincipal(
            "tenant-alpha", "scanner"
        )
    return registry


TENANT_KEY_REGISTRY: Dict[str, TenantPrincipal] = load_tenant_registry()


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(self, tenant_id: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            timestamps = [t for t in self._hits.get(tenant_id, []) if t > cutoff]
            if len(timestamps) >= self.max_requests:
                self._hits[tenant_id] = timestamps
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Tenant rate limit exceeded",
                )
            timestamps.append(now)
            self._hits[tenant_id] = timestamps


class TamperEvidentAuditLogger:
    """Append-only SHA-256 hash-chained JSONL audit log (thread-safe, fsync)."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev_hash = self._recover_last_hash()

    def _recover_last_hash(self) -> str:
        if not self.log_path.exists():
            return "0" * 64
        last_line = ""
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        if not last_line:
            return "0" * 64
        try:
            return json.loads(last_line).get("entry_hash", "0" * 64)
        except ValueError:
            return "0" * 64

    def record(self, tenant_id: str, action: str, resource_id: str, outcome: str) -> None:
        with self._lock:
            payload = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tenant_id": tenant_id,
                "action": action,
                "resource_id": resource_id,
                "outcome": outcome,
                "prev_hash": self._prev_hash,
            }
            canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
            entry_hash = hashlib.sha256(canonical).hexdigest()
            payload["entry_hash"] = entry_hash
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._prev_hash = entry_hash

    @staticmethod
    def verify_chain(log_path: Path) -> bool:
        prev = "0" * 64
        path = Path(log_path)
        if not path.exists():
            return True
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                entry = json.loads(line)
                if entry.get("prev_hash") != prev:
                    return False
                payload = {k: v for k, v in entry.items() if k != "entry_hash"}
                canonical = json.dumps(payload, sort_keys=True).encode("utf-8")
                if hashlib.sha256(canonical).hexdigest() != entry.get("entry_hash"):
                    return False
                prev = entry["entry_hash"]
        return True


class EphemeralMicroVMOrchestrator:
    """Reports isolation honestly.

    This code does not launch Firecracker (or any VM). It checks whether
    the host *could* and always reports ``sandbox-fallback`` with
    ``vm_created=False`` until a real dispatcher is wired in.
    """

    def availability(self) -> Dict[str, Any]:
        return {
            "firecracker_available": shutil.which("firecracker") is not None,
            "kvm_available": Path("/dev/kvm").exists(),
        }

    def provision_and_dispatch(self, tenant_id: str, job_id: str, package_spec: str) -> Dict[str, Any]:
        avail = self.availability()
        return {
            "isolation": "sandbox-fallback",
            "vm_created": False,
            "vm_id": None,
            "execution": "in-process-engine",
            "firecracker_available": avail["firecracker_available"],
            "kvm_available": avail["kvm_available"],
            "reason": (
                "No microVM dispatcher is wired in; scan runs in-process. "
                "Untrusted install execution still requires the disposable "
                "Linux worker sandbox."
            ),
            "package_spec": package_spec,
        }


@dataclass
class ScanJob:
    job_id: str
    tenant_id: str
    ecosystem: str
    package: str
    version: Optional[str]
    package_spec: str
    run_sandbox: bool = False
    status: str = "queued"  # queued | running | completed | failed
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    isolation: Dict[str, Any] = field(default_factory=dict)

    def public(self) -> Dict[str, Any]:
        return {
            "job_id": self.job_id,
            "tenant_id": self.tenant_id,
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "package_spec": self.package_spec,
            "run_sandbox": self.run_sandbox,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "result": self.result,
            "error": self.error,
            "sandbox": self.isolation,
        }


class JobStore:
    """Thread-safe job store with optional JSON persistence."""

    def __init__(self, persist_path: Optional[Path] = None) -> None:
        self.persist_path = Path(persist_path) if persist_path else None
        self._jobs: Dict[str, ScanJob] = {}
        self._lock = threading.Lock()
        if self.persist_path:
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            self._load()

    def _load(self) -> None:
        if not self.persist_path or not self.persist_path.exists():
            return
        try:
            data = json.loads(self.persist_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return
        for raw in data if isinstance(data, list) else []:
            if "isolation" not in raw and isinstance(raw.get("sandbox"), dict):
                raw["isolation"] = raw["sandbox"]
            try:
                job = ScanJob(**{k: raw[k] for k in ScanJob.__dataclass_fields__ if k in raw})
            except TypeError:
                continue
            if job.status in ("queued", "running"):
                job.status = "failed"
                job.error = "interrupted by gateway restart"
            self._jobs[job.job_id] = job

    def _save_locked(self) -> None:
        if not self.persist_path:
            return
        tmp = self.persist_path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps([j.public() for j in self._jobs.values()], default=str),
            encoding="utf-8",
        )
        os.replace(tmp, self.persist_path)

    def create(self, job: ScanJob) -> ScanJob:
        with self._lock:
            self._jobs[job.job_id] = job
            self._save_locked()
        return job

    def update(self, job_id: str, **changes: Any) -> Optional[ScanJob]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            for key, value in changes.items():
                setattr(job, key, value)
            job.updated_at = datetime.now(timezone.utc).isoformat()
            self._save_locked()
            return job

    def get_for_tenant(self, job_id: str, tenant_id: str) -> Optional[ScanJob]:
        with self._lock:
            job = self._jobs.get(job_id)
            # Other tenants' jobs are indistinguishable from missing ones.
            if job is None or job.tenant_id != tenant_id:
                return None
            return job

    def list_for_tenant(self, tenant_id: str, limit: int = 50) -> List[ScanJob]:
        with self._lock:
            jobs = [j for j in self._jobs.values() if j.tenant_id == tenant_id]
        jobs.sort(key=lambda j: j.created_at, reverse=True)
        return jobs[:limit]

    def __len__(self) -> int:
        with self._lock:
            return len(self._jobs)


# -- engine wiring (lazy + mockable) ---------------------------------------
AnalysisEngine = None  # tests may set a fake class here
_engine_factory: Optional[Callable[[], Any]] = None
_engine_singleton: Any = None
_engine_lock = threading.Lock()


def get_engine() -> Any:
    global _engine_singleton
    with _engine_lock:
        if _engine_singleton is not None:
            return _engine_singleton
        if _engine_factory is not None:
            _engine_singleton = _engine_factory()
        elif AnalysisEngine is not None:
            _engine_singleton = AnalysisEngine()
        else:
            from packagesentinel.analysis.engine import AnalysisEngine as _Engine

            _engine_singleton = _Engine()
        return _engine_singleton


def _run_job(job_id: str) -> None:
    job_store.update(job_id, status="running")
    with job_store._lock:
        job = job_store._jobs.get(job_id)
    if job is None:
        return
    try:
        from typing import Literal, cast
        from packagesentinel.models import AnalyzeRequest

        request = AnalyzeRequest(
            ecosystem=cast(Literal['pypi', 'npm'], job.ecosystem),
            package=job.package,
            version=job.version,
            run_sandbox=job.run_sandbox,
        )
        result = get_engine().analyze(request)
        if not isinstance(result, dict):
            result = {"result": str(result)}
        json.dumps(result, default=str)  # ensure serialisable
        job_store.update(job_id, status="completed", result=result, error=None)
        audit_log.record(job.tenant_id, "scan_completed", job_id, str(result.get("decision", "completed")))
    except Exception as exc:  # engine/advisory/registry failures land here
        job_store.update(job_id, status="failed", error=f"{type(exc).__name__}: {exc}"[:500])
        audit_log.record(job.tenant_id, "scan_failed", job_id, type(exc).__name__)


app = FastAPI(title="PackageSentinel Enterprise API", version="1.0.0")
rate_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)
audit_log = TamperEvidentAuditLogger(
    Path(os.environ.get("PACKAGESENTINEL_AUDIT_LOG", "runtime-data/audit.jsonl"))
)
vm_orchestrator = EphemeralMicroVMOrchestrator()
job_store = JobStore(
    Path(os.environ.get("PACKAGESENTINEL_JOB_STORE", "runtime-data/jobs.json"))
)


def authenticate_tenant(x_api_key: Optional[str] = Header(default=None)) -> TenantPrincipal:
    if not x_api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing X-API-Key")
    digest = hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()
    for stored_digest, principal in TENANT_KEY_REGISTRY.items():
        if hmac.compare_digest(digest, stored_digest):
            rate_limiter.check(principal.tenant_id)
            return principal
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")


_NAME_RE = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_VERSION_RE = r"[A-Za-z0-9][A-Za-z0-9.!+_-]*"


def parse_package_spec(spec: str, ecosystem: str) -> tuple[str, Optional[str]]:
    """Parse 'name', 'name==1.2.3' (pypi) or 'name@1.2.3'/'@scope/name@1.2.3' (npm)."""
    spec = (spec or "").strip()
    if ecosystem == "pypi":
        match = re.fullmatch(rf"({_NAME_RE})(?:==({_VERSION_RE}))?", spec)
        if not match:
            raise ValueError("PyPI spec must be 'name' or 'name==version'")
        return match.group(1), match.group(2)
    if ecosystem == "npm":
        match = re.fullmatch(rf"(@{_NAME_RE}/{_NAME_RE}|{_NAME_RE})(?:@({_VERSION_RE}))?", spec)
        if not match:
            raise ValueError("npm spec must be 'name', 'name@version' or '@scope/name@version'")
        return match.group(1), match.group(2)
    raise ValueError("ecosystem must be 'pypi' or 'npm'")


class ScanRequest(BaseModel):
    package_spec: str
    ecosystem: str = "pypi"
    run_sandbox: bool = False

    @field_validator("ecosystem")
    @classmethod
    def _ecosystem(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in ("pypi", "npm"):
            raise ValueError("ecosystem must be 'pypi' or 'npm'")
        return value

    @field_validator("package_spec")
    @classmethod
    def _spec(cls, value: str) -> str:
        value = value.strip()
        if not value or len(value) > 300 or any(c.isspace() for c in value):
            raise ValueError("invalid package_spec")
        return value


@app.get("/health")
def health() -> Dict[str, Any]:
    avail = vm_orchestrator.availability()
    return {
        "status": "ok",
        "service": "PackageSentinel Enterprise API",
        "isolation": "sandbox-fallback",
        "vm_created": False,
        "firecracker_available": avail["firecracker_available"],
        "kvm_available": avail["kvm_available"],
        "jobs": len(job_store),
    }


@app.post("/v1/scans", status_code=status.HTTP_202_ACCEPTED)
def submit_scan(
    req: ScanRequest,
    request: Request,
    principal: TenantPrincipal = Depends(authenticate_tenant),
):
    if principal.role not in {"admin", "scanner"}:
        audit_log.record(principal.tenant_id, "submit_scan", req.package_spec, "denied")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
    try:
        package, version = parse_package_spec(req.package_spec, req.ecosystem)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid package specification") from exc

    job_id = str(uuid.uuid4())
    isolation = vm_orchestrator.provision_and_dispatch(principal.tenant_id, job_id, req.package_spec)
    job = job_store.create(
        ScanJob(
            job_id=job_id,
            tenant_id=principal.tenant_id,
            ecosystem=req.ecosystem,
            package=package,
            version=version,
            package_spec=req.package_spec,
            run_sandbox=req.run_sandbox,
            isolation=isolation,
        )
    )
    audit_log.record(principal.tenant_id, "submit_scan", job_id, "queued")
    thread = threading.Thread(target=_run_job, args=(job_id,), daemon=True, name=f"ps-scan-{job_id[:8]}")
    thread.start()
    return {
        "job_id": job.job_id,
        "tenant_id": principal.tenant_id,
        "status": "queued",
        "sandbox": isolation,
    }


@app.get("/v1/scans/{job_id}")
def get_scan(
    job_id: str,
    principal: TenantPrincipal = Depends(authenticate_tenant),
):
    job = job_store.get_for_tenant(job_id, principal.tenant_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Job not found")
    return job.public()


@app.get("/v1/scans")
def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    principal: TenantPrincipal = Depends(authenticate_tenant),
):
    return {"jobs": [j.public() for j in job_store.list_for_tenant(principal.tenant_id, limit)]}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "packagesentinel.production_gateway:app",
        host="0.0.0.0",
        port=8443,
        ssl_certfile="/etc/packagesentinel/tls/fullchain.pem",
        ssl_keyfile="/etc/packagesentinel/tls/privkey.pem",
    )
