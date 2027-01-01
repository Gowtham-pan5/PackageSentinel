# PackageSentinel API

There are two HTTP services. Both are FastAPI apps; interactive OpenAPI docs
are served at `/docs` on each when running.

## 1. Worker API (`packagesentinel/api.py`)

Runs on the dedicated Linux analysis worker. Synchronous analysis.

### Authentication

- Set `PACKAGESENTINEL_API_TOKEN` and send `Authorization: Bearer <token>`.
- With no token configured, only loopback clients are accepted, and only when
  the API itself is bound to loopback. Any other combination returns
  `403` ("Configure PACKAGESENTINEL_API_TOKEN before remote access").
- A wrong/missing bearer token returns `401`.
- Remote use requires a TLS-terminating proxy in front; the worker API itself
  serves plain HTTP.

### Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health` | none | Status, platform, `docker_available`, `bpftrace_available`, sandbox image/enabled flags |
| POST | `/api/v1/analyze` | bearer | Run a full analysis and return the report JSON |
| GET | `/api/v1/reports?q=&limit=` | bearer | Recent reports from the evidence store (limit capped at 1000) |
| GET | `/api/v1/reports/{report_id}.json` | bearer | One stored report as JSON |
| GET | `/api/v1/reports/{report_id}.pdf` | bearer | The report's PDF file |

`POST /api/v1/analyze` body (`AnalyzeRequest`):

```json
{
  "ecosystem": "pypi",
  "package": "requests",
  "version": "2.32.4",
  "run_sandbox": true
}
```

- `ecosystem`: `"pypi"` or `"npm"` (required).
- `package`: 1–214 chars, no whitespace/backslash/null/newlines; scoped npm
  names (`@scope/name`) are supported.
- `version`: optional; omitted means latest stable.
- `run_sandbox`: default `true`. With `false`, static/advisory analysis only
  and the verdict fails closed to REVIEW (sandbox evidence missing).

The response is the full evidence report: candidate/predecessor pair,
advisory result, introduced vs persistent findings with file/line evidence,
dependency inventory and completeness, runtime event delta, ML advisory
probability, risk score breakdown, and the final verdict
(ALLOW / REVIEW / BLOCK / INCOMPLETE) with `missing_evidence` listed.

### Errors

Errors use FastAPI's standard shape: `{"detail": "..."}`.

| Status | Meaning |
|---|---|
| 401 | Missing or invalid bearer token |
| 403 | No token configured and request is not loopback-to-loopback |
| 404 | Report (or its PDF) not found |
| 422 | Request validation failed (bad ecosystem/package/version) |
| 502 | Analysis failed; `detail` carries the exception type and a truncated message, never a stack trace or local path |

## 2. Production gateway (`packagesentinel/production_gateway.py`)

Multi-tenant front end with asynchronous scan jobs. Run with TLS
certificates configured (see the `__main__` block); do not expose it over
plain HTTP.

### Authentication and authorization

- Send `X-API-Key: <key>`. Keys are configured server-side as SHA-256 hashes
  via environment; the plaintext key is never stored. Missing or invalid key
  returns `401`.
- Roles: `admin` and `scanner` may submit scans; `readonly` may only read.
  Submitting with an insufficient role returns `403` and is audit-logged.
- Per-tenant rate limiting (default 30 requests / 60 s) returns `429`.
- Jobs are tenant-isolated: reading another tenant's job returns `404`, not
  `403`, so job existence is not leaked.
- Submissions and denials are written to a hash-chained, fsynced audit log.

### Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health` | none | Status, isolation level (`sandbox-fallback`), `vm_created`, Firecracker/KVM availability, job count |
| POST | `/v1/scans` | X-API-Key (admin/scanner) | Queue a scan; returns `202` with `job_id`, `status: "queued"`, sandbox/isolation info |
| GET | `/v1/scans/{job_id}` | X-API-Key | Job status/result for the owning tenant |
| GET | `/v1/scans?limit=` | X-API-Key | The tenant's recent jobs (limit 1–200, default 50) |

`POST /v1/scans` body (`ScanRequest`):

```json
{
  "package_spec": "requests==2.32.4",
  "ecosystem": "pypi",
  "run_sandbox": false
}
```

- `package_spec`: PyPI `name` or `name==version`; npm `name`, `name@version`
  or `@scope/name@version`. Max 300 chars, no whitespace.
- `ecosystem`: `"pypi"` (default) or `"npm"`.
- `run_sandbox`: default `false` in the gateway (static analysis by default).

Invalid specs return `422` with the parse error in `detail`.

### Honest isolation reporting

`/health` and scan responses report `isolation: "sandbox-fallback"` and
`vm_created: false` until real Firecracker microVM dispatch is implemented
and verified on a KVM host. The gateway never claims VM isolation it did
not create. See `docs/LIMITATIONS.md`.
