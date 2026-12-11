# PackageSentinel

Version-aware, sandboxed install-time detection of malicious npm and PyPI dependency updates.
Compares a candidate release (N) against its predecessor (N−1) using static diffs and sandboxed
install behaviour, then produces an explainable Allow / Review / Block verdict.

Base paper: DySec (Mehedi et al.). SDG 9: Industry, Innovation and Infrastructure.

## Pipeline
Registry feed → version pairing → static diff → sandbox install (N and N−1) → runtime diff → risk engine → evidence report

## Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python run.py            # API on http://127.0.0.1:8000
cd dashboard && npm install && npm run dev
pytest
```

## Status
Prototype scaffold. Registry downloads, parsers and the eBPF sandbox are marked TODO.
Untrusted packages must only be installed inside isolated VMs, never on the host.
