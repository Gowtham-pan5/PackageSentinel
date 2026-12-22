#!/usr/bin/env bash
set -euo pipefail

# Run on a dedicated Ubuntu Linux VM used only for package analysis.
# This installs Docker and bpftrace, then builds the trusted sandbox image.
if [[ $EUID -ne 0 ]]; then
  echo "Run this bootstrap as root: sudo bash deploy/bootstrap_ubuntu_worker.sh" >&2
  exit 1
fi

apt-get update
apt-get install -y --no-install-recommends python3 python3-venv python3-pip git curl ca-certificates docker.io bpftrace
python3 - <<'PYVERSION'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("PackageSentinel requires Python 3.11+. Use Ubuntu 24.04 LTS or install Python 3.11+ first.")
PYVERSION
systemctl enable --now docker

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

docker build -f deploy/Dockerfile.sandbox -t packagesentinel-sandbox:latest .
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install .

mkdir -p runtime-data
chmod 700 runtime-data

cat <<'MSG'
Worker dependencies installed.

For local testing, set a long random token and start the API bound to loopback:
  export PACKAGESENTINEL_API_TOKEN='replace-with-a-long-random-secret'
  sudo --preserve-env=PACKAGESENTINEL_API_TOKEN .venv/bin/packagesentinel server --host 127.0.0.1 --port 8765

Do not expose this privileged prototype worker directly to the public internet.
Use a TLS reverse proxy, authentication/rate limits, job isolation, and disposable VMs per job before any multi-user deployment.
MSG
