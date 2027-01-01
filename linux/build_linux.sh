#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv-build
.venv-build/bin/pip install --upgrade pip
.venv-build/bin/pip install -e ".[ml,dev]"
.venv-build/bin/pyinstaller --noconfirm --clean --onefile --name PackageSentinel \
  --collect-submodules packagesentinel linux/launcher.py
echo "Built: dist/PackageSentinel"
