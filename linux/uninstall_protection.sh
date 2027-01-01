#!/usr/bin/env bash
set -euo pipefail
SHIM_DIR="${PACKAGESENTINEL_SHIM_DIR:-$HOME/.local/share/packagesentinel/shims}"
rm -rf "$SHIM_DIR"
echo "Removed $SHIM_DIR. Remove its PATH entry from your shell rc if you added one."
