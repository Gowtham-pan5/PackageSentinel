#!/usr/bin/env bash
set -euo pipefail
SHIM_DIR="${PACKAGESENTINEL_SHIM_DIR:-$HOME/.local/share/packagesentinel/shims}"
if [[ ! -d "$SHIM_DIR" ]]; then
  echo "Nothing to remove: $SHIM_DIR does not exist."
  exit 0
fi
if [[ ! -f "$SHIM_DIR/.installed" ]]; then
  echo "Refusing to remove $SHIM_DIR: missing .installed marker file." >&2
  exit 1
fi
for tool in pip pip3 uv poetry npm pnpm yarn; do
  rm -f -- "$SHIM_DIR/$tool"
done
rm -f -- "$SHIM_DIR/.installed"
rmdir "$SHIM_DIR" 2>/dev/null || echo "Note: $SHIM_DIR not empty; left remaining files untouched."
echo "Removed PackageSentinel shims from $SHIM_DIR. Remove its PATH entry from your shell rc if you added one."
