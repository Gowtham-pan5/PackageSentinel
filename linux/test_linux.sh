#!/usr/bin/env bash
set -euo pipefail
./dist/PackageSentinel --help
PACKAGESENTINEL_PORT=18765 timeout 8 ./dist/PackageSentinel > /tmp/ps_smoke.log 2>&1 &
sleep 4
curl -sf http://127.0.0.1:18765/health && echo " HEALTH OK"
wait || true
