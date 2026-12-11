#!/usr/bin/env bash
# Start the isolated Dhrubotara lab. Run from Git Bash (Windows) or any POSIX shell.
# The offline root CA is NOT started (it is in the `ceremony` profile).
set -euo pipefail
export MSYS_NO_PATHCONV=1          # stop Git Bash rewriting /container/paths
cd "$(dirname "$0")/.."

command -v docker >/dev/null || { echo "ERROR: docker not found. Install Docker Desktop first (see README §3)." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "ERROR: Docker engine not running. Start Docker Desktop." >&2; exit 1; }

echo "[lab-up] building images (needs Internet for Alpine/PyPI packages; the lab itself does not)..."
docker compose build
echo "[lab-up] starting lab services (root-ca stays OFF)..."
docker compose up -d --wait
echo "[lab-up] starting the TLS health probe (lab-probe: handshakes every 60 s, 64 MB; feeds the console's TLS card)..."
docker compose --profile dashboard up -d lab-probe
docker compose ps
echo "[lab-up] done. Verify isolation with: bash tests/network/test-isolation.sh"
