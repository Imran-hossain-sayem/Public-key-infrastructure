#!/usr/bin/env bash
# Stop the lab. Containers and networks are removed; named VOLUMES ARE KEPT
# (CA keys, CA database, certificates, uploads and logs survive).
#
# This script never passes `-v`. Deleting volumes destroys CA keys and is part of
# the end-of-semester cleanup only, run on explicit team instruction (README §14).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

docker compose --profile ceremony down
echo "[lab-down] stopped. Volumes kept:"
docker volume ls --filter label=com.docker.compose.project=dhrubotara-lab --format '  {{.Name}}'
