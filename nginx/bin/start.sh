#!/bin/sh
# nginx container entrypoint (Phase 5): start the CRL watcher in the background, then nginx in the
# foreground as the main process (stop signals and `docker compose logs` work as before).
set -e
sh /opt/lab/crl-watch.sh &
exec nginx -g 'daemon off;'
