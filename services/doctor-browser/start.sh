#!/bin/bash
# Doctor's PC (D-11 b). Fails closed: no browser unless the lab root matches the pinned fingerprint.
set -euo pipefail
mkdir -p /tmp/lab-trust "$HOME/Downloads"

# 1. Trust anchor: fetch the PUBLIC root from the lab CA site, accept it only if it matches the ceremony
#    fingerprint (LAB_ROOT_SHA256 from docker-compose.yml). Same rule as install-trust-anchor.sh.
for i in 1 2 3 4 5 6; do
  wget -qO /tmp/lab-trust/root.tmp http://ca.dhrubotara.test/certs/root-ca.pem && break || sleep 2
done
fp="$(openssl x509 -in /tmp/lab-trust/root.tmp -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
if [ -z "${LAB_ROOT_SHA256:-}" ] || [ "$fp" != "$LAB_ROOT_SHA256" ]; then
  echo "[desk] REFUSING to start: lab root fingerprint '$fp' does not match the pinned value" >&2
  exit 1
fi
mv /tmp/lab-trust/root.tmp /tmp/lab-trust/dhrubotara-lab-root.pem
echo "[desk] lab root pinned and installed: $fp"

# 2. Virtual screen + window manager + VNC (local to this container) + noVNC web viewer on :6080.
mkdir -p /tmp/.X11-unix && chmod 1777 /tmp/.X11-unix
Xvfb :1 -screen 0 1366x800x24 -nolisten tcp &
sleep 1
openbox >/dev/null 2>&1 &
x11vnc -display :1 -localhost -rfbport 5900 -forever -shared -nopw -quiet >/dev/null 2>&1 &
# noVNC listens ONLY on the desk-net address (the link to viewer-relay), never on wan-net, so branch
# machines cannot watch or control this screen. wan-net = the interface that leads to nginx.
nginx_ip="$(python3 -c 'import socket; print(socket.gethostbyname("ca.dhrubotara.test"))')"
wan_dev="$(ip route get "$nginx_ip" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}')"
desk_ip="$(ip -o -4 addr show | awk -v w="$wan_dev" '$2 != "lo" && $2 != w {split($4, a, "/"); print a[1]; exit}')"
[ -n "$desk_ip" ] || { echo "[desk] REFUSING to start: no desk-net address found" >&2; exit 1; }
websockify --web /usr/share/novnc "$desk_ip:6080" 127.0.0.1:5900 >/dev/null 2>&1 &
echo "[desk] viewer listens on desk-net $desk_ip only (wan-net: $wan_dev excluded)"
echo "[desk] ready: open http://127.0.0.1:6080/vnc.html?autoconnect=1&resize=scale on the host"

# 3. Firefox, restarted if the tester closes it.
while true; do
  firefox-esr --new-instance --profile "$(mktemp -d /tmp/ff.XXXXXX)" https://doctor.dhrubotara.test/verify \
    >/dev/null 2>&1 || true
  sleep 1
done
