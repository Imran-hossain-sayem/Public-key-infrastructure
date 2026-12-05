# Phase 6, D-11 (b): a "doctor's PC" for TC-22 and the demo video.
# Firefox ESR on a virtual screen (Xvfb), shown in YOUR browser through noVNC.
# Network: wan-net (like any outside doctor: it reaches only nginx) + desk-net (to the viewer relay).
# No Internet route. It trusts ONLY the lab root, installed at start after a fingerprint check (start.sh).
FROM alpine:3.22

RUN apk add --no-cache bash openssl firefox-esr xvfb x11vnc novnc websockify openbox \
      font-dejavu ttf-liberation \
 && addgroup -g 10004 doctor && adduser -D -u 10004 -G doctor -h /home/doctor doctor

# Firefox enterprise policies: lab root (path filled at runtime), no telemetry/updates/first-run pages.
COPY policies.json /usr/lib/firefox-esr/distribution/policies.json
# Opening http://127.0.0.1:6080/ shows the viewer at once instead of noVNC's file list.
COPY novnc-index.html /usr/share/novnc/index.html
COPY --chmod=755 start.sh /opt/desk/start.sh

USER 10004:10004
ENV HOME=/home/doctor DISPLAY=:1
EXPOSE 6080
CMD ["/opt/desk/start.sh"]
