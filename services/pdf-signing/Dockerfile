# Report signing tool (Phase 6, R8). Not a server: started on demand with
#   docker compose run --rm pdf-signer report-sign <command>
# Per-pathologist keys live only in the pdf-signing-keys volume, encrypted (D-23).
FROM python:3.13-alpine3.22

RUN apk add --no-cache openssl \
 && adduser -D -H -u 10003 signer \
 && mkdir -p /signing /reports /srv/pki-public \
 && chown 10003:10003 /signing /reports \
 && chmod 700 /signing
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY --chmod=755 app/report_sign.py /usr/local/bin/report-sign

USER 10003
WORKDIR /reports
ENTRYPOINT []
CMD ["report-sign", "--help"]
