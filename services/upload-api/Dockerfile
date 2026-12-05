# Branch upload API placeholder (FastAPI). Runs as a non-root user on a read-only rootfs.
# Only /srv/uploads (named volume) and /var/log/dhrubotara (named volume) are writable.
FROM python:3.13-alpine3.22

RUN adduser -D -H -u 10001 app \
 && mkdir -p /var/log/dhrubotara /srv/uploads \
 && chown 10001:10001 /var/log/dhrubotara /srv/uploads \
 && chmod 700 /srv/uploads
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/

USER 10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
