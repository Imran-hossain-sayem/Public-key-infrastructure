# Lab OCSP responder (extension X6, D-35). Python standard library + OpenSSL 3.5 `openssl ocsp`.
FROM python:3.13-alpine3.22

RUN apk add --no-cache openssl \
 && adduser -D -H -u 10003 ocsp \
 && mkdir -p /ocsp /opt/ocsp \
 && chown 10003:10003 /ocsp
COPY ocsp.py /opt/ocsp/
ENV OCSP_DIR=/ocsp

USER 10003
EXPOSE 8080
CMD ["python3", "/opt/ocsp/ocsp.py"]
