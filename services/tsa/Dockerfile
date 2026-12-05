# Lab Time-Stamping Authority (Phase 6, D-22). Python standard library + OpenSSL 3.5 CLI; no pip packages.
FROM python:3.13-alpine3.22

RUN apk add --no-cache openssl \
 && adduser -D -H -u 10002 tsa \
 && mkdir -p /tsa /opt/tsa \
 && chown 10002:10002 /tsa
COPY tsa.py tsa.cnf /opt/tsa/
ENV TSA_DIR=/tsa

USER 10002
EXPOSE 8318
CMD ["python3", "/opt/tsa/tsa.py"]
