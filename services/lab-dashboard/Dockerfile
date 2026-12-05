# Read-only lab dashboard (profile "dashboard"). Standard-library web server + python cryptography
# to read the PUBLIC CA certificates and CRL. Shown on the host at 127.0.0.1:6081 through dashboard-relay.
FROM alpine:3.22
RUN apk add --no-cache python3 py3-cryptography
COPY dashboard.py /opt/dashboard/dashboard.py
USER 65534:65534
EXPOSE 8080
CMD ["python3", "/opt/dashboard/dashboard.py"]
