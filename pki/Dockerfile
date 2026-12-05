# PKI tooling image, shared by the offline root CA and the online issuing CA.
# Alpine 3.22 ships OpenSSL 3.5 (ECDSA P-256/P-384, and ML-DSA/ML-KEM for the X3 extension).
FROM alpine:3.22

# util-linux-misc provides `script` (a pseudo-terminal). Only the ceremony rehearsal test
# (tests/certificate/test-ceremony-rehearsal.sh) uses it.
RUN apk add --no-cache bash coreutils openssl jq util-linux-misc \
 && mkdir -p /ca /pki \
 && chmod 700 /ca

# Every CA script sets `umask 077` itself, so the files it creates are private (Phase 2).
WORKDIR /ca

LABEL org.dhrubotara.lab.role="pki-tools" \
      org.dhrubotara.lab.note="No keys are baked into this image. All CA state lives in named volumes."
