# Head-office reverse proxy.
# Uses Alpine's nginx package, linked against the system OpenSSL 3.5, so every lab
# component uses the same TLS library (this matters for the TLS policy and for X3).
FROM alpine:3.22

# openssl (CLI): the server key is generated INSIDE this image, so it never leaves the nginx side (Phase 3).
RUN apk add --no-cache nginx openssl \
 && mkdir -p /run/nginx /etc/nginx/tls /srv/pki-public \
 && nginx -V 2>&1 | head -n 3

EXPOSE 80 443
STOPSIGNAL SIGQUIT
CMD ["nginx", "-g", "daemon off;"]
