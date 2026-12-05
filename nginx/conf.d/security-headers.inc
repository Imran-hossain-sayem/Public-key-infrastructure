# Response headers for every HTTPS virtual host (included from 20-https.conf).
# HSTS: one year, WITHOUT includeSubDomains, because ca.dhrubotara.test must stay reachable over
# plain HTTP for CRL downloads (see 10-http.conf). No `preload`: lab names are never public.
add_header Strict-Transport-Security "max-age=31536000" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
# same-origin, not no-referrer: under no-referrer browsers send "Origin: null" on form POSTs, which the
# portal's Origin check (CSRF defence) rightly refuses. same-origin still sends nothing to other sites.
add_header Referrer-Policy "same-origin" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'; base-uri 'none'" always;
