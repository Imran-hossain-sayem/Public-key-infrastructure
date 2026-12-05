# Phase 9b (D-37): branch staff sign-in on a branch PC. Included only in the upload.dhrubotara.test server
# (20-https.conf), where the TLS handshake has already required a valid branch device certificate (mTLS, CRL).
# The portal app trusts the X-Client-* headers only together with X-Portal-Via: branch-mtls, which only this file
# sets; the portal/doctor server clears all of them, so a browser cannot fake them.
if ($ssl_client_verify != SUCCESS) { return 403; }
proxy_pass http://portal-app:8000;
proxy_set_header Host              $host;
proxy_set_header X-Request-ID      $request_id;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Forwarded-For   $remote_addr;
proxy_set_header X-Portal-Via      branch-mtls;
proxy_set_header X-Client-Verify   $ssl_client_verify;
proxy_set_header X-Client-DN       $ssl_client_s_dn;
proxy_set_header X-Client-Serial   $ssl_client_serial;
proxy_set_header X-Client-Cert     $ssl_client_escaped_cert;
