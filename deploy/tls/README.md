# TLS termination example (Wave 4)

This directory holds a structural nginx example for terminating TLS in front of
the AEGIS control plane. **It was not deployed or tested against a live nginx or
certificate in the development VM.** Replace placeholder hostnames, certificate
paths and upstream addresses before use.

Recommended layout:

- TLS terminates at the ingress/nginx; the control plane listens on a private
  network only (`AEGIS_INSECURE_HTTP=1` only on that trusted hop).
- Set `AEGIS_TRUSTED_PROXY_CIDRS` to the proxy source address/CIDR as seen by
  the control plane (for example `10.0.0.0/8`). Only then is
  `X-Forwarded-For` honored (right-most untrusted hop, bounded and validated).
  Without it, spoofed headers are ignored and login/MFA rate limits share the
  proxy address.
- WebSocket/SSE needs `proxy_buffering off` and long read/send timeouts,
  otherwise `/api/v1/events/stream` events are delayed or dropped.
- Redirect HTTP (port 80) to HTTPS (port 443) and send HSTS from the TLS server.
- Do not put tokens in URLs. The console uses short-lived single-use stream
  tickets for EventSource, and bearer tokens stay in Authorization headers.
- Protect `/metrics` with a bearer token (`AEGIS_METRICS_TOKEN`) and network
  restrictions; do not expose it publicly.
- Keep the console CSP/security headers from `deploy/docker/console-nginx.conf`
  or equivalent.

See `nginx-tls.example.conf` for a minimal example and `docs/OPERATIONS.md` for
incident response, revocation, key rotation and drill procedures.
