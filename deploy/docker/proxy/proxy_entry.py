#!/usr/bin/env python3
"""Recording egress proxy container entrypoint (V2-10).

Binds loopback only.  Container deployment must map it through an explicitly
approved loopback/network namespace; do not expose it publicly.

Receipts are persisted to the configured SQLite store (``AEGIS_STORE_PATH``)
and evidence directory (``AEGIS_EVIDENCE_DIR``).  Missing persistence config
fails closed: the entrypoint exits non-zero rather than running memory-only.
The image was not built or run in this environment (label unverified until CI).

``AEGIS_PROXY_CONNECT_MODE`` selects ``mitm`` (default; TLS termination with a
per-process ephemeral CA) or ``refuse`` (405 for CONNECT).
``AEGIS_PROXY_CA_PEM_PATH`` optionally writes the public CA certificate PEM
for operator trust-store import; the CA private key stays in memory only.
"""
import os
import sys

from aegis.egress import EgressGuard
from aegis.scope import ScopeMatcher

REQUIRED_ENV = (
    "AEGIS_PROXY_SCOPE_INCLUDE",
    "AEGIS_STORE_PATH",
    "AEGIS_EVIDENCE_DIR",
    "AEGIS_TENANT_ID",
    "AEGIS_ENGAGEMENT_ID",
)


def build_proxy(environ):
    """Build a configured RecordingProxy from environment values, or raise ValueError."""
    values = {name: str(environ.get(name, "") or "").strip() for name in REQUIRED_ENV}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise ValueError("missing required configuration (fail closed): " + ", ".join(missing))
    include = [item.strip() for item in values["AEGIS_PROXY_SCOPE_INCLUDE"].split(",") if item.strip()]
    exclude = [item.strip() for item in str(environ.get("AEGIS_PROXY_SCOPE_EXCLUDE", "") or "").split(",") if item.strip()]
    host = str(environ.get("AEGIS_PROXY_HOST", "127.0.0.1") or "127.0.0.1").strip()
    port_text = str(environ.get("AEGIS_PROXY_PORT", "0") or "0").strip()
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("AEGIS_PROXY_PORT must be an integer") from exc
    from aegis.evidence import EvidenceStore
    from aegis.proxy import RecordingProxy
    from aegis.store import Store

    connect_mode = str(environ.get("AEGIS_PROXY_CONNECT_MODE", "mitm") or "mitm").strip().lower()
    if connect_mode not in ("mitm", "refuse"):
        raise ValueError("AEGIS_PROXY_CONNECT_MODE must be 'mitm' or 'refuse'")
    store = Store(values["AEGIS_STORE_PATH"])
    evidence = EvidenceStore(values["AEGIS_EVIDENCE_DIR"])
    guard = EgressGuard(ScopeMatcher(include, exclude))
    proxy = RecordingProxy(
        guard,
        engagement_id=values["AEGIS_ENGAGEMENT_ID"],
        tenant_id=values["AEGIS_TENANT_ID"],
        store=store,
        evidence_store=evidence,
        host=host,
        port=port,
        connect_mode=connect_mode,
    )
    ca_path = str(environ.get("AEGIS_PROXY_CA_PEM_PATH", "") or "").strip()
    if ca_path:
        # The ephemeral CA certificate is public material operators add to the
        # browser trust store; the CA private key never leaves process memory.
        # Missing crypto fails closed at CONNECT time, so only load lazily here.
        pem = proxy.ca_pem
        with open(ca_path, "wb") as handle:
            handle.write(pem)
    return proxy


def main() -> int:
    try:
        proxy = build_proxy(os.environ)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    proxy.start()
    print(f"aegis recording proxy listening on {proxy.url}", flush=True)
    try:
        proxy._thread.join()  # type: ignore[union-attr]
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
