# ADR-0011: Pure-Python Ed25519/ChaCha20-Poly1305 and opt-in evidence encryption

- Status: Accepted (v1.0), with a documented side-channel caveat
- Date: 2026-12-29

## Context

v0.1 used HMAC-SHA256 for all signatures and stored evidence in plaintext. The v1.0 brief
asks for asymmetric signing (Ed25519), evidence encryption at rest, and zero new required
dependencies for the Python core.

## Decision

1. Implement Ed25519 (RFC 8032), ChaCha20-Poly1305 (RFC 8439) and HKDF-SHA256 (RFC 5869) in
   `aegis/crypto.py` using only Python's standard library (`hashlib`, `hmac`, integers).
   Verify against published RFC test vectors in `tests/test_crypto.py`.
2. New operator keys default to **Ed25519** (`scope init --key-scheme ed25519`, key file
   JSON, mode `0600`, permission-checked on load). HMAC-SHA256 stays supported via
   `--key-scheme hmac-sha256` and existing hex key files. Every signature carries a scheme
   so verification is unambiguous.
3. Use Ed25519/HMAC consistently for RoE, approvals (bound to tenant, engagement, action
   hash, RoE revision, strength), evidence-bundle manifests, baselines and skill packs.
4. Evidence encryption at rest is **opt-in** (`run --encrypt-evidence`, worker payload
   `encrypt_evidence`, evidence `cipher_key`). Artifacts are encrypted with
   ChaCha20-Poly1305 under a key derived from the operator key via HKDF-SHA256
   (purpose-separated, scheme-prefixed info). Files carry magic `AEGIS1`; the header binds
   raw/redacted stream via AAD so streams cannot be swapped. `evidence verify` decrypts for
   verification; `--decrypt-to DIR` writes plaintext copies for reviewers. Wrong key or
   tamper fails closed.
5. Metadata, reports, run outputs and stores remain plaintext with owner-only permissions.

## Honest caveat

The pure-Python Ed25519 and ChaCha20-Poly1305 implementations are **not constant-time and
not hardened against timing, cache or power side channels**. They are RFC-vector tested and
adequate for local lab use, not for high-assurance remote or co-tenant adversaries. Key
files should be OS-protected (mode `0600`, full-disk encryption). Using a vetted native
library (e.g. libsodium bindings) is the recommended hardening path and requires a new
dependency/licence review and ADR.

## Consequences

- No new Python core dependency; offline audit and verification need only Python.
- Operators must opt in to encryption; default evidence remains plaintext, which is
  documented in reports, run manifests and the README.
- Key rotation and retention jobs are not implemented. HMAC keys are shared-secret; use
  Ed25519 for non-repudiation.
- Skills and signing keys must be treated as sensitive: publisher trust files and private
  keys are git-ignored.
