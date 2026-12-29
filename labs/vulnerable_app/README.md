# Vulnerable lab app (test fixture)

`app.py` is an intentionally insecure HTTP application for AEGIS v1.0 tests and demos.

- Run it on loopback only: `python3 labs/vulnerable_app/app.py --port 8080`.
- Never deploy it to a network, a server, or production.
- The value `sk-lab-not-a-real-key-0123456789` is synthetic. It matches a token pattern on purpose so tests can prove redaction works. It is not a credential.

Planted weaknesses:

| Route / helper | Weakness |
|---|---|
| `/` | `q` parameter is reflected into HTML without escaping (XSS) |
| `/search` | SQL statement is built with string formatting |
| `/debug` | Returns a hardcoded synthetic API key and debug flag |
| module | `DEBUG = True` |
| `run_diagnostic` (unused) | `shell=True` with a formatted command |
| `read_lab_file` (unused) | File read from a request-controlled path |
| all responses | No CSP, no `X-Content-Type-Options`, no `X-Frame-Options`; `Server` banner; cookie without `HttpOnly` |
