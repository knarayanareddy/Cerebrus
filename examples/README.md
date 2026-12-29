# Examples

`roe.lab.json` is a **DRAFT** example Rules of Engagement for the local lab. It is not
signed and has a fixed sample testing window (2026-12-29 to 2027-12-29). Do not rely on it
for real runs; it will expire.

Regenerate an approved RoE for the current date with the CLI:

```bash
python3 -m aegis scope init --out draft.json --key aegis.key \
  --source-asset repo:local/vulnlab --url http://127.0.0.1:8080/
python3 -m aegis scope approve --roe-in draft.json --roe-out roe.json \
  --key aegis.key --approved-by user_ops
```

See the quickstarts in the root `README.md` for complete lab, remediation, R3 proof and
control-plane flows.
