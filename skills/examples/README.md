# Example skill packs

## `aegis-baseline-method` (`aegis-baseline/`)

An **unsigned template** (publisher key is all zeros). It documents a conservative passive
triage and baseline review method:

- `aegis-baseline/methodology.md` — the review checklist (entrypoint)
- `aegis-baseline/patterns/headers.json` — reference header patterns for passive review
- `aegis-baseline/fixtures/README.md` — notes on regression fixture expectations

The pack is data only. It cannot change scope, approvals, risk tiers, budgets or tools.

To sign a copy for verification:

```bash
python3 scripts/sign_example_skill.py --out /tmp/aegis-skill --key /tmp/publisher.key
python3 -m aegis skill verify --dir /tmp/aegis-skill \
  --trust-file /tmp/aegis-skill.trusted_keys.json
```

Without a trust anchor, `aegis skill verify --dir skills/examples/aegis-baseline` fails
with exit `3`, as designed. Do not edit files without updating the SHA-256 hashes in
`skill.json` or signing will not match. Private keys and trust files are git-ignored.
