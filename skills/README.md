# Skill packs

Skill packs are **data-only** bundles of review guidance. They cannot change scope, RoE,
risk tiers, approvals, budgets or tool sets, and no code from a pack is executed. A pack may
at most intersect its declared `allowed_tools` with the signed RoE.

## Format

A directory contains `skill.json` and referenced files:

- `schema_version` (`"1.0"`), `name`, `version`, `description`, `publisher`
- `publisher_public_key`: 64-hex Ed25519 public key (all-zero placeholder means unsigned)
- `compatibility`: `aegis_min_version`, `allowed_tools` (must be known R0/R1 tool names; R4
  or unknown tools are rejected)
- `files`: map of relative path → SHA-256 hex digest of the file content
- `entrypoints`: list of paths that must exist in `files`
- `regression_fixtures`: optional list of fixture paths
- optional `signature`: Ed25519 signature over the canonical manifest (excluding
  `signature`) made by the publisher key

Path traversal (`..`, absolute paths), symlinks, missing files, hash mismatches and files not
listed in `files` are rejected. Packs are not loaded automatically into a scan.

## Sign and verify

`skill sign` signs an existing manifest. The Ed25519 key **must match** the manifest's
`publisher_public_key`; the command does not replace it (a mismatched key fails with
`SKILL_KEY_MISMATCH`, exit 5). Publish your own pack with your public key in `skill.json`
first, then sign it:

```bash
python3 -m aegis skill sign --dir /path/to/my-pack --key my-publisher.key
python3 -m aegis skill verify --dir /path/to/my-pack \
  --trust-key my-publisher.pub
```

For the **shipped example template** (all-zero placeholder publisher key, unsigned), use
the example signing script, which writes a signed copy with your key in the manifest and
emits the raw public key:

```bash
python3 scripts/sign_example_skill.py --out /tmp/aegis-skill --key /tmp/publisher.key
# writes /tmp/aegis-skill (signed copy), /tmp/aegis-skill.publisher.pub and /tmp/aegis-skill.trusted_keys.json
python3 -m aegis skill verify --dir /tmp/aegis-skill \
  --trust-file /tmp/aegis-skill.trusted_keys.json
```

`skill verify` exits `3` when no trust key/file is supplied. `--allow-untrusted` accepts a
valid self-signed pack without a trust anchor and must be an explicit operator choice.
`skill verify` exits `1` for an invalid pack or signature. The example pack in
`skills/examples/aegis-baseline/` is an **unsigned template** with an all-zero placeholder
publisher key; it is not self-signed. See `skills/examples/README.md`. Do not add extra
files (such as a README) inside a pack directory without listing their SHA-256 hashes in
`skill.json`, or verification fails with `SKILL_FILE_UNLISTED`.
