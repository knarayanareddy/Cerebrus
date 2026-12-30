# Cerebrus — AEGIS {{VERSION}}

Date: {{DATE}}. Commit: `{{COMMIT}}`. CI run: {{RUN_URL}}.

## Summary

- Release items and user-visible changes in this version:

## Release artifacts

- Source archive: `cerebrus-aegis-{{VERSION}}.tar.gz` (deterministic; tracked files at the recorded commit)
- `sbom.cdx.json` (CycloneDX 1.5), `manifest.json`, `manifest.sig`, `release-key.json`, `SHA256SUMS`
- Verify: save the published public key as `release.pub.json`, then run `python3 scripts/build_release.py --verify ./release-dir --public-key release.pub.json` (replace `./release-dir` with the downloaded release directory).
- The bundled `release-key.json` is not a trust anchor. Get the public key from the repository or release notes out-of-band.

## Verification evidence

Record the CI run link and the jobs that passed (Python tests, PostgreSQL tests, Go, console, images, Compose smoke, kind, Playwright E2E, release build + clean-install reproduction).

## Unverified items

List anything that did not run or still needs a real host (Docker/Compose/kind/Playwright/GitHub Actions/live adapters, upgrade/rollback/backup/restore drills). Do not publish the draft while any required acceptance check is unverified without stating it here.

## Upgrade notes

- Migrations: the control plane applies every `migrations/*.sql` file in sorted order when `AEGIS_MIGRATIONS_PATH` points at the directory (`/app/migrations` in the image). Back up first; see `docs/RELEASE.md`.
