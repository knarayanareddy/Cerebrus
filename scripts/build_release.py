#!/usr/bin/env python3
"""Build a versioned AEGIS release directory.

Outputs (inside --out):
  cerebrus-aegis-<version>.tar.gz   deterministic source archive (tracked files at HEAD)
  sbom.cdx.json                     CycloneDX 1.5 SBOM (files, Go, npm, base images)
  manifest.json                     release manifest with artifact SHA-256 hashes
  manifest.sig                      Ed25519/HMAC signature over manifest.json (with --key)
  release-key.json                  public key metadata (with --key)
  SHA256SUMS                        checksums for all release files

Reproducibility: the source tarball is always deterministic (sorted entries,
mtime 0, uid/gid 0).  The SBOM and manifest carry build timestamps; set
SOURCE_DATE_EPOCH to pin them so repeated builds of the same commit are
byte-identical.

Trust model: release-key.json is shipped next to the artifacts and is NOT a
trust anchor.  Verification requires a trusted public key (--public-key) or
the signer's key (--key).  Unsigned manifests fail verification by default;
--allow-unsigned permits a self-consistency check only and labels the result
as unsigned/not authentic (a trusted key cannot authenticate an unsigned
release).  --allow-bundled-key checks only that a signed release is
self-consistent and labels the result as not verified against a trusted key.

Standard library only for the SBOM/tar logic; the optional signing key uses
aegis.crypto (pure Python Ed25519).  The release job in
.github/workflows/release.yml requires a signing key secret.

Usage:
  python3 scripts/build_release.py --version v2.0.0 --out dist/release --key release.key
  python3 scripts/build_release.py --verify dist/release --key release.key
  python3 scripts/build_release.py --verify dist/release --public-key release-pubkey.json
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-rc\.\d+)?$")
EXCLUDED_PREFIXES = (
    ".git/",
    ".tools/",
    "node_modules/",
    "console/node_modules/",
    "console/dist/",
    "console/test-results/",
    "tests/e2e/node_modules/",
    "tests/e2e/test-results/",
    "tests/e2e/playwright-report/",
    "deploy/secrets/",
    "out/",
    ".cloud-attachments/",
)
EXCLUDED_NAMES = {"deploy/.env", "__pycache__", ".pytest_cache", "publisher.key"}
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".sqlite", ".sqlite3", ".db")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(root), capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _is_excluded(rel: str) -> bool:
    if rel in EXCLUDED_NAMES:
        return True
    if rel.startswith(EXCLUDED_PREFIXES):
        return True
    if "/__pycache__/" in rel or rel.endswith(EXCLUDED_SUFFIXES):
        return True
    if rel.startswith("deploy/secrets/") or rel == "deploy/.env":
        return True
    if rel.endswith(".key") or Path(rel).name.endswith(".publisher.pub"):
        return True
    return False


def collect_files(root: Path) -> list[str]:
    """Return files tracked at HEAD, sorted.

    Untracked files are never packaged: a release must match its recorded
    commit.  Untracked non-ignored files are reported separately and make the
    tree dirty (see cmd_build).
    """
    raw = _git(root, "ls-files", "-z", "--cached")
    names = sorted({name for name in raw.split("\0") if name})
    result = []
    for rel in names:
        if _is_excluded(rel):
            continue
        if (root / rel).is_file():
            result.append(rel)
    return result


def build_tarball(root: Path, version: str, files: list[str], target: Path, prefix: str) -> None:
    """Write a deterministic .tar.gz (fixed mtime, uid/gid, sorted entries)."""
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel in files:
            path = root / rel
            data = path.read_bytes()
            info = tarfile.TarInfo(name=f"{prefix}/{rel}")
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            mode = 0o755 if os.access(path, os.X_OK) and path.suffix in (".py", ".sh") else 0o644
            info.mode = mode
            tar.addfile(info, io.BytesIO(data))
    with target.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
            gz.write(raw_tar.getvalue())


def _go_components(root: Path) -> list[dict]:
    components = []
    go_mod = root / "controlplane" / "go.mod"
    if not go_mod.is_file():
        return components
    for line in go_mod.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s*([A-Za-z0-9_.\-/]+\.[A-Za-z0-9_.\-/]+)\s+(v[0-9][^\s]*)\s*$", line)
        if match:
            name, ver = match.group(1), match.group(2)
            purl = f"pkg:golang/{name}@{ver}"
            components.append(
                {
                    "type": "library",
                    "bom-ref": purl,
                    "name": name,
                    "version": ver,
                    "purl": purl,
                    "properties": [{"name": "aegis:ecosystem", "value": "go"}],
                }
            )
    return components


def _npm_components(root: Path) -> list[dict]:
    components = []
    for lock_rel in ("console/package-lock.json", "tests/e2e/package-lock.json"):
        lock = root / lock_rel
        if not lock.is_file():
            continue
        try:
            data = json.loads(lock.read_text(encoding="utf-8"))
        except ValueError:
            continue
        packages = data.get("packages") if isinstance(data, dict) else None
        if not isinstance(packages, dict):
            continue
        for key, meta in sorted(packages.items()):
            if not key or key == "" or not isinstance(meta, dict):
                continue
            if not key.startswith("node_modules/"):
                continue
            version = meta.get("version")
            if not isinstance(version, str) or not version:
                continue
            name = key[len("node_modules/"):]
            # purl requires percent-encoding of '@' and '/' in scoped names.
            purl_name = quote(name, safe="")
            purl = f"pkg:npm/{purl_name}@{version}"
            if any(existing["purl"] == purl for existing in components):
                continue
            components.append(
                {
                    "type": "library",
                    "bom-ref": purl,
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "properties": [
                        {"name": "aegis:ecosystem", "value": "npm"},
                        {"name": "aegis:lockfile", "value": lock_rel},
                    ],
                }
            )
    return components


def _container_components(root: Path) -> list[dict]:
    found: dict[str, tuple[str, str, str]] = {}
    sources: list[Path] = sorted((root / "deploy" / "docker").glob("*.Dockerfile"))
    for extra in (root / "deploy" / "docker-compose.yml",):
        if extra.is_file():
            sources.append(extra)
    sources.extend(sorted((root / "deploy" / "k8s").glob("*.yaml")))
    for source_file in sources:
        source_rel = source_file.relative_to(root).as_posix()
        for line in source_file.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, flags=re.I)
            if match is None:
                match = re.match(r"^\s*-?\s*image:\s+([^\s#]+)", line)
            if not match:
                continue
            image = match.group(1).strip("\"'")
            if image in ("scratch", "$BUILDPLATFORM") or "${" in image:
                continue
            if image in found:
                continue
            name, _, version = image.rpartition(":")
            if not name:
                name, version = image, "latest"
            found[image] = (name, version, source_rel)
    components = []
    for image, (name, version, source_rel) in sorted(found.items()):
        purl = f"pkg:docker/{name}@{version}"
        components.append(
            {
                "type": "container",
                "bom-ref": purl,
                "name": name,
                "version": version,
                "purl": purl,
                "properties": [
                    {"name": "aegis:source", "value": source_rel},
                ],
            }
        )
    return components


def _build_timestamp() -> str:
    """Return the build timestamp, honoring SOURCE_DATE_EPOCH when set."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch:
        try:
            value = int(epoch)
        except ValueError:
            raise ValueError("SOURCE_DATE_EPOCH must be an integer") from None
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_sbom(root: Path, version: str, commit: str, files: list[str], tarball: Path, timestamp: str | None = None) -> dict:
    go = _go_components(root)
    npm = _npm_components(root)
    containers = _container_components(root)
    file_components = [
        {
            "type": "file",
            "name": rel,
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": _sha256_file(root / rel)}],
        }
        for rel in files
    ]
    components = go + npm + containers + file_components
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"https://github.com/knarayanareddy/Cerebrus@{commit}:{version}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp or _build_timestamp(),
            "tools": {"components": [{"type": "application", "name": "aegis-build-release", "version": "1.0"}]},
            "component": {
                "type": "application",
                "bom-ref": "cerebrus-aegis",
                "name": "cerebrus-aegis",
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": _sha256_file(tarball)}],
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            "properties": [
                {"name": "aegis:commit", "value": commit},
                {"name": "aegis:file_count", "value": str(len(files))},
                {"name": "aegis:python_runtime_dependencies", "value": "stdlib-only core"},
            ],
        },
        "components": components,
        "dependencies": [
            {
                "ref": "cerebrus-aegis",
                "dependsOn": [
                    item["bom-ref"] for item in go + npm + containers if item.get("bom-ref")
                ],
            },
            *[
                {"ref": item["bom-ref"], "dependsOn": []}
                for item in go + npm + containers
                if item.get("bom-ref")
            ],
        ],
    }


def _load_key(path: Path):
    from aegis.crypto import load_signing_key

    return load_signing_key(path)


def sign_manifest(key, manifest_bytes: bytes) -> str:
    return key.sign(manifest_bytes)


def cmd_build(args) -> int:
    version = args.version
    if not VERSION_RE.match(version):
        print("error: invalid version (expected e.g. v2.0.0)", file=sys.stderr)
        return 2
    root = Path(args.repo_root).resolve() if args.repo_root else ROOT
    out = Path(args.out).resolve()
    if out.exists() and any(out.iterdir()):
        print(f"error: output directory is not empty: {out}", file=sys.stderr)
        return 2
    if out.exists() and out.is_symlink():
        print("error: output directory must not be a symlink", file=sys.stderr)
        return 2
    try:
        commit = _git(root, "rev-parse", "HEAD")
        tracked_dirty = bool(_git(root, "status", "--porcelain", "--untracked-files=no"))
        untracked_raw = _git(root, "ls-files", "-z", "--others", "--exclude-standard")
        untracked = sorted(
            name for name in untracked_raw.split("\0")
            if name and not _is_excluded(name) and (root / name).is_file()
        )
        dirty = tracked_dirty or bool(untracked)
        timestamp = _build_timestamp()
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if dirty and not args.allow_dirty:
        reasons = []
        if tracked_dirty:
            reasons.append("uncommitted tracked changes")
        if untracked:
            reasons.append(f"{len(untracked)} untracked non-ignored file(s)")
        print(
            "error: working tree has " + " and ".join(reasons)
            + "; commit, remove/ignore them, or pass --allow-dirty (untracked files are never packaged)",
            file=sys.stderr,
        )
        return 2
    key = None
    if args.key:
        key_path = Path(args.key)
        try:
            key = _load_key(key_path)
        except Exception as exc:  # noqa: BLE001 - fail closed with a short reason
            print(f"error: cannot load signing key ({type(exc).__name__}: {exc})", file=sys.stderr)
            return 2
    out.mkdir(parents=True, exist_ok=True)
    prefix = f"cerebrus-aegis-{version}"
    files = collect_files(root)
    if not files:
        print("error: no files to package", file=sys.stderr)
        return 2
    tarball = out / f"{prefix}.tar.gz"
    build_tarball(root, version, files, tarball, prefix)
    sbom = build_sbom(root, version, commit, files, tarball, timestamp=timestamp)
    sbom_path = out / "sbom.cdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest = {
        "schema_version": "1",
        "product": "cerebrus-aegis",
        "version": version,
        "commit": commit,
        "dirty": dirty,
        "untracked_files": untracked,
        "created_at": timestamp,
        "artifacts": [
            {"name": tarball.name, "sha256": _sha256_file(tarball), "size": tarball.stat().st_size},
            {"name": sbom_path.name, "sha256": _sha256_file(sbom_path), "size": sbom_path.stat().st_size},
        ],
        "sbom": {"name": sbom_path.name, "format": "CycloneDX", "spec_version": "1.5"},
        "signing": {"signed": False, "scheme": None, "key_id": None},
        "file_count": len(files),
        "verification": {
            "commands": [
                "python3 -m aegis --help",
                "python3 benchmarks/run_benchmark.py --tracks blind --out /tmp/bench.json",
                "python3 scripts/check_clean_install.py --artifact <release-dir>",
            ]
        },
    }
    if key is not None:
        manifest["signing"] = {"signed": True, "scheme": key.scheme, "key_id": key.key_id()}
        canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = sign_manifest(key, canonical)
        (out / "manifest.sig").write_text(signature + "\n", encoding="utf-8")
        key_doc = {
            "scheme": key.scheme,
            "key_id": key.key_id(),
            "public_key": (key.public_key() or b"").hex(),
        }
        if key.scheme == "hmac-sha256":
            key_doc["public_key"] = None
            key_doc["note"] = "HMAC release signatures require sharing the same key to verify"
        (out / "release-key.json").write_text(json.dumps(key_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path = out / "manifest.json"
    manifest_path.write_text(manifest_bytes.decode("utf-8"), encoding="utf-8")
    sums = []
    for name in (tarball.name, sbom_path.name, manifest_path.name, "manifest.sig", "release-key.json"):
        if (out / name).is_file():
            sums.append(f"{_sha256_file(out / name)}  {name}")
    (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "version": version,
                "out": str(out),
                "files": len(files),
                "tarball_sha256": _sha256_file(tarball),
                "signed": key is not None,
                "manifest_sha256": _sha256_file(manifest_path),
            }
        )
    )
    return 0


def _verify_public_key(public_key: bytes, message: bytes, signature: str) -> bool:
    from aegis.crypto import ed25519_verify

    if not signature.startswith("ed25519:"):
        return False
    try:
        return ed25519_verify(public_key, message, bytes.fromhex(signature.split(":", 1)[1]))
    except ValueError:
        return False


def _load_public_key(value: str) -> tuple[bytes, str | None]:
    """Load a trusted Ed25519 public key from a JSON/hex file path or a hex string."""
    text = value.strip()
    candidate = Path(text)
    if candidate.is_file():
        text = candidate.read_text(encoding="utf-8").strip()
    key_id = None
    if text.startswith("{"):
        doc = json.loads(text)
        if doc.get("scheme") != "ed25519":
            raise ValueError("public key scheme must be ed25519")
        key_id = doc.get("key_id")
        hex_value = doc.get("public_key")
        if not isinstance(hex_value, str):
            raise ValueError("public key JSON has no public_key")
    else:
        hex_value = text
    if hex_value.startswith("ed25519:"):
        hex_value = hex_value.split(":", 1)[1]
    public_key = bytes.fromhex(hex_value)
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return public_key, key_id


def _safe_release_path(directory: Path, name: Any) -> Path | None:
    """Return a path inside directory for a release file name, or None."""
    if not isinstance(name, str) or not name or "\x00" in name:
        return None
    if Path(name).is_absolute():
        return None
    target = (directory / name).resolve()
    try:
        target.relative_to(directory)
    except ValueError:
        return None
    return target


def cmd_verify(args) -> int:
    directory = Path(args.verify).resolve()
    manifest_path = directory / "manifest.json"
    sums_path = directory / "SHA256SUMS"
    if not manifest_path.is_file() or not sums_path.is_file():
        print("error: manifest.json or SHA256SUMS missing", file=sys.stderr)
        return 2
    errors: list[str] = []
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, _, name = line.partition("  ")
        target = _safe_release_path(directory, name)
        if target is None:
            errors.append(f"invalid file name in SHA256SUMS: {name[:200]}")
            continue
        if not target.is_file():
            errors.append(f"missing file: {name}")
            continue
        actual = _sha256_file(target)
        if actual != expected:
            errors.append(f"checksum mismatch: {name}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for artifact in manifest.get("artifacts", []):
        name = artifact.get("name") if isinstance(artifact, dict) else None
        target = _safe_release_path(directory, name)
        if target is None:
            errors.append(f"invalid artifact name in manifest: {str(name)[:200]}")
        elif not target.is_file():
            errors.append(f"missing artifact: {name}")
        elif _sha256_file(target) != artifact["sha256"]:
            errors.append(f"artifact hash mismatch: {name}")
    signing = manifest.get("signing") or {}
    sig_path = directory / "manifest.sig"
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    trusted_key = False
    key_id = None
    warning = None
    signed = bool(signing.get("signed"))
    if signed:
        if not sig_path.is_file():
            errors.append("manifest.sig missing for signed release")
        elif args.key:
            try:
                key = _load_key(Path(args.key))
                signature = sig_path.read_text(encoding="utf-8").strip()
                if not key.verify(canonical, signature):
                    errors.append("manifest signature invalid")
                else:
                    trusted_key = True
                    key_id = key.key_id()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"cannot verify signature: {type(exc).__name__}: {exc}")
        elif args.public_key:
            try:
                pubkey, expected_key_id = _load_public_key(args.public_key)
                if expected_key_id and signing.get("key_id") and expected_key_id != signing.get("key_id"):
                    errors.append("manifest key_id does not match the trusted public key")
                elif not _verify_public_key(pubkey, canonical, sig_path.read_text(encoding="utf-8").strip()):
                    errors.append("manifest signature invalid against the trusted public key")
                else:
                    trusted_key = True
                    key_id = expected_key_id or signing.get("key_id")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"cannot verify with --public-key: {type(exc).__name__}: {exc}")
        elif (directory / "release-key.json").is_file():
            if not args.allow_bundled_key:
                errors.append(
                    "no trusted key supplied; pass --public-key (out-of-band) or --key, "
                    "or --allow-bundled-key for a self-consistency check only"
                )
            else:
                try:
                    key_doc = json.loads((directory / "release-key.json").read_text(encoding="utf-8"))
                    if key_doc.get("scheme") != "ed25519" or not key_doc.get("public_key"):
                        errors.append("release-key.json is not an Ed25519 public key")
                    else:
                        pub = bytes.fromhex(key_doc["public_key"])
                        if not _verify_public_key(pub, canonical, sig_path.read_text(encoding="utf-8").strip()):
                            errors.append("manifest signature invalid against release-key.json")
                        else:
                            key_id = key_doc.get("key_id")
                            warning = "signature matches the bundled release-key.json only; self-consistent, NOT verified against a trusted key"
                except Exception as exc:  # noqa: BLE001
                    errors.append(
                        f"cannot verify against bundled release-key.json: {type(exc).__name__}: {exc}"
                    )
        else:
            errors.append("no key supplied and release-key.json missing")
    else:
        if args.public_key or args.key:
            errors.append(
                "manifest is unsigned; a trusted key cannot authenticate an unsigned release"
            )
        elif not args.allow_unsigned:
            errors.append(
                "manifest is unsigned; pass --allow-unsigned for a self-consistency check only (NOT authenticity)"
            )
        else:
            warning = "unsigned release; self-consistency check only, NOT verified against a trusted key"
    if errors:
        print(json.dumps({"ok": False, "errors": errors}))
        return 1
    report = {
        "ok": True,
        "version": manifest.get("version"),
        "commit": manifest.get("commit"),
        "signed": signed,
        "trusted_key": trusted_key,
        "key_id": key_id,
    }
    if warning:
        report["warning"] = warning
    print(json.dumps(report))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", help="release version, e.g. v2.0.0")
    parser.add_argument("--out", help="output directory (must be new or empty)")
    parser.add_argument("--key", help="signing key file (Ed25519 JSON or HMAC hex, mode 0600)")
    parser.add_argument("--repo-root", help="repository root (default: this checkout)")
    parser.add_argument("--allow-dirty", action="store_true", help="allow uncommitted/untracked files (untracked files are never packaged)")
    parser.add_argument("--verify", metavar="DIR", help="verify an existing release directory")
    parser.add_argument("--public-key", help="trusted Ed25519 public key (JSON file, hex file, or hex string) for --verify")
    parser.add_argument("--allow-bundled-key", action="store_true", help="accept the bundled release-key.json for a self-consistency check only (not authenticity)")
    parser.add_argument("--allow-unsigned", action="store_true", help="accept an unsigned manifest for a self-consistency check only (not authenticity)")
    args = parser.parse_args(argv)
    if args.verify:
        return cmd_verify(args)
    if args.public_key or args.allow_bundled_key or args.allow_unsigned:
        parser.error("--public-key, --allow-bundled-key and --allow-unsigned are only valid with --verify")
    if not args.version or not args.out:
        parser.error("--version and --out are required (or use --verify)")
    return cmd_build(args)


if __name__ == "__main__":
    raise SystemExit(main())
