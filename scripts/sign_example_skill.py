#!/usr/bin/env python3
"""Copy the example skill pack, bind it to a fresh Ed25519 publisher key, and sign it.

Never commit the generated private key.  The example pack in
``skills/examples/aegis-baseline`` is unsigned (template only); this script
creates a signed copy outside the template directory for local testing:

    python3 scripts/sign_example_skill.py --out /tmp/aegis-skill --key /tmp/aegis-publisher.key

It writes ``<out>.publisher.pub`` (public key hex) and
``<out>.trusted_keys.json`` next to ``--out`` for ``aegis skill verify --trust-file``.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegis.crypto import generate_signing_key, load_signing_key, save_signing_key  # noqa: E402
from aegis.models import sha256_hex  # noqa: E402
from aegis.skills import MANIFEST_FILE, load_skill, sign_skill  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--src", default=str(REPO_ROOT / "skills" / "examples" / "aegis-baseline"))
    parser.add_argument("--out", required=True, help="destination directory for the signed copy")
    parser.add_argument("--key", default=None, help="Ed25519 private key file (created 0600 if missing)")
    args = parser.parse_args(argv)

    src = Path(args.src).resolve()
    out = Path(args.out).resolve()
    if not (src / MANIFEST_FILE).is_file():
        sys.stderr.write(f"error: example pack not found at {src}\n")
        return 5
    if out.exists():
        shutil.rmtree(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, out)
    try:
        (out / "skill.sig").unlink()
    except FileNotFoundError:
        pass

    key_path = Path(args.key) if args.key else out / "publisher.key"
    if key_path.exists():
        key = load_signing_key(key_path)
    else:
        key = generate_signing_key("ed25519")
        save_signing_key(key_path, key)
    if key.scheme != "ed25519":
        sys.stderr.write("error: publisher key must be Ed25519\n")
        return 5

    manifest = json.loads((out / MANIFEST_FILE).read_text(encoding="utf-8"))
    files = {}
    for path in sorted(out.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(out).as_posix()
        if rel in (MANIFEST_FILE, "skill.sig", "publisher.key", "publisher.pub", "trusted_keys.json"):
            continue
        files[rel] = sha256_hex(path.read_bytes())
    manifest["files"] = files
    manifest["publisher"] = "local-example-publisher"
    manifest["publisher_public_key"] = key.public.hex() if key.public else ""
    (out / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    signed = sign_skill(out, key)
    public_hex = key.public.hex() if key.public else ""
    # Public key and trust file live next to the pack, never inside it (an
    # unlisted file inside a pack is rejected by the loader).
    pub_path = out.parent / f"{out.name}.publisher.pub"
    trust_path = out.parent / f"{out.name}.trusted_keys.json"
    pub_path.write_text(public_hex + "\n", encoding="utf-8")
    trust_path.write_text(json.dumps({"trusted_keys": [public_hex]}, indent=2) + "\n", encoding="utf-8")
    pack = load_skill(out, trusted_keys={public_hex}, registry=None)
    print(json.dumps({
        "out": str(out),
        "key_file": str(key_path),
        "public_key": public_hex,
        "public_key_file": str(pub_path),
        "trust_file": str(trust_path),
        "signature": signed["signature"],
        "name": pack.name,
        "version": pack.version,
        "files": len(pack.files),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
