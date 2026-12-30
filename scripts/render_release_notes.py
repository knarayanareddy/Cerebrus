#!/usr/bin/env python3
"""Render draft release notes from docs/releases/TEMPLATE.md.

The release workflow writes these notes to a temporary file and passes that
file to ``gh release create --notes-file``.  docs/RELEASE.md is the process
guide, not release notes.

Usage:
  python3 scripts/render_release_notes.py --version v2.0.0 --commit <sha> --out NOTES.md
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE = ROOT / "docs" / "releases" / "TEMPLATE.md"
VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-rc\.\d+)?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")
PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")


def render(template: str, *, version: str, commit: str, run_url: str, date: str) -> str:
    values = {
        "{{VERSION}}": version,
        "{{COMMIT}}": commit,
        "{{RUN_URL}}": run_url,
        "{{DATE}}": date,
    }
    text = template
    for key, value in values.items():
        text = text.replace(key, value)
    leftover = PLACEHOLDER_RE.findall(text)
    if leftover:
        raise ValueError(f"unfilled placeholders: {', '.join(sorted(set(leftover)))}")
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", required=True, help="output markdown file")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE))
    parser.add_argument("--run-url", default="")
    args = parser.parse_args(argv)
    if not VERSION_RE.match(args.version):
        print("error: invalid version", file=sys.stderr)
        return 2
    if not COMMIT_RE.match(args.commit):
        print("error: invalid commit SHA", file=sys.stderr)
        return 2
    run_url = args.run_url.strip()
    if run_url and not run_url.startswith("https://github.com/"):
        print("error: --run-url must be an https://github.com/ URL", file=sys.stderr)
        return 2
    template = Path(args.template).read_text(encoding="utf-8")
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    try:
        text = render(
            template,
            version=args.version,
            commit=args.commit,
            run_url=run_url or "(link the CI run that built this release)",
            date=date,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(str(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
