#!/usr/bin/env python3
"""Draft browser driver container entrypoint implementing BROWSER_DRIVER.

Protocol: ``browser_driver.py <text|screenshot> <url> [--allow-origin <origin>]...``
prints one JSON object ``{"text": str}`` and, for screenshots,
``{"screenshot_base64": str}``; errors print ``{"error": CODE}`` and exit non-zero.

Scope: every navigation request (including redirects) must match one of the
allowed origins.  The initial URL origin is always allowed; extra origins come
from ``--allow-origin`` arguments or ``AEGIS_BROWSER_ALLOWED_ORIGINS`` (comma
separated).  Cross-origin redirects are aborted fail-closed.

Live view is disabled unless ``AEGIS_BROWSER_ALLOW_LIVE_VIEW=1`` and
``AEGIS_LIVE_VIEW=1``.  This image manifest was NOT built or run against a real
browser in this environment; live Chromium behavior is unverified.
"""
import base64
import json
import os
import sys
from urllib.parse import urljoin, urlsplit

ALLOWED_ACTIONS = ("text", "screenshot")


def _origin(url: str) -> str:
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return ""
    try:
        port = parts.port
    except ValueError:
        return ""
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    if port is None:
        return ""
    display = f"[{host}]" if ":" in host else host
    return f"{scheme}://{display}:{port}"


def parse_args(argv):
    """Return (action, url, allowed_origins) or raise ValueError."""
    if len(argv) < 3:
        raise ValueError("usage: browser_driver.py <text|screenshot> <url> [--allow-origin <origin>]...")
    action, url = argv[1], argv[2]
    if action not in ALLOWED_ACTIONS:
        raise ValueError("action must be 'text' or 'screenshot'")
    if not url.startswith(("http://", "https://")):
        raise ValueError("url must be http(s)")
    origins = []
    initial = _origin(url)
    if not initial:
        raise ValueError("url has no valid origin")
    origins.append(initial)
    rest = argv[3:]
    if len(rest) % 2 != 0:
        raise ValueError("usage: browser_driver.py <text|screenshot> <url> [--allow-origin <origin>]...")
    for index in range(0, len(rest), 2):
        if rest[index] != "--allow-origin":
            raise ValueError("unknown option: " + str(rest[index]))
        origin = _origin(rest[index + 1])
        if not origin:
            raise ValueError("invalid --allow-origin value")
        if origin not in origins:
            origins.append(origin)
    env_origins = os.environ.get("AEGIS_BROWSER_ALLOWED_ORIGINS", "")
    for item in env_origins.split(","):
        item = item.strip()
        if not item:
            continue
        origin = _origin(item)
        if origin and origin not in origins:
            origins.append(origin)
    return action, url, origins


def origin_allowed(url: str, allowed_origins) -> bool:
    origin = _origin(url)
    return bool(origin) and origin in set(allowed_origins)


def validate_redirect(base_url: str, location: str, allowed_origins) -> tuple[bool, str]:
    """Resolve a redirect Location against the current URL and check its origin."""
    target = urljoin(base_url, location or "")
    return origin_allowed(target, allowed_origins), target


def _run_live_view_enabled() -> bool:
    return os.environ.get("AEGIS_BROWSER_ALLOW_LIVE_VIEW") == "1" and os.environ.get("AEGIS_LIVE_VIEW") == "1"


def main(argv=None) -> int:
    argv = list(sys.argv if argv is None else argv)
    try:
        action, url, allowed_origins = parse_args(argv)
    except ValueError as exc:
        print(json.dumps({"error": "BROWSER_USAGE", "detail": str(exc)}))
        return 2
    live_view = _run_live_view_enabled()
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:
        print(json.dumps({"error": "playwright is not installed in this image"}))
        return 3
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=not live_view,
            args=["--disable-dev-shm-usage", "--disable-gpu"],
        )
        page = browser.new_page()
        page.set_default_timeout(15000)

        def _route(route):
            try:
                target_url = route.request.url
                if not origin_allowed(target_url, allowed_origins):
                    route.abort("blockedbyclient")
                    return
                route.continue_()
            except Exception:
                try:
                    route.abort()
                except Exception:
                    pass

        page.route("**/*", _route)
        try:
            page.goto(url, wait_until="domcontentloaded")
        except Exception as exc:
            browser.close()
            text = str(exc)
            code = "BROWSER_REDIRECT_BLOCKED" if "ERR_BLOCKED_BY_CLIENT" in text or "ERR_ABORTED" in text else "BROWSER_ERROR"
            print(json.dumps({"error": code, "detail": text[:500]}))
            return 4
        out = {"text": page.inner_text("body")[:65536]}
        if action == "screenshot":
            out["screenshot_base64"] = base64.b64encode(page.screenshot(type="png")).decode("ascii")
        browser.close()
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
