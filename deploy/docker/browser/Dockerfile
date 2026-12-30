# Draft browser driver image manifest for AEGIS v2 V2-10.
# NOT built or run in this environment (no Docker/Chromium here); label unverified
# until CI builds it.  The driver implements the BROWSER_DRIVER protocol and runs
# headless with live view disabled unless explicitly enabled by the operator.
# The image is a draft manifest, not a claim of hardened runtime posture: Chromium
# runs without --no-sandbox, so the container runtime must provide the seccomp and
# user-namespace isolation that Chromium expects.  Build from the repository root:
#   docker build -f deploy/docker/browser/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_BROWSER_ALLOW_LIVE_VIEW=0 \
    AEGIS_LIVE_VIEW=0 \
    AEGIS_BROWSER_ALLOWED_ORIGINS="" \
    HOME=/tmp

RUN useradd --create-home --uid 10001 aegis \
    && mkdir -p /opt/aegis \
    && chown -R aegis:aegis /opt/aegis /tmp

COPY --chown=aegis:aegis deploy/docker/browser/browser_driver.py /opt/aegis/browser_driver.py
# Pinned Playwright + Chromium install at image build time (network required).
RUN pip install --no-cache-dir playwright==1.49.0 && playwright install --with-deps chromium

USER aegis
WORKDIR /opt/aegis
ENTRYPOINT ["python3", "/opt/aegis/browser_driver.py"]
