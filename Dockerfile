# WSP PRIME production image
# Base digest pinned from Docker Hub (linux multi-arch index) as of 2026-11-18.
# Re-verify before each release: docker buildx imagetools inspect python:3.11.11-slim-bookworm
FROM python:3.11.11-slim-bookworm@sha256:081075da77b2b55c23c088251026fb69a7b2bf92471e491ff5fd75c192fd38e5

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN groupadd --gid 10001 appuser \
    && useradd --create-home --uid 10001 --gid 10001 --shell /usr/sbin/nologin appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && rm -rf /root/.cache/pip

COPY config ./config
COPY waf ./waf
COPY static ./static

RUN mkdir -p /app/config/tenants \
    && chown -R appuser:appuser /app/config/tenants \
    && chmod 750 /app/config/tenants

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD python -c "import os,urllib.request,sys; t=os.environ.get('HEALTH_TOKEN',''); \
r=urllib.request.Request('http://127.0.0.1:8000/healthz',headers={'X-Health-Token':t}); \
sys.exit(0 if urllib.request.urlopen(r,timeout=3).status==200 else 1)"

CMD ["uvicorn", "waf.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-access-log"]
