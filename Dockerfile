# BULLA service image: `bulla serve` (gateway, /healthz, /readyz, /metrics).
# Base pinned by digest (python:3.12-slim-bookworm, multi-arch index, resolved
# 2026-12-07). Bump the tag and the digest together.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    BULLA_HOME=/var/lib/bulla

# Fixed numeric ids so Kubernetes runAsUser / fsGroup can match them.
RUN groupadd --system --gid 10001 bulla \
 && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/bulla --no-create-home \
      --shell /usr/sbin/nologin bulla \
 && mkdir -p /var/lib/bulla \
 && chown 10001:10001 /var/lib/bulla \
 && chmod 0700 /var/lib/bulla

WORKDIR /app
COPY requirements.txt requirements-kms.txt ./
# KMS_EXTRAS: space-separated optional SDKs to add, e.g. "boto3==1.44.19".
# Empty by default: the vault-transit provider needs none.
ARG KMS_EXTRAS=""
RUN pip install -r requirements.txt \
 && if [ -n "$KMS_EXTRAS" ]; then pip install $KMS_EXTRAS; fi

COPY bulla/ ./bulla/
COPY examples/ ./examples/
COPY LICENSE ./

USER 10001:10001
VOLUME ["/var/lib/bulla"]
EXPOSE 8088

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8088/healthz', timeout=2).status == 200 else 1)"]

ENTRYPOINT ["python", "-m", "bulla"]
# State (keyring.sealed, custody.json, ledger, vault) lives in the volume and is
# created by an `init` ceremony outside this container. The pod unseals itself
# only through a key provider in auto mode (BULLA_KMS, BULLA_KMS_KEY, ...).
CMD ["serve", "--host", "0.0.0.0", "--port", "8088"]
