FROM python:3.12-slim

ARG LEGO_VERSION=5.3.1

RUN apt-get update && apt-get install -y --no-install-recommends curl openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Pick the lego build matching this image's own userland, as dpkg reports it.
# Not BuildKit's TARGETARCH: the legacy builder, still what some hosts use
# (Synology among them), never sets it, and the build died on an unset
# variable. Under emulation (--platform) dpkg answers for the target platform.
RUN set -eu; \
    DEB_ARCH="$(dpkg --print-architecture)"; \
    case "${DEB_ARCH}" in \
      amd64) LEGO_ARCH=amd64 ;; \
      arm64) LEGO_ARCH=arm64 ;; \
      armhf) LEGO_ARCH=armv7 ;; \
      armel) LEGO_ARCH=armv5 ;; \
      i386)  LEGO_ARCH=386 ;; \
      *) echo "Unsupported architecture: ${DEB_ARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/lego_v${LEGO_VERSION}_linux_${LEGO_ARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin lego \
    && chmod +x /usr/local/bin/lego

# Non-root runtime user. compose.yaml runs the container as ACME_DEPLOYER_UID
# and _GID, which default to this uid; whichever it is must be able to write /data.
RUN groupadd -r -g 1000 app && \
    useradd -r -u 1000 -g app -d /app -s /sbin/nologin app

WORKDIR /app

COPY --chown=app:app pyproject.toml .
COPY --chown=app:app app/ app/
COPY --chown=app:app locales/ locales/
COPY --chown=app:app providers.json .
COPY --chown=app:app tools/ tools/

RUN pip install --no-cache-dir -e .

# /data is bind-mounted at runtime; create it ahead of time so the user
# owns it even if the host directory is empty.
RUN mkdir -p /data && chown -R app:app /data /app

USER app

ENV DATA_DIR=/data

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -f http://localhost:48210/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "48210", "--proxy-headers"]
