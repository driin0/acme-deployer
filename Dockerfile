FROM python:3.12-slim

ARG LEGO_VERSION=5.3.1
# Auto-injected by BuildKit. Single-platform builds get the host platform;
# multi-platform builds (--platform) get the target platform. Declared
# without defaults so a missing value is a build failure, not a silent
# wrong-arch download.
ARG TARGETARCH
ARG TARGETVARIANT

RUN apt-get update && apt-get install -y --no-install-recommends curl openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Map Docker arch/variant tuples to lego release filenames.
RUN set -eu; \
    case "${TARGETARCH}_${TARGETVARIANT:-}" in \
      amd64_)  LEGO_ARCH=amd64 ;; \
      arm64_)  LEGO_ARCH=arm64 ;; \
      arm_v7)  LEGO_ARCH=armv7 ;; \
      arm_v6)  LEGO_ARCH=armv6 ;; \
      arm_)    LEGO_ARCH=armv7 ;; \
      386_)    LEGO_ARCH=386 ;; \
      *) echo "Unsupported TARGETARCH=${TARGETARCH} TARGETVARIANT=${TARGETVARIANT:-}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}/lego_v${LEGO_VERSION}_linux_${LEGO_ARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin lego \
    && chmod +x /usr/local/bin/lego

# Non-root runtime user. uid 1000 matches typical Synology admin uid so
# bind-mounted /data permissions line up.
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
