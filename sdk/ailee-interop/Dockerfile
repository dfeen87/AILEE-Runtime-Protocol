# Independently build the published verifier; do not import runtime checkout.
FROM rust:1.93.1-bookworm AS verifier
RUN cargo install ailee-verify --version 1.1.0 --locked --root /opt/verify

FROM node:24-bookworm-slim AS node_runtime

FROM python:3.11-slim-bookworm AS builder
WORKDIR /src
COPY pyproject.toml README.md* ./
COPY ailee_interop ./ailee_interop
RUN python -m pip install --no-cache-dir --upgrade pip wheel \
 && python -m pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.11-slim-bookworm
LABEL org.opencontainers.image.title="ailee-interop" \
      org.opencontainers.image.description="Standalone Wire Spec v1 SDK and bounded v47 history interchange CLI" \
      org.opencontainers.image.version="1.1.0" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/dfeen87/AILEE-Runtime-Protocol"

COPY --from=verifier /opt/verify/bin/ailee-verify /usr/local/bin/ailee-verify
COPY --from=node_runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=builder /wheels/*.whl /tmp/
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 libatomic1 \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip install --no-cache-dir /tmp/ailee_interop-*.whl \
 && rm -rf /tmp/ailee_interop-*.whl \
 && node --version && ailee-verify --version \
 && groupadd --gid 10001 ailee \
 && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin ailee \
 && mkdir -p /work \
 && chown 10001:10001 /work

ENV AILEE_VERIFY_BIN=/usr/local/bin/ailee-verify
USER 10001:10001
WORKDIR /work
ENTRYPOINT ["ailee-interop"]
CMD ["--help"]
