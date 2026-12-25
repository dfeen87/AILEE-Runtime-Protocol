FROM python:3.11-slim AS builder

WORKDIR /src
COPY pyproject.toml README.md* ./
COPY ailee_interop ./ailee_interop
RUN python -m pip install --no-cache-dir --upgrade pip wheel \
 && python -m pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.11-slim

LABEL org.opencontainers.image.title="ailee-interop" \
      org.opencontainers.image.description="Standalone interoperability SDK and conformance CLI for AILEE Runtime Protocol Wire Spec v1" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/dfeen87/AILEE-Runtime-Protocol"

COPY --from=builder /wheels/*.whl /tmp/
RUN python -m pip install --no-cache-dir /tmp/ailee_interop-*.whl \
 && rm -rf /tmp/ailee_interop-*.whl \
 && groupadd --gid 10001 ailee \
 && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin ailee \
 && mkdir -p /work \
 && chown 10001:10001 /work

USER 10001:10001
WORKDIR /work

ENTRYPOINT ["ailee-interop"]
CMD ["--help"]
