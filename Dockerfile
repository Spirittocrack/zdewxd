# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
# syntax=docker/dockerfile:1.7
# Multi-stage build for hivedexd + hivedex-mm (~28 MB runtime image, 100% Rust)
# Uses BuildKit cache mounts for Cargo registry & target dir so incremental rebuilds take ~15-25s!
FROM rust:1-slim-bookworm AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config ca-certificates && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    cargo build --release --bin hivedexd --bin hivedex-mm \
    && cp /build/target/release/hivedexd /usr/local/bin/hivedexd \
    && cp /build/target/release/hivedex-mm /usr/local/bin/hivedex-mm

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 hivedex

COPY --from=builder /usr/local/bin/hivedexd /usr/local/bin/hivedexd
COPY --from=builder /usr/local/bin/hivedex-mm /usr/local/bin/hivedex-mm

RUN mkdir -p /data /mm-state && chown -R hivedex:hivedex /data /mm-state
USER hivedex

VOLUME ["/data"]
EXPOSE 8080

ENV HIVEDEX_DATA_DIR=/data
ENV HIVEDEX_BIND=0.0.0.0:8080

# /health returns 503 while more than HIVEDEX_HEALTH_MAX_BEHIND blocks behind LIB (including
# initial catch-up) or after HIVEDEX_HEALTH_MAX_FAILURES consecutive sync failures.
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/hivedexd"]
