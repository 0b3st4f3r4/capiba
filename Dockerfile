# syntax=docker/dockerfile:1.7

# -----------------------------------------------------------------------------
# Stage 1: Rust Builder (Edition 2024 — rust:1-bookworm matches Debian 12 glibc)
# -----------------------------------------------------------------------------
FROM rust:1-bookworm AS builder

WORKDIR /build

# Copy workspace manifests, crates, and SQL schema (embedded via include_str!)
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY sql ./sql

RUN cargo build --release --locked --features postgres --bin capiba-api --bin capiba-etl

# -----------------------------------------------------------------------------
# Stage 2: Official Litestream static binary (multi-arch, optional at runtime)
# -----------------------------------------------------------------------------
FROM litestream/litestream:0.3 AS litestream

# -----------------------------------------------------------------------------
# Stage 3: Minimal non-root Debian runtime
# -----------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* /tmp/*

RUN groupadd --system --gid 10001 capiba \
    && useradd --system --uid 10001 --gid capiba --home-dir /app --shell /usr/sbin/nologin capiba

WORKDIR /app

COPY --from=builder /build/target/release/capiba-api /usr/local/bin/capiba-api
COPY --from=builder /build/target/release/capiba-etl /usr/local/bin/capiba-etl
COPY --from=litestream /usr/local/bin/litestream /usr/local/bin/litestream

COPY --chown=capiba:capiba web/ /app/web/
COPY --chown=capiba:capiba sql/ /app/sql/
COPY --chown=capiba:capiba deploy/litestream.yml /etc/capiba/litestream.yml
COPY --chown=capiba:capiba deploy/litestream-s3-nacional.yml /etc/capiba/litestream-s3-nacional.yml
COPY --chown=capiba:capiba deploy/litestream-s3-nacional-age.yml /etc/capiba/litestream-s3-nacional-age.yml
COPY --chmod=0755 deploy/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN mkdir -p /app/data/static /app/data/raw \
    && chown -R capiba:capiba /app /etc/capiba

ENV CAPIBA_BIND=0.0.0.0:8000 \
    CAPIBA_DB_PATH=/app/data/capiba_brasil.db \
    CAPIBA_STATIC_DATA_DIR=/app/data/static \
    CAPIBA_WEB_DIR=/app/web \
    CAPIBA_MERKLE_ANCHOR_PATH=/app/data/merkle_anchors.jsonl \
    CAPIBA_LITESTREAM_CONFIG=/etc/capiba/litestream.yml \
    MALLOC_ARENA_MAX=2 \
    CAPIBA_MAX_BLOCKING_THREADS=16 \
    CAPIBA_SQLITE_CACHE_KB=2048 \
    CAPIBA_SQLITE_MMAP_BYTES=0 \
    CAPIBA_SQLITE_WAL_AUTOCHECKPOINT=1000 \
    CAPIBA_SQLITE_JOURNAL_LIMIT_BYTES=16777216 \
    RUST_LOG=info

USER capiba

EXPOSE 8000

VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/readyz" >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["capiba-api"]
