#!/usr/bin/env bash
set -euo pipefail

DB_PATH="${CAPIBA_DB_PATH:-/app/data/capiba_brasil.db}"
IDENTITY_DB_PATH="${CAPIBA_IDENTITY_DB_PATH:-$(dirname "$DB_PATH")/capiba_identity.db}"
LITESTREAM_CONFIG="${CAPIBA_LITESTREAM_CONFIG:-/etc/capiba/litestream.yml}"
REPLICA_URL="${CAPIBA_LITESTREAM_REPLICA_URL:-}"
S3_BUCKET="${CAPIBA_LITESTREAM_S3_BUCKET:-}"
S3_ENDPOINT="${CAPIBA_LITESTREAM_S3_ENDPOINT:-}"

# Ensure data and anchor parent directories exist when mounting fresh volumes
mkdir -p "$(dirname "$DB_PATH")" "$(dirname "$IDENTITY_DB_PATH")"
if [[ -n "${CAPIBA_MERKLE_ANCHOR_PATH:-}" ]]; then
    mkdir -p "$(dirname "$CAPIBA_MERKLE_ANCHOR_PATH")"
fi
if [[ -n "${CAPIBA_STATIC_DATA_DIR:-}" ]]; then
    mkdir -p "$CAPIBA_STATIC_DATA_DIR"
fi

# Cloud Run sets PORT when CAPIBA_BIND is not explicitly provided
if [[ -z "${CAPIBA_BIND:-}" && -n "${PORT:-}" ]]; then
    export CAPIBA_BIND="0.0.0.0:${PORT}"
fi

# Default command is capiba-api when no explicit arguments are supplied
if [[ $# -eq 0 ]]; then
    set -- capiba-api
fi

# Only wrap capiba-api with Litestream; one-off CLI commands (e.g., capiba-etl)
# run directly without starting a competing WAL replicator.
if [[ "$1" == "capiba-api" && -n "$S3_BUCKET" && -n "$S3_ENDPOINT" ]]; then
    if command -v litestream >/dev/null 2>&1; then
        if [[ "$LITESTREAM_CONFIG" == "/etc/capiba/litestream.yml" ]]; then
            LITESTREAM_CONFIG="/etc/capiba/litestream-s3-nacional.yml"
        fi
        export CAPIBA_DB_PATH="$DB_PATH"
        export CAPIBA_IDENTITY_DB_PATH="$IDENTITY_DB_PATH"
        export CAPIBA_LITESTREAM_S3_BUCKET="$S3_BUCKET"
        export CAPIBA_LITESTREAM_S3_ENDPOINT="$S3_ENDPOINT"
        export CAPIBA_LITESTREAM_S3_REGION="${CAPIBA_LITESTREAM_S3_REGION:-br-se1}"
        export CAPIBA_LITESTREAM_S3_PREFIX="${CAPIBA_LITESTREAM_S3_PREFIX:-capiba}"

        echo "[capiba-entrypoint] Restaurando bancos via Litestream S3 nacional (se ausentes localmente)..." >&2
        litestream restore \
            -config "$LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$DB_PATH"
        litestream restore \
            -config "$LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$IDENTITY_DB_PATH"

        echo "[capiba-entrypoint] Iniciando capiba-api sob replicação contínua Litestream S3 nacional..." >&2
        exec litestream replicate -config "$LITESTREAM_CONFIG" -exec "capiba-api"
    else
        echo "[capiba-entrypoint] AVISO: CAPIBA_LITESTREAM_S3_BUCKET/ENDPOINT definidos, mas binário 'litestream' indisponível; executando capiba-api diretamente." >&2
    fi
elif [[ "$1" == "capiba-api" && -n "$REPLICA_URL" ]]; then
    if command -v litestream >/dev/null 2>&1; then
        export CAPIBA_DB_PATH="$DB_PATH"
        export CAPIBA_LITESTREAM_REPLICA_URL="$REPLICA_URL"

        echo "[capiba-entrypoint] Restaurando banco via Litestream (se ausente localmente)..." >&2
        litestream restore \
            -config "$LITESTREAM_CONFIG" \
            -if-db-not-exists \
            -if-replica-exists \
            "$DB_PATH"

        echo "[capiba-entrypoint] Iniciando capiba-api sob replicação contínua Litestream..." >&2
        exec litestream replicate -config "$LITESTREAM_CONFIG" -exec "capiba-api"
    else
        echo "[capiba-entrypoint] AVISO: CAPIBA_LITESTREAM_REPLICA_URL definido, mas binário 'litestream' indisponível; executando capiba-api diretamente." >&2
    fi
fi

# Direct exec preserves PID 1 signal delivery (SIGTERM/SIGINT -> graceful WAL checkpoint)
exec "$@"
